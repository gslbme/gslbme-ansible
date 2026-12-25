"""Minimal HTTPS mock of the GSLB.me REST API 3.0 for local end-to-end tests.

Not a faithful emulation, only the endpoints the collection uses, with the
response shapes assumed in plugins/module_utils/gslbme.py. Uses a self-signed
certificate so you can verify that TLS verification really is enforced.

    python3 tests/e2e/mock_api.py --port 8443 --cert cert.pem --key key.pem
"""
import argparse
import base64
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, unquote_plus

ZONES = {}
RECORDS = {}
GEOHOSTS = {}  # fqdn -> geohost, in the format of the API, with its targets by address
NEXT_ID = [100]


def _monitor(id_, name, kind, parameters, **extra):
    parameters = [{"type": t, "value": v} for t, v in parameters]
    return dict({"id": id_, "name": name, "typeTag": kind, "active": "true", "parameters": {"parameter": _unwrap(parameters)}}, **extra)


def _unwrap(items):
    """The API returns null for an empty list and an object for a list with one element."""
    return None if not items else items[0] if len(items) == 1 else items


CHECKS = [
    _monitor("29", "TCP/80", "check.tcp", [("check.tcp.port", "80")], timeout="8", reverse="false"),
    _monitor("80", "TCP/443", "check.tcp", [("check.tcp.port", "443")], timeout="5", reverse="false"),
    _monitor("81", "Web login", "check.http", [("check.http.uri", "/login"), ("check.http.password", "s3cret")], timeout="10", reverse="false"),
]
ALERTS = [
    _monitor("34", "HTML Mail to support", "alert.email", [("alert.email.address.to", "support@example.com"), ("alert.email.html", "true")],
             description="Email alert"),
    _monitor("42", "pushover support", "alert.pushover", [("alert.pushover.userkey", "k3y"), ("alert.pushover.priority", "0")],
             description="Pushover"),
]
ALGORITHMS = ["any", "georouting", "priority", "proximity", "roundrobin", "weighted"]
GEOHOST_FIELDS = ["active", "alerts", "cdn_cname", "cdn_minimumtargets", "cdn_offload", "cdn_offloadpercentage",
                  "howmanyreplies", "lbalgorithm", "ttl"]
TARGET_FIELDS = ["alias", "priority", "weight", "schedule", "requiredchecks", "active", "checks"]
USER, PASSWORD = "test@example.com", "api-password"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("mock-api: " + fmt % args + "\n")

    def _send(self, code, body=None):
        data = json.dumps(body or {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def _authed(self):
        want = "Basic " + base64.b64encode(("%s:%s" % (USER, PASSWORD)).encode()).decode()
        if self.headers.get("Authorization") != want:
            self._send(401, {"message": "unauthorized"})
            return False
        return True

    def _route(self):
        if not self._authed():
            return
        parts = [unquote(p) for p in self.path.split("/") if p]
        if parts[:1] != ["3.0"]:
            return self._send(404, {"message": "no such route"})
        parts = parts[1:]
        m = self.command
        if parts == ["zone"] and m == "POST":
            b = self._body()
            ZONES[b["name"]] = {"name": b["name"], "active": str(b["active"]).lower(), "ttl": str(b["ttl"]),
                                "postmaster": b["contactemail"], "vanitydns": str(b.get("vanitydns", False)).lower(),
                                "needscommit": "false"}
            RECORDS[b["name"]] = []
            return self._send(200, {"message": "created"})
        if len(parts) == 2 and parts[0] == "zone":
            z = parts[1]
            if z not in ZONES:
                return self._send(404, {"message": "Zone not found", "returncode": "2"})
            if m == "GET":
                geohosts = [self._geohost(g) for g in GEOHOSTS.values() if g["zoneName"] == z]
                return self._send(200, {"zone": ZONES[z], "geohosts": {"geoHost": _unwrap(geohosts)} if geohosts else None,
                                        "rrsets": {"rrset": _unwrap(self._records(z))}, "urlforwards": None})
            if m == "PUT":
                b = self._body()
                ZONES[z].update(active=str(b["active"]).lower(), ttl=str(b["ttl"]), postmaster=b["contactemail"],
                                vanitydns=str(b.get("vanitydns", False)).lower(), needscommit="false")  # autocommits
                return self._send(200, {"message": "updated"})
            if m == "DELETE":
                ZONES.pop(z), RECORDS.pop(z)
                for fqdn in [f for f, g in GEOHOSTS.items() if g["zoneName"] == z]:
                    del GEOHOSTS[fqdn]
                return self._send(200, {"message": "deleted"})
        if len(parts) == 3 and parts[:2] == ["commit", "zone"] and m == "POST":
            ZONES[parts[2]]["needscommit"] = "false"
            return self._send(200, {"message": "committed"})
        if len(parts) == 2 and parts[0] == "record" and parts[1] not in ZONES:
            return self._error(404, 2, "Zone not found")
        if len(parts) == 2 and parts[0] == "record":
            z, recs = parts[1], RECORDS[parts[1]]
            if m == "GET":
                return self._send(200, {"rrset": _unwrap(self._records(z))})
            ZONES[z]["needscommit"] = "true"
            for r in self._body().get("records", []):
                if m == "POST":
                    NEXT_ID[0] += 1
                    recs.append(dict(r, id=str(NEXT_ID[0]), value=unquote_plus(r["value"])))  # as the real API does
                elif m == "PUT":
                    for cur in recs:
                        if cur["id"] == str(r["id"]):
                            cur.update(ttl=r["ttl"], value=r["value"])
                elif m == "DELETE":
                    recs[:] = [c for c in recs if c["id"] != str(r["id"])]
            return self._send(200, {"message": "ok"})
        if parts[:1] == ["geohost"] and len(parts) == 2:
            return self._geohosts(m, parts[1])
        if parts[:1] == ["target"] and len(parts) in (2, 3):
            return self._targets(m, parts[1], *parts[2:])
        if parts[:2] == ["commit", "geohost"] and len(parts) == 3 and m == "POST":
            if parts[2] not in GEOHOSTS:
                return self._error(404, 2, "Geohost not found")
            GEOHOSTS[parts[2]]["needscommit"] = "false"
            return self._done()
        if parts == ["utils", "checks"] and m == "GET":
            return self._send(200, {"check": _unwrap(CHECKS)})
        if parts == ["utils", "alerts"] and m == "GET":
            return self._send(200, {"alert": _unwrap(ALERTS)})
        if parts[:1] == ["statistics"] and m == "GET":
            return self._statistics(parts[1:])
        self._send(404, {"message": "no such route"})

    def _done(self):
        self._send(200, {"message": "Done", "returncode": "0"})

    def _error(self, status, returncode, message):
        self._send(status, {"message": message, "returncode": str(returncode)})

    @staticmethod
    def _records(zone):
        return [dict(r, readonly="false", ttl=str(r["ttl"])) for r in RECORDS[zone]]

    @staticmethod
    def _geohost(g):
        """A geohost as the API shows it, with the weights added up if it is weighted."""
        targets, total = [], 0
        for t in g["targets"].values():
            if g["lbAlgorithm"] == "geolb.weighted":
                total += int(t["weight"])
                t = dict(t, weight=str(total))
            targets.append(t)
        return dict(g, targets={"target": _unwrap(targets)} if targets else None)

    def _geohosts(self, m, name):
        body = self._body() if m in ("POST", "PUT") else {}
        if m == "POST":
            if name not in ZONES:
                return self._error(404, 2, "Zone not found")
            geohost = {"geohostName": body.get("name", "").lower(), "zoneName": name, "georoutingRules": None, "targets": {}}
            fqdn = "%s.%s" % (geohost["geohostName"], name)
            if fqdn in GEOHOSTS or geohost["geohostName"] == "www":  # www stands for the reserved names
                return self._error(403, 6, "Geohost already exists")
        elif name in GEOHOSTS:
            fqdn, geohost = name, GEOHOSTS[name]
        else:
            return self._error(404, 2, "Geohost not found")
        if m == "GET":
            return self._send(200, {"geoHost": self._geohost(geohost)})
        if m == "DELETE":
            del GEOHOSTS[fqdn]
            return self._done()
        for field in GEOHOST_FIELDS:
            if field not in body:
                return self._error(400, 3, "'%s' not found" % field)
        if not body["cdn_cname"]:
            return self._error(400, 3, "Invalid CDN CNAME")
        if body["lbalgorithm"] not in ["geolb." + a for a in ALGORITHMS]:
            return self._error(400, 3, "'lbalgorithm' must be a valid balancing algorithm")
        if any(r["name"] == geohost["geohostName"] for r in RECORDS[geohost["zoneName"]]):
            return self._error(403, 6, "Geohost already exists as a rrset for the zone")
        # Unknown alert ids are ignored, as in the API.
        alerts = [a for a in ALERTS if a["id"] in [str(x["id"]) for x in body["alerts"]]]
        geohost.update(active=str(body["active"]).lower(), alerts={"alert": _unwrap(alerts)} if alerts else None,
                       cdn_cname=body["cdn_cname"], cdn_offload=str(body["cdn_offload"]).lower(),
                       cdn_minimumTargets=str(body["cdn_minimumtargets"]), cdn_offloadPercentage=str(body["cdn_offloadpercentage"]),
                       howmanyreplies=str(body["howmanyreplies"]), lbAlgorithm=body["lbalgorithm"], TTL=str(body["ttl"]),
                       needscommit="true")
        GEOHOSTS[fqdn] = geohost
        self._done()

    def _targets(self, m, fqdn, address=None):
        body = self._body() if m in ("POST", "PUT") else {}
        if fqdn not in GEOHOSTS:
            return self._error(404, 2, "Geohost not found")
        targets = GEOHOSTS[fqdn]["targets"]
        if m == "POST":
            address = body.get("address", "")
            if address in targets:
                return self._error(403, 6, "Target already exists")
        elif address not in targets:
            return self._error(404, 2, "Target not found")
        if m == "GET":
            return self._send(200, {"target": targets[address]})
        GEOHOSTS[fqdn]["needscommit"] = "true"
        if m == "DELETE":
            del targets[address]
            return self._done()
        if m == "PUT" and "newname" not in body:
            return self._error(500, 4, "Internal error, please contact support@gslb.me")
        for field in TARGET_FIELDS:
            if field not in body:
                return self._error(400, 3, "'%s' not found" % field)
        checks = [c for c in CHECKS if c["id"] in [str(x["id"]) for x in body["checks"]]]
        if len(checks) != len(body["checks"]):
            return self._error(404, 2, "Check not found")
        new_address = body.get("newname", address)  # an empty one erases the address, as in the API
        target = {"address": new_address, "alias": body["alias"], "active": str(body["active"]).lower(),
                  "priority": str(body["priority"]), "weight": str(body["weight"]), "schedule": str(body["schedule"]),
                  "reqChecks": str(body["requiredchecks"]), "checks": {"check": _unwrap(checks)} if checks else None}
        GEOHOSTS[fqdn]["targets"] = dict((new_address, target) if a == address else (a, t) for a, t in targets.items())
        GEOHOSTS[fqdn]["targets"].setdefault(new_address, target)
        self._done()

    def _statistics(self, parts):
        zones = [{"zoneName": z, "active": ZONES[z]["active"] == "true", "records": len(RECORDS[z]), "totalRequests": 0} for z in sorted(ZONES)]
        geohosts = [{"geohostName": "gslb.e2e.example", "active": True, "targets": 1, "dnsFirewallActive": False,
                     "totalRequests": 10, "totalResponses": 10,
                     "byTarget": [{"address": "192.0.2.10", "alias": "", "totalResponses": 10, "percentageResponses": 100.0}]}]
        if parts == ["zones"]:
            return self._send(200, {"zones": zones})
        if parts == ["geohosts"]:
            return self._send(200, {"geohosts": geohosts})
        found = [s for s in zones if parts == ["zone", s["zoneName"]]] + [s for s in geohosts if parts == ["geohost", s["geohostName"]]]
        if found:
            return self._send(200, found[0])
        self._send(404, {"message": "Not found", "returncode": "2"})

    do_GET = do_POST = do_PUT = do_DELETE = _route


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    a = ap.parse_args()
    srv = HTTPServer(("127.0.0.1", a.port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
