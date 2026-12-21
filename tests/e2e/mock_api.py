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
from urllib.parse import unquote_plus

ZONES = {}
RECORDS = {}
NEXT_ID = [100]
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
        parts = [p for p in self.path.split("/") if p]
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
                return self._send(200, {"zone": ZONES[z]})
            if m == "PUT":
                b = self._body()
                ZONES[z].update(active=str(b["active"]).lower(), ttl=str(b["ttl"]), postmaster=b["contactemail"],
                                vanitydns=str(b.get("vanitydns", False)).lower(), needscommit="false")  # autocommits
                return self._send(200, {"message": "updated"})
            if m == "DELETE":
                ZONES.pop(z), RECORDS.pop(z)
                return self._send(200, {"message": "deleted"})
        if len(parts) == 3 and parts[:2] == ["commit", "zone"] and m == "POST":
            ZONES[parts[2]]["needscommit"] = "false"
            return self._send(200, {"message": "committed"})
        if len(parts) == 2 and parts[0] == "record" and parts[1] in ZONES:
            z, recs = parts[1], RECORDS[parts[1]]
            if m == "GET":
                return self._send(200, {"rrset": [dict(r, readonly="false", ttl=str(r["ttl"])) for r in recs]})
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
        if parts[:1] == ["statistics"] and m == "GET":
            return self._statistics(parts[1:])
        self._send(404, {"message": "no such route"})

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
