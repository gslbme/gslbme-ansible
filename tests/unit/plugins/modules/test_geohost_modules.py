"""Geohost, target, health check and alert modules against an in-memory API.

The fake replaces only the HTTP call, so the real client code and the API's
answer shapes (strings, null lists, single objects) are tested too.
"""
import copy

import pytest

from ansible_collections.gslbme.dns.plugins.module_utils import gslbme as mu
from ansible_collections.gslbme.dns.plugins.modules import (
    alert_info,
    check_info,
    geohost,
    geohost_commit,
    geohost_info,
    geohost_target,
    record,
    zone_commit,
)

ZONE = "example.com"
FQDN = "app.example.com"


def shape(items):
    """The API returns null for an empty list and an object for a list with one element."""
    return None if not items else items[0] if len(items) == 1 else items


class FakeApi(mu.GslbmeClient):
    def __init__(self, zone_exists=True, records=()):
        super(FakeApi, self).__init__({"username": "u", "password": "p"})
        self.zone_exists, self.records = zone_exists, list(records)
        self.geohosts, self.writes = {}, []
        self.reserved, self.ignore_writes, self.broken_commit = (), False, False
        self.checks = [
            {"id": "29", "name": "TCP/80", "typeTag": "tcp", "active": "true", "timeout": "2", "reverse": "false",
             "parameters": {"parameter": {"type": "port", "value": "80"}}},
            {"id": "80", "name": "TCP/443", "typeTag": "tcp", "active": "true"},
            {"id": "81", "name": "Login", "typeTag": "http", "active": "true",
             "parameters": {"parameter": [{"type": "url", "value": "/x"}, {"type": "httpPassword", "value": "s3cret"}]}},
            {"id": "90", "name": "twin", "typeTag": "tcp"},
            {"id": "91", "name": "twin", "typeTag": "tcp"},
        ]
        self.alerts = [{"id": "34", "name": "Mail", "typeTag": "email", "active": "true"}]

    def request(self, method, path, payload=None, allow=()):
        if method != "GET":
            self.writes.append((method, path, copy.deepcopy(payload)))
        status, body = self.handle(method, [p for p in path.split("/") if p], payload)
        if status >= 400 and status not in allow:
            raise self._http_error(method, path, status, body)
        return status, body

    def handle(self, method, path, body):
        missing = (404, {"returncode": 2, "message": "not found"})
        done = (200, {"returncode": 0, "message": "Done"})
        if path == ["utils", "checks"]:
            return 200, {"check": shape(self.checks)}
        if path == ["utils", "alerts"]:
            return 200, {"alert": shape(self.alerts)}
        if path[0] == "zone":
            if not self.zone_exists:
                return missing
            return 200, {"zone": {"name": ZONE}, "rrsets": {"rrset": shape(self.records)},
                         "geohosts": {"geoHost": shape([self.show(g) for g in self.geohosts.values()])}}
        if path[0] == "record":
            return (200, {"rrset": shape(self.records)}) if self.zone_exists else missing
        if path[0] == "commit":
            self.geohosts[path[2]]["needscommit"] = "true" if self.broken_commit else "false"
            return done
        if path[0] == "geohost" and method == "POST":
            if body["name"] in self.reserved:
                return 403, {"message": "Geohost already exists"}
            self.geohosts[body["name"] + "." + path[1]] = self.store({"geohostName": body["name"], "zoneName": path[1], "t": {}}, body)
            return done
        found = self.geohosts.get(path[1])
        if found is None:
            return missing
        if path[0] == "geohost":
            if method == "GET":
                return 200, {"geoHost": self.show(found)}
            if method == "DELETE":
                del self.geohosts[path[1]]
            elif not self.ignore_writes:
                self.store(found, body)
            return done
        targets = found["t"]
        if method == "POST":
            path = path + [body["address"]]
        elif path[2] not in targets:
            return missing
        if method == "GET":
            return 200, {"target": targets[path[2]]}
        found["needscommit"] = "true"
        if method == "DELETE":
            del targets[path[2]]
        else:
            assert method == "POST" or body["newname"] == path[2]
            targets[path[2]] = {
                "address": path[2], "alias": body["alias"], "active": str(body["active"]).lower(),
                "priority": str(body["priority"]), "weight": str(body["weight"]), "schedule": str(body["schedule"]),
                "reqChecks": str(body["requiredchecks"]), "checks": {"check": self.pick(self.checks, body["checks"])},
            }
        return done

    @staticmethod
    def pick(available, wanted):
        ids = [w["id"] for w in wanted]
        return shape([a for a in available if a["id"] in ids])

    def store(self, geohost_, body):
        geohost_.update({
            "active": str(body["active"]).lower(), "lbAlgorithm": body["lbalgorithm"], "TTL": str(body["ttl"]),
            "howmanyreplies": str(body["howmanyreplies"]), "alerts": {"alert": self.pick(self.alerts, body["alerts"])},
            "cdn_offload": str(body["cdn_offload"]).lower(), "cdn_cname": body["cdn_cname"],
            "cdn_minimumTargets": str(body["cdn_minimumtargets"]), "cdn_offloadPercentage": str(body["cdn_offloadpercentage"]),
            "needscommit": "true",
        })
        return geohost_

    @staticmethod
    def show(geohost_):
        shown = copy.deepcopy(geohost_)
        targets, total = list(shown.pop("t").values()), 0
        if shown["lbAlgorithm"] == "geolb.weighted":
            for target in targets:
                total += int(target["weight"])
                target["weight"] = str(total)
        shown["targets"] = {"target": shape(targets)}
        return shown


def set_geohost(api, check_mode=False, **kw):
    return geohost.ensure_geohost(api, dict({"zone": ZONE, "name": "app", "state": "present"}, **kw), check_mode)


def set_target(api, address="192.0.2.10", check_mode=False, **kw):
    return geohost_target.ensure_target(api, dict({"geohost": FQDN, "address": address, "state": "present"}, **kw), check_mode)


@pytest.fixture
def api():
    fake = FakeApi()
    set_geohost(fake)
    fake.writes = []
    return fake


# ---------------------------------------------------------------- geohost
def test_geohost_create_then_idempotent():
    api = FakeApi()
    result = set_geohost(api, algorithm="priority", ttl=30, alerts=["Mail"])
    assert result["changed"] and result["needs_commit"] and not result["committed"]
    method, path, body = api.writes[0]
    assert (method, path) == ("POST", "/geohost/example.com")
    assert body["lbalgorithm"] == "geolb.priority" and body["alerts"] == [{"id": "34"}]
    assert body["cdn_cname"] == mu.UNUSED_CDN_CNAME and result["geohost"]["cdn_cname"] == ""
    api.writes = []
    again = set_geohost(api, algorithm="priority", ttl=30, alerts=["34"])
    assert not again["changed"] and again["needs_commit"] and api.writes == []


def test_geohost_update_keeps_the_options_not_given(api):
    set_geohost(api, algorithm="proximity", alerts=["Mail"])
    assert set_geohost(api, ttl=300)["changed"]
    saved = api.get_geohost(FQDN)
    assert (saved["algorithm"], saved["ttl"], [a["name"] for a in saved["alerts"]]) == ("proximity", 300, ["Mail"])
    assert set_geohost(api, alerts=[])["changed"]
    assert api.get_geohost(FQDN)["alerts"] == []


def test_geohost_absent(api):
    assert set_geohost(api, state="absent", check_mode=True)["changed"] and api.geohosts
    assert set_geohost(api, state="absent")["changed"] and not api.geohosts
    assert not set_geohost(api, state="absent")["changed"]


def test_geohost_commit_option(api):
    result = set_geohost(api, ttl=300, commit=True)
    assert result["committed"] and not result["needs_commit"]


def test_geohost_not_saved_is_an_error(api):
    api.ignore_writes = True
    with pytest.raises(mu.GslbmeError, match="did not save: ttl"):
        set_geohost(api, ttl=300)


def test_geohost_reserved_name_is_explained():
    api = FakeApi()
    api.reserved = ("www",)
    with pytest.raises(mu.GslbmeError, match="reserved by GSLB.me"):
        set_geohost(api, name="www")


def test_geohost_refuses_a_name_that_has_records():
    api = FakeApi(records=[{"id": "1", "name": "app", "type": "A", "value": "192.0.2.1"}])
    with pytest.raises(mu.GslbmeError, match="already has DNS records"):
        set_geohost(api)
    assert not set_geohost(api, state="absent")["changed"]


def test_geohost_listed_but_unreadable_is_not_recreated(api):
    api.get_geohost = lambda fqdn: None
    for state in ("present", "absent"):
        with pytest.raises(mu.GslbmeError, match="failed to read it"):
            set_geohost(api, state=state)
    assert api.writes == []


@pytest.mark.parametrize("options, message", [
    ({"ttl": 5}, "ttl must be between"),
    ({"replies": 17}, "replies must be between"),
    ({"name": "*"}, "Wildcards"),
    ({"cdn_offload": True}, "cdn_cname is required"),
    ({"alerts": ["nope"]}, r"alert 'nope' does not exist.*Mail \(id 34\)"),
])
def test_geohost_invalid_options(options, message):
    api = FakeApi()
    with pytest.raises(mu.GslbmeError, match=message):
        set_geohost(api, check_mode=True, **options)


# ---------------------------------------------------------- geohost_target
def test_target_create_then_idempotent(api):
    result = set_target(api, checks=["TCP/443", "29"], priority=2)
    assert result["changed"] and result["needs_commit"]
    assert [c["id"] for c in result["target"]["checks"]] == ["29", "80"] and result["target"]["required_checks"] == 2
    api.writes = []
    assert not set_target(api, checks=["TCP/80", "TCP/443"], priority=2)["changed"] and api.writes == []


def test_target_update_and_absent(api):
    set_target(api, checks=["TCP/80", "TCP/443"], alias="milan.example.com")
    result = set_target(api, checks=["TCP/443"])
    assert result["changed"] and result["target"]["required_checks"] == 1 and result["target"]["alias"] == "milan.example.com"
    assert set_target(api, state="absent")["changed"]
    assert not set_target(api, state="absent")["changed"]


def test_weighted_targets_keep_their_own_weight(api):
    set_geohost(api, algorithm="weighted")
    set_target(api, checks=["TCP/80"], weight=10)
    set_target(api, "192.0.2.11", checks=["TCP/80"], weight=20)
    assert [t["weight"] for t in api.get_geohost(FQDN)["targets"]] == [10, 30]
    assert not set_target(api, "192.0.2.11", weight=20)["changed"]
    shown = geohost_info.geohost_info(api, {"zone": ZONE})["geohosts"][0]
    assert [t["weight"] for t in shown["targets"]] == [10, 20]


def test_target_without_checks_warns(api):
    assert "no health checks" in set_target(api)["warnings"][0]


@pytest.mark.parametrize("options, message", [
    ({"address": "2001:db8::1"}, "IPv4"),
    ({"required_checks": 2, "checks": ["TCP/80"]}, "would always be down"),
    ({"checks": ["nope"]}, "web interface"),
    ({"checks": ["twin"]}, "more than one.*90, 91"),
    ({"schedule": 1}, "schedule must be between"),
    ({"geohost": "other.example.com"}, "does not exist"),
])
def test_target_invalid_options(api, options, message):
    with pytest.raises(mu.GslbmeError, match=message):
        set_target(api, **options)
    assert api.writes == []


# ------------------------------------------------------------------ commit
def test_geohost_commit(api):
    commit = geohost_commit.commit_geohost
    assert commit(api, {"geohost": FQDN}, True)["changed"] and api.writes == []
    assert commit(api, {"geohost": FQDN}, False)["committed"]
    assert not commit(api, {"geohost": FQDN}, False)["changed"]
    assert commit(api, {"geohost": FQDN, "force": True}, False)["changed"]
    with pytest.raises(mu.GslbmeError, match="does not exist"):
        commit(api, {"geohost": "other.example.com"}, False)


def test_commit_that_was_not_published_is_an_error(api):
    api.broken_commit = True
    with pytest.raises(mu.GslbmeError, match="did not publish"):
        geohost_commit.commit_geohost(api, {"geohost": FQDN}, False)


# -------------------------------------------- check mode before the zone exists
def test_check_mode_of_a_whole_play_before_the_zone_exists():
    api = FakeApi(zone_exists=False)
    record_params = {"zone": ZONE, "name": "www", "type": "A", "value": "192.0.2.1", "ttl": None,
                     "state": "present", "exclusive": False, "commit": False}
    results = [
        record.ensure_record(api, record_params, True),
        zone_commit.commit_zone(api, {"zone": ZONE}, True),
        set_geohost(api, check_mode=True),
        set_target(api, check_mode=True, checks=["TCP/80"]),
        geohost_commit.commit_geohost(api, {"geohost": FQDN}, True),
    ]
    assert all(r["changed"] and "Check mode assumes" in r["warnings"][0] for r in results)
    assert api.writes == []
    with pytest.raises(mu.GslbmeError, match="does not exist"):
        record.ensure_record(api, record_params, False)
    with pytest.raises(mu.GslbmeError, match="does not exist"):
        set_geohost(api)


# -------------------------------------------------------------------- info
def test_geohost_info(api):
    assert geohost_info.geohost_info(api, {"geohost": FQDN})["geohosts"][0]["fqdn"] == FQDN
    assert geohost_info.geohost_info(api, {"geohost": "other.example.com"})["geohosts"] == []
    assert geohost_info.geohost_info(FakeApi(zone_exists=False), {"zone": ZONE})["geohosts"] == []


def test_check_and_alert_info_hide_credentials():
    api = FakeApi()
    checks = check_info.check_info(api)["checks"]
    assert checks[0]["parameters"] == [{"type": "port", "value": "80"}] and checks[0]["timeout"] == 2
    assert checks[2]["parameters"][1] == {"type": "httpPassword", "value": "********"}
    assert "s3cret" not in str(checks)
    assert [a["name"] for a in alert_info.alert_info(api)["alerts"]] == ["Mail"]
    api.alerts = []
    assert alert_info.alert_info(api)["alerts"] == []
