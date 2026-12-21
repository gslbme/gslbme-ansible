import pytest

from ansible_collections.gslbme.dns.plugins.modules import geohost_stats_info, record, zone, zone_commit, zone_info, zone_stats_info
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import GslbmeError
from fakes import FakeClient

Z = "example.com"
CONN = {"username": "u", "password": "p"}


def rec(id_, name, type_, value, ttl=600, readonly="false"):
    return {"id": id_, "name": name, "type": type_, "value": value, "ttl": ttl, "readonly": readonly}


def rparams(**kw):
    base = dict(CONN, zone=Z, name="www", type="a", value="192.0.2.1", ttl=None, state="present", exclusive=False, commit=False)
    base.update(kw)
    return base


def zparams(**kw):
    base = dict(CONN, zone=Z, state="present", enabled=None, vanity_dns=None, contact_email=None, ttl=None)
    base.update(kw)
    return base


# ----------------------------------------------------------------- record
def test_record_create_then_idempotent():
    c = FakeClient()
    r = record.ensure_record(c, rparams(ttl=60), False)
    assert r["changed"] and r["created"][0]["ttl"] == 60 and r["needs_commit"]
    c.calls.clear()
    r = record.ensure_record(c, rparams(ttl=60), False)
    assert not r["changed"] and c.calls == []


def test_record_default_ttl_and_unspecified_ttl_left_alone():
    c = FakeClient(records=[rec(1, "www", "A", "192.0.2.1", ttl=30)])
    assert not record.ensure_record(c, rparams(), False)["changed"]
    c = FakeClient()
    assert record.ensure_record(c, rparams(), False)["created"][0]["ttl"] == 3600


def test_record_ttl_update():
    c = FakeClient(records=[rec(1, "www", "A", "192.0.2.1", ttl=30)])
    r = record.ensure_record(c, rparams(ttl=300), False)
    assert r["changed"] and r["updated"][0]["ttl"] == 300
    assert c.records[0]["ttl"] == 300


def test_round_robin_values_coexist():
    c = FakeClient(records=[rec(1, "api", "A", "192.0.2.1")])
    r = record.ensure_record(c, rparams(name="api", value="192.0.2.2"), False)
    assert r["created"] and not r["deleted"]
    assert len(c.records) == 2


def test_exclusive_replaces_other_values():
    c = FakeClient(records=[rec(1, "app", "A", "192.0.2.1"), rec(2, "app", "A", "192.0.2.2")])
    r = record.ensure_record(c, rparams(name="app", value="192.0.2.3", exclusive=True), False)
    assert len(r["deleted"]) == 2 and [x["value"] for x in c.records] == ["192.0.2.3"]


def test_absent_by_value_and_by_rrset():
    c = FakeClient(records=[rec(1, "x", "TXT", "a"), rec(2, "x", "TXT", "b"), rec(3, "x", "A", "1.1.1.1")])
    record.ensure_record(c, rparams(name="x", type="TXT", value="a", state="absent"), False)
    assert sorted(r["id"] for r in c.records) == ["2", "3"]
    record.ensure_record(c, rparams(name="x", type="TXT", value=None, state="absent"), False)
    assert [r["id"] for r in c.records] == ["3"]
    assert not record.ensure_record(c, rparams(name="x", type="TXT", value=None, state="absent"), False)["changed"]


def test_cname_trailing_dot_and_case_are_idempotent():
    c = FakeClient(records=[rec(1, "w", "CNAME", "WWW.Google.com")])
    assert not record.ensure_record(c, rparams(name="w", type="CNAME", value="www.google.com."), False)["changed"]


def test_apex_name_matches_at_sign():
    c = FakeClient(records=[rec(1, "@", "MX", "10 mail")])
    assert not record.ensure_record(c, rparams(name="@", type="MX", value="10 mail."), False)["changed"]


def test_readonly_record_is_not_modified():
    c = FakeClient(records=[rec(1, "www", "A", "192.0.2.1", ttl=30, readonly="true")])
    with pytest.raises(GslbmeError, match="read-only"):
        record.ensure_record(c, rparams(ttl=60), False)
    with pytest.raises(GslbmeError, match="read-only"):
        record.ensure_record(c, rparams(state="absent"), False)


def test_check_mode_makes_no_writes():
    c = FakeClient(records=[rec(1, "www", "A", "192.0.2.9")])
    r = record.ensure_record(c, rparams(exclusive=True, commit=True), True)
    assert r["changed"] and c.calls == [] and not r["committed"]


def test_commit_flag_commits_once():
    c = FakeClient(zones={Z: {"name": Z, "needscommit": "true"}})
    r = record.ensure_record(c, rparams(commit=True), False)
    assert r["committed"] and not r["needs_commit"] and ("commit_zone", Z) in c.calls


def test_value_required_for_present():
    with pytest.raises(GslbmeError):
        record.ensure_record(FakeClient(), rparams(value=None), False)


def test_diff_lists_before_after():
    c = FakeClient(records=[rec(1, "www", "A", "192.0.2.1", ttl=30)])
    d = record.ensure_record(c, rparams(ttl=60), False)["diff"]
    assert "30 A 192.0.2.1" in d["before"] and "60 A 192.0.2.1" in d["after"]


# ------------------------------------------------------------------- zone
def test_zone_create_defaults():
    c = FakeClient()
    r = zone.ensure_zone(c, zparams(), False)
    payload = c.calls[0][1]
    assert r["changed"] and payload == {"name": Z, "contactemail": "postmaster@example.com", "active": True, "ttl": 3600, "vanitydns": False}


def test_zone_idempotent_and_partial_update_keeps_other_values():
    c = FakeClient()
    zone.ensure_zone(c, zparams(ttl=7200, contact_email="h@example.com"), False)
    c.calls.clear()
    assert not zone.ensure_zone(c, zparams(ttl=7200, contact_email="H@Example.com"), False)["changed"]
    assert c.calls == []
    r = zone.ensure_zone(c, zparams(enabled=False), False)
    assert r["changed"] and not r["needs_commit"]  # the API commits zone changes itself
    payload = c.calls[0][2]
    assert payload["ttl"] == 7200 and payload["contactemail"] == "h@example.com" and payload["active"] is False


def test_zone_absent():
    c = FakeClient(zones={Z: {"name": Z}})
    assert zone.ensure_zone(c, zparams(state="absent"), False)["changed"]
    assert not zone.ensure_zone(c, zparams(state="absent"), False)["changed"]


def test_zone_check_mode():
    c = FakeClient()
    assert zone.ensure_zone(c, zparams(), True)["changed"] and c.calls == []


# ----------------------------------------------------------- commit / info
def test_commit_only_when_pending():
    c = FakeClient(zones={Z: {"name": Z, "needscommit": "false"}})
    assert not zone_commit.commit_zone(c, dict(CONN, zone=Z, force=False), False)["changed"]
    assert zone_commit.commit_zone(c, dict(CONN, zone=Z, force=True), False)["changed"]
    c.zones[Z]["needscommit"] = "true"
    assert zone_commit.commit_zone(c, dict(CONN, zone=Z, force=False), True)["changed"]
    assert c.zones[Z]["needscommit"] == "true"  # check mode did not commit


def test_commit_missing_zone_fails():
    with pytest.raises(GslbmeError):
        zone_commit.commit_zone(FakeClient(), dict(CONN, zone=Z, force=False), False)


def test_zone_info():
    c = FakeClient(zones={Z: {"name": Z, "needscommit": "true"}}, records=[rec(1, "a", "A", "1.1.1.1")])
    r = zone_info.zone_info(c, dict(CONN, zone=Z, include_records=True))
    assert r["exists"] and r["needs_commit"] and r["records"][0]["value"] == "1.1.1.1"
    assert zone_info.zone_info(FakeClient(), dict(CONN, zone=Z, include_records=True))["exists"] is False


# ------------------------------------------------------------- statistics
class StatsClient(object):
    def zone_statistics(self, zone=None):
        return [{"zoneName": zone or "all"}]

    def geohost_statistics(self, geohost=None):
        return [{"geohostName": geohost or "all"}]


def test_stats_info_one_or_all():
    c = StatsClient()
    assert zone_stats_info.zone_stats_info(c, dict(CONN, zone="Example.com.")) == {"changed": False, "zones": [{"zoneName": Z}]}
    assert zone_stats_info.zone_stats_info(c, dict(CONN, zone=None))["zones"] == [{"zoneName": "all"}]
    assert geohost_stats_info.geohost_stats_info(c, dict(CONN, geohost="www." + Z))["geohosts"] == [{"geohostName": "www." + Z}]
    assert geohost_stats_info.geohost_stats_info(c, dict(CONN, geohost=None))["geohosts"] == [{"geohostName": "all"}]


def test_stats_info_rejects_invalid_names():
    # An empty name (for example an undefined variable) must not silently select everything.
    for bad in ("", "a/b"):
        with pytest.raises(GslbmeError, match="Invalid zone name"):
            zone_stats_info.zone_stats_info(StatsClient(), dict(CONN, zone=bad))
        with pytest.raises(GslbmeError, match="Invalid geohost name"):
            geohost_stats_info.geohost_stats_info(StatsClient(), dict(CONN, geohost=bad))
