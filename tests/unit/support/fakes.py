"""Test doubles: an in-memory GSLB.me API behind the GslbmeClient interface."""
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import normalize_record


class FakeClient(object):
    def __init__(self, zones=None, records=None):
        self.zones = dict(zones or {})
        self.records = [normalize_record(r) for r in (records or [])]
        self.calls = []
        self._next_id = 1000

    def get_zone(self, zone):
        return self.zones.get(zone)

    def create_zone(self, payload):
        self.calls.append(("create_zone", payload))
        self.zones[payload["name"]] = {
            "name": payload["name"], "active": str(payload["active"]).lower(),
            "ttl": str(payload["ttl"]), "postmaster": payload["contactemail"],
            "needscommit": "false",
        }

    def update_zone(self, zone, payload):
        self.calls.append(("update_zone", zone, payload))
        self.zones[zone].update(
            active=str(payload["active"]).lower(), ttl=str(payload["ttl"]),
            postmaster=payload["contactemail"], needscommit="true",
        )

    def delete_zone(self, zone):
        self.calls.append(("delete_zone", zone))
        del self.zones[zone]

    def commit_zone(self, zone):
        self.calls.append(("commit_zone", zone))
        self.zones[zone]["needscommit"] = "false"

    def list_records(self, zone):
        return [dict(r) for r in self.records]

    def create_records(self, zone, recs):
        self.calls.append(("create_records", recs))
        for r in recs:
            self._next_id += 1
            self.records.append(normalize_record(dict(r, id=self._next_id)))

    def update_records(self, zone, recs):
        self.calls.append(("update_records", recs))
        for r in recs:
            for cur in self.records:
                if cur["id"] == str(r["id"]):
                    cur["ttl"] = r["ttl"]

    def delete_records(self, zone, recs):
        self.calls.append(("delete_records", recs))
        ids = set(str(r["id"]) for r in recs)
        self.records = [r for r in self.records if r["id"] not in ids]

    def mutating_calls(self):
        return [c for c in self.calls]
