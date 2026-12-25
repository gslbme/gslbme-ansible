#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: record
short_description: Manage DNS records in a GSLB.me zone
version_added: "1.0.0"
description:
  - Add, update or remove a resource record in a GSLB.me zone.
  - >-
    A record is identified by its B(name), B(type) and B(value), so several values for one name
    (round-robin A records, multiple MX or TXT) can coexist. Use O(exclusive) to make a value the
    only one of its name and type.
  - Idempotent, nothing is sent to the API when the zone already matches.
  - Record changes become active after the zone is committed, see M(gslbme.dns.zone_commit) or O(commit).
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  zone:
    description: Zone (domain) the record belongs to.
    type: str
    required: true
    aliases: [zonename]
  name:
    description: Record name relative to the zone. Use V(@) for the zone apex.
    type: str
    required: true
  type:
    description:
      - Record type, for example V(A), V(AAAA), V(CNAME), V(MX), V(NS), V(TXT), V(SRV), V(CAA), V(SSHFP).
      - Case-insensitive.
    type: str
    required: true
  value:
    description:
      - Record data, for example V(192.0.2.10) or V(10 mail.example.com.) for MX.
      - Required when O(state=present). When O(state=absent) and omitted, every record with this name and type is removed.
      - Comparison ignores case and the trailing dot for host names, and the surrounding quotes of TXT values.
    type: str
  ttl:
    description:
      - TTL in seconds, between 30 and 86400. Defaults to V(3600) when a record is created.
      - If omitted, the TTL of an existing record is left unchanged.
    type: int
  state:
    description:
      - V(present) ensures the record exists with the given value (and TTL).
      - V(absent) ensures it does not.
    type: str
    choices: [present, absent]
    default: present
  exclusive:
    description:
      - With O(state=present), delete all other records that share this name and type, so the given value is the only one.
    type: bool
    default: false
  commit:
    description:
      - Commit the zone after a change. Convenient for a single record. When managing many records, use M(gslbme.dns.zone_commit) once at the end instead.
    type: bool
    default: false
notes:
  - Read-only records (managed by GSLB.me itself) cannot be changed or deleted, the module fails if asked to.
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Add an A record
  gslbme.dns.record:
    zone: example.com
    name: www
    type: A
    value: 192.0.2.10
    ttl: 600

- name: Round-robin, two values for one name
  gslbme.dns.record:
    zone: example.com
    name: api
    type: A
    value: "{{ item }}"
  loop: [192.0.2.20, 192.0.2.21]

- name: Point a name at one address only, removing any others
  gslbme.dns.record:
    zone: example.com
    name: app
    type: A
    value: 192.0.2.30
    exclusive: true

- name: Remove every TXT record named _old
  gslbme.dns.record:
    zone: example.com
    name: _old
    type: TXT
    state: absent

- name: Change a record and publish it
  gslbme.dns.record:
    zone: example.com
    name: mail
    type: A
    value: 192.0.2.40
    commit: true
"""

RETURN = r"""
created:
  description: Records sent to the API for creation.
  returned: success
  type: list
  elements: dict
updated:
  description: Records whose TTL was updated.
  returned: success
  type: list
  elements: dict
deleted:
  description: Records that were removed.
  returned: success
  type: list
  elements: dict
needs_commit:
  description: Whether the change still has to be committed.
  returned: success
  type: bool
committed:
  description: Whether the zone was committed by this task.
  returned: success
  type: bool
diff:
  description: Records of this name and type before and after, shown with C(--diff).
  returned: success
  type: dict
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    DEFAULT_RECORD_TTL,
    GslbmeClient,
    GslbmeError,
    exit_with_result,
    format_record,
    gslbme_argument_spec,
    normalize_record_name,
    normalize_value,
    validate_zone_name,
)


def _readonly_guard(record, action):
    if record["readonly"]:
        raise GslbmeError("Record %s is read-only and cannot be %s." % (format_record(record), action))


def plan_changes(rrset, desired, state, exclusive):
    """Decide what to create/update/delete. Pure function, no I/O.

    ``rrset`` are the existing records sharing the desired name and type.
    """
    create, update, delete = [], [], []

    if state == "absent":
        if desired["value"] is None:
            delete = list(rrset)
        else:
            want = normalize_value(desired["type"], desired["value"])
            delete = [r for r in rrset if normalize_value(r["type"], r["value"]) == want]
        for rec in delete:
            _readonly_guard(rec, "deleted")
        return create, update, delete

    want = normalize_value(desired["type"], desired["value"])
    matches = [r for r in rrset if normalize_value(r["type"], r["value"]) == want]
    if matches:
        rec = matches[0]
        if desired["ttl"] is not None and rec["ttl"] != desired["ttl"]:
            _readonly_guard(rec, "updated")
            update.append(dict(rec, ttl=desired["ttl"]))
    else:
        create.append(
            {
                "name": desired["name"],
                "type": desired["type"],
                "value": desired["value"],
                "ttl": desired["ttl"] if desired["ttl"] is not None else DEFAULT_RECORD_TTL,
            }
        )
    if exclusive:
        delete = [r for r in rrset if r not in matches]
        for rec in delete:
            _readonly_guard(rec, "deleted")
    return create, update, delete


def _after_lines(rrset, create, update, delete):
    gone = set(r["id"] for r in delete)
    changed = dict((r["id"], r) for r in update)
    lines = [format_record(changed.get(r["id"], r)) for r in rrset if r["id"] not in gone]
    lines.extend(format_record(r) for r in create)
    return sorted(lines)


def ensure_record(client, params, check_mode):
    zone = validate_zone_name(params["zone"])
    state = params["state"]
    desired = {
        "name": to_text(params["name"]).strip() or "@",
        "type": to_text(params["type"]).strip().upper(),
        "value": params.get("value"),
        "ttl": params.get("ttl"),
    }
    if state == "present" and desired["value"] is None:
        raise GslbmeError("value is required when state=present.")

    name_key = normalize_record_name(desired["name"])
    warnings = []
    existing = client.list_records(zone)
    if existing is None:
        if not check_mode:
            raise GslbmeError("Zone %s does not exist." % zone, status=404)
        warnings.append("Zone %s does not exist. Check mode assumes that an earlier task creates it." % zone)
        existing = []
    rrset = [r for r in existing if normalize_record_name(r["name"]) == name_key and r["type"] == desired["type"]]

    create, update, delete = plan_changes(rrset, desired, state, params.get("exclusive", False))
    changed = bool(create or update or delete)

    if changed and not check_mode:
        if create:
            client.create_records(zone, create)
        if update:
            client.update_records(
                zone,
                [{"id": r["id"], "name": r["name"], "type": r["type"], "value": r["value"], "ttl": r["ttl"], "readonly": False} for r in update],
            )
        if delete:
            client.delete_records(zone, [{"id": r["id"]} for r in delete])

    committed = False
    if changed and params.get("commit") and not check_mode:
        client.commit_zone(zone)
        committed = True

    before = sorted(format_record(r) for r in rrset)
    after = _after_lines(rrset, create, update, delete)
    return {
        "changed": changed,
        "created": create,
        "updated": update,
        "deleted": delete,
        "needs_commit": changed and not committed,
        "committed": committed,
        "warnings": warnings,
        "diff": {
            "before": "\n".join(before) + "\n" if before else "",
            "after": "\n".join(after) + "\n" if after else "",
        },
    }


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        zone=dict(type="str", required=True, aliases=["zonename"]),
        name=dict(type="str", required=True),
        type=dict(type="str", required=True),
        value=dict(type="str"),
        ttl=dict(type="int"),
        state=dict(type="str", default="present", choices=["present", "absent"]),
        exclusive=dict(type="bool", default=False),
        commit=dict(type="bool", default=False),
    )
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_if=[("state", "present", ["value"])],
        supports_check_mode=True,
    )
    try:
        result = ensure_record(GslbmeClient(module.params), module.params, module.check_mode)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
