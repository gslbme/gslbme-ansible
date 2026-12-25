#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: geohost_target
short_description: Manage the targets of a GSLB.me geohost
version_added: "3.1.0"
description:
  - Add, update or remove a target of a geohost, and choose the health checks that decide whether it is available.
  - A target is identified by its O(address).
  - Idempotent. On an existing target, omitted options are left unchanged.
  - Every change needs a commit of the geohost, see M(gslbme.dns.geohost_commit) or O(commit).
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  geohost:
    description: Fully qualified geohost name, for example V(app.example.com).
    type: str
    required: true
    aliases: [geohostname]
  address:
    description: IPv4 address or host name of the target. The API does not accept IPv6 addresses.
    type: str
    required: true
  state:
    description:
      - V(present) adds the target or updates it to match the options given.
      - V(absent) removes the target, also from the georouting rules that use it.
    type: str
    choices: [present, absent]
    default: present
  alias:
    description: Optional alias of the target, an IP address or a host name.
    type: str
  enabled:
    description: Whether the target is active. Defaults to V(true) on creation.
    type: bool
    aliases: [active]
  checks:
    description:
      - Names or ids of the health checks to run on the target.
      - The list replaces the current one. Use an empty list to remove all checks.
      - GSLB.me considers a target without health checks down.
      - The API cannot create health checks. Create them in the GSLB.me web interface and list them with M(gslbme.dns.check_info).
    type: list
    elements: str
  required_checks:
    description:
      - How many of the O(checks) must succeed for the target to be available, between 1 and 9999.
      - It cannot be higher than the number of checks, because the target would always be down.
      - Defaults to all the checks on creation. If omitted when O(checks) gets shorter, it is lowered as needed.
    type: int
    aliases: [requiredchecks]
  schedule:
    description:
      - Seconds between two runs of the checks, between 5 and 86400. Defaults to V(60) on creation.
      - A target changes status after three consecutive runs with the same outcome.
    type: int
  priority:
    description: Priority between 1 and 9999 for the C(priority) algorithm. The lowest number is preferred. Defaults to V(1) on creation.
    type: int
  weight:
    description: Weight between 1 and 99 for the C(weighted) algorithm. Higher weights are returned more often. Defaults to V(1) on creation.
    type: int
  commit:
    description:
      - Commit the geohost after a change. When changing several targets, use M(gslbme.dns.geohost_commit) once at the end instead.
    type: bool
    default: false
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Primary datacenter
  gslbme.dns.geohost_target:
    geohost: app.example.com
    address: 192.0.2.10
    priority: 1
    schedule: 30
    checks:
      - TCP/443

- name: Standby datacenter
  gslbme.dns.geohost_target:
    geohost: app.example.com
    address: 198.51.100.10
    priority: 2
    schedule: 30
    checks:
      - TCP/443

- name: Require one of two checks
  gslbme.dns.geohost_target:
    geohost: api.example.com
    address: 192.0.2.20
    checks: [TCP/80, TCP/443]
    required_checks: 1

- name: Take a target out for maintenance and publish the change
  gslbme.dns.geohost_target:
    geohost: app.example.com
    address: 192.0.2.10
    enabled: false
    commit: true

- name: Remove a target
  gslbme.dns.geohost_target:
    geohost: app.example.com
    address: 203.0.113.10
    state: absent
"""

RETURN = r"""
target:
  description: The target configuration as desired after the module ran.
  returned: success
  type: dict
  sample:
    address: 192.0.2.10
    alias: ""
    enabled: true
    priority: 1
    weight: 1
    schedule: 30
    required_checks: 1
    checks:
      - id: "80"
        name: TCP/443
needs_commit:
  description: Whether the geohost has changes that still have to be committed.
  returned: success
  type: bool
committed:
  description: Whether the geohost was committed by this task.
  returned: success
  type: bool
diff:
  description: Before/after state, shown with C(--diff).
  returned: success
  type: dict
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    check_ranges,
    differences,
    exit_with_result,
    gslbme_argument_spec,
    render,
    resolve_references,
    sort_references,
    validate_geohost_name,
    verify_saved,
)


DEFAULTS = {
    "alias": "",
    "enabled": True,
    "checks": [],
    "required_checks": 1,
    "schedule": 60,
    "priority": 1,
    "weight": 1,
}
RANGES = {"required_checks": (1, 9999), "schedule": (5, 86400), "priority": (1, 9999), "weight": (1, 99)}


def _payload(desired):
    # The API requires every field, on updates too.
    return {
        "alias": desired["alias"],
        "active": desired["enabled"],
        "checks": [{"id": c["id"]} for c in desired["checks"]],
        "requiredchecks": desired["required_checks"],
        "schedule": desired["schedule"],
        "priority": desired["priority"],
        "weight": desired["weight"],
    }


def _settings(target):
    settings = dict((key, target[key]) for key in DEFAULTS)
    settings["checks"] = sort_references(settings["checks"])
    return settings


def _desired(client, current, params):
    desired = dict(DEFAULTS if current is None else current)
    for key in DEFAULTS:
        if key != "checks" and params.get(key) is not None:
            desired[key] = params[key]
    if params.get("checks") is not None:
        # Without checks there is nothing to look up.
        desired["checks"] = resolve_references(params["checks"], client.list_checks(), "health check") if params["checks"] else []

    available = max(1, len(desired["checks"]))
    if params.get("required_checks") is None:
        if current is None:
            desired["required_checks"] = available
        elif params.get("checks") is not None:
            desired["required_checks"] = min(desired["required_checks"], available)
    elif desired["required_checks"] > available:
        raise GslbmeError(
            "required_checks is %d but the target has %d health check(s), so it would always be down."
            % (desired["required_checks"], len(desired["checks"]))
        )
    return desired


def ensure_target(client, params, check_mode):
    fqdn = validate_geohost_name(params["geohost"])
    address = to_text(params["address"]).strip().rstrip(".")
    if not address or ":" in address:
        raise GslbmeError("Invalid address: %r. The API accepts IPv4 addresses and host names." % str(address))
    title = "target %s of geohost %s" % (address, fqdn)
    check_ranges(params, RANGES)

    warnings = []
    current = None
    geohost = client.get_geohost(fqdn)
    if geohost is not None:
        for listed in geohost["targets"]:
            if listed["address"].lower() == address.lower():
                address = listed["address"]
                # The geohost shows added up weights, the target its own.
                target = client.get_target(fqdn, address)
                if target is None:
                    raise GslbmeError("The API lists %s but failed to read it. Try again later." % title)
                current = _settings(target)
                break
    elif params["state"] == "present":
        if not check_mode:
            raise GslbmeError("Geohost %s does not exist. Create it with the geohost module." % fqdn, status=404)
        warnings.append("Geohost %s does not exist. Check mode assumes that an earlier task creates it." % fqdn)

    pending = geohost is not None and geohost["needs_commit"]
    before = "" if current is None else render(title, current)
    result = {"target": {"address": address}, "committed": False, "warnings": warnings}

    if params["state"] == "absent":
        changed, after = current is not None, ""
        if changed and not check_mode:
            client.delete_target(fqdn, address)
    else:
        desired = _desired(client, current, params)
        changed, after = current is None or bool(differences(current, desired)), render(title, desired)
        result["target"].update(desired)
        if not desired["checks"]:
            warnings.append("The %s has no health checks, so GSLB.me considers it down." % title)
        if changed and not check_mode:
            if current is None:
                client.create_target(fqdn, dict(_payload(desired), address=address))
            else:
                client.update_target(fqdn, address, _payload(desired))
            saved = client.get_target(fqdn, address)
            verify_saved(title, None if saved is None else _settings(saved), desired)

    if changed and params.get("commit") and not check_mode:
        client.commit_geohost(fqdn)
        result["committed"] = True
    result.update(
        changed=changed,
        needs_commit=not result["committed"] and (changed or pending),
        diff={"before": before, "after": after},
    )
    return result


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        geohost=dict(type="str", required=True, aliases=["geohostname"]),
        address=dict(type="str", required=True),
        state=dict(type="str", default="present", choices=["present", "absent"]),
        alias=dict(type="str"),
        enabled=dict(type="bool", aliases=["active"]),
        checks=dict(type="list", elements="str"),
        required_checks=dict(type="int", aliases=["requiredchecks"]),
        schedule=dict(type="int"),
        priority=dict(type="int"),
        weight=dict(type="int"),
        commit=dict(type="bool", default=False),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = ensure_target(GslbmeClient(module.params), module.params, module.check_mode)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
