#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: geohost
short_description: Manage GSLB.me geohosts
version_added: "3.1.0"
description:
  - Create, update or delete a geohost, a DNS name that answers with the healthy targets chosen by a balancing algorithm.
  - Add the addresses it answers with using M(gslbme.dns.geohost_target).
  - Idempotent. On an existing geohost, omitted options are left unchanged.
  - Creating or modifying a geohost needs a commit, see M(gslbme.dns.geohost_commit) or O(commit). Deleting it is effective immediately.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  zone:
    description: Zone (domain) the geohost belongs to. It must exist.
    type: str
    required: true
    aliases: [zonename]
  name:
    description:
      - Geohost name relative to the zone, for example V(app) for C(app.example.com).
      - The zone apex (V(@)) and wildcards are not supported.
      - A name is either a geohost or has DNS records, it cannot be both.
    type: str
    required: true
  state:
    description:
      - V(present) creates the geohost or updates it to match the options given.
      - V(absent) deletes the geohost, all its targets and its statistics.
    type: str
    choices: [present, absent]
    default: present
  enabled:
    description: Whether the geohost is active. Defaults to V(true) on creation.
    type: bool
    aliases: [active]
  algorithm:
    description:
      - How the answers are chosen among the healthy targets. Defaults to V(roundrobin) on creation.
      - V(any) picks healthy targets at random.
      - V(priority) prefers the target with the lowest priority number (active-standby).
      - V(proximity) answers with the target closest to the client.
      - V(roundrobin) rotates the healthy targets.
      - V(weighted) returns targets with a higher weight more often.
      - V(georouting) follows the rules of the geohost, which can only be edited in the GSLB.me web interface.
    type: str
    choices: [any, georouting, priority, proximity, roundrobin, weighted]
    aliases: [lbalgorithm]
  ttl:
    description:
      - TTL of the answers in seconds, between 15 and 86400. Defaults to V(60) on creation.
      - Resolvers keep an answer for this long, so a low value makes a failover visible sooner.
    type: int
  replies:
    description: Number of addresses in each answer, between 1 and 16. Defaults to V(1) on creation.
    type: int
    aliases: [howmanyreplies]
  alerts:
    description:
      - Names or ids of the alerts to send when a target goes down or comes back.
      - The list replaces the current one. Use an empty list to remove all alerts.
      - The API cannot create alerts. Create them in the GSLB.me web interface and list them with M(gslbme.dns.alert_info).
    type: list
    elements: str
  cdn_offload:
    description: Whether to send part of the clients to a CDN. Defaults to V(false) on creation.
    type: bool
  cdn_cname:
    description: Host name of the CDN. Required when CDN offload is enabled.
    type: str
  cdn_minimum_targets:
    description: Minimum number of targets for the CDN offload. Defaults to V(1) on creation.
    type: int
  cdn_offload_percentage:
    description: Percentage of the CDN offload, between 1 and 100. Defaults to V(100) on creation.
    type: int
  commit:
    description:
      - Commit the geohost after a change.
      - When targets change too, use M(gslbme.dns.geohost_commit) once after them instead.
    type: bool
    default: false
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Active-standby geohost that sends an alert
  gslbme.dns.geohost:
    zone: example.com
    name: app
    algorithm: priority
    ttl: 30
    alerts:
      - HTML Mail to support

- name: Return two addresses in each answer
  gslbme.dns.geohost:
    zone: example.com
    name: api
    algorithm: roundrobin
    replies: 2

- name: Disable a geohost and publish the change
  gslbme.dns.geohost:
    zone: example.com
    name: api
    enabled: false
    commit: true

- name: Delete a geohost and its targets
  gslbme.dns.geohost:
    zone: example.com
    name: old
    state: absent
"""

RETURN = r"""
geohost:
  description: The geohost configuration as desired after the module ran.
  returned: success
  type: dict
  sample:
    name: app
    zone: example.com
    fqdn: app.example.com
    enabled: true
    algorithm: priority
    ttl: 30
    replies: 1
    alerts:
      - id: "34"
        name: HTML Mail to support
    cdn_offload: false
    cdn_cname: ""
    cdn_minimum_targets: 1
    cdn_offload_percentage: 100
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
    ALGORITHM_PREFIX,
    UNUSED_CDN_CNAME,
    GslbmeClient,
    GslbmeError,
    check_ranges,
    differences,
    exit_with_result,
    gslbme_argument_spec,
    normalize_record_name,
    render,
    resolve_references,
    sort_references,
    validate_geohost_name,
    validate_zone_name,
    verify_saved,
)


DEFAULTS = {
    "enabled": True,
    "algorithm": "roundrobin",
    "ttl": 60,
    "replies": 1,
    "alerts": [],
    "cdn_offload": False,
    "cdn_cname": "",
    "cdn_minimum_targets": 1,
    "cdn_offload_percentage": 100,
}
RANGES = {"ttl": (15, 86400), "replies": (1, 16), "cdn_offload_percentage": (1, 100)}


def _payload(desired):
    # The API requires every field, on updates too.
    return {
        "active": desired["enabled"],
        "alerts": [{"id": a["id"]} for a in desired["alerts"]],
        "cdn_cname": desired["cdn_cname"] or UNUSED_CDN_CNAME,
        "cdn_minimumtargets": desired["cdn_minimum_targets"],
        "cdn_offload": desired["cdn_offload"],
        "cdn_offloadpercentage": desired["cdn_offload_percentage"],
        "howmanyreplies": desired["replies"],
        "lbalgorithm": ALGORITHM_PREFIX + desired["algorithm"],
        "ttl": desired["ttl"],
    }


def _settings(geohost):
    settings = dict((key, geohost[key]) for key in DEFAULTS)
    settings["alerts"] = sort_references(settings["alerts"])
    return settings


def _desired(client, base, params):
    desired = dict(base)
    for key in DEFAULTS:
        if key != "alerts" and params.get(key) is not None:
            desired[key] = params[key]
    if params.get("alerts") is not None:
        # Without alerts there is nothing to look up.
        desired["alerts"] = resolve_references(params["alerts"], client.list_alerts(), "alert") if params["alerts"] else []
    if desired["cdn_offload"] and not desired["cdn_cname"]:
        raise GslbmeError("cdn_cname is required when cdn_offload is enabled.")
    return desired


def _check_missing(contents, fqdn, name, state):
    """The API reported that the geohost does not exist. Look for the reasons not to trust or create it."""
    if any(g["name"].lower() == name for g in contents["geohosts"]):
        # A database error while reading a geohost is also answered with "Geohost not found".
        raise GslbmeError("The API lists geohost %s in its zone but failed to read it. Try again later." % fqdn)
    if state == "present" and any(normalize_record_name(r["name"]) == name for r in contents["records"]):
        raise GslbmeError("%s already has DNS records. Remove them with the record module before creating the geohost." % fqdn)


def _create(client, zone, name, fqdn, desired):
    try:
        client.create_geohost(zone, dict(_payload(desired), name=name))
    except GslbmeError as exc:
        if exc.status == 403 and "already exists" in to_text(exc):
            raise GslbmeError(
                "%s Geohost %s is not in this account, so its name is either reserved by GSLB.me (for example www) "
                "or already used by a zone or a URL forward." % (to_text(exc) + ".", fqdn),
                status=exc.status,
                body=exc.body,
            )
        raise


def ensure_geohost(client, params, check_mode):
    zone = validate_zone_name(params["zone"])
    name = validate_geohost_name(params["name"])
    if "*" in name:
        raise GslbmeError("Invalid geohost name: %s. Wildcards are not supported." % name)
    fqdn = name + "." + zone
    title = "geohost " + fqdn
    check_ranges(params, RANGES)

    warnings = []
    existing = client.get_geohost(fqdn)
    if existing is None:
        contents = client.get_zone_contents(zone)
        if contents is not None:
            _check_missing(contents, fqdn, name, params["state"])
        elif params["state"] == "present":
            if not check_mode:
                raise GslbmeError("Zone %s does not exist." % zone, status=404)
            warnings.append("Zone %s does not exist. Check mode assumes that an earlier task creates it." % zone)

    identity = {"name": name, "zone": zone, "fqdn": fqdn}
    result = {"changed": False, "geohost": identity, "needs_commit": False, "committed": False, "warnings": warnings}
    before = "" if existing is None else render(title, _settings(existing))

    if params["state"] == "absent":
        if existing is not None:
            if not check_mode:
                client.delete_geohost(fqdn)
            result["changed"] = True
        result["diff"] = {"before": before, "after": ""}
        return result

    current = None if existing is None else _settings(existing)
    desired = _desired(client, DEFAULTS if current is None else current, params)
    changed = current is None or bool(differences(current, desired))
    if changed and not check_mode:
        if current is None:
            _create(client, zone, name, fqdn, desired)
        else:
            client.update_geohost(fqdn, _payload(desired))
        saved = client.get_geohost(fqdn)
        verify_saved(title, None if saved is None else _settings(saved), desired)
        if params.get("commit"):
            client.commit_geohost(fqdn)
            result["committed"] = True

    result.update(
        changed=changed,
        geohost=dict(desired, **identity),
        needs_commit=not result["committed"] and (changed or existing["needs_commit"]),
        diff={"before": before, "after": render(title, desired)},
    )
    return result


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        zone=dict(type="str", required=True, aliases=["zonename"]),
        name=dict(type="str", required=True),
        state=dict(type="str", default="present", choices=["present", "absent"]),
        enabled=dict(type="bool", aliases=["active"]),
        algorithm=dict(type="str", choices=["any", "georouting", "priority", "proximity", "roundrobin", "weighted"], aliases=["lbalgorithm"]),
        ttl=dict(type="int"),
        replies=dict(type="int", aliases=["howmanyreplies"]),
        alerts=dict(type="list", elements="str"),
        cdn_offload=dict(type="bool"),
        cdn_cname=dict(type="str"),
        cdn_minimum_targets=dict(type="int"),
        cdn_offload_percentage=dict(type="int"),
        commit=dict(type="bool", default=False),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = ensure_geohost(GslbmeClient(module.params), module.params, module.check_mode)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
