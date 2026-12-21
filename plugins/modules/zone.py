#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: zone
short_description: Manage GSLB.me DNS zones
version_added: "1.0.0"
description:
  - Create, update or delete authoritative DNS zones on GSLB.me through the REST API 3.0.
  - Idempotent, only calls the API to modify a zone when something differs.
  - Creating, modifying and deleting a zone is effective immediately, no commit is needed.
  - Modifying a zone also publishes any record changes of that zone that were waiting for a commit.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  zone:
    description: Zone (domain) name, for example V(example.com).
    type: str
    required: true
    aliases: [zonename]
  state:
    description:
      - V(present) creates the zone or updates it to match the options given.
      - V(absent) deletes the zone and all its records.
    type: str
    choices: [present, absent]
    default: present
  enabled:
    description:
      - Whether the zone is active.
      - Defaults to V(true) on creation. On an existing zone, omitted options are left unchanged.
    type: bool
    aliases: [active]
  vanity_dns:
    description:
      - Enable vanity name servers. Defaults to V(false) on creation.
    type: bool
    aliases: [vanitydns]
  contact_email:
    description:
      - Zone postmaster e-mail address. Defaults to V(postmaster@<zone>) on creation.
    type: str
    aliases: [contactemail]
  ttl:
    description:
      - Default TTL of the zone in seconds, between 5 and 86400. Defaults to V(3600) on creation.
    type: int
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Ensure a zone exists
  gslbme.dns.zone:
    username: "{{ gslbme_username }}"
    password: "{{ gslbme_password }}"
    zone: example.com
    contact_email: hostmaster@example.com
    ttl: 7200

- name: Disable a zone
  gslbme.dns.zone:
    zone: example.com
    enabled: false

- name: Delete a zone
  gslbme.dns.zone:
    zone: old.example.com
    state: absent
"""

RETURN = r"""
zone:
  description: The zone configuration as desired after the module ran.
  returned: success
  type: dict
  sample: {name: example.com, active: true, ttl: 7200, contact_email: hostmaster@example.com, vanity_dns: false}
needs_commit:
  description:
    - Whether the zone has record changes that still have to be committed.
    - Always V(false) after a change, because the API publishes the zone when it is modified.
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
    DEFAULT_ZONE_TTL,
    GslbmeClient,
    GslbmeError,
    api_bool,
    gslbme_argument_spec,
    to_int,
    validate_zone_name,
)


def _desired_from_existing(zone, existing, params):
    """Merge user options over the existing zone (unset options keep their value)."""
    current = {
        "active": api_bool(existing.get("active", True)),
        "ttl": to_int(existing.get("ttl"), DEFAULT_ZONE_TTL),
        "contact_email": to_text(existing.get("postmaster") or existing.get("contactemail") or ""),
        "vanity_dns": api_bool(existing["vanitydns"]) if "vanitydns" in existing else None,
    }
    desired = dict(current)
    if params.get("enabled") is not None:
        desired["active"] = params["enabled"]
    if params.get("ttl") is not None:
        desired["ttl"] = params["ttl"]
    if params.get("contact_email") is not None:
        desired["contact_email"] = params["contact_email"]
    if params.get("vanity_dns") is not None:
        desired["vanity_dns"] = params["vanity_dns"]
    return current, desired


def _same(current, desired):
    for key, want in desired.items():
        have = current.get(key)
        if have is None:
            # Value not reported by the API: only treat as drift if the user set it.
            continue
        if key == "contact_email":
            if to_text(have).lower() != to_text(want).lower():
                return False
        elif have != want:
            return False
    return True


def _payload(desired):
    payload = {
        "contactemail": desired["contact_email"],
        "active": desired["active"],
        "ttl": desired["ttl"],
    }
    if desired.get("vanity_dns") is not None:
        payload["vanitydns"] = desired["vanity_dns"]
    return payload


def _public(zone, desired):
    out = {"name": zone}
    out.update(desired)
    return out


def ensure_zone(client, params, check_mode):
    zone = validate_zone_name(params["zone"])
    existing = client.get_zone(zone)

    if params["state"] == "absent":
        if existing is None:
            return {"changed": False, "zone": {"name": zone}, "needs_commit": False, "diff": {"before": "", "after": ""}}
        if not check_mode:
            client.delete_zone(zone)
        return {
            "changed": True,
            "zone": {"name": zone},
            "needs_commit": False,
            "diff": {"before": "zone %s\n" % zone, "after": ""},
        }

    if existing is None:
        desired = {
            "active": True if params.get("enabled") is None else params["enabled"],
            "ttl": DEFAULT_ZONE_TTL if params.get("ttl") is None else params["ttl"],
            "contact_email": params.get("contact_email") or "postmaster@" + zone,
            "vanity_dns": False if params.get("vanity_dns") is None else params["vanity_dns"],
        }
        if not check_mode:
            payload = _payload(desired)
            payload["name"] = zone
            client.create_zone(payload)
        return {
            "changed": True,
            "zone": _public(zone, desired),
            "needs_commit": False,
            "diff": {"before": "", "after": _render(zone, desired)},
        }

    current, desired = _desired_from_existing(zone, existing, params)
    needs_commit = api_bool(existing.get("needscommit", False))
    if _same(current, desired):
        return {
            "changed": False,
            "zone": _public(zone, desired),
            "needs_commit": needs_commit,
            "diff": {"before": _render(zone, current), "after": _render(zone, desired)},
        }
    if not check_mode:
        client.update_zone(zone, _payload(desired))
    return {
        "changed": True,
        "zone": _public(zone, desired),
        "needs_commit": False,  # the API commits the zone when it is modified
        "diff": {"before": _render(zone, current), "after": _render(zone, desired)},
    }


def _render(zone, values):
    lines = ["zone %s" % zone]
    for key in sorted(values):
        lines.append("  %s: %s" % (key, values[key]))
    return "\n".join(lines) + "\n"


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        zone=dict(type="str", required=True, aliases=["zonename"]),
        state=dict(type="str", default="present", choices=["present", "absent"]),
        enabled=dict(type="bool", aliases=["active"]),
        vanity_dns=dict(type="bool", aliases=["vanitydns"]),
        contact_email=dict(type="str", aliases=["contactemail"]),
        ttl=dict(type="int"),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = ensure_zone(GslbmeClient(module.params), module.params, module.check_mode)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
