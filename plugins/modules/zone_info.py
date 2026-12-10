#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: zone_info
short_description: Read a GSLB.me zone and optionally its records
version_added: "1.0.0"
description:
  - Returns the configuration of a zone, whether it has uncommitted changes, and optionally all its records.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  zone:
    description: Zone (domain) name.
    type: str
    required: true
    aliases: [zonename]
  include_records:
    description: Also return the zone's records.
    type: bool
    default: false
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Check whether a zone has pending changes
  gslbme.dns.zone_info:
    zone: example.com
  register: info

- name: List records
  gslbme.dns.zone_info:
    zone: example.com
    include_records: true
  register: info
"""

RETURN = r"""
exists:
  description: Whether the zone exists.
  returned: always
  type: bool
zone:
  description: Raw zone configuration as returned by the API (empty if missing).
  returned: always
  type: dict
needs_commit:
  description: Whether the zone has uncommitted changes.
  returned: always
  type: bool
records:
  description: Records of the zone, each with C(id), C(name), C(type), C(value), C(ttl) and C(readonly).
  returned: when O(include_records=true) and the zone exists
  type: list
  elements: dict
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    api_bool,
    gslbme_argument_spec,
    validate_zone_name,
)


def zone_info(client, params):
    zone = validate_zone_name(params["zone"])
    existing = client.get_zone(zone)
    if existing is None:
        return {"changed": False, "exists": False, "zone": {}, "needs_commit": False}
    result = {
        "changed": False,
        "exists": True,
        "zone": existing,
        "needs_commit": api_bool(existing.get("needscommit", False)),
    }
    if params.get("include_records"):
        result["records"] = client.list_records(zone)
    return result


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        zone=dict(type="str", required=True, aliases=["zonename"]),
        include_records=dict(type="bool", default=False),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = zone_info(GslbmeClient(module.params), module.params)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
