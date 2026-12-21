#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: zone_stats_info
short_description: Read GSLB.me zone query statistics
version_added: "3.0.0"
description:
  - Returns the number of DNS queries answered for one zone, or for every zone of the account, by record name and type.
  - Counters are cumulative. Compare two readings to compute a rate.
  - Requires the GSLB.me REST API 3.0.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  zone:
    description:
      - Zone (domain) name.
      - If omitted, the statistics of all the zones of the account are returned.
    type: str
    aliases: [zonename]
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Read the statistics of one zone
  gslbme.dns.zone_stats_info:
    zone: example.com
  register: stats

- name: Read the statistics of all zones
  gslbme.dns.zone_stats_info:
  register: stats

- name: Show the queries of each zone
  ansible.builtin.debug:
    msg: "{{ item.zoneName }}: {{ item.totalRequests }}"
  loop: "{{ stats.zones }}"
"""

RETURN = r"""
zones:
  description:
    - One entry per zone, with the field names used by the API.
    - Empty if O(zone) does not exist or belongs to another account.
  returned: success
  type: list
  elements: dict
  contains:
    zoneName:
      description: Zone name.
      type: str
      returned: always
    active:
      description: Whether the zone is active.
      type: bool
      returned: always
    records:
      description: Number of records configured in the zone.
      type: int
      returned: always
    totalRequests:
      description: DNS queries answered for the zone.
      type: int
      returned: always
    rrsets:
      description:
        - One entry per record name that received queries, each with C(recordName), C(totalRequests) and C(recordTypes).
        - C(recordTypes) is a list of C(recordType) and C(totalRequests).
      type: list
      elements: dict
      returned: always
  sample:
    - zoneName: example.com
      active: true
      records: 4
      totalRequests: 7
      rrsets:
        - recordName: mail
          totalRequests: 7
          recordTypes:
            - recordType: MX
              totalRequests: 7
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    gslbme_argument_spec,
    validate_zone_name,
)


def zone_stats_info(client, params):
    zone = params.get("zone")
    if zone is not None:
        zone = validate_zone_name(zone)
    return {"changed": False, "zones": client.zone_statistics(zone)}


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(zone=dict(type="str", aliases=["zonename"]))
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = zone_stats_info(GslbmeClient(module.params), module.params)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
