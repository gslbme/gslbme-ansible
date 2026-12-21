#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: geohost_stats_info
short_description: Read GSLB.me geohost statistics
version_added: "3.0.0"
description:
  - Returns requests and responses of one geohost, or of every geohost of the account, by target, country, ASN and ISP.
  - Geohosts with a DNS firewall policy also report the firewall matches.
  - Counters are cumulative. Compare two readings to compute a rate.
  - Requires the GSLB.me REST API 3.0.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  geohost:
    description:
      - Fully qualified geohost name, for example V(www.example.com).
      - If omitted, the statistics of all the geohosts of the account are returned.
    type: str
    aliases: [geohostname]
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Read the statistics of one geohost
  gslbme.dns.geohost_stats_info:
    geohost: www.example.com
  register: stats

- name: Show how the responses are spread over the targets
  ansible.builtin.debug:
    msg: "{{ item.address }}: {{ item.percentageResponses }}%"
  loop: "{{ stats.geohosts[0].byTarget }}"

- name: Read the statistics of all geohosts
  gslbme.dns.geohost_stats_info:
  register: stats
"""

RETURN = r"""
geohosts:
  description:
    - One entry per geohost, with the field names used by the API. Percentages are numbers between 0 and 100.
    - Empty if O(geohost) does not exist or belongs to another account.
  returned: success
  type: list
  elements: dict
  contains:
    geohostName:
      description: Fully qualified geohost name.
      type: str
      returned: always
    active:
      description: Whether the geohost is active.
      type: bool
      returned: always
    targets:
      description: Number of targets configured.
      type: int
      returned: always
    dnsFirewallActive:
      description: Whether a DNS firewall policy is bound to the geohost.
      type: bool
      returned: always
    totalRequests:
      description: DNS requests received.
      type: int
      returned: always
    totalResponses:
      description: DNS responses sent. A request can be answered with more than one target.
      type: int
      returned: always
    byTarget:
      description: Entries with C(address), C(alias), C(totalResponses) and C(percentageResponses).
      type: list
      elements: dict
      returned: always
    byCountry:
      description: Entries with C(countryCode), C(name), C(totalRequests) and C(percentageRequests).
      type: list
      elements: dict
      returned: always
    byASN:
      description: Entries with C(name), C(isp), C(totalRequests) and C(percentageRequests).
      type: list
      elements: dict
      returned: always
    byISP:
      description: Entries with C(name), C(totalRequests) and C(percentageRequests).
      type: list
      elements: dict
      returned: always
    byFwPolicy:
      description: DNS firewall list matches, entries with C(type), C(fwList), C(subnet) and C(matches).
      type: list
      elements: dict
      returned: always
    byFwReputation:
      description: DNS firewall reputation matches, entries with C(countryCode), C(countryName), C(reputation) and C(matches).
      type: list
      elements: dict
      returned: always
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    gslbme_argument_spec,
    validate_geohost_name,
)


def geohost_stats_info(client, params):
    geohost = params.get("geohost")
    if geohost is not None:
        geohost = validate_geohost_name(geohost)
    return {"changed": False, "geohosts": client.geohost_statistics(geohost)}


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(geohost=dict(type="str", aliases=["geohostname"]))
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = geohost_stats_info(GslbmeClient(module.params), module.params)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
