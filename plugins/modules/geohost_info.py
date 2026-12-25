#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: geohost_info
short_description: Read GSLB.me geohosts and their targets
version_added: "3.1.0"
description:
  - Returns the configuration of one geohost, or of all the geohosts of a zone, with targets, health checks and alerts.
  - It does not tell whether a target is up or down, because the API does not report it.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  geohost:
    description:
      - Fully qualified geohost name, for example V(app.example.com).
      - Either O(geohost) or O(zone) is required.
    type: str
    aliases: [geohostname]
  zone:
    description: Zone (domain) whose geohosts are returned.
    type: str
    aliases: [zonename]
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Read one geohost
  gslbme.dns.geohost_info:
    geohost: app.example.com
  register: info

- name: Read all the geohosts of a zone
  gslbme.dns.geohost_info:
    zone: example.com
  register: info

- name: Show the targets of each geohost
  ansible.builtin.debug:
    msg: "{{ item.fqdn }}: {{ item.targets | map(attribute='address') | join(', ') }}"
  loop: "{{ info.geohosts }}"
"""

RETURN = r"""
geohosts:
  description: One entry per geohost. Empty if the geohost or the zone does not exist.
  returned: success
  type: list
  elements: dict
  sample:
    - name: app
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
      needs_commit: false
      targets:
        - address: 192.0.2.10
          alias: ""
          enabled: true
          priority: 1
          weight: 1
          schedule: 30
          required_checks: 1
          checks:
            - id: "80"
              name: TCP/443
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    exit_with_result,
    gslbme_argument_spec,
    validate_geohost_name,
    validate_zone_name,
)


def geohost_info(client, params):
    if params.get("geohost") is not None:
        geohost = client.get_geohost(validate_geohost_name(params["geohost"]))
        geohosts = [] if geohost is None else [geohost]
    else:
        contents = client.get_zone_contents(validate_zone_name(params["zone"]))
        geohosts = [] if contents is None else contents["geohosts"]
    for geohost in geohosts:
        if geohost["algorithm"] == "weighted":
            # The geohost shows added up weights, each target its own.
            geohost["targets"] = [client.get_target(geohost["fqdn"], t["address"]) or t for t in geohost["targets"]]
    return {"changed": False, "geohosts": geohosts}


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        geohost=dict(type="str", aliases=["geohostname"]),
        zone=dict(type="str", aliases=["zonename"]),
    )
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[("geohost", "zone")],
        mutually_exclusive=[("geohost", "zone")],
        supports_check_mode=True,
    )
    try:
        result = geohost_info(GslbmeClient(module.params), module.params)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
