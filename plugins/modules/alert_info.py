#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: alert_info
short_description: List the alerts of a GSLB.me account
version_added: "3.1.0"
description:
  - Returns the alerts that can be used in the O(gslbme.dns.geohost#module:alerts) option of M(gslbme.dns.geohost).
  - The API cannot create or modify alerts. Use the GSLB.me web interface.
extends_documentation_fragment:
  - gslbme.dns.gslbme
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: List the alerts
  gslbme.dns.alert_info:
  register: result

- name: Show their names
  ansible.builtin.debug:
    msg: "{{ result.alerts | map(attribute='name') }}"
"""

RETURN = r"""
alerts:
  description:
    - One entry per alert. Passwords, keys and tokens in C(parameters) are replaced by asterisks.
  returned: success
  type: list
  elements: dict
  sample:
    - id: "34"
      name: HTML Mail to support
      type: alert.email
      enabled: true
      parameters:
        - type: alert.email.address.to
          value: support@example.com
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    exit_with_result,
    gslbme_argument_spec,
)


def alert_info(client):
    return {"changed": False, "alerts": client.list_alerts()}


def main():
    module = AnsibleModule(argument_spec=gslbme_argument_spec(), supports_check_mode=True)
    try:
        result = alert_info(GslbmeClient(module.params))
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
