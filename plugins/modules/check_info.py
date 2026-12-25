#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: check_info
short_description: List the health checks of a GSLB.me account
version_added: "3.1.0"
description:
  - Returns the health checks that can be used in the O(gslbme.dns.geohost_target#module:checks) option of M(gslbme.dns.geohost_target).
  - The API cannot create or modify health checks. Use the GSLB.me web interface.
extends_documentation_fragment:
  - gslbme.dns.gslbme
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: List the health checks
  gslbme.dns.check_info:
  register: result

- name: Show their names
  ansible.builtin.debug:
    msg: "{{ result.checks | map(attribute='name') }}"
"""

RETURN = r"""
checks:
  description:
    - One entry per health check. Passwords, keys and tokens in C(parameters) are replaced by asterisks.
  returned: success
  type: list
  elements: dict
  sample:
    - id: "80"
      name: TCP/443
      type: check.tcp
      enabled: true
      timeout: 5
      reverse: false
      parameters:
        - type: check.tcp.port
          value: "443"
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    exit_with_result,
    gslbme_argument_spec,
)


def check_info(client):
    return {"changed": False, "checks": client.list_checks()}


def main():
    module = AnsibleModule(argument_spec=gslbme_argument_spec(), supports_check_mode=True)
    try:
        result = check_info(GslbmeClient(module.params))
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
