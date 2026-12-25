#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: zone_commit
short_description: Commit pending changes of a GSLB.me zone
version_added: "1.0.0"
description:
  - GSLB.me only publishes record changes after the zone is committed.
  - The module checks the zone's C(needscommit) flag and commits only when there is something pending, so it is safe to run on every play.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  zone:
    description: Zone (domain) name.
    type: str
    required: true
    aliases: [zonename]
  force:
    description: Commit even if the zone does not report pending changes.
    type: bool
    default: false
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Publish pending changes
  gslbme.dns.zone_commit:
    zone: example.com

- name: Use as a handler
  gslbme.dns.zone_commit:
    zone: example.com
  listen: commit gslb.me zone
"""

RETURN = r"""
committed:
  description: Whether a commit was (or, in check mode, would be) performed.
  returned: success
  type: bool
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.text.converters import to_text
from ansible_collections.gslbme.dns.plugins.module_utils.gslbme import (
    GslbmeClient,
    GslbmeError,
    api_bool,
    exit_with_result,
    gslbme_argument_spec,
    validate_zone_name,
)


def commit_zone(client, params, check_mode):
    zone = validate_zone_name(params["zone"])
    existing = client.get_zone(zone)
    if existing is None and check_mode:
        warning = "Zone %s does not exist. Check mode assumes that an earlier task creates it." % zone
        return {"changed": True, "committed": True, "warnings": [warning]}
    if existing is None:
        raise GslbmeError("Zone %s does not exist." % zone, status=404)
    pending = api_bool(existing.get("needscommit", False))
    if not (pending or params.get("force")):
        return {"changed": False, "committed": False}
    if not check_mode:
        client.commit_zone(zone)
    return {"changed": True, "committed": True}


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        zone=dict(type="str", required=True, aliases=["zonename"]),
        force=dict(type="bool", default=False),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = commit_zone(GslbmeClient(module.params), module.params, module.check_mode)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
