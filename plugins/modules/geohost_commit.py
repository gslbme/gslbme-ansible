#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: geohost_commit
short_description: Commit pending changes of a GSLB.me geohost
version_added: "3.1.0"
description:
  - GSLB.me only publishes changes of a geohost and its targets after the geohost is committed.
  - The module commits only when there is something pending, so it is safe to run on every play.
  - Committing the zone does not commit its geohosts.
extends_documentation_fragment:
  - gslbme.dns.gslbme
options:
  geohost:
    description: Fully qualified geohost name, for example V(app.example.com).
    type: str
    required: true
    aliases: [geohostname]
  force:
    description: Commit even if the geohost does not report pending changes.
    type: bool
    default: false
author:
  - GSLB.me contributors (@gslbme)
"""

EXAMPLES = r"""
- name: Publish pending changes of a geohost and its targets
  gslbme.dns.geohost_commit:
    geohost: app.example.com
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
    exit_with_result,
    gslbme_argument_spec,
    validate_geohost_name,
)


def commit_geohost(client, params, check_mode):
    fqdn = validate_geohost_name(params["geohost"])
    geohost = client.get_geohost(fqdn)
    if geohost is None and check_mode:
        warning = "Geohost %s does not exist. Check mode assumes that an earlier task creates it." % fqdn
        return {"changed": True, "committed": True, "warnings": [warning]}
    if geohost is None:
        raise GslbmeError("Geohost %s does not exist." % fqdn, status=404)
    if not (geohost["needs_commit"] or params.get("force")):
        return {"changed": False, "committed": False}
    if not check_mode:
        client.commit_geohost(fqdn)
    return {"changed": True, "committed": True}


def main():
    argument_spec = gslbme_argument_spec()
    argument_spec.update(
        geohost=dict(type="str", required=True, aliases=["geohostname"]),
        force=dict(type="bool", default=False),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        result = commit_geohost(GslbmeClient(module.params), module.params, module.check_mode)
    except GslbmeError as exc:
        module.fail_json(msg=to_text(exc), status=exc.status)
    exit_with_result(module, result)


if __name__ == "__main__":
    main()
