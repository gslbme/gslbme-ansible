# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import absolute_import, division, print_function

__metaclass__ = type


class ModuleDocFragment(object):
    DOCUMENTATION = r"""
options:
  username:
    description:
      - GSLB.me account name (the e-mail address used to register).
      - If omitted, the E(GSLBME_USERNAME) environment variable is used.
    type: str
    required: true
    aliases: [gslbme_username]
  password:
    description:
      - GSLB.me B(API) password. It may differ from the web GUI password.
      - If omitted, the E(GSLBME_PASSWORD) environment variable is used.
      - Store it in Ansible Vault, never in plain text.
    type: str
    required: true
    aliases: [gslbme_password]
  api_url:
    description:
      - Base URL of the GSLB.me REST API. Must be C(https://).
      - If omitted, the E(GSLBME_API_URL) environment variable is used, then the public API.
    type: str
    default: https://api.gslb.me/3.0
  validate_certs:
    description:
      - Verify the TLS certificate of the API endpoint.
      - Credentials are sent in an HTTP Basic header, so disabling verification
        lets anyone able to intercept the connection steal them. Leave enabled
        and use O(ca_path) for private CAs.
    type: bool
    default: true
  ca_path:
    description:
      - Path to a PEM CA bundle used to verify the API certificate, for TLS-inspecting proxies or private CAs.
    type: path
  timeout:
    description:
      - Per-request timeout in seconds.
    type: int
    default: 30
notes:
  - Supports C(check_mode) and C(diff).
  - Connection options can be set once for a play with C(module_defaults) and the C(group/gslbme.dns.gslbme) action group.
  - Changes to records only become active after the zone is committed, see M(gslbme.dns.zone_commit).
  - Changes to geohosts and targets only become active after the geohost is committed, see M(gslbme.dns.geohost_commit).
"""
