# -*- coding: utf-8 -*-
# Copyright (c) GSLB.me contributors
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared client and helpers for the ``gslbme.dns`` collection.

Security model
--------------
* TLS certificate validation is **on by default** and every request is HTTPS only.
* Credentials are sent in an HTTP Basic header, exactly as the GSLB.me API
  requires, and are never written to results, error messages or logs
  (``no_log`` is set on the password option).
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json
import re
import socket
import ssl
import time

from ansible.module_utils.basic import env_fallback
from ansible.module_utils.common.text.converters import to_text
from ansible.module_utils.six.moves.urllib.error import HTTPError, URLError
from ansible.module_utils.six.moves.urllib.parse import quote
from ansible.module_utils.urls import ConnectionError as UrlsConnectionError
from ansible.module_utils.urls import SSLValidationError, open_url

DEFAULT_API_URL = "https://api.gslb.me/3.0"
USER_AGENT = "gslbme-ansible/3.0"
DEFAULT_ZONE_TTL = 3600
DEFAULT_RECORD_TTL = 3600
RETRYABLE_STATUSES = (502, 503, 504)
GET_ATTEMPTS = 3

# "returncode" values of the API error bodies
RETURNCODE_NOTFOUND = 2


class GslbmeError(Exception):
    """Raised for any API, transport or validation failure."""

    def __init__(self, message, status=None, body=None):
        super(GslbmeError, self).__init__(message)
        self.status = status
        self.body = body


def gslbme_argument_spec():
    """Connection options shared by every module (see the doc fragment)."""
    return dict(
        username=dict(
            type="str",
            required=True,
            aliases=["gslbme_username"],
            fallback=(env_fallback, ["GSLBME_USERNAME"]),
        ),
        password=dict(
            type="str",
            required=True,
            no_log=True,
            aliases=["gslbme_password"],
            fallback=(env_fallback, ["GSLBME_PASSWORD"]),
        ),
        api_url=dict(
            type="str",
            default=DEFAULT_API_URL,
            fallback=(env_fallback, ["GSLBME_API_URL"]),
        ),
        validate_certs=dict(type="bool", default=True),
        ca_path=dict(type="path"),
        timeout=dict(type="int", default=30),
    )


# --------------------------------------------------------------------------
# Normalisation helpers (used for *comparison* only, never sent to the API)
# --------------------------------------------------------------------------
def normalize_zone_name(name):
    return to_text(name).strip().lower().rstrip(".")


def normalize_record_name(name):
    name = to_text(name or "").strip().lower()
    return name or "@"


def api_bool(value):
    """The API returns booleans as the strings ``"true"``/``"false"``."""
    if isinstance(value, bool):
        return value
    return to_text(value).strip().lower() in ("true", "1", "yes", "y")


def to_int(value, default=None):
    try:
        return int(to_text(value).strip())
    except (TypeError, ValueError):
        return default


_HOSTNAME_TYPES = ("CNAME", "NS", "PTR", "DNAME")
_TRAILING_HOST_TYPES = ("MX", "SRV")


def normalize_value(rtype, value):
    """Canonical form of a record value, so ``www.example.com.`` equals
    ``WWW.example.com`` for CNAME-like types and TXT quoting does not cause
    spurious changes."""
    value = " ".join(to_text(value).split())
    rtype = to_text(rtype).upper()
    if rtype in _HOSTNAME_TYPES:
        return value.lower().rstrip(".")
    if rtype in _TRAILING_HOST_TYPES:
        parts = value.split(" ")
        parts[-1] = parts[-1].lower().rstrip(".")
        return " ".join(parts)
    if rtype == "TXT":
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        return value
    if rtype in ("A", "AAAA"):
        return value.lower()
    return value


def normalize_record(raw):
    """Turn one API ``rrset`` entry into a typed dict."""
    return {
        "id": to_text(raw.get("id")) if raw.get("id") is not None else None,
        "name": to_text(raw.get("name", "@")),
        "type": to_text(raw.get("type", "")).upper(),
        "value": to_text(raw.get("value", "")),
        "ttl": to_int(raw.get("ttl")),
        "readonly": api_bool(raw.get("readonly", False)),
    }


def extract_records(body):
    """Pull the record list out of an API body, tolerating the shapes the
    API (and its JSON/XML bridge) is known to produce, including a lone
    record returned as an object instead of a one-element list."""
    if not isinstance(body, dict):
        return []
    rrset = body.get("rrset")
    if rrset is None:
        rrsets = body.get("rrsets")
        if isinstance(rrsets, dict):
            rrset = rrsets.get("rrset")
        elif isinstance(rrsets, list):
            rrset = rrsets
    if rrset is None:
        rrset = body.get("records")
    if isinstance(rrset, dict):
        rrset = [rrset]
    return [normalize_record(r) for r in (rrset or []) if isinstance(r, dict)]


def format_record(record):
    return "%s %s %s %s" % (
        record.get("name"),
        record.get("ttl") if record.get("ttl") is not None else "-",
        record.get("type"),
        record.get("value"),
    )


# --------------------------------------------------------------------------
# HTTP client
# --------------------------------------------------------------------------
class GslbmeClient(object):
    """Small, dependency-free client for the GSLB.me REST API 3.0."""

    def __init__(self, params):
        self.api_url = to_text(params.get("api_url") or DEFAULT_API_URL).rstrip("/")
        if not self.api_url.lower().startswith("https://"):
            raise GslbmeError(
                "api_url must use https:// (the GSLB.me API does not support plain HTTP "
                "and credentials must never travel unencrypted)."
            )
        self.username = params["username"]
        self.password = params["password"]
        self.validate_certs = params.get("validate_certs", True)
        self.ca_path = params.get("ca_path")
        self.timeout = params.get("timeout") or 30

    # -- transport ---------------------------------------------------------
    @staticmethod
    def _decode(raw):
        text = to_text(raw or b"").strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except ValueError:
            return {"raw": text[:500]}

    @staticmethod
    def _api_message(body):
        if isinstance(body, dict):
            for key in ("message", "error", "raw"):
                if body.get(key):
                    return to_text(body[key])
        return ""

    def request(self, method, path, payload=None, allow=()):
        """Perform a request and return ``(status, decoded_body)``.

        HTTP statuses >= 400 raise :class:`GslbmeError` unless listed in
        ``allow``. Idempotent GETs are retried on transient failures.
        """
        url = self.api_url + path
        data = json.dumps(payload) if payload is not None else None
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        attempts = GET_ATTEMPTS if method == "GET" else 1

        for attempt in range(1, attempts + 1):
            last = attempt == attempts
            try:
                resp = open_url(
                    url,
                    data=data,
                    headers=headers,
                    method=method,
                    timeout=self.timeout,
                    validate_certs=self.validate_certs,
                    ca_path=self.ca_path,
                    url_username=self.username,
                    url_password=self.password,
                    force_basic_auth=True,
                    http_agent=USER_AGENT,
                )
                return resp.getcode(), self._decode(resp.read())
            except HTTPError as exc:
                status = exc.code
                body = self._decode(exc.read())
                if status in RETRYABLE_STATUSES and not last:
                    time.sleep(attempt)
                    continue
                if status in allow:
                    return status, body
                raise self._http_error(method, path, status, body)
            except (SSLValidationError, ssl.SSLError, URLError, UrlsConnectionError, socket.timeout, OSError) as exc:
                if self._is_tls_error(exc):
                    raise GslbmeError(
                        "TLS certificate validation failed for %s: %s. Refusing to send "
                        "credentials over an unverified connection. If you use a private CA "
                        "or TLS-inspecting proxy, set ca_path to its CA bundle." % (self.api_url, to_text(exc))
                    )
                if not last:
                    time.sleep(attempt)
                    continue
                raise GslbmeError("Could not reach %s: %s" % (self.api_url, to_text(exc)))

    @staticmethod
    def _is_tls_error(exc):
        """urllib wraps handshake failures in URLError, so look at the cause too."""
        reason = getattr(exc, "reason", exc)
        return isinstance(exc, (SSLValidationError, ssl.SSLError)) or isinstance(reason, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in to_text(exc)

    @classmethod
    def _http_error(cls, method, path, status, body):
        if status == 401:
            msg = "Authentication failed (HTTP 401): check username/password (the API password may differ from the web password)."
        else:
            msg = "%s %s failed with HTTP %d" % (method, path, status)
            detail = cls._api_message(body)
            if detail:
                msg += ": " + detail
        return GslbmeError(msg, status=status, body=body)

    def _get_or_none(self, path):
        """GET ``path``, returning ``None`` if the API says the object does not exist.

        A 404 that does not come from the API itself (wrong ``api_url``, or a
        server without this API version) is an error, not a missing object.
        """
        status, body = self.request("GET", path, allow=(404,))
        if status != 404:
            return {} if body is None else body
        if isinstance(body, dict) and to_int(body.get("returncode")) == RETURNCODE_NOTFOUND:
            return None
        raise GslbmeError(
            "GET %s failed with HTTP 404 and the answer is not a GSLB.me API error: "
            "check that api_url (%s) is a GSLB.me API base URL." % (path, self.api_url),
            status=status,
            body=body,
        )

    # -- zones -------------------------------------------------------------
    @staticmethod
    def _zone_path(zone):
        return "/zone/" + quote(zone, safe="")

    def get_zone(self, zone):
        """Return the zone dict, or ``None`` if the zone does not exist."""
        body = self._get_or_none(self._zone_path(zone))
        if body is None:
            return None
        return body.get("zone", body) if isinstance(body, dict) else {}

    def create_zone(self, payload):
        return self.request("POST", "/zone", payload)[1]

    def update_zone(self, zone, payload):
        return self.request("PUT", self._zone_path(zone), payload)[1]

    def delete_zone(self, zone):
        return self.request("DELETE", self._zone_path(zone))[1]

    def commit_zone(self, zone):
        return self.request("POST", "/commit/zone/" + quote(zone, safe=""))[1]

    # -- records -----------------------------------------------------------
    @staticmethod
    def _record_path(zone):
        return "/record/" + quote(zone, safe="")

    def list_records(self, zone):
        return extract_records(self.request("GET", self._record_path(zone))[1])

    def create_records(self, zone, records):
        # The API URL-decodes the value of records being created (and only
        # then, not on update): unescaped, "+" would be stored as a space.
        payload = [dict(r, value=quote(to_text(r["value"]).encode("utf-8"), safe="")) for r in records]
        return self.request("POST", self._record_path(zone), {"records": payload})[1]

    def update_records(self, zone, records):
        return self.request("PUT", self._record_path(zone), {"records": records})[1]

    def delete_records(self, zone, records):
        return self.request("DELETE", self._record_path(zone), {"records": records})[1]

    # -- statistics (API 3.0) ----------------------------------------------
    def _get_statistics(self, path):
        if self.api_url.endswith("/2.0"):
            raise GslbmeError("Statistics need the GSLB.me API 3.0, but api_url is %s." % self.api_url)
        return self._get_or_none("/statistics" + path)

    def _list_statistics(self, kind, name):
        """``kind`` is ``zone`` or ``geohost``. Returns a list, empty if ``name`` does not exist."""
        if name is not None:
            body = self._get_statistics("/%s/%s" % (kind, quote(name, safe="")))
            return [] if body is None else [body]
        return (self._get_statistics("/%ss" % kind) or {}).get(kind + "s") or []

    def zone_statistics(self, zone=None):
        """Statistics of one zone, or of every zone of the account."""
        return [_fill_lists(z, ZONE_STATS_LISTS) for z in self._list_statistics("zone", zone)]

    def geohost_statistics(self, geohost=None):
        """Statistics of one geohost, or of every geohost of the account."""
        return [_fill_lists(g, GEOHOST_STATS_LISTS) for g in self._list_statistics("geohost", geohost)]


# The API omits empty lists. They are put back so playbooks can loop over them.
ZONE_STATS_LISTS = ("rrsets",)
GEOHOST_STATS_LISTS = ("byTarget", "byCountry", "byASN", "byISP", "byFwPolicy", "byFwReputation")


def _fill_lists(stats, keys):
    return dict(dict((key, []) for key in keys), **stats)


_ZONE_RE = re.compile(r"^[a-z0-9_*.-]+$")


def _validate_name(name, what):
    name = normalize_zone_name(name)
    if not name or not _ZONE_RE.match(name):
        raise GslbmeError("Invalid %s name: %r" % (what, name))
    return name


def validate_zone_name(zone):
    return _validate_name(zone, "zone")


def validate_geohost_name(geohost):
    return _validate_name(geohost, "geohost")
