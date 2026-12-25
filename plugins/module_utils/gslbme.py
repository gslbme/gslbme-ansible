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
USER_AGENT = "gslbme-ansible/3.1"
DEFAULT_ZONE_TTL = 3600
DEFAULT_RECORD_TTL = 3600
RETRYABLE_STATUSES = (502, 503, 504)
GET_ATTEMPTS = 3

# "returncode" values of the API error bodies
RETURNCODE_NOTFOUND = 2

ALGORITHM_PREFIX = "geolb."
# The API refuses an empty CDN CNAME, even when CDN offload is off. This name is
# reserved by RFC 2606, so it never resolves. It is reported as an empty CNAME.
UNUSED_CDN_CNAME = "unused.example.com"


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
# Geohosts, targets, health checks and alerts
# --------------------------------------------------------------------------
def _children(body, outer, inner):
    """List of dicts found at ``body[outer][inner]``.

    The API returns ``null`` instead of an empty list, and an object instead of
    a list with one element.
    """
    container = body.get(outer) if outer else body
    items = container.get(inner) if isinstance(container, dict) else None
    if isinstance(items, dict):
        items = [items]
    return [i for i in (items or []) if isinstance(i, dict)]


def _reference(raw):
    """Id and name of a health check or alert, without its parameters (they can hold credentials)."""
    return {"id": to_text(raw.get("id")), "name": to_text(raw.get("name") or "")}


def normalize_target(raw):
    return {
        "address": to_text(raw.get("address") or ""),
        "alias": to_text(raw.get("alias") or ""),
        "enabled": api_bool(raw.get("active", True)),
        "priority": to_int(raw.get("priority")),
        "weight": to_int(raw.get("weight")),
        "schedule": to_int(raw.get("schedule")),
        "required_checks": to_int(raw.get("reqChecks")),
        "checks": [_reference(c) for c in _children(raw, "checks", "check")],
    }


def normalize_geohost(raw):
    name, zone = to_text(raw.get("geohostName") or ""), to_text(raw.get("zoneName") or "")
    algorithm = to_text(raw.get("lbAlgorithm") or "")
    if algorithm.startswith(ALGORITHM_PREFIX):
        algorithm = algorithm[len(ALGORITHM_PREFIX):]
    cdn_cname = to_text(raw.get("cdn_cname") or "")
    return {
        "name": name,
        "zone": zone,
        "fqdn": name + "." + zone,
        "enabled": api_bool(raw.get("active", True)),
        "algorithm": algorithm,
        "ttl": to_int(raw.get("TTL")),
        "replies": to_int(raw.get("howmanyreplies")),
        "alerts": [_reference(a) for a in _children(raw, "alerts", "alert")],
        "cdn_offload": api_bool(raw.get("cdn_offload", False)),
        "cdn_cname": "" if cdn_cname == UNUSED_CDN_CNAME else cdn_cname,
        "cdn_minimum_targets": to_int(raw.get("cdn_minimumTargets"), 1),
        "cdn_offload_percentage": to_int(raw.get("cdn_offloadPercentage"), 100),
        "needs_commit": api_bool(raw.get("needscommit", False)),
        "targets": [normalize_target(t) for t in _children(raw, "targets", "target")],
    }


_SECRET_PARAMETER_RE = re.compile(r"(password|secret|token|key|apiid)$", re.IGNORECASE)


def normalize_monitor(raw):
    """A health check or an alert, with the values of credential parameters hidden."""
    result = dict(_reference(raw), type=to_text(raw.get("typeTag") or ""), enabled=api_bool(raw.get("active", True)))
    result["parameters"] = []
    for param in _children(raw, "parameters", "parameter"):
        kind, value = to_text(param.get("type") or ""), to_text(param.get("value") or "")
        if value and _SECRET_PARAMETER_RE.search(kind):
            value = "********"
        result["parameters"].append({"type": kind, "value": value})
    if "timeout" in raw:
        result["timeout"] = to_int(raw["timeout"])
    if "reverse" in raw:
        result["reverse"] = api_bool(raw["reverse"])
    return result


def resolve_references(wanted, available, what):
    """Turn names or ids of health checks or alerts into ``{"id", "name"}`` dicts, sorted by id."""
    found = {}
    for item in wanted:
        item = to_text(item).strip()
        matches = [a for a in available if a["name"] == item] or [a for a in available if a["id"] == item]
        if not matches:
            names = ", ".join(sorted("%s (id %s)" % (a["name"], a["id"]) for a in available))
            raise GslbmeError(
                "The %s %r does not exist in this account. Create it in the GSLB.me web interface first. Available: %s."
                % (what, str(item), names or "none")
            )
        if len(matches) > 1:
            raise GslbmeError(
                "There is more than one %s named %r. Use the id instead: %s."
                % (what, str(item), ", ".join(a["id"] for a in matches))
            )
        found[matches[0]["id"]] = _reference(matches[0])
    return sort_references(found.values())


def sort_references(references):
    return sorted(references, key=lambda r: (to_int(r["id"], 0), r["id"]))


def check_ranges(params, ranges):
    """Apply the API limits before calling it, so that check mode reports them too."""
    for key in sorted(ranges):
        low, high = ranges[key]
        value = params.get(key)
        if value is not None and not low <= value <= high:
            raise GslbmeError("%s must be between %d and %d, not %d." % (key, low, high, value))


def differences(current, desired):
    """Names of the options of ``desired`` whose value differs in ``current``."""
    return sorted(key for key in desired if current.get(key) != desired[key])


def verify_saved(what, saved, desired):
    """The API can answer "Done" without saving everything, so compare what it stored."""
    missing = sorted(desired) if saved is None else differences(saved, desired)
    if missing:
        raise GslbmeError("The API accepted the change of %s but did not save: %s." % (what, ", ".join(missing)))


def render(title, values):
    """Text of an object for ``--diff``."""
    lines = [title]
    for key in sorted(values):
        value = values[key]
        if isinstance(value, list):
            value = ", ".join(r["name"] or r["id"] for r in value) or "none"
        lines.append("  %s: %s" % (key, value))
    return "\n".join(lines) + "\n"


def exit_with_result(module, result):
    """``module.exit_json`` that shows the entries of ``warnings`` as Ansible warnings."""
    for warning in result.pop("warnings", []):
        module.warn(warning)
    module.exit_json(**result)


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

    def get_zone_contents(self, zone):
        """Return the normalised records and geohosts of a zone, or ``None`` if it does not exist."""
        body = self._get_or_none(self._zone_path(zone))
        if body is None:
            return None
        return {
            "records": extract_records({"rrsets": body.get("rrsets")}),
            "geohosts": [normalize_geohost(g) for g in _children(body, "geohosts", "geoHost")],
        }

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
        """Return the records of a zone, or ``None`` if the zone does not exist."""
        body = self._get_or_none(self._record_path(zone))
        return None if body is None else extract_records(body)

    def create_records(self, zone, records):
        # The API URL-decodes the value of records being created (and only
        # then, not on update): unescaped, "+" would be stored as a space.
        payload = [dict(r, value=quote(to_text(r["value"]).encode("utf-8"), safe="")) for r in records]
        return self.request("POST", self._record_path(zone), {"records": payload})[1]

    def update_records(self, zone, records):
        return self.request("PUT", self._record_path(zone), {"records": records})[1]

    def delete_records(self, zone, records):
        return self.request("DELETE", self._record_path(zone), {"records": records})[1]

    # -- geohosts ----------------------------------------------------------
    @staticmethod
    def _geohost_path(name):
        return "/geohost/" + quote(name, safe="")

    def get_geohost(self, fqdn):
        """Return the normalised geohost, or ``None`` if it does not exist.

        With the weighted algorithm the API adds up the weights of the targets
        in this answer. Use :meth:`get_target` for the weight of a target.
        """
        body = self._get_or_none(self._geohost_path(fqdn))
        if body is None:
            return None
        found = _children(body, None, "geoHost")
        if not found:
            raise GslbmeError("Unexpected answer to GET %s." % self._geohost_path(fqdn), body=body)
        return normalize_geohost(found[0])

    def create_geohost(self, zone, payload):
        return self.request("POST", self._geohost_path(zone), payload)[1]

    def update_geohost(self, fqdn, payload):
        return self.request("PUT", self._geohost_path(fqdn), payload)[1]

    def delete_geohost(self, fqdn):
        return self.request("DELETE", self._geohost_path(fqdn))[1]

    def commit_geohost(self, fqdn):
        self.request("POST", "/commit/geohost/" + quote(fqdn, safe=""))
        # The API answers "Done" also when it could not reach its DNS nodes, and
        # then leaves the geohost marked as modified.
        saved = self.get_geohost(fqdn)
        if saved is None or saved["needs_commit"]:
            raise GslbmeError("The API accepted the commit of geohost %s but did not publish it. Try again later." % fqdn)

    # -- targets -----------------------------------------------------------
    @staticmethod
    def _target_path(fqdn, address):
        return "/target/%s/%s" % (quote(fqdn, safe=""), quote(address, safe=""))

    def get_target(self, fqdn, address):
        """Return the normalised target, or ``None`` if it does not exist."""
        body = self._get_or_none(self._target_path(fqdn, address))
        found = _children(body, None, "target") if body else []
        return normalize_target(found[0]) if found else None

    def create_target(self, fqdn, payload):
        return self.request("POST", "/target/" + quote(fqdn, safe=""), payload)[1]

    def update_target(self, fqdn, address, payload):
        # An empty "newname" would erase the address and a missing one is an error.
        return self.request("PUT", self._target_path(fqdn, address), dict(payload, newname=address))[1]

    def delete_target(self, fqdn, address):
        return self.request("DELETE", self._target_path(fqdn, address))[1]

    # -- health checks and alerts (read-only in the API) ---------------------
    def list_checks(self):
        body = self.request("GET", "/utils/checks")[1] or {}
        return [normalize_monitor(c) for c in _children(body, None, "check")]

    def list_alerts(self):
        body = self.request("GET", "/utils/alerts")[1] or {}
        return [normalize_monitor(a) for a in _children(body, None, "alert")]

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
