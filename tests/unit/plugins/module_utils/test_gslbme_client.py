import io
import json
import pathlib

import pytest

from ansible_collections.gslbme.dns.plugins.module_utils import gslbme as mu
from ansible.module_utils.six.moves.urllib.error import HTTPError, URLError

PARAMS = {"username": "me@example.com", "password": "s3cret", "api_url": mu.DEFAULT_API_URL,
          "validate_certs": True, "ca_path": None, "timeout": 5}


class Resp(object):
    def __init__(self, body, code=200):
        self._b, self._c = body, code

    def getcode(self):
        return self._c

    def read(self):
        return json.dumps(self._b).encode()


def http_error(code, body=None):
    return HTTPError("https://x", code, "err", {}, io.BytesIO(json.dumps(body or {}).encode()))


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(mu.time, "sleep", lambda s: None)


def test_tls_verification_is_on_by_default_in_argument_spec():
    assert mu.gslbme_argument_spec()["validate_certs"]["default"] is True


def test_request_passes_verification_and_credentials_to_open_url(monkeypatch):
    seen = {}

    def fake(url, **kw):
        seen.update(kw, url=url)
        return Resp({"ok": 1})

    monkeypatch.setattr(mu, "open_url", fake)
    status, body = mu.GslbmeClient(dict(PARAMS, ca_path="/etc/ca.pem")).request("GET", "/zone/x")
    assert (status, body) == (200, {"ok": 1})
    assert seen["validate_certs"] is True
    assert seen["ca_path"] == "/etc/ca.pem"
    assert seen["force_basic_auth"] is True
    assert seen["url"] == "https://api.gslb.me/2.0/zone/x"


def test_plain_http_is_refused():
    with pytest.raises(mu.GslbmeError, match="https"):
        mu.GslbmeClient(dict(PARAMS, api_url="http://api.gslb.me/2.0"))


def test_tls_failure_refuses_and_hints_ca_path(monkeypatch):
    def boom(*a, **k):
        raise mu.SSLValidationError("bad cert")

    monkeypatch.setattr(mu, "open_url", boom)
    with pytest.raises(mu.GslbmeError) as e:
        mu.GslbmeClient(PARAMS).request("GET", "/zone/x")
    assert "ca_path" in str(e.value) and "s3cret" not in str(e.value)


def test_auth_error_does_not_leak_password(monkeypatch):
    def boom(*a, **k):
        raise http_error(401)

    monkeypatch.setattr(mu, "open_url", boom)
    with pytest.raises(mu.GslbmeError) as e:
        mu.GslbmeClient(PARAMS).request("GET", "/zone/x")
    assert e.value.status == 401 and "s3cret" not in str(e.value)


def test_get_retries_on_503_then_succeeds(monkeypatch):
    calls = []

    def flaky(*a, **k):
        calls.append(1)
        if len(calls) < 3:
            raise http_error(503)
        return Resp({"zone": {"name": "x"}})

    monkeypatch.setattr(mu, "open_url", flaky)
    assert mu.GslbmeClient(PARAMS).get_zone("x") == {"name": "x"}
    assert len(calls) == 3


def test_writes_are_not_retried(monkeypatch):
    calls = []

    def boom(*a, **k):
        calls.append(1)
        raise http_error(503)

    monkeypatch.setattr(mu, "open_url", boom)
    with pytest.raises(mu.GslbmeError):
        mu.GslbmeClient(PARAMS).request("POST", "/zone", {"name": "x"})
    assert len(calls) == 1


def test_404_means_zone_missing(monkeypatch):
    def nf(*a, **k):
        raise http_error(404)

    monkeypatch.setattr(mu, "open_url", nf)
    assert mu.GslbmeClient(PARAMS).get_zone("nope") is None


def test_connection_error_is_wrapped(monkeypatch):
    def down(*a, **k):
        raise URLError("refused")

    monkeypatch.setattr(mu, "open_url", down)
    with pytest.raises(mu.GslbmeError, match="Could not reach"):
        mu.GslbmeClient(PARAMS).request("POST", "/zone", {})


@pytest.mark.parametrize("body", [
    {"rrset": [{"id": 1, "name": "a", "type": "a", "value": "1.1.1.1", "ttl": "60", "readonly": "false"}]},
    {"rrset": {"id": 1, "name": "a", "type": "A", "value": "1.1.1.1", "ttl": 60}},
    {"rrsets": {"rrset": [{"id": 1, "name": "a", "type": "A", "value": "1.1.1.1", "ttl": 60}]}},
])
def test_extract_records_tolerates_api_shapes(body):
    recs = mu.extract_records(body)
    assert recs[0]["type"] == "A" and recs[0]["ttl"] in (60,) and recs[0]["readonly"] is False


def test_normalize_value():
    assert mu.normalize_value("CNAME", "WWW.Example.com.") == "www.example.com"
    assert mu.normalize_value("MX", "10 Mail.Example.com.") == "10 mail.example.com"
    assert mu.normalize_value("TXT", '"v=spf1 -all"') == "v=spf1 -all"


def test_source_tree_never_disables_tls_verification():
    """Regression guard for the original vulnerability."""
    root = pathlib.Path(__file__).resolve().parents[5] / "plugins"
    offenders = [str(p) for p in root.rglob("*.py")
                 if "validate_certs=False" in p.read_text() or "validate_certs = False" in p.read_text()]
    assert offenders == []


def test_urllib_wrapped_ssl_failure_is_reported_as_tls_and_not_retried(monkeypatch):
    import ssl
    calls = []

    def boom(*a, **k):
        calls.append(1)
        raise URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED self-signed"))

    monkeypatch.setattr(mu, "open_url", boom)
    with pytest.raises(mu.GslbmeError, match="TLS certificate validation failed"):
        mu.GslbmeClient(PARAMS).request("GET", "/zone/x")
    assert len(calls) == 1
