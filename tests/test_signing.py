"""Canonical Paymos HMAC-SHA256 signing & webhook conformance vector tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from paymos_crewai.signing import (
    DEFAULT_USER_AGENT,
    PaymosConfigurationError,
    SignatureMismatchError,
    TimestampSkewError,
    WebhookVerifier,
    authorization_header,
    build_query,
    build_signed_headers,
    encode_path_segment,
    sha256_hex,
    sign,
    string_to_sign,
)

FIXTURE_CONTRACT_PATH = Path(__file__).parent / "fixtures" / "contract.json"
CONTRACT = json.loads(FIXTURE_CONTRACT_PATH.read_text(encoding="utf-8"))


def test_post_signing_vector_verbatim() -> None:
    """Matches contract.json vectors.post_signing verbatim."""
    vector = CONTRACT["vectors"]["post_signing"]
    assert vector["api_key"] == "pk_test_key"
    assert vector["api_secret"] == "sk_test_secret"
    assert vector["timestamp"] == "1700000000"
    assert vector["method"] == "POST"
    assert vector["path"] == "/v1/invoices"
    assert vector["query"] == ""
    assert vector["body"] == '{"amount":"10.00"}'

    assert sha256_hex(vector["body"]) == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert sha256_hex(vector["body"]) == vector["body_sha256"]

    canonical = string_to_sign(
        vector["timestamp"],
        vector["method"],
        vector["path"],
        vector["query"],
        vector["body"],
    )
    assert canonical == (
        "1700000000\nPOST\n/v1/invoices\n\n"
        "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    )
    assert sign(vector["api_secret"], canonical) == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert sign(vector["api_secret"], canonical) == vector["signature"]

    auth = authorization_header(
        vector["api_key"],
        vector["api_secret"],
        vector["timestamp"],
        vector["method"],
        vector["path"],
        vector["query"],
        vector["body"],
    )
    assert auth == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert auth == vector["authorization"]


def test_post_empty_body_signing_vector_verbatim() -> None:
    """Matches contract.json vectors.post_empty_body_signing verbatim (empty bodyHash, never sha256(''))."""
    vector = CONTRACT["vectors"]["post_empty_body_signing"]
    assert sha256_hex("") == ""
    assert sha256_hex(b"") == ""
    assert sha256_hex(vector["body"]) == vector["body_sha256"]

    canonical = string_to_sign(
        vector["timestamp"],
        vector["method"],
        vector["path"],
        vector["query"],
        vector["body"],
    )
    assert canonical == "1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n"
    assert sign(vector["api_secret"], canonical) == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert sign(vector["api_secret"], canonical) == vector["signature"]

    auth = authorization_header(
        vector["api_key"],
        vector["api_secret"],
        vector["timestamp"],
        vector["method"],
        vector["path"],
        vector["query"],
        vector["body"],
    )
    assert auth == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert auth == vector["authorization"]


def test_get_query_signing_vector_verbatim() -> None:
    """Matches contract.json vectors.get_query_signing verbatim including RFC 3986 sorting."""
    vector = CONTRACT["vectors"]["get_query_signing"]
    built_query = build_query({"status": ["paid_over", "paid"], "project_id": "prj/a", "limit": 50})
    assert built_query == "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    assert built_query == vector["query"]

    canonical = string_to_sign(
        vector["timestamp"],
        vector["method"],
        vector["path"],
        built_query,
        vector["body"],
    )
    assert sign(vector["api_secret"], canonical) == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert sign(vector["api_secret"], canonical) == vector["signature"]

    headers = build_signed_headers(
        api_key=vector["api_key"],
        api_secret=vector["api_secret"],
        timestamp=vector["timestamp"],
        method=vector["method"],
        path=vector["path"],
        query=built_query,
        body=vector["body"],
    )
    assert headers["Authorization"] == "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert headers["X-Request-Timestamp"] == "1700000000"
    assert headers["Accept"] == "application/json"
    assert headers["User-Agent"] == DEFAULT_USER_AGENT
    assert "Content-Type" not in headers


def test_build_signed_headers_sets_content_type_when_body_present() -> None:
    vector = CONTRACT["vectors"]["post_signing"]
    headers = build_signed_headers(
        api_key=vector["api_key"],
        api_secret=vector["api_secret"],
        timestamp=vector["timestamp"],
        method=vector["method"],
        path=vector["path"],
        query=vector["query"],
        body=vector["body"].encode("utf-8"),
    )
    assert headers["Authorization"] == vector["authorization"]
    assert headers["X-Request-Timestamp"] == vector["timestamp"]
    assert headers["Content-Type"] == "application/json"


def test_encode_path_segment_uses_rfc3986() -> None:
    assert encode_path_segment("inv/1 a~b_c-d.e") == "inv%2F1%20a~b_c-d.e"
    assert "+" not in encode_path_segment("inv 1")

    for bad_segment in (".", "..", "inv\r\n1", "inv\n1", "inv\x001"):
        with pytest.raises(PaymosConfigurationError):
            encode_path_segment(bad_segment)


def test_build_query_validation() -> None:
    assert build_query(None) == ""
    assert build_query({}) == ""
    assert build_query({"limit": None}) == ""

    with pytest.raises(ValueError):
        build_query({"status": []})
    with pytest.raises(ValueError):
        build_query({"limit": True})
    with pytest.raises(ValueError):
        build_query({"limit": 1.5})
    with pytest.raises(ValueError):
        build_query({"cursor": ""})


def test_webhook_conformance_vector() -> None:
    vector = CONTRACT["vectors"]["webhook"]
    verifier = WebhookVerifier(vector["secret"], vector["tolerance_seconds"])

    assert verifier.verify(vector["header"], vector["raw_body"], vector["now"]) is True
    event = verifier.construct_event(vector["header"], vector["raw_body"], vector["now"])
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["version"] == 1
    assert event["occurred_at"] == 1700000000

    # Duplicate t= timestamp header must be rejected
    dup_header = vector["header"].replace("t=1700000000", "t=1700000000,t=1700000000")
    assert verifier.verify(dup_header, vector["raw_body"], vector["now"]) is False

    # Out-of-tolerance skew must fail with TimestampSkewError
    with pytest.raises(TimestampSkewError):
        verifier.assert_valid(vector["header"], vector["raw_body"], vector["now"] + 301)

    # Tampered body must fail with SignatureMismatchError
    with pytest.raises(SignatureMismatchError):
        verifier.assert_valid(vector["header"], vector["raw_body"] + " ", vector["now"])

    # WebhookVerifier repr must never leak secret
    assert vector["secret"] not in repr(verifier)

    # Non-str/bytes raw_body returns False on verify() and raises TypeError on assert_valid()
    for invalid_body in (None, 123, {"event_id": "evt_123"}):
        assert verifier.verify(vector["header"], invalid_body, vector["now"]) is False  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="raw_body must be str or bytes"):
            verifier.assert_valid(vector["header"], invalid_body, vector["now"])  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "vector",
    CONTRACT["vectors"]["ton_webhooks"]["vectors"],
    ids=lambda v: v["name"],
)
def test_all_16_ton_webhook_vectors(vector: dict[str, object]) -> None:
    fixtures = CONTRACT["vectors"]["ton_webhooks"]
    assert len(fixtures["vectors"]) == 16

    verifier = WebhookVerifier(fixtures["secret"])
    header = str(vector["header"])
    raw_body = str(vector["raw_body"])
    now = int(fixtures["now"])

    assert verifier.verify(header, raw_body, now) is True
    event = verifier.construct_event(header, raw_body, now)
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]
    assert event["occurred_at"] == now

    for expected in vector["expect"]:  # type: ignore[attr-defined]
        cursor = event["data"]
        for key in expected["path"]:
            cursor = cursor[key]
        assert cursor == expected["value"]

    assert verifier.verify(header, raw_body + " ", now) is False


def test_fixture_matches_monorepo_contract_when_present() -> None:
    monorepo_contract = Path(__file__).parents[2] / "sdk-conformance" / "contract.json"
    if monorepo_contract.exists():
        assert json.loads(monorepo_contract.read_text(encoding="utf-8")) == CONTRACT
