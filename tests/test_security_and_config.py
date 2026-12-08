"""Configuration, fail-closed validation, key isolation, streaming limits, and secret-redaction security tests."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
import requests

from paymos_crewai import (
    MAX_RESPONSE_BYTES,
    PaymosApiError,
    PaymosBalanceTool,
    PaymosConfigurationError,
    PaymosError,
    PaymosInvoiceProduct,
    PaymosPaymentTool,
    sanitize_error_message,
    validate_base_url,
)

PAYMENT_KEY = "pk_test_01JEXAMPLEPAYMENTKEY"
PAYMENT_SECRET = "sk_test_super_secret_payment_999"
PAYOUT_KEY = "rk_test_01JEXAMPLEPAYOUTKEY"
PAYOUT_SECRET = "sk_test_super_secret_payout_888"


class TestBaseUrlValidation:
    def test_accepts_https_and_strips_trailing_slash(self) -> None:
        assert validate_base_url("https://api.paymos.io/") == "https://api.paymos.io"
        assert validate_base_url("https://api.paymos.io") == "https://api.paymos.io"

    @pytest.mark.parametrize(
        "url",
        [
            "http://api.paymos.io",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
        ],
    )
    def test_rejects_http_by_default(self, url: str) -> None:
        with pytest.raises(PaymosConfigurationError, match="HTTPS"):
            validate_base_url(url)

    def test_allows_http_only_when_explicitly_opted_in(self) -> None:
        assert validate_base_url("http://127.0.0.1:8080/", allow_insecure_http=True) == "http://127.0.0.1:8080"

    @pytest.mark.parametrize(
        "url",
        [
            "ftp://api.paymos.io",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/plain,hello",
            "api.paymos.io",
        ],
    )
    def test_rejects_non_http_schemes_even_with_allow_insecure_http(self, url: str) -> None:
        with pytest.raises(PaymosConfigurationError):
            validate_base_url(url, allow_insecure_http=True)

    @pytest.mark.parametrize(
        "url",
        [
            "https://user:pass@api.paymos.io",
            "https://user@api.paymos.io",
            "https://@api.paymos.io",
            "http://user:pass@127.0.0.1:8080",
        ],
    )
    def test_rejects_userinfo_and_embedded_credentials(self, url: str) -> None:
        with pytest.raises(PaymosConfigurationError, match="userinfo|credentials"):
            validate_base_url(url, allow_insecure_http=True)

    @pytest.mark.parametrize(
        "url",
        [
            "https://api.paymos.io\r\nX-Injected: yes",
            "https://api.paymos.io\n",
            "https://api.paymos.io\r",
            "https://api.paymos.io\x00",
            "https://api.paymos.io\t",
            "https://api.paymos.io /v1",
            "https://api.paymos.io/v1",
            "https://api.paymos.io/prefix/",
            "https://api.paymos.io;param=1",
            "https://api.paymos.io/;param=1",
            "https://api.paymos.io:0",
            "https://api.paymos.io:65536",
            "https://api.paymos.io:",
            "https://api.paymos.io?foo=bar",
            "https://api.paymos.io#frag",
            "",
            "   ",
            "https://api.paymos.io:notaport",
        ],
    )
    def test_rejects_control_chars_paths_params_ports_query_fragment_and_blank(self, url: str) -> None:
        with pytest.raises(PaymosConfigurationError):
            validate_base_url(url, allow_insecure_http=True)


class TestFailClosedCredentialsKeyIsolationAndImmutability:
    def test_missing_payment_env_vars_fail_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("PAYMOS_PAYMENT_API_KEY", raising=False)
        monkeypatch.delenv("PAYMOS_PAYMENT_API_SECRET", raising=False)
        monkeypatch.delenv("PAYMOS_API_URL", raising=False)

        with pytest.raises(PaymosConfigurationError, match="PAYMOS_PAYMENT_API_KEY"):
            PaymosPaymentTool()

        monkeypatch.setenv("PAYMOS_PAYMENT_API_KEY", PAYMENT_KEY)
        with pytest.raises(PaymosConfigurationError, match="PAYMOS_PAYMENT_API_SECRET"):
            PaymosPaymentTool()

    def test_missing_payout_env_vars_fail_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("PAYMOS_PAYOUT_API_KEY", raising=False)
        monkeypatch.delenv("PAYMOS_PAYOUT_API_SECRET", raising=False)
        monkeypatch.delenv("PAYMOS_API_URL", raising=False)

        with pytest.raises(PaymosConfigurationError, match="PAYMOS_PAYOUT_API_KEY"):
            PaymosBalanceTool()

        monkeypatch.setenv("PAYMOS_PAYOUT_API_KEY", PAYOUT_KEY)
        with pytest.raises(PaymosConfigurationError, match="PAYMOS_PAYOUT_API_SECRET"):
            PaymosBalanceTool()

    def test_strict_pk_vs_rk_key_isolation(self) -> None:
        with pytest.raises(PaymosConfigurationError, match="PaymosBalanceTool"):
            PaymosPaymentTool(api_key=PAYOUT_KEY, api_secret=PAYOUT_SECRET)

        with pytest.raises(PaymosConfigurationError, match="PaymosPaymentTool"):
            PaymosBalanceTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)

        with pytest.raises(PaymosConfigurationError, match="pk_"):
            PaymosPaymentTool(api_key="invalid_prefix_123", api_secret=PAYMENT_SECRET)

        with pytest.raises(PaymosConfigurationError, match="rk_"):
            PaymosBalanceTool(api_key="invalid_prefix_123", api_secret=PAYOUT_SECRET)

    @pytest.mark.parametrize(
        "bad_key",
        [
            "pk_test_a:b",
            "pk_test_a\r\nX-Foo: 1",
            "pk_test_a b",
            " pk_test_abc",
            "pk_test_abc ",
            "pk_test_\u00e9",
            "pk_test_\u043a\u043b\u044e\u0447",
        ],
    )
    def test_rejects_control_chars_colons_whitespace_and_non_ascii_in_api_key(self, bad_key: str) -> None:
        with pytest.raises(PaymosConfigurationError):
            PaymosPaymentTool(api_key=bad_key, api_secret=PAYMENT_SECRET)

    def test_rejects_control_chars_in_api_secret_and_non_ascii_in_payout_key(self) -> None:
        with pytest.raises(PaymosConfigurationError):
            PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret="sk_test_a\nb")
        with pytest.raises(PaymosConfigurationError):
            PaymosBalanceTool(api_key="rk_test_a b", api_secret=PAYOUT_SECRET)
        with pytest.raises(PaymosConfigurationError):
            PaymosBalanceTool(api_key="rk_test_caf\u00e9", api_secret=PAYOUT_SECRET)

    @pytest.mark.parametrize("bad_timeout", [0, -1, float("nan"), float("inf"), True])
    def test_rejects_invalid_timeout(self, bad_timeout: Any) -> None:
        with pytest.raises(PaymosConfigurationError, match="timeout"):
            PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET, timeout=bad_timeout)

    def test_env_paymos_api_url_enforces_https(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PAYMOS_PAYMENT_API_KEY", PAYMENT_KEY)
        monkeypatch.setenv("PAYMOS_PAYMENT_API_SECRET", PAYMENT_SECRET)
        monkeypatch.setenv("PAYMOS_API_URL", "http://api.paymos.io")

        with pytest.raises(PaymosConfigurationError, match="HTTPS"):
            PaymosPaymentTool()

    def test_post_construction_mutation_revalidates_base_url_and_timeout(self) -> None:
        tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)
        with pytest.raises(PaymosConfigurationError, match="HTTPS"):
            tool.base_url = "http://evil.example"
        assert tool.base_url == "https://api.paymos.io"

        with pytest.raises(PaymosConfigurationError, match="timeout"):
            tool.timeout = -5
        assert tool.timeout == 30.0

        local_tool = PaymosBalanceTool(
            api_key=PAYOUT_KEY,
            api_secret=PAYOUT_SECRET,
            base_url="http://127.0.0.1:8080",
            allow_insecure_http=True,
        )
        with pytest.raises(PaymosConfigurationError, match="HTTPS"):
            local_tool.allow_insecure_http = False
        assert local_tool.allow_insecure_http is True

        # Even bypassing __setattr__ via object.__setattr__ fails closed before any HTTP call
        object.__setattr__(tool, "base_url", "http://evil.example")
        with pytest.raises(PaymosConfigurationError, match="HTTPS"):
            tool._run(action="get_invoice", invoice_id="inv_1")


class TestCachingDisabledByDefault:
    def test_crewai_tool_caching_disabled_on_both_tools(self) -> None:
        payment_tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)
        balance_tool = PaymosBalanceTool(api_key=PAYOUT_KEY, api_secret=PAYOUT_SECRET)

        assert payment_tool.to_structured_tool().cache_function({}, "{}") is False
        assert balance_tool.to_structured_tool().cache_function({}, "{}") is False


class TestSecretRedaction:
    def test_repr_str_and_model_dump_never_leak_secrets(self) -> None:
        payment_tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)
        balance_tool = PaymosBalanceTool(api_key=PAYOUT_KEY, api_secret=PAYOUT_SECRET)

        for tool, secret, key in (
            (payment_tool, PAYMENT_SECRET, PAYMENT_KEY),
            (balance_tool, PAYOUT_SECRET, PAYOUT_KEY),
        ):
            assert secret not in repr(tool)
            assert secret not in str(tool)
            assert secret not in tool.model_dump_json()
            assert secret not in repr(tool.model_dump())
            assert key not in repr(tool)
            assert key not in str(tool)
            assert key not in tool.model_dump_json()
            assert key not in repr(tool.model_dump())
            assert "[REDACTED]" in repr(tool)

    def test_sanitize_error_message_redacts_explicit_and_pattern_secrets(self) -> None:
        raw = (
            "Failed auth: secret=custom-raw-secret-42 "
            "key=sk_live_abc123 payout=rk_live_xyz789 wh=whsec_999 "
            "hdr=HMAC-SHA256 pk_live_abc:SIGVALUE== token=Bearer eyJhbGciOiJIUzI1NiJ9"
        )
        sanitized = sanitize_error_message(raw, secrets=["custom-raw-secret-42"])
        for sensitive in (
            "custom-raw-secret-42",
            "sk_live_abc123",
            "rk_live_xyz789",
            "whsec_999",
            "SIGVALUE==",
            "eyJhbGciOiJIUzI1NiJ9",
        ):
            assert sensitive not in sanitized

    def test_api_error_sanitizes_all_structured_fields_and_headers(self) -> None:
        echo_secret = "custom-non-prefixed-secret-value-xyz"

        class EchoHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = json.dumps(
                    {
                        "type": "about:blank",
                        "title": f"Unauthorized {echo_secret}",
                        "status": 401,
                        "detail": f"Bad signature with {echo_secret} and HMAC-SHA256 {PAYMENT_KEY}:FAKE==",
                        "code": f"err_{echo_secret}",
                        "field": f"field_{echo_secret}",
                        "errors": [
                            {
                                "code": f"nested_{echo_secret}",
                                "field": f"nested_field_{echo_secret}",
                                "message": f"leaked {echo_secret} and Bearer tok_secret_123",
                            }
                        ],
                    }
                ).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Echo-Secret", f"leak={echo_secret}")
                self.send_header("WWW-Authenticate", "Bearer tok_header_999")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            tool = PaymosPaymentTool(
                api_key=PAYMENT_KEY,
                api_secret=echo_secret,
                base_url=f"http://{host}:{port}",
                allow_insecure_http=True,
            )
            with pytest.raises(PaymosApiError) as exc_info:
                tool._run(action="get_invoice", invoice_id="inv_1")

            err = exc_info.value
            assert err.status == 401
            for needle in (echo_secret, "FAKE==", "tok_secret_123", "tok_header_999"):
                assert needle not in str(err)
                assert needle not in repr(err.problem)
                assert needle not in repr(err.errors)
                assert needle not in repr(err.headers)
                assert needle not in err.code
                assert needle not in (err.field or "")
                assert needle not in err.detail
            assert "[REDACTED]" in str(err)
            assert "[REDACTED]" in repr(err.headers)
        finally:
            server.shutdown()
            server.server_close()

    def test_transport_error_redacts_secret_and_suppresses_cause(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_request(self: Any, *args: Any, **kwargs: Any) -> Any:
            raise requests.ConnectionError(f"boom {PAYMENT_SECRET} Bearer tok_abc")

        monkeypatch.setattr(requests.Session, "request", fake_request)
        tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)

        with pytest.raises(PaymosError) as exc_info:
            tool._run(action="get_invoice", invoice_id="inv_1")

        assert PAYMENT_SECRET not in str(exc_info.value)
        assert "tok_abc" not in str(exc_info.value)
        assert exc_info.value.__cause__ is None


class TestStrictAllowlistPathGuardsDecimalsAndStreamingLimits:
    def test_payment_tool_rejects_disallowed_actions_with_zero_http_calls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        called = False

        def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal called
            called = True
            raise AssertionError("HTTP must not be called for disallowed actions")

        monkeypatch.setattr(requests.Session, "request", fail_if_called)
        tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)

        for bad_action in ("create_withdrawal", "get_balances", "create_refund", "delete_all", ""):
            with pytest.raises(PaymosConfigurationError, match="Unsupported PaymosPaymentTool action"):
                tool._run(action=bad_action)

        with pytest.raises(ValueError, match="arguments validation failed"):
            tool.run(action="create_withdrawal")

        assert called is False

    def test_balance_tool_rejects_payout_write_actions_with_zero_http_calls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        called = False

        def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal called
            called = True
            raise AssertionError("HTTP must not be called for disallowed actions")

        monkeypatch.setattr(requests.Session, "request", fail_if_called)
        tool = PaymosBalanceTool(api_key=PAYOUT_KEY, api_secret=PAYOUT_SECRET)

        for bad_action in ("create_withdrawal", "cancel_withdrawal", "create_invoice", "simulate_completion"):
            with pytest.raises(PaymosConfigurationError, match="Unsupported PaymosBalanceTool action"):
                tool._run(action=bad_action)

        with pytest.raises(ValueError, match="arguments validation failed"):
            tool.run(action="create_withdrawal")

        assert called is False

    @pytest.mark.parametrize(
        "bad_id",
        [
            ".",
            "..",
            "../balances",
            "inv/1",
            "inv\\1",
            "inv_1\r\nX-Injected: 1",
            "inv_1\x00",
        ],
    )
    def test_path_traversal_and_control_char_ids_make_zero_http_calls(
        self, monkeypatch: pytest.MonkeyPatch, bad_id: str
    ) -> None:
        called = False

        def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal called
            called = True
            raise AssertionError("HTTP must not be called for invalid path IDs")

        monkeypatch.setattr(requests.Session, "request", fail_if_called)
        payment_tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)
        balance_tool = PaymosBalanceTool(api_key=PAYOUT_KEY, api_secret=PAYOUT_SECRET)

        with pytest.raises(PaymosConfigurationError):
            payment_tool._run(action="get_invoice", invoice_id=bad_id)
        with pytest.raises(PaymosConfigurationError):
            payment_tool._run(action="cancel_invoice", invoice_id=bad_id, reason="duplicate")
        with pytest.raises(PaymosConfigurationError):
            balance_tool._run(action="get_withdrawal", withdrawal_id=bad_id)

        assert called is False

    @pytest.mark.parametrize(
        "bad_amount",
        [
            "0",
            "0.00",
            "01.00",
            "00.50",
            "-5.00",
            "1.",
            ".5",
            "1" + "0" * 20,
            "1." + "0" * 19,
        ],
    )
    def test_canonical_decimal_rejects_invalid_invoice_amounts(
        self, monkeypatch: pytest.MonkeyPatch, bad_amount: str
    ) -> None:
        called = False

        def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal called
            called = True
            raise AssertionError("HTTP must not be called for invalid amounts")

        monkeypatch.setattr(requests.Session, "request", fail_if_called)
        tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)

        with pytest.raises(PaymosConfigurationError):
            tool._run(
                action="create_invoice",
                project_id="prj_1",
                amount=bad_amount,
                currency="USD",
                external_order_id="ord_1",
            )
        assert called is False

    def test_canonical_decimal_product_unit_amount_allows_zero_and_rejects_malformed(self) -> None:
        free_item = PaymosInvoiceProduct(title="Free Add-On", quantity=1, unit_amount="0.00")
        assert free_item.unit_amount == "0.00"
        zero_item = PaymosInvoiceProduct(title="Bonus", quantity=1, unit_amount="0")
        assert zero_item.unit_amount == "0"
        max_item = PaymosInvoiceProduct(title="Large", quantity=1, unit_amount="9" * 20 + "." + "9" * 18)
        assert max_item.unit_amount == "9" * 20 + "." + "9" * 18

        for bad_unit in ("01.00", "00.50", "-1.00", "1.", ".5", "1" + "0" * 20, "1." + "0" * 19):
            with pytest.raises(ValueError):
                PaymosInvoiceProduct(title="Bad", quantity=1, unit_amount=bad_unit)

    def test_external_id_enforces_max_length_128(self, monkeypatch: pytest.MonkeyPatch) -> None:
        called = False

        def fail_if_called(self: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal called
            called = True
            raise AssertionError("HTTP must not be called for oversized external_id")

        monkeypatch.setattr(requests.Session, "request", fail_if_called)
        tool = PaymosPaymentTool(api_key=PAYMENT_KEY, api_secret=PAYMENT_SECRET)

        with pytest.raises(PaymosConfigurationError, match="128"):
            tool._run(action="create_payment_channel", project_id="prj_1", external_id="x" * 129)
        with pytest.raises(ValueError, match="arguments validation failed"):
            tool.run(action="create_payment_channel", project_id="prj_1", external_id="x" * 129)
        assert called is False

    def test_redirects_are_never_followed(self) -> None:
        hits: list[str] = []

        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/redirected-target")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            tool = PaymosPaymentTool(
                api_key=PAYMENT_KEY,
                api_secret=PAYMENT_SECRET,
                base_url=f"http://{host}:{port}",
                allow_insecure_http=True,
            )
            with pytest.raises(PaymosApiError) as exc_info:
                tool._run(action="get_invoice", invoice_id="inv_1")

            assert exc_info.value.status == 302
            assert hits == ["/v1/invoices/inv_1"]
        finally:
            server.shutdown()
            server.server_close()

    def test_oversized_content_length_rejected_without_reading_body(self) -> None:
        class OversizedHeaderHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(MAX_RESPONSE_BYTES + 1))
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), OversizedHeaderHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            tool = PaymosPaymentTool(
                api_key=PAYMENT_KEY,
                api_secret=PAYMENT_SECRET,
                base_url=f"http://{host}:{port}",
                allow_insecure_http=True,
            )
            with pytest.raises(PaymosError, match="maximum allowed size"):
                tool._run(action="get_invoice", invoice_id="inv_big_cl")
        finally:
            server.shutdown()
            server.server_close()

    def test_oversized_chunked_stream_rejected(self) -> None:
        class OversizedChunkedHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                chunk = b"a" * 32_768
                header = f"{len(chunk):x}\r\n".encode("ascii")
                written = 0
                try:
                    while written <= MAX_RESPONSE_BYTES + 65_536:
                        self.wfile.write(header + chunk + b"\r\n")
                        self.wfile.flush()
                        written += len(chunk)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    # Client closed connection as soon as the cap tripped.
                    pass

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), OversizedChunkedHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            tool = PaymosPaymentTool(
                api_key=PAYMENT_KEY,
                api_secret=PAYMENT_SECRET,
                base_url=f"http://{host}:{port}",
                allow_insecure_http=True,
            )
            with pytest.raises(PaymosError, match="maximum allowed size"):
                tool._run(action="get_invoice", invoice_id="inv_big_stream")
        finally:
            server.shutdown()
            server.server_close()

    def test_streaming_wall_clock_deadline_enforced(self) -> None:
        class SlowStreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                try:
                    for _ in range(10):
                        self.wfile.write(b"1\r\n \r\n")
                        self.wfile.flush()
                        time.sleep(0.08)
                    self.wfile.write(b"2\r\n{}\r\n0\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    pass

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), SlowStreamHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            tool = PaymosPaymentTool(
                api_key=PAYMENT_KEY,
                api_secret=PAYMENT_SECRET,
                base_url=f"http://{host}:{port}",
                timeout=0.2,
                allow_insecure_http=True,
            )
            with pytest.raises(PaymosError, match="timed out"):
                tool._run(action="get_invoice", invoice_id="inv_slow")
        finally:
            server.shutdown()
            server.server_close()

    def test_invalid_utf8_strict_on_2xx_and_replaced_on_non_2xx(self) -> None:
        status_queue = [200, 500]

        class BinaryBodyHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                code = status_queue.pop(0)
                body = b"\xff\xfe" + PAYMENT_SECRET.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), BinaryBodyHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            tool = PaymosPaymentTool(
                api_key=PAYMENT_KEY,
                api_secret=PAYMENT_SECRET,
                base_url=f"http://{host}:{port}",
                allow_insecure_http=True,
            )
            with pytest.raises(PaymosError, match="invalid UTF-8"):
                tool._run(action="get_invoice", invoice_id="inv_bin_200")
            with pytest.raises(PaymosApiError) as exc_info:
                tool._run(action="get_invoice", invoice_id="inv_bin_500")
            assert exc_info.value.status == 500
            assert PAYMENT_SECRET not in str(exc_info.value)
            assert "[REDACTED]" in str(exc_info.value)
        finally:
            server.shutdown()
            server.server_close()
