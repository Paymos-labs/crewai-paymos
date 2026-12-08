# Changelog

All notable changes to `paymos-crewai` are documented in this file.

## [1.0.0] - 2026-12-08

- Initial release of `paymos-crewai` (`paymos_crewai`) for CrewAI (`crewai>=0.100.0`).
- Add canonical Paymos HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{signature}` and `X-Request-Timestamp`), RFC 3986 query/path encoding, webhook signature verification (`WebhookVerifier`), secret redaction, and strict HTTPS `base_url` validation in `paymos_crewai.signing`.
- Add `PaymosPaymentTool` (`crewai.tools.BaseTool`) scoped strictly to Paymos Payment API keys (`pk_live_*` / `pk_test_*`) with typed Pydantic `args_schema` supporting `create_invoice`, `get_invoice`, `list_invoices`, `cancel_invoice`, `create_payment_channel`, and `list_payment_channel_deposits`.
- Add `PaymosBalanceTool` (`crewai.tools.BaseTool`) scoped strictly to Paymos Payout API keys (`rk_live_*` / `rk_test_*`) with read-only actions `get_balances`, `list_withdrawals`, and `get_withdrawal`.
- Add Mintlify documentation page (`docs/crewai-upstream/paymostool.mdx`) ready for upstream `crewAIInc/crewAI` integration docs.
