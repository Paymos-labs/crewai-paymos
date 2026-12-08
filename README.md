# paymos-crewai

Official [CrewAI](https://www.crewai.com/) tool integration for the [Paymos](https://paymos.io) Merchant API.

Give CrewAI agents strictly key-scoped, HMAC-SHA256 authenticated access to Paymos invoicing, static per-customer Payment Channels, confirmed deposit feeds, and read-only balance and withdrawal monitoring.

## Why Paymos for CrewAI Agents

- **Strict key-scope isolation (`pk_*` vs `rk_*`):** Paymos separates **Payment API keys** (`pk_live_*` / `pk_test_*`) from **Payout API keys** (`rk_live_*` / `rk_test_*`). `PaymosPaymentTool` accepts only `pk_*` keys and `PaymosBalanceTool` accepts only `rk_*` keys — mixing scopes fails closed at initialization before any network call.
- **Read-only Payout scope by default:** `PaymosBalanceTool` exposes only `get_balances`, `list_withdrawals`, and `get_withdrawal`. Autonomous agents can monitor liquidity and payout status without ever initiating unguarded outbound transfers.
- **Canonical Paymos HMAC-SHA256 signing:** Signs every request with `Authorization: HMAC-SHA256 {api_key}:{signature}` and `X-Request-Timestamp`, matching all Paymos SDK conformance vectors (including empty-body POST signing, RFC 3986 query sorting, and webhook signature verification via `WebhookVerifier`).
- **Fail-closed security hardening:** Enforces HTTPS on `base_url` by default (rejecting HTTP, embedded userinfo/credentials, and CR/LF or control characters), disables HTTP redirects (`allow_redirects=False`), bounds every request with an explicit timeout (default `30s`), and redacts API secrets from exceptions, `repr()`, and Pydantic dumps.
- **Zero exotic dependencies:** Depends only on `crewai>=0.100.0`, `requests>=2.31.0`, and `pydantic>=2.0.0`.
- **Transparent Paymos product economics:**
  - Custodial crypto payment processor supporting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** and **1 gold-backed asset (`XAUT`)** across **13 deposit networks** (**11 withdrawal networks** — `NEAR` and `Sui` are deposit-only).
  - Unified merchant balance per asset kept separately in the Paymos double-entry ledger, with no reserves, no rolling reserves, and no forced asset conversion. Custodied balances are never lent out, staked, or used to generate yield.
  - Standard incoming processing fee of **1.0%** per settled transfer (configurable `0–100%` pass-through to the payer via `customer_fee_percent`; **0.3%** Enterprise rate available on request).
  - **0% Paymos withdrawal commission** (disclosed, subsidized network fee only; 100% of `amount + fee` returns to the available balance if a payout fails or is cancelled).
  - Automated AML/KYT screening on incoming deposits and outgoing withdrawals in Production (Sandbox is not screened).
  - Self-serve onboarding (~10 minutes to first mainnet payment) with no KYC or KYB documents, questionnaires, or manual approval step gating Sandbox or Production at sign-up. Withdrawal address whitelisting is off by default (opt-in by the merchant Owner; live API payouts require a Payout key IP allowlist while the whitelist is off).

## Installation

```bash
pip install paymos-crewai
```

Requires Python `>=3.10`.

## Configuration

Set environment variables for the scope(s) your CrewAI agents need:

```bash
# Payment scope (PaymosPaymentTool) — pk_live_* (Production) or pk_test_* (Sandbox)
export PAYMOS_PAYMENT_API_KEY="pk_test_..."
export PAYMOS_PAYMENT_API_SECRET="sk_test_..."

# Payout scope (PaymosBalanceTool, read-only) — rk_live_* (Production) or rk_test_* (Sandbox)
export PAYMOS_PAYOUT_API_KEY="rk_test_..."
export PAYMOS_PAYOUT_API_SECRET="sk_test_..."

# Optional custom API base URL (defaults to https://api.paymos.io; HTTPS enforced)
export PAYMOS_API_URL="https://api.paymos.io"
```

## Quickstart

### 1. Create & Track Invoices with `PaymosPaymentTool`

```python
from crewai import Agent, Crew, Task
from paymos_crewai import PaymosPaymentTool

payment_tool = PaymosPaymentTool()

billing_agent = Agent(
    role="Billing Specialist",
    goal="Create Paymos payment invoices and check payment status for customer orders",
    backstory="Automates stablecoin and XAUT invoicing using the Paymos Merchant API.",
    tools=[payment_tool],
    verbose=True,
)

task = Task(
    description=(
        "Create an invoice in project 'prj_01JEXAMPLE' for 47.00 USD with "
        "external_order_id 'order-2026-001' and return the payment_url."
    ),
    agent=billing_agent,
    expected_output="Invoice ID, status, and hosted payment_url",
)

crew = Crew(agents=[billing_agent], tasks=[task], verbose=True)
print(crew.kickoff())
```

### 2. Read-Only Balance & Withdrawal Monitoring with `PaymosBalanceTool`

```python
from crewai import Agent, Crew, Task
from paymos_crewai import PaymosBalanceTool

balance_tool = PaymosBalanceTool()

treasury_agent = Agent(
    role="Treasury Analyst",
    goal="Summarize available merchant balances and recent withdrawal statuses",
    backstory="Monitors Paymos balances using read-only Payout key permissions.",
    tools=[balance_tool],
    verbose=True,
)

task = Task(
    description="Check available Paymos balances and summarize the latest 5 withdrawals.",
    agent=treasury_agent,
    expected_output="Summary of available balances per asset and latest withdrawal statuses",
)

crew = Crew(agents=[treasury_agent], tasks=[task], verbose=True)
print(crew.kickoff())
```

### 3. Direct Tool Execution & Webhook Verification

```python
import json
from paymos_crewai import PaymosPaymentTool, WebhookVerifier

tool = PaymosPaymentTool()
raw_invoice = tool.run(
    action="create_invoice",
    project_id="prj_01JEXAMPLE",
    amount="47.00",
    currency="USD",
    external_order_id="order-2026-001",
    products=[
        {
            "title": "Studio Pro",
            "description": "One-month access",
            "quantity": 2,
            "unit_amount": "23.50",
        }
    ],
)
invoice = json.loads(raw_invoice)
print(invoice["payment_url"])

# Verify incoming Paymos webhooks on your server
verifier = WebhookVerifier(secret="whsec_...")
event = verifier.construct_event(signature_header, raw_body)
```

## Supported Actions

### `PaymosPaymentTool` (`PAYMOS_PAYMENT_API_KEY` / `pk_*`)

| Action | Method & Path | Required Arguments | Optional Arguments |
|---|---|---|---|
| `create_invoice` | `POST /v1/invoices` | `project_id`, `amount`, `currency`, `external_order_id` | `network`, `customer_fee_percent` (`0–100`), `client_id`, `products` (`1–50` items) |
| `get_invoice` | `GET /v1/invoices/{invoice_id}` | `invoice_id` | — |
| `list_invoices` | `GET /v1/invoices` | — | `limit` (`1–100`), `cursor`, `status`, `external_order_id`, `project_id`, `created_from`, `created_to` |
| `cancel_invoice` | `POST /v1/invoices/{invoice_id}/cancel` | `invoice_id`, `reason` (`1–500` chars) | — |
| `create_payment_channel` | `POST /v1/payment-channels` | `project_id`, `external_id` | — |
| `list_payment_channel_deposits` | `GET /v1/payment-channel-deposits` | — | `limit` (`1–100`), `cursor`, `project_id`, `payment_channel_id`, `confirmed_from` |

### `PaymosBalanceTool` (`PAYMOS_PAYOUT_API_KEY` / `rk_*`, Read-Only)

| Action | Method & Path | Required Arguments | Optional Arguments |
|---|---|---|---|
| `get_balances` | `GET /v1/balances` | — | — |
| `list_withdrawals` | `GET /v1/withdrawals` | — | `limit` (`1–100`), `cursor`, `status`, `external_order_id`, `created_from`, `created_to` |
| `get_withdrawal` | `GET /v1/withdrawals/{withdrawal_id}` | `withdrawal_id` | — |

## Upstream CrewAI Documentation

This repository also includes a ready-to-submit Mintlify documentation page for `crewAIInc/crewAI` (`docs/edge/en/tools/integration/`) at [`docs/crewai-upstream/paymostool.mdx`](docs/crewai-upstream/paymostool.mdx).

## Documentation, Pricing & Video Walkthroughs

- **Paymos Overview Docs:** https://paymos.io/docs/overview
- **Paymos Server SDKs & API Docs:** https://paymos.io/docs/server-sdks
- **Paymos Pricing:** https://paymos.io/pricing
- **Paymos Website:** https://paymos.io
- **YouTube (`@paymos_io`):**
  - [Paymos Overview (`1%` flat, `0%` chargebacks)](https://www.youtube.com/watch?v=SU3B0VGn7ng)
  - [API Quickstart — HMAC Webhooks in 10 Minutes](https://www.youtube.com/watch?v=aHQfHszuRBo)
  - [Invoices vs Payment Channels](https://www.youtube.com/watch?v=surOI3UMCUg)
  - [Paymos MCP for AI Agents](https://www.youtube.com/watch?v=t-TnBU5qAg4)
  - [Team Roles, Whitelists & Mass Payouts](https://www.youtube.com/watch?v=WoKXBUZLeFI)
- **Support:** support@paymos.io

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
