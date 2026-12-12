# lua-resty-paymos

Official zero-dependency OpenResty / NGINX LuaJIT 2.1 package for [Paymos](https://paymos.io) canonical HMAC-SHA256 Merchant API request signing and hardened RFC 9457 webhook verification.

[Paymos](https://paymos.io) is a custodial crypto payment processor accepting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed asset (`XAUT`) across 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only), with invoice pricing across 45 ISO-4217 fiat currencies or crypto, 1.0% standard incoming processing fee, 0% Paymos withdrawal commission, and a single canonical API origin (`https://api.paymos.io`).

## Highlights & Security Architecture

- **Zero third-party Lua dependencies** — Built strictly on OpenResty built-ins (`resty.sha256`, `resty.string`, `cjson.safe`, `ngx.encode_base64`, `ngx.shared.DICT`) with a pure LuaJIT `bit` FIPS 180-4 SHA-256 and strict RFC 8259 JSON fallback for standalone `luajit` environments. Zero custom OpenSSL FFI bindings and zero OpenSSL 1.1 / 3.x ABI fragility.
- **Canonical Merchant API v1 HMAC-SHA256 request signing** — Produces `Authorization: HMAC-SHA256 <api_key>:<base64>` and `X-Request-Timestamp: <unix>` headers using RFC 3986 sorted query encoding and exact raw body SHA-256 hashing (empty string for body-less requests). Verified against the Paymos SDK conformance test vectors.
- **Strict `X-Webhook-Signature` parser & constant-time verifier** — Parses `t=<unix>,v1=<64-lowercase-hex>` fail-closed (rejects uppercase hex, whitespace, extra `=`, unknown keys, duplicate `t=`, >16 `v1=` entries, and duplicate raw `X-Webhook-Signature` HTTP headers).
- **Zero-downtime secret rotation & zero secret-presence oracle** — Evaluates every configured secret (`1..8` secrets) against every parsed `v1=` digest in constant time without short-circuiting. Unconfigured endpoints execute a constant-time dummy HMAC sweep and emit the exact byte-identical `401 invalid_signature` RFC 9457 response.
- **Strict payload hardening** — Enforces `max_body_bytes` (`1 MiB` default), rejects disk-spooled oversized NGINX request bodies cleanly (`413`), validates strict RFC 3629 UTF-8 bytes, guards JSON nesting depth (`max_depth = 64`) in linear `O(N)` time before decoding, and validates all 18 canonical Paymos webhook event types.
- **Multi-worker NGINX deduplication** — Ships both an atomic `ngx.shared.DICT` shared-memory adapter (`safe_add`/`replace`) and a strictly `O(1)` amortized TTL-bounded in-memory store (`in_flight` / `overloaded` -> `503 Retry-After: 5`, `completed` -> idempotent `200`, `release` never overwrites `completed`).
- **RFC 9457 Problem Details with zero error leaks** — Every HTTP error returns static `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Allow: POST` (`405`), and `Retry-After: 5` (`503`). User `on_event` callbacks run inside `pcall` and never expose Lua errors over HTTP.
- **Linear-time secret redactor** — Scrubs `pk_live_*`/`pk_test_*`, `rk_live_*`/`rk_test_*`, `sk_live_*`/`sk_test_*`, `whsec_*`, `Authorization`, `X-Paymos-*`, and explicit secrets across raw, JSON-escaped (`\uXXXX`, `\u{...}`, `\xXX`, `\/`), and `%XX` forms, plus strips C0, DEL, C1, `U+2028`, and `U+2029` control characters without corrupting valid UTF-8.

## Installation

Install directly from OpenResty Package Manager (OPM):

```bash
opm get Paymos-labs/lua-resty-paymos
```

## Quick Start: NGINX / OpenResty Webhook Endpoint (`content_by_lua_block`)

Declare webhook secret environment variables in NGINX's top-level `main` context (`env ...;`), and configure `client_body_buffer_size` equal to `client_max_body_size` so valid payloads up to `1 MiB` remain in memory without disk spooling:

```nginx
# Required in main context so OpenResty worker processes inherit environment variables
env PAYMOS_WEBHOOK_SECRET_ACTIVE;
env PAYMOS_WEBHOOK_SECRET_PREVIOUS;

http {
    lua_shared_dict paymos_dedup 10m;

    server {
        listen 443 ssl;
        server_name hooks.example.com;

        location = /webhooks/paymos {
            client_body_buffer_size 1m;
            client_max_body_size 1m;

            content_by_lua_block {
                local paymos = require("resty.paymos")

                -- Supports a single whsec_* string or a 1..8 secret array for zero-downtime rotation.
                -- Filter out optional unset/blank rotation secrets before passing to handle_webhook.
                local secrets = {}
                local active = os.getenv("PAYMOS_WEBHOOK_SECRET_ACTIVE")
                local previous = os.getenv("PAYMOS_WEBHOOK_SECRET_PREVIOUS")
                if active and active ~= "" then
                    secrets[#secrets + 1] = active
                end
                if previous and previous ~= "" then
                    secrets[#secrets + 1] = previous
                end

                paymos.handle_webhook({
                    secret = secrets,
                    shared_dict = "paymos_dedup",
                    tolerance_seconds = 300,
                    max_body_bytes = 1048576,
                    max_headers = 100,
                    on_event = function(event, ctx)
                        if event.event_type == "invoice.paid" then
                            ngx.log(ngx.INFO, "Paymos invoice paid: ", event.data.invoice_id)
                        end
                    end,
                    on_error = function(safe_err, event)
                        -- Error strings are automatically redacted before reaching on_error
                        ngx.log(ngx.ERR, "Paymos webhook error: ", tostring(safe_err))
                    end,
                })
            }
        }
    }
}
```

## Edge Gateway Verification (`access_by_lua_block`)

Verify `X-Webhook-Signature` at the NGINX reverse-proxy edge before proxying to an upstream backend. `verify_access` unconditionally strips spoofed client `X-Paymos-*` headers (and underscore variants such as `X_Paymos_Verified`) before validating:

```nginx
# Required in main context
env PAYMOS_WEBHOOK_SECRET;

location = /webhooks/paymos {
    client_body_buffer_size 1m;
    client_max_body_size 1m;

    access_by_lua_block {
        local paymos = require("resty.paymos")

        paymos.verify_access({
            secret = os.getenv("PAYMOS_WEBHOOK_SECRET"),
            tolerance_seconds = 300,
            max_body_bytes = 1048576,
            max_headers = 100,
            verified_header = "X-Paymos-Verified",
            timestamp_header = "X-Paymos-Verified-Timestamp",
        })
    }

    proxy_pass http://billing_upstream;
}
```

## Canonical Merchant API HMAC-SHA256 Request Signing

Sign outbound requests to `https://api.paymos.io` (Payment keys `pk_live_*`/`pk_test_*` for invoices, refunds, and Payment Channels; Payout keys `rk_live_*`/`rk_test_*` for withdrawals and balances; paired with `sk_live_*`/`sk_test_*` secrets):

```lua
local paymos = require("resty.paymos")
local cjson = require("cjson.safe")

local body = cjson.encode({
    project_id = "prj_example",
    amount = "49.00",
    currency = "USD",
    external_order_id = "order-1001",
})

local signed, err = paymos.sign_request_headers({
    api_key = os.getenv("PAYMOS_API_KEY"),
    api_secret = os.getenv("PAYMOS_API_SECRET"),
    method = "POST",
    path = "/v1/invoices",
    body = body,
})
if not signed then
    return ngx.log(ngx.ERR, "signing failed: ", err)
end

-- signed.headers contains:
--   ["Authorization"]       = "HMAC-SHA256 <api_key>:<base64_hmac>"
--   ["X-Request-Timestamp"] = "<unix_seconds>"
```

For `GET` requests with query parameters, pass a Lua table to `query` — `lua-resty-paymos` sorts keys and repeated values in ASCII order and applies RFC 3986 percent-encoding automatically:

```lua
local signed = assert(paymos.sign_request_headers({
    api_key = "pk_test_key",
    api_secret = "sk_test_secret",
    timestamp = 1700000000,
    method = "GET",
    path = "/v1/invoices",
    query = {
        limit = 50,
        project_id = "prj/a",
        status = { "paid_over", "paid" },
    },
}))
-- Canonical signed query: "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
```

## RFC 9457 Error Responses

All error responses from `resty.paymos.nginx` and `resty.paymos.problem` return `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`:

| HTTP Status | `code` | Extra Headers | Trigger |
| --- | --- | --- | --- |
| `405` | `method_not_allowed` | `Allow: POST` | Request method is not `POST` |
| `415` | `unsupported_media_type` | — | Missing or non-JSON `Content-Type` |
| `413` | `payload_too_large` | — | `Content-Length`, body bytes, or disk-spooled body exceeds `max_body_bytes` |
| `408` | `request_timeout` | — | Client body read timed out |
| `401` | `invalid_signature` | — | Missing, duplicate, malformed `X-Webhook-Signature`, unconfigured secret, or HMAC mismatch |
| `401` | `timestamp_skew` | — | `t=` timestamp outside `tolerance_seconds` replay window |
| `400` | `invalid_utf8` | — | Request body contains invalid UTF-8 byte sequences |
| `400` | `invalid_json` | — | Invalid JSON syntax or nesting depth exceeds `max_json_depth` (`64`) |
| `400` | `invalid_payload` | — | Missing/invalid Paymos webhook envelope or unrecognized `event_type` |
| `503` | `event_in_flight` | `Retry-After: 5` | Concurrent delivery of the same `event_id` is currently executing |
| `503` | `webhook_overloaded` | `Retry-After: 5` | Deduplication store / shared-memory zone at capacity |
| `500` | `webhook_handler_error` | — | Unhandled error inside `on_event` (in-flight lock released; static body with zero error leak) |

## Modules

| Module | Purpose |
| --- | --- |
| `resty.paymos` | Main entrypoint (`_VERSION = "1.0.0"`) exporting all submodules and top-level helpers |
| `resty.paymos.constants` | Canonical Paymos assets (4 stablecoins + `XAUT` gold-backed), 13 deposit & 11 withdrawal networks, 45 fiat currencies, 18 webhook event types, and key/ID prefixes |
| `resty.paymos.crypto` | Pure RFC 2104 HMAC-SHA256 (`resty.sha256` + LuaJIT `bit` fallback), constant-time comparison, RFC 3986 encoding, canonical query builder, and API request signer |
| `resty.paymos.webhook` | Strict `X-Webhook-Signature` parser, constant-time dual-`v1=` / multi-secret verifier, UTF-8 validator, linear JSON depth guard, and envelope validator |
| `resty.paymos.dedup` | Atomic `ngx.shared.DICT` multi-worker deduplication adapter and strictly `O(1)` TTL-bounded in-memory store |
| `resty.paymos.problem` | Static RFC 9457 `application/problem+json` builder and `ngx` HTTP responder |
| `resty.paymos.redactor` | Linear-time secret redactor and UTF-8-aware control-character scrubber for logs and telemetry |
| `resty.paymos.nginx` | Drop-in `handle_request` (`content_by_lua_block`) and `verify_access` (`access_by_lua_block`) handlers |

## Running Tests

Run inside OpenResty with a real `ngx.shared.DICT` zone:

```bash
resty --shdict="paymos_dedup 2m" -I lib t/test_paymos.lua
```

Or run under standalone LuaJIT 2.1 (exercises the pure LuaJIT `bit` SHA-256 and pure-Lua JSON fallback):

```bash
LUA_PATH="lib/?.lua;;" luajit t/test_paymos.lua
```

## Documentation & Links

- [Paymos](https://paymos.io) — Crypto payment processing for merchants
- [Paymos Overview](https://paymos.io/docs/overview) — Architecture, authentication, and integration guide
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks) — Event schemas, signing, secret rotation, and retries
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks) — Official server libraries and conformance specification
- [Paymos Supported Currencies & Networks](https://paymos.io/docs/supported-currencies) — Stablecoins, XAUT, mainnet networks, and fiat pricing currencies
- [Paymos Error Codes](https://paymos.io/docs/errors/codes) — Canonical RFC 9457 Problem Details codes

## Security

Report suspected vulnerabilities privately to `security@paymos.io`. See [SECURITY.md](SECURITY.md).

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
