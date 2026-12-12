-- Canonical Paymos platform constants for OpenResty / NGINX LuaJIT.
-- Source of truth: Paymos API v1 contract and supported asset/network catalog.

local type = type
local ipairs = ipairs

local _M = {
    _VERSION = "1.0.0",

    -- Single canonical Paymos API origin (Sandbox and Production are selected by key prefix).
    DEFAULT_BASE_URL = "https://api.paymos.io",
    USER_AGENT = "paymos-openresty/1.0.0",

    -- Canonical HTTP headers & RFC 9457 error type base.
    TIMESTAMP_HEADER = "X-Request-Timestamp",
    WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature",
    PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#",

    -- Hardened webhook verification defaults & bounds.
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300,
    MIN_WEBHOOK_TOLERANCE_SECONDS = 0,
    MAX_WEBHOOK_TOLERANCE_SECONDS = 86400,
    DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1048576,    -- 1 MiB
    MAX_WEBHOOK_MAX_BODY_BYTES = 10485760,       -- 10 MiB
    DEFAULT_JSON_MAX_DEPTH = 64,
    MAX_WEBHOOK_SECRETS = 8,
    MAX_WEBHOOK_SIGNATURES = 16,
    MAX_WEBHOOK_HEADER_LENGTH = 8192,

    -- Deduplication defaults (seconds).
    DEFAULT_DEDUP_IN_FLIGHT_TTL = 300,           -- 5 minutes
    DEFAULT_DEDUP_COMPLETED_TTL = 86400,         -- 24 hours
    DEFAULT_DEDUP_MAX_ENTRIES = 10000,
}

-- 4 accepted stablecoins on Paymos.
-- XAUT is a gold-backed asset and is intentionally listed separately.
_M.STABLECOINS = {
    "USDT",
    "USDC",
    "USD1",
    "DAI",
}

-- 1 accepted gold-backed asset on Paymos.
_M.GOLD_BACKED_ASSETS = {
    "XAUT",
}

-- All 5 accepted crypto assets (4 stablecoins + 1 gold-backed asset).
_M.CRYPTO_ASSETS = {
    "USDT",
    "USDC",
    "USD1",
    "DAI",
    "XAUT",
}

-- All 13 mainnet networks supported for deposits (invoices and Payment Channels).
-- Canonical Tron wire code is "TRC20".
_M.DEPOSIT_NETWORKS = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
}

-- All 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only).
_M.WITHDRAWAL_NETWORKS = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
}

-- Networks supported for deposits only (payouts are rejected).
_M.DEPOSIT_ONLY_NETWORKS = {
    "NEAR",
    "SUI",
}

-- Exact 45 ISO-4217 fiat currency codes supported for Paymos invoice pricing.
_M.FIAT_CURRENCIES = {
    "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "JPY", "PLN",
    "CZK", "DKK", "SEK", "NOK", "HUF", "RUB", "UAH", "GEL", "CNY",
    "HKD", "KRW", "INR", "IDR", "MYR", "PHP", "THB", "VND", "PKR",
    "SGD", "BRL", "MXN", "ARS", "CLP", "TRY", "AED", "ILS", "NGN",
    "ZAR", "BDT", "BHD", "BMD", "KWD", "LKR", "MMK", "SAR", "TWD",
}

-- All 50 invoice pricing currencies (5 crypto assets + 45 ISO-4217 fiat currencies).
_M.CURRENCIES = {}
for _, v in ipairs(_M.CRYPTO_ASSETS) do
    _M.CURRENCIES[#_M.CURRENCIES + 1] = v
end
for _, v in ipairs(_M.FIAT_CURRENCIES) do
    _M.CURRENCIES[#_M.CURRENCIES + 1] = v
end

-- Canonical credential prefixes.
_M.KEY_PREFIXES = {
    payment_live = "pk_live_",
    payment_test = "pk_test_",
    payout_live = "rk_live_",
    payout_test = "rk_test_",
    secret_live = "sk_live_",
    secret_test = "sk_test_",
    webhook_secret = "whsec_",
}

-- Canonical Paymos object identifier prefixes.
_M.OBJECT_PREFIXES = {
    invoice = "inv_",
    withdrawal = "wdr_",
    payment_channel = "pc_",
    payment_channel_deposit = "pcd_",
    event = "evt_",
    project = "prj_",
    price = "price_",
}

-- Invoice statuses (9).
_M.INVOICE_STATUSES = {
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
}

-- Withdrawal and refund statuses (7).
_M.WITHDRAWAL_STATUSES = {
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
}

_M.REFUND_MODES = {
    "full",
    "overpayment",
}

_M.PAYMENT_CHANNEL_STATUSES = {
    "active",
    "blocked",
    "provisioning",
}

_M.PAYMENT_CHANNEL_DEPOSIT_STATUSES = {
    "confirming",
    "reorged",
    "confirmed",
}

-- Invoice webhook event types (9).
_M.INVOICE_WEBHOOK_EVENTS = {
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
}

-- Withdrawal webhook event types (6; refunds also emit withdrawal.* with data.type == "refund").
_M.WITHDRAWAL_WEBHOOK_EVENTS = {
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
}

-- Payment Channel deposit webhook event types (3).
_M.PAYMENT_CHANNEL_WEBHOOK_EVENTS = {
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
}

-- All 18 canonical Paymos webhook event types.
_M.WEBHOOK_EVENTS = {}
for _, v in ipairs(_M.INVOICE_WEBHOOK_EVENTS) do
    _M.WEBHOOK_EVENTS[#_M.WEBHOOK_EVENTS + 1] = v
end
for _, v in ipairs(_M.WITHDRAWAL_WEBHOOK_EVENTS) do
    _M.WEBHOOK_EVENTS[#_M.WEBHOOK_EVENTS + 1] = v
end
for _, v in ipairs(_M.PAYMENT_CHANNEL_WEBHOOK_EVENTS) do
    _M.WEBHOOK_EVENTS[#_M.WEBHOOK_EVENTS + 1] = v
end

-- Private lookup sets (tamper-isolated from caller mutations of exported arrays).
local function make_set(list)
    local set = {}
    for i = 1, #list do
        set[list[i]] = true
    end
    return set
end

local STABLECOIN_SET = make_set(_M.STABLECOINS)
local GOLD_BACKED_SET = make_set(_M.GOLD_BACKED_ASSETS)
local CRYPTO_ASSET_SET = make_set(_M.CRYPTO_ASSETS)
local DEPOSIT_NETWORK_SET = make_set(_M.DEPOSIT_NETWORKS)
local WITHDRAWAL_NETWORK_SET = make_set(_M.WITHDRAWAL_NETWORKS)
local DEPOSIT_ONLY_NETWORK_SET = make_set(_M.DEPOSIT_ONLY_NETWORKS)
local FIAT_CURRENCY_SET = make_set(_M.FIAT_CURRENCIES)
local CURRENCY_SET = make_set(_M.CURRENCIES)
local WEBHOOK_EVENT_SET = make_set(_M.WEBHOOK_EVENTS)

function _M.is_stablecoin(value)
    return type(value) == "string" and STABLECOIN_SET[value] == true
end

function _M.is_gold_backed_asset(value)
    return type(value) == "string" and GOLD_BACKED_SET[value] == true
end

function _M.is_crypto_asset(value)
    return type(value) == "string" and CRYPTO_ASSET_SET[value] == true
end

function _M.is_fiat_currency(value)
    return type(value) == "string" and FIAT_CURRENCY_SET[value] == true
end

function _M.is_currency(value)
    return type(value) == "string" and CURRENCY_SET[value] == true
end

function _M.is_deposit_network(value)
    return type(value) == "string" and DEPOSIT_NETWORK_SET[value] == true
end

function _M.is_withdrawal_network(value)
    return type(value) == "string" and WITHDRAWAL_NETWORK_SET[value] == true
end

function _M.is_deposit_only_network(value)
    return type(value) == "string" and DEPOSIT_ONLY_NETWORK_SET[value] == true
end

function _M.is_webhook_event_type(value)
    return type(value) == "string" and WEBHOOK_EVENT_SET[value] == true
end

return _M
