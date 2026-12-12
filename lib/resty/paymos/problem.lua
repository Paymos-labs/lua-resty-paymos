-- Canonical RFC 9457 Problem Details builder and OpenResty / NGINX responder.
-- Every HTTP error response is strictly static (zero dynamic error message leaks)
-- and emits Content-Type: application/problem+json; charset=utf-8,
-- X-Content-Type-Options: nosniff, and Cache-Control: no-store.

local constants = require("resty.paymos.constants")

local type = type
local pairs = pairs
local find = string.find
local match = string.match
local gsub = string.gsub
local format = string.format
local concat = table.concat
local pcall = pcall

local ok_cjson, cjson_safe = pcall(require, "cjson.safe")
if not ok_cjson then
    cjson_safe = nil
end

local PROBLEM_TYPE_BASE = constants.PROBLEM_TYPE_BASE

local _M = {
    _VERSION = constants._VERSION,
    CONTENT_TYPE = "application/problem+json; charset=utf-8",
    JSON_CONTENT_TYPE = "application/json; charset=utf-8",
}

local CATALOG = {
    method_not_allowed = {
        type = PROBLEM_TYPE_BASE .. "method_not_allowed",
        title = "Method Not Allowed",
        status = 405,
        detail = "Paymos webhook endpoint only accepts POST requests.",
        code = "method_not_allowed",
    },
    unsupported_media_type = {
        type = PROBLEM_TYPE_BASE .. "unsupported_media_type",
        title = "Unsupported Media Type",
        status = 415,
        detail = "Paymos webhook endpoint requires Content-Type: application/json.",
        code = "unsupported_media_type",
    },
    request_timeout = {
        type = PROBLEM_TYPE_BASE .. "request_timeout",
        title = "Request Timeout",
        status = 408,
        detail = "Webhook request body read timed out.",
        code = "request_timeout",
    },
    invalid_signature = {
        type = PROBLEM_TYPE_BASE .. "invalid_signature",
        title = "Unauthorized",
        status = 401,
        detail = "Webhook signature verification failed.",
        code = "invalid_signature",
    },
    timestamp_skew = {
        type = PROBLEM_TYPE_BASE .. "timestamp_skew",
        title = "Unauthorized",
        status = 401,
        detail = "Webhook timestamp is outside the allowed replay window.",
        code = "timestamp_skew",
    },
    payload_too_large = {
        type = PROBLEM_TYPE_BASE .. "payload_too_large",
        title = "Payload Too Large",
        status = 413,
        detail = "Webhook payload exceeds the maximum allowed size.",
        code = "payload_too_large",
    },
    invalid_utf8 = {
        type = PROBLEM_TYPE_BASE .. "invalid_utf8",
        title = "Bad Request",
        status = 400,
        detail = "Webhook body is not valid UTF-8.",
        code = "invalid_utf8",
    },
    invalid_json = {
        type = PROBLEM_TYPE_BASE .. "invalid_json",
        title = "Bad Request",
        status = 400,
        detail = "Webhook body is not valid JSON.",
        code = "invalid_json",
    },
    invalid_payload = {
        type = PROBLEM_TYPE_BASE .. "invalid_payload",
        title = "Bad Request",
        status = 400,
        detail = "Invalid webhook payload.",
        code = "invalid_payload",
    },
    event_in_flight = {
        type = PROBLEM_TYPE_BASE .. "event_in_flight",
        title = "Service Unavailable",
        status = 503,
        detail = "Webhook event is already being processed; retry shortly.",
        code = "event_in_flight",
    },
    webhook_overloaded = {
        type = PROBLEM_TYPE_BASE .. "webhook_overloaded",
        title = "Service Unavailable",
        status = 503,
        detail = "Webhook processor is temporarily at capacity; retry shortly.",
        code = "webhook_overloaded",
    },
    webhook_handler_error = {
        type = PROBLEM_TYPE_BASE .. "webhook_handler_error",
        title = "Internal Server Error",
        status = 500,
        detail = "Webhook handler failed.",
        code = "webhook_handler_error",
    },
}

local function escape_json_string(str)
    return (gsub(str, '[\\"%z\1-\31]', function(c)
        if c == "\\" then
            return "\\\\"
        elseif c == '"' then
            return '\\"'
        elseif c == "\n" then
            return "\\n"
        elseif c == "\r" then
            return "\\r"
        elseif c == "\t" then
            return "\\t"
        else
            return format("\\u%04x", string.byte(c))
        end
    end))
end

-- Deterministic RFC 9457 JSON serializer (works identically with or without cjson).
local function encode_problem_json(spec)
    return concat({
        '{"type":"', escape_json_string(spec.type),
        '","title":"', escape_json_string(spec.title),
        '","status":', tostring(spec.status),
        ',"detail":"', escape_json_string(spec.detail),
        '","code":"', escape_json_string(spec.code),
        '"}',
    })
end

-- Pre-encoded static JSON bodies (zero per-request allocation and byte-identical responses).
local PRE_ENCODED = {}
for code, spec in pairs(CATALOG) do
    PRE_ENCODED[code] = encode_problem_json(spec)
end

-- Returns a fresh copy of the canonical RFC 9457 Problem Details table for `code`.
-- Unknown codes fail closed to `webhook_handler_error` (HTTP 500).
function _M.build(code)
    local spec = (type(code) == "string" and CATALOG[code]) or CATALOG.webhook_handler_error
    return {
        type = spec.type,
        title = spec.title,
        status = spec.status,
        detail = spec.detail,
        code = spec.code,
    }
end

-- Returns the canonical byte-identical RFC 9457 JSON payload and HTTP status code.
function _M.encode_json(code)
    local resolved = (type(code) == "string" and CATALOG[code]) and code or "webhook_handler_error"
    return PRE_ENCODED[resolved], CATALOG[resolved].status
end

local function is_valid_header_name(name)
    return type(name) == "string" and #name > 0 and #name <= 128
        and match(name, "^[!#$%%&'*+%-.^_`|~0-9A-Za-z]+$") ~= nil
end

local function is_safe_header_value(val)
    return type(val) == "string" and #val > 0 and not find(val, "[%z\1-\8\10-\31\127]")
end

local function resolve_ngx(ngx_ref)
    if type(ngx_ref) == "table" then
        return ngx_ref
    end
    return rawget(_G, "ngx")
end

-- Emits an RFC 9457 Problem Details HTTP response via OpenResty `ngx`.
-- Automatically sets `Allow: POST` for 405 and `Retry-After: 5` for 503.
function _M.send_ngx(code, extra_headers, ngx_ref)
    local g = resolve_ngx(ngx_ref)
    if not g then
        return nil, "ngx context is not available."
    end
    local resolved = (type(code) == "string" and CATALOG[code]) and code or "webhook_handler_error"
    local spec = CATALOG[resolved]
    local body = PRE_ENCODED[resolved]

    g.status = spec.status
    g.header["Content-Type"] = _M.CONTENT_TYPE
    g.header["X-Content-Type-Options"] = "nosniff"
    g.header["Cache-Control"] = "no-store"

    if spec.status == 405 then
        g.header["Allow"] = "POST"
    elseif spec.status == 503 then
        g.header["Retry-After"] = "5"
    end

    if type(extra_headers) == "table" then
        for k, v in pairs(extra_headers) do
            if is_valid_header_name(k) and is_safe_header_value(v) then
                g.header[k] = v
            end
        end
    end

    g.print(body)
    return g.exit(spec.status)
end

-- Emits a JSON success response (e.g. HTTP 200 webhook ack) via OpenResty `ngx`.
function _M.send_json_ngx(status, payload, ngx_ref)
    local g = resolve_ngx(ngx_ref)
    if not g then
        return nil, "ngx context is not available."
    end
    local body
    if type(payload) == "string" then
        body = payload
    elseif cjson_safe then
        body = cjson_safe.encode(payload)
    else
        -- Minimal deterministic fallback for { received = bool, duplicate = bool }.
        local parts = {}
        for k, v in pairs(payload) do
            local val_str
            if type(v) == "boolean" then
                val_str = v and "true" or "false"
            elseif type(v) == "number" then
                if v ~= v or v == math.huge or v == -math.huge then
                    val_str = "null"
                else
                    val_str = tostring(v)
                end
            elseif type(v) == "string" then
                val_str = '"' .. escape_json_string(v) .. '"'
            else
                val_str = "null"
            end
            parts[#parts + 1] = '"' .. escape_json_string(tostring(k)) .. '":' .. val_str
        end
        body = "{" .. concat(parts, ",") .. "}"
    end

    g.status = status
    g.header["Content-Type"] = _M.JSON_CONTENT_TYPE
    g.header["X-Content-Type-Options"] = "nosniff"
    g.header["Cache-Control"] = "no-store"
    g.print(body)
    return g.exit(status)
end

return _M
