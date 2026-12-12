-- Drop-in OpenResty / NGINX webhook endpoint (`content_by_lua_block`) and edge gateway
-- verifier (`access_by_lua_block`) for Paymos webhooks.
--
-- Security guarantees:
--   - POST-only enforcement (HTTP 405 with `Allow: POST`)
--   - Strict JSON Content-Type enforcement (HTTP 415)
--   - Content-Length & in-memory body bounds; rejects disk-spooled oversized bodies cleanly (HTTP 413)
--   - Rejects duplicate X-Webhook-Signature headers (`type(sig) == "table"`) with HTTP 401
--   - Zero secret-presence oracle (identical 401 + constant-time dummy HMAC when unconfigured)
--   - Strict UTF-8, linear JSON depth guard, and 18 canonical Paymos event envelope validation (HTTP 400)
--   - Atomic `ngx.shared.DICT` or O(1) memory deduplication (completed -> 200, in_flight/overloaded -> 503 Retry-After: 5)
--   - `pcall`-wrapped `on_event` callback: releases `in_flight` on failure, emits static RFC 9457 500 with ZERO error leak

local constants = require("resty.paymos.constants")
local crypto = require("resty.paymos.crypto")
local dedup_mod = require("resty.paymos.dedup")
local problem = require("resty.paymos.problem")
local redactor = require("resty.paymos.redactor")
local webhook = require("resty.paymos.webhook")

local type = type
local pairs = pairs
local pcall = pcall
local tostring = tostring
local tonumber = tonumber
local floor = math.floor
local abs = math.abs
local find = string.find
local gsub = string.gsub
local match = string.match
local sub = string.sub
local format = string.format

local to_ascii_lower = crypto.to_ascii_lower
local MAX_SAFE_INTEGER = 9007199254740991
local DEFAULT_MAX_HEADERS = 100
local MAX_HEADERS_LIMIT = 1000
local DEFAULT_VERIFIED_HEADER = "X-Paymos-Verified"
local DEFAULT_TIMESTAMP_HEADER = "X-Paymos-Verified-Timestamp"

local _M = {
    _VERSION = constants._VERSION,
}

local RESERVED_HEADERS = {
    ["content-type"] = true,
    ["content-length"] = true,
    ["transfer-encoding"] = true,
    ["connection"] = true,
    ["host"] = true,
    ["authorization"] = true,
    ["cookie"] = true,
    ["set-cookie"] = true,
}

local function is_valid_header_token(name)
    return type(name) == "string" and #name > 0 and #name <= 128
        and match(name, "^[!#$%%&'*+%-.^_`|~0-9A-Za-z]+$") ~= nil
end

local function resolve_ngx(opts)
    if type(opts) == "table" and type(opts.ngx) == "table" then
        return opts.ngx
    end
    return rawget(_G, "ngx")
end

local function normalize_header_name(name)
    return (gsub(to_ascii_lower(name), "_", "-"))
end

local function format_safe_int(v)
    if v == 0 then
        v = 0
    end
    return format("%.0f", v)
end

local function resolve_max_headers(opts)
    local max_headers = opts.max_headers
    if max_headers == nil then
        return DEFAULT_MAX_HEADERS
    end
    if type(max_headers) ~= "number" or max_headers ~= max_headers
        or floor(max_headers) ~= max_headers or max_headers < 1 or max_headers > MAX_HEADERS_LIMIT
    then
        return nil
    end
    return max_headers
end

-- Retrieves a header from `ngx.req.get_headers()` safely in both real OpenResty and plain Lua tables.
-- Normalizes `_` to `-` so `X-Webhook-Signature` + `X_Webhook_Signature` collides as a duplicate header.
-- Returns `value, is_duplicate`.
local function get_header_checked(headers, header_name)
    if type(headers) ~= "table" then
        return nil, false
    end
    local norm_target = normalize_header_name(header_name)
    local found_val = nil
    local found_count = 0

    for k, v in pairs(headers) do
        if type(k) == "string" and normalize_header_name(k) == norm_target then
            found_count = found_count + 1
            if found_count > 1 then
                return v, true
            end
            found_val = v
        end
    end

    if found_count == 0 then
        -- Fallback for metatable-backed lazy lookup if pairs() yielded nothing.
        local direct = headers[header_name]
        if direct == nil then
            direct = headers[norm_target]
        end
        if direct ~= nil then
            found_val = direct
        end
    end

    if type(found_val) == "table" then
        return found_val, true
    end
    return found_val, false
end

local function clear_header_and_variants(g, name)
    if type(g.req.clear_header) ~= "function" or type(name) ~= "string" or #name == 0 then
        return
    end
    g.req.clear_header(name)
    local underscored = gsub(name, "%-", "_")
    if underscored ~= name then
        g.req.clear_header(underscored)
    end
    local hyphenated = gsub(name, "_", "-")
    if hyphenated ~= name and hyphenated ~= underscored then
        g.req.clear_header(hyphenated)
    end
end

local function is_json_content_type(ct_header, is_dup)
    if is_dup or type(ct_header) ~= "string" then
        return false
    end
    local semi = find(ct_header, ";", 1, true)
    local raw_media = semi and sub(ct_header, 1, semi - 1) or ct_header
    local trimmed = match(raw_media, "^%s*(.-)%s*$")
    local lower = to_ascii_lower(trimmed)
    if lower == "application/json" then
        return true
    end
    -- Structured JSON media type: application/<token>+json
    if sub(lower, 1, 12) == "application/" and sub(lower, -5) == "+json" then
        local subtype = sub(lower, 13, -6)
        if #subtype > 0 and match(subtype, "^[a-z0-9!#$&^_.+%-]+$") then
            return true
        end
    end
    return false
end

local function resolve_now_seconds(opts, g)
    if type(opts.now_seconds) == "function" then
        local ok, val = pcall(opts.now_seconds)
        if not ok then
            return nil
        end
        return val
    elseif opts.now_seconds ~= nil then
        return opts.now_seconds
    end
    if type(g.time) == "function" then
        return g.time()
    end
    if type(g.now) == "function" then
        return floor(g.now())
    end
    return os.time()
end

local function resolve_dedup_store(opts, g)
    if opts.dedup == false then
        return nil, nil
    end
    if type(opts.dedup) == "table" then
        if type(opts.dedup.try_start) ~= "function"
            or type(opts.dedup.mark_completed) ~= "function"
            or type(opts.dedup.release) ~= "function"
        then
            return nil, "dedup store must implement try_start, mark_completed, and release."
        end
        return opts.dedup, nil
    end
    if opts.shared_dict ~= nil then
        return dedup_mod.new_shared_dict(opts.shared_dict, {
            ngx = g,
            prefix = opts.dedup_prefix,
            in_flight_ttl = opts.dedup_in_flight_ttl,
            completed_ttl = opts.dedup_completed_ttl,
        })
    end
    return nil, nil
end

local function invoke_on_error(opts, err_info, event, secrets)
    if type(opts.on_error) ~= "function" then
        return
    end
    local safe_info = err_info
    if type(err_info) == "string" then
        safe_info = redactor.redact_secrets(err_info, secrets)
    elseif type(err_info) == "table" then
        safe_info = redactor.redact_table(err_info, secrets)
    end
    pcall(opts.on_error, safe_info, event)
end

local function classify_read_body_error(err_msg)
    if type(err_msg) == "string" then
        local lower = to_ascii_lower(err_msg)
        if find(lower, "too large", 1, true) or find(lower, "body size", 1, true) or find(lower, "413", 1, true) then
            return "payload_too_large"
        end
        if find(lower, "timeout", 1, true) or find(lower, "timed out", 1, true) then
            return "request_timeout"
        end
    end
    return "invalid_payload"
end

-- Shared core verification pipeline for both `content_by_lua_block` and `access_by_lua_block`.
local function verify_ngx_request(opts, g, pre_headers, pre_hdr_err)
    local max_body_bytes = opts.max_body_bytes
    if max_body_bytes == nil then
        max_body_bytes = constants.DEFAULT_WEBHOOK_MAX_BODY_BYTES
    end
    if type(max_body_bytes) ~= "number" or floor(max_body_bytes) ~= max_body_bytes
        or max_body_bytes < 1 or max_body_bytes > constants.MAX_WEBHOOK_MAX_BODY_BYTES
    then
        return nil, "webhook_handler_error"
    end

    local tolerance = opts.tolerance_seconds
    if tolerance == nil then
        tolerance = constants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    end
    if type(tolerance) ~= "number" or floor(tolerance) ~= tolerance
        or tolerance < constants.MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance > constants.MAX_WEBHOOK_TOLERANCE_SECONDS
    then
        return nil, "webhook_handler_error"
    end

    local sig_header_name = opts.signature_header or constants.WEBHOOK_SIGNATURE_HEADER
    if not is_valid_header_token(sig_header_name) then
        return nil, "webhook_handler_error"
    end

    local max_json_depth
    if opts.max_json_depth == nil then
        max_json_depth = constants.DEFAULT_JSON_MAX_DEPTH
    else
        max_json_depth = opts.max_json_depth
    end
    if type(max_json_depth) ~= "number" or max_json_depth ~= max_json_depth
        or floor(max_json_depth) ~= max_json_depth
        or max_json_depth < 1 or max_json_depth > 512
    then
        return nil, "webhook_handler_error"
    end

    local max_headers = resolve_max_headers(opts)
    if not max_headers then
        return nil, "webhook_handler_error"
    end

    -- 1. Enforce POST method (405 Allow: POST).
    local method = g.req.get_method()
    if method ~= "POST" then
        return nil, "method_not_allowed"
    end

    -- Fail closed BEFORE secret lookup when request headers exceed max_headers (prevents truncation smuggling).
    local headers, hdr_err
    if pre_headers ~= nil or pre_hdr_err ~= nil then
        headers, hdr_err = pre_headers, pre_hdr_err
    else
        headers, hdr_err = g.req.get_headers(max_headers, true)
    end
    if hdr_err == "truncated" then
        return nil, "invalid_payload"
    end

    -- 2. Enforce JSON Content-Type (415 Unsupported Media Type).
    if opts.require_json_content_type ~= false then
        local ct, ct_dup = get_header_checked(headers, "Content-Type")
        if not is_json_content_type(ct, ct_dup) then
            return nil, "unsupported_media_type"
        end
    end

    -- 3. Pre-check Content-Length & Transfer-Encoding smuggling (413 / 400).
    local cl, cl_dup = get_header_checked(headers, "Content-Length")
    local te, te_dup = get_header_checked(headers, "Transfer-Encoding")
    if cl_dup then
        return nil, "invalid_payload"
    end
    if cl ~= nil and (te ~= nil or te_dup) then
        return nil, "invalid_payload"
    end
    local parsed_cl = nil
    if cl ~= nil then
        if type(cl) ~= "string" then
            return nil, "invalid_payload"
        end
        local trimmed_cl = match(cl, "^%s*(.-)%s*$")
        if not match(trimmed_cl, "^[0-9]+$") then
            return nil, "invalid_payload"
        end
        parsed_cl = tonumber(trimmed_cl)
        if not parsed_cl or parsed_cl > max_body_bytes then
            return nil, "payload_too_large"
        end
    end

    -- 4. Reject duplicate, missing, or malformed X-Webhook-Signature and timestamp skew
    --    BEFORE resolving signing secret (zero secret-presence oracle).
    local raw_sig, sig_dup = get_header_checked(headers, sig_header_name)
    if sig_dup then
        return nil, "invalid_signature"
    end
    local parsed_hdr = webhook.parse_signature_header(raw_sig)
    if not parsed_hdr then
        return nil, "invalid_signature"
    end

    local now_sec = resolve_now_seconds(opts, g)
    if type(now_sec) ~= "number" or now_sec ~= now_sec
        or now_sec < 0 or now_sec > MAX_SAFE_INTEGER or floor(now_sec) ~= now_sec
    then
        return nil, "invalid_signature"
    end
    if abs(now_sec - parsed_hdr.timestamp) > tolerance then
        return nil, "timestamp_skew"
    end

    -- 5. Read exact raw request body strictly from NGINX memory buffer.
    --    Never read arbitrary disk temp files if NGINX spooled an oversized payload.
    local read_ok, read_err = pcall(g.req.read_body)
    if not read_ok then
        return nil, classify_read_body_error(read_err)
    end

    local raw_body = g.req.get_body_data()
    if raw_body == nil then
        if type(g.req.get_body_file) == "function" then
            local body_file = g.req.get_body_file()
            if body_file ~= nil and body_file ~= "" then
                return nil, "payload_too_large"
            end
        end
        raw_body = ""
    end

    if type(raw_body) ~= "string" then
        return nil, "invalid_payload"
    end
    if #raw_body > max_body_bytes then
        return nil, "payload_too_large"
    end
    if parsed_cl ~= nil and #raw_body ~= parsed_cl then
        return nil, "invalid_payload"
    end

    -- 6. Resolve signing secret(s) AFTER syntax, timestamp, and body bounds checks.
    --    Unconfigured or erroring resolvers still run constant-time dummy HMAC inside webhook.verify().
    local resolved_secret = opts.secret
    if type(resolved_secret) == "function" then
        local sok, sval = pcall(resolved_secret, g)
        if sok then
            resolved_secret = sval
        else
            resolved_secret = nil
        end
    end

    -- 7. Constant-time HMAC-SHA256 verification over exact raw body bytes.
    local verification = webhook.verify({
        secret = resolved_secret,
        signature_header = raw_sig,
        raw_body = raw_body,
        now_seconds = now_sec,
        tolerance_seconds = tolerance,
        max_body_bytes = max_body_bytes,
    })

    if not verification.valid then
        if verification.reason == "timestamp_skew" then
            return nil, "timestamp_skew"
        elseif verification.reason == "payload_too_large" then
            return nil, "payload_too_large"
        end
        return nil, "invalid_signature"
    end

    local normalized_secrets = webhook.normalize_secrets(resolved_secret) or {}

    return {
        raw_body = raw_body,
        verification = verification,
        max_json_depth = max_json_depth,
        max_body_bytes = max_body_bytes,
        secrets = normalized_secrets,
    }, nil
end

-- Drop-in OpenResty `content_by_lua_block` Paymos webhook handler.
function _M.handle_request(opts)
    local g = resolve_ngx(opts)
    if not g then
        return nil, "ngx context is not available."
    end
    if type(opts) ~= "table" then
        return problem.send_ngx("webhook_handler_error", nil, g)
    end

    local store, store_err = resolve_dedup_store(opts, g)
    if store_err then
        invoke_on_error(opts, store_err, nil, nil)
        return problem.send_ngx("webhook_handler_error", nil, g)
    end

    local verified, problem_code = verify_ngx_request(opts, g)
    if not verified then
        return problem.send_ngx(problem_code, nil, g)
    end

    -- 8. Strictly validate UTF-8, JSON depth, JSON syntax, and canonical 18-event envelope.
    local event, perr = webhook.parse_payload(verified.raw_body, {
        allow_unknown_event_types = opts.allow_unknown_event_types == true,
        max_json_depth = verified.max_json_depth,
        max_body_bytes = verified.max_body_bytes,
    })
    if not event then
        local code = (type(perr) == "table" and perr.code) or "invalid_payload"
        return problem.send_ngx(code, nil, g)
    end

    -- 9. Deduplicate on signed event.event_id with lock ownership token.
    local claimed = false
    local lock_token = nil
    if store then
        local ok_start, state, token_or_err = pcall(store.try_start, store, event.event_id)
        if not ok_start or state == nil then
            invoke_on_error(opts, token_or_err or state or "dedup try_start failed", event, verified.secrets)
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
        if state == dedup_mod.STATE_COMPLETED then
            return problem.send_json_ngx(200, '{"received":true,"duplicate":true}', g)
        elseif state == dedup_mod.STATE_IN_FLIGHT then
            return problem.send_ngx("event_in_flight", nil, g)
        elseif state == dedup_mod.STATE_OVERLOADED then
            return problem.send_ngx("webhook_overloaded", nil, g)
        elseif state ~= dedup_mod.STATE_ACQUIRED then
            invoke_on_error(opts, "unexpected dedup state", event, verified.secrets)
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
        claimed = true
        lock_token = token_or_err
    end

    -- 10. Invoke user `on_event(event, ctx)` callback inside `pcall`.
    --     On failure: release ONLY our owned `in_flight` lock token and return static RFC 9457 500 with ZERO error leak.
    local ctx = {
        raw_body = verified.raw_body,
        verification = verified.verification,
    }

    if type(opts.on_event) == "function" then
        local call_ok, ret, ret_err = pcall(opts.on_event, event, ctx)
        if not call_ok or ret == false then
            if store and claimed then
                pcall(store.release, store, event.event_id, lock_token)
            end
            local err_detail = not call_ok and tostring(ret) or tostring(ret_err or "on_event returned false")
            invoke_on_error(opts, err_detail, event, verified.secrets)
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
    end

    if store and claimed then
        local ok_mark, mark_ok, mark_err = pcall(store.mark_completed, store, event.event_id)
        if not ok_mark or mark_ok == nil then
            invoke_on_error(opts, mark_err or mark_ok or "dedup mark_completed failed", event, verified.secrets)
        end
    end

    return problem.send_json_ngx(200, '{"received":true,"duplicate":false}', g)
end

-- Drop-in OpenResty `access_by_lua_block` reverse-proxy edge gateway verifier.
-- Unconditionally strips spoofed client verification headers (including underscore variants
-- and all incoming `X-Paymos-*` headers except any custom `signature_header`) at entry before
-- checking method/body/signature, verifies HMAC-SHA256 (and optional JSON envelope), sets
-- trusted upstream headers, and returns `true, verification, event` so NGINX continues to `proxy_pass`.
function _M.verify_access(opts)
    local g = resolve_ngx(opts)
    if not g then
        return nil, "ngx context is not available."
    end

    local opts_tbl = type(opts) == "table" and opts or {}
    local sig_header_name = (type(opts_tbl.signature_header) == "string" and #opts_tbl.signature_header > 0)
        and opts_tbl.signature_header or constants.WEBHOOK_SIGNATURE_HEADER
    local sig_norm = normalize_header_name(sig_header_name)

    local verified_header = opts_tbl.verified_header
    if verified_header == nil then
        verified_header = DEFAULT_VERIFIED_HEADER
    end
    local ts_header = opts_tbl.timestamp_header
    if ts_header == nil or ts_header == "" then
        ts_header = false
    end

    local max_headers = resolve_max_headers(opts_tbl)
    local fetch_limit = max_headers or DEFAULT_MAX_HEADERS

    local vh_norm = (type(verified_header) == "string" and #verified_header > 0)
        and normalize_header_name(verified_header) or nil
    local th_norm = (type(ts_header) == "string" and #ts_header > 0)
        and normalize_header_name(ts_header) or nil

    -- Unconditionally strip spoofed verification headers & all incoming `X-Paymos-*` headers
    -- (plus mixed `-`/`_` variants of custom verified/timestamp headers) BEFORE any validation or early exit.
    local raw_hdrs, raw_err = g.req.get_headers(fetch_limit, true)
    if vh_norm and vh_norm ~= sig_norm then
        clear_header_and_variants(g, verified_header)
    end
    if th_norm and th_norm ~= sig_norm then
        clear_header_and_variants(g, ts_header)
    end
    if normalize_header_name(DEFAULT_VERIFIED_HEADER) ~= sig_norm then
        clear_header_and_variants(g, DEFAULT_VERIFIED_HEADER)
    end
    if normalize_header_name(DEFAULT_TIMESTAMP_HEADER) ~= sig_norm then
        clear_header_and_variants(g, DEFAULT_TIMESTAMP_HEADER)
    end
    if type(raw_hdrs) == "table" then
        local to_clear = {}
        local n_clear = 0
        for k in pairs(raw_hdrs) do
            if type(k) == "string" then
                local kn = normalize_header_name(k)
                if (sub(kn, 1, 9) == "x-paymos-" or kn == vh_norm or kn == th_norm)
                    and kn ~= sig_norm
                then
                    n_clear = n_clear + 1
                    to_clear[n_clear] = k
                end
            end
        end
        for i = 1, n_clear do
            local key = to_clear[i]
            clear_header_and_variants(g, key)
            raw_hdrs[key] = nil
        end
    end

    if type(opts) ~= "table" or not max_headers then
        return problem.send_ngx("webhook_handler_error", nil, g)
    end

    if verified_header ~= false then
        if not is_valid_header_token(verified_header) then
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
        if vh_norm == sig_norm or RESERVED_HEADERS[vh_norm] then
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
    end

    if ts_header ~= false then
        if not is_valid_header_token(ts_header) then
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
        if th_norm == sig_norm or RESERVED_HEADERS[th_norm]
            or (verified_header ~= false and th_norm == vh_norm)
        then
            return problem.send_ngx("webhook_handler_error", nil, g)
        end
    end

    -- Pass already-fetched (cleaned) headers into verify_ngx_request so get_headers is called once
    -- and method ~= "POST" (405) is checked before truncation (400), consistent with handle_request.
    local verified, problem_code = verify_ngx_request(opts, g, raw_hdrs, raw_err)
    if not verified then
        return problem.send_ngx(problem_code, nil, g)
    end

    local event = nil
    if opts.validate_payload ~= false then
        local parsed_evt, perr = webhook.parse_payload(verified.raw_body, {
            allow_unknown_event_types = opts.allow_unknown_event_types == true,
            max_json_depth = verified.max_json_depth,
            max_body_bytes = verified.max_body_bytes,
        })
        if not parsed_evt then
            local code = (type(perr) == "table" and perr.code) or "invalid_payload"
            return problem.send_ngx(code, nil, g)
        end
        event = parsed_evt
    end

    if verified_header ~= false and type(g.req.set_header) == "function" then
        g.req.set_header(verified_header, "true")
    end
    if ts_header ~= false and type(g.req.set_header) == "function" then
        g.req.set_header(ts_header, format_safe_int(verified.verification.timestamp))
    end

    return true, verified.verification, event
end

return _M
