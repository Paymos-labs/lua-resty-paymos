-- Strict Paymos webhook signature verification, UTF-8 validation, linear JSON depth guard,
-- and canonical 18-event envelope validation for OpenResty / NGINX LuaJIT.

local bit = require("bit")
local constants = require("resty.paymos.constants")
local crypto = require("resty.paymos.crypto")

local byte = string.byte
local char = string.char
local sub = string.sub
local find = string.find
local match = string.match
local format = string.format
local concat = table.concat
local floor = math.floor
local abs = math.abs
local type = type
local pairs = pairs
local tonumber = tonumber
local getmetatable = getmetatable
local setmetatable = setmetatable
local pcall = pcall
local os_time = os.time

local band = bit.band
local bor = bit.bor
local rshift = bit.rshift
local lshift = bit.lshift

local MAX_SAFE_INTEGER = 9007199254740991
local DUMMY_WEBHOOK_SECRET_SENTINEL = "whsec_paymos_constant_time_unconfigured_sentinel"

-- Dedicated strict cjson instance (does not mutate global cjson state for other modules).
local cjson_strict = nil
local cjson_null = nil
local cjson_array_mt = nil

do
    local ok, cjson_safe = pcall(require, "cjson.safe")
    if ok and type(cjson_safe) == "table" then
        if type(cjson_safe.new) == "function" then
            local inst = cjson_safe.new()
            if type(inst.decode_array_with_array_mt) == "function" then
                inst.decode_array_with_array_mt(true)
            end
            if type(inst.decode_invalid_numbers) == "function" then
                inst.decode_invalid_numbers(false)
            end
            cjson_strict = inst
            cjson_null = inst.null
            cjson_array_mt = inst.array_mt
        else
            cjson_strict = cjson_safe
            cjson_null = cjson_safe.null
            cjson_array_mt = cjson_safe.array_mt or cjson_safe.empty_array_mt
        end
    end
end

local PURE_ARRAY_MT = {}
local PURE_JSON_NULL = {}

local _M = {
    _VERSION = constants._VERSION,
    JSON_NULL = cjson_null or PURE_JSON_NULL,
    is_valid_utf8 = crypto.is_valid_utf8,
}

local function format_safe_int(v)
    if v == 0 then
        v = 0 -- Normalize IEEE 754 -0.0 to +0.0 so format("%.0f") never emits "-0".
    end
    return format("%.0f", v)
end

-- ---------------------------------------------------------------------------
-- Helper validators
-- ---------------------------------------------------------------------------

local function is_non_neg_safe_int(v)
    return type(v) == "number" and v == v and v >= 0 and v <= MAX_SAFE_INTEGER and floor(v) == v
end

local function is_lowercase_hex64(str)
    if #str ~= 64 then
        return false
    end
    for i = 1, 64 do
        local b = byte(str, i)
        if not ((b >= 0x30 and b <= 0x39) or (b >= 0x61 and b <= 0x66)) then
            return false
        end
    end
    return true
end

local function has_c0_or_del(str)
    for i = 1, #str do
        local b = byte(str, i)
        if b <= 0x1F or b == 0x7F then
            return true
        end
    end
    return false
end

local function default_now_seconds()
    local g_ngx = rawget(_G, "ngx")
    if g_ngx and type(g_ngx.time) == "function" then
        return g_ngx.time()
    end
    return os_time()
end

-- ---------------------------------------------------------------------------
-- Strict `X-Webhook-Signature` header parser
-- Canonical format: t=<unix>,v1=<64-lowercase-hex>[,v1=<64-lowercase-hex>...]
-- Rejects:
--   - duplicate raw headers (table value from ngx.req.get_headers())
--   - missing/empty/oversized (>8192 bytes) header
--   - ANY whitespace or non-printable ASCII
--   - uppercase hex in v1=
--   - extra '=' inside a segment
--   - unknown keys (only 't' and 'v1' allowed)
--   - duplicate 't=', leading-zero multi-digit 't=', non-integer 't='
--   - 0 or >16 'v1=' entries
-- ---------------------------------------------------------------------------

function _M.parse_signature_header(header)
    if type(header) == "table" then
        return nil, "duplicate_signature_header"
    end
    if type(header) ~= "string" or #header == 0 then
        return nil, "missing_signature"
    end
    local len = #header
    if len > constants.MAX_WEBHOOK_HEADER_LENGTH then
        return nil, "malformed_header"
    end

    -- Reject any whitespace (0x20, \t, \r, \n), control chars, or non-ASCII bytes.
    for i = 1, len do
        local b = byte(header, i)
        if b < 0x21 or b > 0x7E then
            return nil, "malformed_header"
        end
    end

    local timestamp = nil
    local signatures = {}
    local sig_count = 0
    local pos = 1

    while true do
        local comma = find(header, ",", pos, true)
        local seg = comma and sub(header, pos, comma - 1) or sub(header, pos)
        if #seg == 0 then
            return nil, "malformed_header"
        end

        local eq = find(seg, "=", 1, true)
        if not eq or eq == 1 or eq == #seg then
            return nil, "malformed_header"
        end
        -- Reject extra '=' inside segment.
        if find(seg, "=", eq + 1, true) then
            return nil, "malformed_header"
        end

        local key = sub(seg, 1, eq - 1)
        local val = sub(seg, eq + 1)

        if key == "t" then
            if timestamp ~= nil then
                return nil, "malformed_header"
            end
            if val == "0" then
                timestamp = 0
            else
                if #val > 16 or not match(val, "^[1-9][0-9]*$") then
                    return nil, "malformed_header"
                end
                local parsed_ts = tonumber(val)
                if not is_non_neg_safe_int(parsed_ts) then
                    return nil, "malformed_header"
                end
                timestamp = parsed_ts
            end
        elseif key == "v1" then
            if not is_lowercase_hex64(val) then
                return nil, "malformed_header"
            end
            sig_count = sig_count + 1
            if sig_count > constants.MAX_WEBHOOK_SIGNATURES then
                return nil, "malformed_header"
            end
            signatures[sig_count] = val
        else
            -- Strict mode: reject unknown keys.
            return nil, "malformed_header"
        end

        if not comma then
            break
        end
        pos = comma + 1
    end

    if timestamp == nil or sig_count == 0 then
        return nil, "malformed_header"
    end

    return {
        timestamp = timestamp,
        signatures = signatures,
    }
end

-- ---------------------------------------------------------------------------
-- Secret normalization (single string or rotated array of 1..8 secrets)
-- ---------------------------------------------------------------------------

local function is_valid_single_secret(s)
    if type(s) ~= "string" or #s == 0 or not match(s, "%S") then
        return false
    end
    if has_c0_or_del(s) then
        return false
    end
    return true
end

function _M.normalize_secrets(secret_input)
    if type(secret_input) == "string" then
        if not is_valid_single_secret(secret_input) then
            return nil
        end
        return { secret_input }
    end
    if type(secret_input) == "table" then
        local count = 0
        local max_idx = 0
        for k in pairs(secret_input) do
            if type(k) ~= "number" or k ~= k or k < 1 or k > MAX_SAFE_INTEGER or floor(k) ~= k then
                return nil
            end
            count = count + 1
            if k > max_idx then
                max_idx = k
            end
        end
        if count == 0 or max_idx ~= count or count > constants.MAX_WEBHOOK_SECRETS then
            return nil
        end
        local seen = {}
        local out = {}
        local n = 0
        for i = 1, count do
            local item = secret_input[i]
            if not is_valid_single_secret(item) then
                return nil
            end
            if not seen[item] then
                seen[item] = true
                n = n + 1
                out[n] = item
            end
        end
        return n > 0 and out or nil
    end
    return nil
end

-- ---------------------------------------------------------------------------
-- Signing helpers & constant-time HMAC-SHA256 verification
-- ---------------------------------------------------------------------------

function _M.sign_payload(secret, timestamp, raw_body)
    if not is_valid_single_secret(secret) then
        return nil, "Webhook secret must be a non-empty string without control characters."
    end
    if not is_non_neg_safe_int(timestamp) then
        return nil, "Webhook timestamp must be a non-negative integer Unix timestamp."
    end
    if type(raw_body) ~= "string" then
        return nil, "Webhook raw_body must be a string."
    end
    local prefix = format_safe_int(timestamp) .. "."
    return crypto.hmac_sha256_hex_parts(secret, prefix, raw_body)
end

function _M.build_signature_header(secret, timestamp, raw_body, secondary_secret)
    local primary, err = _M.sign_payload(secret, timestamp, raw_body)
    if not primary then
        return nil, err
    end
    local parts = { "t=" .. format_safe_int(timestamp), "v1=" .. primary }
    if secondary_secret ~= nil and secondary_secret ~= "" then
        local secondary, serr = _M.sign_payload(secondary_secret, timestamp, raw_body)
        if not secondary then
            return nil, serr
        end
        parts[3] = "v1=" .. secondary
    end
    return concat(parts, ",")
end

local function perform_dummy_hmac_sweep(timestamp, raw_body, candidate_sigs)
    local prefix = format_safe_int(timestamp) .. "."
    local dummy_expected = crypto.hmac_sha256_hex_parts(DUMMY_WEBHOOK_SECRET_SENTINEL, prefix, raw_body)
    for i = 1, #candidate_sigs do
        crypto.constant_time_equals(candidate_sigs[i], dummy_expected)
    end
end

-- Verifies a Paymos `X-Webhook-Signature` header fail-closed in constant time.
-- Evaluates header syntax and replay window BEFORE checking secret presence, and executes a
-- dummy constant-time HMAC sweep when unconfigured -> zero secret-presence oracle.
function _M.verify(opts)
    if type(opts) ~= "table" then
        return {
            valid = false,
            reason = "invalid_options",
            message = "Webhook verify options must be a table.",
        }
    end

    local raw_body = opts.raw_body
    if type(raw_body) ~= "string" then
        return {
            valid = false,
            reason = "invalid_body",
            message = "Webhook raw_body must be a string.",
        }
    end

    local max_body_bytes = opts.max_body_bytes
    if max_body_bytes == nil then
        max_body_bytes = constants.DEFAULT_WEBHOOK_MAX_BODY_BYTES
    end
    if max_body_bytes ~= false then
        if type(max_body_bytes) ~= "number" or floor(max_body_bytes) ~= max_body_bytes
            or max_body_bytes < 1 or max_body_bytes > constants.MAX_WEBHOOK_MAX_BODY_BYTES
        then
            return {
                valid = false,
                reason = "invalid_max_body_bytes",
                message = "max_body_bytes must be an integer between 1 and 10485760.",
            }
        end
        if #raw_body > max_body_bytes then
            return {
                valid = false,
                reason = "payload_too_large",
                message = "Webhook payload exceeds the maximum allowed size.",
            }
        end
    end

    local tolerance = opts.tolerance_seconds
    if tolerance == nil then
        tolerance = constants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    end
    if type(tolerance) ~= "number" or floor(tolerance) ~= tolerance
        or tolerance < constants.MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance > constants.MAX_WEBHOOK_TOLERANCE_SECONDS
    then
        return {
            valid = false,
            reason = "invalid_tolerance",
            message = "Replay tolerance must be an integer between 0 and 86400 seconds.",
        }
    end

    local now_seconds = opts.now_seconds
    if now_seconds == nil then
        now_seconds = default_now_seconds()
    end
    if not is_non_neg_safe_int(now_seconds) then
        return {
            valid = false,
            reason = "invalid_timestamp",
            message = "Reference Unix timestamp must be a non-negative integer.",
        }
    end

    local parsed, parse_err = _M.parse_signature_header(opts.signature_header)
    if not parsed then
        return {
            valid = false,
            reason = parse_err,
            message = "Invalid or missing X-Webhook-Signature header.",
        }
    end

    local skew_seconds = abs(now_seconds - parsed.timestamp)
    if skew_seconds > tolerance then
        return {
            valid = false,
            reason = "timestamp_skew",
            message = "Webhook timestamp is outside the allowed replay window.",
            timestamp = parsed.timestamp,
            skew_seconds = skew_seconds,
        }
    end

    local secrets = _M.normalize_secrets(opts.secret)
    if not secrets then
        perform_dummy_hmac_sweep(parsed.timestamp, raw_body, parsed.signatures)
        return {
            valid = false,
            reason = "empty_secret",
            message = "Webhook signing secret is required.",
            timestamp = parsed.timestamp,
            skew_seconds = skew_seconds,
        }
    end

    -- Constant-time evaluation over ALL (secret, candidate_sig) pairs with zero early exit.
    local matched_index = nil
    local matched_signature = nil
    local matched_secret_index = nil
    local prefix = format_safe_int(parsed.timestamp) .. "."
    local sigs = parsed.signatures
    local sig_count = #sigs

    for si = 1, #secrets do
        local expected_hex = crypto.hmac_sha256_hex_parts(secrets[si], prefix, raw_body)
        for ci = 1, sig_count do
            local candidate = sigs[ci]
            if crypto.constant_time_equals(candidate, expected_hex) then
                if matched_index == nil then
                    matched_index = ci
                    matched_signature = candidate
                    matched_secret_index = si
                end
            end
        end
    end

    if matched_index ~= nil then
        return {
            valid = true,
            timestamp = parsed.timestamp,
            matched_signature = matched_signature,
            matched_index = matched_index,
            matched_secret_index = matched_secret_index,
            signature_count = sig_count,
            skew_seconds = skew_seconds,
        }
    end

    return {
        valid = false,
        reason = "signature_mismatch",
        message = "Webhook signature did not match payload bytes.",
        timestamp = parsed.timestamp,
        skew_seconds = skew_seconds,
    }
end

-- ---------------------------------------------------------------------------
-- Linear O(N) JSON nesting-depth & structure pre-guard
-- ---------------------------------------------------------------------------

local function utf8_from_codepoint(cp)
    if cp <= 0x7F then
        return char(cp)
    elseif cp <= 0x7FF then
        return char(bor(0xC0, rshift(cp, 6)), bor(0x80, band(cp, 0x3F)))
    elseif cp <= 0xFFFF then
        return char(
            bor(0xE0, rshift(cp, 12)),
            bor(0x80, band(rshift(cp, 6), 0x3F)),
            bor(0x80, band(cp, 0x3F))
        )
    elseif cp <= 0x10FFFF then
        return char(
            bor(0xF0, rshift(cp, 18)),
            bor(0x80, band(rshift(cp, 12), 0x3F)),
            bor(0x80, band(rshift(cp, 6), 0x3F)),
            bor(0x80, band(cp, 0x3F))
        )
    end
    return nil
end

-- Unescapes a raw JSON key string (used only when a top-level key contains '\', e.g. "\u0064ata").
local function unescape_json_key(raw)
    if not find(raw, "\\", 1, true) then
        return raw
    end
    local len = #raw
    local out = {}
    local n = 0
    local i = 1
    while i <= len do
        local b = byte(raw, i)
        if b == 0x5C and i + 1 <= len then
            local esc = byte(raw, i + 1)
            if esc == 0x22 then n = n + 1; out[n] = '"'; i = i + 2
            elseif esc == 0x5C then n = n + 1; out[n] = "\\"; i = i + 2
            elseif esc == 0x2F then n = n + 1; out[n] = "/"; i = i + 2
            elseif esc == 0x62 then n = n + 1; out[n] = "\b"; i = i + 2
            elseif esc == 0x66 then n = n + 1; out[n] = "\f"; i = i + 2
            elseif esc == 0x6E then n = n + 1; out[n] = "\n"; i = i + 2
            elseif esc == 0x72 then n = n + 1; out[n] = "\r"; i = i + 2
            elseif esc == 0x74 then n = n + 1; out[n] = "\t"; i = i + 2
            elseif esc == 0x75 and i + 5 <= len then
                local hex4 = sub(raw, i + 2, i + 5)
                if match(hex4, "^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
                    local cp = tonumber(hex4, 16)
                    i = i + 6
                    if cp >= 0xD800 and cp <= 0xDBFF and sub(raw, i, i + 1) == "\\u" and i + 5 <= len then
                        local low_hex = sub(raw, i + 2, i + 5)
                        if match(low_hex, "^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
                            local low = tonumber(low_hex, 16)
                            if low >= 0xDC00 and low <= 0xDFFF then
                                cp = 0x10000 + lshift(cp - 0xD800, 10) + (low - 0xDC00)
                                i = i + 6
                            end
                        end
                    end
                    local ch = utf8_from_codepoint(cp)
                    if ch then
                        n = n + 1
                        out[n] = ch
                    end
                else
                    return nil
                end
            else
                return nil
            end
        else
            n = n + 1
            out[n] = sub(raw, i, i)
            i = i + 1
        end
    end
    return concat(out)
end

local function is_json_ws(b)
    return b == 0x20 or b == 0x09 or b == 0x0A or b == 0x0D
end

function _M.check_json_depth(json_str, max_depth)
    if type(json_str) ~= "string" then
        return false, "invalid_json"
    end
    local limit
    if max_depth == nil then
        limit = constants.DEFAULT_JSON_MAX_DEPTH
    else
        limit = max_depth
    end
    if type(limit) ~= "number" or limit ~= limit or limit == math.huge or limit == -math.huge
        or floor(limit) ~= limit or limit < 1 or limit > 512
    then
        return false, "invalid_max_depth"
    end

    local len = #json_str
    local i = 1
    while i <= len and is_json_ws(byte(json_str, i)) do
        i = i + 1
    end
    if i > len then
        return false, "invalid_json"
    end

    local first_byte = byte(json_str, i)
    local root_is_object = (first_byte == 0x7B) -- '{'

    local depth = 0
    local in_string = false
    local escaped = false
    -- Track top-level `"data"` property value opening byte so `data: []` (including `\u0064ata: []`)
    -- can never masquerade as `{}`.
    local top_data_is_object = nil
    local expect_top_key = root_is_object
    local cur_key_start = nil
    local waiting_data_colon = false
    local waiting_data_val = false

    while i <= len do
        local b = byte(json_str, i)
        if in_string then
            if escaped then
                escaped = false
            elseif b == 0x5C then -- '\'
                escaped = true
            elseif b == 0x22 then -- '"'
                in_string = false
                if depth == 1 and cur_key_start ~= nil then
                    local raw_key = sub(json_str, cur_key_start, i - 1)
                    local decoded_key = unescape_json_key(raw_key)
                    if decoded_key == "data" then
                        waiting_data_colon = true
                    end
                    cur_key_start = nil
                    expect_top_key = false
                end
            elseif b <= 0x1F then
                return false, "invalid_json"
            end
        else
            if waiting_data_val and not is_json_ws(b) then
                top_data_is_object = (b == 0x7B)
                waiting_data_val = false
            elseif waiting_data_colon and not is_json_ws(b) then
                if b == 0x3A then -- ':'
                    waiting_data_colon = false
                    waiting_data_val = true
                else
                    waiting_data_colon = false
                end
            end

            if b == 0x22 then -- '"'
                in_string = true
                if depth == 1 and expect_top_key then
                    cur_key_start = i + 1
                end
            elseif b == 0x7B or b == 0x5B then -- '{' or '['
                depth = depth + 1
                if depth > limit then
                    return false, "max_depth_exceeded"
                end
                if depth == 1 and b == 0x7B then
                    expect_top_key = true
                end
            elseif b == 0x7D or b == 0x5D then -- '}' or ']'
                depth = depth - 1
                if depth < 0 then
                    return false, "invalid_json"
                end
            elseif b == 0x2C and depth == 1 then -- ','
                expect_top_key = true
            end
        end
        i = i + 1
    end

    if in_string or depth ~= 0 then
        return false, "invalid_json"
    end

    return true, {
        root_is_object = root_is_object,
        top_data_is_object = top_data_is_object,
    }
end

-- ---------------------------------------------------------------------------
-- Pure-Lua strict RFC 8259 JSON decoder fallback (used only when cjson is absent)
-- ---------------------------------------------------------------------------

local function pure_json_decode(str, max_depth)
    local len = #str
    local pos = 1
    local parse_value

    local function skip_ws()
        while pos <= len and is_json_ws(byte(str, pos)) do
            pos = pos + 1
        end
    end

    local function parse_string()
        if byte(str, pos) ~= 0x22 then
            return nil, "expected string"
        end
        pos = pos + 1
        local out = {}
        local n = 0
        while pos <= len do
            local b = byte(str, pos)
            if b == 0x22 then
                pos = pos + 1
                return concat(out)
            elseif b == 0x5C then
                pos = pos + 1
                if pos > len then
                    return nil, "unterminated escape"
                end
                local esc = byte(str, pos)
                pos = pos + 1
                if esc == 0x22 then n = n + 1; out[n] = '"'
                elseif esc == 0x5C then n = n + 1; out[n] = "\\"
                elseif esc == 0x2F then n = n + 1; out[n] = "/"
                elseif esc == 0x62 then n = n + 1; out[n] = "\b"
                elseif esc == 0x66 then n = n + 1; out[n] = "\f"
                elseif esc == 0x6E then n = n + 1; out[n] = "\n"
                elseif esc == 0x72 then n = n + 1; out[n] = "\r"
                elseif esc == 0x74 then n = n + 1; out[n] = "\t"
                elseif esc == 0x75 then
                    if pos + 3 > len then
                        return nil, "short unicode escape"
                    end
                    local hex4 = sub(str, pos, pos + 3)
                    if not match(hex4, "^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
                        return nil, "invalid unicode escape"
                    end
                    local cp = tonumber(hex4, 16)
                    pos = pos + 4
                    if cp >= 0xD800 and cp <= 0xDBFF then
                        if sub(str, pos, pos + 1) ~= "\\u" or pos + 5 > len then
                            return nil, "unpaired high surrogate"
                        end
                        local low_hex = sub(str, pos + 2, pos + 5)
                        if not match(low_hex, "^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
                            return nil, "invalid low surrogate"
                        end
                        local low = tonumber(low_hex, 16)
                        if low < 0xDC00 or low > 0xDFFF then
                            return nil, "invalid surrogate pair"
                        end
                        cp = 0x10000 + lshift(cp - 0xD800, 10) + (low - 0xDC00)
                        pos = pos + 6
                    elseif cp >= 0xDC00 and cp <= 0xDFFF then
                        return nil, "unpaired low surrogate"
                    end
                    n = n + 1
                    out[n] = utf8_from_codepoint(cp)
                else
                    return nil, "invalid escape"
                end
            elseif b <= 0x1F then
                return nil, "unescaped control char"
            else
                n = n + 1
                out[n] = sub(str, pos, pos)
                pos = pos + 1
            end
        end
        return nil, "unterminated string"
    end

    local function parse_number()
        local start_pos = pos
        if byte(str, pos) == 0x2D then
            pos = pos + 1
        end
        if pos > len then
            return nil, "invalid number"
        end
        local b = byte(str, pos)
        if b == 0x30 then
            pos = pos + 1
        elseif b >= 0x31 and b <= 0x39 then
            pos = pos + 1
            while pos <= len and byte(str, pos) >= 0x30 and byte(str, pos) <= 0x39 do
                pos = pos + 1
            end
        else
            return nil, "invalid number"
        end
        if pos <= len and byte(str, pos) == 0x2E then
            pos = pos + 1
            if pos > len or byte(str, pos) < 0x30 or byte(str, pos) > 0x39 then
                return nil, "invalid fraction"
            end
            while pos <= len and byte(str, pos) >= 0x30 and byte(str, pos) <= 0x39 do
                pos = pos + 1
            end
        end
        if pos <= len and (byte(str, pos) == 0x65 or byte(str, pos) == 0x45) then
            pos = pos + 1
            if pos <= len and (byte(str, pos) == 0x2B or byte(str, pos) == 0x2D) then
                pos = pos + 1
            end
            if pos > len or byte(str, pos) < 0x30 or byte(str, pos) > 0x39 then
                return nil, "invalid exponent"
            end
            while pos <= len and byte(str, pos) >= 0x30 and byte(str, pos) <= 0x39 do
                pos = pos + 1
            end
        end
        local num = tonumber(sub(str, start_pos, pos - 1))
        if not num or num ~= num or num == math.huge or num == -math.huge then
            return nil, "number overflow"
        end
        return num
    end

    local function parse_object(depth)
        if depth > max_depth then
            return nil, "max depth exceeded"
        end
        pos = pos + 1 -- '{'
        skip_ws()
        local obj = {}
        if pos <= len and byte(str, pos) == 0x7D then
            pos = pos + 1
            return obj
        end
        while true do
            skip_ws()
            local k, kerr = parse_string()
            if not k then
                return nil, kerr
            end
            skip_ws()
            if pos > len or byte(str, pos) ~= 0x3A then
                return nil, "expected ':'"
            end
            pos = pos + 1
            local v, verr = parse_value(depth)
            if verr then
                return nil, verr
            end
            obj[k] = v
            skip_ws()
            if pos > len then
                return nil, "unterminated object"
            end
            local sep = byte(str, pos)
            if sep == 0x7D then
                pos = pos + 1
                return obj
            elseif sep == 0x2C then
                pos = pos + 1
            else
                return nil, "expected ',' or '}'"
            end
        end
    end

    local function parse_array(depth)
        if depth > max_depth then
            return nil, "max depth exceeded"
        end
        pos = pos + 1 -- '['
        skip_ws()
        local arr = setmetatable({}, PURE_ARRAY_MT)
        if pos <= len and byte(str, pos) == 0x5D then
            pos = pos + 1
            return arr
        end
        local idx = 1
        while true do
            local v, verr = parse_value(depth)
            if verr then
                return nil, verr
            end
            arr[idx] = v
            idx = idx + 1
            skip_ws()
            if pos > len then
                return nil, "unterminated array"
            end
            local sep = byte(str, pos)
            if sep == 0x5D then
                pos = pos + 1
                return arr
            elseif sep == 0x2C then
                pos = pos + 1
            else
                return nil, "expected ',' or ']'"
            end
        end
    end

    parse_value = function(depth)
        skip_ws()
        if pos > len then
            return nil, "unexpected EOF"
        end
        local b = byte(str, pos)
        if b == 0x7B then
            return parse_object(depth + 1)
        elseif b == 0x5B then
            return parse_array(depth + 1)
        elseif b == 0x22 then
            return parse_string()
        elseif b == 0x2D or (b >= 0x30 and b <= 0x39) then
            return parse_number()
        elseif sub(str, pos, pos + 3) == "true" then
            pos = pos + 4
            return true
        elseif sub(str, pos, pos + 4) == "false" then
            pos = pos + 5
            return false
        elseif sub(str, pos, pos + 3) == "null" then
            pos = pos + 4
            return PURE_JSON_NULL
        end
        return nil, "unexpected token"
    end

    local val, err = parse_value(0)
    if err then
        return nil, err
    end
    skip_ws()
    if pos <= len then
        return nil, "trailing characters"
    end
    return val
end

local function decode_json_strict(json_text, max_depth)
    if cjson_strict then
        local decoded, err = cjson_strict.decode(json_text)
        if decoded == nil and err then
            return nil, err
        end
        return decoded
    end
    return pure_json_decode(json_text, max_depth)
end

local function is_json_object_table(val)
    if type(val) ~= "table" then
        return false
    end
    if val == cjson_null or val == PURE_JSON_NULL then
        return false
    end
    local mt = getmetatable(val)
    if mt ~= nil and (mt == cjson_array_mt or mt == PURE_ARRAY_MT) then
        return false
    end
    for k in pairs(val) do
        if type(k) ~= "string" then
            return false
        end
    end
    return true
end

local function is_safe_unknown_event_type(et)
    if #et == 0 or #et > 128 then
        return false
    end
    -- Lowercase dot-separated segments: ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$
    local pos = 1
    while true do
        local dot = find(et, ".", pos, true)
        local seg = dot and sub(et, pos, dot - 1) or sub(et, pos)
        if not match(seg, "^[a-z][a-z0-9_]*$") then
            return false
        end
        if not dot then
            return true
        end
        pos = dot + 1
    end
end

-- ---------------------------------------------------------------------------
-- Payload UTF-8, JSON depth, and canonical envelope validation
-- ---------------------------------------------------------------------------

function _M.parse_payload(raw_body, opts)
    opts = opts or {}
    if type(raw_body) ~= "string" or #raw_body == 0 then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = "Webhook payload cannot be empty.",
        }
    end

    local max_body_bytes = opts.max_body_bytes
    if max_body_bytes ~= nil and max_body_bytes ~= false then
        if type(max_body_bytes) ~= "number" or max_body_bytes ~= max_body_bytes
            or max_body_bytes == math.huge or max_body_bytes == -math.huge
            or floor(max_body_bytes) ~= max_body_bytes
            or max_body_bytes < 1 or max_body_bytes > constants.MAX_WEBHOOK_MAX_BODY_BYTES
        then
            return nil, {
                code = "invalid_payload",
                status = 400,
                reason = "invalid_max_body_bytes",
                message = "max_body_bytes must be an integer between 1 and 10485760.",
            }
        end
        if #raw_body > max_body_bytes then
            return nil, {
                code = "payload_too_large",
                status = 413,
                reason = "payload_too_large",
                message = "Webhook payload exceeds the maximum allowed size.",
            }
        end
    end

    if not crypto.is_valid_utf8(raw_body) then
        return nil, {
            code = "invalid_utf8",
            status = 400,
            reason = "invalid_utf8",
            message = "Webhook body is not valid UTF-8.",
        }
    end

    local json_text = raw_body
    if #json_text >= 3 and byte(json_text, 1) == 0xEF and byte(json_text, 2) == 0xBB and byte(json_text, 3) == 0xBF then
        json_text = sub(json_text, 4)
    end

    local max_depth
    if opts.max_json_depth == nil then
        max_depth = constants.DEFAULT_JSON_MAX_DEPTH
    else
        max_depth = opts.max_json_depth
    end
    local ok_depth, scan_info = _M.check_json_depth(json_text, max_depth)
    if not ok_depth then
        return nil, {
            code = "invalid_json",
            status = 400,
            reason = scan_info == "invalid_max_depth" and "invalid_max_depth" or "invalid_json",
            message = "Webhook body is not valid JSON or exceeds maximum nesting depth.",
        }
    end

    local decoded, dec_err = decode_json_strict(json_text, max_depth)
    if decoded == nil or dec_err then
        return nil, {
            code = "invalid_json",
            status = 400,
            reason = "invalid_json",
            message = "Webhook body is not valid JSON.",
        }
    end

    if not scan_info.root_is_object or not is_json_object_table(decoded) then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = "Webhook payload must be a JSON object.",
        }
    end

    local event_id = decoded.event_id
    if type(event_id) ~= "string" or #event_id == 0 or #event_id > 256
        or not match(event_id, "%S") or has_c0_or_del(event_id)
    then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = 'Webhook envelope field "event_id" must be a non-empty string.',
        }
    end

    local event_type = decoded.event_type
    if type(event_type) ~= "string" or #event_type == 0 or not match(event_type, "%S") or has_c0_or_del(event_type) then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = 'Webhook envelope field "event_type" is missing or invalid.',
        }
    end

    if opts.allow_unknown_event_types == true then
        if not is_safe_unknown_event_type(event_type) then
            return nil, {
                code = "invalid_payload",
                status = 400,
                reason = "invalid_payload",
                message = 'Webhook envelope field "event_type" must use lowercase dot-separated segments.',
            }
        end
    else
        if not constants.is_webhook_event_type(event_type) then
            return nil, {
                code = "invalid_payload",
                status = 400,
                reason = "invalid_payload",
                message = 'Webhook envelope field "event_type" is not a canonical Paymos webhook event type.',
            }
        end
    end

    local version = decoded.version
    if not is_non_neg_safe_int(version) or version < 1 then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = 'Webhook envelope field "version" must be an integer >= 1.',
        }
    end

    local occurred_at = decoded.occurred_at
    if not is_non_neg_safe_int(occurred_at) then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = 'Webhook envelope field "occurred_at" must be a non-negative integer.',
        }
    end

    local data = decoded.data
    if scan_info.top_data_is_object ~= true or not is_json_object_table(data) then
        return nil, {
            code = "invalid_payload",
            status = 400,
            reason = "invalid_payload",
            message = 'Webhook envelope field "data" must be a JSON object.',
        }
    end

    return decoded
end

-- Verifies X-Webhook-Signature over exact raw bytes FIRST, then strictly validates UTF-8,
-- JSON nesting depth, JSON syntax, and the canonical 18-event Paymos webhook envelope.
function _M.construct_event(opts)
    local verification = _M.verify(opts)
    if not verification.valid then
        local reason = verification.reason
        if reason == "payload_too_large" then
            return nil, {
                code = "payload_too_large",
                status = 413,
                reason = reason,
                message = verification.message,
            }
        elseif reason == "timestamp_skew" then
            return nil, {
                code = "timestamp_skew",
                status = 401,
                reason = reason,
                message = verification.message,
            }
        end
        return nil, {
            code = "invalid_signature",
            status = 401,
            reason = reason,
            message = verification.message,
        }
    end

    local event, perr = _M.parse_payload(opts.raw_body, {
        allow_unknown_event_types = opts.allow_unknown_event_types,
        max_json_depth = opts.max_json_depth,
        max_body_bytes = opts.max_body_bytes,
    })
    if not event then
        return nil, perr
    end

    return event, nil, verification
end

return _M
