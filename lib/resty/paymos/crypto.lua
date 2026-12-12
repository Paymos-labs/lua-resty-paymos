-- Canonical Paymos cryptographic primitives and Merchant API HMAC-SHA256 request signing.
-- Uses OpenResty's built-in `resty.sha256` with a pure LuaJIT `bit` FIPS 180-4 SHA-256 fallback,
-- zero external third-party dependencies, and zero OpenSSL FFI ABI hazards.

local bit = require("bit")
local constants = require("resty.paymos.constants")

local band = bit.band
local bor = bit.bor
local bxor = bit.bxor
local bnot = bit.bnot
local rshift = bit.rshift
local lshift = bit.lshift
local ror = bit.ror
local tobit = bit.tobit

local byte = string.byte
local char = string.char
local sub = string.sub
local format = string.format
local rep = string.rep
local gsub = string.gsub
local find = string.find
local match = string.match
local concat = table.concat
local sort = table.sort
local floor = math.floor
local type = type
local pairs = pairs
local pcall = pcall
local tostring = tostring
local tonumber = tonumber

local MAX_SAFE_INTEGER = 9007199254740991 -- 2^53 - 1

-- Optional OpenResty built-in accelerators (probed via pcall so standalone LuaJIT
-- cleanly falls back even when OpenResty's lualib/ is on package.path without nginx symbols).
local ok_sha256, resty_sha256 = pcall(require, "resty.sha256")
if ok_sha256 and type(resty_sha256) == "table" then
    local probe_ok, probe_digest = pcall(function()
        local h = resty_sha256:new()
        if not h then
            return nil
        end
        h:update("")
        return h:final()
    end)
    if not probe_ok or type(probe_digest) ~= "string" or #probe_digest ~= 32 then
        resty_sha256 = nil
    end
else
    resty_sha256 = nil
end

local ok_str, resty_string = pcall(require, "resty.string")
if ok_str and type(resty_string) == "table" and type(resty_string.to_hex) == "function" then
    local hex_ok, hex_res = pcall(resty_string.to_hex, "a")
    if not hex_ok or hex_res ~= "61" then
        resty_string = nil
    end
else
    resty_string = nil
end

local _M = {
    _VERSION = constants._VERSION,
}

-- ---------------------------------------------------------------------------
-- Pure ASCII helpers (immune to locale / Unicode casing drift)
-- ---------------------------------------------------------------------------

function _M.to_ascii_lower(str)
    if type(str) ~= "string" or #str == 0 then
        return str
    end
    return (gsub(str, "[A-Z]", function(c)
        return char(byte(c) + 32)
    end))
end

function _M.to_ascii_upper(str)
    if type(str) ~= "string" or #str == 0 then
        return str
    end
    return (gsub(str, "[a-z]", function(c)
        return char(byte(c) - 32)
    end))
end

-- Strict RFC 3629 UTF-8 validator (rejects overlong sequences, surrogates, > U+10FFFF, truncated bytes).
function _M.is_valid_utf8(str)
    if type(str) ~= "string" then
        return false
    end
    local len = #str
    local i = 1
    while i <= len do
        local b1 = byte(str, i)
        if b1 <= 0x7F then
            i = i + 1
        elseif b1 >= 0xC2 and b1 <= 0xDF then
            if i + 1 > len then
                return false
            end
            local b2 = byte(str, i + 1)
            if b2 < 0x80 or b2 > 0xBF then
                return false
            end
            i = i + 2
        elseif b1 == 0xE0 then
            if i + 2 > len then
                return false
            end
            local b2, b3 = byte(str, i + 1, i + 2)
            if b2 < 0xA0 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF then
                return false
            end
            i = i + 3
        elseif (b1 >= 0xE1 and b1 <= 0xEC) or (b1 >= 0xEE and b1 <= 0xEF) then
            if i + 2 > len then
                return false
            end
            local b2, b3 = byte(str, i + 1, i + 2)
            if b2 < 0x80 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF then
                return false
            end
            i = i + 3
        elseif b1 == 0xED then
            -- Rejects UTF-16 surrogate halves U+D800..U+DFFF (0xED 0xA0..0xBF).
            if i + 2 > len then
                return false
            end
            local b2, b3 = byte(str, i + 1, i + 2)
            if b2 < 0x80 or b2 > 0x9F or b3 < 0x80 or b3 > 0xBF then
                return false
            end
            i = i + 3
        elseif b1 == 0xF0 then
            if i + 3 > len then
                return false
            end
            local b2, b3, b4 = byte(str, i + 1, i + 3)
            if b2 < 0x90 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF or b4 < 0x80 or b4 > 0xBF then
                return false
            end
            i = i + 4
        elseif b1 >= 0xF1 and b1 <= 0xF3 then
            if i + 3 > len then
                return false
            end
            local b2, b3, b4 = byte(str, i + 1, i + 3)
            if b2 < 0x80 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF or b4 < 0x80 or b4 > 0xBF then
                return false
            end
            i = i + 4
        elseif b1 == 0xF4 then
            -- Rejects code points above U+10FFFF (0xF4 0x90..0xBF).
            if i + 3 > len then
                return false
            end
            local b2, b3, b4 = byte(str, i + 1, i + 3)
            if b2 < 0x80 or b2 > 0x8F or b3 < 0x80 or b3 > 0xBF or b4 < 0x80 or b4 > 0xBF then
                return false
            end
            i = i + 4
        else
            return false
        end
    end
    return true
end

-- ---------------------------------------------------------------------------
-- Pure LuaJIT `bit` FIPS 180-4 SHA-256 fallback
-- ---------------------------------------------------------------------------

local SHA256_K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function word_to_be4(w)
    return char(
        band(rshift(w, 24), 0xFF),
        band(rshift(w, 16), 0xFF),
        band(rshift(w, 8), 0xFF),
        band(w, 0xFF)
    )
end

local function pure_sha256_raw(msg)
    local msg_len = #msg
    local rem = (msg_len + 1) % 64
    local pad_zeros = (56 - rem) % 64
    local bit_hi = floor(msg_len / 536870912) -- msg_len * 8 / 2^32
    local bit_lo = tobit(lshift(msg_len, 3))

    local padded = msg .. "\128" .. rep("\0", pad_zeros) .. word_to_be4(bit_hi) .. word_to_be4(bit_lo)

    local h0 = 0x6a09e667
    local h1 = 0xbb67ae85
    local h2 = 0x3c6ef372
    local h3 = 0xa54ff53a
    local h4 = 0x510e527f
    local h5 = 0x9b05688c
    local h6 = 0x1f83d9ab
    local h7 = 0x5be0cd19

    local w = {}
    local total_len = #padded

    for offset = 1, total_len, 64 do
        for j = 0, 15 do
            local idx = offset + j * 4
            local b1, b2, b3, b4 = byte(padded, idx, idx + 3)
            w[j + 1] = tobit(bor(lshift(b1, 24), lshift(b2, 16), lshift(b3, 8), b4))
        end

        for j = 17, 64 do
            local w15 = w[j - 15]
            local w2 = w[j - 2]
            local s0 = bxor(ror(w15, 7), ror(w15, 18), rshift(w15, 3))
            local s1 = bxor(ror(w2, 17), ror(w2, 19), rshift(w2, 10))
            w[j] = tobit(w[j - 16] + s0 + w[j - 7] + s1)
        end

        local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7

        for j = 1, 64 do
            local S1 = bxor(ror(e, 6), ror(e, 11), ror(e, 25))
            local ch = bxor(band(e, f), band(bnot(e), g))
            local temp1 = tobit(h + S1 + ch + SHA256_K[j] + w[j])
            local S0 = bxor(ror(a, 2), ror(a, 13), ror(a, 22))
            local maj = bxor(band(a, b), band(a, c), band(b, c))
            local temp2 = tobit(S0 + maj)

            h = g
            g = f
            f = e
            e = tobit(d + temp1)
            d = c
            c = b
            b = a
            a = tobit(temp1 + temp2)
        end

        h0 = tobit(h0 + a)
        h1 = tobit(h1 + b)
        h2 = tobit(h2 + c)
        h3 = tobit(h3 + d)
        h4 = tobit(h4 + e)
        h5 = tobit(h5 + f)
        h6 = tobit(h6 + g)
        h7 = tobit(h7 + h)
    end

    return word_to_be4(h0)
        .. word_to_be4(h1)
        .. word_to_be4(h2)
        .. word_to_be4(h3)
        .. word_to_be4(h4)
        .. word_to_be4(h5)
        .. word_to_be4(h6)
        .. word_to_be4(h7)
end

-- Exposed for conformance parity tests verifying resty.sha256 == pure_sha256_raw.
_M._pure_sha256_raw = pure_sha256_raw

-- ---------------------------------------------------------------------------
-- Hex & Base64 encoding
-- ---------------------------------------------------------------------------

local HEX_CHARS = {}
for i = 0, 255 do
    HEX_CHARS[i] = format("%02x", i)
end

function _M.to_hex(bin)
    if resty_string then
        return resty_string.to_hex(bin)
    end
    local len = #bin
    local out = {}
    for i = 1, len do
        out[i] = HEX_CHARS[byte(bin, i)]
    end
    return concat(out)
end

local B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function pure_encode_base64(data)
    local len = #data
    if len == 0 then
        return ""
    end
    local out = {}
    local idx = 1
    local i = 1
    while i <= len do
        local b1 = byte(data, i)
        local b2 = byte(data, i + 1)
        local b3 = byte(data, i + 2)
        local n = lshift(b1, 16) + lshift(b2 or 0, 8) + (b3 or 0)

        local c1 = band(rshift(n, 18), 0x3F) + 1
        local c2 = band(rshift(n, 12), 0x3F) + 1
        local c3 = band(rshift(n, 6), 0x3F) + 1
        local c4 = band(n, 0x3F) + 1

        out[idx] = sub(B64_ALPHA, c1, c1)
        out[idx + 1] = sub(B64_ALPHA, c2, c2)
        out[idx + 2] = b2 and sub(B64_ALPHA, c3, c3) or "="
        out[idx + 3] = b3 and sub(B64_ALPHA, c4, c4) or "="
        idx = idx + 4
        i = i + 3
    end
    return concat(out)
end

function _M.encode_base64(data)
    local g_ngx = rawget(_G, "ngx")
    if g_ngx and type(g_ngx.encode_base64) == "function" then
        return g_ngx.encode_base64(data)
    end
    return pure_encode_base64(data)
end

_M._pure_encode_base64 = pure_encode_base64

-- ---------------------------------------------------------------------------
-- SHA-256 & Pure RFC 2104 HMAC-SHA256
-- ---------------------------------------------------------------------------

local function format_safe_int(v)
    if v == 0 then
        v = 0 -- Normalize IEEE 754 -0.0 to +0.0 so format("%.0f") never yields "-0".
    end
    return format("%.0f", v)
end

local function sha256_raw_multi(...)
    local n = select("#", ...)
    if resty_sha256 then
        local h = resty_sha256:new()
        if h then
            local all_ok = true
            for i = 1, n do
                local part = select(i, ...)
                if part and #part > 0 then
                    if not h:update(part) then
                        all_ok = false
                        break
                    end
                end
            end
            if all_ok then
                local digest = h:final()
                if type(digest) == "string" and #digest == 32 then
                    return digest
                end
            end
        end
    end
    if n == 1 then
        return pure_sha256_raw((select(1, ...)) or "")
    end
    local buf = {}
    for i = 1, n do
        buf[i] = select(i, ...) or ""
    end
    return pure_sha256_raw(concat(buf))
end

function _M.sha256_raw(data)
    return sha256_raw_multi(data or "")
end

function _M.sha256_hex(data)
    return _M.to_hex(sha256_raw_multi(data or ""))
end

local function hmac_pads(key)
    if #key > 64 then
        key = sha256_raw_multi(key)
    end
    local key_len = #key
    local ipad = {}
    local opad = {}
    for i = 1, 64 do
        local kb = i <= key_len and byte(key, i) or 0
        ipad[i] = char(bxor(kb, 0x36))
        opad[i] = char(bxor(kb, 0x5C))
    end
    return concat(ipad), concat(opad)
end

function _M.hmac_sha256_raw(key, msg)
    local ipad, opad = hmac_pads(key)
    local inner = sha256_raw_multi(ipad, msg)
    return sha256_raw_multi(opad, inner)
end

function _M.hmac_sha256_raw_parts(key, part1, part2)
    local ipad, opad = hmac_pads(key)
    local inner = sha256_raw_multi(ipad, part1, part2)
    return sha256_raw_multi(opad, inner)
end

function _M.hmac_sha256_hex(key, msg)
    return _M.to_hex(_M.hmac_sha256_raw(key, msg))
end

function _M.hmac_sha256_hex_parts(key, part1, part2)
    return _M.to_hex(_M.hmac_sha256_raw_parts(key, part1, part2))
end

function _M.hmac_sha256_base64(key, msg)
    return _M.encode_base64(_M.hmac_sha256_raw(key, msg))
end

-- ---------------------------------------------------------------------------
-- Constant-time byte comparison (never short-circuits on content differences)
-- ---------------------------------------------------------------------------

function _M.constant_time_equals(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then
        return false
    end
    local len_a = #a
    local len_b = #b
    local diff = bxor(len_a, len_b)
    local max_len = len_a > len_b and len_a or len_b
    for i = 1, max_len do
        local ba = byte(a, i) or 0
        local bb = byte(b, i) or 0
        diff = bor(diff, bxor(ba, bb))
    end
    return diff == 0
end

-- ---------------------------------------------------------------------------
-- RFC 3986 percent-encoding, path segments & canonical sorted query builder
-- ---------------------------------------------------------------------------

local RFC3986_HEX = {}
for i = 0, 255 do
    RFC3986_HEX[i] = format("%%%02X", i)
end

local function is_rfc3986_unreserved(b)
    return (b >= 0x41 and b <= 0x5A) -- A-Z
        or (b >= 0x61 and b <= 0x7A) -- a-z
        or (b >= 0x30 and b <= 0x39) -- 0-9
        or b == 0x2D -- -
        or b == 0x2E -- .
        or b == 0x5F -- _
        or b == 0x7E -- ~
end

function _M.rfc3986_encode(value)
    if type(value) ~= "string" then
        return nil, "URI component must be a string."
    end
    if not _M.is_valid_utf8(value) then
        return nil, "URI component must be valid UTF-8."
    end
    local len = #value
    if len == 0 then
        return ""
    end
    local out = {}
    for i = 1, len do
        local b = byte(value, i)
        if is_rfc3986_unreserved(b) then
            out[i] = sub(value, i, i)
        else
            out[i] = RFC3986_HEX[b]
        end
    end
    return concat(out)
end

local function has_control_chars(str)
    for i = 1, #str do
        local b = byte(str, i)
        if b <= 0x1F or b == 0x7F then
            return true
        end
    end
    return false
end

function _M.encode_path_segment(value, field_name)
    local label = type(field_name) == "string" and #field_name > 0 and field_name or "id"
    if type(value) ~= "string" then
        return nil, label .. " must be a non-empty string."
    end
    local trimmed = match(value, "^%s*(.-)%s*$")
    if #trimmed == 0 or trimmed == "." or trimmed == ".." or has_control_chars(trimmed) then
        return nil, label .. " must be a valid path segment."
    end
    if find(trimmed, "[/\\%?#]") then
        return nil, label .. " must not contain '/', '\\', '?', or '#'."
    end
    return _M.rfc3986_encode(trimmed)
end

local function is_scalar_query_value(v)
    local t = type(v)
    if t == "string" then
        return v ~= "", v
    elseif t == "number" then
        if v ~= v or v == math.huge or v == -math.huge then
            return false, nil
        end
        if floor(v) == v and v >= -MAX_SAFE_INTEGER and v <= MAX_SAFE_INTEGER then
            return true, format_safe_int(v)
        end
        return true, tostring(v)
    elseif t == "boolean" then
        return true, v and "true" or "false"
    end
    return false, nil
end

function _M.build_canonical_query(params)
    if params == nil then
        return ""
    end
    if type(params) ~= "table" then
        return nil, "Query params must be a table."
    end

    local keys = {}
    for k in pairs(params) do
        if type(k) ~= "string" or #k == 0 then
            return nil, "Query param keys must be non-empty strings."
        end
        if has_control_chars(k) then
            return nil, "Query param keys must not contain control characters."
        end
        keys[#keys + 1] = k
    end

    if #keys == 0 then
        return ""
    end

    sort(keys)

    local parts = {}
    for i = 1, #keys do
        local k = keys[i]
        local raw = params[k]
        if raw ~= nil then
            local enc_k, kerr = _M.rfc3986_encode(k)
            if not enc_k then
                return nil, kerr
            end
            if type(raw) == "table" then
                local vals = {}
                local count = 0
                local max_idx = 0
                for idx, item in pairs(raw) do
                    if type(idx) ~= "number" or idx ~= idx or idx < 1 or idx > MAX_SAFE_INTEGER or floor(idx) ~= idx then
                        return nil, "Repeated query values must be an array sequence."
                    end
                    local ok_val, str_val = is_scalar_query_value(item)
                    if not ok_val then
                        return nil, "Invalid empty or unsupported query value for key: " .. k
                    end
                    count = count + 1
                    if idx > max_idx then
                        max_idx = idx
                    end
                    vals[count] = str_val
                end
                if count == 0 or max_idx ~= count then
                    return nil, "Repeated query values must be a non-empty contiguous array for key: " .. k
                end
                sort(vals)
                for j = 1, count do
                    local enc_v, verr = _M.rfc3986_encode(vals[j])
                    if not enc_v then
                        return nil, verr
                    end
                    parts[#parts + 1] = enc_k .. "=" .. enc_v
                end
            else
                local ok_val, str_val = is_scalar_query_value(raw)
                if not ok_val then
                    return nil, "Invalid empty or unsupported query value for key: " .. k
                end
                local enc_v, verr = _M.rfc3986_encode(str_val)
                if not enc_v then
                    return nil, verr
                end
                parts[#parts + 1] = enc_k .. "=" .. enc_v
            end
        end
    end

    if #parts == 0 then
        return ""
    end
    return "?" .. concat(parts, "&")
end

function _M.normalize_raw_query(query)
    if query == nil or query == "" or query == "?" then
        return ""
    end
    if type(query) ~= "string" then
        return nil, "Request query must be a string or table."
    end
    local body = sub(query, 1, 1) == "?" and sub(query, 2) or query
    if #body == 0 then
        return ""
    end
    if sub(body, 1, 1) == "?" then
        return nil, "Request query must not start with '??'."
    end
    for i = 1, #body do
        local b = byte(body, i)
        -- Require printable non-whitespace ASCII (0x21..0x7E) excluding '#' (0x23).
        if b < 0x21 or b > 0x7E or b == 0x23 then
            return nil, "Request query must contain only printable non-whitespace ASCII characters without '#'."
        end
    end
    return "?" .. body
end

-- ---------------------------------------------------------------------------
-- Canonical Paymos Merchant API Request Signing
-- ---------------------------------------------------------------------------

-- Returns lowercase hex SHA-256 of exact body bytes, or "" when body is nil/empty.
-- Never returns sha256("") for empty bodies.
function _M.sha256_body_hash(body)
    if body == nil or body == "" then
        return ""
    end
    if type(body) ~= "string" then
        return nil, "Request body must be a string or nil."
    end
    return _M.sha256_hex(body)
end

local function normalize_timestamp(ts)
    local t = type(ts)
    if t == "number" then
        if ts ~= ts or ts < 0 or ts > MAX_SAFE_INTEGER or floor(ts) ~= ts then
            return nil, "Request timestamp must be a non-negative integer Unix timestamp."
        end
        return format_safe_int(ts)
    end
    if t == "string" then
        if ts == "0" then
            return "0"
        end
        if not match(ts, "^[1-9][0-9]*$") or #ts > 16 then
            return nil, "Request timestamp must be a canonical non-negative integer string."
        end
        local parsed = tonumber(ts)
        if not parsed or parsed < 0 or parsed > MAX_SAFE_INTEGER or floor(parsed) ~= parsed then
            return nil, "Request timestamp exceeds safe integer bounds."
        end
        return ts
    end
    return nil, "Request timestamp must be a non-negative integer or canonical digit string."
end

local function validate_method_and_path(method, path)
    if type(method) ~= "string" or #method == 0 or not match(method, "^[A-Za-z]+$") then
        return nil, "HTTP method must be a non-empty ASCII token."
    end
    if type(path) ~= "string" or sub(path, 1, 1) ~= "/" or has_control_chars(path) or find(path, "[%?#%s]") then
        return nil, "Request path must start with '/' and contain no '?', '#', whitespace, or control characters."
    end
    return true
end

local function validate_api_key(api_key)
    if type(api_key) ~= "string" or #api_key == 0 then
        return nil, "api_key must be a non-empty printable ASCII string."
    end
    for i = 1, #api_key do
        local b = byte(api_key, i)
        -- Printable ASCII excluding space (0x20) and ':' (0x3A).
        if b < 0x21 or b > 0x7E or b == 0x3A then
            return nil, "api_key must be printable ASCII without whitespace, control characters, or ':'."
        end
    end
    return true
end

local function validate_api_secret(api_secret)
    if type(api_secret) ~= "string" or #api_secret == 0 then
        return nil, "api_secret must be a non-empty printable ASCII string."
    end
    if byte(api_secret, 1) == 0x20 or byte(api_secret, #api_secret) == 0x20 then
        return nil, "api_secret must not have leading or trailing whitespace."
    end
    for i = 1, #api_secret do
        local b = byte(api_secret, i)
        if b < 0x20 or b > 0x7E then
            return nil, "api_secret must be printable ASCII without control characters."
        end
    end
    local lower = _M.to_ascii_lower(api_secret)
    if sub(lower, 1, 3) == "sk_" then
        if not match(lower, "^sk_live_[^%s]+$") and not match(lower, "^sk_test_[^%s]+$") then
            return nil, "api_secret starting with 'sk_' must use 'sk_live_*' or 'sk_test_*' with a non-empty suffix."
        end
    end
    return true
end

-- Canonical Paymos string-to-sign:
-- "{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}"
function _M.build_string_to_sign(timestamp, method, path, query, body)
    local ok_mp, err_mp = validate_method_and_path(method, path)
    if not ok_mp then
        return nil, err_mp
    end
    local norm_ts, err_ts = normalize_timestamp(timestamp)
    if not norm_ts then
        return nil, err_ts
    end
    local norm_query, err_q
    if type(query) == "table" then
        norm_query, err_q = _M.build_canonical_query(query)
    else
        norm_query, err_q = _M.normalize_raw_query(query)
    end
    if not norm_query then
        return nil, err_q
    end
    local body_hash, err_b = _M.sha256_body_hash(body)
    if not body_hash then
        return nil, err_b
    end
    return norm_ts .. "\n" .. _M.to_ascii_upper(method) .. "\n" .. path .. "\n" .. norm_query .. "\n" .. body_hash
end

-- Signs a Paymos Merchant API request using canonical HMAC-SHA256:
--   Authorization: HMAC-SHA256 <api_key>:<base64(hmac_sha256(api_secret, string_to_sign))>
--   X-Request-Timestamp: <timestamp>
function _M.sign_request_headers(opts)
    if type(opts) ~= "table" then
        return nil, "sign_request_headers options must be a table."
    end
    local ok_key, err_key = validate_api_key(opts.api_key)
    if not ok_key then
        return nil, err_key
    end
    local ok_sec, err_sec = validate_api_secret(opts.api_secret)
    if not ok_sec then
        return nil, err_sec
    end
    local ok_mp, err_mp = validate_method_and_path(opts.method, opts.path)
    if not ok_mp then
        return nil, err_mp
    end

    local raw_ts = opts.timestamp
    if raw_ts == nil then
        local g_ngx = rawget(_G, "ngx")
        if g_ngx and type(g_ngx.time) == "function" then
            raw_ts = g_ngx.time()
        else
            raw_ts = os.time()
        end
    end
    local norm_ts, err_ts = normalize_timestamp(raw_ts)
    if not norm_ts then
        return nil, err_ts
    end

    local norm_query, err_q
    if type(opts.query) == "table" then
        norm_query, err_q = _M.build_canonical_query(opts.query)
    else
        norm_query, err_q = _M.normalize_raw_query(opts.query)
    end
    if not norm_query then
        return nil, err_q
    end

    local body_hash, err_b = _M.sha256_body_hash(opts.body)
    if not body_hash then
        return nil, err_b
    end

    local upper_method = _M.to_ascii_upper(opts.method)
    local string_to_sign = norm_ts .. "\n" .. upper_method .. "\n" .. opts.path .. "\n" .. norm_query .. "\n" .. body_hash
    local signature = _M.hmac_sha256_base64(opts.api_secret, string_to_sign)
    local authorization = "HMAC-SHA256 " .. opts.api_key .. ":" .. signature

    return {
        timestamp = norm_ts,
        body_hash = body_hash,
        query = norm_query,
        string_to_sign = string_to_sign,
        signature = signature,
        authorization = authorization,
        headers = {
            ["Authorization"] = authorization,
            [constants.TIMESTAMP_HEADER] = norm_ts,
        },
    }
end

return _M
