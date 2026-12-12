-- Hardened linear-time O(N) secret redactor and UTF-8-aware control-character scrubber.
-- Redacts pk_*, rk_*, sk_*, whsec_*, HMAC-SHA256 Authorization credentials, sensitive
-- header values (Authorization, X-Paymos-*, X-Webhook-Signature), and explicit secret
-- values across verbatim, JSON-escaped (\uXXXX, \u{...}, \xXX, \/), and %XX encodings.

local constants = require("resty.paymos.constants")
local crypto = require("resty.paymos.crypto")

local byte = string.byte
local char = string.char
local sub = string.sub
local find = string.find
local gsub = string.gsub
local match = string.match
local concat = table.concat
local sort = table.sort
local tonumber = tonumber
local type = type
local pairs = pairs
local ipairs = ipairs

local to_ascii_lower = crypto.to_ascii_lower
local rfc3986_encode = crypto.rfc3986_encode

local REDACTED = "[REDACTED]"
local MAX_DECODE_PASSES = 6
local MAX_TABLE_DEPTH = 8

local _M = {
    _VERSION = constants._VERSION,
    REDACTED = REDACTED,
}

-- ---------------------------------------------------------------------------
-- Character classification helpers
-- ---------------------------------------------------------------------------

local function is_hex_byte(b)
    return (b >= 0x30 and b <= 0x39)
        or (b >= 0x41 and b <= 0x46)
        or (b >= 0x61 and b <= 0x66)
end

local function is_ascii_word_byte(b)
    return (b >= 0x30 and b <= 0x39)
        or (b >= 0x41 and b <= 0x5A)
        or (b >= 0x61 and b <= 0x7A)
        or b == 0x5F -- _
end

local function is_secret_token_byte(b)
    return is_ascii_word_byte(b)
        or b == 0x2B -- +
        or b == 0x2F -- /
        or b == 0x3D -- =
        or b == 0x2D -- -
end

local function is_printable_ascii(cp)
    return cp >= 0x20 and cp <= 0x7E
end

local function is_control_or_linesep_cp(cp)
    return (cp >= 0x00 and cp <= 0x1F)
        or (cp >= 0x7F and cp <= 0x9F)
        or cp == 0x2028
        or cp == 0x2029
end

local function parse_hex_slice(str, start_idx, len)
    if start_idx < 1 or start_idx + len - 1 > #str then
        return -1
    end
    for i = 0, len - 1 do
        if not is_hex_byte(byte(str, start_idx + i)) then
            return -1
        end
    end
    return tonumber(sub(str, start_idx, start_idx + len - 1), 16) or -1
end

-- ---------------------------------------------------------------------------
-- UTF-8-aware control-character scrubber
-- Strips C0 (0x00..0x1F), DEL (0x7F), UTF-8 C1 (U+0080..U+009F = 0xC2 0x80..0x9F),
-- UTF-8 U+2028 / U+2029 (0xE2 0x80 0xA8 / 0xA9), and stray isolated 0x80..0x9F bytes,
-- while preserving all valid non-control multibyte UTF-8 characters intact.
-- ---------------------------------------------------------------------------

function _M.strip_control_chars(input)
    if type(input) ~= "string" or #input == 0 then
        return input
    end
    local len = #input
    local out = {}
    local out_n = 0
    local i = 1
    while i <= len do
        local b1 = byte(input, i)
        if b1 <= 0x1F or b1 == 0x7F then
            -- C0 or DEL
            i = i + 1
        elseif b1 <= 0x7E then
            out_n = out_n + 1
            out[out_n] = sub(input, i, i)
            i = i + 1
        elseif b1 == 0xC2 and i + 1 <= len then
            local b2 = byte(input, i + 1)
            if b2 >= 0x80 and b2 <= 0x9F then
                -- UTF-8 C1 control code point (U+0080..U+009F)
                i = i + 2
            elseif b2 >= 0xA0 and b2 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 1)
                i = i + 2
            else
                i = i + 1
            end
        elseif b1 >= 0xC3 and b1 <= 0xDF and i + 1 <= len then
            local b2 = byte(input, i + 1)
            if b2 >= 0x80 and b2 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 1)
                i = i + 2
            else
                i = i + 1
            end
        elseif b1 == 0xE2 and i + 2 <= len then
            local b2, b3 = byte(input, i + 1, i + 2)
            if b2 == 0x80 and (b3 == 0xA8 or b3 == 0xA9) then
                -- U+2028 (Line Separator) or U+2029 (Paragraph Separator)
                i = i + 3
            elseif b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 2)
                i = i + 3
            else
                i = i + 1
            end
        elseif b1 >= 0xE0 and b1 <= 0xEF and i + 2 <= len then
            local b2, b3 = byte(input, i + 1, i + 2)
            if b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 2)
                i = i + 3
            else
                i = i + 1
            end
        elseif b1 >= 0xF0 and b1 <= 0xF4 and i + 3 <= len then
            local b2, b3, b4 = byte(input, i + 1, i + 3)
            if b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF and b4 >= 0x80 and b4 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 3)
                i = i + 4
            else
                i = i + 1
            end
        elseif b1 >= 0x80 and b1 <= 0x9F then
            -- Isolated raw C1 byte (invalid UTF-8)
            i = i + 1
        else
            out_n = out_n + 1
            out[out_n] = sub(input, i, i)
            i = i + 1
        end
    end
    return concat(out)
end

-- ---------------------------------------------------------------------------
-- Linear O(N) escape decoder with exact [orig_start, orig_end] span tracking
-- ---------------------------------------------------------------------------

local function decode_one_pass(state)
    local text = state.text
    local starts = state.starts
    local ends = state.ends
    local len = #text

    local out_chars = {}
    local out_starts = {}
    local out_ends = {}
    local out_n = 0
    local changed = false
    local i = 1

    while i <= len do
        local ch = byte(text, i)

        if ch == 0x5C then -- backslash
            local j = i
            while j <= len and byte(text, j) == 0x5C do
                j = j + 1
            end

            local handled = false
            if j <= len then
                local next_ch = byte(text, j)

                -- \/ -> /
                if next_ch == 0x2F then
                    out_n = out_n + 1
                    out_chars[out_n] = "/"
                    out_starts[out_n] = starts[i]
                    out_ends[out_n] = ends[j]
                    changed = true
                    i = j + 1
                    handled = true

                -- \xXX -> printable ASCII
                elseif next_ch == 0x78 and j + 2 <= len then
                    local cp = parse_hex_slice(text, j + 1, 2)
                    if cp >= 0 and is_printable_ascii(cp) then
                        out_n = out_n + 1
                        out_chars[out_n] = char(cp)
                        out_starts[out_n] = starts[i]
                        out_ends[out_n] = ends[j + 2]
                        changed = true
                        i = j + 3
                        handled = true
                    end

                -- \u{X..XXXXXX} -> printable ASCII
                elseif next_ch == 0x75 and j + 2 <= len and byte(text, j + 1) == 0x7B then
                    local close_idx = -1
                    local max_close = j + 8
                    if max_close > len then
                        max_close = len
                    end
                    for k = j + 2, max_close do
                        if byte(text, k) == 0x7D then
                            close_idx = k
                            break
                        end
                    end
                    local hex_len = close_idx - (j + 2)
                    if close_idx ~= -1 and hex_len >= 1 and hex_len <= 6 then
                        local cp = parse_hex_slice(text, j + 2, hex_len)
                        if cp >= 0 and is_printable_ascii(cp) then
                            out_n = out_n + 1
                            out_chars[out_n] = char(cp)
                            out_starts[out_n] = starts[i]
                            out_ends[out_n] = ends[close_idx]
                            changed = true
                            i = close_idx + 1
                            handled = true
                        end
                    end

                -- \uXXXX -> printable ASCII
                elseif next_ch == 0x75 and j + 4 <= len then
                    local cp = parse_hex_slice(text, j + 1, 4)
                    if cp >= 0 and is_printable_ascii(cp) then
                        out_n = out_n + 1
                        out_chars[out_n] = char(cp)
                        out_starts[out_n] = starts[i]
                        out_ends[out_n] = ends[j + 4]
                        changed = true
                        i = j + 5
                        handled = true
                    end
                end
            end

            if not handled then
                for k = i, j - 1 do
                    out_n = out_n + 1
                    out_chars[out_n] = "\\"
                    out_starts[out_n] = starts[k]
                    out_ends[out_n] = ends[k]
                end
                i = j
            end

        -- %XX -> printable ASCII
        elseif ch == 0x25 and i + 2 <= len then
            local cp = parse_hex_slice(text, i + 1, 2)
            if cp >= 0 and is_printable_ascii(cp) then
                out_n = out_n + 1
                out_chars[out_n] = char(cp)
                out_starts[out_n] = starts[i]
                out_ends[out_n] = ends[i + 2]
                changed = true
                i = i + 3
            else
                out_n = out_n + 1
                out_chars[out_n] = "%"
                out_starts[out_n] = starts[i]
                out_ends[out_n] = ends[i]
                i = i + 1
            end
        else
            out_n = out_n + 1
            out_chars[out_n] = sub(text, i, i)
            out_starts[out_n] = starts[i]
            out_ends[out_n] = ends[i]
            i = i + 1
        end
    end

    return {
        text = concat(out_chars),
        starts = out_starts,
        ends = out_ends,
    }, changed
end

local function build_decoded_states(input)
    local len = #input
    local starts = {}
    local ends = {}
    for i = 1, len do
        starts[i] = i
        ends[i] = i
    end
    local initial = { text = input, starts = starts, ends = ends }
    local states = { initial }

    if not find(input, "\\", 1, true) and not find(input, "%", 1, true) then
        return states
    end

    local current = initial
    for _ = 1, MAX_DECODE_PASSES do
        local next_state, changed = decode_one_pass(current)
        if not changed then
            break
        end
        current = next_state
        states[#states + 1] = current
    end
    return states
end

-- ---------------------------------------------------------------------------
-- Secret boundary & span collection
-- ---------------------------------------------------------------------------

local function is_secret_start_boundary(str, idx)
    if idx <= 1 then
        return true
    end
    local prev = byte(str, idx - 1)
    if not is_ascii_word_byte(prev) then
        return true
    end
    -- Escaped control char immediately before token (\n, \r, \t, \b, \f, \0, \v)
    if idx >= 3 and byte(str, idx - 2) == 0x5C then
        if prev == 0x6E or prev == 0x72 or prev == 0x74 or prev == 0x62
            or prev == 0x66 or prev == 0x30 or prev == 0x76
        then
            return true
        end
    end
    -- Percent-encoded U+2028 (%e2%80%a8) or U+2029 (%e2%80%a9)
    if idx >= 10 and byte(str, idx - 9) == 0x25 then
        local seq = to_ascii_lower(sub(str, idx - 9, idx - 1))
        if seq == "%e2%80%a8" or seq == "%e2%80%a9" then
            return true
        end
    end
    -- Percent-encoded control char (%00..%1F, %7F..%9F)
    if idx >= 4 and byte(str, idx - 3) == 0x25 then
        local cp = parse_hex_slice(str, idx - 2, 2)
        if cp >= 0 and is_control_or_linesep_cp(cp) then
            return true
        end
    end
    -- \xXX control char
    if idx >= 5 and byte(str, idx - 4) == 0x5C and byte(str, idx - 3) == 0x78 then
        local cp = parse_hex_slice(str, idx - 2, 2)
        if cp >= 0 and is_control_or_linesep_cp(cp) then
            return true
        end
    end
    -- \uXXXX control char
    if idx >= 7 and byte(str, idx - 6) == 0x5C and byte(str, idx - 5) == 0x75 then
        local cp = parse_hex_slice(str, idx - 4, 4)
        if cp >= 0 and is_control_or_linesep_cp(cp) then
            return true
        end
    end
    return false
end

local function is_secret_end_boundary(str, end_idx)
    if end_idx >= #str then
        return true
    end
    return not is_secret_token_byte(byte(str, end_idx + 1))
end

local function add_span(spans, s, e)
    if s and e and e >= s then
        spans[#spans + 1] = { s = s, e = e }
    end
end

local function collect_substring_spans(haystack, needle, case_insensitive, starts, ends, spans)
    local nlen = #needle
    local hlen = #haystack
    if nlen == 0 or nlen > hlen then
        return
    end
    local search_h = case_insensitive and to_ascii_lower(haystack) or haystack
    local search_n = case_insensitive and to_ascii_lower(needle) or needle
    local pos = 1
    while pos <= hlen - nlen + 1 do
        local idx = find(search_h, search_n, pos, true)
        if not idx then
            break
        end
        local end_idx = idx + nlen - 1
        add_span(spans, starts[idx], ends[end_idx])
        pos = end_idx + 1
    end
end

local function json_escape_secret(s)
    local out = {}
    for i = 1, #s do
        local c = sub(s, i, i)
        if c == "\\" then
            out[i] = "\\\\"
        elseif c == '"' then
            out[i] = '\\"'
        elseif c == "\n" then
            out[i] = "\\n"
        elseif c == "\r" then
            out[i] = "\\r"
        elseif c == "\t" then
            out[i] = "\\t"
        else
            out[i] = c
        end
    end
    return concat(out)
end

local function sort_unique_secrets(secrets)
    if type(secrets) ~= "table" then
        return {}
    end
    local seen = {}
    local list = {}
    for i = 1, #secrets do
        local s = secrets[i]
        if type(s) == "string" and #s > 0 and not seen[s] then
            seen[s] = true
            list[#list + 1] = s
        end
    end
    sort(list, function(a, b)
        return #a > #b
    end)
    return list
end

local PREFIX_PATTERNS = {
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "whsec_",
}

local function collect_paymos_tokens(text, lower_text, starts, ends, spans)
    local len = #text
    for p = 1, #PREFIX_PATTERNS do
        local prefix = PREFIX_PATTERNS[p]
        local plen = #prefix
        local pos = 1
        while pos <= len - plen - 2 do
            local idx = find(lower_text, prefix, pos, true)
            if not idx then
                break
            end
            if is_secret_start_boundary(text, idx) then
                local j = idx + plen
                while j <= len and is_secret_token_byte(byte(text, j)) do
                    j = j + 1
                end
                local suffix_len = j - (idx + plen)
                if suffix_len >= 3 and is_secret_end_boundary(text, j - 1) then
                    add_span(spans, starts[idx], ends[j - 1])
                    pos = j
                else
                    pos = idx + plen
                end
            else
                pos = idx + plen
            end
        end
    end
end

local function is_header_suffix_byte(b)
    return (b >= 0x61 and b <= 0x7A) -- a-z
        or (b >= 0x30 and b <= 0x39) -- 0-9
        or b == 0x2D                 -- -
        or b == 0x5F                 -- _
end

local function is_ascii_space_or_tab(b)
    return b == 0x20 or b == 0x09
end

local function collect_hmac_auth_tokens(text, lower_text, starts, ends, spans)
    local len = #text
    local pos = 1
    while pos <= len do
        local s = find(lower_text, "hmac-sha256", pos, true)
        if not s then
            break
        end
        local j = s + 11
        local ws_start = j
        while j <= len and is_ascii_space_or_tab(byte(text, j)) do
            j = j + 1
        end
        if j > ws_start and j <= len then
            local tok_start = j
            while j <= len do
                local b = byte(text, j)
                if b <= 0x20 or b == 0x22 or b == 0x27 or b == 0x2C or b == 0x3B or b == 0x5C or b == 0x7D then
                    break
                end
                j = j + 1
            end
            if j > tok_start then
                add_span(spans, starts[tok_start], ends[j - 1])
            end
        end
        pos = j
    end
end

local MAX_DYNAMIC_HEADER_SUFFIX = 128

local HEADER_PREFIXES = {
    { literal = "authorization", dynamic = false },
    { literal = "proxy-authorization", dynamic = false },
    { literal = "proxy_authorization", dynamic = false },
    { literal = "x-webhook-signature", dynamic = false },
    { literal = "x_webhook_signature", dynamic = false },
    { literal = "x-paymos-", dynamic = true },
    { literal = "x_paymos_", dynamic = true },
}

-- Strictly linear O(N) sensitive header value scanner (zero Lua pattern backtracking).
-- Handles plain HTTP headers (`Authorization: ...`), escaped control boundaries (`\r\nAuthorization: ...`),
-- JSON (`"Authorization":"..."`), and JSON-in-string escaped quotes (`\"Authorization\":\"...\"`),
-- plus escaped `\"` inside quoted values.
local function collect_sensitive_header_values(text, lower_text, starts, ends, spans)
    local len = #text
    for h = 1, #HEADER_PREFIXES do
        local entry = HEADER_PREFIXES[h]
        local lit = entry.literal
        local lit_len = #lit
        local is_dynamic = entry.dynamic
        local pos = 1

        while pos <= len do
            local s = find(lower_text, lit, pos, true)
            if not s then
                break
            end

            local boundary_ok = is_secret_start_boundary(text, s)
                and (s == 1 or byte(text, s - 1) ~= 0x2D)

            local name_end = s + lit_len - 1
            if is_dynamic then
                local suffix_limit = name_end + MAX_DYNAMIC_HEADER_SUFFIX
                if suffix_limit > len then
                    suffix_limit = len
                end
                local k = name_end + 1
                while k <= suffix_limit and is_header_suffix_byte(byte(lower_text, k)) do
                    k = k + 1
                end
                name_end = k - 1
            end

            if not boundary_ok or (is_dynamic and name_end < s + lit_len) then
                -- Advance strictly past scanned run so repeated prefixes (e.g. `x-paymos-x-paymos-...`) stay O(N).
                pos = name_end + 1
            else
                local cur = name_end + 1
                -- Skip optional escaped or unescaped closing quote around header name (`\"`, `"`, `'`).
                if cur + 1 <= len and byte(text, cur) == 0x5C and (byte(text, cur + 1) == 0x22 or byte(text, cur + 1) == 0x27) then
                    cur = cur + 2
                elseif cur <= len and (byte(text, cur) == 0x22 or byte(text, cur) == 0x27) then
                    cur = cur + 1
                end

                while cur <= len and is_ascii_space_or_tab(byte(text, cur)) do
                    cur = cur + 1
                end

                if cur <= len and (byte(text, cur) == 0x3A or byte(text, cur) == 0x3D) then -- ':' or '='
                    cur = cur + 1
                    while cur <= len and is_ascii_space_or_tab(byte(text, cur)) do
                        cur = cur + 1
                    end

                    local val_start = cur
                    local quote_byte = nil
                    local escaped_quote = false
                    if val_start + 1 <= len and byte(text, val_start) == 0x5C
                        and (byte(text, val_start + 1) == 0x22 or byte(text, val_start + 1) == 0x27)
                    then
                        escaped_quote = true
                        quote_byte = byte(text, val_start + 1)
                        val_start = val_start + 2
                    elseif val_start <= len and (byte(text, val_start) == 0x22 or byte(text, val_start) == 0x27) then
                        quote_byte = byte(text, val_start)
                        val_start = val_start + 1
                    end

                    -- Preserve the "HMAC-SHA256 " scheme label if present.
                    if sub(lower_text, val_start, val_start + 11) == "hmac-sha256 " then
                        val_start = val_start + 12
                    end

                    local j = val_start
                    while j <= len do
                        local b = byte(text, j)
                        if b == 0x0A or b == 0x0D then
                            break
                        end
                        if escaped_quote then
                            -- In JSON-in-string (`\"value\"`): `\"` closes value; `\\\"` is an escaped quote inside it.
                            if b == 0x5C then
                                local bs_end = j
                                while bs_end <= len and byte(text, bs_end) == 0x5C do
                                    bs_end = bs_end + 1
                                end
                                local bs_count = bs_end - j
                                if bs_end <= len and byte(text, bs_end) == quote_byte then
                                    if bs_count == 1 or bs_count % 2 == 0 then
                                        break
                                    end
                                    -- Odd >= 3 backslashes before quote (e.g. `\\\"`): escaped quote inside inner string.
                                    j = bs_end + 1
                                else
                                    j = bs_end
                                end
                            else
                                j = j + 1
                            end
                        elseif quote_byte then
                            -- Inside quoted value (`"foo\"bar"`): skip backslash-escaped char cleanly.
                            if b == 0x5C and j + 1 <= len then
                                j = j + 2
                            elseif b == quote_byte then
                                break
                            else
                                j = j + 1
                            end
                        else
                            if b == 0x3B or b == 0x7D or b == 0x22 or b == 0x27 then
                                break
                            end
                            j = j + 1
                        end
                    end

                    local val_end = j - 1
                    if not quote_byte then
                        while val_end >= val_start and is_ascii_space_or_tab(byte(text, val_end)) do
                            val_end = val_end - 1
                        end
                    end
                    if val_end >= val_start then
                        add_span(spans, starts[val_start], ends[val_end])
                    end
                    pos = j
                else
                    pos = name_end + 1
                end
            end
        end
    end
end

local function merge_spans(spans)
    local n = #spans
    if n <= 1 then
        return spans
    end
    sort(spans, function(a, b)
        if a.s ~= b.s then
            return a.s < b.s
        end
        return a.e > b.e
    end)
    local merged = { { s = spans[1].s, e = spans[1].e } }
    for i = 2, n do
        local cur = spans[i]
        local last = merged[#merged]
        if cur.s <= last.e + 1 then
            if cur.e > last.e then
                last.e = cur.e
            end
        else
            merged[#merged + 1] = { s = cur.s, e = cur.e }
        end
    end
    return merged
end

function _M.redact_secrets(input, secrets)
    if type(input) ~= "string" or #input == 0 then
        return input
    end

    local sorted_secrets = sort_unique_secrets(secrets)
    local states = build_decoded_states(input)
    local spans = {}

    for i = 1, #states do
        local st = states[i]
        local text = st.text
        local lower_text = to_ascii_lower(text)
        local starts = st.starts
        local ends = st.ends

        -- 1. Explicit secrets (verbatim, JSON-escaped, slash-escaped, RFC 3986 encoded)
        for j = 1, #sorted_secrets do
            local sec = sorted_secrets[j]
            collect_substring_spans(text, sec, false, starts, ends, spans)
            local json_esc = json_escape_secret(sec)
            if json_esc ~= sec then
                collect_substring_spans(text, json_esc, false, starts, ends, spans)
            end
            if find(sec, "/", 1, true) then
                local slash_esc = sec:gsub("/", "\\/")
                collect_substring_spans(text, slash_esc, false, starts, ends, spans)
            end
            local url_enc = rfc3986_encode(sec)
            if url_enc and url_enc ~= sec then
                collect_substring_spans(text, url_enc, true, starts, ends, spans)
            end
        end

        -- 2. HMAC-SHA256 Authorization credential tokens
        collect_hmac_auth_tokens(text, lower_text, starts, ends, spans)

        -- 3. Sensitive HTTP headers in log/error strings (Authorization, X-Paymos-*, X-Webhook-Signature)
        collect_sensitive_header_values(text, lower_text, starts, ends, spans)

        -- 4. Paymos key & secret prefixes (pk_*, rk_*, sk_*, whsec_*)
        collect_paymos_tokens(text, lower_text, starts, ends, spans)
    end

    if #spans == 0 then
        return _M.strip_control_chars(input)
    end

    local merged = merge_spans(spans)
    local out = {}
    local out_n = 0
    local cursor = 1
    for i = 1, #merged do
        local sp = merged[i]
        if sp.s > cursor then
            out_n = out_n + 1
            out[out_n] = sub(input, cursor, sp.s - 1)
        end
        out_n = out_n + 1
        out[out_n] = REDACTED
        cursor = sp.e + 1
    end
    if cursor <= #input then
        out_n = out_n + 1
        out[out_n] = sub(input, cursor)
    end
    return _M.strip_control_chars(concat(out))
end

-- ---------------------------------------------------------------------------
-- Sensitive header / table key detection & recursive scrubbing
-- ---------------------------------------------------------------------------

function _M.is_sensitive_header(name)
    if type(name) ~= "string" then
        return false
    end
    local lower = gsub(to_ascii_lower(name), "_", "-")
    if lower == "authorization"
        or lower == "proxy-authorization"
        or lower == "cookie"
        or lower == "set-cookie"
        or lower == "x-webhook-signature"
    then
        return true
    end
    if sub(lower, 1, 9) == "x-paymos-" then
        return true
    end
    if sub(lower, 1, 2) == "x-" then
        if find(lower, "secret", 3, true)
            or find(lower, "token", 3, true)
            or find(lower, "key", 3, true)
            or find(lower, "signature", 3, true)
        then
            return true
        end
    end
    return false
end

local function is_sensitive_key(key)
    if type(key) ~= "string" then
        return false
    end
    if _M.is_sensitive_header(key) then
        return true
    end
    local lower = to_ascii_lower(key)
    return find(lower, "secret", 1, true) ~= nil
        or find(lower, "api_key", 1, true) ~= nil
        or find(lower, "apikey", 1, true) ~= nil
        or find(lower, "payment_key", 1, true) ~= nil
        or find(lower, "payout_key", 1, true) ~= nil
        or find(lower, "password", 1, true) ~= nil
end

local function redact_value_inner(value, secrets, depth, seen)
    local t = type(value)
    if t == "string" then
        return _M.redact_secrets(value, secrets)
    end
    if t ~= "table" then
        return value
    end
    if depth >= MAX_TABLE_DEPTH then
        return REDACTED
    end
    if seen[value] then
        return "[Circular]"
    end
    seen[value] = true

    local out = {}
    for k, v in pairs(value) do
        if type(k) == "string" and is_sensitive_key(k) then
            out[k] = REDACTED
        else
            out[k] = redact_value_inner(v, secrets, depth + 1, seen)
        end
    end
    seen[value] = nil
    return out
end

function _M.redact_table(value, secrets)
    return redact_value_inner(value, secrets, 0, {})
end

function _M.sanitize_headers(headers, secrets)
    if type(headers) ~= "table" then
        return {}
    end
    local safe = {}
    for k, v in pairs(headers) do
        if type(k) == "string" then
            if _M.is_sensitive_header(k) then
                safe[k] = REDACTED
            elseif type(v) == "table" then
                local arr = {}
                for i, item in ipairs(v) do
                    arr[i] = type(item) == "string" and _M.redact_secrets(item, secrets) or item
                end
                safe[k] = arr
            elseif type(v) == "string" then
                safe[k] = _M.redact_secrets(v, secrets)
            else
                safe[k] = v
            end
        end
    end
    return safe
end

return _M
