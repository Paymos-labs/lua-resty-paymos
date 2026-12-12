-- Comprehensive test suite for lua-resty-paymos v1.0.0.
-- Runs cleanly under both:
--   1. OpenResty CLI: resty --shdict="paymos_dedup 2m" -I lib t/test_paymos.lua
--   2. Standalone LuaJIT: LUA_PATH="lib/?.lua;;" luajit t/test_paymos.lua

local paymos = require("resty.paymos")
local constants = paymos.constants
local crypto = paymos.crypto
local redactor = paymos.redactor
local problem = paymos.problem
local dedup = paymos.dedup
local webhook = paymos.webhook
local nginx = paymos.nginx

local passed = 0
local failed = 0

local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
    else
        failed = failed + 1
        io.stderr:write("FAIL [" .. name .. "]: " .. tostring(err) .. "\n")
    end
end

local function assert_eq(actual, expected, msg)
    if actual ~= expected then
        error((msg or "assertion failed") .. ": expected=" .. tostring(expected) .. ", actual=" .. tostring(actual), 2)
    end
end

local function assert_true(cond, msg)
    if not cond then
        error(msg or "expected truthy value", 2)
    end
end

local function assert_false(cond, msg)
    if cond then
        error(msg or "expected falsy value", 2)
    end
end

local function assert_contains(haystack, needle, msg)
    if type(haystack) ~= "string" or not string.find(haystack, needle, 1, true) then
        error((msg or "substring missing") .. ": expected '" .. tostring(needle) .. "' in '" .. tostring(haystack) .. "'", 2)
    end
end

local function assert_not_contains(haystack, needle, msg)
    if type(haystack) == "string" and string.find(haystack, needle, 1, true) then
        error((msg or "unexpected substring found") .. ": '" .. tostring(needle) .. "' in '" .. tostring(haystack) .. "'", 2)
    end
end

local function get_nested(tbl, path)
    local cur = tbl
    for i = 1, #path do
        if type(cur) ~= "table" then
            return nil
        end
        cur = cur[path[i]]
    end
    return cur
end

-- Helper: realistic mock `ngx` table for NGINX handler testing (enforces OpenResty `get_headers(max, raw)` truncation)
local function make_mock_ngx(req_opts)
    local raw_list = {}
    if type(req_opts.raw_header_list) == "table" then
        for i = 1, #req_opts.raw_header_list do
            raw_list[i] = { req_opts.raw_header_list[i][1], req_opts.raw_header_list[i][2] }
        end
    else
        for k, v in pairs(req_opts.headers or {}) do
            if type(v) == "table" then
                for i = 1, #v do
                    raw_list[#raw_list + 1] = { k, v[i] }
                end
            else
                raw_list[#raw_list + 1] = { k, v }
            end
        end
    end

    local resp_headers = {}
    local cleared_headers = {}
    local cleared_set = {}
    local set_headers = {}
    local printed = {}
    local exited_status = nil

    local mock
    mock = {
        status = 0,
        header = resp_headers,
        _cleared_headers = cleared_headers,
        _cleared_set = cleared_set,
        _set_headers = set_headers,
        _printed = printed,
        _exited_status = nil,
        _get_headers_calls = 0,
        time = function()
            return req_opts.now or 1700000000
        end,
        now = function()
            return req_opts.now or 1700000000
        end,
        print = function(s)
            printed[#printed + 1] = s
        end,
        exit = function(code)
            exited_status = code
            return code
        end,
        req = {
            get_method = function()
                return req_opts.method or "POST"
            end,
            get_headers = function(max_headers, raw)
                mock._get_headers_calls = mock._get_headers_calls + 1
                local limit = max_headers
                if limit == nil then
                    limit = 100
                end
                local out = {}
                local truncated = nil
                local count = 0
                for i = 1, #raw_list do
                    local pair = raw_list[i]
                    if pair then
                        count = count + 1
                        if limit > 0 and count > limit then
                            truncated = "truncated"
                            break
                        end
                        local key = raw and pair[1] or crypto.to_ascii_lower(pair[1])
                        local val = pair[2]
                        if out[key] == nil then
                            out[key] = val
                        elseif type(out[key]) == "table" then
                            out[key][#out[key] + 1] = val
                        else
                            out[key] = { out[key], val }
                        end
                    end
                end
                return out, truncated
            end,
            read_body = function()
                if req_opts.read_body_error then
                    error(req_opts.read_body_error)
                end
            end,
            get_body_data = function()
                return req_opts.body_data
            end,
            get_body_file = function()
                return req_opts.body_file
            end,
            clear_header = function(name)
                cleared_headers[#cleared_headers + 1] = name
                cleared_set[name] = true
                local target_lower = crypto.to_ascii_lower(name)
                for i = 1, #raw_list do
                    if raw_list[i] and crypto.to_ascii_lower(raw_list[i][1]) == target_lower then
                        raw_list[i] = false
                    end
                end
            end,
            set_header = function(name, val)
                set_headers[name] = val
                raw_list[#raw_list + 1] = { name, val }
            end,
        },
        shared = req_opts.shared or {},
    }

    function mock.body()
        return table.concat(printed)
    end
    function mock.exit_code()
        return exited_status
    end
    return mock
end

-- Helper: mock ngx.shared.DICT supporting safe_add, add, get, replace, set, delete, and OOM simulation
local function make_mock_shdict(opts)
    opts = opts or {}
    local now_fn = opts.clock or function() return 1000 end
    local max_keys = opts.max_keys
    local data = {}
    local count = 0

    local function is_alive(entry)
        if not entry then return false end
        if entry.exp and entry.exp <= now_fn() then
            return false
        end
        return true
    end

    local function sweep_expired()
        for k, e in pairs(data) do
            if not is_alive(e) then
                data[k] = nil
                count = count - 1
            end
        end
    end

    local dict = {
        _safe_set_calls = 0,
        _set_calls = 0,
    }
    function dict:get(k)
        local e = data[k]
        if not is_alive(e) then
            if e then
                data[k] = nil
                count = count - 1
            end
            return nil
        end
        return e.val
    end

    function dict:safe_add(k, v, exptime)
        sweep_expired()
        if data[k] then
            return false, "exists"
        end
        if opts.force_oom or (max_keys and count >= max_keys) then
            return false, "no memory"
        end
        data[k] = { val = v, exp = (exptime and exptime > 0) and (now_fn() + exptime) or nil }
        count = count + 1
        return true, nil
    end

    dict.add = dict.safe_add

    function dict:replace(k, v, exptime)
        sweep_expired()
        if not data[k] then
            return false, "not found"
        end
        data[k] = { val = v, exp = (exptime and exptime > 0) and (now_fn() + exptime) or nil }
        return true, nil
    end

    function dict:safe_set(k, v, exptime)
        self._safe_set_calls = self._safe_set_calls + 1
        sweep_expired()
        if not data[k] then
            if opts.force_oom or (max_keys and count >= max_keys) then
                return false, "no memory"
            end
            count = count + 1
        end
        data[k] = { val = v, exp = (exptime and exptime > 0) and (now_fn() + exptime) or nil }
        return true, nil
    end

    function dict:set(k, v, exptime)
        self._set_calls = self._set_calls + 1
        sweep_expired()
        if not data[k] then
            if opts.force_oom or (max_keys and count >= max_keys) then
                return false, "no memory"
            end
            count = count + 1
        end
        data[k] = { val = v, exp = (exptime and exptime > 0) and (now_fn() + exptime) or nil }
        return true, nil
    end

    function dict:delete(k)
        if data[k] then
            data[k] = nil
            count = count - 1
        end
    end

    return dict
end

-- ===========================================================================
-- 1. Canonical Constants & Catalog Integrity
-- ===========================================================================

test("constants: version, base url, assets, networks, currencies, events, prefixes", function()
    assert_eq(paymos._VERSION, "1.0.0")
    assert_eq(constants._VERSION, "1.0.0")
    assert_eq(constants.DEFAULT_BASE_URL, "https://api.paymos.io")

    assert_eq(#constants.STABLECOINS, 4)
    assert_eq(#constants.GOLD_BACKED_ASSETS, 1)
    assert_eq(#constants.CRYPTO_ASSETS, 5)
    assert_true(constants.is_stablecoin("USDT"))
    assert_true(constants.is_stablecoin("USDC"))
    assert_true(constants.is_stablecoin("USD1"))
    assert_true(constants.is_stablecoin("DAI"))
    assert_false(constants.is_stablecoin("XAUT"), "XAUT must never be classified as a stablecoin")
    assert_true(constants.is_gold_backed_asset("XAUT"))
    assert_true(constants.is_crypto_asset("XAUT"))

    assert_eq(#constants.DEPOSIT_NETWORKS, 13)
    assert_eq(#constants.WITHDRAWAL_NETWORKS, 11)
    assert_eq(#constants.DEPOSIT_ONLY_NETWORKS, 2)
    assert_true(constants.is_deposit_network("TRC20"))
    assert_false(constants.is_deposit_network("tron"))
    assert_true(constants.is_deposit_network("NEAR"))
    assert_true(constants.is_deposit_network("SUI"))
    assert_true(constants.is_deposit_network("PLASMA"))
    assert_false(constants.is_withdrawal_network("NEAR"))
    assert_false(constants.is_withdrawal_network("SUI"))
    assert_true(constants.is_withdrawal_network("PLASMA"))
    assert_true(constants.is_deposit_only_network("NEAR"))
    assert_true(constants.is_deposit_only_network("SUI"))

    assert_eq(#constants.FIAT_CURRENCIES, 45)
    assert_eq(#constants.CURRENCIES, 50)
    assert_true(constants.is_fiat_currency("USD"))
    assert_true(constants.is_fiat_currency("TWD"))
    assert_false(constants.is_fiat_currency("USDT"))

    assert_eq(#constants.WEBHOOK_EVENTS, 18)
    assert_eq(#constants.INVOICE_WEBHOOK_EVENTS, 9)
    assert_eq(#constants.WITHDRAWAL_WEBHOOK_EVENTS, 6)
    assert_eq(#constants.PAYMENT_CHANNEL_WEBHOOK_EVENTS, 3)
    assert_true(constants.is_webhook_event_type("invoice.paid"))
    assert_true(constants.is_webhook_event_type("invoice.paid_late"))
    assert_true(constants.is_webhook_event_type("withdrawal.completion_rewound"))
    assert_true(constants.is_webhook_event_type("payment_channel.deposit.confirmed"))
    assert_false(constants.is_webhook_event_type("invoice.unknown"))

    assert_eq(constants.KEY_PREFIXES.payment_live, "pk_live_")
    assert_eq(constants.KEY_PREFIXES.payment_test, "pk_test_")
    assert_eq(constants.KEY_PREFIXES.payout_live, "rk_live_")
    assert_eq(constants.KEY_PREFIXES.payout_test, "rk_test_")
    assert_eq(constants.KEY_PREFIXES.secret_live, "sk_live_")
    assert_eq(constants.KEY_PREFIXES.secret_test, "sk_test_")
    assert_eq(constants.KEY_PREFIXES.webhook_secret, "whsec_")

    assert_eq(constants.OBJECT_PREFIXES.invoice, "inv_")
    assert_eq(constants.OBJECT_PREFIXES.withdrawal, "wdr_")
    assert_eq(constants.OBJECT_PREFIXES.payment_channel, "pc_")
    assert_eq(constants.OBJECT_PREFIXES.payment_channel_deposit, "pcd_")
    assert_eq(constants.OBJECT_PREFIXES.event, "evt_")
    assert_eq(constants.OBJECT_PREFIXES.project, "prj_")
    assert_eq(constants.OBJECT_PREFIXES.price, "price_")

    -- Tamper isolation check
    local orig = constants.WEBHOOK_EVENTS[1]
    constants.WEBHOOK_EVENTS[1] = "evil.tampered"
    assert_false(constants.is_webhook_event_type("evil.tampered"))
    assert_true(constants.is_webhook_event_type(orig))
    constants.WEBHOOK_EVENTS[1] = orig
end)

-- ===========================================================================
-- 2. SHA-256, Pure LuaJIT Fallback Parity, HMAC-SHA256, Base64, Constant-Time
-- ===========================================================================

test("crypto: SHA-256 parity across resty.sha256 and pure LuaJIT fallback", function()
    assert_eq(
        crypto.sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert_eq(
        crypto.to_hex(crypto._pure_sha256_raw("")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert_eq(
        crypto.to_hex(crypto._pure_sha256_raw("abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    for _, len in ipairs({ 0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1024 }) do
        local sample = string.rep("A", len)
        assert_eq(
            crypto.to_hex(crypto.sha256_raw(sample)),
            crypto.to_hex(crypto._pure_sha256_raw(sample)),
            "SHA-256 parity mismatch at len=" .. len
        )
    end
end)

test("crypto: RFC 4231 HMAC-SHA256 vectors (including >64-byte key)", function()
    -- RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
    assert_eq(
        crypto.hmac_sha256_hex("Jefe", "what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )
    -- RFC 4231 Test Case 6 (131-byte key > 64-byte block size)
    local key131 = string.rep("\xaa", 131)
    assert_eq(
        crypto.hmac_sha256_hex(key131, "Test Using Larger Than Block-Size Key - Hash Key First"),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    )
    -- Base64 parity
    for _, s in ipairs({ "", "f", "fo", "foo", "foob", "fooba", "foobar", string.rep("\255\0\128", 11) }) do
        assert_eq(crypto.encode_base64(s), crypto._pure_encode_base64(s))
    end
end)

test("crypto: constant_time_equals", function()
    assert_true(crypto.constant_time_equals("", ""))
    assert_true(crypto.constant_time_equals("abc123", "abc123"))
    assert_false(crypto.constant_time_equals("abc123", "abc124"))
    assert_false(crypto.constant_time_equals("abc123", "bbc123"))
    assert_false(crypto.constant_time_equals("abc123", "abc12"))
    assert_false(crypto.constant_time_equals("", "a"))
    assert_false(crypto.constant_time_equals(nil, "a"))
    assert_false(crypto.constant_time_equals("a", 123))
end)

-- ===========================================================================
-- 3. Canonical `contract.json` Merchant API Request Signing Vectors
-- ===========================================================================

test("contract.json: post_signing vector", function()
    local signed, err = crypto.sign_request_headers({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        timestamp = "1700000000",
        method = "POST",
        path = "/v1/invoices",
        query = "",
        body = '{"amount":"10.00"}',
    })
    assert_eq(err, nil)
    assert_eq(signed.body_hash, "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53")
    assert_eq(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
    assert_eq(signed.authorization, "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
    assert_eq(signed.headers["Authorization"], "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
    assert_eq(signed.headers["X-Request-Timestamp"], "1700000000")
end)

test("contract.json: post_empty_body_signing vector (empty body -> empty string hash)", function()
    for _, body_val in ipairs({ "", nil }) do
        local signed, err = crypto.sign_request_headers({
            api_key = "pk_test_key",
            api_secret = "sk_test_secret",
            timestamp = 1700000000,
            method = "post",
            path = "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
            query = "",
            body = body_val,
        })
        assert_eq(err, nil)
        assert_eq(signed.body_hash, "")
        assert_eq(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
        assert_eq(signed.authorization, "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
    end
end)

test("contract.json: get_query_signing vector (table & raw query string)", function()
    local signed_tbl, err1 = crypto.sign_request_headers({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        timestamp = "1700000000",
        method = "GET",
        path = "/v1/invoices",
        query = {
            status = { "paid_over", "paid" },
            project_id = "prj/a",
            limit = 50,
        },
        body = "",
    })
    assert_eq(err1, nil)
    assert_eq(signed_tbl.query, "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over")
    assert_eq(signed_tbl.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")

    local signed_raw, err2 = crypto.sign_request_headers({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        timestamp = 1700000000,
        method = "GET",
        path = "/v1/invoices",
        query = "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
        body = "",
    })
    assert_eq(err2, nil)
    assert_eq(signed_raw.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")
end)

test("crypto: RFC 3986 encoding, path segments, and signing validation", function()
    assert_eq(crypto.rfc3986_encode("a!b'c(d)e*f/g h~-_."), "a%21b%27c%28d%29e%2Af%2Fg%20h~-_.")
    assert_eq(crypto.encode_path_segment("inv_123"), "inv_123")
    local bad1 = crypto.encode_path_segment("../secret")
    assert_eq(bad1, nil)
    local bad2 = crypto.encode_path_segment("a/b")
    assert_eq(bad2, nil)

    local s1 = crypto.sign_request_headers({
        api_key = "pk_test:bad",
        api_secret = "sk_test_secret",
        timestamp = 1700000000,
        method = "GET",
        path = "/v1/time",
    })
    assert_eq(s1, nil)

    local s2 = crypto.sign_request_headers({
        api_key = "pk_test_key",
        api_secret = "sk_live_",
        timestamp = 1700000000,
        method = "GET",
        path = "/v1/time",
    })
    assert_eq(s2, nil)
end)

-- ===========================================================================
-- 4. ALL 17 Canonical `contract.json` Webhook Vectors (Core + 16 TON)
-- ===========================================================================

test("contract.json: core dual-v1 webhook vector", function()
    local raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    local header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    local event, err, ver = webhook.construct_event({
        secret = "whsec_test_secret",
        signature_header = header,
        raw_body = raw_body,
        now_seconds = 1700000000,
        tolerance_seconds = 300,
    })
    assert_eq(err, nil)
    assert_true(ver.valid)
    assert_eq(ver.matched_index, 2)
    assert_eq(ver.signature_count, 2)
    assert_eq(ver.matched_signature, "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b")
    assert_eq(event.event_id, "evt_123")
    assert_eq(event.event_type, "invoice.paid")
    assert_eq(event.version, 1)
    assert_eq(event.data.invoice_id, "inv_123")
end)

local TON_VECTORS = {
    {
        name = "invoice_raw",
        event_id = "evt_invoice_raw",
        event_type = "invoice.paid",
        version = 1,
        header = "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        raw_body = '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expect = {
            { { "payment", "address" }, "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e" },
            { { "payment", "contract_address" }, "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe" },
            { { "payment", "expected" }, "10.50" },
            { { "payment", "network" }, "TON" },
            { { "is_test" }, false },
        },
    },
    {
        name = "withdrawal_raw",
        event_id = "evt_withdrawal_raw",
        event_type = "withdrawal.completed",
        version = 1,
        header = "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        raw_body = '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect = {
            { { "destination_address" }, "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e" },
            { { "amount" }, "10.50" },
            { { "network" }, "TON" },
            { { "is_test" }, false },
        },
    },
    {
        name = "refund_raw",
        event_id = "evt_refund_raw",
        event_type = "withdrawal.completed",
        version = 1,
        header = "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        raw_body = '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        expect = {
            { { "invoice_id" }, "inv_1" },
            { { "mode" }, "overpayment" },
            { { "is_final" }, true },
            { { "created_at" }, 1700000000 },
        },
    },
    {
        name = "channel_deposit_raw",
        event_id = "evt_channel_deposit_raw",
        event_type = "payment_channel.deposit.confirmed",
        version = 1,
        header = "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        raw_body = '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect = {
            { { "gross" }, "10.50" },
            { { "network" }, "TON" },
        },
    },
    {
        name = "invoice_friendly",
        event_id = "evt_invoice_friendly",
        event_type = "invoice.paid",
        version = 1,
        header = "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        raw_body = '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expect = {
            { { "payment", "address" }, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
            { { "payment", "contract_address" }, "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs" },
        },
    },
    {
        name = "withdrawal_friendly",
        event_id = "evt_withdrawal_friendly",
        event_type = "withdrawal.completed",
        version = 1,
        header = "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        raw_body = '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect = {
            { { "destination_address" }, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
        },
    },
    {
        name = "refund_friendly",
        event_id = "evt_refund_friendly",
        event_type = "withdrawal.completed",
        version = 1,
        header = "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        raw_body = '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        expect = {
            { { "type" }, "refund" },
            { { "project_id" }, "prj_1" },
        },
    },
    {
        name = "channel_deposit_friendly",
        event_id = "evt_channel_deposit_friendly",
        event_type = "payment_channel.deposit.confirmed",
        version = 1,
        header = "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        raw_body = '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect = {
            { { "source_address" }, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
        },
    },
    {
        name = "invoice_v1",
        event_id = "evt_invoice_v1",
        event_type = "invoice.paid",
        version = 1,
        header = "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        raw_body = '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expect = { { { "payment", "expected" }, "10.50" } },
    },
    {
        name = "withdrawal_v1",
        event_id = "evt_withdrawal_v1",
        event_type = "withdrawal.completed",
        version = 1,
        header = "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        raw_body = '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect = { { { "amount" }, "10.50" } },
    },
    {
        name = "refund_v1",
        event_id = "evt_refund_v1",
        event_type = "withdrawal.completed",
        version = 1,
        header = "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        raw_body = '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect = { { { "type" }, "refund" }, { { "invoice_id" }, "inv_1" } },
    },
    {
        name = "channel_deposit_v1",
        event_id = "evt_channel_deposit_v1",
        event_type = "payment_channel.deposit.confirmed",
        version = 1,
        header = "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        raw_body = '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect = { { { "gross" }, "10.50" } },
    },
    {
        name = "invoice_v2",
        event_id = "evt_invoice_v2",
        event_type = "invoice.paid",
        version = 2,
        header = "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        raw_body = '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expect = { { { "payment", "address" }, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" } },
    },
    {
        name = "withdrawal_v2",
        event_id = "evt_withdrawal_v2",
        event_type = "withdrawal.completed",
        version = 2,
        header = "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        raw_body = '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect = { { { "destination_address" }, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" } },
    },
    {
        name = "refund_v2",
        event_id = "evt_refund_v2",
        event_type = "withdrawal.completed",
        version = 2,
        header = "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        raw_body = '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect = { { { "type" }, "refund" }, { { "first_sender" }, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" } },
    },
    {
        name = "channel_deposit_v2",
        event_id = "evt_channel_deposit_v2",
        event_type = "payment_channel.deposit.confirmed",
        version = 2,
        header = "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        raw_body = '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect = { { { "contract_address" }, "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs" } },
    },
}

test("contract.json: all 16 TON webhook vectors (raw, friendly, v1, v2)", function()
    for _, v in ipairs(TON_VECTORS) do
        local event, err, ver = webhook.construct_event({
            secret = "whsec_sdk_fixture",
            signature_header = v.header,
            raw_body = v.raw_body,
            now_seconds = 1700000000,
            tolerance_seconds = 300,
        })
        assert_eq(err, nil, "TON vector failed: " .. v.name)
        assert_true(ver.valid, "TON verification failed: " .. v.name)
        assert_eq(event.event_id, v.event_id)
        assert_eq(event.event_type, v.event_type)
        assert_eq(event.version, v.version)
        for _, exp in ipairs(v.expect) do
            assert_eq(get_nested(event.data, exp[1]), exp[2], "TON expect mismatch in " .. v.name)
        end
    end
end)

-- ===========================================================================
-- 5. Strict X-Webhook-Signature Parser & Secret Rotation
-- ===========================================================================

test("webhook: strict X-Webhook-Signature parser rejections", function()
    local valid_sig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    local upper_sig = string.upper(valid_sig)

    -- Uppercase hex rejected
    local p1, e1 = webhook.parse_signature_header("t=1700000000,v1=" .. upper_sig)
    assert_eq(p1, nil); assert_eq(e1, "malformed_header")

    -- Whitespace rejected (leading, trailing, around comma, around =)
    for _, bad in ipairs({
        " t=1700000000,v1=" .. valid_sig,
        "t=1700000000,v1=" .. valid_sig .. " ",
        "t=1700000000, v1=" .. valid_sig,
        "t =1700000000,v1=" .. valid_sig,
        "t=1700000000,v1= " .. valid_sig,
        "t=1700000000,v1=" .. valid_sig .. "\n",
    }) do
        local p, e = webhook.parse_signature_header(bad)
        assert_eq(p, nil, "whitespace should be rejected: " .. bad)
        assert_eq(e, "malformed_header")
    end

    -- Extra '=' rejected
    local p2, e2 = webhook.parse_signature_header("t=1700000000,v1=" .. valid_sig .. "=1")
    assert_eq(p2, nil); assert_eq(e2, "malformed_header")

    -- Unknown keys rejected
    local p3, e3 = webhook.parse_signature_header("t=1700000000,v2=" .. valid_sig .. ",v1=" .. valid_sig)
    assert_eq(p3, nil); assert_eq(e3, "malformed_header")

    -- Duplicate t= rejected
    local p4, e4 = webhook.parse_signature_header("t=1700000000,t=1700000000,v1=" .. valid_sig)
    assert_eq(p4, nil); assert_eq(e4, "malformed_header")

    -- Leading-zero t= rejected
    local p5, e5 = webhook.parse_signature_header("t=01700000000,v1=" .. valid_sig)
    assert_eq(p5, nil); assert_eq(e5, "malformed_header")

    -- Duplicate raw header (table) rejected
    local p6, e6 = webhook.parse_signature_header({ "t=1700000000", "v1=" .. valid_sig })
    assert_eq(p6, nil); assert_eq(e6, "duplicate_signature_header")

    -- 16 v1= entries accepted, 17 rejected
    local parts16 = { "t=1700000000" }
    for i = 1, 16 do parts16[i + 1] = "v1=" .. valid_sig end
    local ok16 = webhook.parse_signature_header(table.concat(parts16, ","))
    assert_true(ok16 ~= nil)
    assert_eq(#ok16.signatures, 16)

    parts16[18] = "v1=" .. valid_sig
    local p17, e17 = webhook.parse_signature_header(table.concat(parts16, ","))
    assert_eq(p17, nil); assert_eq(e17, "malformed_header")
end)

test("webhook: dual-v1 & 1..8 secret array rotation, replay window, max_body_bytes", function()
    local body = '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot"}}'
    local secrets8 = {
        "whsec_rot_1", "whsec_rot_2", "whsec_rot_3", "whsec_rot_4",
        "whsec_rot_5", "whsec_rot_6", "whsec_rot_7", "whsec_rot_8",
    }
    local hdr = webhook.build_signature_header("whsec_unused", 1700000000, body, "whsec_rot_8")

    local res = webhook.verify({
        secret = secrets8,
        signature_header = hdr,
        raw_body = body,
        now_seconds = 1700000300, -- exact boundary 300s
        tolerance_seconds = 300,
    })
    assert_true(res.valid)
    assert_eq(res.matched_index, 2)
    assert_eq(res.matched_secret_index, 8)
    assert_eq(res.skew_seconds, 300)

    -- 301s skew rejected (both past and future)
    local res_old = webhook.verify({
        secret = secrets8,
        signature_header = hdr,
        raw_body = body,
        now_seconds = 1700000301,
        tolerance_seconds = 300,
    })
    assert_false(res_old.valid)
    assert_eq(res_old.reason, "timestamp_skew")

    local res_future = webhook.verify({
        secret = secrets8,
        signature_header = hdr,
        raw_body = body,
        now_seconds = 1699999699,
        tolerance_seconds = 300,
    })
    assert_false(res_future.valid)
    assert_eq(res_future.reason, "timestamp_skew")

    -- >8 secrets rejected (fails closed as empty_secret after constant-time dummy HMAC)
    local secrets9 = { "whsec_1", "whsec_2", "whsec_3", "whsec_4", "whsec_5", "whsec_6", "whsec_7", "whsec_8", "whsec_9" }
    local res9 = webhook.verify({
        secret = secrets9,
        signature_header = hdr,
        raw_body = body,
        now_seconds = 1700000000,
    })
    assert_false(res9.valid)
    assert_eq(res9.reason, "empty_secret")

    -- max_body_bytes check
    local res_big = webhook.verify({
        secret = "whsec_rot_8",
        signature_header = hdr,
        raw_body = body,
        now_seconds = 1700000000,
        max_body_bytes = #body - 1,
    })
    assert_false(res_big.valid)
    assert_eq(res_big.reason, "payload_too_large")
end)

-- ===========================================================================
-- 6. Strict UTF-8, Linear JSON Depth Guard, Envelope Validation
-- ===========================================================================

test("webhook: strict UTF-8, linear JSON depth guard, and envelope validation", function()
    assert_true(webhook.is_valid_utf8("Hello € Привет 日本語 \240\159\154\128"))
    assert_false(webhook.is_valid_utf8("\192\175"))             -- overlong '/'
    assert_false(webhook.is_valid_utf8("\237\160\128"))         -- UTF-16 high surrogate U+D800
    assert_false(webhook.is_valid_utf8("\244\144\128\128"))     -- > U+10FFFF
    assert_false(webhook.is_valid_utf8("\226\130"))             -- truncated 3-byte
    assert_false(webhook.is_valid_utf8("\128"))                 -- lone continuation

    -- Invalid UTF-8 rejected in parse_payload
    local _, uerr = webhook.parse_payload('{"event_id":"evt_1","bad":"\237\160\128"}')
    assert_eq(uerr.code, "invalid_utf8")

    -- JSON depth 64 allowed, 65 rejected; braces inside strings ignored
    local ok64 = webhook.check_json_depth(string.rep("[", 64) .. string.rep("]", 64), 64)
    assert_true(ok64)
    local ok65, derr = webhook.check_json_depth(string.rep("[", 65) .. string.rep("]", 65), 64)
    assert_false(ok65)
    assert_eq(derr, "max_depth_exceeded")

    local deep_in_str = '{"event_id":"evt_s","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"s":"' .. string.rep("{", 100) .. '"}}'
    local parsed_s, serr = webhook.parse_payload(deep_in_str)
    assert_eq(serr, nil)
    assert_eq(parsed_s.event_id, "evt_s")

    -- data: [] MUST be rejected even with cjson.safe
    local _, arr_err = webhook.parse_payload('{"event_id":"evt_a","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}')
    assert_eq(arr_err.code, "invalid_payload")

    -- Root array rejected
    local _, root_err = webhook.parse_payload('[{"event_id":"evt_a"}]')
    assert_eq(root_err.code, "invalid_payload")

    -- Unknown event_type rejected by default, allowed when allow_unknown_event_types = true
    local unk_body = '{"event_id":"evt_u","event_type":"future.event.created","version":1,"occurred_at":1700000000,"data":{"id":"x"}}'
    local _, unk_err = webhook.parse_payload(unk_body)
    assert_eq(unk_err.code, "invalid_payload")

    local unk_evt, unk_ok_err = webhook.parse_payload(unk_body, { allow_unknown_event_types = true })
    assert_eq(unk_ok_err, nil)
    assert_eq(unk_evt.event_type, "future.event.created")

    -- Wildcard unknown event_type still rejected
    local _, wild_err = webhook.parse_payload('{"event_id":"evt_w","event_type":"invoice.*","version":1,"occurred_at":1700000000,"data":{}}', { allow_unknown_event_types = true })
    assert_eq(wild_err.code, "invalid_payload")

    -- All 18 canonical webhook event types accepted
    for _, et in ipairs(constants.WEBHOOK_EVENTS) do
        local b = '{"event_id":"evt_18","event_type":"' .. et .. '","version":1,"occurred_at":1700000000,"data":{"ok":true}}'
        local ev, e = webhook.parse_payload(b)
        assert_eq(e, nil, "canonical event failed: " .. et)
        assert_eq(ev.event_type, et)
    end
end)

-- ===========================================================================
-- 7. Hardened Secret Redactor & Control-Char Scrubber
-- ===========================================================================

test("redactor: keys, headers, multi-encoding escapes, control chars, UTF-8 preservation", function()
    -- Recognizable Paymos credential prefixes
    local raw = "leak pk_live_abc123 rk_test_def456 sk_live_ghi789 whsec_jkl012 ok"
    local scrubbed = redactor.redact_secrets(raw)
    assert_not_contains(scrubbed, "pk_live_abc123")
    assert_not_contains(scrubbed, "rk_test_def456")
    assert_not_contains(scrubbed, "sk_live_ghi789")
    assert_not_contains(scrubbed, "whsec_jkl012")
    assert_eq(scrubbed, "leak [REDACTED] [REDACTED] [REDACTED] [REDACTED] ok")

    -- Word boundary safety vs control-escaped prefix
    assert_eq(redactor.redact_secrets("foo_whsec_bar"), "foo_whsec_bar")
    assert_not_contains(redactor.redact_secrets("\\nwhsec_secret999"), "secret999")
    assert_not_contains(redactor.redact_secrets("%0Awhsec_secret999"), "secret999")
    assert_not_contains(redactor.redact_secrets("\\u000awhsec_secret999"), "secret999")

    -- Authorization & X-Paymos-* headers
    local auth_line = "Authorization: HMAC-SHA256 pk_live_abc123:base64sig==\nX-Paymos-Custom: topsecret42"
    local auth_out = redactor.redact_secrets(auth_line)
    assert_contains(auth_out, "Authorization: HMAC-SHA256 [REDACTED]")
    assert_not_contains(auth_out, "pk_live_abc123")
    assert_not_contains(auth_out, "base64sig")
    assert_not_contains(auth_out, "topsecret42")

    -- JSON \uXXXX, \/, %XX encoded explicit secret
    local sec = "my/secret+val"
    local enc_log = "a=\\u006dy\\/secret%2Bval b=my%2Fsecret%2bval"
    local enc_out = redactor.redact_secrets(enc_log, { sec })
    assert_not_contains(enc_out, "secret")
    assert_contains(enc_out, "[REDACTED]")

    -- Control-char scrubber: strips C0, DEL, UTF-8 C1, U+2028, U+2029; preserves valid UTF-8
    local ctrl = "ok\0\1\n\r\127\194\133\194\155\226\128\168\226\128\169 € Привет"
    local clean = redactor.strip_control_chars(ctrl)
    assert_eq(clean, "ok € Привет")

    -- Table cycle & depth redaction
    local cyc = { api_secret = "sk_live_secret1", nested = { ok = "pk_test_12345" } }
    cyc.self = cyc
    local rtbl = redactor.redact_table(cyc)
    assert_eq(rtbl.api_secret, "[REDACTED]")
    assert_eq(rtbl.nested.ok, "[REDACTED]")
    assert_eq(rtbl.self, "[Circular]")

    -- Header sanitization
    local sh = redactor.sanitize_headers({
        ["Authorization"] = "HMAC-SHA256 pk_live_x:sig",
        ["X-Paymos-Internal"] = "secretval",
        ["X-Webhook-Signature"] = { "t=1,v1=aaa", "t=2,v1=bbb" },
        ["Content-Type"] = "application/json",
    })
    assert_eq(sh["Authorization"], "[REDACTED]")
    assert_eq(sh["X-Paymos-Internal"], "[REDACTED]")
    assert_eq(sh["X-Webhook-Signature"], "[REDACTED]")
    assert_eq(sh["Content-Type"], "application/json")
end)

-- ===========================================================================
-- 8. Deduplication: O(1) Memory Store & ngx.shared.DICT (Mock + Real OpenResty)
-- ===========================================================================

test("dedup: pure-Lua O(1) memory store lifecycle, TTL, capacity, release never overwrites completed", function()
    local now = 1000
    local store = assert(dedup.new_memory({
        max_entries = 2,
        in_flight_ttl = 10,
        completed_ttl = 100,
        clock = function() return now end,
    }))

    assert_eq(store:try_start("evt_1"), "acquired")
    assert_eq(store:try_start("evt_1"), "in_flight")
    assert_eq(store:release("evt_1"), true)
    assert_eq(store:try_start("evt_1"), "acquired")
    assert_eq(store:mark_completed("evt_1"), true)
    assert_eq(store:try_start("evt_1"), "completed")

    -- CRITICAL invariant: release() must NEVER overwrite completed
    assert_eq(store:release("evt_1"), false)
    assert_eq(store:try_start("evt_1"), "completed")

    -- Capacity eviction: evicts oldest completed when needed, returns overloaded when all slots in_flight
    assert_eq(store:try_start("evt_2"), "acquired")
    assert_eq(store:try_start("evt_3"), "acquired") -- evicts completed evt_1
    assert_eq(store:in_flight_count(), 2)
    assert_eq(store:completed_count(), 0)
    assert_eq(store:try_start("evt_4"), "overloaded")

    -- Advance clock past in_flight_ttl (10s) -> stale locks expire automatically
    now = 1011
    assert_eq(store:try_start("evt_4"), "acquired")
    assert_eq(store:in_flight_count(), 1)
end)

test("dedup: ngx.shared.DICT adapter (mock OOM, lifecycle, release safety)", function()
    local now = 5000
    local mock_dict = make_mock_shdict({ max_keys = 2, clock = function() return now end })
    local store = assert(dedup.new_shared_dict(mock_dict, {
        in_flight_ttl = 30,
        completed_ttl = 300,
    }))

    assert_eq(store:try_start("evt_s1"), "acquired")
    assert_eq(store:try_start("evt_s1"), "in_flight")
    assert_eq(store:release("evt_s1"), true)
    assert_eq(store:try_start("evt_s1"), "acquired")
    assert_eq(store:mark_completed("evt_s1"), true)
    assert_eq(store:try_start("evt_s1"), "completed")
    assert_eq(store:release("evt_s1"), false)
    assert_eq(store:try_start("evt_s1"), "completed")

    assert_eq(store:try_start("evt_s2"), "acquired")
    assert_eq(store:try_start("evt_s3"), "overloaded")

    now = 5031 -- evt_s2 in_flight expires, evt_s1 completed still alive
    assert_eq(store:try_start("evt_s1"), "completed")
    assert_eq(store:try_start("evt_s3"), "acquired")
end)

-- Real OpenResty `ngx.shared.paymos_dedup` test (executed when running under `resty --shdict="paymos_dedup 2m"`)
local g_ngx = rawget(_G, "ngx")
if g_ngx and type(g_ngx.shared) == "table" and g_ngx.shared.paymos_dedup then
    test("dedup: REAL OpenResty ngx.shared.paymos_dedup zone", function()
        g_ngx.shared.paymos_dedup:flush_all()
        local store = assert(dedup.new_shared_dict("paymos_dedup", {
            in_flight_ttl = 60,
            completed_ttl = 600,
        }))
        assert_eq(store:try_start("evt_real_1"), "acquired")
        assert_eq(store:try_start("evt_real_1"), "in_flight")
        assert_eq(store:release("evt_real_1"), true)
        assert_eq(store:try_start("evt_real_1"), "acquired")
        assert_eq(store:mark_completed("evt_real_1"), true)
        assert_eq(store:try_start("evt_real_1"), "completed")
        assert_eq(store:release("evt_real_1"), false)
        assert_eq(store:try_start("evt_real_1"), "completed")
    end)
end

-- ===========================================================================
-- 9. NGINX Handler (`handle_request` & `verify_access`) End-to-End Tests
-- ===========================================================================

test("nginx: 405, 415, 413 (Content-Length, body size, and disk-spooled body)", function()
    -- 405 GET
    local g405 = make_mock_ngx({ method = "GET" })
    nginx.handle_request({ secret = "whsec_test_secret", ngx = g405 })
    assert_eq(g405.exit_code(), 405)
    assert_eq(g405.header["Allow"], "POST")
    assert_eq(g405.header["Content-Type"], "application/problem+json; charset=utf-8")
    assert_eq(g405.header["X-Content-Type-Options"], "nosniff")
    assert_eq(g405.header["Cache-Control"], "no-store")
    assert_contains(g405.body(), '"code":"method_not_allowed"')

    -- 415 non-JSON Content-Type
    local g415 = make_mock_ngx({ method = "POST", headers = { ["Content-Type"] = "text/plain" } })
    nginx.handle_request({ secret = "whsec_test_secret", ngx = g415 })
    assert_eq(g415.exit_code(), 415)
    assert_contains(g415.body(), '"code":"unsupported_media_type"')

    -- 413 Content-Length exceeds max_body_bytes
    local g413_cl = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["Content-Length"] = "2097152" },
    })
    nginx.handle_request({ secret = "whsec_test_secret", max_body_bytes = 1048576, ngx = g413_cl })
    assert_eq(g413_cl.exit_code(), 413)
    assert_contains(g413_cl.body(), '"code":"payload_too_large"')

    -- 413 disk-spooled body (get_body_data() == nil, get_body_file() ~= nil)
    local valid_sig = webhook.build_signature_header("whsec_test_secret", 1700000000, "{}")
    local g413_disk = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = valid_sig },
        body_data = nil,
        body_file = "/var/cache/nginx/client_temp/0000000001",
    })
    nginx.handle_request({ secret = "whsec_test_secret", now_seconds = 1700000000, ngx = g413_disk })
    assert_eq(g413_disk.exit_code(), 413)
    assert_contains(g413_disk.body(), '"code":"payload_too_large"')
end)

test("nginx: zero secret-presence oracle (byte-identical 401 across all invalid_signature cases)", function()
    local body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    local valid_sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)
    local wrong_sig = webhook.build_signature_header("whsec_wrong_secret", 1700000000, body)

    local cases = {
        { headers = { ["Content-Type"] = "application/json" }, secret = "whsec_test_secret" },                                    -- missing
        { headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = { valid_sig, valid_sig } }, secret = "whsec_test_secret" }, -- duplicate header
        { headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = "t=1700000000,v1=BAD" }, secret = "whsec_test_secret" },    -- malformed
        { headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = wrong_sig }, secret = "whsec_test_secret" },                -- hmac mismatch
        { headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = valid_sig }, secret = nil },                                -- unconfigured secret
        { headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = valid_sig }, secret = function() error("vault down") end }, -- resolver crash
    }

    local expected_body = nil
    for i, c in ipairs(cases) do
        local g = make_mock_ngx({
            method = "POST",
            headers = c.headers,
            body_data = body,
        })
        nginx.handle_request({
            secret = c.secret,
            now_seconds = 1700000000,
            ngx = g,
        })
        assert_eq(g.exit_code(), 401, "case " .. i .. " should be 401")
        assert_eq(g.header["Content-Type"], "application/problem+json; charset=utf-8")
        if expected_body == nil then
            expected_body = g.body()
            assert_contains(expected_body, '"code":"invalid_signature"')
        else
            assert_eq(g.body(), expected_body, "case " .. i .. " differed from byte-identical 401 body")
        end
    end

    -- Timestamp skew returns 401 timestamp_skew identically whether secret is configured or not
    local g_skew1 = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = valid_sig },
        body_data = body,
    })
    nginx.handle_request({ secret = "whsec_test_secret", now_seconds = 1700000999, ngx = g_skew1 })
    assert_eq(g_skew1.exit_code(), 401)
    assert_contains(g_skew1.body(), '"code":"timestamp_skew"')

    local g_skew2 = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = valid_sig },
        body_data = nil,
    })
    nginx.handle_request({ secret = nil, now_seconds = 1700000999, ngx = g_skew2 })
    assert_eq(g_skew2.exit_code(), 401)
    assert_eq(g_skew2.body(), g_skew1.body())
end)

test("nginx: full delivery, dedup 200 duplicate, 503 in_flight/overloaded, pcall release & zero error leak", function()
    local body = '{"event_id":"evt_deliv_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_99"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)
    local dict = make_mock_shdict()
    local store = assert(dedup.new_shared_dict(dict))

    -- 1. Handler throws error containing a live secret -> static 500 with ZERO leak, lock released
    local captured_err = nil
    local g_fail = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json; charset=utf-8", ["X-Webhook-Signature"] = sig },
        body_data = body,
    })
    nginx.handle_request({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        dedup = store,
        ngx = g_fail,
        on_event = function()
            error("upstream db failed with sk_live_secret_leak_999")
        end,
        on_error = function(safe_err)
            captured_err = safe_err
        end,
    })
    assert_eq(g_fail.exit_code(), 500)
    assert_contains(g_fail.body(), '"code":"webhook_handler_error"')
    assert_not_contains(g_fail.body(), "upstream db failed")
    assert_not_contains(g_fail.body(), "sk_live_secret_leak_999")
    assert_true(captured_err ~= nil)
    assert_not_contains(captured_err, "sk_live_secret_leak_999")
    assert_contains(captured_err, "[REDACTED]")

    -- 2. Retry succeeds (because failed in_flight lock was released!)
    local delivered_count = 0
    local g_ok = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/vnd.paymos+json", ["X-Webhook-Signature"] = sig },
        body_data = body,
    })
    nginx.handle_request({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        dedup = store,
        ngx = g_ok,
        on_event = function(evt)
            delivered_count = delivered_count + 1
            assert_eq(evt.data.invoice_id, "inv_99")
        end,
    })
    assert_eq(g_ok.exit_code(), 200)
    assert_eq(g_ok.body(), '{"received":true,"duplicate":false}')
    assert_eq(delivered_count, 1)

    -- 3. Duplicate replay returns idempotent 200 without re-invoking on_event
    local g_dup = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = sig },
        body_data = body,
    })
    nginx.handle_request({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        dedup = store,
        ngx = g_dup,
        on_event = function()
            delivered_count = delivered_count + 1
        end,
    })
    assert_eq(g_dup.exit_code(), 200)
    assert_eq(g_dup.body(), '{"received":true,"duplicate":true}')
    assert_eq(delivered_count, 1)

    -- 4. Concurrent in_flight returns 503 with Retry-After: 5
    local body2 = '{"event_id":"evt_inflight_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_100"}}'
    local sig2 = webhook.build_signature_header("whsec_test_secret", 1700000000, body2)
    assert_eq(store:try_start("evt_inflight_1"), "acquired")
    local g_503 = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = sig2 },
        body_data = body2,
    })
    nginx.handle_request({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        dedup = store,
        ngx = g_503,
    })
    assert_eq(g_503.exit_code(), 503)
    assert_eq(g_503.header["Retry-After"], "5")
    assert_contains(g_503.body(), '"code":"event_in_flight"')

    -- 5. Shared dict OOM -> 503 webhook_overloaded with Retry-After: 5
    local oom_store = assert(dedup.new_shared_dict(make_mock_shdict({ force_oom = true })))
    local g_oom = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = sig2 },
        body_data = body2,
    })
    nginx.handle_request({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        dedup = oom_store,
        ngx = g_oom,
    })
    assert_eq(g_oom.exit_code(), 503)
    assert_eq(g_oom.header["Retry-After"], "5")
    assert_contains(g_oom.body(), '"code":"webhook_overloaded"')
end)

test("nginx: verify_access strips spoofed X-Paymos-Verified and sets headers only on valid HMAC", function()
    local body = '{"event_id":"evt_gw_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_gw"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)

    -- Spoofed request with bad signature: verified header cleared, 401 returned
    local g_bad = make_mock_ngx({
        method = "POST",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Paymos-Verified"] = "true",
            ["X-Webhook-Signature"] = "t=1700000000,v1=" .. string.rep("0", 64),
        },
        body_data = body,
    })
    nginx.verify_access({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        verified_header = "X-Paymos-Verified",
        timestamp_header = "X-Paymos-Verified-Timestamp",
        ngx = g_bad,
    })
    assert_eq(g_bad.exit_code(), 401)
    assert_eq(g_bad._cleared_headers[1], "X-Paymos-Verified")
    assert_eq(g_bad._set_headers["X-Paymos-Verified"], nil)

    -- Valid request: verified headers set and returns true
    local g_ok = make_mock_ngx({
        method = "POST",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Webhook-Signature"] = sig,
        },
        body_data = body,
    })
    local ok, ver, evt = nginx.verify_access({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        verified_header = "X-Paymos-Verified",
        timestamp_header = "X-Paymos-Verified-Timestamp",
        ngx = g_ok,
    })
    assert_true(ok)
    assert_eq(g_ok.exit_code(), nil)
    assert_eq(g_ok._set_headers["X-Paymos-Verified"], "true")
    assert_eq(g_ok._set_headers["X-Paymos-Verified-Timestamp"], "1700000000")
    assert_eq(ver.timestamp, 1700000000)
    assert_eq(evt.event_id, "evt_gw_1")
end)

-- ===========================================================================
-- 10. Round-1 Hostile Audit Regressions (H-1..H-4, M-1..M-7, L-1..L-5)
-- ===========================================================================

test("audit [H-1]: get_headers truncation fails closed before secret lookup (101 headers + dup sig at #101)", function()
    local body = '{"event_id":"evt_trunc","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)

    local hdr_list = {
        { "Content-Type", "application/json" },
        { "X-Webhook-Signature", sig },
    }
    for i = 3, 100 do
        hdr_list[i] = { "X-Pad-" .. tostring(i), "v" }
    end
    -- Header #101 carries a smuggled duplicate X-Webhook-Signature
    hdr_list[101] = { "X-Webhook-Signature", "t=1700000000,v1=" .. string.rep("0", 64) }

    local secret_called = false
    local g1 = make_mock_ngx({ method = "POST", raw_header_list = hdr_list, body_data = body })
    nginx.handle_request({
        secret = function()
            secret_called = true
            return "whsec_test_secret"
        end,
        now_seconds = 1700000000,
        ngx = g1,
    })
    assert_eq(g1.exit_code(), 400)
    assert_contains(g1.body(), '"code":"invalid_payload"')
    assert_false(secret_called, "secret resolver must not be called on truncated headers")

    -- Identical 400 response when unconfigured (zero secret-presence oracle)
    local g2 = make_mock_ngx({ method = "POST", raw_header_list = hdr_list, body_data = body })
    nginx.handle_request({ secret = nil, now_seconds = 1700000000, ngx = g2 })
    assert_eq(g2.exit_code(), 400)
    assert_eq(g2.body(), g1.body())

    -- verify_access also fails closed on truncated headers after clearing spoofed X-Paymos-*
    local g3 = make_mock_ngx({ method = "POST", raw_header_list = hdr_list, body_data = body })
    nginx.verify_access({ secret = "whsec_test_secret", now_seconds = 1700000000, ngx = g3 })
    assert_eq(g3.exit_code(), 400)
    assert_true(g3._cleared_set["X-Paymos-Verified"])
    assert_true(g3._cleared_set["X_Paymos_Verified"])

    -- Raising opts.max_headers to 105 lets the duplicate at #101 be seen and rejected as 401
    local g4 = make_mock_ngx({ method = "POST", raw_header_list = hdr_list, body_data = body })
    nginx.handle_request({ secret = "whsec_test_secret", max_headers = 105, now_seconds = 1700000000, ngx = g4 })
    assert_eq(g4.exit_code(), 401)
    assert_contains(g4.body(), '"code":"invalid_signature"')
end)

test("audit [H-2]: verify_access strips all X-Paymos-* & underscore variants; underscore sig dup rejected", function()
    local body = '{"event_id":"evt_h2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)

    -- Even on a rejected GET (405), ALL spoofed X-Paymos-* headers and underscore variants are stripped
    local g_strip = make_mock_ngx({
        method = "GET",
        raw_header_list = {
            { "X-Paymos-Verified", "true" },
            { "X_Paymos_Verified", "true" },
            { "X-Paymos-Verified-Timestamp", "999999" },
            { "X_Paymos_Verified_Timestamp", "999999" },
            { "X-Paymos-Custom-Role", "admin" },
            { "X_Paymos_Internal_Flag", "1" },
        },
    })
    nginx.verify_access({ secret = "whsec_test_secret", ngx = g_strip })
    assert_eq(g_strip.exit_code(), 405)
    assert_true(g_strip._cleared_set["X-Paymos-Verified"])
    assert_true(g_strip._cleared_set["X_Paymos_Verified"])
    assert_true(g_strip._cleared_set["X-Paymos-Verified-Timestamp"])
    assert_true(g_strip._cleared_set["X_Paymos_Verified_Timestamp"])
    assert_true(g_strip._cleared_set["X-Paymos-Custom-Role"])
    assert_true(g_strip._cleared_set["X_Paymos_Custom_Role"])
    assert_true(g_strip._cleared_set["X_Paymos_Internal_Flag"])
    assert_true(g_strip._cleared_set["X-Paymos-Internal-Flag"])

    -- Duplicate signature via hyphen + underscore variant (`X-Webhook-Signature` + `X_Webhook_Signature`)
    local g_dup = make_mock_ngx({
        method = "POST",
        raw_header_list = {
            { "Content-Type", "application/json" },
            { "X-Webhook-Signature", sig },
            { "X_Webhook_Signature", sig },
        },
        body_data = body,
    })
    nginx.handle_request({ secret = "whsec_test_secret", now_seconds = 1700000000, ngx = g_dup })
    assert_eq(g_dup.exit_code(), 401)
    assert_contains(g_dup.body(), '"code":"invalid_signature"')
end)

test("audit [H-3] & [M-5]: linear-time redactor (zero O(N^2) backtracking) and JSON-escaped header quotes", function()
    -- Adversarial repeated prefix: must complete in O(N) time (< 250ms even on slow CI; typically < 5ms)
    local payload = string.rep("x-paymos-", 10000)
    local t0 = os.clock()
    local res = redactor.redact_secrets(payload)
    local elapsed = os.clock() - t0
    assert_eq(res, payload)
    assert_true(elapsed < 0.5, "redactor took too long (possible quadratic blowup): " .. tostring(elapsed) .. "s")

    -- [M-5] JSON-in-string escaped quotes around header name & value
    local escaped_json = '{\\"Authorization\\":\\"Basic dXNlcjpwYXNz\\",\\"X-Paymos-Custom\\":\\"tok_secret_99\\"}'
    local out_esc = redactor.redact_secrets(escaped_json)
    assert_not_contains(out_esc, "dXNlcjpwYXNz")
    assert_not_contains(out_esc, "tok_secret_99")
    assert_contains(out_esc, "[REDACTED]")

    -- [M-5] Escaped quote inside quoted header value must NOT truncate redaction
    local inner_esc = '{"X-Paymos-Custom":"foo\\"bar_super_secret_tail","ok":"keep"}'
    local out_inner = redactor.redact_secrets(inner_esc)
    assert_not_contains(out_inner, "bar_super_secret_tail")
    assert_contains(out_inner, '"ok":"keep"')

    -- Nested escaped quote inside JSON-in-string (`\\\"`) must NOT truncate redaction
    local nested_esc = '{\\"X-Paymos-Custom\\":\\"foo\\\\\\"nested_secret_tail\\",\\"ok\\":\\"keep\\"}'
    local out_nested = redactor.redact_secrets(nested_esc)
    assert_not_contains(out_nested, "nested_secret_tail")
    assert_contains(out_nested, '\\"ok\\":\\"keep\\"')
end)

test("audit [H-4]: lock ownership token prevents stale-worker release race & mark_completed prefers safe_set", function()
    -- 1. MemoryStore stale-lock race
    local now = 1000
    local mstore = assert(dedup.new_memory({ in_flight_ttl = 10, completed_ttl = 100, clock = function() return now end }))
    local st1, tok1 = mstore:try_start("evt_race")
    assert_eq(st1, "acquired")
    assert_true(type(tok1) == "string" and #tok1 > 0)

    -- Lock expires; Worker 2 acquires fresh token
    now = 1011
    local st2, tok2 = mstore:try_start("evt_race")
    assert_eq(st2, "acquired")
    assert_true(tok2 ~= tok1)

    -- Stale Worker 1 fails and calls release(event_id, tok1) -> MUST NOT release Worker 2's active lock!
    assert_eq(mstore:release("evt_race", tok1), false)
    assert_eq(mstore:try_start("evt_race"), "in_flight")

    -- Worker 2 releasing its own token succeeds
    assert_eq(mstore:release("evt_race", tok2), true)
    assert_eq(mstore:try_start("evt_race"), "acquired")

    -- 2. SharedDictStore stale-lock race + safe_set preference
    local sclock = 2000
    local sdict = make_mock_shdict({ clock = function() return sclock end })
    local sstore = assert(dedup.new_shared_dict(sdict, { in_flight_ttl = 10, completed_ttl = 100 }))
    local sst1, stok1 = sstore:try_start("evt_srace")
    assert_eq(sst1, "acquired")

    sclock = 2011
    local sst2, stok2 = sstore:try_start("evt_srace")
    assert_eq(sst2, "acquired")
    assert_true(stok2 ~= stok1)
    assert_eq(sstore:release("evt_srace", stok1), false)
    assert_eq(sstore:try_start("evt_srace"), "in_flight")

    -- When key expired right before mark_completed, replace returns "not found" and falls back to safe_set (not set)
    sclock = 2025
    assert_eq(sstore:mark_completed("evt_srace"), true)
    assert_eq(sdict._safe_set_calls, 1)
    assert_eq(sdict._set_calls, 0)
    assert_eq(sstore:release("evt_srace", stok2), false)
    assert_eq(sstore:try_start("evt_srace"), "completed")
end)

test("audit [M-1]: dedup rejects invalid opts.ttl (0, negative, false, NaN, inf, string)", function()
    local sdict = make_mock_shdict()
    for _, bad_ttl in ipairs({ 0, -5, false, 0 / 0, math.huge, -math.huge, "60" }) do
        local ms, merr = dedup.new_memory({ ttl = bad_ttl })
        assert_eq(ms, nil, "new_memory should reject bad ttl: " .. tostring(bad_ttl))
        assert_true(type(merr) == "string")

        local ss, serr = dedup.new_shared_dict(sdict, { ttl = bad_ttl })
        assert_eq(ss, nil, "new_shared_dict should reject bad ttl: " .. tostring(bad_ttl))
        assert_true(type(serr) == "string")
    end
end)

test("audit [M-2]: sparse arrays and math.huge indices rejected in query & webhook secrets", function()
    -- Sparse array with hole at index 2 (LuaJIT #t could be 1 or 3 depending on hash layout)
    local sparse_q = { status = { [1] = "paid", [3] = "paid_over" } }
    local q1, qe1 = crypto.build_canonical_query(sparse_q)
    assert_eq(q1, nil); assert_true(type(qe1) == "string")

    local inf_q = { status = { [1] = "paid", [math.huge] = "evil" } }
    local q2, qe2 = crypto.build_canonical_query(inf_q)
    assert_eq(q2, nil); assert_true(type(qe2) == "string")

    local sparse_sec = { [1] = "whsec_a", [3] = "whsec_b" }
    assert_eq(webhook.normalize_secrets(sparse_sec), nil)

    local inf_sec = { [1] = "whsec_a", [math.huge] = "whsec_b" }
    assert_eq(webhook.normalize_secrets(inf_sec), nil)
end)

test("audit [M-3]: unicode-escaped top-level \\u0064ata: [] rejected in check_json_depth & parse_payload", function()
    local escaped_arr = '{"event_id":"evt_m3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"\\u0064ata":[]}'
    local ok_d, info = webhook.check_json_depth(escaped_arr, 64)
    assert_true(ok_d)
    assert_eq(info.top_data_is_object, false, "escaped \\u0064ata array must be detected as non-object")

    local ev, perr = webhook.parse_payload(escaped_arr)
    assert_eq(ev, nil)
    assert_eq(perr.code, "invalid_payload")

    -- Valid escaped key with JSON object still accepted
    local escaped_obj = '{"event_id":"evt_m3_ok","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"\\u0064ata":{"invoice_id":"inv_1"}}'
    local ev2, perr2 = webhook.parse_payload(escaped_obj)
    assert_eq(perr2, nil)
    assert_eq(ev2.data.invoice_id, "inv_1")
end)

test("audit [M-4]: CL+TE smuggling, Content-Length mismatch, and now_seconds = math.huge/NaN rejected", function()
    local body = '{"event_id":"evt_m4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)

    -- Both Content-Length and Transfer-Encoding -> 400 invalid_payload
    local g_clte = make_mock_ngx({
        method = "POST",
        headers = {
            ["Content-Type"] = "application/json",
            ["Content-Length"] = tostring(#body),
            ["Transfer-Encoding"] = "chunked",
            ["X-Webhook-Signature"] = sig,
        },
        body_data = body,
    })
    nginx.handle_request({ secret = "whsec_test_secret", now_seconds = 1700000000, ngx = g_clte })
    assert_eq(g_clte.exit_code(), 400)
    assert_contains(g_clte.body(), '"code":"invalid_payload"')

    -- Content-Length disagrees with #raw_body -> 400 invalid_payload
    local g_mismatch = make_mock_ngx({
        method = "POST",
        headers = {
            ["Content-Type"] = "application/json",
            ["Content-Length"] = tostring(#body + 5),
            ["X-Webhook-Signature"] = sig,
        },
        body_data = body,
    })
    nginx.handle_request({ secret = "whsec_test_secret", now_seconds = 1700000000, ngx = g_mismatch })
    assert_eq(g_mismatch.exit_code(), 400)
    assert_contains(g_mismatch.body(), '"code":"invalid_payload"')

    -- now_seconds = math.huge or NaN -> 401 invalid_signature (never bypasses skew!)
    for _, bad_now in ipairs({ math.huge, -math.huge, 0 / 0 }) do
        local g_inf = make_mock_ngx({
            method = "POST",
            headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = sig },
            body_data = body,
        })
        nginx.handle_request({ secret = "whsec_test_secret", now_seconds = bad_now, ngx = g_inf })
        assert_eq(g_inf.exit_code(), 401)
        assert_contains(g_inf.body(), '"code":"invalid_signature"')
    end
end)

test("audit [M-6]: normalize_raw_query strict ASCII validation", function()
    assert_eq(crypto.normalize_raw_query(""), "")
    assert_eq(crypto.normalize_raw_query("?"), "")
    assert_eq(crypto.normalize_raw_query("a=1&b=2"), "?a=1&b=2")
    assert_eq(crypto.normalize_raw_query("?a=1&b=2"), "?a=1&b=2")

    for _, bad in ipairs({ "??a=1", "?a=1 b=2", "?a=1\tb=2", "?a=1#frag", "?a=\195\169", "?a=1\n" }) do
        local q, err = crypto.normalize_raw_query(bad)
        assert_eq(q, nil, "should reject raw query: " .. bad)
        assert_true(type(err) == "string")
    end
end)

test("audit [L-1..L-5]: -0.0 normalization, constant_time empty, mark_completed full prune, problem headers & JSON_NULL", function()
    -- [L-1] IEEE 754 -0.0 formats as "0" (never "-0")
    local neg_zero = -0.0
    local signed, serr = crypto.sign_request_headers({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        timestamp = neg_zero,
        method = "GET",
        path = "/v1/time",
        query = { offset = neg_zero },
    })
    assert_eq(serr, nil)
    assert_eq(signed.timestamp, "0")
    assert_eq(signed.query, "?offset=0")
    local whdr = webhook.build_signature_header("whsec_test_secret", neg_zero, "{}")
    assert_eq(string.sub(whdr, 1, 5), "t=0,v")

    -- [L-3] constant_time_equals handles empty vs non-empty cleanly without early exit
    assert_false(crypto.constant_time_equals("", "nonempty_string"))
    assert_false(crypto.constant_time_equals("nonempty_string", ""))
    assert_true(crypto.constant_time_equals("", ""))

    -- [L-4] MemoryStore:mark_completed prunes expired in_flight/completed before evicting live completed
    local now = 100
    local ms = assert(dedup.new_memory({ max_entries = 2, in_flight_ttl = 5, completed_ttl = 100, clock = function() return now end }))
    assert_eq(ms:try_start("evt_live_comp"), "acquired")
    assert_eq(ms:mark_completed("evt_live_comp"), true)
    assert_eq(ms:try_start("evt_stale_inf"), "acquired")
    -- Advance clock so evt_stale_inf expires (at 105) while evt_live_comp is still alive (until 200)
    now = 110
    assert_eq(ms:mark_completed("evt_new_comp"), true)
    -- evt_live_comp must NOT have been evicted because evt_stale_inf was pruned first!
    assert_eq(ms:try_start("evt_live_comp"), "completed")
    assert_eq(ms:try_start("evt_new_comp"), "completed")

    -- [L-5] problem.send_ngx ignores invalid RFC 7230 extra header names & webhook.JSON_NULL exported
    local gp = make_mock_ngx({})
    problem.send_ngx("invalid_signature", {
        ["X-Valid-Header"] = "ok",
        ["Bad Header Space"] = "nope",
        ["X-Inject:evil"] = "nope",
    }, gp)
    assert_eq(gp.header["X-Valid-Header"], "ok")
    assert_eq(gp.header["Bad Header Space"], nil)
    assert_eq(gp.header["X-Inject:evil"], nil)
    assert_true(webhook.JSON_NULL ~= nil)
end)

-- ===========================================================================
-- 11. Round-2 Sign-Off Audit Regressions (MEDIUM-1, MEDIUM-2, LOW-1..4)
-- ===========================================================================

test("audit R2 [MEDIUM-1] & [LOW-3]: escaped control delimiters & underscore header prefixes in redactor", function()
    -- [MEDIUM-1] Escaped newline/control delimiters before sensitive headers
    local s1 = redactor.redact_secrets("log\\r\\nAuthorization: Basic dXNlcjpwYXNz")
    assert_not_contains(s1, "dXNlcjpwYXNz")
    assert_contains(s1, "[REDACTED]")

    local s2 = redactor.redact_secrets("log%0AAuthorization: Digest tok_secret_42")
    assert_not_contains(s2, "tok_secret_42")
    assert_contains(s2, "[REDACTED]")

    local s3 = redactor.redact_secrets("log\\u000aX-Paymos-Secret: s_val_99")
    assert_not_contains(s3, "s_val_99")
    assert_contains(s3, "[REDACTED]")

    -- Benign word prefix still preserved
    assert_eq(redactor.redact_secrets("my_authorization: ok"), "my_authorization: ok")

    -- [LOW-3] Underscore header prefixes & is_sensitive_header normalization
    assert_true(redactor.is_sensitive_header("X_Paymos_Internal"))
    assert_true(redactor.is_sensitive_header("X_Webhook_Signature"))
    assert_true(redactor.is_sensitive_header("Proxy_Authorization"))
    assert_true(redactor.is_sensitive_header("X_Custom_Token"))

    local s4 = redactor.redact_secrets("X_Paymos_Secret: hidden1; X_Webhook_Signature: t=1,v1=deadbeef; Proxy_Authorization: Basic abc123")
    assert_not_contains(s4, "hidden1")
    assert_not_contains(s4, "deadbeef")
    assert_not_contains(s4, "abc123")

    -- O(N) guarantee holds for repeated underscore prefix too
    local p_under = string.rep("x_paymos_", 10000)
    local t0 = os.clock()
    assert_eq(redactor.redact_secrets(p_under), p_under)
    assert_true((os.clock() - t0) < 0.5)
end)

test("audit R2 [MEDIUM-2] & [LOW-1]: mixed -/_ custom verified header stripping, single get_headers, 405 before 400", function()
    local body = '{"event_id":"evt_r2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_r2"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)

    -- [MEDIUM-2] Mixed `-`/`_` variant of custom verified_header & timestamp_header stripped even on failure
    local g_mix = make_mock_ngx({
        method = "POST",
        raw_header_list = {
            { "Content-Type", "application/json" },
            { "X-Edge_Webhook-Verified", "true" },
            { "X_Edge-Webhook_Ts", "999999" },
            { "X-Webhook-Signature", "t=1700000000,v1=" .. string.rep("0", 64) },
        },
        body_data = body,
    })
    nginx.verify_access({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        verified_header = "X-Edge-Webhook-Verified",
        timestamp_header = "X-Edge-Webhook-Ts",
        ngx = g_mix,
    })
    assert_eq(g_mix.exit_code(), 401)
    assert_true(g_mix._cleared_set["X-Edge_Webhook-Verified"], "mixed -/_ verified_header must be cleared")
    assert_true(g_mix._cleared_set["X_Edge-Webhook_Ts"], "mixed -/_ timestamp_header must be cleared")
    assert_eq(g_mix._get_headers_calls, 1, "verify_access must call get_headers only once")

    -- [LOW-1] Valid verify_access also calls get_headers exactly once
    local g_ok = make_mock_ngx({
        method = "POST",
        raw_header_list = {
            { "Content-Type", "application/json" },
            { "X-Webhook-Signature", sig },
        },
        body_data = body,
    })
    local ok = nginx.verify_access({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        ngx = g_ok,
    })
    assert_true(ok)
    assert_eq(g_ok._get_headers_calls, 1)

    -- [LOW-1] GET with 101 headers returns 405 (not 400) in BOTH verify_access and handle_request
    local hdr101 = { { "X-Paymos-Verified", "true" } }
    for i = 2, 101 do
        hdr101[i] = { "X-Pad-" .. tostring(i), "v" }
    end
    local g_get_va = make_mock_ngx({ method = "GET", raw_header_list = hdr101 })
    nginx.verify_access({ secret = "whsec_test_secret", ngx = g_get_va })
    assert_eq(g_get_va.exit_code(), 405)
    assert_eq(g_get_va._get_headers_calls, 1)
    assert_true(g_get_va._cleared_set["X-Paymos-Verified"])

    local g_get_hr = make_mock_ngx({ method = "GET", raw_header_list = hdr101 })
    nginx.handle_request({ secret = "whsec_test_secret", ngx = g_get_hr })
    assert_eq(g_get_hr.exit_code(), 405)
end)

test("audit R2 [LOW-2] & [LOW-4]: strict max_json_depth/max_body_bytes bounds and header value C0/DEL rejection", function()
    local body = '{"event_id":"evt_l2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    local sig = webhook.build_signature_header("whsec_test_secret", 1700000000, body)

    -- [LOW-2] check_json_depth rejects false, 0, NaN, math.huge, >512 (never swallowed by `or`)
    for _, bad_depth in ipairs({ false, 0, -1, 0 / 0, math.huge, 513, "64" }) do
        local ok_d, err_d = webhook.check_json_depth("{}", bad_depth)
        assert_false(ok_d, "check_json_depth should reject: " .. tostring(bad_depth))
        assert_eq(err_d, "invalid_max_depth")

        local ev, perr = webhook.parse_payload(body, { max_json_depth = bad_depth })
        assert_eq(ev, nil)
        assert_eq(perr.reason, "invalid_max_depth")
    end

    -- [LOW-2] parse_payload validates max_body_bytes strictly
    for _, bad_max in ipairs({ 0, -10, 0 / 0, math.huge, 10485761, "1024" }) do
        local ev, perr = webhook.parse_payload(body, { max_body_bytes = bad_max })
        assert_eq(ev, nil, "parse_payload should reject bad max_body_bytes: " .. tostring(bad_max))
        assert_eq(perr.reason, "invalid_max_body_bytes")
    end

    -- [LOW-2] nginx.handle_request rejects max_json_depth = false (500 webhook_handler_error)
    local g_bad_depth = make_mock_ngx({
        method = "POST",
        headers = { ["Content-Type"] = "application/json", ["X-Webhook-Signature"] = sig },
        body_data = body,
    })
    nginx.handle_request({
        secret = "whsec_test_secret",
        now_seconds = 1700000000,
        max_json_depth = false,
        ngx = g_bad_depth,
    })
    assert_eq(g_bad_depth.exit_code(), 500)
    assert_contains(g_bad_depth.body(), '"code":"webhook_handler_error"')

    -- [LOW-4] problem.send_ngx rejects C0 (0x00..0x08, 0x0A..0x1F) and DEL (0x7F) in header values, allows HTAB
    local gp = make_mock_ngx({})
    problem.send_ngx("invalid_signature", {
        ["X-Allow-Tab"] = "a\tb",
        ["X-Bad-Ctrl"] = "a\007b",
        ["X-Bad-Del"] = "a\127b",
        ["X-Bad-Nul"] = "a\0b",
    }, gp)
    assert_eq(gp.header["X-Allow-Tab"], "a\tb")
    assert_eq(gp.header["X-Bad-Ctrl"], nil)
    assert_eq(gp.header["X-Bad-Del"], nil)
    assert_eq(gp.header["X-Bad-Nul"], nil)
end)

-- ===========================================================================
-- 12. OPM `dist.ini` Manifest Parity Check
-- ===========================================================================

test("opm: dist.ini manifest parity", function()
    local f = assert(io.open("dist.ini", "r"), "dist.ini must exist in package root")
    local content = f:read("*a")
    f:close()

    local fields = {}
    for line in string.gmatch(content, "[^\r\n]+") do
        local k, v = string.match(line, "^%s*([%w_]+)%s*=%s*(.-)%s*$")
        if k then
            fields[k] = v
        end
    end

    assert_eq(fields.name, "lua-resty-paymos")
    assert_eq(fields.version, paymos._VERSION)
    assert_eq(fields.author, "Paymos Labs")
    assert_eq(fields.is_original, "yes")
    assert_eq(fields.license, "mit")
    assert_eq(fields.lib_dir, "lib")
    assert_eq(fields.doc_dir, "lib")
    assert_eq(fields.repo_link, "https://github.com/Paymos-labs/lua-resty-paymos")
    assert_eq(fields.main_module, "lib/resty/paymos.lua")
end)

-- Summary
print(string.format("lua-resty-paymos tests: %d passed, %d failed (runtime=%s)",
    passed, failed, g_ngx and "OpenResty" or "LuaJIT-standalone"))
if failed > 0 then
    os.exit(1)
end
