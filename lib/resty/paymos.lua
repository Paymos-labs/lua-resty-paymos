-- Official Paymos crypto payments HMAC-SHA256 client and RFC 9457 webhook verifier
-- for OpenResty and NGINX LuaJIT 2.1.
-- Repository: https://github.com/Paymos-labs/lua-resty-paymos

local _M = {
    _VERSION = "1.0.0",
}

local constants = require("resty.paymos.constants")
local crypto = require("resty.paymos.crypto")
local redactor = require("resty.paymos.redactor")
local problem = require("resty.paymos.problem")
local dedup = require("resty.paymos.dedup")
local webhook = require("resty.paymos.webhook")
local nginx = require("resty.paymos.nginx")

_M.constants = constants
_M.crypto = crypto
_M.redactor = redactor
_M.problem = problem
_M.dedup = dedup
_M.webhook = webhook
_M.nginx = nginx

-- Convenient top-level aliases for common operations.
_M.DEFAULT_BASE_URL = constants.DEFAULT_BASE_URL
_M.sign_request_headers = crypto.sign_request_headers
_M.build_string_to_sign = crypto.build_string_to_sign
_M.build_canonical_query = crypto.build_canonical_query
_M.rfc3986_encode = crypto.rfc3986_encode
_M.constant_time_equals = crypto.constant_time_equals
_M.verify_webhook = webhook.verify
_M.construct_webhook_event = webhook.construct_event
_M.parse_webhook_signature_header = webhook.parse_signature_header
_M.handle_webhook = nginx.handle_request
_M.verify_access = nginx.verify_access
_M.redact_secrets = redactor.redact_secrets
_M.new_shared_dict_dedup = dedup.new_shared_dict
_M.new_memory_dedup = dedup.new_memory

return _M
