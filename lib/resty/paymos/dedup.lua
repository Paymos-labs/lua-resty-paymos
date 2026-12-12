-- Webhook event_id deduplication stores for OpenResty / NGINX LuaJIT.
-- Provides:
--   1. `dedup.new_shared_dict(dict, opts)` — atomic multi-worker OpenResty `ngx.shared.DICT` store
--   2. `dedup.new_memory(opts)` — strictly O(1) amortized TTL-bounded in-memory store (DLL + hash map)
--
-- Semantics for `try_start(event_id)`:
--   - "acquired"   : caller exclusively owns processing `event_id`
--   - "completed"  : `event_id` already finished successfully (idempotent HTTP 200 duplicate ack)
--   - "in_flight"  : another delivery is actively processing `event_id` (HTTP 503 Retry-After: 5)
--   - "overloaded" : store capacity / shared-memory exhausted (HTTP 503 Retry-After: 5)
--
-- Invariant: `release(event_id)` ONLY clears active `in_flight` locks and NEVER overwrites `completed`.

local constants = require("resty.paymos.constants")

local type = type
local pcall = pcall
local tostring = tostring
local floor = math.floor
local match = string.match
local sub = string.sub
local os_time = os.time

local STATE_IN_FLIGHT = "in_flight"
local STATE_COMPLETED = "completed"
local LAZY_PRUNE_BUDGET = 16
local lock_seq = 0

local function next_lock_token()
    lock_seq = lock_seq + 1
    local pid = 0
    local g_ngx = rawget(_G, "ngx")
    if g_ngx and type(g_ngx.worker) == "table" and type(g_ngx.worker.pid) == "function" then
        local ok, p = pcall(g_ngx.worker.pid)
        if ok and type(p) == "number" then
            pid = p
        end
    end
    return STATE_IN_FLIGHT .. ":" .. tostring(pid) .. ":" .. tostring(lock_seq)
end

local _M = {
    _VERSION = constants._VERSION,
    STATE_ACQUIRED = "acquired",
    STATE_IN_FLIGHT = STATE_IN_FLIGHT,
    STATE_COMPLETED = STATE_COMPLETED,
    STATE_OVERLOADED = "overloaded",
}

local function validate_event_id(event_id)
    if type(event_id) ~= "string" or #event_id == 0 or not match(event_id, "%S") then
        return nil, "Webhook event_id must be a non-empty string."
    end
    return true
end

local function is_positive_number(v)
    return type(v) == "number" and v == v and v > 0 and v < math.huge
end

local function is_positive_integer(v)
    return is_positive_number(v) and floor(v) == v and v <= 9007199254740991
end

local function default_clock()
    local g_ngx = rawget(_G, "ngx")
    if g_ngx and type(g_ngx.now) == "function" then
        return g_ngx.now()
    end
    return os_time()
end

-- ---------------------------------------------------------------------------
-- 1. OpenResty `ngx.shared.DICT` multi-worker cluster-safe dedup adapter
-- ---------------------------------------------------------------------------

local SharedDictStore = {}
SharedDictStore.__index = SharedDictStore

function _M.new_shared_dict(dict_or_name, opts)
    opts = opts or {}
    if type(opts) ~= "table" then
        return nil, "new_shared_dict options must be a table."
    end

    local dict = dict_or_name
    if type(dict_or_name) == "string" then
        local g_ngx = type(opts.ngx) == "table" and opts.ngx or rawget(_G, "ngx")
        if not g_ngx or type(g_ngx.shared) ~= "table" then
            return nil, "ngx.shared is not available to resolve dictionary: " .. dict_or_name
        end
        dict = g_ngx.shared[dict_or_name]
    end

    if (type(dict) ~= "table" and type(dict) ~= "userdata")
        or type(dict.get) ~= "function"
        or type(dict.delete) ~= "function"
        or (type(dict.safe_add) ~= "function" and type(dict.add) ~= "function")
        or (type(dict.replace) ~= "function" and type(dict.safe_set) ~= "function" and type(dict.set) ~= "function")
    then
        return nil, "dict must be a valid OpenResty ngx.shared.DICT instance or name."
    end

    local prefix = opts.prefix
    if prefix == nil then
        prefix = "paymos:evt:"
    elseif type(prefix) ~= "string" then
        return nil, "prefix must be a string."
    end

    local in_flight_ttl = opts.in_flight_ttl
    if in_flight_ttl == nil then
        in_flight_ttl = constants.DEFAULT_DEDUP_IN_FLIGHT_TTL
    elseif not is_positive_number(in_flight_ttl) then
        return nil, "in_flight_ttl must be a positive number of seconds."
    end

    local completed_ttl
    if opts.completed_ttl ~= nil then
        completed_ttl = opts.completed_ttl
    elseif opts.ttl ~= nil then
        completed_ttl = opts.ttl
    else
        completed_ttl = constants.DEFAULT_DEDUP_COMPLETED_TTL
    end
    if not is_positive_number(completed_ttl) then
        return nil, "completed_ttl (or ttl) must be a positive number of seconds."
    end

    return setmetatable({
        _dict = dict,
        _prefix = prefix,
        _in_flight_ttl = in_flight_ttl,
        _completed_ttl = completed_ttl,
    }, SharedDictStore)
end

function SharedDictStore:try_start(event_id)
    local ok_id, err_id = validate_event_id(event_id)
    if not ok_id then
        return nil, err_id
    end

    local dict = self._dict
    local key = self._prefix .. event_id
    -- Prefer safe_add (never forcibly evicts unexpired active locks under memory pressure).
    local add_fn = dict.safe_add or dict.add
    local token = next_lock_token()

    for _ = 1, 2 do
        local ok, err = add_fn(dict, key, token, self._in_flight_ttl)
        if ok then
            return _M.STATE_ACQUIRED, token
        end
        if err == "no memory" then
            return _M.STATE_OVERLOADED
        end
        if err == "exists" then
            local cur = dict:get(key)
            if cur == STATE_COMPLETED then
                return _M.STATE_COMPLETED
            end
            if cur ~= nil then
                return _M.STATE_IN_FLIGHT
            end
            -- Entry expired between add() and get(); retry acquisition once.
        else
            return nil, err or "shared dict add failed"
        end
    end

    return _M.STATE_IN_FLIGHT
end

function SharedDictStore:mark_completed(event_id)
    local ok_id, err_id = validate_event_id(event_id)
    if not ok_id then
        return nil, err_id
    end
    local dict = self._dict
    local key = self._prefix .. event_id
    if type(dict.replace) == "function" then
        local ok, err = dict:replace(key, STATE_COMPLETED, self._completed_ttl)
        if ok then
            return true
        end
        if err == "no memory" then
            return nil, err
        end
    end
    -- Prefer safe_set over set so unexpired locks are never forcibly evicted under memory pressure.
    local set_fn = dict.safe_set or dict.set
    if type(set_fn) == "function" then
        local ok, err = set_fn(dict, key, STATE_COMPLETED, self._completed_ttl)
        if not ok then
            return nil, err
        end
        return true
    end
    return nil, "shared dict replace/set unavailable"
end

-- Release an in-flight lock on handler error; NEVER overwrites or deletes a completed entry.
-- When `token` is provided, only releases the lock if the stored token still matches (prevents stale-worker race).
function SharedDictStore:release(event_id, token)
    if type(event_id) ~= "string" or #event_id == 0 or not match(event_id, "%S") then
        return false
    end
    local dict = self._dict
    local key = self._prefix .. event_id
    local cur = dict:get(key)
    if cur == STATE_COMPLETED then
        return false
    end
    if token ~= nil then
        if cur == token then
            dict:delete(key)
            return true
        end
        return false
    end
    if cur == STATE_IN_FLIGHT or (type(cur) == "string" and sub(cur, 1, 10) == "in_flight:") then
        dict:delete(key)
        return true
    end
    return false
end

-- ---------------------------------------------------------------------------
-- 2. Strictly O(1) amortized TTL-bounded in-memory dedup store (DLL + map)
-- ---------------------------------------------------------------------------

local MemoryStore = {}
MemoryStore.__index = MemoryStore

local function new_queue()
    return {
        head = nil,
        tail = nil,
        count = 0,
        map = {},
    }
end

local function queue_unlink(q, node)
    local prev = node.prev
    local nxt = node.next
    if prev then
        prev.next = nxt
    else
        q.head = nxt
    end
    if nxt then
        nxt.prev = prev
    else
        q.tail = prev
    end
    node.prev = nil
    node.next = nil
    q.map[node.key] = nil
    q.count = q.count - 1
end

local function queue_push_tail(q, key, expires_at, token)
    local node = {
        key = key,
        expires_at = expires_at,
        token = token,
        prev = q.tail,
        next = nil,
    }
    if q.tail then
        q.tail.next = node
    else
        q.head = node
    end
    q.tail = node
    q.map[key] = node
    q.count = q.count + 1
    return node
end

local function queue_prune_head(q, now, budget)
    local checked = 0
    while q.head do
        if budget and checked >= budget then
            break
        end
        checked = checked + 1
        if q.head.expires_at <= now then
            queue_unlink(q, q.head)
        else
            -- Monotonic insertion/expiry order guarantees all remaining nodes are unexpired.
            break
        end
    end
end

function _M.new_memory(opts)
    opts = opts or {}
    if type(opts) ~= "table" then
        return nil, "new_memory options must be a table."
    end

    local max_entries = opts.max_entries
    if max_entries == nil then
        max_entries = constants.DEFAULT_DEDUP_MAX_ENTRIES
    elseif not is_positive_integer(max_entries) then
        return nil, "max_entries must be a positive integer."
    end

    local completed_ttl
    if opts.completed_ttl ~= nil then
        completed_ttl = opts.completed_ttl
    elseif opts.ttl ~= nil then
        completed_ttl = opts.ttl
    else
        completed_ttl = constants.DEFAULT_DEDUP_COMPLETED_TTL
    end
    if not is_positive_number(completed_ttl) then
        return nil, "completed_ttl (or ttl) must be a positive number of seconds."
    end

    local in_flight_ttl = opts.in_flight_ttl
    if in_flight_ttl == nil then
        in_flight_ttl = constants.DEFAULT_DEDUP_IN_FLIGHT_TTL
    elseif not is_positive_number(in_flight_ttl) then
        return nil, "in_flight_ttl must be a positive number of seconds."
    end

    local clock = opts.clock or default_clock
    if type(clock) ~= "function" then
        return nil, "clock must be a function returning seconds."
    end

    return setmetatable({
        _in_flight = new_queue(),
        _completed = new_queue(),
        _max_entries = max_entries,
        _completed_ttl = completed_ttl,
        _in_flight_ttl = in_flight_ttl,
        _clock = clock,
    }, MemoryStore)
end

function MemoryStore:_evict_completed_to_make_room()
    local inf = self._in_flight
    local comp = self._completed
    local cap = self._max_entries
    while inf.count + comp.count >= cap and comp.head do
        queue_unlink(comp, comp.head)
    end
end

function MemoryStore:try_start(event_id)
    local ok_id, err_id = validate_event_id(event_id)
    if not ok_id then
        return nil, err_id
    end

    local now = self._clock()
    local inf = self._in_flight
    local comp = self._completed

    queue_prune_head(inf, now, LAZY_PRUNE_BUDGET)
    queue_prune_head(comp, now, LAZY_PRUNE_BUDGET)

    local comp_node = comp.map[event_id]
    if comp_node then
        if comp_node.expires_at > now then
            return _M.STATE_COMPLETED
        end
        queue_unlink(comp, comp_node)
    end

    local inf_node = inf.map[event_id]
    if inf_node then
        if inf_node.expires_at > now then
            return _M.STATE_IN_FLIGHT
        end
        queue_unlink(inf, inf_node)
    end

    if inf.count + comp.count >= self._max_entries then
        queue_prune_head(inf, now, nil)
        queue_prune_head(comp, now, nil)
        self:_evict_completed_to_make_room()
    end

    if inf.count + comp.count >= self._max_entries then
        return _M.STATE_OVERLOADED
    end

    local token = next_lock_token()
    queue_push_tail(inf, event_id, now + self._in_flight_ttl, token)
    return _M.STATE_ACQUIRED, token
end

function MemoryStore:mark_completed(event_id)
    local ok_id, err_id = validate_event_id(event_id)
    if not ok_id then
        return nil, err_id
    end

    local now = self._clock()
    local inf = self._in_flight
    local comp = self._completed

    local inf_node = inf.map[event_id]
    if inf_node then
        queue_unlink(inf, inf_node)
    end

    queue_prune_head(inf, now, LAZY_PRUNE_BUDGET)
    queue_prune_head(comp, now, LAZY_PRUNE_BUDGET)

    local existing_comp = comp.map[event_id]
    if existing_comp then
        queue_unlink(comp, existing_comp)
    end

    if inf.count + comp.count >= self._max_entries then
        queue_prune_head(inf, now, nil)
        queue_prune_head(comp, now, nil)
        self:_evict_completed_to_make_room()
    end
    if inf.count + comp.count < self._max_entries then
        queue_push_tail(comp, event_id, now + self._completed_ttl)
    end
    return true
end

-- Release an in-flight lock; NEVER overwrites or deletes a completed entry.
-- When `token` is provided, only releases if the active lock still carries that token.
function MemoryStore:release(event_id, token)
    if type(event_id) ~= "string" or #event_id == 0 then
        return false
    end
    local inf = self._in_flight
    local node = inf.map[event_id]
    if node and (token == nil or node.token == token) then
        queue_unlink(inf, node)
        return true
    end
    return false
end

function MemoryStore:clear()
    self._in_flight = new_queue()
    self._completed = new_queue()
end

function MemoryStore:size()
    local now = self._clock()
    queue_prune_head(self._in_flight, now, nil)
    queue_prune_head(self._completed, now, nil)
    return self._in_flight.count + self._completed.count
end

function MemoryStore:in_flight_count()
    queue_prune_head(self._in_flight, self._clock(), nil)
    return self._in_flight.count
end

function MemoryStore:completed_count()
    queue_prune_head(self._completed, self._clock(), nil)
    return self._completed.count
end

return _M
