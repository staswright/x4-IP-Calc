-- IP Calculator for the Xteink X4 Pro on stock XTOS Licorice (Ink App, API 2.x, Lua 5.5).
--
-- The reader's Lua has 32-bit integers, so an address is one integer of which only the low 32 bits
-- count: it is built and taken apart with shifts and masks, never compared or printed whole.
-- That gives the same answers on a 64-bit Lua, which the tests use.

local W, H = 480, 800
local M = 16                                  -- side margin

------------------------------------------------------------------ IPv4

local IP = {}

function IP.pack(a, b, c, d) return a << 24 | b << 16 | c << 8 | d end
function IP.octets(v) return v >> 24 & 255, v >> 16 & 255, v >> 8 & 255, v & 255 end
function IP.str(v) return string.format('%d.%d.%d.%d', IP.octets(v)) end
function IP.hex(v) return string.format('%02X%02X%02X%02X', IP.octets(v)) end
function IP.mask(p) return p == 0 and 0 or -1 << (32 - p) end

function IP.commas(n)
  local s = string.format('%d', n)
  local k
  repeat s, k = s:gsub('^(%d+)(%d%d%d)', '%1,%2') until k == 0
  return s
end

-- usable hosts, as text: 2^32 - 2 does not fit a 32-bit integer
function IP.hosts(p)
  if p == 0 then return '4,294,967,294' end
  if p == 32 then return '1' end
  if p == 31 then return '2' end               -- RFC 3021 point-to-point link
  return IP.commas((1 << (32 - p)) - 2)
end

function IP.kind(v)
  local a, b, c, d = IP.octets(v)
  if a == 0 then return 'This network (0/8)' end
  if a == 10 or (a == 172 and b >= 16 and b <= 31) or (a == 192 and b == 168) then return 'Private (RFC 1918)' end
  if a == 100 and b >= 64 and b <= 127 then return 'CGNAT (RFC 6598)' end
  if a == 127 then return 'Loopback' end
  if a == 169 and b == 254 then return 'Link-local (APIPA)' end
  if a == 192 and b == 0 and c == 0 then return 'IETF reserved' end
  if (a == 192 and b == 0 and c == 2) or (a == 198 and b == 51 and c == 100) or (a == 203 and b == 0 and c == 113) then
    return 'Documentation'
  end
  if a == 198 and (b == 18 or b == 19) then return 'Benchmarking' end
  if a >= 224 and a <= 239 then return 'Multicast' end
  if a == 255 and b == 255 and c == 255 and d == 255 then return 'Limited broadcast' end
  if a >= 240 then return 'Reserved (class E)' end
  return 'Public'
end

function IP.info(v, p)
  local m = IP.mask(p)
  local net, last = v & m, v | ~m
  local first, final, bcast = net + 1, last - 1, IP.str(last)
  if p >= 31 then first, final, bcast = net, last, 'none' end
  return { net = net, last = last, mask = m, first = first, final = final, broadcast = bcast,
           hosts = IP.hosts(p), kind = IP.kind(v) }
end

-- subnet number i (from 0) of size /np inside net
function IP.subnet(net, np, i) return net + (np == 0 and 0 or i << (32 - np)) end

------------------------------------------------------------------ IPv6

-- an address is a table of eight 16-bit groups
local V6 = {}

-- the groups of a complete address, or nil
function V6.parse(s)
  local function groups(x)
    local t = {}
    if x ~= '' then
      for h in (x .. ':'):gmatch('([^:]*):') do
        if not h:match('^%x%x?%x?%x?$') then return nil end
        t[#t + 1] = tonumber(h, 16)
      end
    end
    return t
  end
  local l, r = s:match('^(.-)::(.*)$')
  if not l then
    local t = groups(s)
    return t and #t == 8 and t or nil
  end
  l, r = groups(l), groups(r)
  if not l or not r or #l + #r > 7 then return nil end
  local t = {}
  for i = 1, 8 do t[i] = l[i] or r[i - 8 + #r] or 0 end
  return t
end

-- true when s is the start of some address: decides which keys are accepted
function V6.partial(s)
  if s == '' or s == ':' then return true end
  local dbl = s:find('::', 1, true)
  if s:match('^:[^:]') or (dbl and s:find('::', dbl + 1, true)) then return false end
  local n, limit = 0, dbl and 7 or 8
  for h in s:gmatch('%x+') do
    if #h > 4 then return false end
    n = n + 1
  end
  return n < limit or (n == limit and (s:sub(-1) ~= ':' or s:sub(-2) == '::'))
end

-- the short form of RFC 5952: the first longest run of two or more zero groups becomes ::
function V6.str(t)
  local at, len, i = 0, 1, 1
  while i <= 8 do
    local j = i
    while j <= 8 and t[j] == 0 do j = j + 1 end
    if j - i > len then at, len = i, j - i end
    i = j + 1
  end
  local function hex(a, b)
    local o = {}
    for k = a, b do o[#o + 1] = string.format('%x', t[k]) end
    return table.concat(o, ':')
  end
  if at == 0 then return hex(1, 8) end
  return hex(1, at - 1) .. '::' .. hex(at + len, 8)
end

-- the 32 hex digits, without colons
function V6.digits(t)
  local o = {}
  for i = 1, 8 do o[i] = string.format('%04x', t[i]) end
  return table.concat(o)
end
function V6.full(t) return (V6.digits(t):gsub('%x%x%x%x', '%0:', 7)) end

-- the first and last address of the network
function V6.range(t, p)
  local a, b = {}, {}
  for i = 1, 8 do
    local bits = math.max(0, math.min(16, p - (i - 1) * 16))
    local m = 0xffff << (16 - bits) & 0xffff
    a[i], b[i] = t[i] & m, t[i] & m | (~m & 0xffff)
  end
  return a, b
end

-- subnet number i (0 .. 65535) of size /np inside net
function V6.subnet(net, np, i)
  local t = {}
  for k = 1, 8 do t[k] = net[k] end
  local k = (np - 1) // 16 + 1
  local v = i << (15 - (np - 1) % 16)         -- below 2^31
  t[k] = t[k] | (v & 0xffff)
  if k > 1 then t[k - 1] = t[k - 1] | v >> 16 end
  return t
end

function V6.power(n) return n <= 30 and IP.commas(1 << n) or '2^' .. n end

local SCOPE = { [1] = 'interface', [2] = 'link', [3] = 'realm', [4] = 'admin', [5] = 'site', [8] = 'organization', [14] = 'global' }
local KINDS = {                               -- the first match wins
  { '::', 128, 'Unspecified' }, { '::1', 128, 'Loopback' }, { '::ffff:0:0', 96, 'IPv4-mapped' },
  { '64:ff9b::', 96, 'NAT64 (RFC 6052)' }, { '64:ff9b:1::', 48, 'Local NAT64 (RFC 8215)' }, { '100::', 64, 'Discard-only' },
  { '2001::', 32, 'Teredo' }, { '2001:2::', 48, 'Benchmarking' }, { '2001:20::', 28, 'ORCHIDv2' },
  { '2001:db8::', 32, 'Documentation' }, { '3fff::', 20, 'Documentation' }, { '2002::', 16, '6to4' },
  { '2000::', 3, 'Global unicast' }, { '5f00::', 16, 'SRv6 SIDs' }, { 'fc00::', 7, 'Unique local (ULA)' },
  { 'fe80::', 10, 'Link-local' }, { 'fec0::', 10, 'Site-local (old)' },
}
function V6.kind(t)
  if t[1] >> 8 == 0xff then
    local sc = SCOPE[t[1] & 15]
    return sc and 'Multicast (' .. sc .. ')' or 'Multicast'
  end
  for _, k in ipairs(KINDS) do
    if V6.str((V6.range(t, k[2]))) == k[1] then return k[3] end
  end
  return 'Reserved'
end

------------------------------------------------------------------ state

local MAX_SPLIT = 16                          -- up to 65,536 subnets at a time
local f = { 192, 168, 1, 0, 24 }              -- the four octets and the prefix
local sel, fresh, auto = 1, true, false       -- field being typed; next digit replaces it; just moved on by itself
local screen = 'calc'                         -- calc | split | bits
local np, top = 25, 0                         -- split: new prefix, first subnet shown
local note, err = nil, nil
local six = false                             -- IPv6 on screen; it keeps its own address
local a6, p6 = '2001:db8::', 48               -- the address as typed, and its prefix
local on_p6, fresh6 = false, true             -- typing the prefix; the next digit replaces the field
local good6 = '2001:db8::/48'                 -- the last complete address, for saving

local function addr() return IP.pack(f[1], f[2], f[3], f[4]) end
local function text_state() return string.format('%d.%d.%d.%d/%d', f[1], f[2], f[3], f[4], f[5]) end

local function set_text(s)
  local a, b, c, d, p = tostring(s or ''):match('^(%d+)%.(%d+)%.(%d+)%.(%d+)/(%d+)%s*$')
  local t = { tonumber(a), tonumber(b), tonumber(c), tonumber(d), tonumber(p) }
  if #t ~= 5 or t[5] > 32 then return false end
  for i = 1, 4 do if t[i] > 255 then return false end end
  f = t
  return true
end

local function digit(d)
  local max = sel == 5 and 32 or 255
  local v = fresh and d or f[sel] * 10 + d
  auto = false
  if v > max then
    note = sel == 5 and 'The prefix goes up to /32.' or 'An octet goes up to 255.'
    return
  end
  f[sel], fresh = v, false
  if v * 10 > max then                        -- no further digit fits
    fresh = true
    if sel < 5 then sel, auto = sel + 1, true end
  end
end

-- the dot key; right after a full octet the cursor has already moved, so the dot people type is absorbed
local function next_field()
  if auto then auto = false return end
  sel, fresh = sel % 5 + 1, true
end

local function delete()
  if auto then sel, auto = sel - 1, false end
  if f[sel] == 0 and sel > 1 then sel, fresh = sel - 1, true return end
  f[sel], fresh = f[sel] // 10, false
end

local function prefix(by)
  if six then
    p6 = math.max(0, math.min(128, p6 + by))
    if on_p6 then fresh6 = true end
    return
  end
  auto = false
  f[5] = math.max(0, math.min(32, f[5] + by))
  if sel == 5 then fresh = true end
end

local function set6(s)
  local a, p = tostring(s or ''):match('^([%x:]+)/(%d+)%s*$')
  p = tonumber(p)
  if not a or p > 128 or not V6.parse(a) then return false end
  a6, p6, good6 = a, p, a .. '/' .. p
  return true
end

local function type6(c)
  if on_p6 then
    local d = tonumber(c)
    if not d then note = 'The prefix is a number from 0 to 128.' return end
    local v = fresh6 and d or p6 * 10 + d
    if v > 128 then note = 'The prefix goes up to /128.' return end
    p6, fresh6 = v, v * 10 > 128
    return
  end
  local s = fresh6 and '' or a6
  if c == '::' and s:sub(-1) == ':' and s:sub(-2) ~= '::' then c = ':' end
  local t = s .. c:lower()
  if not V6.partial(t) and c:match('%x') then t = s .. ':' .. c:lower() end    -- a full group: go on to the next
  if V6.partial(t) then a6, fresh6 = t, false
  elseif c:match('%x') then note = 'That is a whole address already.'
  else note = 'A colon does not fit here.' end
end

local function delete6()
  if on_p6 then
    if p6 == 0 then on_p6, fresh6 = false, false else p6, fresh6 = p6 // 10, false end
  else a6, fresh6 = a6:sub(1, -2), false end
end

local function cur() return six and p6 or f[5] end
local function split_max() return math.min(six and 128 or 32, cur() + MAX_SPLIT) end
local function split_count() return 1 << (np - cur()) end

local INCOMPLETE = 'Finish the address first. :: fills with zeros.'
local function open_split()
  if six then
    if not V6.parse(a6) then note = INCOMPLETE return end
    if p6 == 128 then note = 'A /128 is one address: nothing to split.' return end
    np = p6 - p6 % 4 + 4                      -- the next hex digit, or the usual size when it is in reach
    for _, n in ipairs({ 32, 48, 64 }) do
      if p6 < n then if n <= p6 + MAX_SPLIT then np = n end break end
    end
    top, screen = 0, 'split'
    return
  end
  if f[5] == 32 then note = 'A /32 is one address: nothing to split.' return end
  np, top, screen = f[5] + 1, 0, 'split'
end

------------------------------------------------------------------ drawing

local function font(name) return ctx.fonts[name] end
local function width(s, name)
  local ok, w = pcall(function() return font(name):measure(s) end)
  return ok and type(w) == 'number' and math.ceil(w) or #s * 14
end
local LINE = { small = 20, medium = 24, large = 30 }
local function text(g, x, y, s, name) g:text(x, y, s, { font = font(name) }) end
local function centre(g, x, y, w, h, s, name)
  text(g, x + (w - width(s, name)) // 2, y + (h - LINE[name]) // 2, s, name)
end
local function button(g, r, label, name, line)
  g:rect(r[1], r[2], r[3], r[4], { line_width = line or 2 })
  centre(g, r[1], r[2], r[3], r[4], label, name or 'medium')
end
-- right-aligned value, in the small font when the medium one is too wide
local function value(g, y, s, room)
  local name = width(s, 'medium') > room and 'small' or 'medium'
  text(g, W - M - width(s, name), y + (24 - LINE[name]) // 2, s, name)
end
local function rows(g, y, step, list)
  for i, r in ipairs(list) do
    local ry = y + (i - 1) * step
    text(g, M, ry + 2, r[1], 'small')
    value(g, ry, r[2], W - 2 * M - width(r[1], 'small') - 12)
  end
end

local function hit(r, x, y) return x >= r[1] and x < r[1] + r[3] and y >= r[2] and y < r[2] + r[4] end

-- every tappable area is one table, used to draw it and to find a tap
local FIELDS = { { 16, 68, 80, 60 }, { 112, 68, 80, 60 }, { 208, 68, 80, 60 }, { 304, 68, 80, 60 }, { 404, 68, 60, 60 } }
local LABELS = { '1', '2', '3', '/ -', '4', '5', '6', '/ +', '7', '8', '9', 'Split', 'Del', '0', '.', 'Bits' }
local KEYS = {}
for i, l in ipairs(LABELS) do
  KEYS[i] = { M + (i - 1) % 4 * 114, 452 + (i - 1) // 4 * 84, 106, 76, label = l }
end
local LABELS6 = { '1', '2', '3', 'A', 'B', '/ -', '4', '5', '6', 'C', 'D', '/ +',
                  '7', '8', '9', 'E', 'F', 'Split', 'Del', '0', ':', '::', 'Clear', 'Bits' }
local KEYS6 = {}
for i, l in ipairs(LABELS6) do
  KEYS6[i] = { M + (i - 1) % 6 * 76, 452 + (i - 1) // 6 * 84, 68, 76, label = l }
end
local ADDR6, PRE6 = { 16, 66, 356, 66 }, { 396, 66, 68, 66 }
local TO4, TO6 = { 296, 8, 80, 42 }, { 384, 8, 80, 42 }
local BACK = { M, 12, 104, 48 }
local MINUS, PLUS = { M, 74, 92, 56 }, { W - M - 92, 74, 92, 56 }
local PREV, NEXT = { M, 724, 120, 60 }, { W - M - 120, 724, 120, 60 }
local ROWS, ROW_Y, ROW_H = 10, 196, 51

-- an address on one line, or on two when it is too long
local function address(g, r, s)
  if width(s, 'medium') <= r[3] - 16 then return centre(g, r[1], r[2], r[3], r[4], s, 'medium') end
  local at = #s
  for i = 1, #s do if s:sub(i, i) == ':' and i >= #s // 2 then at = i break end end
  centre(g, r[1], r[2] + 7, r[3], 26, s:sub(1, at), 'small')
  centre(g, r[1], r[2] + 33, r[3], 26, s:sub(at + 1), 'small')
end

local function draw_calc6(g)
  button(g, ADDR6, '', 'medium', on_p6 and 1 or 5)
  address(g, ADDR6, a6 .. ((on_p6 or fresh6) and '' or '_'))
  text(g, 380, 84, '/', 'large')
  button(g, PRE6, tostring(p6), 'large', on_p6 and 5 or 1)
  local t = V6.parse(a6)
  if t then
    local a, b = V6.range(t, p6)
    for i, r in ipairs({ { 'Network /' .. p6, a }, { 'Last address', b }, { 'Full address', t } }) do
      local y, s = 140 + (i - 1) * 48, i == 3 and V6.full(r[2]) or V6.str(r[2])
      text(g, M, y, r[1], 'small')
      local name = width(s, 'medium') > W - 2 * M and 'small' or 'medium'
      text(g, math.max(2, W - M - width(s, name)), y + 21, s, name)
    end
    rows(g, 292, 33, {
      { 'Addresses', V6.power(128 - p6) },
      { '/64 networks', p6 <= 64 and V6.power(64 - p6) or 'part of one' },
      { 'Type', V6.kind(t) },
    })
  else
    text(g, M, 160, 'Keep typing the address.', 'medium')
    text(g, M, 196, 'A colon is added after four digits.', 'small')
    text(g, M, 222, ':: fills the rest with zeros.', 'small')
  end
  text(g, M, 418, note or (on_p6 and 'Type a prefix from 0 to 128.' or 'Tap the address or the prefix to change it.'), 'small')
  for _, k in ipairs(KEYS6) do button(g, k, k.label, #k.label == 1 and 'large' or #k.label < 5 and 'medium' or 'small') end
end

local function draw_calc(g)
  text(g, M, 16, 'IP Calculator', 'large')
  button(g, TO4, 'IPv4', 'medium', six and 1 or 4)
  button(g, TO6, 'IPv6', 'medium', six and 4 or 1)
  g:line(M, 56, W - M, 56)
  if six then return draw_calc6(g) end
  for i, r in ipairs(FIELDS) do button(g, r, tostring(f[i]), 'large', i == sel and 5 or 1) end
  for i = 1, 3 do text(g, FIELDS[i][1] + 85, 92, '.', 'large') end
  text(g, 389, 83, '/', 'large')
  local r = IP.info(addr(), f[5])
  rows(g, 142, 33, {
    { 'Network', IP.str(r.net) .. '/' .. f[5] }, { 'Broadcast', r.broadcast },
    { 'Netmask', IP.str(r.mask) }, { 'Wildcard', IP.str(~r.mask) },
    { 'First host', IP.str(r.first) }, { 'Last host', IP.str(r.final) },
    { 'Usable hosts', r.hosts }, { 'Type', r.kind },
  })
  local line = note
  if not line and f[5] < 31 then
    if IP.str(addr()) == IP.str(r.net) then line = 'This is the network address.'
    elseif IP.str(addr()) == IP.str(r.last) then line = 'This is the broadcast address.' end
  end
  text(g, M, 418, line or 'Tap a number above to change it.', 'small')
  for _, k in ipairs(KEYS) do button(g, k, k.label, #k.label == 1 and 'large' or 'medium') end
end

local function draw_header(g, title)
  button(g, BACK, '< Back')
  text(g, 136, 24, title, 'medium')
  g:line(M, 66, W - M, 66)
end

local function draw_split6(g)
  local net = V6.range(V6.parse(a6), p6)
  local count = split_count()
  local title = 'Split ' .. V6.str(net) .. '/' .. p6
  button(g, BACK, '< Back')
  text(g, 136, 24, width(title, 'medium') > W - M - 136 and 'Split the /' .. p6 or title, 'medium')
  g:line(M, 66, W - M, 66)
  button(g, MINUS, '-', 'large', np > p6 + 1 and 2 or 1)
  button(g, PLUS, '+', 'large', np < split_max() and 2 or 1)
  centre(g, 108, 74, W - 216, 30, 'into /' .. np, 'large')
  centre(g, 108, 106, W - 216, 24, IP.commas(count) .. ' subnets', 'small')
  centre(g, M, 134, W - 2 * M, 24, 'Addresses each: ' .. V6.power(128 - np), 'small')
  text(g, M, 168, 'Subnet /' .. np, 'small')
  g:line(M, ROW_Y - 3, W - M, ROW_Y - 3, { line_width = 2 })
  for k = 0, math.min(ROWS, count - top) - 1 do
    local s = V6.str(V6.subnet(net, np, top + k))
    local y = ROW_Y + k * ROW_H
    local name = width(s, 'medium') > W - 2 * M and 'small' or 'medium'
    text(g, M, y + 13, s, name)
    g:line(M, y + ROW_H - 2, W - M, y + ROW_H - 2)
  end
  if top > 0 then button(g, PREV, 'Prev') end
  if top + ROWS < count then button(g, NEXT, 'Next') end
  centre(g, 140, 724, W - 280, 60,
         IP.commas(top + 1) .. ' - ' .. IP.commas(math.min(top + ROWS, count)), 'small')
end

-- 32 hex digits, four bits each: boxed in the network part, thin where the prefix cuts a digit
local function draw_bits6(g)
  local t = V6.parse(a6)
  local d = V6.digits(t)
  draw_header(g, 'IPv6 address /' .. p6)
  local CX, CW, CH = 96, 46, 60
  for i = 0, 31 do
    local x, y = CX + i % 8 * CW, 92 + i // 8 * 78
    if i % 8 == 0 then centre(g, M, y, CX - M - 8, CH, '/' .. i * 4 + 32, 'small') end
    local line = (i + 1) * 4 <= p6 and 3 or i * 4 < p6 and 1
    if line then g:rect(x + 2, y, CW - 4, CH, { line_width = line }) end
    centre(g, x, y, CW, CH, d:sub(i + 1, i + 1), 'large')
  end
  text(g, M, 412, 'Boxed: network part', 'small')
  text(g, M, 438, p6 % 4 > 0 and 'Thin box: the prefix ends inside this digit' or 'Plain: host part', 'small')
  g:line(M, 476, W - M, 476)
  text(g, M, 492, 'PTR name', 'small')
  local r = d:reverse():gsub('%x', '%0.')
  for i = 0, 1 do text(g, M, 522 + i * 28, r:sub(i * 32 + 1, i * 32 + 32), 'small') end
  text(g, M, 578, 'ip6.arpa', 'small')
end

local function draw_split(g)
  if six then return draw_split6(g) end
  local net = addr() & IP.mask(f[5])
  local count = split_count()
  draw_header(g, 'Split ' .. IP.str(net) .. '/' .. f[5])
  button(g, MINUS, '-', 'large', np > f[5] + 1 and 2 or 1)
  button(g, PLUS, '+', 'large', np < split_max() and 2 or 1)
  centre(g, 108, 74, W - 216, 30, 'into /' .. np, 'large')
  centre(g, 108, 106, W - 216, 24, IP.commas(count) .. ' subnets', 'small')
  centre(g, M, 134, W - 2 * M, 24, IP.str(IP.mask(np)) .. ', hosts each: ' .. IP.hosts(np), 'small')
  text(g, M, 168, 'Subnet', 'small')
  text(g, W - M - width('Last address', 'small'), 168, 'Last address', 'small')
  g:line(M, ROW_Y - 3, W - M, ROW_Y - 3, { line_width = 2 })
  for k = 0, math.min(ROWS, count - top) - 1 do
    local n = IP.subnet(net, np, top + k)
    local y = ROW_Y + k * ROW_H
    text(g, M, y + 13, IP.str(n) .. '/' .. np, 'medium')
    local last = IP.str(n | ~IP.mask(np))
    text(g, W - M - width(last, 'small'), y + 15, last, 'small')
    g:line(M, y + ROW_H - 2, W - M, y + ROW_H - 2)
  end
  if top > 0 then button(g, PREV, 'Prev') end
  if top + ROWS < count then button(g, NEXT, 'Next') end
  centre(g, 140, 724, W - 280, 60,
         IP.commas(top + 1) .. ' - ' .. IP.commas(math.min(top + ROWS, count)), 'small')
end

local function draw_bits(g)
  if six then return draw_bits6(g) end
  local v, p = addr(), f[5]
  draw_header(g, text_state())
  local CX, CW, CH = 96, 46, 60
  for o = 0, 3 do
    local y = 92 + o * 78
    centre(g, M, y, CX - M - 8, CH, tostring(f[o + 1]), 'large')
    for b = 0, 7 do
      local i = o * 8 + b
      local x = CX + b * CW
      if i < p then g:rect(x + 2, y, CW - 4, CH, { line_width = 3 }) end
      centre(g, x, y, CW, CH, tostring(v >> (31 - i) & 1), 'large')
    end
  end
  text(g, M, 412, 'Boxed: network bits (' .. p .. ')', 'small')
  text(g, M, 438, 'Plain: host bits (' .. 32 - p .. ')', 'small')
  g:line(M, 476, W - M, 476)
  local m = IP.mask(p)
  rows(g, 492, 40, {
    { 'Address (hex)', IP.hex(v) }, { 'Netmask (hex)', IP.hex(m) }, { 'Wildcard (hex)', IP.hex(~m) },
    { 'PTR', string.format('%d.%d.%d.%d.in-addr.arpa', f[4], f[3], f[2], f[1]) },
  })
end

------------------------------------------------------------------ input

local function press(label)
  if six then
    if label:match('^%x$') or label == ':' or label == '::' then type6(label) return end
    if label == 'Del' then delete6() return end
    if label == 'Clear' then a6, on_p6, fresh6 = '', false, false return end
    if label == 'Bits' and not V6.parse(a6) then note = INCOMPLETE return end
  end
  if label:match('^%d$') then digit(tonumber(label))
  elseif label == '.' then next_field()
  elseif label == 'Del' then delete()
  elseif label == '/ -' then prefix(-1)
  elseif label == '/ +' then prefix(1)
  elseif label == 'Split' then open_split()
  elseif label == 'Bits' then screen = 'bits' end
end

local function page(by)
  local t = top + by * ROWS
  if t >= 0 and t < split_count() then top = t end
end
local function resize(by)
  local n = np + by
  if n > cur() and n <= split_max() then np, top = n, 0 end
end

local function tap(x, y)
  note = nil
  if screen == 'calc' then
    if hit(TO4, x, y) then six = false return true end
    if hit(TO6, x, y) then six = true return true end
    if six then
      if hit(ADDR6, x, y) then on_p6, fresh6 = false, true return true end
      if hit(PRE6, x, y) then on_p6, fresh6 = true, true return true end
      for _, k in ipairs(KEYS6) do if hit(k, x, y) then press(k.label) return true end end
      return false
    end
    for i, r in ipairs(FIELDS) do if hit(r, x, y) then sel, fresh, auto = i, true, false return true end end
    for _, k in ipairs(KEYS) do if hit(k, x, y) then press(k.label) return true end end
    return false
  end
  if hit(BACK, x, y) then screen = 'calc' return true end
  if screen ~= 'split' then return false end
  if hit(MINUS, x, y) then resize(-1) return true end
  if hit(PLUS, x, y) then resize(1) return true end
  if hit(PREV, x, y) then page(-1) return true end
  if hit(NEXT, x, y) then page(1) return true end
  local k = (y - ROW_Y) // ROW_H
  if y >= ROW_Y and k < ROWS and top + k < split_count() then     -- open that subnet in the calculator
    if six then
      a6 = V6.str(V6.subnet((V6.range(V6.parse(a6), p6)), np, top + k))
      p6, on_p6, fresh6, screen = np, false, true, 'calc'
      return true
    end
    local n = IP.subnet(addr() & IP.mask(f[5]), np, top + k)
    f = { IP.octets(n) }
    f[5], sel, fresh, auto, screen = np, 5, true, false, 'calc'
    return true
  end
  return false
end

-- the side buttons: the prefix on the first screen, pages in the list
local function key(name)
  note = nil
  local d = (name == 'up' or name == 'left') and -1 or (name == 'down' or name == 'right') and 1
  if not d then return false end
  if screen == 'calc' then prefix(-d) elseif screen == 'split' then page(d) end
  return true
end

-- one press of a side button arrives as several events: keep the first
local last_key, last_ms
local function fresh_key(ev)
  if ev.phase == 'up' or ev.phase == 'release' or ev.phase == 'released' then return false end
  local ok, now = pcall(function() return ctx.clock:millis() end)
  local t = tonumber(ev.time_ms) or (ok and tonumber(now)) or nil
  if t and last_key == ev.key and last_ms and t - last_ms >= 0 and t - last_ms < 250 then return false end
  last_key, last_ms = ev.key, t
  return true
end

------------------------------------------------------------------ host

local saved
local function save()
  if V6.parse(a6) then good6 = a6 .. '/' .. p6 end
  local s = text_state() .. '\n' .. good6 .. '\n' .. (six and '6' or '4')
  if s ~= saved and pcall(function() ctx.storage:write('last.txt', s) end) then saved = s end
end

-- The reader can drop a redraw asked for while the panel is busy, so ask again until a frame was
-- drawn. The address is saved from the same timer, to keep card writes out of the tap.
local asked, drawn = 0, 0
local function refresh()
  asked = asked + 1
  local mine, tries = asked, 0
  ctx:invalidate()
  local function again()
    if mine ~= asked then return end
    tries = tries + 1
    if drawn >= mine or tries > 10 then pcall(save) return end
    pcall(function() ctx:invalidate() end)
    pcall(function() ctx:after(100, again) end)
  end
  if not pcall(function() ctx:after(100, again) end) then pcall(save) end
end

function on_load()
  local ok, s = pcall(function() return ctx.storage:read('last.txt') end)
  if not ok or type(s) ~= 'string' then return end
  local v4, v6, mode = s:match('^([^\n]*)\n?([^\n]*)\n?(%d?)')
  set_text(v4)
  if set6(v6) then six = mode == '6' end
end

function on_draw(_, g)
  if not g then return end
  local want = asked
  g:clear(0)
  local ok, e = pcall(screen == 'split' and draw_split or screen == 'bits' and draw_bits or draw_calc, g)
  if not ok then err = tostring(e) end
  if err then pcall(function() g:text(8, 2, 'ERR ' .. err:sub(-44), { font = font('small') }) end) end
  if drawn < want then drawn = want end
end

function on_input(_, ev)
  if type(ev) ~= 'table' then return false end
  local handled, changed = true, false
  local ok, e = pcall(function()
    if ev.type == 'pointer' then
      if ev.phase ~= 'up' then return end
      local swipe = screen == 'split' and tostring(ev.gesture):match('^swipe_(%a+)')
      if swipe then page((swipe == 'up' or swipe == 'left') and 1 or -1); changed = true
      else changed = tap(ev.x or 0, ev.y or 0) end
    elseif ev.type == 'key' then
      if ev.key == 'back' then
        if screen == 'calc' then handled = false                  -- the reader closes the app
        elseif fresh_key(ev) then screen, changed = 'calc', true end
      elseif fresh_key(ev) then changed = key(ev.key) end
    end
  end)
  if not ok then err, changed = tostring(e), true end
  if changed then refresh() end
  return handled
end

function on_leave() pcall(save) end

if rawget(_G, '__TEST') then                  -- set by the tests only, never on the reader
  __TEST.api = { IP = IP, press = press, state = text_state, set = set_text, V6 = V6, set6 = set6,
                 state6 = function() return a6 .. '/' .. p6 end, six = function(v) six = v end,
                 get = function() return { sel = sel, fresh = fresh, screen = screen, np = np, top = top, note = note, err = err } end }
end
