"""Tests for IP Calculator: python3 tests/test_ipcalc.py [folder for screenshots]
Runs app/index.lua under Lua 5.5 with a stand-in for the reader. Needs: pip install lupa pillow"""
import ipaddress, os, random, sys
from lupa import lua55
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, '..', 'app', 'index.lua')).read()
SERIF = '/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf'   # close to the reader's own font
FONTS = {k: ImageFont.truetype(SERIF, n) if os.path.exists(SERIF) else None
         for k, n in (('small', 19), ('medium', 23), ('large', 28))}
WIDE = {'small': 12.5, 'medium': 15.5, 'large': 19}           # when that font is missing
def width(name, s): return FONTS[name].getlength(s) if FONTS[name] else len(s) * WIDE[name]

HOST = r'''
store, timers, clock_ms = {}, {}, 0
local function font(n) return { name = n, measure = function(_, s) return measure(n, s) end } end
gg = setmetatable({}, { __index = function(_, k) return function(_, ...) rec(k, ...) end end })
ctx = { invalidate = function() dirty = true end,
  after = function(_, ms, fn) timers[#timers + 1] = fn end,
  clock = { millis = function() return clock_ms end },
  storage = { read = function(_, n) return store[n] end, write = function(_, n, s) store[n] = s end },
  fonts = { small = font('small'), medium = font('medium'), large = font('large') } }
__TEST = {}
function run_timers() for _ = 1, 30 do local t = timers; timers = {}; if #t == 0 then return end; for _, fn in ipairs(t) do fn(ctx) end end end
'''

class App:
    def __init__(self, saved=None):
        self.L, self.ops = lua55.LuaRuntime(unpack_returned_tuples=True), []
        self.g = self.L.globals()
        self.g.rec, self.g.measure = lambda *a: self.ops.append(a), width
        self.L.execute(HOST)
        if saved: self.g.store['last.txt'] = saved
        self.L.execute(SRC); self.g.on_load(self.g.ctx); self.api = self.g['__TEST'].api; self.draw()
    def draw(self):
        self.ops.clear(); self.g.on_draw(self.g.ctx, self.g.gg)
        assert len(self.ops) < 900, len(self.ops)
        assert not self.api.get().err, self.api.get().err
        for o in self.ops:                                    # nothing may leave the screen
            if o[0] == 'text': assert o[1] >= 0 and o[1] + width(o[4]['font']['name'], o[3]) <= 480, o[1:4]
            if o[0] == 'rect': assert o[1] >= 0 and o[1] + o[3] <= 480 and o[2] + o[4] <= 800, o[1:5]
    def settle(self): self.draw(); self.g.run_timers()
    def tap(self, x, y, gesture='tap'):
        for ph in ('down', 'up'): self.g.on_input(self.g.ctx, self.L.table(type='pointer', phase=ph, gesture=gesture, x=x, y=y))
        self.settle()
    def key(self, name):
        self.g.clock_ms += 1000
        r = [self.g.on_input(self.g.ctx, self.L.table(type='key', key=name, phase=p)) for p in ('down', 'up')]
        self.settle(); return r[0]
    def texts(self): return [o[3] for o in self.ops if o[0] == 'text']
    def press(self, label):                                    # tap the middle of a drawn button
        for i, o in enumerate(self.ops):
            if o[0] == 'text' and o[3] == label and self.ops[i - 1][0] == 'rect' and (o[2] > 450 or label in ('-', '+', '< Back', 'IPv4', 'IPv6')):
                r = self.ops[i - 1]; return self.tap(r[1] + r[3] // 2, r[2] + r[4] // 2)
        raise AssertionError('no button ' + label)
    def type(self, s):
        for c in s: self.press(c)
    def png(self, path):
        im = Image.new('L', (480, 800), 255); d = ImageDraw.Draw(im)
        for o in self.ops:
            if o[0] == 'rect': d.rectangle([o[1], o[2], o[1] + o[3] - 1, o[2] + o[4] - 1], outline=0, width=o[5]['line_width'])
            if o[0] == 'line': d.line(o[1:5], fill=0, width=(o[5]['line_width'] if len(o) > 5 else 1))
            if o[0] == 'text': d.text(o[1:3], o[3], fill=0, font=FONTS[o[4]['font']['name']])
        im.save(path)

def test_math():
    a, rnd = App(), random.Random(1)
    cases = [(ip, p) for ip in ('0.0.0.0', '255.255.255.255', '127.255.255.255', '128.0.0.0', '10.1.2.3') for p in range(33)]
    cases += [(str(ipaddress.ip_address(rnd.getrandbits(32))), rnd.randint(0, 32)) for _ in range(1500)]
    for ip, p in cases:
        n = ipaddress.ip_network(f'{ip}/{p}', strict=False)
        assert a.api.set(f'{ip}/{p}'); a.draw(); t = a.texts()
        get = lambda k: t[t.index(k) + 1]
        hosts = n.num_addresses if p >= 31 else n.num_addresses - 2
        first, last = (n[0], n[-1]) if p >= 31 else (n[1], n[-2])
        want = [str(n), 'none' if p >= 31 else str(n[-1]), str(n.netmask), str(n.hostmask), str(first), str(last), f'{hosts:,}']
        got = [get(k) for k in ('Network', 'Broadcast', 'Netmask', 'Wildcard', 'First host', 'Last host', 'Usable hosts')]
        assert got == want, (ip, p, got, want)

def test_kind():
    a = App()
    for ip, want in {'10.0.0.1': 'Private (RFC 1918)', '172.15.0.1': 'Public', '172.16.0.1': 'Private (RFC 1918)', '172.31.255.1': 'Private (RFC 1918)',
                     '172.32.0.1': 'Public', '192.168.9.9': 'Private (RFC 1918)', '100.63.0.1': 'Public', '100.64.0.1': 'CGNAT (RFC 6598)',
                     '100.128.0.1': 'Public', '127.0.0.1': 'Loopback', '169.254.1.1': 'Link-local (APIPA)', '192.0.2.5': 'Documentation',
                     '198.18.0.1': 'Benchmarking', '224.0.0.5': 'Multicast', '240.0.0.1': 'Reserved (class E)', '255.255.255.255': 'Limited broadcast',
                     '0.0.0.0': 'This network (0/8)', '8.8.8.8': 'Public'}.items():
        a.api.set(ip + '/24'); a.draw(); assert want in a.texts(), ip

def test_split():
    a, rnd = App(), random.Random(2)
    for _ in range(150):
        p = rnd.randint(0, 31); net = ipaddress.ip_network(f'{ipaddress.ip_address(rnd.getrandbits(32))}/{p}', strict=False)
        a.api.set(str(net)); a.draw(); a.press('Split')
        for _ in range(rnd.randint(0, 17)): a.press('+')
        np = a.api.get().np; assert np <= min(32, p + 16)
        a.key('down'); s = a.api.get()
        for k in range(min(10, 2 ** (np - p) - s.top)):
            sub = ipaddress.ip_network((int(net[0]) + (s.top + k) * 2 ** (32 - np), np))
            assert str(sub) in a.texts() and str(sub[-1]) in a.texts(), sub
        a.press('< Back')
    a.api.set('10.0.0.0/22'); a.draw(); a.press('Split'); a.press('+'); a.tap(200, 196 + 2 * 51 + 10)
    assert a.api.state() == '10.0.2.0/24' and a.api.get().screen == 'calc'
    a.api.set('1.2.3.4/32'); a.draw(); a.press('Split'); assert a.api.get().screen == 'calc' and a.api.get().note

def test_typing():
    for keys, want in {'10.20.30.40.8': '10.20.30.40/8', '192.168.100.200.26': '192.168.100.200/26', '1921681001': '192.168.100.1/24',
                       '172.16.0.1.12': '172.16.0.1/12', '0.0.0.0.0': '0.0.0.0/0', '255.255.255.255.32': '255.255.255.255/32'}.items():
        a = App(); a.type(keys); assert a.api.state() == want, (keys, a.api.state())
    a = App(); a.type('256'); assert a.api.state() == '25.168.1.0/24' and a.api.get().note
    a = App(); a.type('192'); a.press('Del'); assert a.api.state() == '19.168.1.0/24'
    a = App(); a.tap(434, 98); a.type('33'); assert a.api.state() == '192.168.1.0/3'
    a = App(); a.tap(434, 98); a.type('24'); a.tap(69, 490, 'double_tap'); assert a.api.state() == '192.168.1.0/1'

def test_host():
    a = App(); a.key('up'); assert a.api.state() == '192.168.1.0/25' and a.g.store['last.txt'].split('\n')[0] == a.api.state()
    assert App(saved='10.9.8.7/19').api.state() == '10.9.8.7/19'
    for bad in ('junk', '1.2.3.4/33', '1.2.3.999/8', ''): assert App(saved=bad).api.state() == '192.168.1.0/24'
    assert a.key('back') is False
    a.press('Bits'); assert a.key('back') is True and a.api.get().screen == 'calc'

def v6(rnd):
    n = rnd.getrandbits(128)
    for i in range(8):                                         # zero groups are what the short form is about
        if rnd.random() < .5: n &= ~(0xffff << 16 * i)
    return ipaddress.IPv6Address(n) if n >> 32 else ipaddress.IPv6Address(n | 1 << 100)

def test_v6_math():
    a, rnd = App(), random.Random(5); a.press('IPv6')
    cases = [(ipaddress.IPv6Address(x), p) for x in ('::', '::1', 'ffff:' * 7 + 'ffff', '8000::', '2001:db8:0:1:1:1:1:1') for p in range(129)]
    for ip, p in cases + [(v6(rnd), rnd.randint(0, 128)) for _ in range(2500)]:
        n = ipaddress.IPv6Network((int(ip), p), strict=False)
        assert a.api.set6(f'{ip}/{p}'); a.draw(); t = a.texts(); get = lambda k: t[t.index(k) + 1]
        size = lambda b: f'{2 ** b:,}' if b <= 30 else f'2^{b}'
        assert (get(f'Network /{p}'), get('Last address'), get('Full address')) == (str(n[0]), str(n[-1]), ip.exploded), (ip, p, t)
        assert get('Addresses') == size(128 - p) and get('/64 networks') == (size(64 - p) if p <= 64 else 'part of one')
        a.press('Bits'); t = a.texts()
        assert ''.join(x for x in t if len(x) == 1) == ip.exploded.replace(':', '')
        i = t.index('PTR name'); assert ''.join(t[i + 1:i + 4]) == ip.reverse_pointer
        a.press('< Back')

def test_v6_kind():
    a = App(); a.press('IPv6')
    for ip, want in {'::': 'Unspecified', '::1': 'Loopback', '::2': 'Reserved', '::ffff:a00:1': 'IPv4-mapped', '64:ff9b::808:808': 'NAT64 (RFC 6052)',
                     '64:ff9b:1::1': 'Local NAT64 (RFC 8215)', '2001:0:1::1': 'Teredo', '2001:db8::1': 'Documentation', '2002:a00:1::': '6to4',
                     '2001:4860:4860::8888': 'Global unicast', '3fff:fff::1': 'Documentation', '3fff:1000::1': 'Global unicast',
                     'fc00::1': 'Unique local (ULA)', 'fd12:3456::1': 'Unique local (ULA)', 'fe80::1': 'Link-local', 'febf::1': 'Link-local',
                     'fec0::1': 'Site-local (old)', 'ff02::1': 'Multicast (link)', 'ff0e::1': 'Multicast (global)', '4000::1': 'Reserved'}.items():
        assert a.api.set6(ip + '/64'); a.draw(); assert want in a.texts(), (ip, a.texts())

def test_v6_split():
    a, rnd = App(), random.Random(6); a.press('IPv6')
    for p, np in {29: 32, 32: 48, 40: 48, 48: 64, 56: 64, 47: 48, 64: 68, 126: 128, 0: 4, 20: 32}.items():
        a.api.set6(f'2000::/{p}'); a.draw(); a.press('Split'); assert a.api.get().np == np, (p, a.api.get().np); a.press('< Back')
    for _ in range(300):
        p = rnd.randint(0, 127); net = ipaddress.IPv6Network((int(v6(rnd)), p), strict=False)
        a.api.set6(f'{net[0]}/{p}'); a.draw(); a.press('Split')
        for _ in range(rnd.randint(0, 16)): a.press(rnd.choice('+-'))
        for _ in range(rnd.randint(0, 4)): a.key('down')
        s = a.api.get(); assert p < s.np <= min(128, p + 16)
        for k in range(min(10, 2 ** (s.np - p) - s.top)):
            assert str(ipaddress.IPv6Address(int(net[0]) + (s.top + k) * 2 ** (128 - s.np))) in a.texts()
        a.press('< Back')
    a.api.set6('2001:db8::/48'); a.draw(); a.press('Split'); a.tap(200, 196 + 2 * 51 + 10)
    assert a.api.state6() == '2001:db8:0:2::/64' and a.api.get().screen == 'calc'
    a.api.set6('::1/128'); a.draw(); a.press('Split'); assert a.api.get().screen == 'calc' and a.api.get().note

def test_v6_typing():
    rnd = random.Random(7)
    for _ in range(150):                                       # short, full and colon-free typing give the same address
        ip = v6(rnd)
        for typed in (str(ip), ip.exploded, ip.exploded.replace(':', '')):
            a = App(); a.press('IPv6'); a.type(typed.upper())
            assert a.api.get().note is None and a.api.V6.str(a.api.V6.parse(a.api.state6().split('/')[0])) == str(ip), (typed, a.api.state6())
    a = App(); a.press('IPv6'); a.type('FE80'); a.press('::'); a.type('1'); a.tap(430, 98); a.type('64'); assert a.api.state6() == 'fe80::1/64'
    a.type('1'); a.type('29'); assert a.api.state6() == 'fe80::1/12' and a.api.get().note
    a = App(); a.press('IPv6'); a.type('FE80:'); a.press('::'); a.press('::'); assert a.api.state6() == 'fe80::/48' and a.api.get().note
    a.press('Clear'); a.type('12'); a.press('Del'); a.type('F'); assert a.api.state6() == '1f/48'
    for b in ('Split', 'Bits'): a.press(b); assert a.api.get().screen == 'calc' and a.api.get().note
    P, V = a.api.V6.parse, a.api.V6.partial
    for _ in range(4000):                                      # accepted whole addresses are the ones Python accepts
        x = ''.join(rnd.choice(['1', 'a', '0', ':', '::', 'ffff', ':1', ':2']) for _ in range(rnd.randint(1, 13)))
        try: want = str(ipaddress.IPv6Address(x))
        except ValueError: want = None
        got = P(x); assert (got and a.api.V6.str(got)) == want, (x, want)
        if want: assert all(V(x[:i]) for i in range(len(x) + 1)), x

def test_v6_host():
    a = App(); a.press('IPv6'); a.type('FD00::1'); a.key('up'); assert a.api.state6() == 'fd00::1/49'
    b = App(saved=a.g.store['last.txt']); assert 'Full address' in b.texts() and b.api.state6() == 'fd00::1/49' and b.api.state() == '192.168.1.0/24'
    a.press('Clear'); a.type('12'); b = App(saved=a.g.store['last.txt']); assert b.api.state6() == 'fd00::1/49'   # half-typed is not saved
    a.press('IPv4'); assert 'Netmask' in a.texts() and App(saved=a.g.store['last.txt']).texts().count('Netmask') == 1

def test_random_taps():
    a, rnd = App(), random.Random(3)
    for _ in range(9000):
        if rnd.random() < .1: a.key(rnd.choice(['up', 'down', 'left', 'right', 'ok', 'back']))
        else: a.tap(rnd.randrange(480), rnd.randrange(800), rnd.choice(['tap', 'tap', 'double_tap', 'swipe_up', 'swipe_down']))

if __name__ == '__main__':
    for name, fn in list(globals().items()):
        if name.startswith('test_'): fn(); print('ok', name)
    if len(sys.argv) > 1:
        a = App(saved='192.168.100.200/26'); a.png(sys.argv[1] + '/calc.png')
        a.press('Bits'); a.png(sys.argv[1] + '/bits.png'); a.press('< Back')
        a = App(saved='172.16.0.0/20'); a.press('Split')
        for _ in range(5): a.press('+')
        a.key('down'); a.png(sys.argv[1] + '/split.png')
        a = App(); a.press('IPv6'); a.png(sys.argv[1] + '/v6-calc.png')
        a.api.set6('2001:db8:acad:1a2b:3c4d:5e6f:7a8b:9cad/61'); a.draw(); a.png(sys.argv[1] + '/v6-long.png')
        a.press('Bits'); a.png(sys.argv[1] + '/v6-bits.png'); a.press('< Back')
        a.api.set6('2001:db8:40::/48'); a.draw(); a.press('Split'); a.key('down'); a.png(sys.argv[1] + '/v6-split.png')
