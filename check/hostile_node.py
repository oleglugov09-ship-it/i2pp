"""Враждебные соседи и программы: нода должна жить, не пухнуть и продолжать отдавать сайт."""
import os; os.environ.setdefault('LIMIT', '420')
import live_node as L
from live_node import *
import random, struct
random.seed(int(os.environ.get('SEED', 1)))
L.p = p = run_node()
until('туннели готовы', lambda: 'Туннели готовы' in text())
site = b32_of(rs[0].dir + '/site.dat')
until('сайт открылся', lambda: curl(f'http://{site}/small')[0] == '200', 240)
import re
static_ours = bob.i2p64(re.search(rb'\x01s=(.)(.{44});', ours, re.S).group(2)); iv_ours = bob.i2p64(re.search(rb'\x01i=(.)(.{24});', ours, re.S).group(2)); enc_ours = ours[:32]
good = True
def check(what, ok):
    global good
    good &= bool(ok); print(('ok: ' if ok else 'НЕТ: ') + what, flush=True)
def alive(what):
    code = curl(f'http://{site}/small', limit=40)[0]; check(f'{what}: нода жива и сайт открывается', p.poll() is None and code == '200')
def tcp(port=31000): s = socket.create_connection(('127.0.0.1', port), 3); s.settimeout(3); return s
def exact(s, n):
    d = b''
    while len(d) < n:
        x = s.recv(n - len(d))
        if not x: raise EOFError
        d += x
    return d
def rudely(s, d):
    try: s.sendall(d)
    except OSError: pass
def person(net=b'99', port=9): 
    k = os.urandom(32); ri, h = bob.make_ri(os.urandom(32), k, os.urandom(16), port, int(time.time() * 1000), net); return k, ri, h
def alice(who): return bob.Alice(who[0], who[1], static_ours, our_hash, iv_ours)
def link(who, before=None):
    s = tcp(); a = alice(who); s.sendall(a.request(pad=os.urandom(random.randrange(60)))); a.pad2(exact(s, a.created(exact(s, 64)))); s.sendall(a.confirmed(before)); return s, a
def block(kind, d): return bytes([kind]) + struct.pack('>H', len(d)) + d
def i2np(kind, d, exp=None): return block(3, bytes([kind]) + os.urandom(4) + struct.pack('>I', int(exp or time.time() + 60)) + d)
def silent(s):
    """Ничего ли не ответили: чужому незачем знать, что здесь I2P."""
    s.settimeout(1.5)
    try: return not s.recv(1)
    except (TimeoutError, OSError): return True

# --- Рукопожатие
quiet = True
for n in (1, 31, 63, 64, 100, 5000): s = tcp(); rudely(s, os.urandom(n)); quiet &= silent(s); s.close()
check('на случайные байты ответа нет', quiet)
me = person(); a = alice(me); first = a.request(); s = tcp(); s.sendall(first); exact(s, 64); s.close()
s = tcp(); s.sendall(first); check('на повтор приветствия ответа нет', silent(s)); s.close()
for what, kw in (('чужая сеть', dict(net=2)), ('старые часы', dict(ts=time.time() - 3600)), ('другая версия', dict(ver=9)), ('длина третьего сообщения мала', dict(m3=5)), ('длина третьего сообщения велика', dict(m3=65535))):
    s = tcp(); s.sendall(alice(me).request(**kw)); check(f'{what}: ответа нет или он ничего не даёт', silent(s) or what.startswith('длина')); s.close()
def closed(s):
    """Соединение закрыто, и ни байта в ответ. Нода нарочно тянет до общего срока рукопожатия."""
    s.settimeout(15)
    try: return not s.recv(1)
    except TimeoutError: return False
    except OSError: return True
other = person(); s, a = link(me, other[1]); rudely(s, a.frame(block(0, bytes(4)))); check('чужая визитка в рукопожатии: соединение закрыто', closed(s))
broken = bytearray(me[1]); broken[-1] ^= 1; s, a = link(me, bytes(broken)); check('визитка с испорченной подписью: соединение закрыто', closed(s))
# fake() подменила bob.mp: визитки нападающих зовутся floodfill, чтобы нода охотнее им верила. Здесь нужна честная чужая сеть.
mp, bob.mp = bob.mp, plain; foreign = person(net=b'2'); bob.mp = mp; t0 = time.time(); s, a = link(foreign); ok = closed(s); check(f'визитка из другой сети: соединение закрыто через {time.time() - t0:.1f} с', ok)
slow = []
for _ in range(100):
    try: slow.append(tcp())
    except OSError: break
alive(f'{len(slow)} молчащих соединений')
for s in slow: s.close()
time.sleep(9)

# --- Кадры и сообщения от настоящего с виду роутера
def talk(what, frames):
    s, a = link(person())
    for f in frames: rudely(s, f(a))
    time.sleep(.3); s.close(); check(what, p.poll() is None)
talk('случайные блоки', [lambda a: a.frame(os.urandom(random.randrange(1, 3000))) for _ in range(1)])
for _ in range(60): 
    s, a = link(person()); rudely(s, a.frame(os.urandom(random.randrange(0, 200)))); s.close()
talk('испорченный кадр', [lambda a: a.frame(b'\0\0\4aaaa')[:-1] + b'\0'])
talk('кадр нулевой длины', [lambda a: a.frame(b'', 0)])
talk('сообщения всех видов со случайным телом', [lambda a, k=k, n=n: a.frame(i2np(k, os.urandom(n))) for k in range(0, 40) for n in (0, 1, 3, 4, 16, 32, 37, 65, 219, 1028, 2000)])
talk('TunnelData и TunnelGateway в несуществующие туннели', [lambda a: a.frame(i2np(18, os.urandom(1028)) + i2np(19, os.urandom(4) + b'\0\x10' + os.urandom(16))) for _ in range(2000)])
def build(tid, next_hash, kind=0, dest=None): return bob.seal_build([(enc_ours, our_hash, plain_build(tid, next_hash, kind)), (bob.pub(os.urandom(32)), os.urandom(32), bytes(154))])
def plain_build(tid, next_hash, flag): 
    d = tid + os.urandom(4) + next_hash + bytes([flag]) + bytes(3) + struct.pack('>II', int(time.time() // 60), 600) + os.urandom(4) + b'\0\0'; return d + bytes(154 - len(d))
answers = [0, 0]
s, a = link(w := person()); ids = [os.urandom(4) for _ in range(300)]
for t in ids: rudely(s, a.frame(i2np(25, build(t, w[2]))))
s.settimeout(3); got = 0
try:
    while got < 300:
        for kind, body in bob.blocks(a.open(exact(s, a.size(exact(s, 2))))):
            if kind == 3 and body[0] == 25: got += 1
except (TimeoutError, EOFError, OSError): pass
check(f'300 просьб о туннелях: ответов {got}', got >= 250)
for _ in range(3):
    for t in ids: rudely(s, a.frame(i2np(18, t + os.urandom(1024))))
s.close(); alive('лавина туннелей')
floods = [i2np(1, h + b'\0' + bytes(4) + struct.pack('>H', len(z)) + z) for _ in range(300) for _k, ri, h in [person()] for z in [__import__('gzip').compress(ri)]]
s, a = link(person())
for f in floods: rudely(s, a.frame(f))
bomb = __import__('gzip').compress(bytes(30_000_000)); rudely(s, a.frame(i2np(1, os.urandom(32) + b'\0' + bytes(4) + struct.pack('>H', len(bomb)) + bomb))); time.sleep(1); s.close()
stored = len(os.listdir(node + '/netDb')); time.sleep(6); check(f'300 непрошеных визиток не осели: {stored} -> {len(os.listdir(node + "/netDb"))}', len(os.listdir(node + '/netDb')) < 120)
alive('после чужих сообщений')

# --- Получатель: пишем ему через туннели настоящих i2pd
import garlic as G, gzip
from bob import EP
mine = base64.b32decode([l.split()[-1] for l in text().splitlines() if 'b32.i2p' in l][-1][:52].upper() + '====')
def field(ri, name, n): return bob.i2p64(re.search(rb'\x01' + name + rb'=.(.{%d});' % n, ri, re.S).group(1))
def dial(r, who):
    s = socket.create_connection((f'127.0.0.{2 + r.port % 100}', r.port), 3); s.settimeout(3); a = bob.Alice(who[0], who[1], field(r.info, b's', 44), r.hash, field(r.info, b'i', 24))
    s.sendall(a.request()); a.pad2(exact(s, a.created(exact(s, 64)))); s.sendall(a.confirmed()); return s, a
found = None
for r in rs:
    who = person(); s, a = dial(r, who); s.sendall(a.frame(i2np(2, mine + who[2] + b'\4\0\0')))
    try:
        while not found:
            for kind, body in bob.blocks(a.open(exact(s, a.size(exact(s, 2))))):
                if kind == 3 and body[0] == 1 and body[9:41] == mine: found = body[9 + 37:]
                if kind == 3 and body[0] == 3: raise EOFError
    except (TimeoutError, EOFError, OSError): pass
    s.close()
    if found: break
check('LeaseSet ноды нашёлся у i2pd', found)
key = found[391 + 15:391 + 47]; count = found[391 + 47]; leases = [(found[391 + 48 + 40 * k:][:32], found[391 + 80 + 40 * k:][:4]) for k in range(count)]
gate, tunnel = next((next(r for r in rs if r.hash == g), t) for g, t in leases if any(r.hash == g for r in rs))
s, a = dial(gate, person())
def full(kind, body): return bytes([kind]) + os.urandom(4) + struct.pack('>Q', int(time.time() * 1000) + 60000) + struct.pack('>H', len(body)) + H(body)[:1] + body
def drop(m): rudely(s, a.frame(i2np(19, tunnel + struct.pack('>H', len(m)) + m)))
H = bob.H
for kind in (1, 2, 3, 10, 11, 18, 19, 20, 25, 26, 31):
    for n in (0, 1, 4, 12, 31, 33, 37, 65, 66, 97, 219, 700, 1500): drop(full(kind, os.urandom(n)))
def clove(kind, body): return block(11, b'\0' + bytes([kind]) + os.urandom(4) + struct.pack('>I', int(time.time()) + 60) + body)
now_block = lambda: block(0, struct.pack('>I', int(time.time())))
def letter(plain, sk=None): m = G.Alice(sk or os.urandom(32), key).ask(plain); drop(full(11, struct.pack('>I', len(m)) + m))
for _ in range(150): letter(now_block() + os.urandom(random.randrange(200)))
for _ in range(150): letter(now_block() + clove(random.choice((1, 3, 10, 18, 20, 25, 26)), os.urandom(random.randrange(300))))
def syn(damage=0):
    """Настоящее приветствие потока от незнакомца; damage портит случайный байт."""
    who, sk = os.urandom(32), os.urandom(32); d = G.destination(who); ls = G.lease_set(who, bob.pub(sk), [(gate.hash, 1 + random.randrange(2**31), int(time.time()) + 500)], int(time.time()))
    head = bytes(4) + os.urandom(4) + bytes(8) + b'\x08' + mine + b'\0' + struct.pack('>HH', 0xa9, 391 + 2 + 64) + d + struct.pack('>H', 1730)
    pay = f'GET /small HTTP/1.1\r\n\r\n'.encode(); sig = EP.from_private_bytes(who).sign(head + bytes(64) + pay); p = bytearray(head + sig + pay)
    for _ in range(damage): p[random.randrange(len(p))] ^= 1 << random.randrange(8)
    z = bytearray(gzip.compress(bytes(p))); z[4:8] = b'\0\0\0\0'; z[9] = 6
    letter(now_block() + clove(1, H(d) + b'\3' + bytes(4) + ls) + clove(20, struct.pack('>I', len(z)) + bytes(z)), sk)
for _ in range(150): syn(1)
time.sleep(1); alive('мусор в туннели и письма от незнакомцев')
hits.clear()
for _ in range(400): syn(); time.sleep(.005)
time.sleep(2); check(f'400 приветствий от незнакомцев: до сайта дошло {len(hits)}', len(hits) >= 100); alive('лавина приветствий')

# --- Прокси
for raw in (b'', b'\0' * 100, os.urandom(5000), b'GET ' + b'a' * 100000, b'GET http://x HTTP/1.1\r\n\r\n', b'CONNECT a:1 HTTP/1.1\r\n\r\n', b'GET http://127.0.0.1:8080/ HTTP/1.1\r\n\r\n', b'GET http://' + site.encode() + b'/ HTTP/1.1\r\nA: \xff\r\n\r\n'):
    s = tcp(4444); rudely(s, raw)
    try: s.shutdown(socket.SHUT_WR); s.settimeout(2); r = s.recv(100)
    except OSError: r = b''
    if b'200' in r[:15]: check(f'прокси пропустил {raw[:40]}', False)
    s.close()
hold = []
for _ in range(300):
    try: hold.append(tcp(4444))
    except OSError: break
check('300 молчащих браузеров: нода жива', p.poll() is None)
for s in hold: s.close()
def quit_early(): s = tcp(4444); rudely(s, f'GET http://{site}/big HTTP/1.1\r\n\r\n'.encode()); time.sleep(random.random()); s.close()
ts = [threading.Thread(target=quit_early) for _ in range(40)]; [t.start() for t in ts]; [t.join() for t in ts]
alive('браузеры, ушедшие посреди скачивания')
good &= fetch('10 МБ после всего', f'http://{site}/big', blob, limit=100)
m = memory(p.pid); check(f'память {m} КБ', m < 150_000); finish(0 if good and p.poll() is None else 1)
