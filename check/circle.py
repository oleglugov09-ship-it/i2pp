"""Туннели по кругу через роутеры на Python: модель играет их все и помнит, что увидел каждый.
Проверяет, что круг замыкается, что нас видят только соседи и что враждебный выход не обманет.
Запуск: python3 check/circle.py"""
import collections, os, random, select, socket, struct, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import bob
I2PP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../target/i2pp')

class Hop:
    def __init__(s, tmp, name):
        s.name, s.enc, s.static, s.iv = name, os.urandom(32), os.urandom(32), os.urandom(16)
        s.listener = socket.create_server(('127.0.0.1', 0)); s.listener.settimeout(8)
        info, s.hash = bob.make_ri(os.urandom(32), s.static, s.iv, s.listener.getsockname()[1], int(time.time() * 1000), enc=bob.pub(s.enc))
        s.path = f'{tmp}/{name}.info'; open(s.path, 'wb').write(info)
        s.tunnels, s.parts, s.seen, s.noise = {}, {}, b'', None

def exactly(c, n):
    b = b''
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b

class Net:
    def __init__(s, tmp, outward, inward, mode, rnd):
        s.out = [Hop(tmp, f'o{i}') for i in range(outward)]; s.inn = [Hop(tmp, f'i{i}') for i in range(inward)]
        s.all, s.mode, s.rnd, s.builds, s.us = s.out + s.inn, mode, rnd, collections.Counter(), None
        s.by_hash = {h.hash: h for h in s.all}
    def greet(s, h):
        """Рукопожатие с нашей нодой: она соединяется только с соседями."""
        c, _ = h.listener.accept(); c.settimeout(8); h.sock = c; h.noise = b = bob.Bob(h.static, h.hash, h.iv, os.urandom(32))
        b.pad1(exactly(c, b.request(exactly(c, 64)))); c.sendall(b.created(int(time.time()))); _, m3 = b.confirmed(exactly(c, 48 + b.m3))
        us = bob.H(m3[4:395]); assert s.us in (None, us); s.us = us
    def serve(s):
        s.greet(s.out[0]); s.greet(s.inn[-1]); ends = {h.sock: h for h in (s.out[0], s.inn[-1])}
        while True:
            for c in select.select(list(ends), [], [], 8)[0]:
                h = ends[c]
                try: m = h.noise.open(exactly(c, h.noise.size(exactly(c, 2))))
                except EOFError: return
                while m:
                    kind, n = m[0], struct.unpack('>H', m[1:3])[0]; b, m = m[3:3 + n], m[3 + n:]
                    if kind == 4: return
                    if kind == 3: s.handle(h, b[0], b[1:5], b[9:])
    def send(s, frm, to, kind, mid, body):
        if to == s.us:
            assert frm is s.inn[-1], 'к нам обратился не сосед: ' + frm.name
            m = b'\3' + struct.pack('>HB', len(body) + 9, kind) + mid + bytes(4) + body
            frm.sock.sendall(frm.noise.frame(m))
        else: s.handle(s.by_hash[to], kind, mid, body)
    def handle(s, h, kind, mid, body):
        h.seen += body
        if kind == 25:
            i, p, ah, rk, layer, ivk = bob.open_build(h.enc, h.hash, body); h.seen += p; flag = p[40]
            s.builds[h.name] += 1; nth = sum(s.builds.values())
            assert flag in (0, 0x40, 0x80) and p[41:44] == bytes(3) and p[48:52] == b'\0\0\2\x58' and p[:4] not in h.tunnels
            t = h.tunnels[p[:4]] = dict(id=p[4:8], to=p[8:40], flag=flag, layer=layer, iv=ivk)
            refuse = s.mode == 'отказ' and nth == s.refuse
            b = bob.answer_build(body, i, ah, rk, 30 if refuse else 0)
            if flag != 0x40: return s.send(h, t['to'], 25, p[52:56], b)
            ck, t['iv'] = bob.hk(ivk, b'TunnelLayerIVKey'); tag, key = bob.hk(ck, b'RGarlicKeyAndTag'); tag = tag[:8]
            inner = 25 if s.mode == 'не тот ответ' else 26; to_whom = 0x20 if s.mode == 'зубчик не нам' else 0
            if s.mode == 'обрезанный ответ': b = b[:s.rnd.randrange(len(b))]
            if s.mode == 'порча ответа': b = bytearray(b); b[1 + i * 218 + s.rnd.randrange(218)] ^= 1; b = bytes(b)
            clove = bytes([to_whom, inner]) + p[52:56] + bytes(4) + b
            plain = b'\x0b' + struct.pack('>H', len(clove)) + clove + b'\xfe\0\3abc'
            if s.mode == 'мусор в конверте': plain = os.urandom(s.rnd.randrange(900))
            sealed = tag + bob.CP(key).encrypt(bob.N(0), plain, tag)
            if s.mode == 'порча конверта': sealed = bytearray(sealed); sealed[s.rnd.randrange(8, len(sealed))] ^= 1; sealed = bytes(sealed)
            if s.mode == 'чужая метка': sealed = os.urandom(8) + sealed[8:]
            if s.mode == 'длина конверта': g = struct.pack('>I', s.rnd.randrange(2**32)) + sealed
            else: g = struct.pack('>I', len(sealed)) + sealed
            full = bob.message(11, os.urandom(4), g)
            s.send(h, t['to'], 19, os.urandom(4), t['id'] + struct.pack('>H', len(full)) + full)
        elif kind == 19:
            t = h.tunnels[body[:4]]; full = body[6:]; assert t['flag'] == 0x80 and struct.unpack('>H', body[4:6])[0] == len(full)
            F = [bob.whole(full)] if len(full) <= 1000 else bob.split(full, full[1:5], [990] * (len(full) // 990 + 1))
            s.rnd.shuffle(F)
            for f in F: s.send(h, t['to'], 18, os.urandom(4), bob.tunnel_data(t['id'], t['layer'], t['iv'], f))
        elif kind == 18:
            assert len(body) == 1028; t = h.tunnels[body[:4]]; d = bob.relay(body, t['id'], t['layer'], t['iv'])
            if t['flag'] == 0x40: s.exit(h, d)
            else: s.send(h, t['to'], 18, os.urandom(4), d)
        else: raise AssertionError(f'вид {kind}')
    def exit(s, h, d):
        """Выход: после его слоя сообщение должно стать открытым."""
        iv, x = d[4:20], d[20:]; zero = x.index(0, 4); x, check = x[zero + 1:], x[:4]
        assert bob.H(x + iv)[:4] == check, 'слои не сошлись'
        h.seen += x; flag = x[0]
        if flag & 0x80: mid, n, last = x[1:5], flag >> 1 & 63, flag & 1; size, x = struct.unpack('>H', x[5:7])[0], x[7:]
        else:
            to, x, tid = flag & 0x60, x[1:], b''
            assert to in (0x20, 0x40) and not flag & 0x17
            if to == 0x20: tid, x = x[:4], x[4:]
            addr, x = (tid, x[:32]), x[32:]; mid, n, last = os.urandom(4), 0, 1
            if flag & 8: mid, x, last = x[:4], x[4:], 0
            size, x = struct.unpack('>H', x[:2])[0], x[2:]; h.parts[mid, 'addr'] = addr
        assert size == len(x) > 0; h.parts[mid, n] = x
        if last: h.parts[mid, 'last'] = n
        total = h.parts.get((mid, 'last'))
        if total is None or any((mid, k) not in h.parts for k in range(total + 1)): return
        full = b''.join(h.parts[mid, k] for k in range(total + 1)); tid, to = h.parts[mid, 'addr']
        body = full[16:]; assert struct.unpack('>H', full[13:15])[0] == len(body) and full[15] == bob.H(body)[0] and 0 < struct.unpack('>Q', full[5:13])[0] / 1000 - time.time() < 20
        if full[0] == 20 and s.mode == 'подмена текста': body = bytearray(body); body[s.rnd.randrange(len(body))] ^= 1; body = bytes(body); full = bob.message(20, full[1:5], body)
        if full[0] == 20 and s.mode == 'подмена вида': full = bob.message(21, full[1:5], body)
        if tid: s.send(h, to, 19, os.urandom(4), tid + struct.pack('>H', len(full)) + full)
        else: s.send(h, to, full[0], full[1:5], body)

def run(job):
    mode, seed = job; rnd = random.Random(f'{mode}{seed}'); outward, inward = rnd.randint(1, 4), rnd.randint(1, 4)
    text = 'ы' * rnd.choice([1, 400, 480, 500, 1500, 20000]) if mode != 'подмена текста' else 'ы' * 50
    with tempfile.TemporaryDirectory() as tmp:
        net = Net(tmp, outward, inward, mode, rnd); net.refuse = rnd.randint(1, 1 + outward + inward)
        p = subprocess.Popen([I2PP, 'circle', '-m', text] + [h.path for h in net.out] + ['--'] + [h.path for h in net.inn], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            net.serve()
        except OSError: pass
        except Exception as e: p.kill(); return mode, 'СБОЙ ' + repr(e)[:150]
        finally:
            for h in net.all:
                h.listener.close()
                if h.noise: h.sock.close()
        o, e = p.communicate(timeout=12)
    if mode == 'честный':
        if p.returncode or f'Пришло: {text}\n' not in o: return mode, f'НЕ ПРОШЛО {e[:150]}'
        # Наш хеш знает только последний узел: он единственный, кто шлёт нам. Первого узнаём по соединению.
        for h in net.all[:-1]:
            if net.us in h.seen: return mode, 'УТЕЧКА: ' + h.name
        if net.us not in net.inn[-1].seen: return mode, 'проверка утечки не работает'
        if [net.builds[h.name] for h in net.all] != [1] * (outward + inward - 1) + [2]: return mode, f'лишние просьбы {net.builds}'
        return mode, 'верно'
    if p.returncode != 1: return mode, f'ОБМАНУЛИ: код {p.returncode} {o[-60:]}'
    if mode == 'отказ':
        k = net.refuse; want = ('Временный туннель', 1) if k == 1 else ('Исходящий туннель', k - 1) if k <= 1 + outward else ('Входящий туннель', k - 1 - outward)
        if f'{want[0]}: узел {want[1]} отказался, код 30' not in e: return mode, 'НЕ ТОТ ВИНОВНИК ' + e[:100]
    return mode, 'отвергнуто'

if __name__ == '__main__':
    modes = {'честный': 80, 'отказ': 40, 'порча ответа': 20, 'порча конверта': 20, 'мусор в конверте': 40, 'обрезанный ответ': 20, 'не тот ответ': 3, 'зубчик не нам': 3, 'чужая метка': 3, 'длина конверта': 6, 'подмена текста': 10, 'подмена вида': 5}
    with ThreadPoolExecutor(8) as ex: got = collections.Counter(ex.map(run, [(m, i) for m, n in modes.items() for i in range(n)]))
    for (m, r), n in sorted(got.items()): print(n, m, '->', r)
    ok = all(r == ('верно' if m == 'честный' else 'отвергнуто') for m, r in got); print('ВСЁ ВЕРНО' if ok else 'ПЛОХО'); sys.exit(not ok)
