"""Сеть из питоновских роутеров: честные цепочки, круги, тупики и обман. Путь сверяется с отдельной моделью поиска.
Запуск: python3 check/chain.py"""
import gzip, os, random, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); import bob
I2PP = os.path.join(HERE, '../target/i2pp')

def rx(c, n):
    b = b''
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d: raise EOFError
        b += d
    return b

class Node:
    def __init__(s, alive=True, outside=False):
        s.static, s.iv = os.urandom(32), os.urandom(16); s.known, s.advice, s.lies, s.asked = {}, [], {}, 0
        s.sock = socket.create_server(('127.0.0.1', 0)); port = s.sock.getsockname()[1]
        s.info, s.hash = bob.make_ri(os.urandom(32), s.static, s.iv, port, int(time.time() * 1000))
        if outside:  # адрес той же длины, но не локальный; подписываем заново
            mapping = bob.mp; bob.mp = lambda l: mapping([(k, b'192.0.2.1' if k == b'host' else v) for k, v in l])
            try: s.info, s.hash = bob.make_ri(os.urandom(32), s.static, s.iv, port, int(time.time() * 1000))
            finally: bob.mp = mapping
        if alive: threading.Thread(target=s.serve, daemon=True).start()
        else: s.sock.close()
    def link(s, *others):
        for o in others: s.known[o.hash] = o.info; s.advice.append(o.hash)
    def serve(s):
        while True:
            try: c, _ = s.sock.accept()
            except OSError: return
            threading.Thread(target=s.talk, args=(c,), daemon=True).start()
    def talk(s, c):
        try:
            c.settimeout(10); b = bob.Bob(s.static, s.hash, s.iv, os.urandom(32))
            b.pad1(rx(c, b.request(rx(c, 64)))); c.sendall(b.created(int(time.time()))); b.confirmed(rx(c, 48 + b.m3))
            while True:
                q = b.open(rx(c, b.size(rx(c, 2))))
                if q[0] == 4: return
                key = q[12:44]; s.asked += 1; info = s.lies.get(key) or s.known.get(key)
                if info: z = gzip.compress(info); body = key + bytes(5) + bob.struct.pack('>H', len(z)) + z
                else: body = key + bytes([len(s.advice)]) + b''.join(s.advice) + s.hash
                c.sendall(b.frame(b'\3' + bob.struct.pack('>HB', len(body) + 9, 1 if info else 3) + bytes(8) + body))
        except (OSError, EOFError): pass

def model(start, target, nodes):
    """Независимая модель: порядок обхода, который должен получиться."""
    key = bob.H(target + time.strftime('%Y%m%d', time.gmtime()).encode()); by = {n.hash: n for n in nodes}
    far = lambda h: int.from_bytes(h, 'big') ^ int.from_bytes(key, 'big'); seen, path = [start.hash], []
    while len(path) < 8:
        rest = [h for h in seen if h not in path]
        if not rest: return path, False
        h = min(rest, key=far); path.append(h); n = by[h]
        if n.sock.fileno() < 0: continue
        if target in n.known: return path, True
        seen += [a for a in n.advice[:8] if a not in seen and a in n.known]
    return path, False

def run(start, target):
    with tempfile.NamedTemporaryFile(suffix='.info') as f:
        f.write(start.info); f.flush()
        p = subprocess.run([I2PP, 'search', f.name, bob.b64(target).decode()], capture_output=True, text=True, timeout=40)
    path = [l.split()[1] for l in p.stdout.split('\n') if l[:2].strip('.').isdigit() and '. ' in l[:4]]
    return p.returncode, path, p.stdout + p.stderr

bad = 0
def expect(name, start, target, nodes, want_found):
    path, found = model(start, target.hash, nodes); code, got, text = run(start, target.hash)
    ok = found == want_found == (code == 0) and code in (0, 1) and got == [bob.b64(h).decode() for h in path]
    if found and bob.b64(target.hash).decode() not in text.split('\n\n')[-1]: ok = False
    return f"{'верно' if ok else 'ПЛОХО'}  {name}: роутеров {len(got)}, {'нашли' if code == 0 else 'не нашли'}" + ('' if ok else '\n' + text), ok

def chain(n):
    nodes = [Node() for _ in range(n)]; t = Node(False)
    for a, b in zip(nodes, nodes[1:]): a.link(b)
    nodes[-1].known[t.hash] = t.info; return nodes, t
def case_chain():
    n, t = chain(5); return expect('цепочка из 5', n[0], t, n, True)
def case_long():
    n, t = chain(30); return expect('цепочка из 30, предел 8', n[0], t, n, False)
def case_cycle():
    n = [Node() for _ in range(3)]; [x.link(*n) for x in n]; return expect('все советуют друг друга', n[0], Node(False), n, False)
def case_dead():
    n, t = chain(2); dead = [Node(False) for _ in range(4)]; n[0].link(*dead); return expect('четверо из пяти мертвы', n[0], t, n + dead, True)
def case_outside():
    a, x = Node(), Node(outside=True); a.link(x); r = run(a, os.urandom(32)); ok = r[0] == 1 and len(r[1]) == 1 and 'адресов: 0' in r[2]
    return f"{'верно' if ok else 'ПЛОХО'}  советует внешний адрес: не идём", ok
def case_lie():
    a, x, y = Node(), Node(), Node(); a.link(x); a.lies[x.hash] = y.info; r = run(a, os.urandom(32)); ok = r[0] == 1 and len(r[1]) == 1 and y.asked == 0
    return f"{'верно' if ok else 'ПЛОХО'}  подсовывает чужую визитку: не идём", ok
def case_flood():
    a = Node(); a.advice = [os.urandom(32) for _ in range(255)]; r = run(a, os.urandom(32)); ok = r[0] == 1 and a.asked == 9
    return f"{'верно' if ok else 'ПЛОХО'}  255 пустых советов: задано вопросов {a.asked}", ok
def case_graph(seed):
    def f():
        r = random.Random(seed); n = [Node(r.random() < .8 or i == 0) for i in range(14)]; t = Node(False)
        for x in n: x.link(*r.sample(n, 3))
        for x in r.sample(n[1:], 2): x.known[t.hash] = t.info
        return expect(f'случайная сеть {seed}', n[0], t, n, model(n[0], t.hash, n)[1])
    return f
# case_outside подменяет общую функцию на миг, поэтому идёт первым и один.
results = [case_outside()]
with ThreadPoolExecutor(6) as ex:
    results += ex.map(lambda f: f(), [case_chain, case_long, case_cycle, case_dead, case_lie, case_flood] + [case_graph(i) for i in range(20)])
for text, ok in results: print(text)
print('ВСЁ ВЕРНО' if all(ok for _, ok in results) else 'ЕСТЬ ОШИБКИ'); sys.exit(not all(ok for _, ok in results))
