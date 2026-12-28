"""Нода i2pp среди настоящих i2pd: сайт за i2pd через наш прокси и наш сайт через прокси i2pd."""
import os; os.environ.setdefault('LIMIT', '170')
from i2pd_net import *
import base64, hashlib, http.server, shutil, socket, socketserver, tempfile, threading
COUNT = int(os.environ.get('ROUTERS', 8)); SIZE = int(os.environ.get('SIZE', 10_000_000))
root = os.environ.get('KEEP') or tempfile.mkdtemp(); os.makedirs(root, exist_ok=True)
www = root + '/www'; os.mkdir(www); blob = os.urandom(SIZE); open(www + '/big', 'wb').write(blob); open(www + '/small', 'w').write('привет\n')
hits = []
class Quiet(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a): super().__init__(*a, directory=www)
    def log_message(s, *a): hits.append(a)
class Server(socketserver.ThreadingTCPServer):
    def handle_error(s, *a): pass  # Скачивания обрываем нарочно.
    daemon_threads = True; allow_reuse_address = True; request_queue_size = 64
threading.Thread(target=Server(('127.0.0.1', 8080), Quiet).serve_forever, daemon=True).start()

SITE = '[site]\ntype = http\nhost = 127.0.0.1\nport = 8080\nkeys = site.dat\ninbound.length = 2\noutbound.length = 2\ninbound.quantity = 3\noutbound.quantity = 3\n'
PROXY = '[httpproxy]\nenabled = true\naddress = 127.0.0.1\nport = 4447\ninbound.length = 2\noutbound.length = 2\noutproxy =\n'
def make(i): return Router(root, f'r{i}', 30000 + i, 'bandwidth = X\n', tunnels=SITE if i == 0 else '', proxy=PROXY if i == 1 else NO_PROXY)
rs = [make(i) for i in range(COUNT)]
fakes = [fake() for _ in range(5)]
node = root + '/node'; os.makedirs(node + '/netDb')
def b32_of(path): return base64.b32encode(hashlib.sha256(open(path, 'rb').read()[:391]).digest()).decode().lower().rstrip('=') + '.b32.i2p'

def run_node(log='node.log', *extra):
    return subprocess.Popen([I2PP, 'node', '--dir', node, '--listen', '127.0.0.1:31000', '--proxy', '127.0.0.1:4444', '--serve', '127.0.0.1:8080', *extra, *os.environ.get('NODE', '').split()],
                            stdout=open(f'{root}/{log}', 'a'), stderr=subprocess.STDOUT)
def info(path):
    d = open(path, 'rb').read(); return d, bob.H(d[:391])
def put_ri(d, raw): open(f'{d}/routerInfo-{bob.b64(bob.H(raw[:391])).decode()}.dat', 'wb').write(raw)
def text(log='node.log'): return open(f'{root}/{log}').read()
def until(what, ready, limit=60):
    t = time.time()
    while time.time() - t < limit:
        if ready(): print(f'{what}: {time.time() - t:.1f} с', flush=True); return True
        time.sleep(.2)
    print(f'НЕ ДОЖДАЛИСЬ: {what}\n{text()[-1500:]}', flush=True); finish(1)
def curl(url, proxy=4444, limit=60):
    p = subprocess.run(['curl', '-s', '-m', str(limit), '-x', f'http://127.0.0.1:{proxy}', '-w', '%{http_code}', '-o', root + '/got', url], capture_output=True, text=True)
    return p.stdout, open(root + '/got', 'rb').read() if os.path.exists(root + '/got') else b''
def fetch(what, url, want, proxy=4444, limit=60):
    t = time.time(); code, body = curl(url, proxy, limit)
    ok = code == '200' and hashlib.sha256(body).digest() == hashlib.sha256(want).digest(); s = time.time() - t
    print(f"{'ok' if ok else 'НЕТ'}: {what}, код {code}, {len(body)} байт за {s:.1f} с, {len(body) / s / 1024:.0f} КБ/с", flush=True); return ok
def finish(code):
    for r in rs: r.p.kill()
    try: p.kill()
    except NameError: pass
    if not os.environ.get('KEEP'): shutil.rmtree(root)
    sys.stdout.flush(); os._exit(code)
def memory(pid): return int(next(l for l in open(f'/proc/{pid}/status') if l.startswith('VmRSS')).split()[1])

# Первый запуск ноды — ради ключей и визитки.
p = run_node('first.log'); wait(lambda: os.path.exists(node + '/router.info')); time.sleep(.3); p.kill(); p.wait()
ours, our_hash = info(node + '/router.info')
for r in rs:
    r.learn(*[x.info for x in rs if x is not r], *fakes, ours); r.start()
    put_ri(node + '/netDb', r.info)
wait(lambda: listening(rs)); time.sleep(1)

if __name__ == '__main__':
    p = run_node()
    until('туннели готовы', lambda: 'Туннели готовы' in text())
    until('LeaseSet опубликован', lambda: 'LeaseSet опубликован' in text())
    site = b32_of(rs[0].dir + '/site.dat'); mine = [l.split()[-1] for l in text().splitlines() if 'b32.i2p' in l][-1]
    # i2pd публикует сайт не сразу.
    until('сайт за i2pd открылся', lambda: curl(f'http://{site}/small')[0] == '200')
    until('i2pd открыл сайт i2pp', lambda: curl(f'http://{mine}/small', 4447)[0] == '200')
    good = True
    good &= fetch('маленький файл через i2pp', f'http://{site}/small', open(www + '/small', 'rb').read())
    good &= fetch('большой файл через i2pp', f'http://{site}/big', blob, limit=90)
    good &= fetch('сайт i2pp через прокси i2pd', f'http://{mine}/small', open(www + '/small', 'rb').read(), 4447)
    good &= fetch('большой файл с i2pp через прокси i2pd', f'http://{mine}/big', blob, 4447, 90)
    print(f'память: {memory(p.pid)} КБ, жива: {p.poll() is None}'); finish(0 if good else 1)
