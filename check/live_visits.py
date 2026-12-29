"""К нашему сайту через настоящий i2pd ходят часто, пока сеть занята скачиваниями: пустых ответов быть не должно.

Рядом тот же i2pd открывает сайт за другим i2pd: видно, что из неудач наше."""
import os; os.environ.setdefault('LIMIT', '700'); os.environ.setdefault('I2PD_LOG', 'error')
import live_node as L
from live_node import *
MINUTES = int(os.environ.get('MINUTES', 5))
L.p = p = run_node(); until('туннели готовы', lambda: 'Туннели готовы' in text())
mine = [l.split()[-1] for l in text().splitlines() if 'b32.i2p' in l][-1]
site = b32_of(rs[0].dir + '/site.dat')
until('i2pd открыл сайт i2pp', lambda: curl(f'http://{mine}/small', 4447)[0] == '200', 240)
until('сайт за i2pd открылся', lambda: curl(f'http://{site}/small', 4447)[0] == '200' and curl(f'http://{site}/small')[0] == '200', 240)
end = time.monotonic() + MINUTES * 60; seen = {'i2pp': {}, 'i2pd': {}}; times = {'i2pp': [], 'i2pd': []}; lock = threading.Lock()
def ask(url, proxy, limit):
    c = subprocess.run(['curl', '-s', '-m', str(limit), '-x', f'http://127.0.0.1:{proxy}', '-w', '%{http_code}', '-o', '/dev/null', url], capture_output=True, text=True)
    return c.returncode, c.stdout
def visit(who, name):
    while time.monotonic() < end:
        t = time.monotonic(); k = ask(f'http://{name}/small', 4447, 60)
        with lock: seen[who][k] = seen[who].get(k, 0) + 1; times[who].append(time.monotonic() - t)
        time.sleep(.2)
def load(name, proxy):
    while time.monotonic() < end: ask(f'http://{name}/big', proxy, 60)
ts = [threading.Thread(target=visit, args=a) for a in (('i2pp', mine), ('i2pp', mine), ('i2pp', mine), ('i2pd', site))]
ts += [threading.Thread(target=load, args=a) for a in ((site, 4444), (site, 4444), (mine, 4447), (site, 4447))]
[t.start() for t in ts]; [t.join() for t in ts]
for who, l in times.items():
    l.sort(); print(f'сайт за {who}: заходов {len(l)}, ответы {seen[who]}; обычно {l[len(l) // 2]:.2f} с, 99 из 100 быстрее {l[len(l) * 99 // 100]:.2f} с')
empty = sum(n for (code, _), n in seen['i2pp'].items() if code == 52)
finish(0 if p.poll() is None and empty == 0 else 1)
