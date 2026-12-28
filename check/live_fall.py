"""Падения: по очереди убиваем каждый роутер посреди скачивания, потом саму ноду.

Рядом с нами тот же файл с того же сайта качает настоящий i2pd. Если падение не пережил он, виноват не i2pp:
у самого сайта не осталось туннелей."""
import os; os.environ.setdefault('LIMIT', '1700'); os.environ.setdefault('ROUTERS', '14'); os.environ.setdefault('NODE', '--rate 100000')
import live_node as L
from live_node import *
L.p = p = run_node()
until('туннели готовы', lambda: 'Туннели готовы' in text())
until('LeaseSet опубликован', lambda: 'LeaseSet опубликован' in text())
site = b32_of(rs[0].dir + '/site.dat'); address = lambda: [l.split()[-1] for l in text().splitlines() if 'b32.i2p' in l][-1]
opened = lambda proxy: curl(f'http://{site}/small', proxy, 20)[0] == '200'
def download(who, proxy, out, result):
    t = time.time(); r = subprocess.run(['curl', '-s', '-m', '120', '-x', f'http://127.0.0.1:{proxy}', '-o', out, f'http://{site}/big'])
    result[who] = r.returncode == 0 and hashlib.sha256(open(out, 'rb').read()).digest() == hashlib.sha256(blob).digest(), time.time() - t
ours = theirs = total = 0; good = True
# Первый — прокси контрольного i2pd: падает последним, уже без контроля. Нулевой держит сайт, без него качать неоткуда.
for r in rs[2:] + [rs[1]]:
    if not opened(4444): until('  мы снова открыли сайт', lambda: opened(4444), 240)
    t = time.time()
    while not opened(4447) and time.time() - t < 90: time.sleep(1)
    if time.time() - t > 20: print(f'  контрольный i2pd приходил в себя {time.time() - t:.0f} с', flush=True)
    result = {}; ts = [threading.Thread(target=download, args=('мы', 4444, root + '/a', result))]
    if r is not rs[1]: ts.append(threading.Thread(target=download, args=('i2pd', 4447, root + '/b', result)))
    [t.start() for t in ts]; time.sleep(.4); r.p.kill(); r.p.wait(); [t.join() for t in ts]; r.start(); wait(lambda: listening([r]))
    total += 1; ours += result['мы'][0]; theirs += result.get('i2pd', (0,))[0]
    print(f'падает {r.name}: ' + ', '.join(f"{k} {'скачал' if v[0] else 'НЕ СКАЧАЛ'} за {v[1]:.0f} с" for k, v in result.items()), flush=True)
print(f'скачиваний во время падений: мы {ours} из {total}, i2pd {theirs} из {total - 1}'); good = ours >= total - 1 or ours > theirs
mine = address(); before = hashlib.sha256(open(node + '/router.keys', 'rb').read()).digest()
p.kill(); p.wait(); L.p = p = run_node()
until('после падения самой ноды сайт снова открылся', lambda: opened(4444), 120)
same = address() == mine and hashlib.sha256(open(node + '/router.keys', 'rb').read()).digest() == before
print('ok: ключи и адрес прежние' if same else 'НЕТ: ключи сменились')
until('i2pd снова открыл сайт i2pp', lambda: curl(f'http://{mine}/small', 4447, 20)[0] == '200', 120)
print(f'память: {memory(p.pid)} КБ'); finish(0 if good and same else 1)
