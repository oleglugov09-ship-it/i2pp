"""Падения: по очереди убиваем каждый роутер посреди скачивания, потом саму ноду."""
import os; os.environ.setdefault('LIMIT', '560')
import live_node as L
from live_node import *
L.p = p = run_node()
until('туннели готовы', lambda: 'Туннели готовы' in text())
until('LeaseSet опубликован', lambda: 'LeaseSet опубликован' in text())
site = b32_of(rs[0].dir + '/site.dat'); address = lambda: [l.split()[-1] for l in text().splitlines() if 'b32.i2p' in l][-1]
until('сайт открылся', lambda: curl(f'http://{site}/small')[0] == '200')
good = True
for r in rs[1:1 + int(os.environ.get('FALLS', COUNT))]:
    # Сайт живёт на нулевом роутере, его не трогаем: без него качать неоткуда.
    result = []
    t = threading.Thread(target=lambda: result.append(fetch(f'скачивание, пока падает {r.name}', f'http://{site}/big', blob, limit=100))); t.start()
    time.sleep(1.5); print(f'{time.time():.1f} падает {r.name} {bob.b64(r.hash).decode()}', flush=True); r.p.kill(); r.p.wait(); t.join(); good &= result[0]
    r.start(); time.sleep(3)
mine = address(); before = hashlib.sha256(open(node + '/router.keys', 'rb').read()).digest()
p.kill(); p.wait(); L.p = p = run_node(); t = time.time()
time.sleep(.5); until('после падения самой ноды сайт снова открылся', lambda: curl(f'http://{site}/small')[0] == '200')
same = address() == mine and hashlib.sha256(open(node + '/router.keys', 'rb').read()).digest() == before
print('ok: ключи и адрес прежние' if same else 'НЕТ: ключи сменились')
until('i2pd снова открыл сайт i2pp', lambda: curl(f'http://{mine}/small', 4447)[0] == '200', 90)
time.sleep(5)
print('\n'.join(l for l in text().splitlines() if 'Состояние' in l)); print(f'память: {memory(p.pid)} КБ'); finish(0 if good and same else 1)
