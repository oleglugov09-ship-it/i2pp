"""Зависшие соседи: процесс жив, соединение открыто, но никто не читает. Память ноды не должна копить для них письма."""
import os, signal; os.environ.setdefault('LIMIT', '420'); os.environ.setdefault('ROUTERS', '10'); os.environ.setdefault('NODE', '--rate 100000'); os.environ.setdefault('I2PD_LOG', 'error')
import live_node as L
from live_node import *
L.p = p = run_node()
until('туннели готовы', lambda: 'Туннели готовы' in text())
site = b32_of(rs[0].dir + '/site.dat'); until('сайт открылся', lambda: curl(f'http://{site}/small', 4444, 20)[0] == '200', 120)
stop = False; done = [0, 0]
def load(n):
    while not stop:
        r = subprocess.run(['curl', '-s', '-m', '60', '-x', 'http://127.0.0.1:4444', '-o', f'{root}/got{n}', f'http://{site}/big']); done[r.returncode != 0] += 1
ts = [threading.Thread(target=load, args=(n,), daemon=True) for n in range(3)]; [t.start() for t in ts]
time.sleep(40); before = memory(p.pid); peak = before; print(f'до зависаний: {before} КБ', flush=True)
for r in rs[2:]:
    r.p.send_signal(signal.SIGSTOP); t = time.time(); top = 0
    while time.time() - t < 25 and p.poll() is None: top = max(top, memory(p.pid)); time.sleep(.5)
    r.p.send_signal(signal.SIGCONT); peak = max(peak, top); print(f'зависал {r.name}: память {top} КБ, скачано {done}', flush=True); time.sleep(5)
stop = True; alive = p.poll() is None
print('\n'.join([l for l in text().splitlines() if 'Состояние' in l][-2:]))
until('после зависаний сайт открывается', lambda: curl(f'http://{site}/small', 4444, 20)[0] == '200', 90)
print(f'жива: {alive}; память до {before} КБ, пик {peak} КБ'); finish(0 if alive and peak < before + 6000 else 1)
