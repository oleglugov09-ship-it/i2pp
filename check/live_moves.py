"""Сайт переезжает: соседи падают часто, а мы каждую секунду открываем его заново. Рядом то же делает настоящий i2pd.

Считаем не отдельные неудачи, а самую долгую недоступность подряд: переезд обязан заметить каждый."""
import os; MINUTES = int(os.environ.get('MINUTES', 8)); os.environ.setdefault('LIMIT', str(MINUTES * 60 + 400)); os.environ.setdefault('ROUTERS', '14'); os.environ.setdefault('I2PD_LOG', 'error')
import live_node as L
from live_node import *
import random
random.seed(int(os.environ.get('SEED', 1)))
L.p = p = run_node(); until('туннели готовы', lambda: 'Туннели готовы' in text())
site = b32_of(rs[0].dir + '/site.dat'); opened = lambda proxy: curl(f'http://{site}/small', proxy, 8)[0] == '200'
until('сайт открылся', lambda: opened(4444) and opened(4447), 240)
start = time.monotonic(); end = start + MINUTES * 60; seen = {'мы': [], 'i2pd': []}
def visit(who, proxy):
    while time.monotonic() < end:
        t = time.monotonic(); ok = opened(proxy); seen[who].append((t, ok)); time.sleep(1)
ts = [threading.Thread(target=visit, args=a) for a in (('мы', 4444), ('i2pd', 4447))]; [t.start() for t in ts]
while time.monotonic() < end - 45:
    r = random.choice(rs[2:]); r.p.kill(); r.p.wait(); time.sleep(5); r.start(); time.sleep(35)
[t.join() for t in ts]
def worst(list):
    """Самая долгая недоступность: от последней удачи до следующей."""
    last, longest = list[0][0], 0
    for t, ok in list:
        longest = max(longest, t - last)
        if ok: last = t
    return longest
for who, l in seen.items(): print(f'{who}: заходов {len(l)}, не открылось {sum(not ok for _, ok in l)}, дольше всего подряд {worst(l):.0f} с')
finish(0 if p.poll() is None and worst(seen['мы']) <= max(60, 1.5 * worst(seen['i2pd'])) else 1)
