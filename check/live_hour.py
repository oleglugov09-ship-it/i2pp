"""Час под нагрузкой: скачивания в обе стороны без перерыва, соседи по очереди падают, память не растёт.

После гибели соседа i2pd сам может на минуты остаться без туннелей, и тогда скачивание рвётся не по нашей вине. Поэтому
рядом настоящий i2pd всё время качает тот же файл с того же сайта: наша доля неудач не должна быть больше его доли."""
import os; MINUTES = int(os.environ.get('MINUTES', 60)); os.environ.setdefault('LIMIT', str(MINUTES * 60 + 300)); os.environ.setdefault('I2PD_LOG', 'error'); os.environ.setdefault('ROUTERS', '14')
# Сайт часто выбирает туннели через нас же: при обычном лимите мерили бы лимит, а не ноду.
os.environ.setdefault('NODE', '--rate 100000')
import live_node as L
from live_node import *
import random
L.p = p = run_node()
until('туннели готовы', lambda: 'Туннели готовы' in text())
site = b32_of(rs[0].dir + '/site.dat'); mine = [l.split()[-1] for l in text().splitlines() if 'b32.i2p' in l][-1]
born = time.monotonic(); first = {}
def first_open(who, proxy):
    while who not in first and time.monotonic() - born < 240:
        if curl(f'http://{site}/small', proxy, 10)[0] == '200': first[who] = time.monotonic() - born
        else: time.sleep(1)
fs = [threading.Thread(target=first_open, args=a) for a in (('мы', 4444), ('i2pd', 4447))]; [t.start() for t in fs]; [t.join() for t in fs]
print('сайт за i2pd открыли: ' + ', '.join(f'{k} через {v:.0f} с' for k, v in first.items()), flush=True)
if 'мы' not in first: finish(1)
until('i2pd открыл сайт i2pp', lambda: curl(f'http://{mine}/small', 4447)[0] == '200', 90)
want = hashlib.sha256(blob).hexdigest(); start = time.monotonic(); end = start + MINUTES * 60
stats = {'через i2pp': [0, 0], 'с i2pp': [0, 0], 'i2pd без нас': [0, 0]}; lock = threading.Lock()
def load(name, url, proxy, n):
    while time.monotonic() < end and p.poll() is None:
        t = time.monotonic(); out = f'{root}/got{n}'
        c = subprocess.run(['curl', '-s', '-m', '150', '-x', f'http://127.0.0.1:{proxy}', '-w', '%{http_code}', '-o', out, url], capture_output=True, text=True)
        ok = c.stdout == '200' and hashlib.sha256(open(out, 'rb').read()).hexdigest() == want
        with lock: stats[name][0 if ok else 1] += 1
        if not ok: print(f'НЕТ на {t - start:.0f} с: {name}, код {c.stdout}, curl {c.returncode}, {os.path.getsize(out) if os.path.exists(out) else 0} байт за {time.monotonic() - t:.0f} с', flush=True)
        time.sleep(1)
ts = [threading.Thread(target=load, args=a, daemon=True) for a in (('через i2pp', f'http://{site}/big', 4444, 1), ('через i2pp', f'http://{site}/big', 4444, 2), ('с i2pp', f'http://{mine}/big', 4447, 3), ('i2pd без нас', f'http://{site}/big', 4447, 4))]
[t.start() for t in ts]; memories = []; minute = 0
while time.monotonic() < end and p.poll() is None:
    time.sleep(min(60, max(1, end - time.monotonic()))); minute += 1
    if p.poll() is not None: break
    memories.append(memory(p.pid)); files = len(os.listdir(f'/proc/{p.pid}/fd'))
    print(f'{minute} мин: память {memories[-1]} КБ, файлов {files}, скачано {stats}', flush=True)
    if minute % 5 == 0:
        # Нулевой держит сайт, первый — прокси i2pd: через них идёт сама нагрузка.
        r = random.choice(rs[2:]); print(f'падает {r.name}', flush=True); r.p.kill(); r.p.wait(); time.sleep(5); r.start()
[t.join(160) for t in ts]
print('\n'.join([l for l in text().splitlines() if 'Состояние' in l][-3:]))
third = max(1, len(memories) // 3); early, late = max(memories[third:2 * third] or [0]), max(memories[-third:])
ours = [stats['через i2pp'][k] + stats['с i2pp'][k] for k in (0, 1)]; theirs = stats['i2pd без нас']
share = lambda s: s[1] / max(1, sum(s))
print(f'жива: {p.poll() is None}; память в середине {early} КБ, в конце {late} КБ')
print(f'скачиваний с нами: {ours[0]}, сорвалось {ours[1]} ({share(ours):.2%}); i2pd без нас: {theirs[0]}, сорвалось {theirs[1]} ({share(theirs):.2%})')
finish(0 if p.poll() is None and late < early * 1.2 + 2000 and ours[0] > 0 and share(ours) <= share(theirs) else 1)
