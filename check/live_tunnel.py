"""Туннели через настоящие i2pd в сети, где есть только 127.0.0.1. Роутер О настроен отказывать всем.
Запуск: python3 check/live_tunnel.py [путь к i2pd]"""
import os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from i2pd_net import I2PP, Router, bob, fake, listening, wait

lost = 0
def tunnel(routers, text='', retry=True):
    global lost
    # Просьбы чаще двух в секунду с одного соединения i2pd после пятой молча отбрасывает: так он защищается от потока.
    time.sleep(.6)
    p = subprocess.run([I2PP, 'tunnel'] + (['-m', text] if text else []) + [r.dir + '/router.info' for r in routers], capture_output=True, text=True)
    said = p.stdout + p.stderr
    # Изредка сообщение застревает в очереди самого i2pd, пока не придёт следующее. Туннели I2P доставку не обещают,
    # поэтому повторяем один раз и считаем потери.
    if retry and p.returncode and 'не ответил вовремя' in said:
        lost += 1; return tunnel(routers, text, False)
    return p.returncode, said

bad = []
def check(what, ok, said=''):
    print('да ' if ok else 'НЕТ', what)
    if not ok: bad.append(what); print(said[:400])

with tempfile.TemporaryDirectory() as root:
    a, b, c = [Router(root, n, 24570 + i) for i, n in enumerate('АБВ')]
    o = Router(root, 'О', 24573, 'notransit = true\n')
    every = (a, b, c, o)
    for r in every: r.learn(*[x.info for x in every if x is not r], *[fake() for _ in range(6)])
    for r in every: r.start()
    # Порт открывается раньше, чем просыпается поток туннелей i2pd: просьба, пришедшая в этот зазор, застревает.
    log = lambda r: open(r.dir + '/log.txt').read()
    wait(lambda: listening(every) and all('Tunnel: Creating' in log(r) for r in every)); time.sleep(.5)
    for path in ([a], [a, b], [a, b, c], [c, a, b], [b, c, a], [b, a]):
        for size in (1, 978, 979, 5000, 59000) if path in ([a], [a, b, c]) else (1, 5000):
            text = os.urandom(size).hex()[:size]
            code, said = tunnel(path, text)
            check(' -> '.join(r.name for r in path) + f' -> мы, {size} байт', code == 0 and f'Пришло: {text}\n' in said, said)
    # Что записал каждый i2pd о последнем туннеле А -> Б -> В: роли и номера, по которым он сшит.
    before = {r.name: len(log(r)) for r in every}
    code, said = tunnel([a, b, c]); time.sleep(.3)
    fresh = {r.name: [l.split(' - ')[1] for l in log(r)[before[r.name]:].split('\n') if 'TransitTunnel' in l and 'created' in l] for r in every}
    print(fresh)
    check('каждый узел создал ровно один участок', code == 0 and [len(fresh[n]) for n in 'АБВ'] == [1, 1, 1] and 'gateway' in fresh['А'][0] and not any('gateway' in fresh[n][0] for n in 'БВ'))
    for path, n in (([o], 1), ([a, o, c], 2), ([a, b, o], 3)):
        code, said = tunnel(path)
        check(f'отказ узла {n} из {len(path)} замечен', code == 1 and f'Туннель: узел {n} отказался, код 30' in said, said)
    check(f'потеряно в очередях i2pd: {lost}, допустимо не больше трёх', lost <= 3)
    b.p.kill(); b.p.wait()
    code, said = tunnel([a, b, c], retry=False); check('мёртвый средний узел: ответа нет', code == 1 and 'Туннель построен' not in said, said); print('   ', said.strip())
    code, said = tunnel([a, a]); check('повтор роутера отвергнут', code == 1 and 'дважды' in said, said)
    for r in every: r.p.kill()
print('НЕ ПОЛУЧИЛОСЬ' if bad else 'ВСЁ ВЕРНО'); sys.exit(bool(bad))
