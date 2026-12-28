"""Круг через шесть настоящих i2pd: исходящий туннель, потом через него просьба о входящем и текст.
У каждого i2pd свой адрес, у нашей ноды — 127.0.0.1, поэтому по журналам видно, кому она показалась.
Запуск: python3 check/live_circle.py [путь к i2pd]"""
import os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from i2pd_net import I2PP, Router, bob, fake, listening, wait

lost, bad = 0, []
def circle(out, inn, text, retry=True):
    global lost
    time.sleep(1)  # i2pd отбрасывает слишком частые просьбы, см. live_tunnel.py
    p = subprocess.run([I2PP, 'circle', '-m', text] + [r.dir + '/router.info' for r in out] + ['--'] + [r.dir + '/router.info' for r in inn], capture_output=True, text=True)
    said = p.stdout + p.stderr
    # Сообщения изредка застревают в очередях самого i2pd: повторяем один раз и считаем.
    if retry and p.returncode and 'не ответил вовремя' in said:
        lost += 1; return circle(out, inn, text, False)
    return p.returncode, said
def check(what, ok, said=''):
    print('да ' if ok else 'НЕТ', what)
    if not ok: bad.append(what); print(said[-400:])

with tempfile.TemporaryDirectory() as root:
    every = a, b, c, d, e, f = [Router(root, n, 24580 + i) for i, n in enumerate('АБВГДЕ')]
    for r in every: r.learn(*[x.info for x in every if x is not r], *[fake() for _ in range(6)])
    for r in every: r.start()
    log = lambda r: open(r.dir + '/log.txt').read()
    wait(lambda: listening(every) and all('Tunnel: Creating' in log(r) for r in every)); time.sleep(.5)
    for out, inn, sizes in (([a], [f], (1, 5000)), ([a, b, c], [d, e, f], (1, 960, 5000, 59000)), ([f, e], [b, a], (1, 5000)), ([c], [d, b, e], (5000,)), ([d, e, f], [c], (5000,))):
        before = {r.name: len(log(r)) for r in every}
        for size in sizes:
            text = os.urandom(size).hex()[:size]
            code, said = circle(out, inn, text)
            check('мы -> ' + ' -> '.join(r.name for r in out + inn) + f' -> мы, {size} байт', code == 0 and f'Пришло: {text}\n' in said, said)
        saw = [r.name for r in every if 'SessionConfirmed from 127.0.0.1:' in log(r)[before[r.name]:]]
        check(f'нас видели только соседи: {" и ".join(saw)}', sorted(saw) == sorted((out[0].name, inn[-1].name)))
    check(f'потеряно в очередях i2pd: {lost}, допустимо не больше трёх', lost <= 3)
    for r in every: r.p.kill()
print('НЕ ПОЛУЧИЛОСЬ' if bad else 'ВСЁ ВЕРНО'); sys.exit(bool(bad))
