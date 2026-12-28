"""Поиск через три настоящих i2pd в сети, где есть только 127.0.0.1. А знает Б, Б знает В, визитка есть только у В.
Запуск: python3 check/live_chain.py [путь к i2pd]"""
import os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from i2pd_net import I2PP, Router, bob, fake, listening, wait

def advises(router, infos, wanted, target):
    """i2pd советует трёх ближайших к цели, считая и себя самого. Будет ли среди них нужный?"""
    key = int.from_bytes(bob.H(target + time.strftime('%Y%m%d', time.gmtime()).encode()), 'big')
    known = [router.hash, wanted.hash] + [bob.H(i[:391]) for i in infos]
    return wanted.hash in sorted(known, key=lambda h: int.from_bytes(h, 'big') ^ key)[:3]

with tempfile.TemporaryDirectory() as root:
    a, b, c = [Router(root, n, 24560 + i) for i, n in enumerate('АБВ')]
    while True:  # подбираем набор, в котором путь А -> Б -> В существует
        fakes = [[fake() for _ in range(6)] for _ in range(3)]; target = fake(False); h = bob.H(target[:391])
        if advises(a, fakes[0], b, h) and advises(b, fakes[1], c, h): break
    a.learn(b.info, *fakes[0]); b.learn(c.info, *fakes[1]); c.learn(target, *fakes[2])
    for r in (a, b, c): r.start()
    wait(lambda: listening((a, b, c)))
    p = subprocess.run([I2PP, 'search', a.dir + '/router.info', bob.b64(h).decode()], capture_output=True, text=True)
    text = p.stdout + p.stderr
    for r in (a, b, c): text = text.replace(bob.b64(r.hash).decode(), f'[{r.name}]')
    print(text)
    open(root + '/target.info', 'wb').write(target)
    want = subprocess.run([I2PP, 'inspect', root + '/target.info'], capture_output=True, text=True).stdout
    ok = p.returncode == 0 and p.stdout.endswith(want) and '[В] знает' in text
    for r in (a, b, c): r.p.kill()
print('ВСЁ ВЕРНО' if ok else 'НЕ ПОЛУЧИЛОСЬ'); sys.exit(not ok)
