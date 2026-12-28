"""Настоящие i2pd в сети, где есть только 127.0.0.1. Общая часть для проверок live_*.py."""
import os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); import bob
OPT = os.path.expanduser('~/.local/opt/i2pd-3.0.0'); I2PP = os.environ.get('I2PP') or os.path.join(HERE, '../target/i2pp')
I2PD = sys.argv[1] if len(sys.argv) > 1 else OPT + '/usr/bin/i2pd'
if os.environ.get('INSIDE') != '1':
    env = dict(os.environ, INSIDE='1', LD_LIBRARY_PATH=OPT + '/usr/lib/x86_64-linux-gnu')
    os.execvpe('timeout', ['timeout', '-k', '1', os.environ.get('LIMIT', '50'), 'unshare', '-rn', '--pid', '--fork', '--kill-child', '--mount-proc', sys.executable, sys.argv[0], I2PD], env)
subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)

# У каждого роутера свой адрес: с одного адреса i2pd ведёт только одно незавершённое рукопожатие, остальные обрывает.
CONF = '''netid = 99
ipv4 = true
ipv6 = false
nat = false
floodfill = true
host = %s
address4 = %s
port = %d
loglevel = ''' + os.environ.get('I2PD_LOG', 'debug') + '''
reservedrange = false
[ntcp2]
published = true
[reseed]
threshold = 0
''' + ''.join(f'[{s}]\nenabled = false\n' for s in ('ssu2', 'http', 'socksproxy', 'sam', 'i2cp'))
NO_PROXY = '[httpproxy]\nenabled = false\n'

class Router:
    def __init__(s, root, name, port, extra='', proxy=NO_PROXY, tunnels=''):
        s.name, s.port, s.dir = name, port, f'{root}/{name}'; host = f'127.0.0.{2 + port % 100}'; os.mkdir(s.dir)
        open(s.dir + '/i2pd.conf', 'w').write(extra + CONF % (host, host, port) + proxy)
        open(s.dir + '/tunnels.conf', 'w').write(tunnels)
        # Первый запуск нужен только ради ключей и визитки.
        s.start(); wait(lambda: os.path.exists(s.dir + '/router.info') and os.path.getsize(s.dir + '/router.info')); time.sleep(.2); s.p.kill(); s.p.wait()
        s.info = open(s.dir + '/router.info', 'rb').read(); s.hash = bob.H(s.info[:391])
    def start(s):
        s.p = subprocess.Popen([I2PD, '--datadir=' + s.dir, f'--conf={s.dir}/i2pd.conf', '--log=file', f'--logfile={s.dir}/log.txt'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def learn(s, *infos):
        for info in infos:
            h = bob.H(info[:391]); n = bob.b64(h).decode(); d = f'{s.dir}/netDb/r{n[0]}'; os.makedirs(d, exist_ok=True)
            open(f'{d}/routerInfo-{n}.dat', 'wb').write(info)

def wait(ready):
    for _ in range(150):
        if ready(): return
        time.sleep(.05)
    sys.exit('i2pd не поднялся')

plain = bob.mp
def fake(floodfill=True):
    """Визитка роутера, которого нет: i2pd требует знать хотя бы несколько floodfill."""
    caps = [(b'caps', b'XfR' if floodfill else b'LR'), (b'netId', b'99'), (b'router.version', b'0.9.71')]
    bob.mp = lambda l: plain(caps if l[0][0] == b'caps' else l)
    return bob.make_ri(os.urandom(32), os.urandom(32), os.urandom(16), 9, int(time.time() * 1000))[0]

def listening(routers):
    ports = subprocess.run(['ss', '-tlnH'], capture_output=True, text=True).stdout
    return all(f':{r.port}' in ports for r in routers)
