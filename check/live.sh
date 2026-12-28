#!/bin/bash
# Рукопожатие с настоящим i2pd. Он работает во временной папке и в сети, где есть только 127.0.0.1.
# Запуск: check/live.sh [путь к i2pd]
set -u
here=$(cd "$(dirname "$0")" && pwd)
if [ "${INSIDE:-}" != 1 ]; then
    opt=~/.local/opt/i2pd-3.0.0
    export I2PD=${1:-$opt/usr/bin/i2pd} LD_LIBRARY_PATH=$opt/usr/lib/x86_64-linux-gnu INSIDE=1
    exec timeout -k 1 30 unshare -rn --pid --fork --kill-child bash "$here/live.sh"
fi
ip link set lo up
dir=$(mktemp -d) && trap 'kill -9 $node 2>/dev/null; rm -rf "$dir"' EXIT
cat > "$dir/i2pd.conf" <<CONF
netid = 99
ipv4 = true
ipv6 = false
nat = false
# На поиск в NetDB отвечают только floodfill-роутеры, остальные молча его отбрасывают.
floodfill = true
host = 127.0.0.1
port = 24567
loglevel = debug
reservedrange = false
[ntcp2]
published = true
[ssu2]
enabled = false
[http]
enabled = false
[httpproxy]
enabled = false
[socksproxy]
enabled = false
[sam]
enabled = false
[i2cp]
enabled = false
[reseed]
threshold = 0
CONF
# Без floodfill-роутеров i2pd всё равно пойдёт качать их список и не откроет порт. Даём выдуманные.
python3 - "$here" "$dir" <<'PY'
import os, sys, time
sys.path.insert(0, sys.argv[1]); import bob
mapping = bob.mp
bob.mp = lambda l: mapping([(b'caps', b'XfR'), (b'netId', b'99'), (b'router.version', b'0.9.71')] if l[0][0] == b'caps' else l)
for i in range(12):
    info, h = bob.make_ri(os.urandom(32), os.urandom(32), os.urandom(16), 30000 + i, int(time.time() * 1000))
    name = bob.b64(h).decode(); d = f'{sys.argv[2]}/netDb/r{name[0]}'
    os.makedirs(d, exist_ok=True); open(f'{d}/routerInfo-{name}.dat', 'wb').write(info)
PY
"$I2PD" --datadir="$dir" --conf="$dir/i2pd.conf" --log=file --logfile="$dir/log.txt" >/dev/null 2>&1 & node=$!
for _ in $(seq 60); do ss -tln | grep -q :24567 && break; sleep 0.1; done
i2pp="$here/../target/i2pp"
"$i2pp" connect "$dir/router.info"; code=$?
echo "--- просим стать шлюзом туннеля"
# Порт открывается раньше, чем просыпается поток туннелей; просьба, пришедшая в этот зазор, застревает в очереди i2pd.
for _ in $(seq 60); do grep -q 'Tunnel: Creating' "$dir/log.txt" && break; sleep 0.1; done
sleep 0.5
for n in 1 2 3; do "$i2pp" tunnel "$dir/router.info" > "$dir/tunnel$n" 2>&1; done
built=0
for n in 1 2 3; do
    id=$(sed -n 's/^Номер: *//p' "$dir/tunnel$n")
    [ -n "$id" ] && grep -q "TransitTunnel: gateway $id created" "$dir/log.txt" && built=$((built + 1))
done
echo "построено, и i2pd записал тот же номер: $built из 3"
[ $built = 3 ] || code=1
echo "--- проводим текст через туннель"
through=0
for size in 1 900 978 979 1973 1974 5000 59000; do
    text=$(head -c 40000 /dev/urandom | base64 -w 0 | head -c $size)
    got=$("$i2pp" tunnel -m "$text" "$dir/router.info" 2>&1) && [ "$(sed -n 's/^Пришло: //p' <<< "$got")" = "$text" ] && through=$((through + 1)) || echo "$size байт: $(tail -1 <<< "$got" | cut -c1-200)"
done
echo "вернулось без искажений: $through из 8"
[ $through = 8 ] || code=1
echo "--- визитки, которые i2pd знает"
same=0
for file in $(ls "$dir"/netDb/r*/routerInfo-*.dat | head -4); do
    hash=$(basename "$file" .dat); hash=${hash#routerInfo-}
    [ "$("$i2pp" lookup "$dir/router.info" "$hash" 2>&1)" = "$("$i2pp" inspect "$file")" ] && same=$((same + 1))
done
echo "получено по сети и совпало с файлом: $same"
[ $same -gt 0 ] || code=1
echo "--- визитка, которой нет ни у кого"
"$i2pp" lookup "$dir/router.info" "$(head -c 32 /dev/urandom | base64 | tr '+/' '-~')"
sleep 0.5
echo "--- что увидел i2pd"
grep -E 'SessionConfirmed from|RouterInfo added|Termination' "$dir/log.txt" | cut -c1-120 | head -3
grep -q 'Termination. reason=0' "$dir/log.txt" && exit $code || exit 1
