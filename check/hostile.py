"""Враждебный Боб: ломает протокол в каждом месте. Клиент обязан ответить ошибкой, а не упасть. Запуск: python3 check/hostile.py"""
import gzip,sys,os,random,socket,subprocess,time,collections,tempfile
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE); import bob
from concurrent.futures import ThreadPoolExecutor
B=os.path.join(HERE,'../target/i2pp')
def rx(c,n):
    b=b''
    while len(b)<n:
        d=c.recv(n-len(b))
        if not d: raise EOFError
        b+=d
    return b
def done(c):
    try: c.shutdown(1)
    except OSError: pass  # клиент уже закрыл
def case(a):
    name,seed=a; r=random.Random(seed); L=socket.create_server(('127.0.0.1',0)); L.settimeout(8); st,iv=os.urandom(32),os.urandom(16); now=int(time.time())
    ri,h=bob.make_ri(os.urandom(32),st,iv,L.getsockname()[1],now*1000)
    with tempfile.NamedTemporaryFile(suffix='.info') as t:
        t.write(ri); t.flush(); p=subprocess.Popen([B,'connect',t.name],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        bye=''
        try:
            c,_=L.accept(); c.settimeout(8); b=bob.Bob(os.urandom(32) if name=='чужой ключ' else st,h,iv,os.urandom(32))
            if name=='чужой ключ':
                b.st=st; b.pad1(rx(c,b.request(rx(c,64)))); b.ck=os.urandom(32)
            else: b.pad1(rx(c,b.request(rx(c,64))))
            kw={'нулевой ключ':dict(y=bytes(32)),'огромный padding':dict(padlen=60000)}.get(name,{})
            m=b.created(now+(3600 if name=='часы' else 0),os.urandom(r.randrange(65)),**kw)
            if name=='порча created': m=bytearray(m); m[r.randrange(64)]^=r.randrange(1,256)
            if name=='обрыв created': m=m[:r.randrange(64)]
            c.sendall(bytes(m))
            if name in('порча created','обрыв created','нулевой ключ','огромный padding','часы','чужой ключ'): done(c)
            else:
                b.confirmed(rx(c,48+b.m3))
                if name=='короткий кадр': f=b.frame(b'',size=r.randrange(16))
                elif name=='кривые блоки': f=b.frame(b'\0\xff'+os.urandom(r.randrange(1,9)) if r.random()<.5 else b'\3\xff\xff'+os.urandom(5))
                elif name=='разрыв': f=b.frame(b'\4\0\x09'+bytes(8)+b'\x0f')
                else: f=b.frame(b'\0\0\4time'+b'\xfe\0\3abc')
                if name=='порча кадра': f=bytearray(f); f[r.randrange(len(f))]^=r.randrange(1,256)
                if name!='молчание': c.sendall(bytes(f)); done(c)
                if name=='честный': bye=b.open(rx(c,b.size(rx(c,2)))).hex()[:6]
            o,e=p.communicate(timeout=12)
        except Exception as x: p.kill(); return name,'СБОЙ СКРИПТА '+repr(x)
        finally: L.close()
    return name,f'exit {p.returncode} {bye} '+(e.strip() if e else 'ok')
def ask(a):
    """Честное рукопожатие, но враждебный ответ на DatabaseLookup."""
    name,seed=a; r=random.Random(seed); L=socket.create_server(('127.0.0.1',0)); L.settimeout(8); st,iv=os.urandom(32),os.urandom(16); now=int(time.time())
    ri,h=bob.make_ri(os.urandom(32),st,iv,L.getsockname()[1],now*1000); want,wh=bob.make_ri(os.urandom(32),os.urandom(32),iv,1,now*1000)
    with tempfile.NamedTemporaryFile(suffix='.info') as t:
        t.write(ri); t.flush(); p=subprocess.Popen([B,'lookup',t.name,bob.b64(wh).decode()],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            c,_=L.accept(); c.settimeout(8); b=bob.Bob(st,h,iv,os.urandom(32)); b.pad1(rx(c,b.request(rx(c,64)))); c.sendall(b.created(now)); sp,_=b.confirmed(rx(c,48+b.m3))
            q=b.open(rx(c,b.size(rx(c,2)))); assert q[:4]==b'\3\0\x4c\2' and q[12:44]==wh and q[76:]==b'\x08\0\0',q.hex()
            msg=lambda k,d:b'\3'+bob.struct.pack('>HB',len(d)+9,k)+os.urandom(8)+d
            store=lambda d,k=wh:msg(1,k+bytes(5)+bob.struct.pack('>H',len(d))+d); good=store(gzip.compress(want))
            first=b.frame(b'\0\0\4time'); f=good
            if name=='подделка': f=store(gzip.compress(ri))
            if name=='порча подписи': f=store(gzip.compress(want[:-1]+bytes([want[-1]^1])))
            if name=='бомба': f=store(gzip.compress(bytes(50_000_000)))
            if name=='не знает': f=msg(3,wh+b'\2'+os.urandom(96))
            if name=='мусор': f=bytearray(good); f[r.randrange(1,len(f))]^=r.randrange(1,256)
            if name=='случайное': f=msg(r.choice([1,3]),wh+os.urandom(r.randrange(200)))
            try:
                if name=='болтун': c.sendall(first+b''.join(b.frame(b'\0\0\4time') for _ in range(200)))
                else: c.sendall(first+b.frame(bytes(f)))
                done(c)
            except OSError: pass
            o,e=p.communicate(timeout=12)
        except Exception as x: p.kill(); return name,'СБОЙ СКРИПТА '+repr(x)
        finally: L.close()
    if p.returncode==0 and bob.b64(wh).decode() not in o: return name,'СБОЙ: принята чужая визитка'
    return name,f'exit {p.returncode} '+(e.strip().split(':')[0] if e else o.split(chr(10))[0][:12])
def build(a):
    """Честное рукопожатие и проверка просьбы о туннеле, но враждебный ответ на неё."""
    name,seed=a; r=random.Random(seed); L=socket.create_server(('127.0.0.1',0)); L.settimeout(8); st,iv,enc=os.urandom(32),os.urandom(16),os.urandom(32); now=int(time.time())
    ri,h=bob.make_ri(os.urandom(32),st,iv,L.getsockname()[1],now*1000,enc=bob.pub(enc))
    with tempfile.NamedTemporaryFile(suffix='.info') as t:
        t.write(ri); t.flush(); p=subprocess.Popen([B,'tunnel',t.name],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            c,_=L.accept(); c.settimeout(8); b=bob.Bob(st,h,iv,os.urandom(32)); b.pad1(rx(c,b.request(rx(c,64)))); c.sendall(b.created(now)); _,m3=b.confirmed(rx(c,48+b.m3))
            q=b.open(rx(c,b.size(rx(c,2)))); assert q[0]==3 and q[3]==25; mid,body=q[4:8],q[12:]
            i,plain,ah,rk,_,_=bob.open_build(enc,h,body); us=bob.H(m3[4:395])
            assert plain[8:40]==us and plain[40:44]==b'\x80\0\0\0' and plain[48:52]==b'\0\0\x02\x58' and abs(bob.struct.unpack('>I',plain[44:48])[0]-now//60)<2,plain.hex()
            mid=plain[52:56]; f=bob.answer_build(body,i,ah,rk,30 if name=='отказ' else 0); at=1+i*218
            if name=='порча согласия': f=bytearray(f); f[at+r.randrange(218)]^=r.randrange(1,256)
            if name=='согласие чужим ключом': f=bob.answer_build(body,i,ah,os.urandom(32),0)
            if name=='просьба обратно': f=body
            if name=='обрезанное': f=f[:r.randrange(len(f))]
            if name=='лишние байты': f+=b'x'
            if name=='чужой номер': mid=os.urandom(4)
            g=b'\3'+bob.struct.pack('>HB',len(f)+9,25)+mid+bytes(4)+bytes(f)
            try: c.sendall(b.frame(b'\0\0\4time')+b.frame(g)); done(c)
            except OSError: pass
            o,e=p.communicate(timeout=12)
        except Exception as x: p.kill(); return name,'СБОЙ СКРИПТА '+repr(x)
        finally: L.close()
    if p.returncode==0 and str(bob.struct.unpack('>I',plain[:4])[0]) not in o: return name,'СБОЙ: не тот номер туннеля'
    return name,f'exit {p.returncode} '+(e.strip() if e else o.split(chr(10))[0]).split(', ошибка')[0][:60]
def gateway(a):
    """Честно строит туннель, но по-разному передаёт сообщение: режет, путает порядок, портит."""
    name,seed=a; r=random.Random(seed); L=socket.create_server(('127.0.0.1',0)); L.settimeout(8); st,iv,enc=os.urandom(32),os.urandom(16),os.urandom(32); now=int(time.time())
    ri,h=bob.make_ri(os.urandom(32),st,iv,L.getsockname()[1],now*1000,enc=bob.pub(enc)); S=bob.struct
    text='ы'*(20000 if name=='длинное' else r.randrange(1,1500))
    with tempfile.NamedTemporaryFile(suffix='.info') as t:
        t.write(ri); t.flush(); p=subprocess.Popen([B,'tunnel','-m',text,t.name],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            c,_=L.accept(); c.settimeout(8); b=bob.Bob(st,h,iv,os.urandom(32)); b.pad1(rx(c,b.request(rx(c,64)))); c.sendall(b.created(now)); b.confirmed(rx(c,48+b.m3))
            q=b.open(rx(c,b.size(rx(c,2)))); mid,body=q[4:8],q[12:]; i,plain,ah,rk,layer,ivk=bob.open_build(enc,h,body)
            block=lambda k,m,x: b'\3'+S.pack('>HB',len(x)+9,k)+m+bytes(4)+x
            c.sendall(b.frame(block(25,plain[52:56],bob.answer_build(body,i,ah,rk,0))))
            q=b.open(rx(c,b.size(rx(c,2)))); assert q[0]==3 and q[3]==19 and S.unpack('>H',q[1:3])[0]==len(q)-3; g=q[12:]
            assert g[:4]==plain[:4] and S.unpack('>H',g[4:6])[0]==len(g)-6; m=g[6:]; mid=m[1:5]; sent=m[16:]
            assert m[0]==20 and S.unpack('>H',m[13:15])[0]==len(sent) and m[15]==bob.H(sent)[0] and sent==S.pack('>I',len(text)*2)+text.encode() and 0<S.unpack('>Q',m[5:13])[0]/1000-now<20
            sizes=[];left=len(m)
            while left>0: z=min(left,r.randrange(1 if len(m)<900 else 700,990)); sizes.append(z); left-=z
            F=bob.split(m,mid,sizes) if len(sizes)>1 else [bob.whole(m)]
            kw={}; tid=plain[4:8]; K=[layer,ivk]
            if name in('порядок','длинное'): r.shuffle(F)
            if name=='повторы': F=[x for x in F for _ in range(2)]; r.shuffle(F)
            if name=='чужое вперемешку': o=os.urandom(4); F=[y for x in F for y in (bob.split(m,o,[300,300,1])[1] if len(m)>700 else b'\x82'+o+b'\0\1x',x)]
            if name=='потеря куска': F=bob.split(m+bytes(900),mid,[500]*(len(m)//500+2)); del F[r.randrange(len(F))]
            if name=='два последних': F=bob.split(m+bytes(900),mid,[500]*(len(m)//500+2)); F[0]=b'\x83'+F[0][1:]; F=F[:1]
            if name=='неверная сумма': kw={'check':os.urandom(4)}
            if name=='чужой ключ': K[r.randrange(2)]=os.urandom(32)
            if name=='чужой туннель': tid=os.urandom(4)
            if name=='нет нуля': kw={'pad':b'\7'*1003}; F=[b'\7'*900]
            if name=='мусор в кусках': F=[os.urandom(r.randrange(1,1003))]
            if name=='подмена текста': x=bytearray(sent); x[r.randrange(len(x))]^=1; F=[bob.whole(bob.message(20,mid,bytes(x)))] if len(x)<900 else bob.split(bob.message(20,mid,bytes(x)),mid,[900]*(len(x)//900+1))
            if name=='сумма сообщения': F=[bob.whole(m[:15]+bytes([m[15]^1])+m[16:])] if len(m)<1000 else bob.split(m[:15]+bytes([m[15]^1])+m[16:],mid,[900]*(len(m)//900+1))
            X=[]
            if name=='тесно':
                for x in F:
                    if X and len(X[-1])+len(x)<=1003: X[-1]+=x
                    else: X.append(x)
                F=X
            T=[bob.tunnel_data(tid,*K,x,**kw) for x in F]
            if name=='обрезано': T=[T[0][:r.randrange(1028)]]
            try:
                for x in T: c.sendall(b.frame(block(18,os.urandom(4),x)))
                done(c)
            except OSError: pass
            o,e=p.communicate(timeout=12)
        except Exception as x: p.kill(); return a[0],'СБОЙ СКРИПТА '+repr(x)
        finally: L.close()
    if p.returncode==0 and 'Пришло: ' not in o: return a[0],'СБОЙ: успех без сообщения'
    return a[0],f'exit {p.returncode} '+('Пришло' if not e else e.strip().split(', ошибка')[0].split(' байте')[0][:62])
N={'честный':60,'порча created':150,'обрыв created':60,'порча кадра':100,'короткий кадр':30,'кривые блоки':60,'нулевой ключ':3,'огромный padding':3,'часы':3,'чужой ключ':3,'разрыв':3,'молчание':2}
with ThreadPoolExecutor(6) as ex: c=collections.Counter(ex.map(case,[(n,i) for n,k in N.items() for i in range(k)]))
G={'согласие':40,'отказ':10,'порча согласия':80,'согласие чужим ключом':10,'просьба обратно':10,'обрезанное':40,'лишние байты':5,'чужой номер':5}
with ThreadPoolExecutor(6) as ex: t=collections.Counter(ex.map(build,[(n,i) for n,k in G.items() for i in range(k)]))
for (n,o),k in sorted(t.items()): print(k,'туннель',n,'->',o)
D={'обычное':40,'порядок':40,'повторы':20,'чужое вперемешку':20,'тесно':20,'длинное':5,'потеря куска':10,'два последних':5,'неверная сумма':10,'чужой ключ':20,'чужой туннель':5,'нет нуля':5,'мусор в кусках':60,'подмена текста':10,'сумма сообщения':10,'обрезано':20}
GOOD=('обычное','порядок','повторы','чужое вперемешку','тесно','длинное')
with ThreadPoolExecutor(6) as ex: w=collections.Counter(ex.map(gateway,[(n,i) for n,k in D.items() for i in range(k)]))
for (n,o),k in sorted(w.items()): print(k,'данные',n,'->',o)
Q={'известна':40,'подделка':10,'порча подписи':10,'бомба':5,'не знает':20,'мусор':150,'случайное':100,'болтун':3}
with ThreadPoolExecutor(6) as ex: d=collections.Counter(ex.map(ask,[(n,i) for n,k in Q.items() for i in range(k)]))
for (n,o),k in sorted(d.items()): print(k,'ответ',n,'->',o)
for (n,o),k in sorted(c.items()): print(k,n,'->',o)
bad=[k for k in c if k[1].startswith('СБОЙ') or not (k[1]=='exit 0 040009 ok' if k[0]=='честный' else k[1].startswith('exit 1'))]
# Порча номера сообщения или заголовка gzip безвредна: такая визитка всё ещё настоящая.
bad+=[k for k in d if k[1].startswith('СБОЙ') or not k[1].startswith('exit 0' if k[0]=='известна' else ('exit 0','exit 1') if k[0]=='мусор' else 'exit 1')]
bad+=[k for k in t if not k[1].startswith('exit 0' if k[0]=='согласие' else 'exit 1')]
bad+=[k for k in w if not k[1].startswith('exit 0' if k[0] in GOOD else 'exit 1')]
print('ПЛОХО' if bad else 'ВСЁ ВЕРНО',bad); sys.exit(bool(bad))
