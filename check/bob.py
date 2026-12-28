"""Независимый Боб NTCP2 (по спецификации) для векторов и враждебных проверок."""
import hashlib,hmac,struct,base64,time,os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as XP,X25519PublicKey as XU
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as EP
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as CP
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms as A,modes as M
H=lambda b:hashlib.sha256(b).digest(); hm=lambda k,d:hmac.new(k,d,hashlib.sha256).digest()
pub=lambda k:XP.from_private_bytes(k).public_key().public_bytes_raw(); dh=lambda k,p:XP.from_private_bytes(k).exchange(XU.from_public_bytes(p))
N=lambda n:b'\0'*4+struct.pack('<Q',n); b64=lambda b:base64.b64encode(b,b'-~')
def kdf(k,d): t=hm(k,d); a=hm(t,b'\1'); return a,hm(t,a+b'\2')
def sip(k,d):
    m=(1<<64)-1; k0,k1=struct.unpack('<QQ',k); r=lambda x,b:((x<<b)|(x>>(64-b)))&m
    v=[k0^0x736f6d6570736575,k1^0x646f72616e646f6d,k0^0x6c7967656e657261,k1^0x7465646279746573]
    def R():
        v[0]=(v[0]+v[1])&m;v[1]=r(v[1],13)^v[0];v[0]=r(v[0],32);v[2]=(v[2]+v[3])&m;v[3]=r(v[3],16)^v[2]
        v[0]=(v[0]+v[3])&m;v[3]=r(v[3],21)^v[0];v[2]=(v[2]+v[1])&m;v[1]=r(v[1],17)^v[2];v[2]=r(v[2],32)
    for w in (struct.unpack('<Q',d)[0],8<<56): v[3]^=w;R();R();v[0]^=w
    v[2]^=0xff
    for _ in range(4):R()
    return struct.pack('<Q',v[0]^v[1]^v[2]^v[3])
S=lambda t:bytes([len(t)])+t
def mp(l): b=b''.join(S(k)+b'='+S(v)+b';' for k,v in l); return struct.pack('>H',len(b))+b
def make_ri(sk,static,iv,port,ms,net=b'99',enc=b'\7'*32):
    e=EP.from_private_bytes(sk); idn=enc+b'\7'*320+e.public_key().public_bytes_raw()+bytes.fromhex('05000400070004')
    b=idn+struct.pack('>Q',ms)+b'\1\3'+bytes(8)+S(b'NTCP2')+mp([(b'host',b'127.0.0.1'),(b'i',b64(iv)),(b'port',b'%d'%port),(b's',b64(pub(static))),(b'v',b'2')])+b'\0'+mp([(b'caps',b'P'),(b'netId',net)])
    return b+e.sign(b),H(idn)
class Bob:
    def __init__(s,static,rh,iv,eph): s.st,s.rh,s.iv,s.e=static,rh,iv,eph
    def mix(s,d): s.h=H(s.h+d)
    def key(s,d): s.ck,s.k=kdf(s.ck,d)
    def request(s,m):
        n=H(b'Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256'); s.ck=n; s.h=H(H(n)+pub(s.st))
        s.x=Cipher(A.AES(s.rh),M.CBC(s.iv)).decryptor().update(m[:32]); s.mix(s.x); s.key(dh(s.st,s.x))
        o=CP(s.k).decrypt(N(0),m[32:64],s.h); s.mix(m[32:64])
        s.net,s.ver,pl,s.m3,_,s.ts,_=struct.unpack('>BBHHHII',o); s.pl=pl; s.nextiv=m[16:32]; return pl
    def pad1(s,p):
        if p: s.mix(p)
    def created(s,ts,pad=b'',y=None,padlen=None):
        y=pub(s.e) if y is None else y; c=Cipher(A.AES(s.rh),M.CBC(s.nextiv)).encryptor().update(y); s.mix(y)
        try: s.key(dh(s.e,s.x))
        except ValueError: pass
        o=CP(s.k).encrypt(N(0),struct.pack('>HHIII',0,len(pad) if padlen is None else padlen,0,ts&0xffffffff,0),s.h); s.mix(o)
        if pad: s.mix(pad)
        return c+o+pad
    def confirmed(s,m):
        sp=CP(s.k).decrypt(N(1),m[:48],s.h); s.mix(m[:48]); s.key(dh(s.e,sp)); r=CP(s.k).decrypt(N(0),m[48:],s.h); s.mix(m[48:])
        s.kab,s.kba=kdf(s.ck,b''); ask=hm(hm(s.ck,b''),b'ask\1'); sm=hm(hm(ask,s.h+b'siphash'),b'\1'); s.sab,s.sba=kdf(sm,b'')
        s.ia,s.ib,s.na,s.nb=s.sab[16:24],s.sba[16:24],0,0; return sp,r
    def frame(s,blocks,size=None):
        c=CP(s.kba).encrypt(N(s.nb),blocks,b''); s.nb+=1; s.ib=sip(s.sba[:16],s.ib); l=(len(c) if size is None else size)^struct.unpack('<H',s.ib[:2])[0]
        return struct.pack('>H',l)+c
    def size(s,l): s.ia=sip(s.sab[:16],s.ia); return struct.unpack('>H',l)[0]^struct.unpack('<H',s.ia[:2])[0]
    def open(s,c): p=CP(s.kab).decrypt(N(s.na),c,b''); s.na+=1; return p

# --- Запись о туннеле (Noise N), сторона узла ---
def hk(ck,info): t=hm(ck,b''); a=hm(t,info+b'\1'); return a,hm(t,a+info+b'\2')
def open_build(enc,rh,body):
    """Находит и открывает свою запись: место, открытый текст, отпечаток, ключ ответа, ключ слоя, ключ IV."""
    assert body[0]*218+1==len(body),len(body)
    i=[k for k in range(body[0]) if body[1+k*218:17+k*218]==rh[:16]][0]; r=body[1+i*218:219+i*218]
    ck=b'Noise_N_25519_ChaChaPoly_SHA256\0'; h=H(H(H(ck)+pub(enc))+r[16:48]); ck,k=kdf(ck,dh(enc,r[16:48]))
    p=CP(k).decrypt(N(0),r[48:],h); ck,rk=hk(ck,b'SMTunnelReplyKey'); ivk,layer=hk(ck,b'SMTunnelLayerKey'); return i,p,H(h+r[48:]),rk,layer,ivk
def answer_build(body,i,h,rk,code):
    out=body[:1]
    for k in range(body[0]):
        r=body[1+k*218:219+k*218]
        if k==i: out+=CP(rk).encrypt(N(i),bytes(2)+os.urandom(199)+bytes([code]),h)
        else: out+=Cipher(A.ChaCha20(rk,struct.pack('<I',1)+N(k)),None).encryptor().update(r)
    return out

# --- Данные в туннеле, сторона шлюза ---
def ecb(k,x): return Cipher(A.AES(k),M.ECB()).encryptor().update(x)
def message(kind,mid,body): return bytes([kind])+mid+bytes(8)+struct.pack('>H',len(body))+H(body)[:1]+body
def whole(m): return b'\0'+struct.pack('>H',len(m))+m
def split(m,mid,sizes):
    """Режет сообщение на куски: первый, затем последующие с номерами."""
    out=[];at=0
    for n,z in enumerate(sizes):
        end=n==len(sizes)-1; part=m[at:] if end else m[at:at+z]; at+=len(part)
        out.append((b'\x08' if n==0 else bytes([0x80|n<<1|end]))+mid+struct.pack('>H',len(part))+part)
    return out
def tunnel_data(tid,layer,ivk,payload,iv=None,check=None,pad=None):
    """Сообщение TunnelData: сумма, заполнение, ноль, куски; IV шифруется дважды."""
    iv=iv or os.urandom(16); n=1003-len(payload); assert n>=0,len(payload)
    x=(check or H(payload+iv)[:4])+(pad or bytes(1+b%255 for b in os.urandom(n)))[:n]+b'\0'+payload; assert len(x)==1008
    iv1=ecb(ivk,iv); return tid+ecb(ivk,iv1)+Cipher(A.AES(layer),M.CBC(iv1)).encryptor().update(x)
def relay(d,tid,layer,ivk):
    """Следующий узел накладывает свой слой на чужое TunnelData."""
    iv1=ecb(ivk,d[4:20]); return tid+ecb(ivk,iv1)+Cipher(A.AES(layer),M.CBC(iv1)).encryptor().update(d[20:])

class Alice(Bob):
    """Звонящая сторона: те же ключи, наоборот."""
    def __init__(s,static,ri,peer_static,rh,iv,eph=None): s.st,s.ri,s.ps,s.rh,s.iv,s.e=static,ri,peer_static,rh,iv,eph or os.urandom(32)
    def request(s,net=99,pad=b'',ts=None,ver=2,m3=None):
        n=H(b'Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256'); s.ck=n; s.h=H(H(n)+s.ps); x=pub(s.e)
        c=Cipher(A.AES(s.rh),M.CBC(s.iv)).encryptor().update(x); s.nextiv=c[16:]; s.mix(x); s.key(dh(s.e,s.ps)); s.m3=len(s.ri)+20
        o=CP(s.k).encrypt(N(0),struct.pack('>BBHHHII',net,ver,len(pad),m3 or s.m3,0,int(time.time() if ts is None else ts),0),s.h); s.mix(o); s.mix(pad) if pad else None
        return c+o+pad
    def created(s,m):
        y=Cipher(A.AES(s.rh),M.CBC(s.nextiv)).decryptor().update(m[:32]); s.mix(y); s.y=y; s.key(dh(s.e,y)); s.k2=s.k
        o=CP(s.k).decrypt(N(0),m[32:64],s.h); s.mix(m[32:64]); return struct.unpack('>H',o[2:4])[0]
    def pad2(s,p): s.mix(p) if p else None
    def confirmed(s,ri=None):
        sp=CP(s.k2).encrypt(N(1),pub(s.st),s.h); s.mix(sp); s.key(dh(s.st,s.y)); ri=ri or s.ri
        r=CP(s.k).encrypt(N(0),b'\2'+struct.pack('>H',len(ri)+1)+b'\0'+ri,s.h); s.mix(r)
        s.kab,s.kba=kdf(s.ck,b''); ask=hm(hm(s.ck,b''),b'ask\1'); sm=hm(hm(ask,s.h+b'siphash'),b'\1'); s.sab,s.sba=kdf(sm,b'')
        # Наши кадры шифруются ключами направления «от Алисы к Бобу».
        s.kab,s.kba,s.sab,s.sba=s.kba,s.kab,s.sba,s.sab; s.ia,s.ib,s.na,s.nb=s.sab[16:24],s.sba[16:24],0,0; return sp+r

def seal_build(hops):
    """Просьба о туннеле: hops — (ключ шифрования узла, хеш, открытый текст записи 154 байта)."""
    out=bytes([len(hops)])
    for enc,rh,plain in hops:
        e=os.urandom(32); ck=b'Noise_N_25519_ChaChaPoly_SHA256\0'; h=H(H(H(ck)+enc)+pub(e)); ck,k=kdf(ck,dh(e,enc)); out+=rh[:16]+pub(e)+CP(k).encrypt(N(0),plain,h)
    return out
def i2p64(s): return base64.b64decode(s,b'-~')
def blocks(d):
    out=[]
    while len(d)>=3: n=struct.unpack('>H',d[1:3])[0]; out.append((d[0],d[3:3+n])); d=d[3+n:]
    return out
