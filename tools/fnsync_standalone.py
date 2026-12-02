import base64,hashlib,hmac,json,os,re,socket,ssl,struct,sys,time,uuid
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from fnsync_client import SyncClient
import argparse, os as _os
AP=argparse.ArgumentParser()
AP.add_argument('--user',default=_os.environ.get('FN_USER','cmd128'))
AP.add_argument('--password',default=_os.environ.get('FN_PASS','<lab-password>^_^'))
AP.add_argument('--root',default=_os.environ.get('FN_ROOT','/vol1/1000/SyncLab'))
AP.add_argument('--get',default=_os.environ.get('FN_GET',''))
AP.add_argument('--outdir',default=_os.environ.get('FN_OUT','/tmp'))
AP.add_argument('--connid',default=_os.environ.get('CONNID','15858234583262542838'))
ARGS=AP.parse_args()
_os.makedirs(ARGS.outdir,exist_ok=True)
KX=bytes.fromhex('41656637326d395331335e704f6d7a33375052683130494e743276307823626e')
CTX=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE
def hkdf(ikm,salt,info,n=32):
    if salt is None: salt=b'\x00'*32
    prk=hmac.new(salt,ikm,hashlib.sha256).digest(); t=b''; okm=b''; i=1
    while len(okm)<n:
        t=hmac.new(prk,t+info+bytes([i]),hashlib.sha256).digest(); okm+=t; i+=1
    return okm[:n]
import sys as _sys
_sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.path.dirname(_sys.argv[0]) or '.'))
from sign_hmac import build_x_sign, compute_sign
seen=set(); t0=time.time(); k2=None; connid=os.environ.get('CONNID','15858234583262542838'); ws=None
PATH='/sync/event/register'
sid=str(uuid.uuid4())
nonce=int.from_bytes(os.urandom(4),'big')%90000000+1000000
ts=int(time.time()*1000)
xs=build_x_sign(sid, PATH, nonce, ts)
print('自算 sign =', compute_sign(sid, nonce, ts, PATH), flush=True)
print('sid =', sid, 'nonce =', nonce, 'ts =', ts, flush=True)
priv=X25519PrivateKey.generate()
pub=priv.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
n12=bytes.fromhex('000000000100000000000000')
xc=base64.b64encode(n12+ChaCha20Poly1305(KX).encrypt(n12,pub,None)).decode()
hdr=["GET "+PATH+" HTTP/1.1","Host: 192.168.1.10:5667","Connection: Upgrade","Upgrade: websocket",
     "Sec-WebSocket-Version: 13","Sec-WebSocket-Key: "+base64.b64encode(os.urandom(16)).decode(),
     "cookie: mode=relay","x-sessionid: "+sid,
     "x-connid: "+connid,"x-client: "+xc,"x-ws-wire-format: protobuf",
     "x-client-version: 0.20.11","x-sign: "+xs]
try:
    s=socket.create_connection(('127.0.0.1',5667),timeout=4); s=CTX.wrap_socket(s,server_hostname='192.168.1.10')
    s.sendall(("\r\n".join(hdr)+"\r\n\r\n").encode()); buf=b''; s.settimeout(3)
    while len(buf)<2000:
        try: dd=s.recv(4096)
        except Exception: break
        if not dd: break
        buf+=dd
    j=buf.find(b'\x12\x3e\x0a\x3c')
    if j>=0:
        blob=buf[j+4:j+64]; sp=None
        for lo,hi in ((0,12),(12,24)):
            try: sp=ChaCha20Poly1305(KX).decrypt(blob[lo:hi],blob[:lo]+blob[hi:],None); break
            except Exception: sp=None
        if sp:
            k2=priv.exchange(X25519PublicKey.from_public_bytes(sp)); ws=s
            print('握手完成 shared=',k2.hex(),'connid=',connid,flush=True)
    if k2 is None: s.close()
except Exception as e: print('异常',e,flush=True)
if k2 is None: print('没拿到 shared'); sys.exit(1)
# 先登录拿 token（必须在握手前；x-sign 的校验不依赖登录 secret）
def login():
    s0=socket.create_connection(('127.0.0.1',5666),timeout=6); kk=base64.b64encode(os.urandom(16)).decode()
    s0.sendall((f"GET /websocket?type=main HTTP/1.1\r\nHost: 127.0.0.1:5666\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {kk}\r\nCookie: mode=relay\r\n\r\n").encode())
    b=b''
    while b"\r\n\r\n" not in b: b+=s0.recv(4096)
    _,_,rest2=b.partition(b"\r\n\r\n")
    bd=json.dumps({"req":"user.login","user":ARGS.user,"password":ARGS.password,"stay":True,
                   "deviceType":"linux","deviceName":"kdf2","did":str(uuid.uuid4())}).encode()
    mm=os.urandom(4); nn=len(bd)
    fr2=bytes([0x81,0x80|nn])+mm if nn<126 else bytes([0x81,0xFE])+struct.pack('>H',nn)+mm
    s0.sendall(fr2+bytes(c^mm[i%4] for i,c in enumerate(bd)))
    data2=rest2
    while len(data2)<2: data2+=s0.recv(4096)
    ln2=data2[1]&0x7f; off2=2
    if ln2==126:
        while len(data2)<4: data2+=s0.recv(4096)
        ln2=int.from_bytes(data2[2:4],'big'); off2=4
    while len(data2)<off2+ln2: data2+=s0.recv(4096)
    s0.close(); return json.loads(data2[off2:off2+ln2].decode())
TOK=login()
print('登录 ok secret=',TOK.get('secret'),flush=True)
token=TOK.get('token','')
cands={'raw':k2,'sha256':hashlib.sha256(k2).digest()}
for info in [b'',b'sync',b'fnsync',b'fn-sync',b'session',b'x-sync',b'nas',b'key',b'ecdh',b'fnos']:
    cands['hkdf[%s]'%(info.decode() or '-')]=hkdf(k2,None,info)
    cands['hkdf0[%s]'%(info.decode() or '-')]=hkdf(k2,b'\x00',info)
best=None
for name,K in cands.items():
    c=SyncClient('127.0.0.1:5667',K,token,int(connid),ARGS.root,TOK.get('uid',1000))
    try:
        st,hd,body=c.travel()
        print(f'{name:16} status={st} len={len(body)} {body[:10].hex()}',flush=True)
        if len(body)>1000:
            print('*** 命中',name); best=name
            open(os.path.join(ARGS.outdir,'manifest.bin'),'wb').write(body)
            # 顺便取一个文件
            try:
                import re as _re
                paths=[ARGS.get] if ARGS.get else []
                print('已知路径试取:', paths, flush=True)
                for pth in paths:
                    st2,hd2,data=c.gendiff(pth)
                    print('gendiff', pth, 'status=',st2,'len=',len(data),flush=True)
                    if st2 in (200,409,206) and len(data)>0:
                        fn=os.path.join(ARGS.outdir,pth.strip('/').replace('/','_'))
                        open(fn,'wb').write(data); print('*** 文件已保存',fn,len(data),flush=True)
                        break
            except Exception as e: print('取文件异常',e,flush=True)
            break
    except Exception as e:
        print(f'{name:16} 异常 {type(e).__name__}',flush=True)
if ws: ws.close()
