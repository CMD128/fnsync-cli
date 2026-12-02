import base64,hashlib,hmac,json,os,re,socket,ssl,struct,sys,time,uuid
sys.path.insert(0,'/tmp')
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from fnsync_client import SyncClient
KX=bytes.fromhex('41656637326d395331335e704f6d7a33375052683130494e743276307823626e')
CTX=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE
def hkdf(ikm,salt,info,n=32):
    if salt is None: salt=b'\x00'*32
    prk=hmac.new(salt,ikm,hashlib.sha256).digest(); t=b''; okm=b''; i=1
    while len(okm)<n:
        t=hmac.new(prk,t+info+bytes([i]),hashlib.sha256).digest(); okm+=t; i+=1
    return okm[:n]
seen=set(); t0=time.time(); k2=None; connid=None; ws=None
while time.time()-t0<180 and k2 is None:
    try: raw=open('/tmp/mitm5667.log','rb').read().decode('latin1')
    except Exception: time.sleep(0.1); continue
    for tag,hx in reversed(re.findall(r'===== (#\d+ C->S) [\d:]+ \(\d+ bytes\) =====\n([0-9a-f]+)\n',raw)):
        d=bytes.fromhex(hx)
        if not d.startswith(b'GET /sync'): continue
        i=d.find(b'\r\n\r\n'); h={}
        for line in d[:i].decode('latin1').split('\r\n')[1:]:
            if ':' in line:
                k,v=line.split(':',1); h[k.strip().lower()]=v.strip()
        xs=h.get('x-sign','')
        if not xs or xs in seen: continue
        seen.add(xs)
        priv=X25519PrivateKey.generate()
        pub=priv.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        nonce=bytes.fromhex('000000000100000000000000')
        xc=base64.b64encode(nonce+ChaCha20Poly1305(KX).encrypt(nonce,pub,None)).decode()
        connid=h.get('x-connid','')
        hdr=["GET /sync/event/register HTTP/1.1","Host: 192.168.1.10:5667","Connection: Upgrade","Upgrade: websocket",
             "Sec-WebSocket-Version: 13","Sec-WebSocket-Key: "+base64.b64encode(os.urandom(16)).decode(),
             "cookie: mode=relay","x-sessionid: "+h.get('x-sessionid',str(uuid.uuid4())),
             "x-connid: "+connid,"x-client: "+xc,"x-ws-wire-format: protobuf",
             "x-client-version: "+h.get('x-client-version','0.20.11'),"x-sign: "+xs]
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
        break
    time.sleep(0.1)
if k2 is None: print('没拿到 shared'); sys.exit(1)
# 先登录拿 token（必须在握手前；x-sign 的校验不依赖登录 secret）
def login():
    s0=socket.create_connection(('127.0.0.1',5666),timeout=6); kk=base64.b64encode(os.urandom(16)).decode()
    s0.sendall((f"GET /websocket?type=main HTTP/1.1\r\nHost: 127.0.0.1:5666\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {kk}\r\nCookie: mode=relay\r\n\r\n").encode())
    b=b''
    while b"\r\n\r\n" not in b: b+=s0.recv(4096)
    _,_,rest2=b.partition(b"\r\n\r\n")
    bd=json.dumps({"req":"user.login","user":"cmd128","password":"<lab-password>^_^","stay":True,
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
    c=SyncClient('127.0.0.1:5667',K,token,int(connid),'/vol1/1000/SyncLab',TOK.get('uid',1000))
    try:
        st,hd,body=c.travel()
        print(f'{name:16} status={st} len={len(body)} {body[:10].hex()}',flush=True)
        if len(body)>1000:
            print('*** 命中',name); best=name
            open('/tmp/manifest.bin','wb').write(body)
            # 顺便取一个文件
            try:
                import re as _re
                paths=['/vol1/1000/SyncLab/fromnas.txt','/vol1/1000/SyncLab/s1.txt','/vol1/1000/SyncLab/demo.txt']
                print('已知路径试取:', paths, flush=True)
                for pth in paths:
                    st2,hd2,data=c.gendiff(pth)
                    print('gendiff', pth, 'status=',st2,'len=',len(data),flush=True)
                    if st2 in (200,409,206) and len(data)>0:
                        fn='/tmp/got_'+pth.strip('/').replace('/','_')
                        open(fn,'wb').write(data); print('*** 文件已保存',fn,len(data),flush=True)
                        break
            except Exception as e: print('取文件异常',e,flush=True)
            break
    except Exception as e:
        print(f'{name:16} 异常 {type(e).__name__}',flush=True)
if ws: ws.close()
