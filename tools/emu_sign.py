import pefile, struct, hashlib, sys
from unicorn import *
from unicorn.x86_const import *
PE=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                'artifacts/win-0.2.3/extract/fn-sync-client.exe')
pe=pefile.PE(PE, fast_load=True)
BASE=0x140000000
end=max(s.VirtualAddress+max(s.Misc_VirtualSize,len(s.get_data())) for s in pe.sections)
mu=Uc(UC_ARCH_X86, UC_MODE_64); mu.mem_map(BASE,(end+0xFFFFF)&~0xFFFFF)
for s in pe.sections:
    d=s.get_data()
    if d: mu.mem_write(BASE+s.VirtualAddress, d)
STACK=0x700000000000; mu.mem_map(STACK,0x200000)
HEAP=0x710000000000; mu.mem_map(HEAP,0x2000000)
hp=[HEAP+0x1000]; LOG=[]; RING=[]
def ret(uc):
    sp=uc.reg_read(UC_X86_REG_RSP); r=struct.unpack('<Q',uc.mem_read(sp,8))[0]; uc.reg_write(UC_X86_REG_RIP,r)
def hook(uc,addr,size,user):
    RING.append(addr)
    if len(RING)>40: RING.pop(0)
    if addr==0x140001080:
        n=uc.reg_read(UC_X86_REG_RCX); p=hp[0]; hp[0]=(p+n+15)&~0xf; uc.reg_write(UC_X86_REG_RAX,p)
        LOG.append(('malloc',n)); ret(uc); return
    if addr==0x140001090:
        uc.reg_write(UC_X86_REG_RAX,0); ret(uc); return
    if addr==0x1400010c0:
        d=uc.reg_read(UC_X86_REG_RCX); s=uc.reg_read(UC_X86_REG_RDX); n=uc.reg_read(UC_X86_REG_R8)
        try: uc.mem_write(d,bytes(uc.mem_read(s,n)))
        except Exception: pass
        uc.reg_write(UC_X86_REG_RAX,d); ret(uc); return
    if addr==0x140a43f30:
        out=uc.reg_read(UC_X86_REG_RCX); p=uc.reg_read(UC_X86_REG_RDX); n=uc.reg_read(UC_X86_REG_R8)
        data=bytes(uc.mem_read(p,n)) if n else b''
        LOG.append(('sha256', n, data[:100]))
        uc.mem_write(out, hashlib.sha256(data).digest()); ret(uc); return
    if addr==0x1418106a0:
        out=uc.reg_read(UC_X86_REG_RCX); src=uc.reg_read(UC_X86_REG_RDX)
        try: raw=bytes(uc.mem_read(src,32))
        except Exception: raw=b''
        LOG.append(('hex_in', raw.hex()))
        hx=raw.hex().encode()
        buf=hp[0]; hp[0]=(buf+len(hx)+15)&~0xf
        uc.mem_write(buf,hx)
        uc.mem_write(out, struct.pack('<QQQ', buf, len(hx), len(hx)))
        uc.reg_write(UC_X86_REG_RAX,out); ret(uc); return
    if addr==0x1417453e0:
        buf=HEAP+0xA000
        uc.mem_write(buf, bytes.fromhex('c429267aa8423a7e80443a318028f7025e961488c69b7248aa1e552dcf7c'))
        uc.reg_write(UC_X86_REG_RAX,buf); LOG.append(('blob30',)); ret(uc); return
    if addr==0x141745450:
        buf=HEAP+0xB000
        uc.mem_write(buf, bytes.fromhex('6e61e5edaf6d8b2c85be1b2f516cb8dd577c195e9553085700d8'))
        uc.reg_write(UC_X86_REG_RAX,buf); LOG.append(('blob26',)); ret(uc); return
    if addr==0x141ae2120:
        uc.reg_write(UC_X86_REG_RAX, HEAP+0xC000); LOG.append(('global',)); ret(uc); return
    if addr==0x14102aad0:
        uc.reg_write(UC_X86_REG_RAX, 12345); LOG.append(('rand',)); ret(uc); return
    if addr==0x141ae2170:
        LOG.append(('drop',)); ret(uc); return
    if addr==0x141eceaf0:
        uc.reg_write(UC_X86_REG_RAX, 1); uc.reg_write(UC_X86_REG_RDX, 2); LOG.append(('time1',)); ret(uc); return
    if addr==0x141eceaa0:
        LOG.append(('time2',)); ret(uc); return
    if addr==0x140a43e20:
        out=uc.reg_read(UC_X86_REG_RCX); p=uc.reg_read(UC_X86_REG_RDX)
        st=bytes(uc.mem_read(p,24))
        ptr,cap,ln=struct.unpack('<QQQ',st)
        try: s=bytes(uc.mem_read(ptr,ln)) if ln<0x1000 else b''
        except Exception: s=b'<err>'
        LOG.append(('HASH_INPUT', ln, s))
        uc.reg_write(UC_X86_REG_RIP,0xdeadbeef); return
mu.hook_add(UC_HOOK_CODE, hook)
p3=HEAP+0x8000
mu.mem_write(p3, struct.pack('<QQQ',0, HEAP+0x9000, 9))
mu.mem_write(HEAP+0x9000, b'TESTSLICE')
sp=STACK+0x180000; mu.mem_write(sp,struct.pack('<Q',0xdeadbeef))
mu.reg_write(UC_X86_REG_RSP,sp)
mu.reg_write(UC_X86_REG_RCX,HEAP+0x10000)
mu.reg_write(UC_X86_REG_RDX,HEAP+0x200)
mu.reg_write(UC_X86_REG_R8,p3)
mu.reg_write(UC_X86_REG_R9,HEAP+0x300)
try: mu.emu_start(0x140ab0080,0xdeadbeef,count=500000)
except UcError as e:
    print('stop:',e)
    print('ring:', [hex(x) for x in RING[-12:]])
for l in LOG[:15]: print(l)
print('total',len(LOG))
