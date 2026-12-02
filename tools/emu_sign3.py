import pefile, struct, hashlib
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
    if d: mu.mem_write(BASE+s.VirtualAddress,d)
STACK=0x700000000000; mu.mem_map(STACK,0x200000)
HEAP=0x710000000000; mu.mem_map(HEAP,0x2000000)
hp=[HEAP+0x1000]; LOG=[]
def ret(uc):
    sp=uc.reg_read(UC_X86_REG_RSP); r=struct.unpack('<Q',uc.mem_read(sp,8))[0]; uc.reg_write(UC_X86_REG_RIP,r)
def rd(u,n):
    try: return bytes(u.mem_read(n[0],n[1]))
    except Exception: return b''
def hook(uc,addr,size,user):
    if addr==0x140001080:
        n=uc.reg_read(UC_X86_REG_RCX); p=hp[0]; hp[0]=(p+n+15)&~0xf; uc.reg_write(UC_X86_REG_RAX,p); ret(uc); return
    if addr==0x140001090: uc.reg_write(UC_X86_REG_RAX,0); ret(uc); return
    if addr==0x1400010c0:
        d=uc.reg_read(UC_X86_REG_RCX); s=uc.reg_read(UC_X86_REG_RDX); n=uc.reg_read(UC_X86_REG_R8)
        try: uc.mem_write(d,bytes(uc.mem_read(s,n)))
        except Exception: pass
        uc.reg_write(UC_X86_REG_RAX,d); ret(uc); return
    if addr==0x1417453e0:
        LOG.append(('blob30',))
        b=HEAP+0xA000; uc.mem_write(b,bytes.fromhex('c429267aa8423a7e80443a318028f7025e961488c69b7248aa1e552dcf7c'))
        uc.reg_write(UC_X86_REG_RAX,b); ret(uc); return
    if addr==0x141745450:
        LOG.append(('blob26',))
        b=HEAP+0xB000; uc.mem_write(b,bytes.fromhex('6e61e5edaf6d8b2c85be1b2f516cb8dd577c195e9553085700d8'))
        uc.reg_write(UC_X86_REG_RAX,b); ret(uc); return
    if addr==0x141ae2120:
        LOG.append(('global',))
        # 返回一个已初始化的全局对象（RefCell 风格：ptr+count）
        o=HEAP+0xC000; uc.mem_write(o,struct.pack('<QQ',0,1)); uc.reg_write(UC_X86_REG_RAX,o); ret(uc); return
    if addr==0x14102aad0:
        LOG.append(('rand',))
        uc.reg_write(UC_X86_REG_RAX,28247894); ret(uc); return   # 固定 nonce
    if addr==0x141ae2170: ret(uc); return
    if addr==0x141eceaf0:
        LOG.append(('time1',))
        ft=int(1796036560593)*10000+116444736000000000
        uc.reg_write(UC_X86_REG_RAX, ft); ret(uc); return
    if addr==0x141eceaa0:
        LOG.append(('time2',))
        rcx=uc.reg_read(UC_X86_REG_RCX)
        ns=1796036560593*1000000
        uc.mem_write(rcx, struct.pack('<I',0)+b'\x00'*4+struct.pack('<QQ',1796036560,593000000))
        ret(uc); return
    if addr==0x140a43f30:
        LOG.append(('sha256',))
        out=uc.reg_read(UC_X86_REG_RCX); p=uc.reg_read(UC_X86_REG_RDX); n=uc.reg_read(UC_X86_REG_R8)
        data=rd(uc,(p,n)) if n else b''
        LOG.append(('sha256',n,data))
        uc.mem_write(out,hashlib.sha256(data).digest()); ret(uc); return
    if addr==0x1418106a0:
        LOG.append(('hex',))
        out=uc.reg_read(UC_X86_REG_RCX); src=uc.reg_read(UC_X86_REG_RDX)
        raw=rd(uc,(src,32)); hx=raw.hex().encode()
        b=hp[0]; hp[0]=(b+len(hx)+15)&~0xf; uc.mem_write(b,hx)
        uc.mem_write(out,struct.pack('<QQQ',b,len(hx),len(hx)))
        uc.reg_write(UC_X86_REG_RAX,out); ret(uc); return
    if addr==0x141efaa05:
        ptr=uc.reg_read(UC_X86_REG_RDX); ln=uc.reg_read(UC_X86_REG_R8)
        LOG.append(('L',rd(uc,(ptr,ln)) if 0<ln<0x200 else b'?'))
        uc.reg_write(UC_X86_REG_RAX,0); uc.reg_write(UC_X86_REG_RIP,addr+3); return
    if addr==0x141efaaed:
        rsi=uc.reg_read(UC_X86_REG_RSI); rax=uc.reg_read(UC_X86_REG_RAX)
        e=rd(uc,(rsi+rax,16))
        if len(e)==16:
            val,fmt=struct.unpack('<QQ',e)
            if fmt in (0x1401ab4c0,0x1400010d0):
                raw=rd(uc,(val,16)); 
                if len(raw)==16:
                    p2,ln=struct.unpack('<QQ',raw); txt=rd(uc,(p2,ln)) if 0<ln<0x200 else b''
                    LOG.append(('R',fmt,txt))
            elif fmt==0x141f03c20:
                LOG.append(('R',fmt,int.from_bytes(rd(uc,(val,4)),'little')))
            elif fmt==0x141f00f50:
                LOG.append(('R',fmt,int.from_bytes(rd(uc,(val,16)),'little')))
            else:
                LOG.append(('R',hex(fmt),'?'))
        uc.reg_write(UC_X86_REG_RAX,0); uc.reg_write(UC_X86_REG_RIP,addr+4); return
    if addr in (0x1401ab4c0, 0x1400010d0):
        vp=uc.reg_read(UC_X86_REG_RCX)
        raw=rd(uc,(vp,16))
        if len(raw)==16:
            ptr,ln=struct.unpack('<QQ',raw)
            txt=rd(uc,(ptr,ln)) if 0<ln<0x200 else b''
            LOG.append(('FMT_STR',txt)); 
        else: LOG.append(('FMT_STR','?'))
        uc.reg_write(UC_X86_REG_RAX,0); ret(uc); return
    if addr==0x141f03c20:
        vp=uc.reg_read(UC_X86_REG_RCX); v=int.from_bytes(rd(uc,(vp,4)),'little')
        LOG.append(('FMT_U32',v)); uc.reg_write(UC_X86_REG_RAX,0); ret(uc); return
    if addr==0x141f00f50:
        vp=uc.reg_read(UC_X86_REG_RCX); v=int.from_bytes(rd(uc,(vp,16)),'little')
        LOG.append(('FMT_U128',v)); uc.reg_write(UC_X86_REG_RAX,0); ret(uc); return
    if addr==0x140a43e20:
        p2=uc.reg_read(UC_X86_REG_RDX)
        st=rd(uc,(p2,24))
        if len(st)==24:
            ptr,cap,ln=struct.unpack('<QQQ',st)
            s2=rd(uc,(ptr,ln)) if 0<ln<0x1000 else b''
            LOG.append(('HASH_INPUT',ln,s2))
        uc.reg_write(UC_X86_REG_RIP,0xdeadbeef); return

    if addr==0x141ef34e0:
        rcx=uc.reg_read(UC_X86_REG_RCX); rdx=uc.reg_read(UC_X86_REG_RDX); r8=uc.reg_read(UC_X86_REG_R8)
        LOG.append(('FMT_CALL',hex(rdx),hex(r8)))
        # 解析模板与参数
        tmpl=rd(uc,(rdx,160)); i=0; out=[]; ai=0
        while i<len(tmpl):
            b=tmpl[i]
            if b==0: break
            if b<0x80:
                out.append(tmpl[i+1:i+1+b].decode('latin1')); i+=1+b; continue
            if b==0xc0:
                ln=tmpl[i+1]; lit=tmpl[i+2:i+2+ln].decode('latin1'); i+=2+ln
                e=rd(uc,(r8+ai*16,16)); vp=struct.unpack('<Q',e[:8])[0]; fp=struct.unpack('<Q',e[8:])[0]
                raw=rd(uc,(vp,24))
                LOG.append(('ARG',ai,hex(vp),hex(fp),raw))
                out.append('<ARG%d>'%ai); out.append(lit); ai+=1; continue
            i+=1
        LOG.append(('RENDERED_TEMPLATE', ''.join(out)))
mu.hook_add(UC_HOOK_CODE,hook)
p3=HEAP+0x8000
mu.mem_write(p3,struct.pack('<QQQ',0,HEAP+0x9000,5)); mu.mem_write(HEAP+0x9000,b'SLICE')
sp=STACK+0x180000; mu.mem_write(sp,struct.pack('<Q',0xdeadbeef))
mu.reg_write(UC_X86_REG_RSP,sp)
mu.reg_write(UC_X86_REG_RCX,HEAP+0x10000)
mu.reg_write(UC_X86_REG_RDX,HEAP+0x200)
mu.reg_write(UC_X86_REG_R8,p3); mu.reg_write(UC_X86_REG_R9,HEAP+0x300)
try: mu.emu_start(0x140ab0080,0xdeadbeef,count=500000)
except UcError as e:
    print('stop:',e,'RIP=',hex(mu.reg_read(UC_X86_REG_RIP)))
    print('last:',[l[0] for l in LOG[-8:]])
for l in LOG: print(l)
