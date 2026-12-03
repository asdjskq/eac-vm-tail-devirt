
import pefile, capstone, struct, unicorn, csv, random

DLL = r'C:\Users\djsdss\.deepai-code\userdata\attachments\698d8f3e-0096-4ed3-aa40-77eac2e17d1e-96956b0d-486d-4b40-93b0-aa6a79aee8ab-dll.dll'
PE = pefile.PE(DLL)
IB = PE.OPTIONAL_HEADER.ImageBase
IMG0 = PE.get_memory_mapped_image()
SIZE = PE.OPTIONAL_HEADER.SizeOfImage
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
STUB=0x5000000; STACK=0x6000000; RET=0x7000000; BUF=0x8000000; CTX=0x9000000
EXPORTS = {'a':0x1800cd4f7,'b':0x1800cd552,'c':0x1800cd581,'d':0x180008d36,'e':0x1800cd5ad}
TAIL_LIST = [int(r[0],16) for r in csv.reader(open(r'C:\Users\djsdss\.deepai-code\scratch\rob run\vm_tails.csv')) if r and r[0].startswith('0x')]
TAILS = set(TAIL_LIST)

def dis(a):
    try: return next(MD.disasm(IMG0[a-IB:a-IB+16], a))
    except StopIteration: return None

CACHE = {}
def tail_meta(a):
    if a in CACHE: return CACHE[a]
    ins=[]; addr=a
    for _ in range(24):
        x=dis(addr)
        if x is None: break
        ins.append(x); addr+=x.size
        if x.mnemonic=='jmp': break
    m=dict(site=a, span=addr-a, jmp=ins[-1].address if ins else None, c1=0, c2=0, c3=0,
           prev=ins[-2].address if len(ins)>=2 else None, prev_size=ins[-2].size if len(ins)>=2 else 0)
    movs=[x for x in ins if x.mnemonic=='movabs']
    if len(movs)>=3:
        m['c2']=movs[0].operands[1].imm
        m['c3']=movs[1].operands[1].imm
        m['c1']=movs[2].operands[1].imm
    CACHE[a]=m
    return m

def uc_new(img=None):
    im = IMG0 if img is None else img
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(IB & ~0xfff, (SIZE+0xfff)&~0xfff); uc.mem_write(IB, im)
    uc.mem_map(STUB,0x1000); uc.mem_write(STUB,b'\x31\xc0\xc3')
    uc.mem_map(STACK,0x400000); uc.mem_map(RET,0x1000); uc.mem_map(BUF,0x1000); uc.mem_map(CTX,0x1000)
    for e in PE.DIRECTORY_ENTRY_IMPORT:
        for imp in e.imports: uc.mem_write(imp.address, struct.pack('<Q', STUB))
    return uc

def prep(uc, rcx, rdx, buf):
    rsp=STACK+0x300000
    uc.mem_write(rsp,struct.pack('<Q',RET))
    uc.reg_write(unicorn.x86_const.UC_X86_REG_RSP,rsp)
    if buf is not None:
        uc.mem_write(BUF, bytes(buf[:0x1000])); rcx=BUF
    uc.reg_write(unicorn.x86_const.UC_X86_REG_RCX, rcx)
    uc.reg_write(unicorn.x86_const.UC_X86_REG_RDX, rdx)

def run(entry, rcx=0, rdx=0, buf=None, img=None, cap=300000):
    uc=uc_new(img); prep(uc,rcx,rdx,buf)
    def h(uc_,a,s,u):
        if a==RET: uc_.emu_stop()
    hh=uc.hook_add(unicorn.UC_HOOK_CODE,h)
    err=None
    try: uc.emu_start(entry,0,count=cap)
    except Exception as e: err=str(e)
    uc.hook_del(hh)
    return uc.reg_read(unicorn.x86_const.UC_X86_REG_RAX), err, uc

def trace(entry, rcx=0, rdx=0, buf=None, cap=300000, img=None):
    uc=uc_new(img); prep(uc,rcx,rdx,buf)
    recs=[]; seq=[]; pending=None
    def h(uc_,a,s,u):
        nonlocal pending
        seq.append(a)
        if a==RET: uc_.emu_stop()
        if a in TAILS:
            r12=uc_.reg_read(unicorn.x86_const.UC_X86_REG_R12)
            try:
                st=struct.unpack('<Q',uc_.mem_read(r12,8))[0]
                an=struct.unpack('<Q',uc_.mem_read(r12+0x148,8))[0]
            except Exception:
                st=an=0
            m=tail_meta(a)
            pending=dict(site=a,state=st,anchor=an,c1=m['c1'],c2=m['c2'],jmp=m['jmp'],await_target=False)
        elif pending is not None:
            if a==pending['jmp']:
                pending['await_target']=True
            elif pending['await_target']:
                pending['target']=a; recs.append(pending); pending=None
    hh=uc.hook_add(unicorn.UC_HOOK_CODE,h)
    err=None
    try: uc.emu_start(entry,0,count=cap)
    except Exception as e: err=str(e)
    uc.hook_del(hh)
    return recs, seq, uc.reg_read(unicorn.x86_const.UC_X86_REG_RAX), err