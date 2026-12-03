
import sys, struct, random, pefile, unicorn, time
sys.path.insert(0, r'C:\Users\djsdss\.deepai-code\scratch')
import vmtools as V
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run'
pn=pefile.PE(D+r'\packed.devirt.stage6.dll'); pimg=pn.get_memory_mapped_image(); R=unicorn.x86_const
stubs={0x18228bc38:0,0x18228d083:1,0x18228d555:2,0x18228f6db:3,0x182290d40:4,0x182291ba2:5,0x18229256a:6,0x1822932c0:7}
tails={0x1822c2d72,0x1822d7069,0x1822dbfc5,0x182306766,0x18232ee29,0x182337975,0x18233ffc1,0x18234e20e}
pro=0x18228bbfa
def run(seed):
    random.seed(seed)
    uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_64)
    uc.mem_map(V.STUB,0x1000); uc.mem_write(V.STUB,b'\x31\xc0\xc3')
    uc.mem_map(V.STACK,0x400000); uc.mem_map(V.RET,0x1000); uc.mem_map(V.BUF,0x1000); uc.mem_map(V.CTX,0x1000)
    uc.mem_map(V.IB & ~0xfff,(len(pimg)+0xfff)&~0xfff); uc.mem_write(V.IB,pimg)
    for e in V.PE.DIRECTORY_ENTRY_IMPORT:
        for imp in e.imports: uc.mem_write(imp.address,struct.pack('<Q',V.STUB))
    V.prep(uc, random.getrandbits(64), random.getrandbits(64), None)
    r12=0x6200000
    uc.mem_write(r12,struct.pack('<Q',random.getrandbits(64)))
    uc.mem_write(r12+0x148,struct.pack('<Q',random.getrandbits(64)))
    uc.mem_write(r12+0x198,struct.pack('<Q',random.getrandbits(64)))
    uc.reg_write(R.UC_X86_REG_R12,r12)
    hit=[None]
    def h(uc_,a,s,u):
        if a in stubs or a in tails:
            hit[0]=a; uc_.emu_stop()
        if a==V.RET: uc_.emu_stop()
    hh=uc.hook_add(unicorn.UC_HOOK_CODE,h)
    try: uc.emu_start(pro,0,count=200000)
    except Exception: pass
    uc.hook_del(hh)
    return hit[0]
t=time.time()
for i in range(2000):
    h=run(i)
    if h: print('HIT',i,hex(h)); break
    if i%200==0: print(i,round(time.time()-t,1))
else: print('no hit')
