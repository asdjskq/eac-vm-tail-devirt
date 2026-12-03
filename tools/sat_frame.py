
import sys, struct, unicorn, pefile
sys.path.insert(0, r'C:\Users\djsdss\.deepai-code\scratch')
import vmtools as V
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run'
pn=pefile.PE(D+r'\packed.devirt.stage6.dll'); pimg=pn.get_memory_mapped_image(); R=unicorn.x86_const
stub=0x18228bc38; tail=0x1822c2d72; T=0x18228eef0
m=V.tail_meta(tail)
s=(T-m['c1']-m['c2']) & ((1<<64)-1); a=0
print('c1',hex(m['c1']),'c2',hex(m['c2']),'state',hex(s),'T',hex(T))
uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_64)
uc.mem_map(V.IB & ~0xfff,(len(pimg)+0xfff)&~0xfff); uc.mem_write(V.IB,pimg)
uc.mem_map(V.STACK,0x400000); r12=0x6200000
uc.mem_write(r12,struct.pack('<Q',s)); uc.mem_write(r12+0x148,struct.pack('<Q',a)); uc.mem_write(r12+0x198,struct.pack('<Q',0))
uc.reg_write(R.UC_X86_REG_R12,r12)
hit=[None]
def h(uc_,ad,sz,u):
    if ad==T: hit[0]=ad; uc_.emu_stop()
    if ad==V.RET: uc_.emu_stop()
hh=uc.hook_add(unicorn.UC_HOOK_CODE,h)
try: uc.emu_start(stub,0,count=1000)
except Exception as e: print('err',e)
print('hit',hex(hit[0]) if hit[0] else None,'rip',hex(uc.reg_read(R.UC_X86_REG_RIP)))
