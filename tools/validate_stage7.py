
import sys, csv, random, pefile, unicorn, struct
sys.path.insert(0, r'C:\Users\djsdss\.deepai-code\scratch')
import vmtools as V
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run'; R=unicorn.x86_const
pn6=pefile.PE(D+r'\packed.devirt.stage6.dll'); img6=pn6.get_memory_mapped_image()
pn7=pefile.PE(D+r'\packed.devirt.stage7.dll'); img7=pn7.get_memory_mapped_image()
def run2(entry,img,rcx=0,rdx=0,buf=None,cap=80000):
    uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_64)
    uc.mem_map(V.IB & ~0xfff,(len(img)+0xfff)&~0xfff); uc.mem_write(V.IB,img)
    uc.mem_map(V.STUB,0x1000); uc.mem_write(V.STUB,b'\x31\xc0\xc3')
    uc.mem_map(V.STACK,0x400000); uc.mem_map(V.RET,0x1000); uc.mem_map(V.BUF,0x1000); uc.mem_map(V.CTX,0x1000)
    for e in V.PE.DIRECTORY_ENTRY_IMPORT:
        for imp in e.imports: uc.mem_write(imp.address, struct.pack('<Q',V.STUB))
    V.prep(uc,rcx,rdx,buf); err=None
    try: uc.emu_start(entry,0,count=cap)
    except Exception as e: err=str(e)
    rip=uc.reg_read(R.UC_X86_REG_RIP) if err else 0
    return uc.reg_read(R.UC_X86_REG_RAX), err, rip
random.seed(9001)
def corpus():
    out=[]
    for name,e in V.EXPORTS.items():
        cases=[(0,0,None,'rcx0_0')]
        for n in (1,2,3,4,5,8,16,32,64,128,256,512,1024,4096): cases.append((0,n,None,f'rcx0_{n}'))
        for i in range(45):
            ln=random.choice([0,1,2,3,4,5,7,8,12,16,24,32,48,64,96,128,192,256,384,512]); k=i%5
            if k==0: b=bytes(ln)
            elif k==1: b=b'\xff'*ln
            elif k==2: b=bytes((j*37)&0xff for j in range(ln))
            elif k==3: b=(b'A' if ln%2 else b'\x00')*ln
            else: b=bytes(random.getrandbits(8) for _ in range(ln))
            cases.append((0,ln,b,f'buf_{i}'))
        out.append((name,e,cases))
    return out
bad=0; n=0
for name,e,cases in corpus():
    for rcx,rdx,buf,tag in cases:
        o=run2(e,img6,rcx,rdx,buf); p=run2(e,img7,rcx,rdx,buf); n+=1
        if o!=p:
            bad+=1
            if bad<=5: print('EXP MISMATCH',name,tag,o,p)
print('export cases',n,'mismatch',bad)
entries=sorted({int(r['entry'],10) for r in csv.DictReader(open(D+r'\entry_sweep.csv'))})
ebad=0
for e in entries:
    o=run2(e,img6); p=run2(e,img7)
    if o!=p:
        ebad+=1
        if ebad<=5: print('ENT MISMATCH',hex(e),o,p)
print('entries',len(entries),'mismatch',ebad)
# synthetic 8 differential
pairs=[(0x18228bc38,0x18228b4ad,0x5192c449b9c67760),(0x18228d083,0x18228ea9d,0xfb7f49411431f617),(0x18228d555,0x18228e48b,0x17afa494934f2337),(0x18228f6db,0x18228f195,0x10ff5adcd6c1ff88),(0x182290d40,0x182293237,0xeb3ed20cf1860df8),(0x182291ba2,0x182290a56,0x6d0b99a6b79337b8),(0x18229256a,0x182290d31,0x9a6590644faa111f),(0x1822932c0,0x18228a52e,0x534bb9b3de185639)]
def runframe(entry,img,T,s):
    uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_64)
    uc.mem_map(V.IB & ~0xfff,(len(img)+0xfff)&~0xfff); uc.mem_write(V.IB,img)
    uc.mem_map(V.STACK,0x400000); r12=0x6200000
    uc.mem_write(r12,struct.pack('<Q',s)); uc.mem_write(r12+0x148,struct.pack('<Q',0)); uc.mem_write(r12+0x1b0,struct.pack('<Q',0))
    uc.reg_write(R.UC_X86_REG_R12,r12)
    hit=[None]
    def h(uc_,a,sz,u):
        if a==T: hit[0]=a; uc_.emu_stop()
    hh=uc.hook_add(unicorn.UC_HOOK_CODE,h)
    try: uc.emu_start(entry,0,count=1000)
    except Exception as e: pass
    uc.hook_del(hh)
    return hit[0],uc.reg_read(R.UC_X86_REG_RAX)
for stub,T,s in pairs:
    o=runframe(stub,img6,T,s); p=runframe(stub,img7,T,s)
    print('SYN',hex(stub),hex(T),'orig', (hex(o[0]) if o[0] else None,hex(o[1])),'new',(hex(p[0]) if p[0] else None,hex(p[1])),'OK' if o[0]==T and p[0]==T and o[1]==p[1] else 'BAD')
    # direct tail entry
    pair=[x for x in [(0x1822c2d72,0x18228b4ad,0x5192c449b9c67760),(0x1822d7069,0x18228ea9d,0xfb7f49411431f617),(0x1822dbfc5,0x18228e48b,0x17afa494934f2337),(0x182306766,0x18228f195,0x10ff5adcd6c1ff88),(0x18232ee29,0x182293237,0xeb3ed20cf1860df8),(0x182337975,0x182290a56,0x6d0b99a6b79337b8),(0x18233ffc1,0x182290d31,0x9a6590644faa111f),(0x18234e20e,0x18228a52e,0x534bb9b3de185639)] if x[1]==T][0]
    o2=runframe(pair[0],img6,T,s); p2=runframe(pair[0],img7,T,s)
    print('DIRECT',hex(pair[0]),'orig',(hex(o2[0]) if o2[0] else None,hex(o2[1])),'new',(hex(p2[0]) if p2[0] else None,hex(p2[1])),'OK' if o2[0]==T and p2[0]==T and o2[1]==p2[1] else 'BAD')