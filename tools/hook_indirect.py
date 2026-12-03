
import sys, csv, random, pefile, unicorn, struct, capstone, time
sys.path.insert(0, r'C:\Users\djsdss\.deepai-code\scratch')
import vmtools as V
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run'
pn=pefile.PE(D+r'\packed.devirt.stage6.dll'); pimg=pn.get_memory_mapped_image(); R=unicorn.x86_const
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
sites={}
for va,size in [(0x180001000,0xee5ca),(0x182289000,0xeb000)]:
    data=pn.get_data(va-0x180000000,size)
    for ins in md.disasm(data,va):
        if ins.mnemonic=='ret':
            sites[ins.address]=('ret',)
        elif ins.mnemonic in ('jmp','call') and ins.operands:
            op=ins.operands[0]
            if op.type==capstone.x86.X86_OP_REG:
                sites[ins.address]=('reg',op.reg)
            elif op.type==capstone.x86.X86_OP_MEM:
                sites[ins.address]=('mem',op.mem)
print('sites',len(sites),'ret',sum(1 for v in sites.values() if v[0]=='ret'))
eight={0x1822c2d72,0x1822d7069,0x1822dbfc5,0x182306766,0x18232ee29,0x182337975,0x18233ffc1,0x18234e20e,0x18228bc38,0x18228d083,0x18228d555,0x18228f6db,0x182290d40,0x182291ba2,0x18229256a,0x1822932c0}
hits=set(); allt=set(); ns=0
def target(uc,info):
    if info[0]=='ret':
        return struct.unpack('<Q',uc.mem_read(uc.reg_read(R.UC_X86_REG_RSP),8))[0]
    if info[0]=='reg':
        return uc.reg_read(info[1])
    m=info[1]; a=m.disp
    if m.base: a+=uc.reg_read(m.base)
    if m.index: a+=uc.reg_read(m.index)*m.scale
    return struct.unpack('<Q',uc.mem_read(a,8))[0]
def run(entry,rcx=0,rdx=0,buf=None):
    global ns
    uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_64)
    uc.mem_map(V.IB & ~0xfff,(len(pimg)+0xfff)&~0xfff); uc.mem_write(V.IB,pimg)
    uc.mem_map(V.STUB,0x1000); uc.mem_write(V.STUB,b'\x31\xc0\xc3')
    uc.mem_map(V.STACK,0x400000); uc.mem_map(V.RET,0x1000); uc.mem_map(V.BUF,0x1000); uc.mem_map(V.CTX,0x1000)
    for e in V.PE.DIRECTORY_ENTRY_IMPORT:
        for imp in e.imports: uc.mem_write(imp.address,struct.pack('<Q',V.STUB))
    V.prep(uc,rcx,rdx,buf)
    def h(uc_,a,s,u):
        if a==V.RET: uc_.emu_stop(); return
        info=sites.get(a)
        if info is not None:
            try: t=target(uc_,info)
            except Exception: return
            ns+=1; allt.add(t)
            if t in eight: hits.add((a,t))
    hh=uc.hook_add(unicorn.UC_HOOK_CODE,h)
    try: uc.emu_start(entry,0,count=100000)
    except Exception: pass
    uc.hook_del(hh)
ent=sorted({int(r['entry'],10) for r in csv.DictReader(open(D+r'\entry_sweep.csv'))})
t=time.time()
for i,e in enumerate(ent):
    run(e)
    if i%100==0: print('entry',i,'/',len(ent),round(time.time()-t,1),'hits',len(hits))
print('entries done',len(ent),'indirect events',ns,'unique targets',len(allt),'eight hits',[(hex(a),hex(b)) for a,b in hits],'secs',round(time.time()-t,1))
