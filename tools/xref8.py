
import pefile, capstone, struct
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run\packed.devirt.final.dll'
pe=pefile.PE(D,fast_load=True); IB=0x180000000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
stubs={0x18228bc38,0x18228d083,0x18228d555,0x18228f6db,0x182290d40,0x182291ba2,0x18229256a,0x1822932c0}
tails={0x1822c2d72,0x1822d7069,0x1822dbfc5,0x182306766,0x18232ee29,0x182337975,0x18233ffc1,0x18234e20e}
want=stubs|tails
secs=[('.text',0x180001000,0xee5ca),('vm',0x182289000,0xeb000)]
for name,va,size in secs:
    data=pe.get_data(va-IB,size)
    print('scan',name,hex(va),hex(size))
    hits=[]; imms=[]; n=0
    for ins in md.disasm(data,va):
        n+=1
        for op in ins.operands:
            if op.type==capstone.x86.X86_OP_IMM and op.imm in want:
                imms.append((ins.address,ins.mnemonic,ins.op_str,op.imm))
        if ins.group(capstone.x86.X86_GRP_JUMP) or ins.group(capstone.x86.X86_GRP_CALL):
            # direct target
            if ins.operands and ins.operands[0].type==capstone.x86.X86_OP_IMM:
                t=ins.operands[0].imm
                if t in want: hits.append((ins.address,ins.mnemonic,ins.op_str,t))
    print(' insns',n,'branch hits',[(hex(a),m,o,hex(t)) for a,m,o,t in hits][:20])
    print(' imm hits',[(hex(a),m,o,hex(t)) for a,m,o,t in imms][:20])
# qword refs across all sections
print('qword refs')
for s in pe.sections:
    if s.SizeOfRawData==0: continue
    data=pe.get_data(s.VirtualAddress,s.SizeOfRawData)
    for i in range(0,len(data)-8,8):
        v=struct.unpack_from('<Q',data,i)[0]
        if v in want: print(s.Name,hex(s.VirtualAddress+i),hex(v))