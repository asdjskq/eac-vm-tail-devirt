import lief, pefile, capstone, struct, os
from keystone import Ks, KS_ARCH_X86, KS_MODE_64
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run'
SRC=D+r'\packed.devirt.stage6.dll'; OUT=D+r'\packed.devirt.stage7.dll'
IB=0x180000000
tails=[
 (0x18228bc38,0x1822c2d72,0x18228b4ad),
 (0x18228d083,0x1822d7069,0x18228ea9d),
 (0x18228d555,0x1822dbfc5,0x18228e48b),
 (0x18228f6db,0x182306766,0x18228f195),
 (0x182290d40,0x18232ee29,0x182293237),
 (0x182291ba2,0x182337975,0x182290a56),
 (0x18229256a,0x18233ffc1,0x182290d31),
 (0x1822932c0,0x18234e20e,0x18228a52e),
]
ks=Ks(KS_ARCH_X86,KS_MODE_64); md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def prelen(data,addr):
 n=0
 for ins in md.disasm(data,addr):
  if ins.mnemonic=='jmp' and ins.op_str.startswith('rax'): return n
  n+=ins.size
 raise RuntimeError('no jmp rax')
pe=lief.parse(SRC)
sec=lief.PE.Section('.vanta2'); sec.content=[0x90]*0x800
sec.characteristics=lief.PE.Section.CHARACTERISTICS.CNT_CODE|lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE|lief.PE.Section.CHARACTERISTICS.MEM_READ
newsec=pe.add_section(sec)
secva=newsec.virtual_address; base=pe.optional_header.imagebase
print('imagebase',hex(base),'secva',hex(secva),'va',hex(base+secva))
content=bytearray(0x800); meta=[]; srcpe=pefile.PE(SRC,fast_load=True)
for i,(stub,t,target) in enumerate(tails):
 data=srcpe.get_data(t-IB,160); pl=prelen(data,t); off=i*0x100; newva=base+secva+off
 code=bytearray(data[:pl]); asm,_=ks.asm(f'jmp {target:#x}', newva+len(code)); code+=bytes(asm)
 content[off:off+len(code)]=code; meta.append((stub,t,target,off,newva,len(code),pl,bytes(asm)))
for stub,t,target,off,newva,ln,pl,asm in meta:
 rel=newva-(stub+5); patch=b'\xe9'+struct.pack('<i',rel)
 pe.patch_address(stub,list(patch))
 relt=newva-(t+5); ptail=b'\xe9'+struct.pack('<i',relt)
 pe.patch_address(t,list(ptail))
 print(hex(stub),'->',hex(newva),'patch',patch.hex(),'tailpatch',ptail.hex(),'target',hex(target),'len',ln,'pre',pl,'jmp',asm.hex())
newsec.content=list(content)
pe.write(OUT)
print('written',os.path.getsize(OUT))
pn=pefile.PE(OUT); print('sizeofimage',hex(pn.OPTIONAL_HEADER.SizeOfImage))
for stub,t,target,off,newva,ln,pl,asm in meta:
 print('patch@',hex(stub),pn.get_data(stub-IB,5).hex(),'new@',hex(newva),pn.get_data(newva-IB,8).hex())