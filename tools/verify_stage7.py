
import csv, hashlib, pefile
D=r'C:\Users\djsdss\.deepai-code\scratch\rob run'
pe=pefile.PE(D+r'\packed.devirt.stage7.dll',fast_load=True); IB=0x180000000
bad=0; n=0
for r in csv.DictReader(open(D+r'\stage5_final_patches.csv')):
    a=int(r['site_start'],16); h=r['rewritten_sha1']; n+=1
    b=pe.get_data(a-IB,15)
    if hashlib.sha1(b).hexdigest()!=h:
        bad+=1
        if bad<=5: print('BAD',hex(a),hashlib.sha1(b).hexdigest(),h,b.hex())
print('patches',n,'bad',bad)