"""Build the development panel from the archived USDA releases, preserving signed corrections."""
import collections, hashlib, json, zipfile, subprocess
from decimal import Decimal
from pathlib import Path

ROOT=Path(__file__).resolve().parent
RAW=ROOT/'raw'
BASE='https://pubfs-rma.fpac.usda.gov/pub/Web_Data_Files/Summary_of_Business/'
PERILS={'dry':'11 12 22 62','wet':'31 51','storm':'46 47 61 63 64 92','hail':'21','cold':'41 42 43 44 45'}
CODES={k.encode():p for p,v in PERILS.items() for k in v.split()}
VC=ROOT.parents[1]/'reviews/2026-11-25-p17-p20/vericull-public-v5/public/releases/vericull_cli.py'
AAD=ROOT.parents[2]/'_public_staging/wstiger-cpp-kernels/core22_aad/include/qc/aad.hpp'
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def sources():
    s={'oni.txt':'https://www.cpc.ncep.noaa.gov/data/indices/oni.ascii.txt',
       'layout.pdf':BASE+'cause_of_loss/COL_Summary_of_Business_with_Month_All_Years.pdf',
       'sob.pdf':BASE+'state_county_crop/SOB_State_County_Crop_with_Coverage_Level_1989_Forward.pdf'}
    for year in range(1989,2026):
        for kind,folder in [('sobcov','state_county_crop'),('colsom','cause_of_loss')]:
            name=f'{kind}_{year}.zip'
            s[name]=BASE+folder+'/'+name
    return s

def verify():
    import runpy
    if digest(VC)!='8bcb4aee719c4fd944f9d4bae3bbfedd1a9e8567d2dcf945691d2e6afcceafe2' or digest(AAD)!='7bf4606f55670f42947ec6af4f1407fdf0d22dd1bb6fc9558f3876d5b6ddbed2':
        raise ValueError('review dependency change')
    vc=runpy.run_path(str(VC))
    offsets={}
    for name,terms in [('layout.pdf',['Cause of Loss Code','Indemnity Amount']),('sob.pdf',['Liability Amount','Indemnity Amount'])]:
        raw=subprocess.check_output(['pdftotext','-layout',str(RAW/name),'-']).decode()
        claims=[dict(needle=t,span_start=0,span_end=0,must_be_absent=0) for t in terms+['Liability Am0unt']]
        hits=vc['sweep_needles_aho_corasick'](raw,claims,vc['VERICULL_LANG_TEXT'])['matched_offsets']
        if list(hits)!=[raw.encode().find(c['needle'].encode()) for c in claims] or min(hits[:-1])<0 or hits[-1]!=-1:
            raise ValueError('source labels')
        offsets[name]=hits
    return offsets

def aggregate(year):
    states=collections.defaultdict(collections.Counter)
    checks={'rows':{},'labels':{},'negative_rows':0}
    for kind,n in [('sobcov',28),('colsom',30)]:
        with zipfile.ZipFile(RAW/f'{kind}_{year}.zip') as z:
            name,=z.namelist()
            for i,line in enumerate(z.open(name),1):
                a=line.rstrip(b'\r\n').split(b'|')
                if len(a)!=n or int(a[0])!=year: raise ValueError((year,kind,i,len(a)))
                st=states[a[2].strip().decode()]
                if kind=='sobcov':
                    if not a[20]:
                        if int(a[26]) or any(int(n) for n in a[13:17]): raise ValueError('active policy missing liability')
                        checks['inactive_omitted']=checks.get('inactive_omitted',0)+1
                        continue
                    st['exposure']+=int(a[20])
                    st['paid']+=int(a[26])
                else:
                    val=Decimal(a[28].decode())
                    st['all_causes']+=val
                    checks['negative_rows']+=int(val<0)
                    code=a[11].strip()
                    if code in CODES:
                        st[CODES[code]]+=val
                        checks['labels'].setdefault(code.decode(),set()).add(a[12].strip().decode('latin1'))
            checks['rows'][kind]=i
    checks['labels']={k:sorted(v) for k,v in checks['labels'].items()}
    checks['national_gap']=round(float(sum(s['all_causes']-s['paid'] for s in states.values())),4)
    return {k:{j:float(v) for j,v in st.items()} for k,st in states.items()},checks

def main():
    files={name:dict(url=url,sha256=digest(RAW/name)) for name,url in sources().items()}
    lock=ROOT/'sources.json'
    if lock.exists() and json.loads(lock.read_text())!=files: raise ValueError('source drift')
    panel={'perils':PERILS,'years':{},'oni':{},'source_offsets':verify(),'checks':{}}
    for row in (RAW/'oni.txt').read_text().splitlines():
        season,y,_,v=row.split()
        if season=='JJA' and 1988<=int(y)<=2026: panel['oni'][int(y)]=float(v)
    for y in range(1989,2026):
        panel['years'][y],panel['checks'][y]=aggregate(y)
        print(y,panel['checks'][y]['national_gap'],flush=True)
    if not lock.exists(): lock.write_text(json.dumps(files,indent=2,sort_keys=True)+'\n')
    (ROOT/'panel.json').write_text(json.dumps(panel,sort_keys=True,allow_nan=False)+'\n')
if __name__=='__main__': main()
