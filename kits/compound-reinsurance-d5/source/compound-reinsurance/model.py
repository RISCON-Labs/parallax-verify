"""Annual joint loss distributions and finite treaty choice. Money measured in USD."""
from math import exp, isfinite, fsum
from statistics import fmean
import random

PERILS=('dry','wet','storm','hail','cold')
BASES=('history','recent','climate')
START=1989
FIRST_TEST=2006
ALPHA=0.90
RISK=0.35
THRESHOLD=0.01
NAMES=('none','low','middle','high','wide','share','tail','cat')
LAYERS=((0,0,0),(.03,.03,1),(.05,.05,1),(.075,.075,1),(.04,.085,1),(0,1,.20),(.10,.05,1),(.125,.075,1))

def positive(x):
    return type(x) in (int,float) and isfinite(x) and x>0

def normalize(weights):
    if not weights or not all(positive(w) for w in weights): raise ValueError('weights')
    total=fsum(weights)
    return [x/total for x in weights]

def dot(w,x):
    return fsum(a*b for a,b in zip(w,x,strict=True))

def dist(x,w):
    if not all(isfinite(v) for v in x): raise ValueError('nonfinite loss')
    if not isfinite(fsum(w)) or abs(fsum(w)-1)>1e-10 or not all(positive(v) for v in w):
        raise ValueError('probability')
    pairs=sorted(zip(x,w,strict=True),reverse=True)
    left=1-ALPHA
    tail=0
    for v,p in pairs:
        tail+=v*min(p,left)
        left-=min(p,left)
    def quantile(q):
        s=0
        for v,p in reversed(pairs):
            s+=p
            if s>=q-1e-12:return v
        raise ValueError('quantile')
    return dict(mean=dot(w,x),p10=quantile(.1),p50=quantile(.5),p90=quantile(ALPHA),es90=tail/(1-ALPHA))

def crps(x,w,obs):
    # E|X-y| - 1/2 E|X-X'|. Cumulative form avoids a dense pair matrix.
    c=m=score=0.
    for v,p in sorted(zip(x,w,strict=True)):
        score+=p*(abs(v-obs)-v*c+m)
        c+=p
        m+=p*v
    return score

def year_vector(panel,book,year):
    if not book or not all(positive(v) for v in book.values()): raise ValueError('book')
    states=panel['years'][str(year)]
    out={}
    for state,amt in book.items():
        row=states[state]
        liability=row['exposure']
        if not positive(liability): raise ValueError('exposure')
        rates=[row.get(k,0)/liability for k in PERILS]
        if any(not isfinite(v) or v<0 for v in rates) or sum(rates)>1: raise ValueError((state,year,'loss rate'))
        if abs(row['all_causes']-row['paid'])>10:
            raise ValueError((state,year,'source reconciliation'))
        out[state]=[amt*r for r in rates]
    return out

def joint(vec):
    return [fsum(x) for x in zip(*vec.values(),strict=True)]

def compound(parts,exposure):
    return sum(v>=exposure*THRESHOLD for v in parts)>=2

def climate(panel,y):
    v=panel['oni'][str(y-1)]
    if not isfinite(v) or abs(v)>5: raise ValueError('ONI')
    return v

def weights(panel,y,method):
    years=range(START,y-1) # full prior policy year embargo
    if method=='history':return normalize([1]*len(years))
    if method=='recent':return normalize([2**((t-y+2)/7) for t in years])
    if method=='climate':
        return normalize([(.25+.75*exp(-.5*((climate(panel,t)-climate(panel,y))/.75)**2))*2**((t-y+2)/12) for t in years])
    raise ValueError(method)

def fit(panel,book,y):
    if y<FIRST_TEST: raise ValueError('short training')
    years=list(range(START,y-1))
    vec=[year_vector(panel,book,t) for t in years]
    losses=[joint(v) for v in vec]
    gross=list(map(sum,losses))
    size=sum(book.values())
    events=[compound(v,size) for v in losses]
    # Online expert weighting. Score each expert only with outcomes known by y-2.
    penalties=[]
    for method in BASES:
        scores=[]
        for t in range(START+9,y-1):
            j=t-START
            w=weights(panel,t,method)
            scores.append(crps(gross[:j-1],w,gross[j])/size/.02+(dot(w,events[:j-1])-events[j])**2)
        penalties.append(sum(scores))
    coeff=normalize([exp(-(a-min(penalties))) for a in penalties])
    W={m:weights(panel,y,m) for m in BASES}
    W['blend']=[dot(coeff,v) for v in zip(*W.values(),strict=True)]
    return years,vec,losses,W,dict(zip(BASES,coeff))

def independent(losses,seed):
    # Break between-peril dependence only. Exactly conserve every empirical marginal.
    rng=random.Random(seed)
    cols=[]
    for col in zip(*losses,strict=True):
        values=list(col)*24
        rng.shuffle(values)
        cols.append(values)
    return list(zip(*cols,strict=True))

def cash(gross,layer):
    a,l,s=layer
    if any(type(v) not in (int,float) or not isfinite(v) or v<0 for v in (gross,a,l,s)) or s>1:
        raise ValueError('terms')
    return s*min(max(gross-a,0),l)

def terms(size):
    full={n:(a*size,l*size,s) for n,(a,l,s) in zip(NAMES,LAYERS,strict=True)}
    partial={f'{n}_{pct}':(a,l,s*pct/100) for n,(a,l,s) in full.items() if n!='none' for pct in (25,50,75)}
    return {**full,**partial}

def prices(gross,size,loading=1.25):
    # One common, hypothetical market quote for every competing forecast.
    return {n:round(loading*fmean(cash(x,t) for x in gross)+.002*t[1]*t[2],2)
            for n,t in terms(size).items()}

def risk(stats,rho):
    return (1-rho)*stats['mean']+rho*stats['es90']

def optimize(gross,w,size,quotes,budget,rho=RISK):
    if set(quotes)!=set(terms(size)) or quotes['none']!=0 or not isfinite(budget) or budget<0 or not 0<=rho<=1:
        raise ValueError('quote set')
    table={}
    gross_score=risk(dist(gross,w),rho)
    for n,t in terms(size).items():
        p=quotes[n]
        if type(p) not in (float,int) or not isfinite(p) or p<0:raise ValueError('premium')
        rec=[cash(x,t) for x in gross]
        retained=[x-c for x,c in zip(gross,rec)]
        net=dist([x+p for x in retained],w)
        table[n]=dict(attachment=t[0],limit=t[1],share=t[2],premium=p,expected_recovery=dot(w,rec),
                      eligible=p<=budget and (n=="none" or 0<p<t[1]*t[2]),trigger_probability=dot(w,[r>0 for r in rec]),
                      exhaustion_probability=dot(w,[r>=t[1]*t[2]>0 for r in rec]),
                      cedent_net_cost=net,cedent_score=risk(net,rho),
                      cedent_max_premium=gross_score-risk(dist(retained,w),rho),
                      reinsurer_margin=p-dot(w,rec),reinsurer_min_premium=risk(dist(rec,w),rho),
                      reinsurer_score=risk(dist(rec,w),rho)-p)
    def choose(side):
        return min((k for k in table if table[k]['eligible']),key=lambda k:(table[k][side+'_score'],quotes[k]))
    return {'cedent':choose('cedent'),'reinsurer':choose('reinsurer'),'table':table}
