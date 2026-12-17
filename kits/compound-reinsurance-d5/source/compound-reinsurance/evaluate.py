"""Generate a local actuarial research bundle. No web or settlement writes."""
import argparse, csv, json, subprocess, tempfile
from pathlib import Path
from statistics import fmean
from collections import Counter
from model import (PERILS, BASES, FIRST_TEST, START, RISK, compound, year_vector, joint, fit,
                   independent, normalize, crps, dist, optimize, prices, terms, cash, dot, risk)
import robust
from prepare import ROOT, AAD, VC, digest

def forecast(p,b,y):
    years,vectors,losses,W,coef=fit(p,b,y)
    gross=list(map(sum,losses))
    size=sum(b.values())
    scenarios={}
    for name,w in W.items(): scenarios[name]=(losses,w)
    shuffled=independent(losses,y)
    scenarios['independent']=(shuffled,normalize([1]*len(shuffled)))
    pack=dict(year=y,training_years=years,expert_weights=coef,oni_jja_prior=p['oni'][str(y-1)],
              forecasts={},scenarios=[dict(policy_year=t,weight=w,peril_usd=dict(zip(PERILS,r)),total=sum(r))
                                      for t,w,r in zip(years,W['blend'],losses)])
    for name,(x,w) in scenarios.items():
        totals=list(map(sum,x))
        pack['forecasts'][name]=dict(**dist(totals,w),compound_probability=dot(w,[compound(v,size) for v in x]),
                                     p_loss_above_7_5pct=dot(w,[v>.075*size for v in totals]))
    pack['peril_mean']={k:dot(W['blend'],x) for k,x in zip(PERILS,zip(*losses))}
    pack['states']={k:dict(mean=dot(W['blend'],[sum(v[k]) for v in vectors]),
                           compound_probability=dot(W['blend'],[compound(v[k],b[k]) for v in vectors])) for k in b}
    return pack,scenarios,gross

def replay(p,b,budget,load):
    size=sum(b.values())
    rows=[]
    for y in range(FIRST_TEST,2026):
        pack,scenarios,historical=forecast(p,b,y)
        quotes=prices(historical,size,load)
        realized=joint(year_vector(p,b,y))
        obs=sum(realized)
        hedged=robust.choose(scenarios,quotes,size,budget)
        for name,(x,w) in scenarios.items():
            D=pack['forecasts'][name]
            g=list(map(sum,x))
            opt=optimize(g,w,size,quotes,budget)
            purchase=opt['cedent']
            sale=opt['reinsurer']
            rec=cash(obs,terms(size)[purchase])
            fixed='tail_50' if 0<quotes['tail_50']<=budget and quotes['tail_50']<size*.025 else 'none'
            fixed_full='tail' if 0<quotes['tail']<=budget and quotes['tail']<size*.05 else 'none'
            rows.append(dict(robust_net=obs-robust.settle(hedged['cedent'],quotes,size,obs),
                             robust_profit=-robust.settle(hedged['reinsurer'],quotes,size,obs),
                             robust_buy='+'.join(hedged['cedent']['contracts']) or 'none',
                             robust_sell='+'.join(hedged['reinsurer']['contracts']) or 'none',full_net=obs+quotes[fixed_full]-cash(obs,terms(size)[fixed_full]),fixed_net=obs+quotes[fixed]-cash(obs,terms(size)[fixed]),year=y,model=name,last_label=y-2,actual=obs,compound=int(compound(realized,size)),
                **D,crps=crps(g,w,obs),mae=abs(D['mean']-obs),bias=D['mean']-obs,
                brier=(D['compound_probability']-compound(realized,size))**2,
                tail_brier=(D['p_loss_above_7_5pct']-(obs>.075*size))**2,
                p90_pinball=(obs-D['p90'])*(.9-(obs<D['p90'])),exceed=int(obs>D['p90']),
                coverage=int(D['p10']<=obs<=D['p90']),cedent=purchase,premium=quotes[purchase],recovery=rec,
                net_cost=obs+quotes[purchase]-rec,reinsurer=sale,
                underwriting=quotes[sale]-cash(obs,terms(size)[sale])))
    def stats(x):
        return dist(x,normalize([1]*len(x)))
    def summary(group):
        out={k:fmean(r[k] for r in group) for k in ('crps','mae','bias','brier','tail_brier','p90_pinball','exceed','coverage','premium','recovery','underwriting')}
        out['net']=stats([r['net_cost'] for r in group])
        out['net_score']=risk(out['net'],RISK)
        out['ceded_count']=Counter(r['cedent'] for r in group)
        out['written_count']=Counter(r['reinsurer'] for r in group)
        out['underwriting_loss']=stats([-r['underwriting'] for r in group])
        return out
    raw=stats([r['actual'] for r in rows if r['model']=='blend'])
    result={m:summary([r for r in rows if r['model']==m]) for m in scenarios}
    result['uncovered']=dict(net=raw,net_score=risk(raw,RISK))
    fixed=stats([r['fixed_net'] for r in rows if r['model']=='blend'])
    result['fixed_tail_half']=dict(net=fixed,net_score=risk(fixed,RISK))
    full=stats([r['full_net'] for r in rows if r['model']=='blend'])
    result['fixed_tail_full']=dict(net=full,net_score=risk(full,RISK))
    series=[r for r in rows if r['model']=='blend']
    hedged_cost=stats([r['robust_net'] for r in series])
    result['robust']=dict(net=hedged_cost,net_score=risk(hedged_cost,RISK),
        underwriting=fmean(r['robust_profit'] for r in series),
        underwriting_loss=stats([-r['robust_profit'] for r in series]),
        ceded_count=Counter(r['robust_buy'] for r in series),written_count=Counter(r['robust_sell'] for r in series))
    return result,rows

def gradients(pack,size):
    # Actual Core 22 header, no substitute. Compare on identical paths with a central difference.
    with tempfile.TemporaryDirectory() as td:
        binary=str(Path(td)/'check')
        subprocess.run(['clang++','-std=c++20','-O2','-I'+str(AAD.parents[1]),str(ROOT/'gradient.cpp'),'-o',binary],check=True)
        tests=[(n,t,s,list(s['peril_usd'].values())) for n,t in terms(size).items() if n!='none' for s in pack['scenarios']]
        data=''.join(' '.join(map(str,(*t,*parts)))+'\n' for _,t,_,parts in tests)
        rows=subprocess.check_output([binary],input=data,text=True).splitlines()
    err=derr=0.
    result={n:[0]*5 for n in terms(size) if n!='none'}
    for line,(n,t,s,x) in zip(rows,tests,strict=True):
        paid,*grad=map(float,line.split())
        gross=sum(x)
        err=max(err,abs(paid-cash(gross,t)))
        for i,g in enumerate(grad):
            h=1e-6
            fd=(cash(gross+h*x[i],t)-cash(gross-h*x[i],t))/(2*h)
            derr=max(derr,abs(fd-g))
            result[n][i]+=g*s['weight']*.01
    if err>.005 or derr>.1:raise ValueError((err,derr))
    return dict(checked_paths=len(rows),derivatives=len(rows)*5,max_usd_difference=err,
                max_derivative_difference=derr,recovery_change_for_1pct_local={n:dict(zip(PERILS,v)) for n,v in result.items()})

def run(config,folder):
    def unique(pairs):
        if len(dict(pairs))!=len(pairs):raise ValueError('duplicate key')
        return dict(pairs)
    if digest(ROOT/'sources.json')!='889bec6a3f166d4d939851212b3f3b9d57bad9c7f8a4eaf5df893eecaf16394e':raise ValueError('sources drift')
    if digest(ROOT/'panel.json')!=Path(ROOT/'panel.sha256').read_text().split()[0]: raise ValueError('panel drift')
    if digest(AAD)!='7bf4606f55670f42947ec6af4f1407fdf0d22dd1bb6fc9558f3876d5b6ddbed2' or digest(VC)!='8bcb4aee719c4fd944f9d4bae3bbfedd1a9e8567d2dcf945691d2e6afcceafe2':raise ValueError('asset drift')
    p=json.loads((ROOT/'panel.json').read_text())
    config=json.loads(Path(config).read_text(),object_pairs_hook=unique)
    if config['unit']!='USD':raise ValueError('currency')
    b=config['liability']
    size=sum(b.values())
    budget=config['premium_budget']
    pack,s,g=forecast(p,b,2027)
    pack.update(schema='actuarial.compound.v1',purpose='research_only',actual_bank_or_settlement=False,
                portfolio=config,perils=p['perils'],source_manifest_sha256=digest(ROOT/'sources.json'))
    pack['quote_basis']='supplied' if 'quotes' in config else 'simulated'
    quotes=config.get('quotes',prices(g,size))
    pack['robust']=robust.choose(s,quotes,size,budget)
    pack['fixed_benchmark']={'contract':'tail','eligible':0<quotes['tail']<=budget and quotes['tail']<size*.05}
    pack['choice']=optimize(g,s['blend'][1],size,quotes,budget)
    for side in ('cedent','reinsurer'):
        selected=pack['robust'][side]
        gains=[robust.settle(selected,quotes,size,x) for x in g]
        costs=[x-v for x,v in zip(g,gains)] if side=='cedent' else gains
        selected['net_cost' if side=='cedent' else 'underwriting_loss']=dist(costs,s['blend'][1])
    pack['sensitivity']={str(r):optimize(g,s['blend'][1],size,quotes,budget,r)['cedent'] for r in (0,.15,.35,.6,1)}
    pack['core22']=gradients(pack,size)
    pack['shock_scenarios']={}
    for label,factors in [('dry_heat',[1.5,1,1,1,1]),('rain_wind',[1,1.5,1.5,1,1]),('all',[1.3]*5)]:
        shock=[dot(factors,x) for x in s['blend'][0]]
        fixed=pack['choice']['cedent']
        cost=[x-cash(x,terms(size)[fixed])+quotes[fixed] for x in shock]
        pack['shock_scenarios'][label]=dict(factors=factors,fixed=fixed,net_cost=dist(cost,s['blend'][1]),
            new_choice=optimize(shock,s['blend'][1],size,quotes,budget)['cedent'])
    for n,t in pack['choice']['table'].items():
        t['unavailable_reason']=('over_budget' if t['premium']>budget else 'outside_price_range') if not t['eligible'] else None
    results={}
    for load in (1.,1.25,1.5,2.):
        results[str(load)],annual=replay(p,b,budget,load)
        if load==1.25: rows=annual
    audits=[]
    for y,states in p['years'].items():
        for st,d in states.items():
            gap=d.get('all_causes',0)-d.get('paid',0)
            if abs(gap)>10:audits.append(dict(year=y,state=st,gap=gap))
    record=dict(policy_years=len(p['years']),rows={k:sum(c['rows'][k] for c in p['checks'].values()) for k in ('colsom','sobcov')},
                excluded_inactive=sum(c.get('inactive_omitted',0) for c in p['checks'].values()),
                offsets=p['source_offsets'],outside_tolerance=audits,
                max_book_gap=max(abs(v[k]['all_causes']-v[k]['paid']) for v in p['years'].values() for k in b))
    out=Path(folder)
    out.mkdir(parents=True,exist_ok=True)
    for name,data in [('forecast',pack),('scores',results),('reconciliation',record)]:
        (out/(name+'.json')).write_text(json.dumps(data,indent=2,allow_nan=False)+'\n')
    with (out/'years.csv').open('w',newline='') as f:
        c=csv.DictWriter(f,fieldnames=list(rows[0]))
        c.writeheader()
        c.writerows(rows)
    inputs=['model.py','robust.py','prepare.py','evaluate.py','gradient.cpp','panel.json','sources.json']
    files={n:digest(ROOT/n) for n in inputs}
    files.update(core22=digest(AAD),vericull=digest(VC))
    files.update({n:digest(out/n) for n in ('forecast.json','scores.json','reconciliation.json','years.csv')})
    (out/'hashes.json').write_text(json.dumps(files,indent=2)+'\n')

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--book',default=ROOT/'book.json')
    parser.add_argument('--out',default=ROOT/'results')
    args=parser.parse_args()
    run(args.book,args.out)
