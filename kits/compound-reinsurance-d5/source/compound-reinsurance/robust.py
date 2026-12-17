"""Minimax regret across competing probability models, no knowledge of the test outcome."""
from itertools import combinations
from model import terms, optimize, normalize, cash, risk, dist, RISK

def portfolios(size,table,budget):
    all_terms=terms(size)
    eligible=[n for n,row in table.items() if row['eligible'] and n!='none']
    yield ()
    yield from ((n,) for n in eligible)
    for i,j in combinations(eligible,2):
        if i.split('_')[0]==j.split('_')[0]:continue
        if table[i]['premium']+table[j]['premium']>budget:continue
        a,l,s=all_terms[i]
        b,h,r=all_terms[j]
        if a<b+h and b<a+l and s+r>1:continue
        yield i,j

def choose(scenarios,quotes,size,budget):
    tables={}
    for name,(paths,w) in scenarios.items():
        tables[name]=optimize(list(map(sum,paths)),w,size,quotes,budget)['table']
    gm=list(map(sum,scenarios['history'][0]))
    # Test sensitivity to the single largest observation in the training set.
    gm.remove(max(gm))
    tables['omit_max']=optimize(gm,normalize([1]*len(gm)),size,quotes,budget)['table']
    combos=list(portfolios(size,tables['history'],budget))
    result={'feasible_combinations':len(combos)}
    for side in ('cedent','reinsurer'):
        # Every combined recovery AND retained loss are nondecreasing in gross loss.
        # Thus the same sorted tail applies to each layer and the score increments add.
        score=side+'_score'
        costs={k:[sum(t[n][score]-t['none'][score] for n in c) for c in combos] for k,t in tables.items()}
        best={k:min(x) for k,x in costs.items()}
        regret=[max(costs[k][i]-best[k] for k in costs) for i in range(len(combos))]
        index=min(range(len(combos)),key=lambda i:(regret[i],sum(quotes[n] for n in combos[i])))
        result[side]=dict(contracts=combos[index],premium=sum(quotes[n] for n in combos[index]),
                          worst_regret=regret[index],score_change={k:v[index] for k,v in costs.items()})
    return result

def settle(selection,quotes,size,gross):
    tr=terms(size)
    names=selection['contracts']
    return sum(cash(gross,tr[n]) for n in names)-sum(quotes[n] for n in names)
