import csv, json, unittest, math, tempfile
from pathlib import Path
from prepare import ROOT, digest, RAW
import model as m
from evaluate import run

def read(name):
    return json.loads((ROOT/name).read_text())

class Research(unittest.TestCase):
    def setUp(self):
        self.p=read('panel.json')
        self.book=read('book.json')['liability']
    def test_sources(self):
        files=read('sources.json')
        self.assertEqual(77,len(files))
        for name,meta in files.items():self.assertEqual(digest(RAW/name),meta['sha256'])
    def test_units(self):
        self.assertEqual(sum(self.book.values()),10**9)
        for y in range(1989,2026):
            v=m.year_vector(self.p,self.book,y)
            self.assertAlmostEqual(sum(m.joint(v)),sum(map(sum,v.values())),5)
    def test_hold(self):
        with self.assertRaises(ValueError):m.year_vector(self.p,{'WA':1e8},2019)
        for v in [0,-1,math.nan,math.inf,True]:
            with self.assertRaises(ValueError):m.year_vector(self.p,{'ND':v},2024)
    def test_no_future(self):
        before=m.fit(self.p,self.book,2017)
        for y in range(2016,2026):del self.p['years'][str(y)]
        for y in range(2017,2027):del self.p['oni'][str(y)]
        self.assertEqual(before,m.fit(self.p,self.book,2017))
        self.assertEqual(max(before[0]),2015)
    def test_aggregate(self):
        terms=(100,50,.25)
        for gross,expected in [(99,0),(100,0),(101,.25),(149,12.25),(150,12.5),(151,12.5)]:
            self.assertEqual(m.cash(gross,terms),expected)
        self.assertEqual(m.cash(80+60,terms),10)
        for x in [-1,math.nan,math.inf]:
            with self.assertRaises(ValueError):m.cash(x,terms)
    def test_no_gain_out_of_thin_air(self):
        g=[10,20,30,40]
        q={n:l*s+1 for n,(a,l,s) in m.terms(100).items()}
        q['none']=0
        opt=m.optimize(g,[.25]*4,100,q,500)
        self.assertEqual((opt['cedent'],opt['reinsurer']),('none','none'))
        q['tail']=math.nan
        with self.assertRaises(ValueError):m.optimize(g,[.25]*4,100,q,500)
    def test_risk(self):
        self.assertAlmostEqual(m.dist([100.,0],[.03,.97])['es90'],30.)
        self.assertAlmostEqual(m.dist([100,0],[.1,.9])['p90'],0)
        self.assertAlmostEqual(m.dist([1]*5,[.2]*5)['es90'],1.)
        self.assertAlmostEqual(m.crps([0,1],[.25,.75],0),.5625)
        with self.assertRaises(ValueError):m.dist([1,2],[.5,.6])
    def test_compound(self):
        self.assertFalse(m.compound([5,.99,0,0,0],100))
        self.assertTrue(m.compound([1,1,0,0,0],100))
    def test_marginals(self):
        samples=[[1,3],[2,8],[3,4]]
        shuffled=m.independent(samples,42)
        for i in range(2):self.assertEqual(sorted(x[i] for x in shuffled),sorted(x[i] for x in samples*24))
    def test_scenarios(self):
        out=read('results/forecast.json')
        self.assertFalse(out['actual_bank_or_settlement'])
        self.assertEqual(len(out['scenarios']),37)
        self.assertAlmostEqual(sum(x['weight'] for x in out['scenarios']),1.)
        self.assertAlmostEqual(sum(out['peril_mean'].values()),out['forecasts']['blend']['mean'],4)
        self.assertEqual(out['core22']['derivatives'],28*37*5)
        for side in ('cedent','reinsurer'):
            opts=out['choice']
            k=opts[side]
            self.assertTrue(opts['table'][k]['eligible'])
            self.assertEqual(opts['table'][k][side+'_score'],min(v[side+'_score'] for v in opts['table'].values() if v['eligible']))
    def test_cashflows(self):
        with (ROOT/'results/years.csv').open() as f:rows=list(csv.DictReader(f))
        self.assertEqual(len(rows),100)
        for row in rows:
            self.assertEqual(int(row['year'])-int(row['last_label']),2)
            self.assertAlmostEqual(float(row['actual'])+float(row['premium'])-float(row['recovery']),float(row['net_cost']),5)
            self.assertLessEqual(float(row['premium']),15e6)
        blend=[float(r['net_cost']) for r in rows if r['model']=='blend']
        self.assertAlmostEqual(sum(sorted(blend)[-2:])/2,read('results/scores.json')['1.25']['blend']['net']['es90'],4)
    def test_duplicate(self):
        with tempfile.TemporaryDirectory() as folder:
            config=Path(folder)/'test.json'
            config.write_text('{"liability":{"ND":1,"ND":2},"unit":"USD"}')
            with self.assertRaisesRegex(ValueError,'duplicate'):run(config,folder)
    def test_combined_paths(self):
        import robust
        f=read('results/forecast.json')
        w=[s['weight'] for s in f['scenarios']]
        x=[s['total'] for s in f['scenarios']]
        size=sum(self.book.values())
        t=f['choice']['table']
        quotes={k:v['premium'] for k,v in t.items()}
        combos=list(robust.portfolios(size,t,15e6))
        self.assertEqual(len(combos),f['robust']['feasible_combinations'])
        for names in combos:
            rec=[sum(m.cash(v,m.terms(size)[n]) for n in names) for v in x]
            self.assertTrue(all(0<=c<=v for c,v in zip(rec,x)))
            premium=sum(quotes[n] for n in names)
            self.assertLessEqual(premium,15e6)
            for side,cost in [('cedent',[v-c+premium for v,c in zip(x,rec)]),('reinsurer',[c-premium for c in rec])]:
                key=side+'_score'
                actual=m.risk(m.dist(cost,w),m.RISK)
                implied=t['none'][key]+sum(t[n][key]-t['none'][key] for n in names)
                self.assertAlmostEqual(actual,implied,4)
    def test_forecast_input(self):
        f=read('results/forecast.json')
        for s in f['scenarios']:
            self.assertAlmostEqual(sum(s['peril_usd'].values()),s['total'],5)
        self.assertEqual(f['quote_basis'],'simulated')
        self.assertEqual(f['year'],2027)
    def test_recompute_seller(self):
        with (ROOT/'results/years.csv').open() as file:
            rows=[r for r in csv.DictReader(file) if r['model']=='blend']
        for row in rows:
            y=int(row['year'])
            g=[sum(m.joint(m.year_vector(self.p,self.book,t))) for t in range(1989,y-1)]
            premium=m.prices(g,1e9)['middle_25']
            self.assertEqual(row['robust_sell'],'middle_25')
            self.assertAlmostEqual(float(row['robust_profit']),premium-.25*max(0,min(50e6,float(row['actual'])-50e6)),4)
if __name__=='__main__': unittest.main()
