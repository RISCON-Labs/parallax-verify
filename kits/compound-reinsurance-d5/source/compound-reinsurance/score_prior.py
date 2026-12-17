"""Prospective scoring only. Run on an archived pair of 2027 USDA zip files, no refit."""
from pathlib import Path
import json, sys
import prepare, model

def score(folder,expected):
    file=prepare.ROOT/'results/forecast.json'
    if prepare.digest(file)!=expected:raise ValueError('forecast hash mismatch')
    f=json.loads(file.read_text())
    prepare.RAW=Path(folder)
    row,checks=prepare.aggregate(2027)
    b=f['portfolio']['liability']
    actual=model.joint(model.year_vector({'years':{'2027':row}},b,2027))
    gross=sum(actual)
    distro=f['forecasts']['blend']
    obs=model.compound(actual,sum(b.values()))
    return dict(actual_usd=gross,observed=obs,correct=(obs==(distro['compound_probability']>=.5)),
                brier=(obs-distro['compound_probability'])**2,abs_error=abs(gross-distro['mean']),
                inside_80=distro['p10']<=gross<=distro['p90'],
                crps=model.crps([s['total'] for s in f['scenarios']],[s['weight'] for s in f['scenarios']],gross),
                sources={k:prepare.digest(Path(folder)/(k+'_2027.zip')) for k in ('sobcov','colsom')})
if __name__=='__main__': print(json.dumps(score(*sys.argv[1:]),indent=2))
