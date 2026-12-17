"""Read-only actuarial research input. Never feed forecasts to settlement evidence."""
import hashlib, json
from pathlib import Path
BASE=Path(__file__).resolve().parents[4]/'Vericull/research/compound-reinsurance/results'
PIN='78e0a2f248607cdda11ab7737ab3743bf24dd1f18ae83a939d0caab21bccd260'

def read_forecast(folder=BASE):
    manifest=(folder/'hashes.json').read_bytes()
    if hashlib.sha256(manifest).hexdigest()!=PIN:raise ValueError('unexpected release')
    hashes=json.loads(manifest)
    data={}
    for name in ('forecast.json','scores.json','reconciliation.json','years.csv'):
        raw=(folder/name).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=hashes[name]:raise ValueError(name)
        if name.endswith('.json'):data[name]=json.loads(raw)
    p=data['forecast.json']
    if (p['purpose']!='research_only' or p['actual_bank_or_settlement'] is not False
        or p['schema']!='actuarial.compound.v1' or max(p['training_years'])>p['year']-2):
        raise ValueError('scope')
    return {'forecast':p,'development':data['scores.json'],'audit':data['reconciliation.json']}
if __name__=='__main__':print(json.dumps(read_forecast(),ensure_ascii=False,allow_nan=False))
