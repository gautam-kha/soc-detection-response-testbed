import numpy as np, json, random
import estate_model as M
from functools import lru_cache
N=12000; TH=M.sample_thresholds(N,seed=7)
ALL=[c.name for c in M.CONTROLS]
DISA={c.name:c.disruption for c in M.CONTROLS}
REQ={c.name:c.requires for c in M.CONTROLS}
if M.R_EMPTY is None: M.R_EMPTY,_=M.risk_fast([],TH,N)
@lru_cache(maxsize=None)
def _rf(fs): return M.risk_fast(list(fs),TH,N)[0]
def g(S): return M.R_EMPTY-_rf(frozenset(S))
def feasible(x,S): return REQ[x].issubset(S)
R0=M.R_EMPTY

def adaptive(score, K=7, B=4.0, rng=None):
    """Deploy controls phase-by-phase using score(x,S); return area-under-gain-curve and final gain."""
    S=set(); curve=[]
    for ph in range(K):
        spent=0
        while True:
            cand=[x for x in ALL if x not in S and feasible(x,S) and spent+DISA[x]<=B]
            if not cand: break
            if score=='random':
                x=rng.choice(cand)
            else:
                best=None;bv=-1e9
                for x in cand:
                    mg=g(S|{x})-g(S)
                    v={'density':mg/DISA[x],'gain':mg,'cost':-DISA[x]}[score]
                    if v>bv: bv=v;best=x
                x=best
                if score in('density','gain') and (g(S|{x})-g(S))<=0: break
            S.add(x); spent+=DISA[x]
        curve.append(g(S))
    # deploy any remaining feasible (final sweep) so all methods reach full stack
    for x in ALL:
        if x not in S and feasible(x,S): S.add(x)
    curve[-1]=g(S)
    return sum(curve), curve, g(S)

res={}
for name in ['density','gain','cost']:
    area,curve,gf=adaptive(name)
    res[name]={'area':round(area,2),'final_gain':round(gf,2),'curve':[round(c,3) for c in curve]}
# random distribution
rng=random.Random(3); rand_areas=[]
for _ in range(60):
    a,_,_=adaptive('random',rng=rng); rand_areas.append(a)
res['random']={'area_mean':round(float(np.mean(rand_areas)),2),'area_std':round(float(np.std(rand_areas)),2),
               'area_min':round(float(np.min(rand_areas)),2),'area_max':round(float(np.max(rand_areas)),2)}
res['R0']=round(R0,2)
# normalise areas as % of greedy(density)
gd=res['density']['area']
for k in ['density','gain','cost']: res[k]['pct_of_greedy']=round(100*res[k]['area']/gd,1)
res['random']['pct_of_greedy_mean']=round(100*res['random']['area_mean']/gd,1)
json.dump(res, open('ordering_results.json','w'), indent=2)
print(json.dumps(res,indent=2))
