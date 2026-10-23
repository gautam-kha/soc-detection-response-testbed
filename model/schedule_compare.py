"""Schedule comparison for the COMS2 paper (Sec. 6-7).
Same estate model, budget B=4.0 per phase, K=7 phases, 12,000 live-edge samples (seed 7).
Methods: exact optimum (dynamic programming), prerequisite-aware density greedy (proposed),
plain density greedy, gain-only greedy, cost-only greedy, roadmap priority order (first-fit),
and 2,000 random feasible schedules. Objective: area under the cumulative-gain curve.
Every phase, including the last, must respect the per-phase budget B."""
import sys, json, random
import numpy as np
from functools import lru_cache
sys.path.insert(0, '.')
import estate_model as M
N=12000; TH=M.sample_thresholds(N, seed=7); K=7; B=4.0
ALL=[c.name for c in M.CONTROLS]; D={c.name:c.disruption for c in M.CONTROLS}
REQ={c.name:c.requires for c in M.CONTROLS}
R0,_=M.risk_fast([],TH,N)
@lru_cache(maxsize=None)
def _rf(fs): return M.risk_fast(list(fs),TH,N)[0]
def g(S): return R0-_rf(frozenset(S))

def finish(S, curve):
    # Every phase, including the last, respects the budget B. Controls that do not
    # fit within K phases stay undeployed (this happens only for some baselines).
    return curve

def run_single(pick):
    S=set(); curve=[]; phases=[]
    for _ in range(K):
        spent=0.0; A=[]
        while True:
            cand=[x for x in ALL if x not in S and REQ[x]<=S and spent+D[x]<=B]
            if not cand: break
            x=pick(S,cand)
            if x is None: break
            S.add(x); A.append(x); spent+=D[x]
        curve.append(g(S)); phases.append(A)
    return finish(S,curve), phases

def greedy(score):
    def pick(S,cand):
        best=max(cand, key=lambda x: {'density':(g(S|{x})-g(S))/D[x],'gain':g(S|{x})-g(S),'cost':-D[x]}[score])
        if score!='cost' and g(S|{best})-g(S)<=0: return None
        return best
    return pick

ROADMAP=["PerimFW_IPS","Email_Web_GW","SIEM","EDR","MFA","PAM","NAC","MicroSeg",
         "NDR","XDR","SOAR","DLP","XferGuard"]
def roadmap(S,cand): return next((x for x in ROADMAP if x in cand), None)

def prereq_aware():
    """Density greedy whose candidates also include a control bundled with one dependent
    (e.g. SIEM+EDR), so enabling controls with no standalone gain are not deferred."""
    S=set(); curve=[]; phases=[]
    for _ in range(K):
        spent=0.0; A=[]
        while True:
            bundles=[]
            for x in ALL:
                if x in S or not REQ[x]<=S: continue
                bundles.append((x,))
                for y in ALL:
                    if y not in S and y!=x and x in REQ[y] and REQ[y]<=S|{x}: bundles.append((x,y))
            best=None; bv=0.0
            for b in bundles:
                c=sum(D[z] for z in b)
                if spent+c>B: continue
                mg=g(S|set(b))-g(S)
                if mg>0 and mg/c>bv: bv=mg/c; best=b
            if best is None: break
            for z in best: S.add(z); A.append(z); spent+=D[z]
        curve.append(g(S)); phases.append(A)
    return finish(S,curve), phases

def adds(S):
    out=set()
    def rec(cur,spent):
        out.add(frozenset(cur-S))
        for x in ALL:
            if x not in cur and REQ[x]<=cur and spent+D[x]<=B: rec(cur|{x},spent+D[x])
    rec(set(S),0.0); return out
@lru_cache(maxsize=None)
def best(k,S):
    if k==K-1:
        bv=-1; bA=None
        for A in adds(S):
            v=g(S|A)
            if v>bv: bv=v; bA=A
        return bv,(tuple(sorted(bA)),)
    bv=-1; bp=None
    for A in adds(S):
        T=frozenset(S|A); v,p=best(k+1,T); v+=g(T)
        if v>bv: bv=v; bp=(tuple(sorted(A)),)+p
    return bv,bp

out={'R0':R0}
ov,op=best(0,frozenset()); S=set(); oc=[]
for A in op: S|=set(A); oc.append(g(S))
out['exact_optimum']={'curve':oc,'phases':[list(a) for a in op]}
c,p=prereq_aware(); out['prereq_aware_greedy']={'curve':c,'phases':p}
for nm,pk in [('density_greedy',greedy('density')),('gain_only',greedy('gain')),
              ('cost_only',greedy('cost')),('roadmap_order',roadmap)]:
    c,p=run_single(pk); out[nm]={'curve':c,'phases':p}
rng=random.Random(3); curves=[]
for _ in range(2000):
    c,_=run_single(lambda S,cand: rng.choice(cand)); curves.append(c)
curves=np.array(curves); areas=curves.sum(1)
out['random_2000']={'curve':list(curves.mean(0)),'p5':list(np.percentile(curves,5,0)),
                    'p95':list(np.percentile(curves,95,0)),'areas':list(areas)}
opt=sum(oc)
summary={}
for k in ['exact_optimum','prereq_aware_greedy','density_greedy','gain_only','roadmap_order','cost_only','random_2000']:
    cv=out[k]['curve']; a=sum(cv)
    pct=[100*v/R0 for v in cv]
    ph90=next((i+1 for i,v in enumerate(pct) if v>=90), None)
    summary[k]={'area':round(a,2),'pct_of_optimum':round(100*a/opt,1),
                'phase1_removed_pct':round(pct[0],1),'phase3_removed_pct':round(pct[2],1),'first_phase_ge90':ph90}
pa=sum(out['prereq_aware_greedy']['curve']); dg=sum(out['density_greedy']['curve'])
summary['random_2000']['share_below_prereq_aware_pct']=round(100*float((areas<pa).mean()),1)
summary['random_2000']['share_below_density_pct']=round(100*float((areas<dg).mean()),1)
summary['random_2000']['area_mean_pm_sd']=f"{areas.mean():.2f} +/- {areas.std():.2f}"
summary['full_stack_removed_pct']=round(100*out['exact_optimum']['curve'][-1]/R0,1)
out['summary']=summary
json.dump(out,open('schedule_results.json','w'),indent=1,default=float)
print(json.dumps(summary,indent=1))
print("PA phases",out['prereq_aware_greedy']['phases'])
print("OPT phases",out['exact_optimum']['phases'])
