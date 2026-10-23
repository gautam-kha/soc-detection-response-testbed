"""(a) Monte Carlo error of the baseline risk; (b) independent-sample re-evaluation of the
base-instance schedules; (c) transfer-exposure scenarios. Writes checks_results.json."""
import json, copy, numpy as np
import sched_core as C
K,B=7,4.0
out={}
base=C.base_instance()
# (a) standard error of R0 with 12,000 samples
m=C.Model(base); N=m.N
p=m.probs(frozenset()); act={e:(m.th[e]<p[e]) for e in base['edges']}
R=np.zeros(N)
for s,w in base['seeds'].items():
    rc={n:np.zeros(N,bool) for n in base['nodes']}; rc[s][:]=True
    for _ in range(len(base['nodes'])):
        ch=False
        for (u,v) in base['edges']:
            nw=rc[u]&act[(u,v)]&(~rc[v])
            if nw.any(): rc[v]|=nw; ch=True
        if not ch: break
    for n,val in base['nodes'].items():
        if n!=s: R+=w*val*rc[n]
out['R0']=float(R.mean()); out['R0_se']=float(R.std(ddof=1)/np.sqrt(N)); out['R0_rel_se_pct']=100*out['R0_se']/out['R0']
# (b) schedules chosen on seed-7 samples, re-evaluated on 40,000 fresh samples (seed 2027)
o=C.all_methods(m,K,B,n_random=0)
m2=C.Model(base,N=40000,seed=2027)
opt_new=sum(C.curves_from_phases(m2,o['exact_optimum'][1]))
re={}
for k in ['exact_optimum','prereq_aware_greedy','density_greedy','gain_only','roadmap_order','cost_only']:
    c=C.curves_from_phases(m2,o[k][1])
    re[k]={'pct_opt':round(100*sum(c)/opt_new,1),'ph1':round(100*c[0]/m2.R0,1),'ph3':round(100*c[2]/m2.R0,1)}
re['full_stack_removed']=round(100*m2.g(set(m2.ALL))/m2.R0,1)
out['independent_samples']=re
# (c) scenarios
def scen(name,mod):
    I=copy.deepcopy(base); mod(I); mm=C.Model(I)
    oc,op=C.exact(mm,K,B); pc,pp=C.prereq_aware(mm,K,B)
    ph=lambda phases: next(i+1 for i,a in enumerate(phases) if 'XferGuard' in a) if any('XferGuard' in a for a in phases) else None
    _,reach=mm.risk(frozenset())
    return {'scenario':name,'xfer_phase_opt':ph(op),'xfer_phase_pa':ph(pp),
            'pa_pct_opt':round(100*sum(pc)/sum(oc),1),'encdata_reach_base_pct':round(100*reach['ENCDATA'],2),
            'opt_phases':op,'pa_phases':pp}
def s_import(I):
    for k in I['seeds']: I['seeds'][k]*=0.9
    I['seeds']['XFER']=0.10
def s_exposure(I): I['edges'][('XFER','ENCLAVE')]=0.40
def s_enclave(I):
    for k in I['seeds']: I['seeds'][k]*=0.95
    I['seeds']['ENCLAVE']=0.05
def s_none(I): pass
out['scenarios']=[scen('base',s_none),scen('compromised import (10% of breaches start at the transfer point)',s_import),
                  scen('higher transfer exposure (step into enclave 0.12 -> 0.40)',s_exposure),
                  scen('enclave foothold (5% of breaches start inside the enclave)',s_enclave)]
json.dump(out,open('checks_results.json','w'),indent=1,default=float)
print(json.dumps({k:v for k,v in out.items() if k!='scenarios'},indent=1))
for s in out['scenarios']: print(s['scenario'],s['xfer_phase_opt'],s['xfer_phase_pa'],s['pa_pct_opt'],s['encdata_reach_base_pct'])
