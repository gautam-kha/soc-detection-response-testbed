"""Robustness study for the schedule comparison (paper Sec. 7.1, Table 5).
(1) 100 perturbed instances x budgets B = 3, 4, 5 (K = 7): asset values, edge probabilities,
    control effects and disruption weights each multiplied by an independent U(0.75, 1.25) factor.
Usage (runs in chunks; about 15 min in total on 2 cores):
    python3 robustness.py 3.0 0 100     # budget B, first and last variant index
    python3 robustness.py 4.0 0 100
    python3 robustness.py 5.0 0 100
    python3 robustness.py agg           # writes robustness_results.json
Independent-sample, Monte Carlo and transfer-exposure checks are in checks.py."""
import json, copy, random, sys, time
import numpy as np
from multiprocessing import Pool
import sched_core as C

METHODS=['exact_optimum','prereq_aware_greedy','density_greedy','gain_only','roadmap_order','cost_only']
K=7

def perturb(i):
    r=random.Random(1000+i); I=copy.deepcopy(C.base_instance()); f=lambda: r.uniform(0.75,1.25)
    for n in I['nodes']: I['nodes'][n]*=f()
    for e in I['edges']: I['edges'][e]=min(0.95,I['edges'][e]*f())
    for c in I['controls'].values():
        for e in c['cov']: c['cov'][e]=min(0.95,c['cov'][e]*f())
        c['d']*=f()
    return I

def summarise(m,o):
    opt=sum(o['exact_optimum'][0]); res={}
    for k in METHODS:
        cv=o[k][0]; res[k]={'pct_opt':100*sum(cv)/opt,'ph1':100*cv[0]/m.R0,
                            'feasible':C.check_feasible(m,o[k][1],B_CUR[0])}
    rnd=o['random']; res['random']={'pct_opt':100*rnd.sum(1).mean()/opt,'ph1':100*rnd[:,0].mean()/m.R0}
    return res

B_CUR=[None]
def job(args):
    i,B=args; B_CUR[0]=B
    m=C.Model(perturb(i)); o=C.all_methods(m,K,B,n_random=200,rseed=i)
    r=summarise(m,o); r['instance']=i; r['B']=B; return r

def aggregate(runs):
    agg={}
    for B in (3.0,4.0,5.0):
        rs=[r for r in runs if r['B']==B]; a={}
        for k in METHODS+['random']:
            v=np.array([r[k]['pct_opt'] for r in rs]); p1=np.array([r[k]['ph1'] for r in rs])
            a[k]={'mean':round(v.mean(),1),'min':round(v.min(),1),'p5':round(np.percentile(v,5),1),'ph1_mean':round(p1.mean(),1)}
        pa=np.array([r['prereq_aware_greedy']['pct_opt'] for r in rs])
        for k in ['density_greedy','roadmap_order','gain_only','cost_only']:
            v=np.array([r[k]['pct_opt'] for r in rs])
            a['share_pa_ge_'+k]=round(100*np.mean(pa>=v-1e-9),1)
        a['all_feasible']=bool(all(r[k]['feasible'] for r in rs for k in METHODS))
        agg[str(B)]=a
    return agg

if __name__=='__main__':
    import os
    if sys.argv[1]=='agg':
        runs=[]
        import glob
        for f in sorted(glob.glob('part_B*.json')): runs+=json.load(open(f))
        agg=aggregate(runs)
        json.dump({'aggregate':agg,'runs':runs},open('robustness_results.json','w'),indent=1,default=float)
        print(json.dumps(agg,indent=1))
    else:
        B=float(sys.argv[1]); i0,i1=int(sys.argv[2]),int(sys.argv[3]); t=time.time()
        with Pool(2) as p: runs=p.map(job,[(i,B) for i in range(i0,i1)],chunksize=1)
        json.dump(runs,open('part_B%s_%03d.json'%(B,i0),'w'),default=float); print('B',B,i0,i1,'time',round(time.time()-t))
