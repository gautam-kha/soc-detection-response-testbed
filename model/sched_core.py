"""Parameterised version of the schedule comparison (same logic as schedule_compare.py),
used for the robustness study. Every phase, including the last, respects the budget B."""
import random
import numpy as np
from functools import lru_cache
import estate_model as M

ROADMAP=["PerimFW_IPS","Email_Web_GW","SIEM","EDR","MFA","PAM","NAC","MicroSeg",
         "NDR","XDR","SOAR","DLP","XferGuard"]
DET={"EDR","NDR","DLP"}

def base_instance():
    return dict(nodes=dict(M.NODES), seeds=dict(M.SEEDS), edges=dict(M.EDGES),
                controls={c.name: dict(cov=dict(c.coverage), d=c.disruption, req=set(c.requires))
                          for c in M.CONTROLS})

class Model:
    def __init__(self, inst, N=12000, seed=7):
        self.I=inst; self.N=N
        r=np.random.default_rng(seed)
        self.th={e: r.random(N) for e in inst['edges']}
        self.ALL=list(inst['controls'])
        self.D={k:v['d'] for k,v in inst['controls'].items()}
        self.REQ={k:v['req'] for k,v in inst['controls'].items()}
        self._cache={}
        self.R0=self.risk(frozenset())[0]
    def probs(self,S):
        p=dict(self.I['edges']); siem="SIEM" in S; xdr="XDR" in S; soar="SOAR" in S
        for cn in S:
            for e,eff in self.I['controls'][cn]['cov'].items():
                x=eff
                if cn in DET:
                    if siem: x=1-(1-x)*0.90
                    if soar: x=1-(1-x)*0.87
                    if xdr and cn in ("EDR","NDR"): x=1-(1-x)*0.80
                x=min(x,0.95); p[e]=p[e]*(1-x)
        return p
    def risk(self,S):
        p=self.probs(S); N=self.N; nodes=self.I['nodes']
        act={e:(self.th[e]<p[e]) for e in self.I['edges']}
        R=np.zeros(N); reach={n:np.zeros(N) for n in nodes}
        for s,w in self.I['seeds'].items():
            rc={n:np.zeros(N,bool) for n in nodes}; rc[s][:]=True
            for _ in range(len(nodes)):
                ch=False
                for (u,v) in self.I['edges']:
                    nw=rc[u]&act[(u,v)]&(~rc[v])
                    if nw.any(): rc[v]|=nw; ch=True
                if not ch: break
            for n,val in nodes.items():
                if n==s: continue
                R+=w*val*rc[n]; reach[n]+=w*rc[n]
        return R.mean(), {n:reach[n].mean() for n in nodes}
    def g(self,S):
        S=frozenset(S)
        if S not in self._cache: self._cache[S]=self.R0-self.risk(S)[0]
        return self._cache[S]

def run_single(m,pick,K,B):
    S=set(); curve=[]; phases=[]
    for _ in range(K):
        spent=0.0; A=[]
        while True:
            cand=[x for x in m.ALL if x not in S and m.REQ[x]<=S and spent+m.D[x]<=B]
            if not cand: break
            x=pick(S,cand)
            if x is None: break
            S.add(x); A.append(x); spent+=m.D[x]
        curve.append(m.g(S)); phases.append(A)
    return curve,phases

def greedy(m,score):
    def pick(S,cand):
        gs=m.g(S)
        val=lambda x:{'density':(m.g(S|{x})-gs)/m.D[x],'gain':m.g(S|{x})-gs,'cost':-m.D[x]}[score]
        best=max(cand,key=val)
        if score!='cost' and m.g(S|{best})-gs<=0: return None
        return best
    return pick

def roadmap(S,cand): return next((x for x in ROADMAP if x in cand),None)

def prereq_aware(m,K,B):
    S=set(); curve=[]; phases=[]
    for _ in range(K):
        spent=0.0; A=[]
        while True:
            bundles=[]
            for x in m.ALL:
                if x in S or not m.REQ[x]<=S: continue
                bundles.append((x,))
                for y in m.ALL:
                    if y not in S and y!=x and x in m.REQ[y] and m.REQ[y]<=S|{x}: bundles.append((x,y))
            best=None; bv=0.0; gs=m.g(S)
            for b in bundles:
                c=sum(m.D[z] for z in b)
                if spent+c>B: continue
                mg=m.g(S|set(b))-gs
                if mg>0 and mg/c>bv: bv=mg/c; best=b
            if best is None: break
            for z in best: S.add(z); A.append(z); spent+=m.D[z]
        curve.append(m.g(S)); phases.append(A)
    return curve,phases

def exact(m,K,B):
    @lru_cache(maxsize=None)
    def adds(S):
        out=set()
        def rec(cur,spent):
            out.add(frozenset(cur-S))
            for x in m.ALL:
                if x not in cur and m.REQ[x]<=cur and spent+m.D[x]<=B: rec(cur|{x},spent+m.D[x])
        rec(set(S),0.0); return tuple(out)
    @lru_cache(maxsize=None)
    def best(k,S):
        if k==K-1:
            bv=-1; bA=None
            for A in adds(S):
                v=m.g(S|A)
                if v>bv: bv=v; bA=A
            return bv,(tuple(sorted(bA)),)
        bv=-1; bp=None
        for A in adds(S):
            T=frozenset(S|A); v,p=best(k+1,T); v+=m.g(T)
            if v>bv: bv=v; bp=(tuple(sorted(A)),)+p
        return bv,bp
    _,op=best(0,frozenset()); S=set(); oc=[]
    for A in op: S|=set(A); oc.append(m.g(S))
    return oc,[list(a) for a in op]

def curves_from_phases(m,phases):
    S=set(); c=[]
    for A in phases: S|=set(A); c.append(m.g(S))
    return c

def check_feasible(m,phases,B):
    """Budget per phase, and a prerequisite-respecting installation order inside each phase."""
    S=set()
    for A in phases:
        if sum(m.D[x] for x in A)>B+1e-9: return False
        T=set(S); left=set(A)
        while left:
            ready={x for x in left if m.REQ[x]<=T}
            if not ready: return False
            T|=ready; left-=ready
        S=T
    return True

def all_methods(m,K,B,n_random=2000,rseed=3):
    out={}
    out['exact_optimum']=exact(m,K,B)
    out['prereq_aware_greedy']=prereq_aware(m,K,B)
    for nm,pk in [('density_greedy',greedy(m,'density')),('gain_only',greedy(m,'gain')),
                  ('cost_only',greedy(m,'cost')),('roadmap_order',roadmap)]:
        out[nm]=run_single(m,pk,K,B)
    rng=random.Random(rseed); cs=[]
    for _ in range(n_random):
        c,_=run_single(m,lambda S,cand: rng.choice(cand),K,B); cs.append(c)
    out['random']=np.array(cs)
    return out
