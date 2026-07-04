"""Validate submodularity + (1-1/e) bound, and run the phased scheduler."""
import numpy as np, itertools, json
import estate_model as M

N=12000
TH = M.sample_thresholds(N, seed=7)

# ---- coverage-only gain (no boosters) : the formally-analysed core model ----
def eprobs_core(S):
    p=dict(M.EDGES)
    for cn in S:
        for e,eff in M.CMAP[cn].coverage.items():
            p[e]=p[e]*(1-min(eff,0.95))
    return p
def risk_core(S):
    p=eprobs_core(set(S))
    active={e:(TH[e]<p[e]) for e in M.EDGES}
    adj=list(M.EDGES)
    R=np.zeros(N)
    for seed,w in M.SEEDS.items():
        reached={n:np.zeros(N,bool) for n in M.NODES}; reached[seed][:]=True
        for _ in range(len(M.NODES)):
            ch=False
            for (u,v) in adj:
                nw=reached[u]&active[(u,v)]&(~reached[v])
                if nw.any(): reached[v]|=nw; ch=True
            if not ch: break
        for n,val in M.NODES.items():
            if n!=seed: R+=w*val*reached[n]
    return R.mean()
R0=risk_core([])
from functools import lru_cache
@lru_cache(maxsize=None)
def _rc(fs): return risk_core(set(fs))
def g_core(S): return R0-_rc(frozenset(S))

# coverage-only controls (exclude pure boosters with empty coverage)
COVER_CONTROLS=[c.name for c in M.CONTROLS if c.coverage]
rng=np.random.default_rng(1)

# ---------- 1. Submodularity test ----------
viol=0; tests=2000; maxv=0.0
names=COVER_CONTROLS
for _ in range(tests):
    k=rng.integers(0,len(names)-1)
    T=set(rng.choice(names,size=k+1,replace=False))
    S=set(rng.choice(list(T),size=rng.integers(0,len(T)+1) if len(T)>0 else 0,replace=False)) if T else set()
    S=set(list(S))
    rest=[x for x in names if x not in T]
    if not rest: continue
    x=rng.choice(rest)
    mS=g_core(S|{x})-g_core(S)
    mT=g_core(T|{x})-g_core(T)
    if mS < mT-1e-9:
        viol+=1; maxv=max(maxv, mT-mS)
print(f"[Submodularity] tests={tests} violations={viol} max_violation={maxv:.4e}")

# Monotonicity
mono_ok=True
for _ in range(500):
    k=rng.integers(0,len(names))
    S=set(rng.choice(names,size=k,replace=False)) if k>0 else set()
    rest=[x for x in names if x not in S]
    if not rest: continue
    x=rng.choice(rest)
    if g_core(S|{x})-g_core(S) < -1e-9: mono_ok=False
print(f"[Monotonicity] non-decreasing holds: {mono_ok}")

# ---------- 2. Budgeted greedy vs brute-force OPT ----------
DIS={c.name:c.disruption for c in M.CONTROLS if c.coverage}
def greedy_budget(B):
    S=set(); spent=0
    while True:
        best=None;bestden=0
        for x in names:
            if x in S: continue
            if spent+DIS[x]>B: continue
            den=(g_core(S|{x})-g_core(S))/DIS[x]
            if den>bestden: bestden=den;best=x
        if best is None: break
        S.add(best); spent+=DIS[best]
    return S,g_core(S)
def opt_budget(B):
    best=set();bg=0
    for r in range(len(names)+1):
        for combo in itertools.combinations(names,r):
            if sum(DIS[x] for x in combo)<=B:
                gv=g_core(set(combo))
                if gv>bg: bg=gv;best=set(combo)
    return best,bg
print("\n[Budgeted greedy vs OPT]  (1-1/e=0.632)")
ratios=[]
budget_rows=[]
for B in [3,5,7,9,11,13,15]:
    _,gg=greedy_budget(B); _,go=opt_budget(B)
    ratio=gg/go if go>0 else 1
    ratios.append(ratio)
    budget_rows.append((B,round(gg,3),round(go,3),round(ratio,3)))
    print(f"  B={B:2d}  greedy={gg:6.3f}  OPT={go:6.3f}  ratio={ratio:.3f}")
print(f"  min ratio={min(ratios):.3f}  (bound requires >=0.632)")

# ---------- 3. Phased scheduler (7 phases, per-phase disruption budget) ----------
ALL=[c.name for c in M.CONTROLS]
DISA={c.name:c.disruption for c in M.CONTROLS}
REQ={c.name:c.requires for c in M.CONTROLS}
# use full model (with boosters) for the deployment schedule
@lru_cache(maxsize=None)
def _rf(fs):
    r,_=M.risk_fast(list(fs),TH,N); return r
def g_full(S):
    if M.R_EMPTY is None:
        M.R_EMPTY,_=M.risk_fast([],TH,N)
    return M.R_EMPTY-_rf(frozenset(S))
def feasible(x,S): return REQ[x].issubset(S)
def schedule(K=7,B=4.0):
    S=set(); order=[]; curve=[]; phases=[]
    for ph in range(K):
        spent=0; thisphase=[]
        while True:
            best=None;bestden=0
            for x in ALL:
                if x in S or not feasible(x,S): continue
                if spent+DISA[x]>B: continue
                den=(g_full(S|{x})-g_full(S))/DISA[x]
                if den>bestden: bestden=den;best=x
            if best is None: break
            S.add(best);order.append(best);thisphase.append(best);spent+=DISA[best]
        phases.append(thisphase); curve.append(g_full(S))
    # deploy any remaining (requires satisfied) in final sweep
    for x in ALL:
        if x not in S and feasible(x,S):
            S.add(x);order.append(x);phases[-1].append(x)
    curve[-1]=g_full(S)
    return order,phases,curve
order,phases,curve=schedule()
Gmax=g_full(set(ALL))
print("\n[Phased migration schedule]  (per-phase disruption budget B=4.0)")
for i,(ph,cg) in enumerate(zip(phases,curve),1):
    print(f"  Phase {i}: {', '.join(ph):55s} cum-gain={cg:.3f} ({100*cg/R0:.1f}% of baseline risk removed)")
print(f"  Full-stack max gain = {Gmax:.3f}")

# area-under-curve objective vs random orderings
def area_of_order(ordr,K=7,B=4.0):
    S=set();idx=0;curve=[]
    seq=list(ordr)
    for ph in range(K):
        spent=0
        while idx<len(seq):
            x=seq[idx]
            if not feasible(x,S): 
                # skip to a feasible one
                moved=False
                for j in range(idx,len(seq)):
                    if feasible(seq[j],S) and spent+DISA[seq[j]]<=B:
                        seq[idx],seq[j]=seq[j],seq[idx];moved=True;break
                if not moved: break
            if spent+DISA[seq[idx]]>B: break
            S.add(seq[idx]);spent+=DISA[seq[idx]];idx+=1
        curve.append(g_full(S))
    return sum(curve)
area_greedy=sum(curve)
rng2=np.random.default_rng(3)
rand_areas=[]
for _ in range(80):
    perm=list(rng2.permutation(ALL))
    rand_areas.append(area_of_order(perm))
print(f"\n[Area-under-gain-curve]  greedy={area_greedy:.2f}  "
      f"random mean={np.mean(rand_areas):.2f}  random max={np.max(rand_areas):.2f}")
print(f"  greedy percentile vs random = {100*np.mean([area_greedy>=a for a in rand_areas]):.1f}%")

# save results
out=dict(R0=R0, Gfull=Gmax, submod_violations=viol, submod_maxviol=maxv,
         mono_ok=mono_ok, budget_rows=budget_rows, min_ratio=min(ratios),
         phases=phases, curve=[round(c,3) for c in curve],
         area_greedy=round(area_greedy,2), area_rand_mean=round(float(np.mean(rand_areas)),2),
         area_rand_max=round(float(np.max(rand_areas)),2))
json.dump(out, open("results.json","w"), indent=2)
print("\nsaved results.json")
