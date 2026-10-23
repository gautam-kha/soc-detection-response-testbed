"""
Formal model: disruption-constrained migration scheduling for an air-gapped,
leased-line defence-in-depth estate.

Risk metric = value-weighted attacker reachability (blast-radius) under an
Independent-Cascade (IC) propagation model, evaluated with common random
numbers (fixed live-edge samples) so that the security-gain function
g(S) = R(emptyset) - R(S) is monotone non-decreasing. Enabling controls
(SIEM, XDR, SOAR) have no standalone gain, so g is not submodular
(paper Sec. 6.3); the prerequisite-aware scheduler handles this.
"""
import numpy as np
from itertools import combinations

RNG = np.random.default_rng(20260619)

# ---------------------------------------------------------------------------
# 1. Estate graph (anonymised / generalised). Nodes = security zones/assets.
# ---------------------------------------------------------------------------
# value = asset criticality (mission impact if reached). Entry node has 0 value.
NODES = {
    "INET":        0.0,    # leased-line Internet entry (attacker start)
    "PERIM":       0.2,
    "DMZ":         0.3,
    "USERNET":     1.0,
    "ADMIN":       3.0,    # privileged admin zone
    "APPSRV":      3.0,
    "DBSRV":      40.0,    # regulated/research data store (crown jewel)
    "BACKUP":     25.0,
    "XFER":        2.0,    # governed transfer point (only bridge)
    "ENCLAVE":    30.0,    # air-gapped mission-critical network
    "ENCDATA":   100.0,    # mission-critical data (highest value)
}
ENTRY = "INET"

# Assume-breach seed distribution (zero-trust premise): the adversary may begin
# at the external entry OR inside, reflecting phishing landings, malicious
# insiders and supply-chain/vendor implants. Weights sum to 1.
SEEDS = {
    "INET":    0.50,   # external, via the leased line
    "USERNET": 0.25,   # phishing / insider workstation
    "ADMIN":   0.10,   # privileged-credential compromise / malicious insider
    "APPSRV":  0.15,   # supply-chain / third-party vendor implant
}

# Directed feasible movement edges with BASELINE per-edge compromise prob p0.
# (perimeter-centric baseline: strong boundary, weak interior, bridge physically rare)
EDGES = {
    ("INET","PERIM"):    0.55,
    ("PERIM","DMZ"):     0.50,
    ("DMZ","USERNET"):   0.55,   # initial access to user net
    ("USERNET","ADMIN"): 0.60,   # soft interior: easy lateral / cred theft
    ("USERNET","APPSRV"):0.60,
    ("ADMIN","APPSRV"):  0.60,
    ("ADMIN","BACKUP"):  0.55,
    ("APPSRV","DBSRV"):  0.60,
    ("APPSRV","XFER"):   0.35,   # toward the air-gap bridge
    ("ADMIN","XFER"):    0.32,
    ("XFER","ENCLAVE"):  0.12,   # physically controlled cross-domain step (rare)
    ("ENCLAVE","ENCDATA"):0.65,
}

# ---------------------------------------------------------------------------
# 2. On-premises control catalogue (air-gap feasibility: NO cloud controls).
#    Each control: per-edge multiplicative risk reduction on its coverage set,
#    a disruption weight (operational impact of deploying on a live estate),
#    and a phase-eligibility (some controls require prior telemetry).
#    eff values are illustrative settings (params.py lists the public figures
#    consulted when choosing them).
# ---------------------------------------------------------------------------
class Control:
    def __init__(self, name, coverage, disruption, requires=()):
        self.name = name
        self.coverage = coverage      # dict edge -> effectiveness in [0,1)
        self.disruption = disruption  # >0
        self.requires = set(requires) # control names that must precede

CONTROLS = [
    Control("PerimFW_IPS",  {("INET","PERIM"):0.55,("PERIM","DMZ"):0.50}, 1.0),
    Control("Email_Web_GW", {("DMZ","USERNET"):0.55}, 1.0),
    Control("SIEM",         {}, 2.0),  # enabler: boosts detection-based controls (modelled in apply)
    Control("EDR",          {("USERNET","ADMIN"):0.55,("USERNET","APPSRV"):0.55,
                              ("ADMIN","APPSRV"):0.45,("APPSRV","DBSRV"):0.40,
                              ("ENCLAVE","ENCDATA"):0.45}, 1.5, requires=("SIEM",)),
    Control("NDR",          {("USERNET","ADMIN"):0.40,("USERNET","APPSRV"):0.40,
                              ("ADMIN","APPSRV"):0.40,("APPSRV","DBSRV"):0.35,
                              ("APPSRV","XFER"):0.30}, 1.5, requires=("SIEM",)),
    Control("NAC",          {("USERNET","ADMIN"):0.45,("USERNET","APPSRV"):0.45}, 3.0),
    Control("MicroSeg",     {("APPSRV","DBSRV"):0.55,("ADMIN","BACKUP"):0.45,
                              ("APPSRV","XFER"):0.45,("ADMIN","XFER"):0.45}, 3.5),
    Control("PAM",          {("ADMIN","APPSRV"):0.55,("ADMIN","BACKUP"):0.55,
                              ("ADMIN","XFER"):0.45}, 2.0),
    Control("MFA",          {("USERNET","ADMIN"):0.50,("ADMIN","APPSRV"):0.40}, 1.0),
    Control("DLP",          {("APPSRV","DBSRV"):0.35,("ENCLAVE","ENCDATA"):0.40}, 1.5),
    Control("XDR",          {}, 1.5, requires=("EDR","NDR")),   # correlation booster
    Control("XferGuard",    {("XFER","ENCLAVE"):0.55}, 2.5),     # transfer-point controls
    Control("SOAR",         {}, 2.0, requires=("SIEM",)),        # containment booster
]
CMAP = {c.name:c for c in CONTROLS}

# Booster semantics (modelling assumptions, not measured): for the detection controls
# EDR, NDR and DLP, the residual failure probability (1 - eff) is multiplied by 0.90 when
# the SIEM is deployed and by 0.87 when SOAR is deployed; for EDR and NDR it is also
# multiplied by 0.80 when XDR is deployed. Effectiveness is capped at 0.95.
DETECTION_CONTROLS = {"EDR","NDR","DLP"}

def effective_edge_probs(S):
    """Return per-edge compromise prob given deployed control-name set S."""
    p = dict(EDGES)
    siem = "SIEM" in S
    xdr  = "XDR" in S
    soar = "SOAR" in S
    for cname in S:
        c = CMAP[cname]
        for e, eff in c.coverage.items():
            e_eff = eff
            if cname in DETECTION_CONTROLS:
                if siem: e_eff = 1-(1-e_eff)*0.90   # SIEM correlation lifts detection
                if soar: e_eff = 1-(1-e_eff)*0.87
                if xdr and cname in ("EDR","NDR"): e_eff = 1-(1-e_eff)*0.80
            e_eff = min(e_eff, 0.95)
            p[e] = p[e]*(1-e_eff)
    return p

# ---------------------------------------------------------------------------
# 3. Risk via common-random-number live-edge sampling (makes g monotone).
# ---------------------------------------------------------------------------
def sample_thresholds(n_samples, seed=7):
    r = np.random.default_rng(seed)
    return {e: r.random(n_samples) for e in EDGES}   # u_e ~ U(0,1) per sample

def risk(S, thresholds, n_samples):
    """Value-weighted expected reachability R(S) from ENTRY only, under fixed live-edge samples."""
    p = effective_edge_probs(set(S))
    adj = {}
    for (u,v) in EDGES: adj.setdefault(u,[]).append(v)
    val = NODES
    acc = np.zeros(n_samples)
    edge_active = {e: (thresholds[e] < p[e]) for e in EDGES}
    for s in range(n_samples):
        seen = {ENTRY}
        stack=[ENTRY]
        while stack:
            u=stack.pop()
            for v in adj.get(u,[]):
                if v not in seen and edge_active[(u,v)][s]:
                    seen.add(v); stack.append(v)
        acc[s] = sum(val[n] for n in seen if n!=ENTRY)
    return acc.mean()

def risk_fast(S, thresholds, n_samples):
    """Value-weighted expected reachability R(S), averaged over the assume-breach
    seed distribution SEEDS, using fixed live-edge samples (common random numbers).
    The start node itself is not counted (a != s in Eq. (1) of the paper)."""
    p = effective_edge_probs(set(S))
    active = {e:(thresholds[e] < p[e]) for e in EDGES}
    adj=[]
    for (u,v) in EDGES: adj.append((u,v))
    R = np.zeros(n_samples)
    node_reach = {n: np.zeros(n_samples) for n in NODES}
    for seed, w in SEEDS.items():
        reached = {n: np.zeros(n_samples, dtype=bool) for n in NODES}
        reached[seed][:] = True
        for _ in range(len(NODES)):
            changed=False
            for (u,v) in adj:
                newly = reached[u] & active[(u,v)] & (~reached[v])
                if newly.any():
                    reached[v] |= newly; changed=True
            if not changed: break
        for n,val in NODES.items():
            if n==seed: continue
            R += w*val*reached[n]
            node_reach[n] += w*reached[n].astype(float)
    return R.mean(), {n: node_reach[n].mean() for n in NODES}

R_EMPTY = None
def gain(S, thresholds, n_samples):
    global R_EMPTY
    if R_EMPTY is None:
        R_EMPTY,_ = risk_fast([], thresholds, n_samples)
    r,_ = risk_fast(S, thresholds, n_samples)
    return R_EMPTY - r

if __name__=="__main__":
    N = 12000   # same sample count as the paper (Sec. 6.1, Sec. 7.1)
    th = sample_thresholds(N)
    r0,reach0 = risk_fast([], th, N)
    rAll,reachAll = risk_fast([c.name for c in CONTROLS], th, N)
    print(f"Baseline risk R0 = {r0:.3f}")
    print(f"Full-stack risk  = {rAll:.3f}  ({100*(r0-rAll)/r0:.1f}% reduction)")
    print("Baseline vs full-stack reach probability of high-value nodes:")
    for n in ("DBSRV","BACKUP","ENCLAVE","ENCDATA"):
        print(f"  {n:8s} baseline={100*reach0[n]:.2f}%  full={100*reachAll[n]:.2f}%")
