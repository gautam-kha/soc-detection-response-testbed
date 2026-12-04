"""Extended checks added for the camera-ready version (paper Sec. 7.1).
(1) topology: random estates with a different graph, values, coverage and disruption weights;
(2) scale: runtime of the exact search and of the proposed scheduler as the number of controls grows;
(3) scenarios: base estate with lower/higher attack-step probabilities, different disruption
    weights and a changed prerequisite structure.
Usage:
    python3 extended_checks.py topology 0 50     # random estates 0..49, B = 3, 4, 5
    python3 extended_checks.py scale 0 0 4; scale 2 0 4; scale 4 0 4   # 13, 15, 17 controls, 4 estates
    python3 extended_checks.py scale_greedy                            # 19-31 controls, greedy only
    python3 extended_checks.py scenarios
    python3 extended_checks.py agg               # writes extended_results.json
    python3 extended_checks.py bundle_fit        # adds the bundle-fit failure analysis
All instances use K = 7 and the same samplers, methods and feasibility check as sched_core.py."""
import json, copy, random, sys, time, glob
import numpy as np
from multiprocessing import Pool
import sched_core as C

K = 7
METHODS = ['exact_optimum', 'prereq_aware_greedy', 'density_greedy', 'gain_only', 'roadmap_order', 'cost_only']

# ------------------------------------------------------------------ random estates
def random_instance(i, extra_controls=0):
    """Layered estate: entry -> perimeter -> DMZ -> user zone -> 4-7 interior zones (random DAG)
    -> transfer point -> enclave -> enclave data. Interior edges, values, seeds, control coverage
    and disruption weights are drawn at random; the 13 control types keep their roles and
    prerequisites (SIEM before EDR, NDR, SOAR; EDR and NDR before XDR)."""
    r = random.Random(5000 + i)
    m = r.randint(4, 7)
    interior = ['Z%d' % j for j in range(m)]
    nodes = {'INET': 0.0, 'PERIM': 0.2, 'DMZ': 0.3, 'USERNET': 1.0}
    for z in interior: nodes[z] = round(r.choice([r.uniform(1, 5), r.uniform(5, 45)]), 2)
    nodes.update({'XFER': 2.0, 'ENCLAVE': round(r.uniform(15, 40), 2), 'ENCDATA': round(r.uniform(60, 120), 2)})
    order = ['USERNET'] + interior
    edges = {('INET', 'PERIM'): r.uniform(.45, .65), ('PERIM', 'DMZ'): r.uniform(.40, .60),
             ('DMZ', 'USERNET'): r.uniform(.45, .65)}
    for j, z in enumerate(interior):                      # every interior zone reachable
        u = r.choice(order[:j + 1]); edges[(u, z)] = r.uniform(.35, .70)
    for _ in range(r.randint(2, 5)):                      # extra forward edges
        a, b = sorted(r.sample(range(len(order)), 2))
        if (order[a], order[b]) not in edges: edges[(order[a], order[b])] = r.uniform(.35, .70)
    for u in r.sample(interior, 2): edges[(u, 'XFER')] = r.uniform(.25, .40)
    edges[('XFER', 'ENCLAVE')] = r.uniform(.05, .20)
    edges[('ENCLAVE', 'ENCDATA')] = r.uniform(.50, .75)
    edges = {e: round(p, 3) for e, p in edges.items()}
    seeds = {'INET': 0.5}
    w = [r.random() for _ in range(3)]; pts = ['USERNET'] + r.sample(interior, 2)
    for p_, x in zip(pts, w): seeds[p_] = seeds.get(p_, 0) + 0.5 * x / sum(w)
    inner = [e for e in edges if e[0] not in ('INET', 'PERIM', 'DMZ', 'XFER', 'ENCLAVE')]
    def cov(k, lo=.30, hi=.60, pool=None):
        pool = pool or inner
        return {e: round(r.uniform(lo, hi), 3) for e in r.sample(pool, min(k, len(pool)))}
    d = lambda base: round(base * r.uniform(0.6, 1.4), 3)
    ctrl = {
        'PerimFW_IPS': dict(cov={('INET', 'PERIM'): round(r.uniform(.4, .6), 3), ('PERIM', 'DMZ'): round(r.uniform(.4, .6), 3)}, d=d(1.0), req=set()),
        'Email_Web_GW': dict(cov={('DMZ', 'USERNET'): round(r.uniform(.4, .6), 3)}, d=d(1.0), req=set()),
        'SIEM': dict(cov={}, d=d(2.0), req=set()),
        'EDR': dict(cov={**cov(r.randint(3, 5), .35, .55), ('ENCLAVE', 'ENCDATA'): round(r.uniform(.35, .55), 3)}, d=d(1.5), req={'SIEM'}),
        'NDR': dict(cov=cov(r.randint(3, 5), .30, .45), d=d(1.5), req={'SIEM'}),
        'NAC': dict(cov=cov(r.randint(1, 3), .35, .50), d=d(3.0), req=set()),
        'MicroSeg': dict(cov=cov(r.randint(2, 4), .40, .55), d=d(3.5), req=set()),
        'PAM': dict(cov=cov(r.randint(2, 3), .40, .55), d=d(2.0), req=set()),
        'MFA': dict(cov=cov(r.randint(1, 3), .35, .50), d=d(1.0), req=set()),
        'DLP': dict(cov={**cov(1, .30, .40), ('ENCLAVE', 'ENCDATA'): round(r.uniform(.3, .45), 3)}, d=d(1.5), req=set()),
        'XDR': dict(cov={}, d=d(1.5), req={'EDR', 'NDR'}),
        'XferGuard': dict(cov={('XFER', 'ENCLAVE'): round(r.uniform(.45, .6), 3)}, d=d(2.5), req=set()),
        'SOAR': dict(cov={}, d=d(2.0), req={'SIEM'}),
    }
    for x in range(extra_controls):                       # extra independent controls (scale study)
        ctrl['Extra%d' % x] = dict(cov=cov(r.randint(1, 3), .25, .50), d=d(1.5), req=set())
    return dict(nodes=nodes, seeds=seeds, edges=edges, controls=ctrl)

def summarise(m, o, B):
    opt = sum(o['exact_optimum'][0]); res = {}
    for k in METHODS:
        cv = o[k][0]
        res[k] = {'pct_opt': 100 * sum(cv) / opt, 'ph1': 100 * cv[0] / m.R0,
                  'feasible': C.check_feasible(m, o[k][1], B)}
    rnd = o['random']; res['random'] = {'pct_opt': 100 * rnd.sum(1).mean() / opt}
    return res

def topo_job(args):
    i, B = args
    inst = random_instance(i); m = C.Model(inst)
    o = C.all_methods(m, K, B, n_random=200, rseed=i)
    r = summarise(m, o, B); r.update(instance=i, B=B, zones=len(inst['nodes']), edges=len(inst['edges']))
    return r

# ------------------------------------------------------------------ scale
def scale_job(args):
    i, extra = args
    m = C.Model(random_instance(100 + i, extra_controls=extra)); B = 4.0
    t = time.time(); pa = C.prereq_aware(m, K, B); t_pa = time.time() - t
    m._cache.clear()
    t = time.time(); ex = C.exact(m, K, B); t_ex = time.time() - t
    return dict(instance=i, controls=13 + extra, t_greedy=t_pa, t_exact=t_ex,
                pct_opt=100 * sum(pa[0]) / sum(ex[0]))

# ------------------------------------------------------------------ scenarios
def scenario_instances():
    base = C.base_instance(); out = {'base': base}
    lo = copy.deepcopy(base); lo['edges'] = {e: p * 0.7 for e, p in lo['edges'].items()}; out['edge_prob_x0.7'] = lo
    hi = copy.deepcopy(base); hi['edges'] = {e: min(0.95, p * 1.3) for e, p in hi['edges'].items()}; out['edge_prob_x1.3'] = hi
    dc = copy.deepcopy(base)
    for k in ('MFA', 'PAM', 'NAC'): dc['controls'][k]['d'] *= 2      # identity controls twice as disruptive
    out['identity_disruption_x2'] = dc
    pr = copy.deepcopy(base)
    pr['controls']['NDR']['req'] = set()                              # NDR stand-alone
    pr['controls']['PAM']['req'] = {'MFA'}                            # PAM after MFA
    pr['controls']['DLP']['req'] = {'SIEM'}                           # DLP reports to the SIEM
    out['changed_prerequisites'] = pr
    return out

def scen_job(name):
    m = C.Model(scenario_instances()[name]); B = 4.0
    o = C.all_methods(m, K, B, n_random=200, rseed=11)
    r = summarise(m, o, B); r['scenario'] = name; return r

if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'topology':
        i0, i1 = int(sys.argv[2]), int(sys.argv[3]); t = time.time()
        with Pool(2) as p: runs = p.map(topo_job, [(i, B) for i in range(i0, i1) for B in (3.0, 4.0, 5.0)], chunksize=1)
        json.dump(runs, open('ext_topology_%03d.json' % i0, 'w'), default=float); print('topology', i0, i1, round(time.time() - t))
    elif cmd == 'scale':                   # python3 extended_checks.py scale <extra> <i0> <i1>
        x, i0, i1 = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
        with Pool(2) as p: runs = p.map(scale_job, [(i, x) for i in range(i0, i1)], chunksize=1)
        json.dump(runs, open('ext_scale_%02d_%d.json' % (x, i0), 'w'), default=float); print(runs)
    elif cmd == 'scale_greedy':            # greedy only, beyond the reach of the exact search
        runs = []
        for x in (6, 8, 12, 18):
            for i in range(3):
                m = C.Model(random_instance(100 + i, extra_controls=x)); t = time.time()
                C.prereq_aware(m, K, 4.0); runs.append(dict(instance=i, controls=13 + x, t_greedy=time.time() - t))
        json.dump(runs, open('ext_scale_greedy.json', 'w'), default=float); print(runs)
    elif cmd == 'scenarios':
        with Pool(2) as p: runs = p.map(scen_job, list(scenario_instances()))
        json.dump(runs, open('ext_scenarios.json', 'w'), default=float)
        for r in runs: print(r['scenario'], {k: round(r[k]['pct_opt'], 1) for k in METHODS + ['random']})
    elif cmd == 'bundle_fit':              # failure condition: enabler + cheapest dependent exceeds B
        import robustness as R
        d = json.load(open('extended_results.json')); out = {}
        for name, runs, inst in (('random_topologies', d['topology_runs'], random_instance),
                                 ('perturbed_variants', json.load(open('robustness_results.json'))['runs'], R.perturb)):
            for B in (3.0, 4.0, 5.0):
                rows = []
                for r in runs:
                    if r['B'] != B: continue
                    c = inst(r['instance'])['controls']
                    rows.append((c['SIEM']['d'] + min(c['EDR']['d'], c['NDR']['d']) > B, r['prereq_aware_greedy']['pct_opt']))
                a = [p for f, p in rows if f]; b = [p for f, p in rows if not f]
                out['%s_B%s' % (name, B)] = dict(
                    no_fit=dict(n=len(a), mean=round(float(np.mean(a)), 1) if a else None, min=round(min(a), 1) if a else None),
                    fit=dict(n=len(b), mean=round(float(np.mean(b)), 1) if b else None, min=round(min(b), 1) if b else None))
        d['bundle_fit'] = out; json.dump(d, open('extended_results.json', 'w'), indent=1, default=float)
        print(json.dumps(out, indent=1))
    elif cmd == 'agg':
        topo = sum([json.load(open(f)) for f in sorted(glob.glob('ext_topology_*.json'))], [])
        agg = {}
        for B in (3.0, 4.0, 5.0):
            rs = [r for r in topo if r['B'] == B]; a = {'n': len(rs)}
            for k in METHODS + ['random']:
                v = np.array([r[k]['pct_opt'] for r in rs])
                a[k] = {'mean': round(v.mean(), 1), 'min': round(v.min(), 1)}
            pa = np.array([r['prereq_aware_greedy']['pct_opt'] for r in rs])
            for k in ['density_greedy', 'gain_only', 'roadmap_order', 'cost_only']:
                v = np.array([r[k]['pct_opt'] for r in rs])
                a['pa_ge_' + k] = int(np.sum(pa >= v - 1e-9)); a['pa_gt_' + k] = int(np.sum(pa > v + 1e-9))
            a['all_feasible'] = bool(all(r[k]['feasible'] for r in rs for k in METHODS))
            agg[str(B)] = a
        sc = sum([json.load(open(f)) for f in sorted(glob.glob('ext_scale_[0-9]*.json'))], []); sca = {}
        for n in sorted({r['controls'] for r in sc}):
            rs = [r for r in sc if r['controls'] == n]
            sca[n] = dict(n=len(rs), t_exact_median=round(float(np.median([r['t_exact'] for r in rs])), 2),
                          t_greedy_median=round(float(np.median([r['t_greedy'] for r in rs])), 3),
                          pct_opt_mean=round(float(np.mean([r['pct_opt'] for r in rs])), 1),
                          pct_opt_min=round(float(np.min([r['pct_opt'] for r in rs])), 1))
        sg = json.load(open('ext_scale_greedy.json'))
        for n in sorted({r['controls'] for r in sg}):
            sca.setdefault(n, {})['t_greedy_only_median'] = round(float(np.median([r['t_greedy'] for r in sg if r['controls'] == n])), 3)
        scen = json.load(open('ext_scenarios.json'))
        out = dict(topology=agg, scale=sca,
                   scenarios={r['scenario']: {k: round(r[k]['pct_opt'], 1) for k in METHODS + ['random']} |
                              {'feasible': all(r[k]['feasible'] for k in METHODS)} for r in scen},
                   topology_runs=topo, scale_runs=sc)
        json.dump(out, open('extended_results.json', 'w'), indent=1, default=float)
        print(json.dumps({k: out[k] for k in ('topology', 'scale', 'scenarios')}, indent=1))
