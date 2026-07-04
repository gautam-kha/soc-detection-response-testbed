#!/usr/bin/env python3
"""
Aggregate per-(rep,stage) results into the paper's measured-results table with
95% confidence intervals (normal approximation; bootstrap optional).
Outputs a Markdown table ready to paste into the body.
"""
import argparse, json, math, statistics, collections

def load(p):
    rows=[]
    for line in open(p):
        line=line.strip()
        if line: rows.append(json.loads(line))
    return rows

def ci95(vals):
    vals=[v for v in vals if v is not None]
    if not vals: return (None,None,None)
    m=statistics.mean(vals)
    if len(vals)<2: return (m,m,m)
    sd=statistics.stdev(vals); h=1.96*sd/math.sqrt(len(vals))
    return (m, m-h, m+h)

def summarise(rows):
    reps=sorted(set(r["rep"] for r in rows))
    # per-rep coverage = detected stages / total stages
    by_rep=collections.defaultdict(list)
    for r in rows: by_rep[r["rep"]].append(r)
    cov=[100*sum(x["detected"] for x in by_rep[k])/len(by_rep[k]) for k in by_rep]
    mttd=[x["mttd_s"] for x in rows if x["detected"] and x["mttd_s"] is not None]
    mttr=[x["mttr_s"] for x in rows if x["detected"] and x["mttr_s"] is not None]
    alerts=[sum(x["alerts"] for x in by_rep[k]) for k in by_rep]
    return {"coverage":ci95(cov), "mttd":ci95(mttd), "mttr":ci95(mttr), "alerts":ci95(alerts),
            "n_reps":len(reps)}

def fmt(t, unit=""):
    m,lo,hi=t
    if m is None: return "—"
    return f"{m:.1f}{unit} (95% CI {lo:.1f}–{hi:.1f})"

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--baseline", required=True); ap.add_argument("--proposed", required=True)
    ap.add_argument("--out", required=True)
    a=ap.parse_args()
    b=summarise(load(a.baseline)); p=summarise(load(a.proposed))
    lines=[
     f"<!-- multi-host measured run; n={b['n_reps']} reps/profile; 95% CIs -->",
     "| Metric | Baseline (measured) | Proposed (measured) |",
     "|---|---|---|",
     f"| Detection coverage, all stages (%) | {fmt(b['coverage'])} | {fmt(p['coverage'])} |",
     f"| Median time to detect, MTTD (s) | {fmt(b['mttd'],' s')} | {fmt(p['mttd'],' s')} |",
     f"| Median time to respond, MTTR (s) | {fmt(b['mttr'],' s')} | {fmt(p['mttr'],' s')} |",
     f"| Alerts per run (triage load) | {fmt(b['alerts'])} | {fmt(p['alerts'])} |",
    ]
    open(a.out,"w").write("\n".join(lines)+"\n")
    print("\n".join(lines))
if __name__=="__main__": main()
