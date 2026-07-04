import json,numpy as np,matplotlib,os
matplotlib.use("Agg"); import matplotlib.pyplot as plt
import estate_model as M
plt.rcParams.update({"font.size":9,"font.family":"DejaVu Sans","axes.edgecolor":"#222"})
R=json.load(open("results.json")); N=12000; TH=M.sample_thresholds(N,seed=7)
DK="#2b2b2b"; MD="0.45"; LT="0.78"
phases=R["phases"]; curve=R["curve"]; R0=R["R0"]; pct=[100*c/R0 for c in curve]
fig,ax=plt.subplots(figsize=(7.2,3.5)); xs=list(range(1,len(pct)+1))
ax.fill_between(xs,pct,color=LT,alpha=0.55,step="mid")
ax.plot(xs,pct,"-o",color="black",lw=2,ms=6,zorder=3,mfc="black")
for x,p,ph in zip(xs,pct,phases):
    ax.annotate(", ".join(ph),(x,p),textcoords="offset points",xytext=(6,-12),ha="left",va="top",fontsize=6.8,color="#222")
ax.set_xlabel("Migration phase (disruption-budgeted)"); ax.set_ylabel("Baseline risk removed (%)")
ax.set_ylim(0,108); ax.set_xlim(0.5,7.8); ax.grid(axis="y",ls=":",alpha=0.6)
ax.set_title("Cumulative value-weighted risk reduction under the greedy schedule",fontsize=9.5,color="black",pad=12)
fig.tight_layout(); fig.savefig("image1.png",dpi=200); plt.close()
rows=R["budget_rows"]; B=[r[0] for r in rows]; gr=[r[1] for r in rows]; op=[r[2] for r in rows]; ratio=[r[3] for r in rows]
fig,ax=plt.subplots(figsize=(7.2,3.3)); w=0.38; x=np.arange(len(B))
ax.bar(x-w/2,op,w,label="Optimal (brute force)",facecolor="white",edgecolor="black",hatch="////",lw=0.8)
ax.bar(x+w/2,gr,w,label="Greedy (density)",facecolor=MD,edgecolor="black",lw=0.8)
ax.set_xticks(x); ax.set_xticklabels([f"B={b}" for b in B]); ax.set_ylabel("Security gain  g(S)")
ax.legend(loc="lower right",fontsize=8); ax.grid(axis="y",ls=":",alpha=0.6)
ax.set_title("Disruption-budgeted greedy attains the optimum (>=0.97*OPT >> 1-1/e)",fontsize=9.5,color="black")
ax2=ax.twinx(); ax2.plot(x,ratio,"-D",color="black",ms=5,mfc="white")
ax2.axhline(1-1/np.e,ls="--",color="black",lw=1.2)
ax2.text(0.1,1-1/np.e+0.012,"1-1/e = 0.632 (worst-case bound)",color="black",fontsize=7.5)
ax2.set_ylim(0.5,1.05); ax2.set_ylabel("greedy / OPT")
fig.tight_layout(); fig.savefig("image2.png",dpi=200); plt.close()
_,reach0=M.risk_fast([],TH,N); _,reachF=M.risk_fast([c.name for c in M.CONTROLS],TH,N)
targets=["USERNET","ADMIN","APPSRV","BACKUP","DBSRV","XFER","ENCLAVE","ENCDATA"]
b=[100*reach0[t] for t in targets]; f=[100*reachF[t] for t in targets]
fig,ax=plt.subplots(figsize=(7.2,3.3)); x=np.arange(len(targets)); w=0.4
ax.bar(x-w/2,b,w,label="Baseline (perimeter-centric)",facecolor="white",edgecolor="black",hatch="////",lw=0.8)
ax.bar(x+w/2,f,w,label="Proposed (full on-prem stack)",facecolor=DK,edgecolor="black",lw=0.8)
ax.set_xticks(x); ax.set_xticklabels(targets,rotation=30,ha="right",fontsize=8)
ax.set_ylabel("Reach probability (%)  [assume-breach]")
ax.set_title("Value-weighted attacker reachability (blast radius) per zone",fontsize=9.5,color="black")
ax.legend(fontsize=8); ax.grid(axis="y",ls=":",alpha=0.6)
fig.tight_layout(); fig.savefig("image3.png",dpi=200); plt.close()
print("ok", [f for f in os.listdir('.') if f.startswith('image')])
