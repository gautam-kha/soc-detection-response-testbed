"""Draws paper Fig. 2 from schedule_results.json at its printed size (8.0 cm wide), in greyscale.
Usage: python3 fig2_schedules.py  -> fig2_schedules.png (800 dpi)"""
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

d = json.load(open("schedule_results.json"))
R0 = d["R0"]
pct = lambda c: [100 * x / R0 for x in c]
x = list(range(1, len(d["exact_optimum"]["curve"]) + 1))

plt.rcParams.update({"font.size": 7, "font.family": "DejaVu Sans", "axes.linewidth": 0.6,
                     "xtick.major.width": 0.6, "ytick.major.width": 0.6})
fig, ax = plt.subplots(figsize=(8.0 / 2.54, 5.0 / 2.54))
r = d["random_2000"]
ax.fill_between(x, pct(r["p5"]), pct(r["p95"]), color="0.85", lw=0, label="Random (5th–95th pct.)")
ax.plot(x, pct(r["curve"]), color="0.45", ls=(0, (1.5, 1.5)), lw=0.9, label="Random (mean)")
ax.plot(x, pct(d["roadmap_order"]["curve"]), color="0.35", ls=":", marker="D", ms=2.6, lw=0.9, label="Roadmap order")
ax.plot(x, pct(d["density_greedy"]["curve"]), color="0.25", ls="--", marker="^", ms=2.8, lw=0.9, label="Plain density greedy")
ax.plot(x, pct(d["prereq_aware_greedy"]["curve"]), color="0.0", ls="-", marker="s", ms=2.6, lw=1.1, label="Proposed")
ax.plot(x, pct(d["exact_optimum"]["curve"]), color="0.0", ls="-", marker="o", ms=2.8, lw=0.8, mfc="white", label="Exact optimum")
ax.set_xlabel("Migration phase")
ax.set_ylabel("Baseline risk removed (%)")
ax.set_xticks(x); ax.set_ylim(0, 100); ax.set_xlim(0.8, x[-1] + 0.2)
ax.grid(axis="y", ls=":", lw=0.4, color="0.6")
h, l = ax.get_legend_handles_labels()
order = [5, 4, 3, 2, 1, 0]
ax.legend([h[i] for i in order], [l[i] for i in order], loc="lower right", fontsize=6.3, frameon=False,
          handlelength=2.2, labelspacing=0.25)
fig.tight_layout(pad=0.3)
fig.savefig("fig2_schedules.png", dpi=800)
print("saved", [round(v, 1) for v in pct(d["prereq_aware_greedy"]["curve"])])
