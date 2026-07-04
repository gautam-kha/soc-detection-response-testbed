import json, matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
d=json.load(open('ordering_results.json')); R0=d['R0']
plt.rcParams.update({'font.size':9,'font.family':'DejaVu Sans','axes.edgecolor':'#222'})
styles={'density':('Greedy (gain/disruption) — proposed','black','-','o','black'),
        'gain':('Risk-only (gain)','0.35','--','s','0.35'),
        'cost':('Cost-only (disruption)','0.55','-.','^','0.55'),
        }
fig,ax=plt.subplots(figsize=(7.2,3.4))
for k,(lab,col,ls,mk,mfc) in styles.items():
    cur=[100*c/R0 for c in d[k]['curve']]
    xs=list(range(1,len(cur)+1))
    ax.plot(xs,cur,ls,marker=mk,color=col,mfc=mfc,lw=1.8,ms=5,label=f"{lab}  ({d[k]['pct_of_greedy']}%)")
# random mean as a flat reference band
rm=d['random']['pct_of_greedy_mean']
ax.axhline(0,color='none')
ax.set_xlabel('Migration phase (disruption-budgeted)'); ax.set_ylabel('Baseline risk removed (%)')
ax.set_ylim(0,100); ax.set_xlim(0.9,7.2); ax.grid(axis='y',ls=':',alpha=0.6)
ax.legend(loc='lower right',fontsize=7.6,title='Area-under-curve (% of greedy)')
ax.set_title('Greedy ordering vs naive heuristics on the disruption-budgeted area objective',fontsize=9.3,color='black')
ax.text(0.95,8,f'Random ordering: mean {rm}% of greedy (n=60)',fontsize=7.4,color='0.3')
fig.tight_layout(); fig.savefig('image_ordering.png',dpi=200); plt.close()
print('figure written: image_ordering.png', __import__('PIL.Image',fromlist=['Image']).Image.open('image_ordering.png').size)
