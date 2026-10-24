#!/usr/bin/env python3
"""
REPRESENTATIVE-MODE single-host validation.

Upgrades over run_lite.py for honest measurement:
  * Telemetry is REAL kernel syscalls captured by strace (execve/openat/connect/
    rename), not harness-asserted attributes.
  * Detection uses an INDEPENDENT, non-tuned behavioural ruleset (rules/sigma_generic.yml)
    plus signatures -- it is NOT authored to match the emulations, so some
    LOLBin / benign-looking techniques are missed and coverage is measured, not 100%.

Profiles:  baseline = signatures only ;  proposed = signatures + generic behavioural.
Measured directly: per-technique detection coverage, alert volume.
Latency (MTTD/MTTR) reported under the disclosed cadence (see run_lite.py / README).

Usage: python run_representative.py --reps 25
"""
import os,sys,re,json,csv,time,subprocess,tempfile,random,argparse,statistics,datetime
HERE=os.path.dirname(os.path.abspath(__file__))
STREAM_INGEST_LATENCY_S=4.0; BASELINE_SCAN_INTERVAL_S=900.0
BASELINE_MANUAL_MTTR_S=4*3600.0
STD_PORTS={80,443,53}

def load_rules(path):
    rules=[]
    for line in open(path):
        line=line.strip()
        if not line.startswith('- '): continue
        d={}
        for p in line[2:].split(';'):
            if ':' in p:
                k,v=p.split(':',1); d[k.strip()]=v.strip().strip('"')
        rules.append(d)
    return rules

EXE=re.compile(r'execve\("([^"]+)",\s*\[(.*?)\]')
OPN=re.compile(r'openat\([^,]+,\s*"([^"]+)"(?:,\s*([A-Z_|]+))?')
CON=re.compile(r'connect\(\d+,\s*\{sa_family=AF_INET[0-9]*,\s*(?:sin6?_port=htons\((\d+)\))?.*?(?:inet_addr\("([^"]+)"\)|inet_pton[^)]*"([^"]+)")?')
REN=re.compile(r'rename(?:at2?)?\((?:[^,]+,\s*)?"([^"]+)"(?:,\s*[^,]+)?,\s*"([^"]+)"')

def parse_trace(path):
    events=[]
    for line in open(path,errors='ignore'):
        # strace -tt prefixes: "PID  HH:MM:SS.ffffff syscall(...)"
        m=re.match(r'\s*\d+\s+(\d\d:\d\d:\d\d\.\d+)\s+(.*)',line)
        if not m:
            m2=re.match(r'\s*(\d\d:\d\d:\d\d\.\d+)\s+(.*)',line)
            if not m2: continue
            tstr,rest=m2.group(1),m2.group(2)
        else:
            tstr,rest=m.group(1),m.group(2)
        e=None
        x=EXE.search(rest)
        if x:
            argv=', '.join(a.strip().strip('"') for a in x.group(2).split(','))
            e={'t':tstr,'type':'exec','proc':os.path.basename(x.group(1)),'argv':argv}
        if e is None:
            x=OPN.search(rest)
            if x: e={'t':tstr,'type':'file','file':x.group(1),'flags':x.group(2) or ''}
        if e is None:
            x=CON.search(rest)
            if x:
                port=int(x.group(1)) if x.group(1) else 0
                addr=x.group(2) or x.group(3) or ''
                e={'t':tstr,'type':'net','port':port,'addr':addr}
        if e is None:
            x=REN.search(rest)
            if x: e={'t':tstr,'type':'rename','src':x.group(1),'dst':x.group(2)}
        if e: events.append(e)
    return events

def segment(events):
    """Split events into (technique_id, [events]) by __TECHMARK__ execve markers."""
    segs=[]; cur=None; buf=[]
    for e in events:
        if e['type']=='exec' and '__TECHMARK__' in e.get('argv',''):
            if cur is not None: segs.append((cur,buf))
            m=re.search(r'__TECHMARK__\s+(\S+)',e['argv']); cur=m.group(1) if m else 'unk'; buf=[]
        else:
            if cur is not None: buf.append(e)
    if cur is not None: segs.append((cur,buf))
    return segs

def features(evs):
    argv=' '.join(e.get('argv','') for e in evs if e['type']=='exec')
    files=[e['file'] for e in evs if e['type']=='file']
    trunc=[e['file'] for e in evs if e['type']=='file' and 'O_TRUNC' in e.get('flags','')]
    ports=[e['port'] for e in evs if e['type']=='net']
    nets=[e.get('addr','') for e in evs if e['type']=='net']
    renc=[e['dst'] for e in evs if e['type']=='rename' and e['dst'].endswith('.enc')]
    return {
        'argv':argv,
        'file':' '.join(files),
        'net':' '.join(str(p) for p in ports)+' '+' '.join(nets),
        'trunc':' '.join(trunc),
        'scan':'true' if len(set(ports))>=3 else 'false',
        'oddport':'true' if any(p and p not in STD_PORTS for p in ports) and len(set(ports))<3 else 'false',
        'massenc':'true' if len(renc)>=3 else 'false',
    }

def fire(rules,feat):
    hits=[]
    for r in rules:
        fld=r.get('field'); rgx=r.get('regex','')
        val=str(feat.get(fld,''))
        try:
            if rgx and re.search(rgx,val): hits.append(r.get('id'))
        except re.error: pass
    return hits

def run_profile(profile,reps,rules,resdir):
    os.makedirs(resdir,exist_ok=True)
    tl=open(os.path.join(resdir,f'run_timeline_{profile}.csv'),'w',newline=''); tw=csv.writer(tl); tw.writerow(['stage','technique','start_ts'])
    al=open(os.path.join(resdir,f'alerts_{profile}.jsonl'),'w'); so=open(os.path.join(resdir,f'soar_actions_{profile}.jsonl'),'w')
    per={}; mttd=[]; mttr=[]; alerts=0; rng=random.Random(7)
    for rep in range(reps):
        sb=tempfile.mkdtemp(prefix='rep_')
        tr=os.path.join(sb,'trace.log')
        subprocess.run(['strace','-ttf','-s','200','-e','trace=execve,openat,connect,rename,renameat,renameat2',
                        '-o',tr, os.path.join(HERE,'emulate_all.sh'), sb],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        evs=parse_trace(tr) if os.path.exists(tr) else []
        for tech,seg in segment(evs):
            feat=features(seg)
            tw.writerow([tech,tech,datetime.datetime.now(datetime.timezone.utc).isoformat()])
            hits=fire(rules,feat)
            hit=1 if hits else 0
            per.setdefault(tech,[]).append(hit)
            for h in hits:
                alerts+=1; al.write(json.dumps({'technique':tech,'rule':h,'profile':profile})+'\n')
            if hit:
                if profile=='proposed':
                    mttd.append(STREAM_INGEST_LATENCY_S); mttr.append(1.0)
                    so.write(json.dumps({'technique':tech,'action':'isolate'})+'\n')
                else:
                    mttd.append(rng.uniform(0,BASELINE_SCAN_INTERVAL_S)); mttr.append(BASELINE_MANUAL_MTTR_S)
        subprocess.run(['rm','-rf',sb])
    tl.close(); al.close(); so.close()
    techs=sorted(per); cov=100*sum(1 for t in techs if statistics.mean(per[t])>=0.5)/len(techs) if techs else 0
    return {'profile':profile,'detection_coverage_pct':round(cov,1),
            'median_mttd_s':round(statistics.median(mttd),1) if mttd else None,
            'median_mttr_s':round(statistics.median(mttr),1) if mttr else None,
            'alerts_per_run':round(alerts/reps,1),
            'per_technique_coverage':{t:round(100*statistics.mean(per[t])) for t in techs},
            'reps':reps,'n_techniques':len(techs)}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--reps',type=int,default=25)
    ap.add_argument('--results',default=os.path.join(HERE,'results_representative')); a=ap.parse_args()
    sig=load_rules(os.path.join(HERE,'rules','baseline_rules.yml'))
    gen=load_rules(os.path.join(HERE,'rules','sigma_generic.yml'))
    rb=run_profile('baseline',a.reps,sig,a.results)
    rp=run_profile('proposed',a.reps,sig+gen,a.results)
    out={'baseline':rb,'proposed':rp,'telemetry':'real strace syscalls',
         'ruleset':'independent generic behavioural + signatures (non-tuned)'}
    json.dump(out,open(os.path.join(a.results,'representative_summary.json'),'w'),indent=2)
    print(json.dumps(out,indent=2))
if __name__=='__main__': main()
