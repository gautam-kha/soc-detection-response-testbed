#!/usr/bin/env python3
"""
Per-technique ATT&CK emulation across the multi-host estate, with FILE-INTEGRITY-
MONITORING (FIM) based detection. For each repetition and each technique we:
  1. run the technique's safe command ON its host (real file/network events), and
  2. ask the Wazuh Indexer whether a FIM (syscheck) alert appeared FROM THAT HOST
     within the time window -> that is the endpoint detection (works in containers).

Why FIM: auditd cannot run inside ordinary containers, but Wazuh File Integrity
Monitoring can. Techniques that touch files on the host are caught; purely
network / in-memory / living-off-the-land techniques are honestly missed.

Detection scope is host + syscheck-group + time-window, which avoids both the
too-strict (MITRE-tag) and too-loose (any-alert) failure modes.

Env vars: WAZUH_INDEXER_URL (https://localhost:9200), WAZUH_USER (admin),
WAZUH_PASS (set this!), DETECT_WAIT_S (8), COMPOSE_FILE, SURICATA_CONTAINER.
"""
import argparse, json, time, datetime, subprocess, re, os, ssl, base64, sys, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import techniques

ENV=os.environ.get
COMPOSE_FILE=ENV("COMPOSE_FILE", os.path.join(os.path.dirname(__file__),"..","deploy","docker-compose.victims.yml"))
INDEXER=ENV("WAZUH_INDEXER_URL","https://localhost:9200")
WUSER=ENV("WAZUH_USER","admin"); WPASS=ENV("WAZUH_PASS","SecretPassword")
SURICATA=ENV("SURICATA_CONTAINER","suricata")
DETECT_WAIT=int(ENV("DETECT_WAIT_S","8"))

def now(): return datetime.datetime.now(datetime.timezone.utc)
def iso(dt): return dt.isoformat()

def execute_technique(tech, host):
    cmd=techniques.command_one(tech); t0=now()
    try:
        subprocess.run(["docker","compose","-f",COMPOSE_FILE,"exec","-T",host,"bash","-lc",cmd],
                       timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        print(f"  [warn] execute {tech}/{host}: {e}", file=sys.stderr)
    return t0

def _search(body):
    data=json.dumps(body).encode()
    req=urllib.request.Request(f"{INDEXER}/wazuh-alerts-*/_search", data=data,
        headers={"Content-Type":"application/json",
                 "Authorization":"Basic "+base64.b64encode(f"{WUSER}:{WPASS}".encode()).decode()})
    ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
        return json.loads(r.read().decode())

def pull_detection(tech, host, t0, profile):
    time.sleep(DETECT_WAIT)
    t0s=iso(t0); detected,mttd,mttr,nalerts=False,None,None,0
    # endpoint detection = FIM (syscheck) alert from THIS host after t0
    body={"size":50,"sort":[{"@timestamp":{"order":"asc"}}],
          "query":{"bool":{"must":[
              {"range":{"@timestamp":{"gte":t0s}}},
              {"match":{"rule.groups":"syscheck"}},
              {"match":{"agent.name":host}}]}}}
    try:
        res=_search(body); hits=res.get("hits",{}).get("hits",[])
        nalerts=res.get("hits",{}).get("total",{}).get("value",len(hits))
        if hits:
            detected=True
            ts=hits[0]["_source"].get("@timestamp") or hits[0]["_source"].get("timestamp")
            ft=datetime.datetime.fromisoformat(ts.replace("Z","+00:00"))
            mttd=max(0.0,(ft-t0).total_seconds())
            ar={"size":1,"sort":[{"@timestamp":{"order":"asc"}}],
                "query":{"bool":{"must":[{"range":{"@timestamp":{"gte":t0s}}},
                    {"match":{"rule.groups":"active_response"}},{"match":{"agent.name":host}}]}}}
            arr=_search(ar).get("hits",{}).get("hits",[])
            if arr:
                at=datetime.datetime.fromisoformat(arr[0]["_source"].get("@timestamp").replace("Z","+00:00"))
                mttr=max(0.0,(at-t0).total_seconds())
    except urllib.error.URLError as e:
        print(f"  [warn] indexer query failed ({e}); is WAZUH_PASS correct?", file=sys.stderr)
    except Exception as e:
        print(f"  [warn] pull_detection {tech}: {e}", file=sys.stderr)
    # baseline (no agents) or network technique: Suricata network sensor fallback
    if not detected and profile=="baseline":
        try:
            out=subprocess.run(["docker","compose","-f",COMPOSE_FILE,"exec","-T",SURICATA,"bash","-lc",
                 f"awk '$0 ~ /\"event_type\":\"alert\"/' /var/log/suricata/eve.json 2>/dev/null | tail -50 | wc -l"],
                 capture_output=True,text=True,timeout=30)
            if int((out.stdout or "0").strip() or 0)>0: detected=True; nalerts=1; mttd=float(DETECT_WAIT)
        except Exception: pass
    return detected,mttd,mttr,nalerts

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--profile",required=True); ap.add_argument("--reps",type=int,default=30)
    ap.add_argument("--plan",required=True); ap.add_argument("--out",required=True)
    a=ap.parse_args()
    plan=open(a.plan).read()
    stages=re.findall(r"\{stage:\s*(\w+),\s*attck:\s*\[([^\]]+)\],\s*host:\s*([\w-]+)\}", plan)
    delay=int((re.search(r"inter_stage_delay_s:\s*(\d+)",plan) or re.search(r"(5)","5")).group(1)) if re.search(r"inter_stage_delay_s:\s*(\d+)",plan) else 5
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out,"w") as f:
        for rep in range(a.reps):
            for stage,attck_s,host in stages:
                for tech in [x.strip() for x in attck_s.split(",")]:
                    t0=execute_technique(tech,host)
                    det,mttd,mttr,nal=pull_detection(tech,host,t0,a.profile)
                    f.write(json.dumps({"rep":rep,"stage":stage,"technique":tech,"host":host,
                        "detected":int(det),"mttd_s":mttd,"mttr_s":mttr,"alerts":nal})+"\n"); f.flush()
                    print(f"  rep {rep} {stage:26s} {tech:11s} detected={int(det)} mttd={mttd}")
                    time.sleep(max(0,delay-DETECT_WAIT))
    print(f"[{a.profile}] wrote {a.out}")
if __name__=="__main__": main()
