"""
Safe ATT&CK technique emulations, one shell command per technique, executed on a
named victim host. Every action is benign and confined to /tmp on the target
container; nothing touches real system state. The commands are chosen to produce
REAL endpoint/network telemetry (process exec, file ops, sockets) that Wazuh
(syscheck/command-monitoring/auditd) and Suricata can observe.
"""
SB = "/tmp/atk"   # sandbox dir on the target host

# technique-id -> shell command (run on the stage's host). Keep idempotent & safe.
COMMANDS = {
    "T1566.001": f"mkdir -p {SB}; printf attachment > {SB}/invoice.pdf.exe; cat {SB}/invoice.pdf.exe >/dev/null",
    "T1190":     f"mkdir -p {SB}; curl -s http://127.0.0.1:9/exploit || true",
    "T1059.003": "bash -c 'echo d2hvYW1p | base64 -d >/dev/null'",
    "T1053.005": f"mkdir -p {SB}; echo '* * * * * root /tmp/x' > {SB}/cron.task",
    "T1003.001": f"mkdir -p {SB}; cat /etc/shadow > {SB}/cred.dump 2>/dev/null || printf x > {SB}/lsass.dump",
    "T1078":     "id; whoami",
    "T1070.001": f"mkdir -p {SB}; printf log > {SB}/app.log; : > {SB}/app.log",
    "T1552.001": f"mkdir -p {SB}; grep -rIl password /tmp 2>/dev/null | head -1 >/dev/null",
    "T1046":     "bash -c 'for p in 22 80 445 3389; do (echo >/dev/tcp/127.0.0.1/$p) 2>/dev/null; done'",
    "T1021.002": f"mkdir -p {SB}/share; echo x > {SB}/share/file.dat",
    "T1005":     f"mkdir -p {SB}/stage; for i in 1 2 3 4 5; do printf data > {SB}/stage/doc$i.txt; done; cp {SB}/stage/doc1.txt {SB}/stage/copy1.txt",
    "T1074.001": f"mkdir -p {SB}/stage; cp /etc/hostname {SB}/stage/ 2>/dev/null || true",
    "T1027":     f"mkdir -p {SB}/stage; tar czf {SB}/archive.gz -C {SB}/stage . 2>/dev/null; base64 {SB}/archive.gz >/dev/null",
    "T1041":     "bash -c '(echo data >/dev/tcp/127.0.0.1/8080) 2>/dev/null || true'",
    "T1486":     f"mkdir -p {SB}/stage; for i in 1 2 3 4 5; do printf d > {SB}/stage/f$i.txt; mv {SB}/stage/f$i.txt {SB}/stage/f$i.txt.enc 2>/dev/null; done",
}

# Linux sub-technique IDs used in the paper (Table 3). The keys above keep the IDs
# recorded in the original runs and ground-truth files; these aliases map the
# Linux IDs to the same commands, so either ID can be looked up.
ALIASES = {
    "T1059.004": "T1059.003",   # Unix shell            (recorded as Windows Command Shell)
    "T1053.003": "T1053.005",   # cron                  (recorded as Scheduled Task)
    "T1003.008": "T1003.001",   # /etc/passwd, /etc/shadow (recorded as LSASS Memory)
    "T1070.002": "T1070.001",   # clear Linux logs      (recorded as Clear Windows Event Logs)
}
for _linux_id, _recorded_id in ALIASES.items():
    COMMANDS[_linux_id] = COMMANDS[_recorded_id]

def command_for(attck_ids):
    """Return a single chained command for the (first available) techniques of a stage."""
    cmds=[COMMANDS[t.strip()] for t in attck_ids if t.strip() in COMMANDS]
    return " ; ".join(cmds) if cmds else "true"

def command_one(tech):
    """Single command for one technique (used by the per-technique harness)."""
    return COMMANDS.get(tech.strip(), "true")
