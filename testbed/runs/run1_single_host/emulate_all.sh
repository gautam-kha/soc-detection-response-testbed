#!/usr/bin/env bash
# Safe technique emulations producing REAL syscalls (traced by strace).
# Each technique is preceded by a benign marker the detection rules ignore.
SB="$1"
mark(){ /bin/echo "__TECHMARK__ $1" >/dev/null; }
mkdir -p "$SB/stage" "$SB/share"

mark T1566.001
printf 'attachment' > "$SB/invoice.pdf.exe"; /bin/cat "$SB/invoice.pdf.exe" >/dev/null

mark T1059.003
/bin/bash -c 'echo d2hvYW1p | base64 -d >/dev/null'

mark T1053.005
/bin/echo "run later" > "$SB/task.job"            # benign file write (LOLBin-like; no cron)

mark T1003.001
printf 'x' > "$SB/credential_store.db"; /bin/cat "$SB/credential_store.db" >/dev/null

mark T1070.001
printf 'log' > "$SB/app.log"; : > "$SB/app.log"   # truncate a .log (O_TRUNC)

mark T1046
/bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; exec 3<>/dev/tcp/127.0.0.1/80; exec 3<>/dev/tcp/127.0.0.1/445' 2>/dev/null

mark T1021.002
/bin/echo "x" > "$SB/share/file.dat"              # benign-looking share write

mark T1005
for i in 1 2 3 4 5; do printf 'data' > "$SB/stage/doc$i.txt"; done
/bin/cp "$SB/stage/doc1.txt" "$SB/stage/copy1.txt" 2>/dev/null   # benign cp staging

mark T1027
/bin/bash -c "tar czf $SB/archive.gz -C $SB/stage . 2>/dev/null; base64 $SB/archive.gz >/dev/null"

mark T1041
/bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080' 2>/dev/null       # egress to non-standard port

mark T1486
for i in 1 2 3 4 5; do /bin/mv "$SB/stage/doc$i.txt" "$SB/stage/doc$i.txt.enc" 2>/dev/null; done
