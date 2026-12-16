#!/usr/bin/env bash
# Chapter 17 terminal figures: from recon to report (Thursday 28 and Friday 29 January 2027).
# Run as the kali user after every other capture script: it works on the files they left in
# ~/recon/brightwell (Nmap results from Chapter 14, people/ from Chapter 9 and so on).
set -u
WS="$HOME/recon/brightwell"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; printf '[ch17 %s] %s\n' "$(date +%T)" "$shown" >&2; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '\n@@END\n'; }
EV=brightwell-evidence-2027-01-29.tar.gz

# 17.3 Step 1: the findings register
fig fig17-1
run "$WS" "mkdir -p report && cp ~/brightwell-lab/lab/report/* report/"
run "$WS" "ls report"
fig fig17-2
run "$WS" "column -s, -t report/findings.csv"

# 17.4 Step 2: rank and count
fig fig17-3
run "$WS" "tail -n +2 report/findings.csv | cut -d, -f2,4 | sort | uniq -c"
fig fig17-4
run "$WS" "awk -F, '\$4 == \"Open\"' report/findings.csv | sort -t, -k3,3nr -k1,1 | cut -d, -f1,2,6 | column -s, -t"

# 17.8 Step 3: the host appendix from Nmap's XML
fig fig17-5
run "$WS" "xsltproc scans/brightwell-2027-01-25.xml -o report/appendix-a-hosts.html"
run "$WS" "grep -c 'open' report/appendix-a-hosts.html"

# 17.9 Step 4: the report as a Word document
fig fig17-6
run "$WS" "pandoc report/brightwell-recon-report.md -o report/brightwell-recon-report.docx"
run "$WS" "ls report"

# 17.10 Step 5: evidence, hashed and encrypted
fig fig17-7
run "$WS" "for d in */; do printf '%4d  %s\n' \"\$(find \"\$d\" -type f | wc -l)\" \"\$d\"; done"
fig fig17-8
run "$WS" "find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS"
run "$WS" "wc -l < SHA256SUMS"
run "$WS" "head -3 SHA256SUMS"
run "$WS" "sha256sum -c --quiet SHA256SUMS && echo 'All files match'"
fig fig17-9
run "~" "tar czf $EV -C ~/recon brightwell"
run "~" "gpg --symmetric --cipher-algo AES256 $EV" "gpg --batch --pinentry-mode loopback --passphrase 'lab only' --symmetric --cipher-algo AES256 $EV"
run "~" "file $EV.gpg"

# For the author only
fig fig17-x
run "$WS" "ls -R | head -80"
run "$WS" "grep -E 'open|<h2' report/appendix-a-hosts.html | head -40"
run "$WS" "pandoc --version | head -1; xsltproc --version | head -1; gpg --version | head -1"
