#!/usr/bin/env bash
# Chapter 16 terminal figures: automating recon with Recon-ng and SpiderFoot, against the lab in its active
# phase (Wednesday 27 January 2027). Run as the kali user after capture-ch6.sh (it compares the tools' results
# with subdomains/in-scope.txt) and capture-ch15.sh. Needs internet access for Recon-ng's marketplace.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/auto"
D=brightwell-logistics.co.uk
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; printf '[ch16 %s] %s\n' "$(date +%T)" "$shown" >&2; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '\n@@END\n'; }
# Recon-ng is interactive. Each figure shows one session: the commands the reader types at the
# [recon-ng] prompt, taken from a file with -r so that CI can type them. The start-up banner is dropped.
RC="$HOME/.rc16"; mkdir -p "$RC"
rng() {  # rng <figure-file> <command> ...: write the session's commands, then run it
  local f="$RC/$1"; shift; printf '%s\n' "$@" exit > "$f"
  echo "recon-ng -w brightwell -r $f 2>&1 | sed -n '/^\[recon-ng\]/,\$p'"
}
# SpiderFoot modules used in this chapter (Step 5)
SFM="sfp_dnsresolve,sfp_crt,sfp_hackertarget,sfp_dnsbrute,sfp_spider,sfp_email,sfp_webserver,sfp_s3bucket,sfp_sslcert"

[ "$(cat /var/lib/brightwell-lab/phase 2>/dev/null)" = active ] || (cd ~/brightwell-lab && sudo ./lab.sh active >/dev/null)

# A fresh workspace each run, so the figures show a first run
rm -rf ~/.recon-ng/workspaces/brightwell
# SpiderFoot prints and stores the time. It runs with the clock moved to the story's day (Wednesday
# 27 January 2027); "@" lets the clock keep running, so the tool's timeouts still work.
FT="faketime -f '@2027-01-27 10:05:00'"

# 16.2 Step 0: the tools
fig fig16-1
run "~" "recon-ng --version"
run "~" "spiderfoot -V" "spiderfoot -V 2>&1"

# 16.3 Step 1: a workspace and the marketplace
fig fig16-2
run "$WS" "recon-ng -w brightwell" "$(rng s1 'marketplace refresh' 'marketplace search domains-hosts')"

# 16.4 Step 2: install modules, add the key, point Recon-ng at the lab's DNS, add the domain
fig fig16-3
run "$WS" "recon-ng -w brightwell" "$(rng s2 'keys add hunter_io YOUR_HUNTER_KEY' 'marketplace install hackertarget' \
  'marketplace install certificate_transparency' 'marketplace install hosts-hosts/resolve' 'marketplace install hunter_io' \
  'marketplace install reporting/list' 'options set NAMESERVER 192.0.2.53' 'db insert domains' "$D" '' 'show domains')"

# 16.5 Step 3: run the host modules
fig fig16-4
run "$WS" "recon-ng -w brightwell" "$(rng s3 'modules load hackertarget' 'run' 'modules load certificate_transparency' 'run' \
  'modules load hosts-hosts/resolve' 'run')"
fig fig16-5
run "$WS" "recon-ng -w brightwell" "$(rng s4 'db query select rowid, host, ip_address, module from hosts')"

# 16.6 Step 4: people
fig fig16-6
run "$WS" "recon-ng -w brightwell" "$(rng s5 'modules load hunter_io' 'run' 'db query select first_name, last_name, email from contacts')"

# 16.7 Step 5: compare with what we found by hand
fig fig16-7
run "$WS" "recon-ng -w brightwell" "$(rng s6 'modules load reporting/list' 'options set COLUMN host' \
  "options set FILENAME $WS/auto/recon-ng-hosts.txt" 'run')"
run "$WS" "sort -u auto/recon-ng-hosts.txt > auto/tool-hosts.txt"
run "$WS" "comm -3 auto/tool-hosts.txt subdomains/in-scope.txt"

# 16.8 SpiderFoot: modules
fig fig16-8
run "$WS" "spiderfoot -M 2>/dev/null | wc -l"
run "$WS" "spiderfoot -M 2>/dev/null | grep -E '^sfp_(dnsresolve|crt|hackertarget|dnsbrute|spider|email|webserver|s3bucket|sslcert) '"

# 16.9 SpiderFoot: a scan from the command line
fig fig16-9
run "$WS" "spiderfoot -s $D -m $SFM -o tab -H -n > auto/sf.tsv 2> auto/sf.log" "$FT spiderfoot -s $D -m $SFM -o tab -H -n > auto/sf.tsv 2> auto/sf.log"
run "$WS" "cut -f 2 auto/sf.tsv | sort | uniq -c | sort -rn"

fig fig16-10
run "$WS" "grep -E 'Email Address|Unresolved|Cloud Storage' auto/sf.tsv | cut -f 2,3 | sort -u"

# 16.10 Correlations, and what SpiderFoot did not say
fig fig16-11
run "$WS" "grep 'New correlation' auto/sf.log | cut -d ' ' -f 7-"
fig fig16-12
run "$WS" "grep -c \"module 'ssl' has no attribute\" auto/sf.log"
run "$WS" "grep -c 'Spawning thread to check bucket' auto/sf.log"
run "$WS" "grep -o 'https://[a-z-]*\.s3\.amazonaws\.com' auto/sf.log | sort -u | head -3"

# 16.11 The web interface
fig fig16-13
run "$WS" "spiderfoot -l 127.0.0.1:5001" "($FT spiderfoot -l 127.0.0.1:5001 > /tmp/sfweb.log 2>&1 &); sleep 8; cat /tmp/sfweb.log"

# For the author only
fig fig16-x
run "$WS" "wc -l auto/sf.tsv; head -3 auto/sf.tsv"
run "$WS" "cut -c 1-200 auto/sf.tsv"
run "$WS" "grep -E 'initiated|completed|correlation' auto/sf.log | head -40"
run "$WS" "curl -s http://127.0.0.1:5001/scanlist"
run "$WS" "recon-ng -w brightwell" "$(rng s9 'dashboard' 'show contacts')"
