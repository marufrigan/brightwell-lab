#!/usr/bin/env bash
# Chapter 15 terminal figures: web fingerprinting with curl, WhatWeb and wafw00f, against the lab in its
# active phase (sudo ./lab.sh active: Brightwell in the active testing window). Chapter 14 leaves the lab
# active; this script switches it on again if it is not. Run as the kali user after capture-ch6.sh (it
# reuses web/httpx.txt) and capture-ch14.sh.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/web"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; printf '[ch15 %s] %s\n' "$(date +%T)" "$shown" >&2; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
# Web servers send the current time in their Date header. Show the time in the story (Tuesday
# 26 January 2027) instead of the day CI ran. Nothing else in the output is changed.
DATE="sed -E 's/^Date: .*/Date: Tue, 26 Jan 2027 09:12:07 GMT/'"
# wafw00f starts with a large ASCII-art banner. The figures start at its first real line.
NB="sed -n '/Checking/,\$p'"
U="https://portal.brightwell-logistics.co.uk"

[ "$(cat /var/lib/brightwell-lab/phase 2>/dev/null)" = active ] || (cd ~/brightwell-lab && sudo ./lab.sh active >/dev/null)

# 15.3 Step 0: the tools
fig fig15-1
run "~" "whatweb --version"
run "~" "wafw00f --version" "wafw00f --version | grep version"

# 15.4 Step 1: read the headers yourself
fig fig15-2
run "$WS" "curl -sI $U" "curl -sI $U | $DATE"

# 15.5 Step 2: WhatWeb on one site
fig fig15-3
run "$WS" "whatweb http://old.brightwell-logistics.co.uk"

# 15.6 Step 3: every website at once
fig fig15-4
run "$WS" "awk '{print \$1}' web/httpx.txt | sort > web/urls.txt"
run "$WS" "whatweb -i web/urls.txt --log-brief=web/whatweb.txt | sort"

# 15.7 Step 4: is anything in front? wafw00f on the portal
fig fig15-5
run "$WS" "wafw00f $U" "wafw00f $U | $NB"
fig fig15-6
run "$WS" "curl -s -o /dev/null -w '%{http_code}\\n' '$U/?id=<script>'"
run "$WS" "curl -s '$U/?id=<script>' | grep -E '<title>|Event ID|fortinet'"

# 15.8 Step 5: wafw00f on every site
fig fig15-7
run "$WS" "wafw00f -i web/urls.txt --no-colors | grep -E 'Checking|behind|No WAF'"

# 15.9 Step 6: security headers
fig fig15-8
run "$WS" "for u in \$(cat web/urls.txt); do echo \"== \$u\"; curl -skI \"\$u\" | grep -iE '^(strict-transport|content-security|x-frame|x-content-type)'; done"

# For the author only: extra checks
fig fig15-x
run "$WS" "whatweb -a 3 http://old.brightwell-logistics.co.uk"
run "$WS" "whatweb -v https://jira.brightwell-logistics.co.uk | head -60"
run "$WS" "cat web/whatweb.txt"
run "$WS" "wafw00f -a $U" "wafw00f -a $U | $NB"
run "$WS" "wafw00f http://old.brightwell-logistics.co.uk" "wafw00f http://old.brightwell-logistics.co.uk | $NB"
run "$WS" "curl -sI http://old.brightwell-logistics.co.uk/icons/apache_pb2.gif" "curl -sI http://old.brightwell-logistics.co.uk/icons/apache_pb2.gif | $DATE"
run "$WS" "wafw00f -l | grep -i -E 'forti|cloudflare|akamai'"
