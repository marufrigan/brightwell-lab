#!/usr/bin/env bash
# Chapter 7 terminal figures, captured against the running Brightwell Lab. Run as the kali user.
# The searches themselves are typed into a browser; the Ubuntu job in lab-test.yml screenshots them.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/web"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
W=https://www.brightwell-logistics.co.uk
CDX=https://web.archive.org/cdx/search/cdx

# 7.9 Step 6: robots.txt and the sitemap
fig fig7-1
run "$WS" "curl -s $W/robots.txt"
fig fig7-2
run "$WS" "curl -s $W/sitemap.xml | grep -o '<loc>[^<]*' | cut -d '>' -f 2"

# 7.11 Step 8: the Wayback Machine
fig fig7-3
run "$WS" "curl -s \"$CDX?url=brightwell-logistics.co.uk&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey\" | tee web/wayback.txt"
fig fig7-4
run "$WS" "grep -E '/(staff|old-portal|backup)/' web/wayback.txt"
run "$WS" "curl -s \"$CDX?url=www.brightwell-logistics.co.uk/backup/&matchType=prefix&fl=timestamp,original,mimetype,statuscode,length\""
