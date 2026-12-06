#!/usr/bin/env bash
# Chapter 5 figures, captured against the running Brightwell Lab. Run as the kali user,
# after capture-ch4.sh (Step 5 compares against the zone transfer saved in Chapter 4).
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/subdomains"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
Q='https://crt.sh/?q=%25.brightwell-logistics.co.uk'

fig fig5-2
run "$WS" "curl -s \"$Q&output=json\" -o subdomains/ct.json"
run "$WS" "wc -c subdomains/ct.json"
run "$WS" "head -c 400 subdomains/ct.json; echo"

fig fig5-3
run "$WS" "jq length subdomains/ct.json"
run "$WS" "jq '.[0]' subdomains/ct.json"

fig fig5-4
run "$WS" "jq -r '.[].name_value' subdomains/ct.json | sort -u"

fig fig5-5
run "$WS" "jq -r '.[].name_value' subdomains/ct.json | sed 's/^\\*\\.//' | sort -u > subdomains/ct-names.txt"
run "$WS" "wc -l subdomains/ct-names.txt"
run "$WS" "awk '\$4 == \"A\" || \$4 == \"CNAME\" {print \$1}' dns/axfr-ns1.txt | sed 's/\\.\$//' | sort -u > subdomains/dns-names.txt"
run "$WS" "comm -13 subdomains/dns-names.txt subdomains/ct-names.txt | tee subdomains/ct-only.txt"

fig fig5-6
run "$WS" "for n in \$(cat subdomains/ct-only.txt); do host \$n; done"

fig fig5-7
run "$WS" "jq -r '.[] | [.not_before[:10], .not_after[:10], .common_name] | @tsv' subdomains/ct.json | sort -u"

fig fig5-8
run "$WS" "jq -r '.[].issuer_name' subdomains/ct.json | sed 's/.*CN=//' | sort | uniq -c | sort -rn"

fig fig5-9
run "$WS" "curl -s \"$Q&output=json&exclude=expired&deduplicate=Y\" | jq -r '.[].common_name' | sort"
