#!/usr/bin/env bash
# Chapter 4 figures, captured against the running Brightwell Lab. Run as the kali user.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/dns"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }

fig fig4-1
run "$WS" "dig -v"
run "$WS" "host -V"

fig fig4-2
run "$WS" "dig brightwell-logistics.co.uk"

fig fig4-3
run "$WS" "dig +short NS brightwell-logistics.co.uk"
run "$WS" "dig +short MX brightwell-logistics.co.uk"
run "$WS" "dig +short TXT brightwell-logistics.co.uk"
run "$WS" "dig +short TXT _dmarc.brightwell-logistics.co.uk"

fig fig4-4
run "$WS" "dig @ns1.pennine-cloud.example brightwell-logistics.co.uk SOA +norecurse"

fig fig4-5
run "$WS" "dig axfr @ns2.pennine-cloud.example brightwell-logistics.co.uk"

fig fig4-6
run "$WS" "dig axfr @ns1.pennine-cloud.example brightwell-logistics.co.uk | tee dns/axfr-ns1.txt"

fig fig4-7
run "$WS" "host 203.0.113.24"
run "$WS" "dig -x 198.51.100.10 +short"

fig fig4-8
run "$WS" "for i in \$(seq 0 31); do host 198.51.100.\$i; done | grep pointer"

fig fig4-9
run "$WS" "dnsrecon -d brightwell-logistics.co.uk -a 2>&1 | cut -c 33-"
