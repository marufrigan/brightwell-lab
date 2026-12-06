#!/usr/bin/env bash
# "On the real internet" figures. Run with the lab STOPPED, as the kali user.
# Queries only public registries and DNS about brightwell-logistics.co.uk, a domain the authors own.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/whois" "$WS/dns"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }

fig fig3-r1
run "$WS" "curl -s https://rdap.nominet.uk/uk/domain/brightwell-logistics.co.uk -o whois/real-domain.json"
run "$WS" "jq -r '.events[] | \"\\(.eventAction): \\(.eventDate)\"' whois/real-domain.json"
run "$WS" "jq -r '.status[]' whois/real-domain.json"

fig fig3-r2
run "$WS" "jq -r '.entities[] | select(.roles[] == \"registrar\") | .vcardArray[1][] | select(.[0] == \"fn\") | .[3]' whois/real-domain.json"
run "$WS" "jq -r '.nameservers[].ldhName' whois/real-domain.json"
run "$WS" "jq -r '.redacted[] | .name.type // .name.description' whois/real-domain.json"

fig fig3-r3
run "$WS" "whois brightwell-logistics.co.uk | head -24"

fig fig4-r1
run "$WS" "dig +short NS brightwell-logistics.co.uk"
run "$WS" "dig +short brightwell-logistics.co.uk"
run "$WS" "dig +short CNAME www.brightwell-logistics.co.uk"
run "$WS" "host 185.199.108.153"

fig fig4-r2
run "$WS" "dig +short staging.brightwell-logistics.co.uk"
run "$WS" "dig +short MX brightwell-logistics.co.uk"
run "$WS" "dig +short TXT _dmarc.brightwell-logistics.co.uk"

fig fig4-r3
run "$WS" "dig axfr @ns57.domaincontrol.com brightwell-logistics.co.uk"
