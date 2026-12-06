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

# Chapter 5. crt.sh is a free service and is often busy, so the download is retried quietly.
Q='https://crt.sh/?q=%25.brightwell-logistics.co.uk'
mkdir -p "$WS/subdomains"
fig fig5-r1
run "$WS" "curl -s \"$Q&output=json\" -o subdomains/real-ct.json" \
  "for i in 1 2 3 4 5 6; do curl -s --max-time 60 \"$Q&output=json\" -o subdomains/real-ct.json && jq -e 'type == \"array\"' subdomains/real-ct.json >/dev/null 2>&1 && break; sleep 30; done"
run "$WS" "jq length subdomains/real-ct.json"
run "$WS" "jq -r '.[] | [.not_before[:10], .common_name, .issuer_name] | @tsv' subdomains/real-ct.json | sort -u"

fig fig5-r2
run "$WS" "jq -r '.[].name_value' subdomains/real-ct.json | sort -u"
run "$WS" "dig +short staging.brightwell-logistics.co.uk"
run "$WS" "dig +short dev.brightwell-logistics.co.uk"

fig fig5-r3
run "$WS" "curl -s 'https://api.certspotter.com/v1/issuances?domain=brightwell-logistics.co.uk&include_subdomains=true&expand=dns_names' | jq -r '.[].dns_names[]' | sort -u"

fig fig5-probe
run "$WS" "jq '.[0]' subdomains/real-ct.json"
run "$WS" "curl -s \"https://crt.sh/?q=brightwell-logistics.co.uk&output=json\" | jq length" \
  "for i in 1 2 3 4; do o=\$(curl -s --max-time 60 \"https://crt.sh/?q=brightwell-logistics.co.uk&output=json\" | jq length 2>/dev/null) && [ -n \"\$o\" ] && { echo \"\$o\"; break; }; sleep 20; done"
run "$WS" "curl -s \"$Q&output=json&exclude=expired&deduplicate=Y\" | jq length" \
  "for i in 1 2 3 4; do o=\$(curl -s --max-time 60 \"$Q&output=json&exclude=expired&deduplicate=Y\" | jq length 2>/dev/null) && [ -n \"\$o\" ] && { echo \"\$o\"; break; }; sleep 20; done"
