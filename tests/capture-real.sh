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

# Chapter 5. crt.sh is a free service and is often busy, so its downloads are retried quietly.
CS='https://api.certspotter.com/v1/issuances?domain=brightwell-logistics.co.uk&include_subdomains=true'
Q='https://crt.sh/?q=%25.brightwell-logistics.co.uk'
mkdir -p "$WS/subdomains"
fig fig5-r1
run "$WS" "curl -s \"$CS&expand=dns_names&expand=issuer\" -o subdomains/real-certspotter.json"
run "$WS" "jq length subdomains/real-certspotter.json"
run "$WS" "jq -r '.[] | [.not_before[:16], .issuer.friendly_name, (.dns_names | join(\" \"))] | @tsv' subdomains/real-certspotter.json"

fig fig5-r2
run "$WS" "jq -r '.[].dns_names[]' subdomains/real-certspotter.json | sort -u"
run "$WS" "dig +short staging.brightwell-logistics.co.uk"
run "$WS" "dig +short dev.brightwell-logistics.co.uk"

fig fig5-r3
run "$WS" "curl -s \"$Q&output=json\" -o subdomains/real-ct.json" \
  "for i in 1 2 3 4 5 6; do curl -s --max-time 60 \"$Q&output=json\" -o subdomains/real-ct.json && jq -e 'type == \"array\"' subdomains/real-ct.json >/dev/null 2>&1 && break; sleep 30; done"
run "$WS" "jq length subdomains/real-ct.json"
run "$WS" "jq -r '.[] | [.not_before[:10], .common_name, (.issuer_name | sub(\".*CN=\"; \"\"))] | @tsv' subdomains/real-ct.json | sort -u"

fig fig5-probe
run "$WS" "jq '.[0]' subdomains/real-ct.json"
run "$WS" "jq '.[0] | {issuer}' subdomains/real-certspotter.json"
run "$WS" "jq -r '.[].name_value' subdomains/real-ct.json | sort -u"

# Chapter 6. Subfinder and Amass only ask public sources. The training site asks visitors not to
# probe it, so on the real domain the chapter stops at DNS lookups and a browser visit.
export PATH="$HOME/go/bin:$PATH"
D=brightwell-logistics.co.uk
fig fig6-r1
run "$WS" "subfinder -d $D -silent | sort -u | tee subdomains/real-subfinder.txt"
fig fig6-r2
run "$WS" "amass enum -d $D -nf subdomains/real-subfinder.txt" "timeout 1800 amass enum -d $D -nf subdomains/real-subfinder.txt"
run "$WS" "amass subs -names -d $D | sort -u | tee subdomains/real-amass.txt"
run "$WS" "amass subs -show -ip -d $D"
fig fig6-r3
run "$WS" "for n in \$(sort -u subdomains/real-subfinder.txt subdomains/real-amass.txt); do host \$n; done | grep -v IPv6"

# Chapter 7. Reading the website's public files and asking the Internet Archive. The training site
# allows this ("read this website and its public files"); nothing here probes it.
W=https://www.brightwell-logistics.co.uk
CDX=https://web.archive.org/cdx/search/cdx
mkdir -p "$WS/web"
fig fig7-r1
run "$WS" "curl -s $W/robots.txt"
run "$WS" "curl -s $W/sitemap.xml | grep -o '<loc>[^<]*' | cut -d '>' -f 2"
fig fig7-r2
run "$WS" "curl -s \"$CDX?url=$D&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey\" | tee web/real-wayback.txt" \
  "for i in 1 2 3 4; do curl -s --max-time 90 \"$CDX?url=$D&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey\" -o web/real-wayback.txt && ! grep -q '<html' web/real-wayback.txt && break; sleep 60; done; cat web/real-wayback.txt"
run "$WS" "wc -l < web/real-wayback.txt"

fig fig8-r1
run "$WS" "curl -s https://internetdb.shodan.io/185.199.108.153 | jq '{ip, ports, cpes, tags, hostnames: (.hostnames | length)}'"
run "$WS" "curl -s https://internetdb.shodan.io/192.0.2.1" "curl -s https://internetdb.shodan.io/192.0.2.1; echo"

# Chapter 9. theHarvester with two free sources, against the real domain.
fig fig9-r1
run "$WS" "theHarvester -d $D -b crtsh,hackertarget" "theHarvester -d $D -b crtsh,hackertarget | sed -e '/^\\*/d' -e '/^Read proxies/d'"

# Chapter 10. The brochure on the real training website: a public file the site invites visitors to read.
fig fig10-r1
mkdir -p "$WS/docs"
run "$WS" "curl -s https://www.$D/downloads/Brightwell-Services-Brochure-2026.pdf -o docs/real-brochure.pdf"
run "$WS" "exiftool -Author -Creator -CreateDate -Comments docs/real-brochure.pdf"

# Chapter 11. TruffleHog on its makers' own public test repository on GitHub, which holds
# deliberately leaked keys (canary tokens). --no-verification: nothing is tested.
fig fig11-r1
run "$WS" "trufflehog git https://github.com/trufflesecurity/test_keys --no-verification --json 2>/dev/null | jq -r '[.DetectorName, .SourceMetadata.Data.Git.file] | @tsv' | sort | uniq -c"

# Chapter 12. A real public S3 bucket: NOAA's weather data in the AWS Open Data Registry, which is
# public on purpose so that anyone can read it without an AWS account.
fig fig12-r1
run "$WS" "dig +noall +answer noaa-ghcn-pds.s3.amazonaws.com"
run "$WS" "curl -sI https://noaa-ghcn-pds.s3.amazonaws.com/ | grep -iE '^(HTTP|x-amz-bucket-region|server)'"
run "$WS" "whois \$(dig +short noaa-ghcn-pds.s3.amazonaws.com | tail -1) | grep -E '^(NetName|OrgName)'"
fig fig12-r2
run "$WS" "aws s3 ls s3://noaa-ghcn-pds --no-sign-request"
fig fig12-r3
run "$WS" "curl -sI https://brightwell-logistics-co-uk.s3.amazonaws.com/ | head -1"
run "$WS" "dig +short MX $D"

# Chapter 13. Public DNS records only; nothing here talks to a mail server.
# NCSC uses Microsoft 365, as Brightwell does, so its records are the right comparison.
export PATH="$HOME/.local/bin:$PATH"
mkdir -p "$WS/email"
N=ncsc.gov.uk
fig fig13-r1
run "$WS" "dig +short MX $N"
run "$WS" "dig +short TXT $N | grep spf1"
run "$WS" "dig +short CNAME selector1._domainkey.$N"
run "$WS" "dig +short TXT _dmarc.$N"
fig fig13-rx
run "$WS" "checkdmarc $N -o email/real-ncsc.json"
fig fig13-r2
run "$WS" "jq '{spf_all: .spf.parsed.all, spf_lookups: .spf.dns_lookups, dmarc_p: .dmarc.tags.p.value, dmarc_sp: .dmarc.tags.sp.value, mta_sts: .mta_sts.valid, tls_reports: .smtp_tls_reporting.valid, bimi: .bimi.valid}' email/real-ncsc.json"
run "$WS" "jq -r '.. | (.warnings? // empty)[], (.error? // empty)' email/real-ncsc.json"
fig fig13-probe
run "$WS" "dig +short TXT spf.protection.outlook.com"
run "$WS" "dig +short CNAME selector1._domainkey.microsoft.com; dig +short CNAME selector2._domainkey.$N"
run "$WS" "dig +short TXT selector1._domainkey.$N | cut -c 1-80"
run "$WS" "dig +short TXT gov.uk | grep spf1; dig +short TXT _dmarc.gov.uk"
run "$WS" "checkdmarc gov.uk -o email/real-govuk.json; jq -r '.. | (.warnings? // empty)[], (.error? // empty)' email/real-govuk.json"
run "$WS" "jq . email/real-ncsc.json | head -150"

# Chapter 15. One ordinary page request each to the authors' own training website (GitHub Pages):
# WhatWeb at its default level 1 asks for the home page once, like a browser. No wafw00f here: it sends
# attack strings, and the site is hosted on GitHub's servers.
fig fig15-r1
run "$WS" "whatweb https://www.brightwell-logistics.co.uk"
run "$WS" "curl -sI https://www.brightwell-logistics.co.uk | grep -iE '^(server|via|x-served-by|x-cache|x-github-request-id|strict-transport)'"

# Chapter 14. scanme.nmap.org is the Nmap project's own test machine: the project allows people to
# scan it for testing, up to about a dozen scans a day. Four light scans, only when SCANME=1 is set
# (the book's figures were captured on 14 December 2026), so routine CI runs leave it alone.
[ "${SCANME:-0}" = 1 ] || exit 0
fig fig14-r1
run "$WS" "sudo nmap scanme.nmap.org"
run "$WS" "sudo nmap -Pn scanme.nmap.org"
fig fig14-r2
run "$WS" "sudo nmap -Pn -sV -sC -p 22,80 scanme.nmap.org"
fig fig14-rx
run "$WS" "nmap -Pn -sT -p 22,80,9929,31337 scanme.nmap.org"
