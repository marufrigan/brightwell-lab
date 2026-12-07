#!/usr/bin/env bash
# Runs the key commands from Chapters 2 to 6 against a running lab and checks the key
# values the book explains. Start the lab first: sudo ./lab.sh start
set -uo pipefail

WS="${WS:-$HOME/recon/brightwell}"
mkdir -p "$WS"/{whois,dns,subdomains,scans,web,people,notes}
cd "$WS"
pass=0; fail=0

check() {   # check "description" "expected text" 'command'
  local desc="$1" expect="$2" cmd="$3" out
  out=$(bash -c "$cmd" 2>&1)
  printf '\n$ %s\n%s\n' "$cmd" "$out"
  if grep -qF -- "$expect" <<< "$out"; then
    printf 'PASS  %s\n' "$desc"; pass=$((pass + 1))
  else
    printf 'FAIL  %s (expected: %s)\n' "$desc" "$expect"; fail=$((fail + 1))
  fi
}

echo "== Chapter 2"
check "lab resolves www"            "has address 203.0.113.24"     'host www.brightwell-logistics.co.uk'
check "portal exists"               "has address 198.51.100.20"    'host portal.brightwell-logistics.co.uk'
check "mail does not exist"         "NXDOMAIN"                     'host mail.brightwell-logistics.co.uk'

echo; echo "== Chapter 3"
check "whois client present"        "Version"                      'whois --version'
check "jq present"                  "jq-"                          'jq --version'
check "IANA bootstrap gives .uk"    "https://rdap.nominet.uk/uk/"  'curl -s https://data.iana.org/rdap/dns.json | jq -r '"'"'.services[] | select(.[0][] == "uk") | .[1][]'"'"''
check "RDAP domain saved"           "nameservers"                  'curl -s https://rdap.nominet.uk/uk/domain/brightwell-logistics.co.uk -o whois/domain.json && jq -r "keys[]" whois/domain.json'
check "RDAP expiry date"            "expiration: 2027-03-14"       'jq -r '"'"'.events[] | "\(.eventAction): \(.eventDate)"'"'"' whois/domain.json'
check "RDAP name servers"           "ns1.pennine-cloud.example"    'jq -r ".nameservers[].ldhName" whois/domain.json'
check "RDAP registrar"              "Pennine Cloud Hosting Ltd"    'jq -r '"'"'.entities[] | select(.roles[] == "registrar") | .vcardArray[1][] | select(.[0] == "fn") | .[3]'"'"' whois/domain.json'
check "port 43 WHOIS domain"        "Expiry date:  14-Mar-2027"    'whois brightwell-logistics.co.uk'
check "web server is shared hosting" "PENNINE-CLOUD-LDS1"          'whois 203.0.113.24'
check "head office range"           "BRIGHTWELL-LEEDS-HQ"          'whois -r 198.51.100.10'
check "RDAP for head office"        "\"parentHandle\": \"198.51.100.0 - 198.51.100.255\"" 'curl -s https://rdap.db.ripe.net/ip/198.51.100.10 | jq "{name, handle, type, parentHandle}"'
check "inverse lookup finds Wakefield" "BRIGHTWELL-WKF-DR"         "whois -h whois.ripe.net -- '-r -T inetnum -i mnt-by BRIGHTWELL-MNT'"
check "evidence saved"              "created:        2025-10-14"   "whois -r -T inetnum 198.51.100.70 > whois/wakefield.txt && grep -E 'inetnum|netname|created' whois/wakefield.txt"
check "AS lookup (exercise)"        "NORTHLINK"                    'whois AS64510'
check "unfiltered output (exercise)" "e-mail:"                     'whois -B 198.51.100.10'
check "dev host range (exercise)"   "BRIGHTWELL-WKF-DR"            'curl -s https://rdap.db.ripe.net/ip/198.51.100.66 | jq -r .name'

echo; echo "== Chapter 4"
check "dig answers A"               "203.0.113.24"                 'dig +short brightwell-logistics.co.uk'
check "name servers"                "ns1.pennine-cloud.example."   'dig +short NS brightwell-logistics.co.uk'
check "DMARC policy"                "p=none"                       'dig +short TXT _dmarc.brightwell-logistics.co.uk'
check "authoritative answer"        "flags: qr aa"                 'dig @ns1.pennine-cloud.example brightwell-logistics.co.uk SOA +norecurse'
check "ns2 refuses AXFR"            "Transfer failed"              'dig axfr @ns2.pennine-cloud.example brightwell-logistics.co.uk'
check "ns1 allows AXFR"             "fs01.brightwell-logistics.co.uk" 'dig axfr @ns1.pennine-cloud.example brightwell-logistics.co.uk'
check "reverse lookup"              "web-lds1-24.pennine-cloud.example" 'host 203.0.113.24'
check "reverse sweep finds relay"   "mail-relay-old"               'for i in $(seq 0 31); do host 198.51.100.$i; done | grep pointer'

echo; echo "== Chapter 5"
Q='https://crt.sh/?q=%25.brightwell-logistics.co.uk'
check "crt.sh JSON saved"           "20"                           "curl -s \"$Q&output=json\" -o subdomains/ct.json && jq length subdomains/ct.json"
check "CT finds jenkins"            "jenkins.brightwell-logistics.co.uk" "jq -r '.[].name_value' subdomains/ct.json | sort -u"
check "names only in CT"            "webmail.brightwell-logistics.co.uk" "dig axfr @ns1.pennine-cloud.example brightwell-logistics.co.uk > dns/axfr-ns1.txt; jq -r '.[].name_value' subdomains/ct.json | sed 's/^\\*\\.//' | sort -u > subdomains/ct-names.txt; awk '\$4 == \"A\" || \$4 == \"CNAME\" {print \$1}' dns/axfr-ns1.txt | sed 's/\\.\$//' | sort -u > subdomains/dns-names.txt; comm -13 subdomains/dns-names.txt subdomains/ct-names.txt"
check "jenkins is not in public DNS" "NXDOMAIN"                    'host jenkins.brightwell-logistics.co.uk'
check "oldest certificate"          "2019-03-14"                   "jq -r '.[] | [.not_before[:10], .not_after[:10], .common_name] | @tsv' subdomains/ct.json | sort -u"
check "current certificates only"   "7"                            "curl -s \"$Q&output=json&exclude=expired&deduplicate=Y\" | jq length"
check "HTML results page"           "Matching Identities"          "curl -s \"$Q\""

echo; echo "== Chapter 6"
D=brightwell-logistics.co.uk
check "passive DNS stand-in"        "webmail.$D,198.51.100.25"     "curl -s \"https://api.hackertarget.com/hostsearch/?q=$D\""
check "Anubis stand-in"             "test-portal.$D"               "curl -s https://anubisdb.com/anubis/subdomains/$D"
check "no wildcard at the top"      "NXDOMAIN"                     "host qz7wx1.$D"
check "wildcard under dev"          "has address 198.51.100.66"    "host qz7wx1.dev.$D"
check "real name under dev"         "has address 198.51.100.69"    "host git.dev.$D"
check "dev zone not transferred"    "Transfer failed"              "dig axfr @ns1.pennine-cloud.example dev.$D"
check "main transfer unchanged"     "XFR size: 20 records"         "dig axfr @ns1.pennine-cloud.example $D"
check "portal web server"           "Brightwell Track - Customer Login" "curl -sk https://portal.$D/"
check "API asks for a key"          "401"                          "curl -sk -o /dev/null -w '%{http_code}' https://api.$D/"
check "old site is HTTP only"       "Apache/2.2.15 (CentOS)"       "curl -sI http://old.$D/"
check "old mail server answers"     "X-OWA-Version: 15.0.1497.2"   "curl -skIL https://198.51.100.25/"
check "directory listing on files"  "track-db-2026-12-01.sql.gz"   "curl -s http://files.dev.$D/"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
