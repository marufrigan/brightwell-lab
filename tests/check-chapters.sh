#!/usr/bin/env bash
# Runs the key commands from Chapters 2 to 10 against a running lab and checks the key
# values the book explains. Start the lab first: sudo ./lab.sh start
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"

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

echo; echo "== Chapter 7"
S='https://search.example/search?q='
CDX=https://web.archive.org/cdx/search/cdx
check "search: everything indexed"  "20 results"                   "curl -s \"${S}site%3Abrightwell-logistics.co.uk\""
check "search: not www"             "10 results"                   "curl -s \"${S}site%3Abrightwell-logistics.co.uk+-site%3Awww.brightwell-logistics.co.uk\""
check "search: open directory"      "track-db-2026-12-01.sql.gz"   "curl -s \"${S}intitle%3A%22index+of%22+site%3Abrightwell-logistics.co.uk\""
check "search: documents"           "4 results"                    "curl -s \"${S}site%3Abrightwell-logistics.co.uk+%28filetype%3Apdf+OR+filetype%3Adocx+OR+filetype%3Axlsx%29\""
check "search: telling words"       "IT Induction Guide"           "curl -s \"${S}site%3Abrightwell-logistics.co.uk+%28password+OR+username+OR+%22internal+use+only%22%29\""
check "search: blocked by robots"   "No information is available"  "curl -s \"${S}site%3Awww.brightwell-logistics.co.uk+inurl%3Astaff\""
check "search: other websites"      "3 results"                    "curl -s \"${S}%22brightwell-logistics.co.uk%22+-site%3Abrightwell-logistics.co.uk\""
check "robots.txt"                  "Disallow: /old-portal/"       "curl -s https://www.brightwell-logistics.co.uk/robots.txt"
check "sitemap"                     "https://www.brightwell-logistics.co.uk/team.html" "curl -s https://www.brightwell-logistics.co.uk/sitemap.xml | grep -o '<loc>[^<]*' | cut -d '>' -f 2"
check "Jira knowledge base article" "10443"                        "curl -s https://jira.$D/servicedesk/customer/kb/view/2031617"
check "Q&A post"                    "fastcgi_pass 10.20.1.21:9000" "curl -s https://codeanswers.example/questions/88214/nginx-502-bad-gateway-after-upgrading-to-php-8-2"
check "hosting case study"          "Exchange 2013"                "curl -s https://www.pennine-cloud.example/case-studies/brightwell-logistics"
check "Wayback: every address"      "brightwell-wp-2019-06-10.zip 200" "curl -s \"$CDX?url=$D&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey\""
check "Wayback: backup folder gone" "text/html 404"                "curl -s \"$CDX?url=www.$D/backup/&matchType=prefix&fl=timestamp,original,mimetype,statuscode,length\""

echo; echo "== Chapter 8"
I="$REPO/lab/data/internet-scans"
check "Shodan file: 17 banners"     "17"                           "zcat $I/shodan-brightwell.json.gz | wc -l"
check "Shodan: Exchange still seen" "2027-01-11T22:14:37"          "zcat $I/shodan-brightwell.json.gz | jq -r 'select(.ip_str == \"198.51.100.25\" and .port == 443) | .timestamp'"
check "Shodan: VPN on 10443"        "FG100FTK21004512"             "zcat $I/shodan-brightwell.json.gz | jq -r 'select(.port == 10443) | .ssl.cert.subject.CN'"
check "Shodan: RDP with no name"    "WKF-BKP01.brightwell.local"   "zcat $I/shodan-brightwell.json.gz | jq -r 'select(.port == 3389) | .data'"
check "Shodan: old Apache"          "2.2.15"                       "zcat $I/shodan-brightwell.json.gz | jq -r 'select(.ip_str == \"198.51.100.30\") | .version'"
check "Shodan: Jira"                "Atlassian Jira"               "zcat $I/shodan-brightwell.json.gz | jq -r 'select(.ip_str == \"198.51.100.22\") | .product'"
check "Censys file: 12 hosts"       "12"                           "jq length $I/censys-brightwell.json"
check "Censys: SSH on dev"          "198.51.100.66 22 SSH"         "jq -r '.[] | .ip as \$ip | .services[] | \"\\(\$ip) \\(.port) \\(.protocol)\"' $I/censys-brightwell.json"

echo; echo "== Chapter 9"
H="https://api.hunter.io/v2/domain-search?domain=$D&api_key=lab-key"
check "team page: 8 addresses"      "8"                            "curl -s https://www.$D/team.html | grep -Eo '[a-z0-9._-]+@$D' | sort -u | wc -l"
check "Hunter: email pattern"       "{first}.{last}"               "curl -s \"$H\" | jq -r .data.pattern"
check "Hunter: 10 addresses"        "10"                           "curl -s \"$H\" | jq .meta.results"
check "Hunter: leaver still valid"  "valid"                        "curl -s \"$H\" | jq -r '.data.emails[] | select(.value | startswith(\"james.\")) | .verification.status'"
check "Hunter: free limit"          "pagination_error"             "curl -s \"$H&limit=20\""
check "Python trusts the lab CA"     "\"total\": 10"                "python3 -c \"import urllib.request; print(urllib.request.urlopen('https://api.hunter.io/v2/email-count?domain=$D').read().decode())\""
check "LinkedIn dork: 4 profiles"    "4 results"                   "curl -s \"https://search.example/search?q=site%3Alinkedin.com+%22Brightwell+Logistics%22&output=text\""
check "LinkedIn: finds Lucy Fenwick" "Lucy Fenwick"                "curl -s \"https://search.example/search?q=site%3Alinkedin.com+%22Brightwell+Logistics%22&output=text\""
check "Hunter: needs a key"         "no_valid_api_key"             "curl -s \"https://api.hunter.io/v2/domain-search?domain=$D\""

echo; echo "== Chapter 10"
O="http://old.$D/docs"
check "old: handbook served"        "application/pdf"              "curl -s -o /dev/null -w '%{content_type}' $O/Driver-Handbook-2016.pdf"
check "old: induction guide served" "wordprocessingml"             "curl -s -o /dev/null -w '%{content_type}' $O/IT-Induction-Guide.docx"
check "old: rates sheet served"     "spreadsheetml"                "curl -s -o /dev/null -w '%{content_type}' $O/haulage-rates-2019.xlsx"
check "careers page: depot photo"   "wakefield-depot.jpg"          "curl -s https://www.$D/careers.html"
check "depot photo served"          "image/jpeg"                   "curl -s -o /dev/null -w '%{content_type}' https://www.$D/assets/wakefield-depot.jpg"
if command -v exiftool >/dev/null; then
  check "induction: author g.cole"  "g.cole"                       "curl -s $O/IT-Induction-Guide.docx -o /tmp/ch10.docx && exiftool -Creator /tmp/ch10.docx"
  check "rates: hidden sheet name"  "Margins"                      "curl -s $O/haulage-rates-2019.xlsx -o /tmp/ch10.xlsx && exiftool -TitlesOfParts /tmp/ch10.xlsx"
fi

echo; echo "== Chapter 11"
API=https://api.codehub.example
check "codehub: Tom's profile"      "Leeds, UK"                     "curl -s $API/users/tom-riley-dev"
check "codehub: 3 repositories"     "3"                             "curl -s $API/users/tom-riley-dev/repos | jq length"
check "code search needs a token"   "Requires authentication"       "curl -s \"$API/search/code?q=brightwell-logistics.co.uk\""
check "code search: 4 files"        "4"                             "curl -s -H 'Authorization: Bearer lab-token' \"$API/search/code?q=brightwell-logistics.co.uk\" | jq .total_count"
check "code search: no .env now"    "0"                             "curl -s -H 'Authorization: Bearer lab-token' \"$API/search/code?q=brightwell+filename:.env\" | jq .total_count"
check "profile page"                "bw-deploy-scripts"             "curl -s https://codehub.example/tom-riley-dev"
if command -v git >/dev/null; then
  rm -rf /tmp/ch11-repo
  check "git clone over HTTPS"      "6"                             "git clone -q https://codehub.example/tom-riley-dev/bw-deploy-scripts.git /tmp/ch11-repo && git -C /tmp/ch11-repo rev-list --count HEAD"
  check "deleted .env in history"   "S3_BACKUP_BUCKET=brightwell-track-backups" "git -C /tmp/ch11-repo show 790b898^:.env"
fi
if command -v trufflehog >/dev/null; then
  check "TruffleHog: AWS and key"   "AWS PrivateKey"                "cd /tmp/ch11-repo && trufflehog git file://. --no-verification --json 2>/dev/null | jq -r .DetectorName | sort | xargs"
fi

echo; echo "== Chapter 12"
S3=s3.amazonaws.com
check "track page uses S3"          "brightwell-assets.s3.eu-west-2.amazonaws.com" "curl -s https://www.$D/track.html | grep -oE '[a-z0-9.-]+\.amazonaws\.com' | sort -u"
check "S3 name has a CNAME"         "s3-r-w.eu-west-2.amazonaws.com" "dig +noall +answer brightwell-assets.s3.eu-west-2.amazonaws.com"
check "no such bucket"              "NoSuchBucket"                  "curl -s https://brightwell-no-such-bucket.$S3/"
check "backups bucket is private"   "AccessDenied"                  "curl -s https://brightwell-track-backups.$S3/"
check "bucket region header"        "x-amz-bucket-region: us-east-1" "curl -sI https://brightwell-backup.$S3/"
check "dev bucket lists files"      "exports/customers-2025-09.csv" "curl -s https://brightwell-track-dev.$S3/"
check "dev bucket listing (v2)"     "<CommonPrefixes><Prefix>db/</Prefix>" "curl -s 'https://brightwell-track-dev.s3.eu-west-2.amazonaws.com/?list-type=2&delimiter=/'"
check "README readable"             "TEST DATA ONLY"                "curl -s https://brightwell-track-dev.$S3/README.txt"
check "wrong region redirects"      "PermanentRedirect"             "curl -s https://brightwell-track-dev.s3.us-east-1.amazonaws.com/"
check "Azure account exists"        "192.0.2.90"                    "dig +short brightwelllogistics.blob.core.windows.net"
check "Azure: unknown account"      "NXDOMAIN"                      "host brightwell.blob.core.windows.net"
check "Azure: HTTPS only"           "does not support http"         "curl -sI http://brightwelllogistics.blob.core.windows.net/"
check "Google: no bucket"           "NoSuchBucket"                  "curl -s https://storage.googleapis.com/brightwelllogistics"
check "STS: key not valid"          "InvalidClientTokenId"          "curl -s -X POST -H 'Authorization: AWS4-HMAC-SHA256 Credential=lab' -d 'Action=GetCallerIdentity&Version=2011-06-15' https://sts.eu-west-2.amazonaws.com/"
if command -v aws >/dev/null; then
  # Kali's awscli uses the system certificate store. Amazon's own installer (as on GitHub's Ubuntu
  # runners) brings its own, so point it at the system store, which holds the lab CA.
  export AWS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
  check "aws: dev bucket top level" "PRE exports/"                  "aws s3 ls s3://brightwell-track-dev --no-sign-request --region eu-west-2"
  check "aws: backups denied"       "AccessDenied"                  "aws s3 ls s3://brightwell-track-backups --no-sign-request --region eu-west-2"
fi
if command -v cloud_enum >/dev/null; then
  check "cloud_enum: open bucket"   "OPEN S3 BUCKET: http://brightwell-track-dev.s3.amazonaws.com/" "cloud_enum -k brightwell-track-dev -qs --disable-azure --disable-gcp -ns 192.0.2.53"
fi

echo; echo "== Chapter 13"
MX=brightwelllogistics-co-uk.mail.protection.outlook.com
check "MX is Microsoft 365"         "$MX."                          "dig +short MX $D"
check "MX host is the lab"          "192.0.2.25"                    "dig +short $MX"
check "SPF soft fail"               "include:spf.protection.outlook.com ~all" "dig +short TXT $D"
check "Microsoft SPF ends -all"     "-all"                          "dig +short TXT spf.protection.outlook.com"
check "no DKIM selector1"           "NXDOMAIN"                      "dig TXT selector1._domainkey.$D"
check "DMARC p=none"                "p=none"                        "dig +short TXT _dmarc.$D"
check "no MTA-STS"                  "NXDOMAIN"                      "dig TXT _mta-sts.$D"
check "SMTP banner"                 "Microsoft ESMTP MAIL Service"  "exec 3<>/dev/tcp/192.0.2.25/25; head -1 <&3; printf 'QUIT\\r\\n' >&3; exec 3<&-"
if command -v swaks >/dev/null; then
  check "swaks: mailbox exists"     "250 2.1.5 Recipient OK"        "swaks --to helen.marsh@$D --from test@example.com --server $MX --quit-after RCPT"
  check "swaks: no mailbox"         "550 5.4.1 Recipient address rejected" "swaks --to r.patel@$D --from test@example.com --server $MX --quit-after RCPT"
  check "swaks: STARTTLS works"     "TLS started"                   "swaks --to helen.marsh@$D --from test@example.com --server $MX --tls --quit-after RCPT"
fi
if command -v checkdmarc >/dev/null; then
  check "checkdmarc: p=none warning" "A p tag value of none"        "checkdmarc $D"
fi

echo; echo "== Chapter 14 (active phase: needs root, nmap and nftables)"
if [ "$(id -u)" -eq 0 ] && command -v nmap >/dev/null && command -v nft >/dev/null && python3 -c 'import paramiko' 2>/dev/null; then
  "$REPO/lab.sh" active > /dev/null
  check "Exchange gone (.25 down)"    "0 hosts up"                    "nmap -sn 198.51.100.25"
  check "VPN: 443 open"               "443/tcp open"                  "nmap -p 443 198.51.100.10"
  check "VPN: port 80 filtered"       "80/tcp filtered"               "nmap -p 80 198.51.100.10"
  check "VPN: 10443 open"             "10443/tcp open"                "nmap -p 10443 198.51.100.65"
  check "VPN: FortiGate version"      "Fortinet"                      "nmap -sV -p 443 198.51.100.10"
  check "VPN: factory certificate"    "commonName=FG100FTK21004512"   "nmap -sC -p 443 198.51.100.10"
  check "Jira version"                "Atlassian JIRA 9.4.8"          "nmap -sV -p 443 198.51.100.22"
  check "old: Apache 2.2.15"          "Apache httpd 2.2.15"           "nmap -sV -p 80 198.51.100.30"
  check "old: TRACE allowed"          "TRACE"                         "nmap -sC -p 80 198.51.100.30"
  check "dev: OpenSSH"                "OpenSSH 9.6p1"                 "nmap -sV -p 22 198.51.100.66"
  check "dev: host keys"              "(ED25519)"                     "nmap -sC -p 22 198.51.100.66"
  "$REPO/lab.sh" passive > /dev/null
  check "passive again: .25 answers"  "X-OWA-Version: 15.0.1497.2"   "curl -skIL https://198.51.100.25/"
else
  echo "   (skipped)"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
