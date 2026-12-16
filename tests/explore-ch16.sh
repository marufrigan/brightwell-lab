#!/usr/bin/env bash
# Temporary: find out how SpiderFoot and Recon-ng behave against the lab on Kali.
set -u
x() { echo; echo "==== $*"; timeout 600 bash -c "$*" 2>&1 | cut -c1-400 | head -${LINES_MAX:-80}; echo "[rc ${PIPESTATUS[0]}]"; }
D=brightwell-logistics.co.uk
x "dpkg -l spiderfoot recon-ng | tail -2; python3 --version"
x "spiderfoot --help"
x "spiderfoot -M | wc -l; spiderfoot -M | head -5"
LINES_MAX=400 x "spiderfoot -M"
x "spiderfoot -T | wc -l"
LINES_MAX=200 x "spiderfoot -s $D -m sfp_dnsresolve,sfp_crt,sfp_hackertarget,sfp_dnsbrute,sfp_dnszonexfer -q -o tab"
LINES_MAX=300 x "time spiderfoot -s $D -m sfp_dnsresolve,sfp_crt,sfp_hackertarget,sfp_dnszonexfer,sfp_spider,sfp_email,sfp_webserver,sfp_sslcert,sfp_strangeheaders,sfp_webframework,sfp_s3bucket,sfp_azureblobstorage,sfp_hunter,sfp_names,sfp_phone,sfp_pageinfo,sfp_filemeta,sfp_dnscommonsrv,sfp_dnsraw,sfp_whois,sfp_portscan_tcp,sfp_countryname,sfp_company -o csv"
x "ls -la ~/.spiderfoot/ 2>&1; ls -la /usr/share/spiderfoot 2>&1 | head"
# web UI screenshot
x "(spiderfoot -l 127.0.0.1:5001 > /tmp/sfweb.log 2>&1 &) ; sleep 8; curl -s http://127.0.0.1:5001/ | head -30; curl -s http://127.0.0.1:5001/scanlist | head -c 1500"
x "cat /tmp/sfweb.log | tail -20"
# recon-ng
x "recon-ng --version; recon-cli --help"
x "recon-cli -w explore -C 'marketplace refresh'"
LINES_MAX=300 x "recon-cli -w explore -C 'marketplace search' "
for m in recon/domains-hosts/hackertarget recon/domains-hosts/certificate_transparency recon/hosts-hosts/resolve recon/hosts-hosts/reverse_resolve recon/netblocks-hosts/reverse_resolve recon/domains-contacts/hunter_io recon/domains-contacts/whois_pocs recon/domains-hosts/brute_hosts recon/domains-hosts/ssl_san discovery/info_disclosure/interesting_files reporting/html reporting/csv reporting/list recon/hosts-ports/shodan_hostname recon/contacts-contacts/mangle recon/domains-domains/brute_suffix; do x "recon-cli -w explore -C 'marketplace install $m'"; done
x "recon-cli -w explore -C 'options list'"
x "recon-cli -w explore -C 'options set NAMESERVER 192.0.2.53'"
x "recon-cli -w explore -C 'db insert domains brightwell-logistics.co.uk~'"
x "recon-cli -w explore -m recon/domains-hosts/hackertarget -o SOURCE=$D -x"
x "recon-cli -w explore -m recon/domains-hosts/certificate_transparency -o SOURCE=$D -x"
x "recon-cli -w explore -m recon/hosts-hosts/resolve -x"
x "recon-cli -w explore -C 'keys add hunter_io lab-key-123'"
x "recon-cli -w explore -m recon/domains-contacts/hunter_io -o SOURCE=$D -x"
x "recon-cli -w explore -m recon/domains-contacts/whois_pocs -o SOURCE=$D -x"
x "recon-cli -w explore -m recon/domains-hosts/brute_hosts -o SOURCE=$D -x | tail -40"
x "recon-cli -w explore -m recon/hosts-hosts/reverse_resolve -x"
x "recon-cli -w explore -m discovery/info_disclosure/interesting_files -o SOURCE=www.$D -x"
x "recon-cli -w explore -C 'show hosts'"
x "recon-cli -w explore -C 'show contacts'"
x "recon-cli -w explore -C 'dashboard'"
x "recon-cli -w explore -C \"db query select host, ip_address, module from hosts order by host\""
x "recon-cli -w explore -m reporting/csv -o FILENAME=/tmp/hosts.csv -x; cat /tmp/hosts.csv"
x "recon-cli -w explore -m reporting/html -o CREATOR=Northgate -o CUSTOMER=Brightwell -o FILENAME=/tmp/r.html -x; ls -la /tmp/r.html"
printf 'workspaces create rc\noptions set NAMESERVER 192.0.2.53\ndb insert domains\n%s\n\nmodules load recon/domains-hosts/hackertarget\noptions set SOURCE %s\nrun\nshow hosts\nexit\n' "$D" "$D" > /tmp/r.rc
x "cat /tmp/r.rc; recon-ng -r /tmp/r.rc --no-version 2>&1 | head -80"
x "ls ~/.recon-ng ~/.recon-ng/workspaces/explore"
