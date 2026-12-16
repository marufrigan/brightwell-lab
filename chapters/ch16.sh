#!/usr/bin/env bash
# Chapter 16: Automating Recon (Recon-ng, SpiderFoot)
# Most modules ask third-party sources (passive), but some read the target's websites, guess DNS names or
# check certificates (active). Run them only against systems you have written permission to test, inside
# the agreed testing window. In the lab, every target is on your own machine.
#
# The lab must be in the active testing window (Chapter 14): cd ~/brightwell-lab && sudo ./lab.sh active
# Install if missing: sudo apt install -y recon-ng spiderfoot
recon-ng --version
spiderfoot -V
cd ~/recon/brightwell && mkdir -p auto

# 16.3 to 16.7: Recon-ng. Start it with:   recon-ng -w brightwell
# then type these commands at the [recon-ng][brightwell] > prompt:
#   marketplace refresh
#   marketplace search domains-hosts
#   keys add hunter_io YOUR_HUNTER_KEY            (any text works in the lab)
#   marketplace install hackertarget
#   marketplace install certificate_transparency
#   marketplace install hosts-hosts/resolve
#   marketplace install hunter_io
#   marketplace install reporting/list
#   options set NAMESERVER 192.0.2.53
#   db insert domains                              (domain: brightwell-logistics.co.uk, notes: Enter)
#   modules load hackertarget
#   run
#   modules load certificate_transparency
#   run
#   modules load hosts-hosts/resolve
#   run
#   db query select rowid, host, ip_address, module from hosts
#   modules load hunter_io
#   run
#   db query select first_name, last_name, email from contacts
#   modules load reporting/list
#   options set COLUMN host
#   options set FILENAME /home/kali/recon/brightwell/auto/recon-ng-hosts.txt
#   run
#   exit

# 16.7 Step 5: compare with the work by hand (subdomains/in-scope.txt is from Chapter 6)
sort -u auto/recon-ng-hosts.txt > auto/tool-hosts.txt
comm -3 auto/tool-hosts.txt subdomains/in-scope.txt

# 16.8 Step 6: SpiderFoot from the command line (about five minutes in the lab)
spiderfoot -M 2>/dev/null | wc -l
spiderfoot -M 2>/dev/null | grep -E '^sfp_(dnsresolve|crt|hackertarget|dnsbrute|spider|email|webserver|s3bucket|sslcert) '
spiderfoot -s brightwell-logistics.co.uk -m sfp_dnsresolve,sfp_crt,sfp_hackertarget,sfp_dnsbrute,sfp_spider,sfp_email,sfp_webserver,sfp_s3bucket,sfp_sslcert -o tab -H -n > auto/sf.tsv 2> auto/sf.log
cut -f 2 auto/sf.tsv | sort | uniq -c | sort -rn
grep -E 'Email Address|Unresolved|Cloud Storage' auto/sf.tsv | cut -f 2,3 | sort -u

# 16.9 Step 7: what SpiderFoot did not say
grep -c "module 'ssl' has no attribute" auto/sf.log
grep -c 'Spawning thread to check bucket' auto/sf.log
grep -o 'https://[a-z-]*\.s3\.amazonaws\.com' auto/sf.log | sort -u | head -3

# 16.10 Step 8: the web interface, on your own machine only. Then open http://127.0.0.1:5001
spiderfoot -l 127.0.0.1:5001

# Recon-ng: https://github.com/lanmaster53/recon-ng   SpiderFoot: https://github.com/smicallef/spiderfoot
