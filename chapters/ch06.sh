#!/usr/bin/env bash
# Chapter 6: Finding Subdomains and Live Hosts
# Start the lab first: sudo ./lab.sh start
# Steps 3 and 7 use the name lists saved in Chapters 4 and 5.
# Brute forcing and httpx are ACTIVE: run them only against systems you are allowed to test.
cd ~/recon/brightwell

# 6.2 Install Subfinder, httpx and Amass
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/owasp-amass/amass/v5/cmd/amass@latest
ls ~/go/bin
subfinder -version
amass -version
httpx -version
which -a httpx

# If httpx -version prints "Usage: httpx [OPTIONS] URL", Kali's Python httpx comes first.
# Put ~/go/bin at the front of PATH:
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
which httpx
httpx -version

# 6.3 Step 1: a first run of Subfinder
subfinder -d brightwell-logistics.co.uk

# 6.4 Step 2: where each name came from
subfinder -d brightwell-logistics.co.uk -silent -cs | sort

# 6.5 Step 3: save the names and compare
subfinder -d brightwell-logistics.co.uk -silent | sort -u > subdomains/subfinder.txt
wc -l subdomains/subfinder.txt
sort -u subdomains/ct-names.txt subdomains/dns-names.txt > subdomains/known.txt
comm -13 subdomains/known.txt subdomains/subfinder.txt
comm -23 subdomains/known.txt subdomains/subfinder.txt

# 6.6 Step 4: ask a passive DNS service yourself
curl -s "https://api.hackertarget.com/hostsearch/?q=brightwell-logistics.co.uk"; echo
host 198.51.100.25

# 6.7 Step 5: test for a wildcard
host qz7wx1.brightwell-logistics.co.uk
host qz7wx1.dev.brightwell-logistics.co.uk
host k3m9pa.dev.brightwell-logistics.co.uk

# 6.8 Step 6: brute force the names under dev
WL=/usr/share/dnsrecon/dnsrecon/data/subdomains-top1mil-5000.txt
dnsrecon -d dev.brightwell-logistics.co.uk -t brt -D $WL --iw 2>&1 | tail -4 | cut -c 33-
dnsrecon -d dev.brightwell-logistics.co.uk -t brt -D $WL --iw -f -c subdomains/brute.csv 2>&1 | cut -c 33-
cut -d , -f 3 subdomains/brute.csv | grep brightwell-logistics.co.uk | sort -u | tee subdomains/brute.txt

# 6.9 Step 7: one list, in scope only
sort -u subdomains/subfinder.txt subdomains/known.txt subdomains/brute.txt > subdomains/all.txt
wc -l subdomains/all.txt
for n in $(cat subdomains/all.txt); do host $n; done | grep 'has address 198.51.100.' | cut -d ' ' -f 1 | sort -u | tee subdomains/in-scope.txt

# 6.10 to 6.12 Steps 8 to 10: httpx (-r 192.0.2.53 is for the lab only)
httpx -l subdomains/in-scope.txt -r 192.0.2.53
httpx -l subdomains/in-scope.txt -r 192.0.2.53 -silent -sc -title -o web/httpx.txt | sort
httpx -l subdomains/in-scope.txt -r 192.0.2.53 -silent -server -td | sort

# 6.13 Step 11: the old mail server
httpx -u 198.51.100.25 -silent -sc -title
httpx -u 198.51.100.25 -silent -sc -title -fr
httpx -u 198.51.100.25 -silent -server -td -fr

# 6.14 Step 12: what a wildcard does to httpx
httpx -u qz7wx1.dev.brightwell-logistics.co.uk -r 192.0.2.53 -silent -sc -title

# 6.15 On the real internet: stop the lab first (sudo ./lab.sh stop)
# These only ask public sources and DNS. The training site asks visitors not to probe it,
# so do not run httpx or any scanner against the real domain.
subfinder -d brightwell-logistics.co.uk -silent | sort -u | tee subdomains/real-subfinder.txt
amass enum -d brightwell-logistics.co.uk -nf subdomains/real-subfinder.txt
amass subs -names -d brightwell-logistics.co.uk | sort -u | tee subdomains/real-amass.txt
amass subs -show -ip -d brightwell-logistics.co.uk
for n in $(sort -u subdomains/real-subfinder.txt subdomains/real-amass.txt); do host $n; done | grep -v IPv6
