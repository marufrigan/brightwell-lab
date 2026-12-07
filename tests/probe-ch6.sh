#!/usr/bin/env bash
# Temporary: prints extra tool details while Chapter 6 is being written.
set -u
export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"
D=brightwell-logistics.co.uk
p() { printf '\n######## %s\n' "$*"; bash -c "$*" 2>&1 | cat -A | cut -c 1-400 | head -${N:-80}; }
p 'dpkg -L dnsrecon | grep -i txt; dpkg -l dnsrecon | tail -1'
p 'which -a httpx subfinder amass; go version; go env GOPATH'
N=200 p 'subfinder -h'
N=200 p 'httpx -h'
N=120 p 'amass -h; amass enum -h'
p "subfinder -d $D -silent -cs"
p "subfinder -d $D -silent -oJ -cs"
p "subfinder -d $D -stats"
p "subfinder -ls"
p "subfinder -d $D -v"
p "dnsrecon -d dev.$D -t brt -D /usr/share/dnsrecon/subdomains-top1mil-5000.txt --iw -f -c /tmp/b.csv -j /tmp/b.json 2>&1 | tail; cat /tmp/b.csv; head -c 1500 /tmp/b.json"
p "httpx -u portal.$D -r 192.0.2.53 -sc -title -td -server -ip -cl"
p "httpx -u portal.$D -sc -title"
p "httpx -u old.$D -r 192.0.2.53 -sc -title -server -td"
p "httpx -u files.dev.$D -r 192.0.2.53 -sc -title -server -td"
p "httpx -u 198.51.100.25 -sc -title -fr -td -server -location"
p "httpx -l $HOME/recon/brightwell/subdomains/all.txt -r 192.0.2.53 -silent -sc -title"
p "httpx -l $HOME/recon/brightwell/subdomains/in-scope.txt -r 192.0.2.53 -silent -sc -title -server -td -ip -j | head -2"
p "ls -la ~/.config/subfinder ~/.config/httpx ~/.config/amass 2>&1"
