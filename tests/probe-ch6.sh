#!/usr/bin/env bash
# Temporary: prints extra tool details while Chapter 6 is being written.
set -u
export PATH="$HOME/go/bin:$PATH"
D=brightwell-logistics.co.uk
p() { printf '\n######## %s\n' "$*"; bash -c "$*" 2>&1 | cat -A | cut -c 1-400 | head -${N:-80}; }
N=200 p 'httpx -h'
p "subfinder -d $D -stats -silent"
p "httpx -u portal.$D -r 192.0.2.53 -sc -title -td -server -ip -cl"
p "httpx -u portal.$D -sc -title"
p "httpx -u 198.51.100.25 -sc -title -fr -td -server -location"
p "httpx -l $HOME/recon/brightwell/subdomains/all.txt -r 192.0.2.53 -silent -sc -title"
p "httpx -l $HOME/recon/brightwell/subdomains/in-scope.txt -r 192.0.2.53 -silent -sc -title -server -td -ip -j | head -2"
p "ls -la ~/.config/subfinder ~/.config/httpx ~/.config/amass 2>&1"
