#!/usr/bin/env bash
# Chapter 6 figures, captured against the running Brightwell Lab. Run as the kali user, after
# capture-ch5.sh (Step 3 compares Subfinder's names with the lists saved in Chapters 4 and 5).
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/subdomains" "$WS/web"
export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
D=brightwell-logistics.co.uk
WL=/usr/share/dnsrecon/dnsrecon/data/subdomains-top1mil-5000.txt

# 6.2 Install the tools
fig fig6-1
run "~" "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
run "~" "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
run "~" "go install -v github.com/owasp-amass/amass/v5/cmd/amass@latest"

fig fig6-2
run "~" "ls ~/go/bin"
run "~" "subfinder -version"
run "~" "amass -version"
run "~" "httpx -version"
run "~" "which -a httpx"

# Kali's Python httpx comes first in PATH. Put ~/go/bin at the front.
fig fig6-2b
run "~" "echo 'export PATH=\"\$HOME/go/bin:\$PATH\"' >> ~/.zshrc"
run "~" "source ~/.zshrc" "true"
run "~" "which httpx" "PATH=\"\$HOME/go/bin:\$PATH\" which httpx"
run "~" "httpx -version" "PATH=\"\$HOME/go/bin:\$PATH\" httpx -version"
export PATH="$HOME/go/bin:$PATH"

# 6.4 Step 1: a first run
fig fig6-3
run "$WS" "subfinder -d $D"

# 6.5 Step 2: where each name came from
fig fig6-4
run "$WS" "subfinder -d $D -silent -cs | sort"

# 6.6 Step 3: save the names and compare
fig fig6-5
run "$WS" "subfinder -d $D -silent | sort -u > subdomains/subfinder.txt"
run "$WS" "wc -l subdomains/subfinder.txt"
run "$WS" "sort -u subdomains/ct-names.txt subdomains/dns-names.txt > subdomains/known.txt"
run "$WS" "comm -13 subdomains/known.txt subdomains/subfinder.txt"
run "$WS" "comm -23 subdomains/known.txt subdomains/subfinder.txt"

# 6.7 Step 4: ask a passive DNS service yourself
fig fig6-6
run "$WS" "curl -s \"https://api.hackertarget.com/hostsearch/?q=$D\"; echo"
run "$WS" "host 198.51.100.25"

# 6.8 Step 5: test for a wildcard
fig fig6-7
run "$WS" "host qz7wx1.$D"
run "$WS" "host qz7wx1.dev.$D"
run "$WS" "host k3m9pa.dev.$D"

# 6.9 Step 6: brute force the names under dev
fig fig6-8
run "$WS" "dnsrecon -d dev.$D -t brt -D $WL --iw 2>&1 | tail -4 | cut -c 33-"
fig fig6-9
run "$WS" "dnsrecon -d dev.$D -t brt -D $WL --iw -f -c subdomains/brute.csv 2>&1 | cut -c 33-"
run "$WS" "cut -d , -f 3 subdomains/brute.csv | grep $D | sort -u | tee subdomains/brute.txt"

# 6.10 Step 7: one list, in scope only
fig fig6-10
run "$WS" "sort -u subdomains/subfinder.txt subdomains/known.txt subdomains/brute.txt > subdomains/all.txt"
run "$WS" "wc -l subdomains/all.txt"
run "$WS" "for n in \$(cat subdomains/all.txt); do host \$n; done | grep 'has address 198.51.100.' | cut -d ' ' -f 1 | sort -u | tee subdomains/in-scope.txt"

# 6.11 Step 8: which names answer on the web?
fig fig6-11
run "$WS" "httpx -l subdomains/in-scope.txt -r 192.0.2.53"
fig fig6-12
run "$WS" "httpx -l subdomains/in-scope.txt -r 192.0.2.53 -silent -sc -title -o web/httpx.txt | sort"
fig fig6-13
run "$WS" "httpx -l subdomains/in-scope.txt -r 192.0.2.53 -silent -server -td | sort"

# 6.12 Step 9: the old mail server
fig fig6-14
run "$WS" "httpx -u 198.51.100.25 -silent -sc -title"
run "$WS" "httpx -u 198.51.100.25 -silent -sc -title -fr"
run "$WS" "httpx -u 198.51.100.25 -silent -server -td -fr"

# 6.13 Step 10: what a wildcard does to httpx
fig fig6-15
run "$WS" "httpx -u qz7wx1.dev.$D -r 192.0.2.53 -silent -sc -title"
