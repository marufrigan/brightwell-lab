#!/usr/bin/env bash
# Runs every command shown in the book's terminal figures, in order, and prints the exact
# output between markers. Used to regenerate the figures from a real Kali machine.
# Run as the kali user with the lab already started.
set -u
LAB="${LAB:-$HOME/brightwell-lab}"
WS="$HOME/recon/brightwell"

fig() { printf '@@FIG %s\n' "$1"; }
run() {  # run "directory" "command shown in the book" ["command actually run"]
  local dir="$1" shown="$2" real="${3:-$2}"
  printf '@@CMD %s\t%s\n' "$dir" "$shown"
  (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1)
  printf '@@END\n'
}

rm -rf "$HOME/recon"; : > "$HOME/.zshrc"

fig fig2-1
run "~" "mkdir -p ~/recon/brightwell/{whois,dns,subdomains,scans,web,people,notes}"
run "~" "cd ~/recon/brightwell" "true"
run "~/recon/brightwell" "ls" "COLUMNS=80 ls -C"

fig fig2-3
run "~/brightwell-lab" "./lab.sh status" "$LAB/lab.sh status"
run "~/brightwell-lab" "host www.brightwell-logistics.co.uk"

fig fig2-4
run "~" "go version"
run "~" "pipx --version"
run "~" "echo 'export PATH=\"\$PATH:\$HOME/go/bin:\$HOME/.local/bin\"' >> ~/.zshrc"
run "~" "source ~/.zshrc"
run "~" "echo \$PATH | tr ':' '\\n' | tail -2" "source ~/.zshrc && echo \$PATH | tr ':' '\\n' | tail -2"

fig fig3-1
run "$WS" "whois --version"
run "$WS" "curl --version | head -1 | cut -d ' ' -f 1,2"
run "$WS" "jq --version"

fig fig3-2
run "$WS" "curl -s https://data.iana.org/rdap/dns.json | jq -r '.services[] | select(.[0][] == \"uk\") | .[1][]'"

fig fig3-3
run "$WS" "curl -s https://rdap.nominet.uk/uk/domain/brightwell-logistics.co.uk -o whois/domain.json"
run "$WS" "jq -r 'keys[]' whois/domain.json"

fig fig3-4
run "$WS" "jq -r '.events[] | \"\\(.eventAction): \\(.eventDate)\"' whois/domain.json"
run "$WS" "jq -r '.nameservers[].ldhName' whois/domain.json"
run "$WS" "jq -r '.entities[] | select(.roles[] == \"registrar\") | .vcardArray[1][] | select(.[0] == \"fn\") | .[3]' whois/domain.json"

fig fig3-5
run "$WS" "whois brightwell-logistics.co.uk"

fig fig3-6
run "$WS" "host www.brightwell-logistics.co.uk"
run "$WS" "whois 203.0.113.24"

fig fig3-7
run "$WS" "host vpn.brightwell-logistics.co.uk"
run "$WS" "whois -r 198.51.100.10"

fig fig3-8
run "$WS" "curl -s https://rdap.db.ripe.net/ip/198.51.100.10 | jq '{name, handle, type, parentHandle}'"

fig fig3-9
run "$WS" "whois -h whois.ripe.net -- '-r -T inetnum -i mnt-by BRIGHTWELL-MNT'"

fig fig3-10
run "$WS" "curl -s https://rdap.db.ripe.net/ip/198.51.100.70 | jq -r '.name, .remarks[0].description[0]'"
run "$WS" "whois -r -T inetnum 198.51.100.70 > whois/wakefield.txt"
run "$WS" "grep -E 'inetnum|netname|created' whois/wakefield.txt"
