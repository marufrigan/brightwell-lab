#!/usr/bin/env bash
# Chapter 9 terminal figures. Run as the kali user with the lab running.
# theHarvester asks the lab's crt.sh, HackerTarget and Hunter stand-ins; any Hunter key works in the lab.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/people"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
D=brightwell-logistics.co.uk
K='HUNTER_KEY=lab-key;'
HS="https://api.hunter.io/v2/domain-search?domain=$D&api_key=\$HUNTER_KEY"

# 9.2 What the company publishes
fig fig9-1
run "$WS" "curl -s https://www.$D/team.html -o people/team.html"
run "$WS" "grep -Eo '[a-z0-9._-]+@$D' people/team.html | sort -u | tee people/emails-team.txt"
fig fig9-2
run "$WS" "grep -o '<h3>[^<]*</h3><div class=\"muted\">[^<]*' people/team.html | sed -e 's/<h3>//' -e 's/<\\/h3><div class=\"muted\">/,/' > people/team.csv"
run "$WS" "cat people/team.csv"

# 9.3 Step 2: names from LinkedIn (via the search engine)
fig fig9-li
S='https://search.example/search?q='
run "$WS" "curl -s \"${S}site:linkedin.com+%22Brightwell+Logistics%22&output=text\"" "curl -s \"${S}site%3Alinkedin.com+%22Brightwell+Logistics%22&output=text\""
fig fig9-li2
run "$WS" "curl -s \"${S}site:linkedin.com+%22Brightwell+Logistics%22&output=text\" | grep ' | LinkedIn' | sed 's/ - .*//' | sort -u | tee people/linkedin-names.txt" \
  "curl -s \"${S}site%3Alinkedin.com+%22Brightwell+Logistics%22&output=text\" | grep ' | LinkedIn' | sed 's/ - .*//' | sort -u | tee people/linkedin-names.txt"

# 9.4 theHarvester with free sources
fig fig9-3
NB="sed -e '/^\\*/d' -e '/^Read proxies/d'"   # the figures leave out theHarvester's start-up banner
run "$WS" "theHarvester -d $D -b crtsh,hackertarget" "theHarvester -d $D -b crtsh,hackertarget | $NB"

# 9.6 Give theHarvester a Hunter key
fig fig9-4
run "~" "mkdir -p ~/.theHarvester"
run "~" "cp /etc/theHarvester/api-keys.yaml ~/.theHarvester/"
run "~" "sed -i '/^  hunter:/{n;s/key:.*/key: YOUR_HUNTER_KEY/}' ~/.theHarvester/api-keys.yaml" "sed -i '/^  hunter:/{n;s/key:.*/key: lab-key/}' ~/.theHarvester/api-keys.yaml"
run "~" "grep -A1 '^  hunter:' ~/.theHarvester/api-keys.yaml" "grep -A1 '^  hunter:' ~/.theHarvester/api-keys.yaml | sed 's/lab-key/YOUR_HUNTER_KEY/'"
fig fig9-5
run "$WS" "theHarvester -d $D -b hunter" "theHarvester -d $D -b hunter | $NB"

# 9.7 Ask Hunter directly
fig fig9-6
run "$WS" "export HUNTER_KEY=YOUR_HUNTER_KEY" "true"
run "$WS" "curl -s \"$HS\" -o people/hunter.json" "$K curl -s \"$HS\" -o people/hunter.json"
run "$WS" "jq '{organization: .data.organization, pattern: .data.pattern, results: .meta.results}' people/hunter.json"
fig fig9-7
run "$WS" "jq -r '.data.emails[] | [.value, .type, .confidence, .position // \"-\"] | @tsv' people/hunter.json"

# 9.8 Addresses the website does not show
fig fig9-8
run "$WS" "jq -r '.data.emails[].value' people/hunter.json | sort > people/emails-hunter.txt"
run "$WS" "comm -13 people/emails-team.txt people/emails-hunter.txt"
fig fig9-9
run "$WS" "jq '.data.emails[] | select(.value | startswith(\"james.\")) | {position, verification, sources: [.sources[] | {uri, last_seen_on, still_on_page}]}' people/hunter.json"
fig fig9-10
run "$WS" "jq -r '.data.emails[] | select(.value | startswith(\"r.\")) | \"\\(.first_name) \\(.last_name), \\(.position): \\(.verification.status) on \\(.verification.date)\"' people/hunter.json"

# 9.10 Step 7: turn names into usernames
fig fig9-ua
run "$WS" "grep -vE 'Shah|Hartley' people/linkedin-names.txt > people/names-new.txt" "grep -vE 'Shah|Hartley' people/linkedin-names.txt > people/names-new.txt"
run "$WS" "cat people/names-new.txt" "cat people/names-new.txt"
run "$WS" "username-anarchy -i people/names-new.txt | head -22" "ruby /opt/username-anarchy/username-anarchy -i people/names-new.txt 2>/dev/null | head -22"

# 9.9 The people list
fig fig9-11
run "$WS" "sort -u people/emails-team.txt people/emails-hunter.txt > people/emails-all.txt"
run "$WS" "wc -l < people/emails-all.txt"
run "$WS" "grep -Ev '^(info|careers|accounts|it)@' people/emails-all.txt | cut -d @ -f 1 > people/usernames.txt"
run "$WS" "sed -E 's/ /./' people/names-new.txt | tr 'A-Z' 'a-z' >> people/usernames.txt" "sed -E 's/ /./' people/names-new.txt | tr 'A-Z' 'a-z' >> people/usernames.txt"
run "$WS" "sort -u people/usernames.txt -o people/usernames.txt" "sort -u people/usernames.txt -o people/usernames.txt"
run "$WS" "cat people/usernames.txt"

