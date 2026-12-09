#!/usr/bin/env bash
# Chapter 9: People and Email Addresses (theHarvester and Hunter.io)
# Start the lab first: sudo ./lab.sh start
# Everything here is passive: you read what the company and other services have already published.
cd ~/recon/brightwell
mkdir -p people
D=brightwell-logistics.co.uk

# 9.2 What the company publishes
curl -s https://www.$D/team.html -o people/team.html
grep -Eo '[a-z0-9._-]+@brightwell-logistics.co.uk' people/team.html | sort -u | tee people/emails-team.txt
grep -o '<h3>[^<]*</h3><div class="muted">[^<]*' people/team.html | sed -e 's/<h3>//' -e 's/<\/h3><div class="muted">/,/' > people/team.csv
cat people/team.csv

# 9.3 Names from LinkedIn, through the lab search engine
S='https://search.example/search?q='
curl -s "${S}site%3Alinkedin.com+%22Brightwell+Logistics%22&output=text"
curl -s "${S}site%3Alinkedin.com+%22Brightwell+Logistics%22&output=text" | grep ' | LinkedIn' | sed 's/ - .*//' | sort -u | tee people/linkedin-names.txt

# 9.4 theHarvester with free sources
theHarvester -d $D -b crtsh,hackertarget

# 9.6 Give theHarvester a Hunter key (in the lab any key works)
mkdir -p ~/.theHarvester
cp /etc/theHarvester/api-keys.yaml ~/.theHarvester/
sed -i '/^  hunter:/{n;s/key:.*/key: YOUR_HUNTER_KEY/}' ~/.theHarvester/api-keys.yaml
grep -A1 '^  hunter:' ~/.theHarvester/api-keys.yaml
theHarvester -d $D -b hunter

# 9.7 Ask Hunter directly
export HUNTER_KEY=YOUR_HUNTER_KEY
curl -s "https://api.hunter.io/v2/domain-search?domain=$D&api_key=$HUNTER_KEY" -o people/hunter.json
jq '{organization: .data.organization, pattern: .data.pattern, results: .meta.results}' people/hunter.json
jq -r '.data.emails[] | [.value, .type, .confidence, .position // "-"] | @tsv' people/hunter.json

# 9.8 Addresses the website does not show
jq -r '.data.emails[].value' people/hunter.json | sort > people/emails-hunter.txt
comm -13 people/emails-team.txt people/emails-hunter.txt
jq '.data.emails[] | select(.value | startswith("james.")) | {position, verification, sources: [.sources[] | {uri, last_seen_on, still_on_page}]}' people/hunter.json
jq -r '.data.emails[] | select(.value | startswith("r.")) | "\(.first_name) \(.last_name), \(.position): \(.verification.status) on \(.verification.date)"' people/hunter.json

# 9.10 Turn names into usernames
git clone https://github.com/urbanadventurer/username-anarchy ~/tools/username-anarchy
sudo ln -s ~/tools/username-anarchy/username-anarchy /usr/local/bin/username-anarchy
grep -vE 'Shah|Hartley' people/linkedin-names.txt > people/names-new.txt
cat people/names-new.txt
username-anarchy -i people/names-new.txt | head -22

# 9.11 The people list
sort -u people/emails-team.txt people/emails-hunter.txt > people/emails-all.txt
wc -l < people/emails-all.txt
grep -Ev '^(info|careers|accounts|it)@' people/emails-all.txt | cut -d @ -f 1 > people/usernames.txt
cat people/usernames.txt
