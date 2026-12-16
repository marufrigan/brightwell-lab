# Chapter 9 cheat sheet: People and Email Addresses

Passive. Staff names and email addresses are personal data: collect only what the test needs.

| Command | What it does |
|---|---|
| `grep -Eo '[a-z0-9._-]+@<domain>' <file> \| sort -u` | Every email address in a page, once each |
| `curl -s "https://search.example/search?q=site:linkedin.com+%22<Company>%22&output=text"` | A LinkedIn search for staff names (lab search engine) |
| `theHarvester -d <domain> -b crtsh,hackertarget` | Hosts from two free sources |
| `theHarvester -d <domain> -b hunter` | Email addresses from Hunter (needs a key in `~/.theHarvester/api-keys.yaml`) |
| `theHarvester -d <domain> -b <sources> -f <file>` | Also save the results as JSON and XML |
| `curl -s "https://api.hunter.io/v2/domain-search?domain=<domain>&api_key=$HUNTER_KEY"` | Hunter's Domain Search: addresses, names, roles, sources and dates |
| `jq -r '.data.pattern'` | The company's email pattern |
| `jq -r '.data.emails[].value'` | Just the addresses |
| `comm -13 a.txt b.txt` | Lines only in the second sorted list |
| `cut -d @ -f 1` | The part of each address before the `@` |
| `username-anarchy -i names.txt` | Every likely username for each name |
| `username-anarchy -i names.txt -@ <domain>` | The same, as email addresses |
