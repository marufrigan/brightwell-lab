# Chapter 5 cheat sheet: Certificate Transparency

Passive: these commands ask certificate transparency logs, not the target.

| Command | What it does |
|---|---|
| `https://crt.sh/?q=%25.example.co.uk` | Search every certificate for names under a domain |
| `curl -s "https://crt.sh/?q=%25.example.co.uk&output=json" -o ct.json` | Save the results as JSON |
| `jq length ct.json` | Count the log entries |
| `jq -r '.[].name_value' ct.json \| sort -u` | Every name, once each |
| `... \| sed 's/^\*\.//' \| sort -u` | Remove `*.` from wildcards before comparing |
| `comm -13 a.txt b.txt` | Lines only in `b.txt` (both files sorted) |
| `jq -r '.[] \| [.not_before[:10], .not_after[:10], .common_name] \| @tsv' ct.json \| sort -u` | Certificate history as a timeline |
| `...&exclude=expired&deduplicate=Y` | Only valid certificates, each shown once |
| `curl -s "https://api.certspotter.com/v1/issuances?domain=example.co.uk&include_subdomains=true&expand=dns_names"` | A second source: Cert Spotter |
