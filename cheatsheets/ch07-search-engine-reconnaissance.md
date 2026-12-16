# Chapter 7 cheat sheet: Search Engine Reconnaissance

Passive: these searches ask search engines and archives, not the target.

| Search or command | What it does |
|---|---|
| `site:example.co.uk` | Everything indexed on the domain and its subdomains |
| `site:example.co.uk -site:www.example.co.uk` | Everything except the main website |
| `intitle:"index of" site:example.co.uk` | Open folders (directory listings) |
| `site:example.co.uk (filetype:pdf OR filetype:docx OR filetype:xlsx)` | Documents |
| `site:example.co.uk (password OR username OR "internal use only")` | Pages with telling words |
| `"example.co.uk" -site:example.co.uk` | Other websites that mention the domain |
| `curl -s https://www.example.co.uk/robots.txt` | Folders the owner asks crawlers to skip |
| `curl -s https://www.example.co.uk/sitemap.xml \| grep -o '<loc>[^<]*' \| cut -d '>' -f 2` | Pages the owner wants found |
| `curl -s "https://web.archive.org/cdx/search/cdx?url=example.co.uk&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey"` | Every address the Wayback Machine has captured |
| `https://web.archive.org/web/<timestamp>/<address>` | Open one capture in a browser |
