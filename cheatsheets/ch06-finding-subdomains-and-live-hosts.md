# Chapter 6 cheat sheet: Finding Subdomains and Live Hosts

Passive sources first. httpx and DNS guessing contact the target: use them only inside the scope.

| Command | What it does |
|---|---|
| `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` | Install Subfinder (httpx and Amass are similar) |
| `subfinder -d example.co.uk` | Find subdomains from passive sources |
| `subfinder -d example.co.uk -silent -cs` | Names only, with the sources that reported each |
| `curl -s "https://api.hackertarget.com/hostsearch/?q=example.co.uk"` | Names and old addresses from HackerTarget |
| `host qz7wx1.example.co.uk` | Test for a wildcard with a made-up name |
| `dnsrecon -d example.co.uk -t brt -D wordlist.txt --iw -f` | Brute force names, filtering wildcard answers |
| `sort -u a.txt b.txt > all.txt` | Merge lists, one copy of each name |
| `httpx -l hosts.txt -silent -sc -title` | Live web servers with status code and title |
| `httpx -l hosts.txt -silent -server -td` | Server software and detected technologies |
| `httpx -u 192.0.2.1 -sc -title -fr` | One target, following redirects |
| `amass enum -d example.co.uk` | Collect names into Amass's database |
| `amass subs -names -d example.co.uk` | List the names Amass found |
