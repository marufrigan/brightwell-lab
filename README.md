# Brightwell Lab

[![Lab test](https://github.com/marufrigan/brightwell-lab/actions/workflows/lab-test.yml/badge.svg)](https://github.com/marufrigan/brightwell-lab/actions/workflows/lab-test.yml)

Companion lab for *Reconnaissance: A Practical Field Guide for Penetration Testers*
(The Penetration Testing Field Series, Book 1) by Maruf Farhan and Rejwan Bin Sulaiman.

The lab turns your Kali Linux machine into a small, private copy of the internet around
**Brightwell Logistics Ltd**, the fictional company used as the target throughout the book.
With it running, every command in the book gives you the same output as the figures.

Nothing leaves your machine. All lab addresses come from the ranges reserved for
documentation (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24), so none of them is a real host.

## What it runs

| Service | Address | Stands in for |
|---|---|---|
| DNS resolver | 192.0.2.53 | Your normal DNS. Lab names are answered locally; everything else is forwarded to your usual resolver. |
| WHOIS | 192.0.2.43:43 | `whois.nic.uk` (Nominet) |
| WHOIS | 192.0.2.44:43 | `whois.ripe.net` (RIPE Database) |
| HTTPS | 192.0.2.80:443 | `rdap.nominet.uk`, `rdap.db.ripe.net`, `data.iana.org`, `crt.sh`, and the passive DNS services Subfinder asks by default (`api.hackertarget.com`, `anubisdb.com` and others) |
| Web servers | 198.51.100.x, 203.0.113.24 | Brightwell's own websites: portal, Jira, VPN, dev, staging and more, each on its own address (`lab/data/web.json`) |
| Search | 192.0.2.80:443 | `search.example`, a small search engine with a fixed index of what a real one would have found about Brightwell (Chapter 7), a copy of the Wayback Machine's CDX API (`web.archive.org`), and two other websites that mention Brightwell |
| People | 192.0.2.80:443 | `api.hunter.io`, the Hunter.io API (Chapter 9): the email addresses Hunter knows for Brightwell, on a Free plan. Any API key works. |
| Cloud | 192.0.2.90:80, 443 | Stand-ins for Amazon S3 and STS, Azure Storage and Google Cloud's public names (Chapter 12), from `lab/data/cloud.json`. While the lab runs, `*.s3.amazonaws.com` and the other cloud names answer from the lab, as S3 answers a visitor with no key: `NoSuchBucket`, `AccessDenied` or a public listing. Stop the lab to reach the real services again. |
| Code | 192.0.2.80:443 | `codehub.example` and `api.codehub.example`, a small stand-in for GitHub (Chapter 11): Tom Riley's public repositories, which `git clone` can download, and a REST API in GitHub's shape. Code search needs a token, as on GitHub; any token works. |
| Active week | 198.51.100.x | With `sudo ./lab.sh active` (Chapter 14): Brightwell's firewall, the FortiGate VPNs on ports 443 and 10443, SSH on dev and git.dev, and answers to Nmap's version probes as the real products give them. Settings in `lab/data/active.json`. |
| Mail | 192.0.2.25:25 | Brightwell's Microsoft 365 mail server, `brightwelllogistics-co-uk.mail.protection.outlook.com` (Chapter 13). It answers SMTP as Exchange Online does, offers STARTTLS, and rejects unknown recipients at `RCPT TO` (`lab/data/mail.json` lists the mailboxes). It throws away anything sent to it. The lab DNS also answers for `spf.protection.outlook.com`. |

## Requirements

Kali Linux 2026.3 or later (any recent Debian-based system should work) and:

```bash
sudo apt install -y whois dnsutils curl jq git python3-dnslib
```

Chapter 6 also uses Subfinder, httpx and Amass, installed with Go as the chapter explains.
Chapter 7 uses a web browser for its searches. Firefox does not use Kali's certificate store, so it
warns about the lab's certificates: accept the risk and continue, because these are lab servers.
Chapter 8 installs the Shodan command-line tool with `pipx install shodan` and works on saved data in
`lab/data/internet-scans/`: a Shodan results file (the format `shodan download` produces) and Censys host
records for Brightwell's two address ranges, as they stood on Friday 15 January 2027. These files need no
account and no running lab. `lab/data/make_internet.py` rebuilds them.
Chapter 9 uses theHarvester (pre-installed on Kali; otherwise `sudo apt install theharvester`) and
username-anarchy (`git clone https://github.com/urbanadventurer/username-anarchy`, run with `ruby`). Its Hunter
source reads `lab/data/hunter.json`, and the search engine now answers a LinkedIn dork from `lab/data/search.json`
(`&output=text` gives plain text). `lab/data/make_hunter.py` rebuilds the Hunter data. Every person is fictional.
Chapter 11 uses git and TruffleHog (`sudo apt install -y git trufflehog`). The repositories live in
`lab/web/sites/codehub.example/` as packed bare repositories, served to git over plain HTTPS, and
`lab/data/codehub.json` holds their current files for code search. `lab/data/make_code.py` rebuilds them.
The keys in the repositories' history are made up for the lab: they open nothing, anywhere.

Chapter 12 uses cloud_enum and the AWS CLI (`sudo apt install -y cloud-enum awscli`). In the lab, give
cloud_enum the lab resolver with `-ns 192.0.2.53`, because it asks 1.1.1.1 by default. The AWS CLI needs
no account for the chapter: every S3 command uses `--no-sign-request`.

Chapter 13 uses checkdmarc and swaks (`pipx install checkdmarc` and `sudo apt install -y swaks`). The address
checks use `swaks --quit-after RCPT`, which hangs up before any email is sent. Many home internet providers
block outgoing connections to port 25, so on the real internet swaks may not connect at all; in the lab it
always works, because the mail server is on your own machine.

Chapter 14 uses Nmap and Zenmap (`sudo apt install -y nmap zenmap`). Nmap is active: it sends packets to
its targets, so the book's rule applies here too: scan only what you have written permission to scan.
For Chapter 14 onwards, switch the lab to the active testing window with `sudo ./lab.sh active`, which needs
`sudo apt install -y nftables python3-paramiko`. The lab then shows Brightwell as it stood on Monday 25 January
2027: the old Exchange server (198.51.100.25) is unplugged, a firewall in front of Brightwell's two ranges
lets through only the ports in `lab/data/active.json` (every other port is *filtered*, as behind a real
FortiGate), the FortiGate VPNs answer on ports 443 and 10443 with their factory certificates, and dev and
git.dev run SSH. The firewall is an nftables table called `brightwell_lab`, which only touches traffic to
Brightwell's lab ranges. `sudo ./lab.sh passive` switches back for Chapters 2 to 13, and `stop` removes it too.

Chapter 15 uses curl, WhatWeb and wafw00f (`sudo apt install -y whatweb wafw00f`) in the active week. In
that phase the FortiGate in front of the customer portal (198.51.100.20) has its web application firewall
switched on: requests carrying common attack strings get a FortiGate block page (403) instead of the site.
Each site also sends the security headers listed in `lab/data/active.json`, and old (198.51.100.30) serves
Apache 2.2's default icons from `lab/web/icons` (Apache License 2.0, from the Apache HTTP Server project).
wafw00f sends a few harmless test attacks, so run it only where you have permission, as for any scanner.

Chapter 16 runs Recon-ng and SpiderFoot (`sudo apt install -y recon-ng spiderfoot`) against the lab and compares
their results with the manual work. Recon-ng's marketplace needs internet access; set its `NAMESERVER` option to
192.0.2.53 so that it uses the lab's DNS. The lab's Hunter.io stand-in now also returns `country`, `state` and
`city`, as the real API does, because Recon-ng's hunter_io module reads them.

Chapter 17 turns the findings into a report. [`lab/report/`](lab/report/) holds the findings register
(`findings.csv`) and the worked example report (`brightwell-recon-report.md`), which you can reuse as a
template: `pandoc brightwell-recon-report.md -o report.docx` makes a Word file.

Command cheat sheets for the book's chapters are in [`cheatsheets/`](cheatsheets/).
Every target is an address on your own machine, so scans finish far faster than on the internet.

## Use

```bash
git clone https://github.com/marufrigan/brightwell-lab.git ~/brightwell-lab
cd ~/brightwell-lab
sudo ./lab.sh start     # add lab addresses, certificate, resolver and services
./lab.sh status         # check everything is up
sudo ./lab.sh active    # Chapter 14 onwards: Brightwell when the active testing window opens
sudo ./lab.sh passive   # back to the passive weeks (Chapters 2 to 13)
sudo ./lab.sh stop      # remove everything and restore your settings
```

`start` changes four things on your machine, and `stop` puts all four back:

1. Adds the lab addresses to a dummy network interface called `brightwell`
   (or to `lo` if dummy interfaces are not available).
2. Creates a lab certificate authority in `/var/lib/brightwell-lab/certs` and trusts it,
   so `curl` accepts the lab's HTTPS services.
3. Points `/etc/resolv.conf` at the lab resolver (your original file is backed up).
4. Adds a marked block to `/etc/whois.conf` so lab IP ranges go to the lab RIPE server.

Stop the lab before you do any real work. While it runs, the names above resolve to the lab,
not to the real services.

The lab's copy of `crt.sh` always behaves as if the date is 12 January 2027, the day Chapter 5
takes place, so its "exclude expired" option gives the same answer as the book whenever you run it.

In Chapter 6, httpx needs `-r 192.0.2.53` in the lab. httpx sends some of its DNS questions to
its own list of public resolvers, which do not know the lab's names. Amass always uses public
resolvers, so the book runs it only against the real domain.

## Tested on Kali

Every push, and every Monday, GitHub Actions starts the lab inside a fresh `kalilinux/kali-rolling`
container and on an Ubuntu virtual machine, runs every command from the book's chapters and checks
the values the book explains. See `tests/check-chapters.sh` and the Actions tab.

To run the same checks yourself:

```bash
sudo ./lab.sh start
tests/check-chapters.sh
```

## Commands by chapter

The `chapters/` folder holds every command from the book, one file per chapter, so you can
copy rather than type. Read the book alongside them: the point is to understand each output.

## Lab data

- `lab/data/zone.json` - DNS records
- `lab/data/nominet.json` - .uk WHOIS records
- `lab/data/ripe.db` - RIPE Database objects in RPSL format
- `lab/data/rdap.json` - RDAP responses and the trimmed IANA bootstrap file
- `lab/data/ct.json` - Certificate Transparency entries served by the lab's crt.sh (made by `make_ct.py`)
- `lab/data/passive.json` - passive DNS data served by the HackerTarget and Anubis stand-ins
- `lab/data/web.json` and `lab/web/` - Brightwell's web servers and their pages
- `lab/data/search.json` - the index behind the lab's search engine
- `lab/data/wayback.json` - the captures listed by the lab's Wayback Machine CDX API

All of it is fictional. It does not describe any real organisation or network.

## Licence

MIT. See `LICENSE`.
