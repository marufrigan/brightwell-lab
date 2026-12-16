---
title: "Brightwell Logistics Ltd: External Reconnaissance Report"
subtitle: "Northgate Security · Engagement NS-2027-004 · Version 1.0"
date: "29 January 2027"
---

<!--
Brightwell Lab, Chapter 17. A worked example of a reconnaissance report, and a template you can
reuse: keep the headings, replace the content. Convert it to Word with:
    pandoc brightwell-recon-report.md -o brightwell-recon-report.docx
Classification: CONFIDENTIAL. Brightwell Logistics Ltd and Northgate Security are fictional.
-->

# Document control

| Version | Date            | Author                          | Change                     |
|---------|-----------------|---------------------------------|----------------------------|
| 0.1     | 28 January 2027 | Sam Okafor, [your name]         | First draft                |
| 1.0     | 29 January 2027 | Sam Okafor                      | Issued to Helen Marsh      |

Distribution: Helen Marsh (Chief Executive), Gareth Cole (IT Manager), Priya Shah (Finance Director).

# 1. Executive summary

Between 11 and 27 January 2027 Northgate Security looked at Brightwell Logistics the way an attacker
would before an attack: from the internet, using public information first and then, from 25 January,
light active checks of the two agreed address ranges.

**Overall, Brightwell was easy to research and had three serious exposures, all fixed during the test.**
Brightwell's IT team responded quickly to every urgent finding. The most important remaining risk is
the remote access VPN: it needs only a password, and the names and username format of Brightwell's
staff are public.

| Rating   | Found | Fixed during the test | Still open |
|----------|-------|-----------------------|------------|
| Critical | 3     | 3                     | 0          |
| High     | 7     | 3                     | 4          |
| Medium   | 6     | 0                     | 6          |
| Low      | 2     | 0                     | 2          |

The three things to do first:

1. Turn on multi-factor authentication for both VPNs (R04).
2. Retire the old web server, old.brightwell-logistics.co.uk (R06).
3. Remove the open file listing on files.dev and ask the Internet Archive to remove the 2019
   website backup (R09, R10).

# 2. Scope and method

**In scope:** brightwell-logistics.co.uk and its subdomains; 198.51.100.0/27 (head office) and
198.51.100.64/28 (Wakefield, added by amendment on 11 January 2027).
**Out of scope:** www (Pennine Cloud shared hosting, 203.0.113.24), Microsoft 365, Amazon Web Services
and Azure infrastructure, and any login attempt.

**Passive phase (11 to 22 January):** WHOIS and RDAP, DNS, certificate transparency, subdomain sources,
search engines and the Wayback Machine, Shodan and Censys, staff and email sources, document metadata,
public code, cloud storage names, and email security records.
**Active phase (25 to 27 January, weekdays 09:00 to 17:30):** Nmap host discovery and port scans,
web fingerprinting (WhatWeb, wafw00f) and automated recon (Recon-ng, SpiderFoot), all from Northgate's
office address.

Nothing was exploited, no password was tried and no personal data was downloaded.

# 3. Findings

Each finding is rated by **likelihood** (how easy it is to find and use, 1 to 3) times **impact**
(what an attacker gains, 1 to 3): 9 is Critical, 6 High, 3 or 4 Medium, 1 or 2 Low.

| ID  | Finding                                                     | Rating   | Status |
|-----|-------------------------------------------------------------|----------|--------|
| R01 | Private SSH key and AWS key in public code history          | Critical | Fixed  |
| R02 | Customer data in a public S3 bucket                         | Critical | Fixed  |
| R03 | Remote Desktop open on a backup server                      | Critical | Fixed  |
| R04 | VPN has no second factor and usernames are public           | High     | Open   |
| R05 | Former employee's account still enabled                     | High     | Fixed  |
| R06 | Unsupported web server on old (Apache 2.2 and PHP 5.3)      | High     | Open   |
| R07 | Database password in public code history                    | High     | Fixed  |
| R08 | Commercial spreadsheet with hidden margins public           | High     | Fixed  |
| R09 | Directory listing on files.dev indexed by search engines    | High     | Open   |
| R10 | 2019 website backup held by the Wayback Machine             | High     | Open   |
| R11 | DMARC not enforced and no DKIM for the domain               | Medium   | Open   |
| R12 | FortiGate factory certificates and admin page on the internet | Medium | Open   |
| R13 | SSH open to the internet on dev and git.dev                 | Medium   | Open   |
| R14 | Unsupported PHP 8.2 on the customer portal                  | Medium   | Open   |
| R15 | Document metadata reveals usernames and server names        | Medium   | Open   |
| R16 | DNS zone transfer allowed by the DNS provider               | Medium   | Open   |
| R17 | No security headers on six websites                         | Low      | Open   |
| R18 | Photos published with GPS positions                         | Low      | Open   |

## R04 VPN has no second factor and usernames are public (High)

**Rating:** High. Likelihood 3 (all the information is public and needs no skill to collect).
Impact 2 (a guessed or reused password gives access to the internal network; limited by account
lockout, which was not tested). Score 6.

**Affected:** vpn.brightwell-logistics.co.uk (198.51.100.10) and wkf-vpn.brightwell-logistics.co.uk
(198.51.100.65), FortiGate SSL VPN on ports 443 and 10443.

**What we found:** Both VPNs accept a username and password only. A public Jira help article
(found 14 January) says so, gives the gateway names and says the username is firstname.lastname. The
company website lists eight staff with their email addresses, and Hunter.io lists two more. Document
metadata (19 January) shows that staff who joined before September 2018 also have logons in a second
format (first initial and surname). Together this gives about a dozen likely VPN usernames.

**Evidence:** people/emails-all.txt (14 addresses), people/usernames.txt, and the search result
for the Jira help article (14 January 2027).

**Why it matters:** an attacker who guesses or buys one of these passwords (from a breach of another
website, for example) can connect to Brightwell's network as that person. Password spraying (one
common password tried against every username) is a routine first step in real attacks on VPNs.

**Recommendation:** require multi-factor authentication on both VPNs (FortiGate supports FortiToken
and other authenticator apps). Until then, alert on failed VPN logins and check that account lockout
is on. Remove the Jira article from public view.

## R06 Unsupported web server on old (High)

[Write each finding in the same shape: rating with likelihood and impact, affected systems, what was
found, evidence, why it matters, recommendation.]

# 4. Good practice observed

- Urgent findings were fixed the same day (R01, R02, R03, R05, R07, R08).
- The customer portal is protected by the FortiGate web application firewall, which blocked and
  logged every test request on 26 January.
- Jira and both VPNs send the main security headers.

# 5. Recommendations in order

| When               | Action                                                         | Findings      |
|--------------------|----------------------------------------------------------------|---------------|
| This week          | MFA on both VPNs; remove files.dev listing                     | R04, R09      |
| This month         | Retire old; DMARC to quarantine; restrict SSH and admin pages  | R06, R11-R13  |
| This quarter       | Upgrade PHP; metadata and photo checks before publishing       | R14, R15, R18 |
| Ongoing            | Monthly attack-surface check; leavers process; asset list      | all           |

# Appendix A. Hosts and services

From the Nmap scan of 25 January 2027 (scans/brightwell-2027-01-25.xml).

# Appendix B. Tools and versions

Kali Linux (kali-rolling, January 2027): whois, dig, DNSRecon, Subfinder, Amass, httpx, theHarvester,
ExifTool, TruffleHog, cloud_enum, AWS CLI, checkdmarc, swaks, Nmap 7.99, WhatWeb 0.6.4, wafw00f 2.4.2,
Recon-ng 5.1.2, SpiderFoot 4.0.0.

# Appendix C. Evidence

All evidence is kept encrypted by Northgate Security for 90 days after this report is accepted, then
deleted. A SHA-256 list of every evidence file is in SHA256SUMS.
