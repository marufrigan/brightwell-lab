#!/usr/bin/env bash
# Chapter 15: Web Fingerprinting (curl, WhatWeb, wafw00f)
# Fingerprinting is ACTIVE: every command sends requests to the target's web servers, and wafw00f sends
# harmless test attacks that a firewall will log. Run them only against systems you have written permission
# to test, inside the agreed testing window. In the lab, every target is on your own machine.
#
# The lab must be in the active testing window (Chapter 14): cd ~/brightwell-lab && sudo ./lab.sh active
# WhatWeb and wafw00f come with Kali. If not: sudo apt install -y whatweb wafw00f
whatweb --version
wafw00f --version
cd ~/recon/brightwell

# 15.4 Step 1: read the headers yourself
curl -sI https://portal.brightwell-logistics.co.uk

# 15.5 Step 2: WhatWeb on one site
whatweb http://old.brightwell-logistics.co.uk

# 15.6 Step 3: every website at once (web/httpx.txt is from Chapter 6)
awk '{print $1}' web/httpx.txt | sort > web/urls.txt
whatweb -i web/urls.txt --log-brief=web/whatweb.txt | sort

# 15.7 Step 4: is anything in front of the portal?
wafw00f https://portal.brightwell-logistics.co.uk
curl -s -o /dev/null -w '%{http_code}\n' 'https://portal.brightwell-logistics.co.uk/?id=<script>'
curl -s 'https://portal.brightwell-logistics.co.uk/?id=<script>' | grep -E '<title>|Event ID|fortinet'

# 15.8 Step 5: wafw00f on every site
wafw00f -i web/urls.txt --no-colors | grep -E 'Checking|behind|No WAF'

# 15.9 Step 6: security headers on every site
for u in $(cat web/urls.txt); do echo "== $u"; curl -skI "$u" | grep -iE '^(strict-transport|content-security|x-frame|x-content-type)'; done

# WhatWeb: https://github.com/urbanadventurer/WhatWeb   wafw00f: https://github.com/EnableSecurity/wafw00f
