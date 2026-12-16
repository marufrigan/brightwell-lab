# Chapter 15 cheat sheet: Web Fingerprinting

Active: these commands send requests to the target's web servers. Use them only with written permission,
inside the testing window. wafw00f also sends harmless test attacks, which a firewall will log.

| Command | What it does |
|---|---|
| `curl -sI <url>` | Show only the response headers (Server, X-Powered-By, cookies) |
| `curl -skI <url>` | The same, even if the certificate is not trusted |
| `whatweb <url>` | Fingerprint one site with a single request (aggression level 1) |
| `whatweb -v <url>` | The same, with an explanation of every finding |
| `whatweb -a 3 <url>` | Aggressive: extra requests for the products it has already found |
| `whatweb -i <file> --log-brief=<out>` | Fingerprint every URL in a file and save the results |
| `wafw00f <url>` | Is a web application firewall in front of the site, and which one? |
| `wafw00f -a <url>` | Keep testing after the first match: report every WAF that matches |
| `wafw00f -i <file> -o <out.csv>` | Test every URL in a file and save the results |
| `wafw00f -l` | List every WAF wafw00f can recognise |
| `curl -s -o /dev/null -w '%{http_code}\n' <url>` | Just the status code (200, 403, ...) |

Security headers to look for: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`,
`X-Content-Type-Options`.

Official sources: WhatWeb <https://github.com/urbanadventurer/WhatWeb>, wafw00f <https://github.com/EnableSecurity/wafw00f>,
OWASP Secure Headers Project <https://owasp.org/www-project-secure-headers/>.
