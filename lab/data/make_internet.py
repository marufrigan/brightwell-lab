#!/usr/bin/env python3
"""Builds the saved internet-scan data used in Chapter 8.

  internet-scans/shodan-brightwell.json.gz   what "shodan download" saves for
                                             net:198.51.100.0/27,198.51.100.64/28
  internet-scans/censys-brightwell.json      Censys host records for the same ranges

The files describe what Shodan and Censys had recorded about Brightwell's two
address ranges when they were downloaded on Friday 15 January 2027. Run this
script again only if you change the data below; the files are committed.
"""
import gzip, hashlib, io, json, os, socket, struct

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "internet-scans")
DOMAIN = "brightwell-logistics.co.uk"

LEEDS = {"city": "Leeds", "region_code": "ENG", "country_code": "GB", "country_name": "United Kingdom",
         "latitude": 53.79648, "longitude": -1.54785}
WAKEFIELD = {"city": "Wakefield", "region_code": "ENG", "country_code": "GB", "country_name": "United Kingdom",
             "latitude": 53.68331, "longitude": -1.49768}

PTR = {"10": "vpn", "20": "portal", "21": "api", "22": "jira", "25": "mail-relay-old", "30": "old",
       "65": "wkf-vpn", "66": "dev", "67": "staging"}


def http(status, headers, title, body_len=2048):
    lines = [f"HTTP/1.1 {status}"] + [f"{k}: {v}" for k, v in headers] + [f"Content-Length: {body_len}", "", ""]
    return "\r\n".join(lines), title


def fortigate_cert(serial, issued, expires):
    return {"cert": {"subject": {"C": "US", "ST": "California", "L": "Sunnyvale", "O": "Fortinet",
                                 "OU": "FortiGate", "CN": serial, "emailAddress": "support@fortinet.com"},
                     "issuer": {"C": "US", "ST": "California", "L": "Sunnyvale", "O": "Fortinet",
                                "OU": "Certificate Authority", "CN": "fortinet-subca2001",
                                "emailAddress": "support@fortinet.com"},
                     "issued": issued, "expires": expires, "expired": False,
                     "sig_alg": "sha256WithRSAEncryption", "version": 2},
            "versions": ["TLSv1.2", "TLSv1.3", "-TLSv1", "-TLSv1.1", "-SSLv2", "-SSLv3"]}


def le_cert(cn, issued, expires):
    return {"cert": {"subject": {"CN": cn}, "issuer": {"C": "US", "O": "Let's Encrypt", "CN": "R11"},
                     "issued": issued, "expires": expires, "expired": False,
                     "sig_alg": "sha256WithRSAEncryption", "version": 2},
            "versions": ["TLSv1.2", "TLSv1.3", "-TLSv1", "-TLSv1.1", "-SSLv2", "-SSLv3"]}


SVPN = [("X-Frame-Options", "SAMEORIGIN"), ("Set-Cookie", "SVPNTMPCOOKIE=; path=/; secure; httponly"),
        ("Content-Type", "text/html; charset=utf-8")]

# (last octet, port, timestamp, fields)
SHODAN = [
    ("10", 443, "2027-01-13T19:04:51.227310", dict(product="FortiGate", module="https",
        http=http("200 OK", SVPN, "Brightwell Remote Access"),
        ssl=fortigate_cert("FG100FTK21004512", "20210316T091402Z", "20380119T031407Z"))),
    ("10", 10443, "2027-01-09T02:47:33.618204", dict(product="FortiGate", module="https",
        http=http("200 OK", SVPN, "Brightwell Remote Access"),
        ssl=fortigate_cert("FG100FTK21004512", "20210316T091402Z", "20380119T031407Z"))),
    ("20", 80, "2027-01-10T23:31:40.771932", dict(product="nginx", version="1.24.0", module="http",
        http=http("301 Moved Permanently", [("Server", "nginx/1.24.0"), ("Location", f"https://portal.{DOMAIN}/")],
                  "301 Moved Permanently", 162))),
    ("20", 443, "2027-01-14T08:12:09.004517", dict(product="nginx", version="1.24.0", module="https",
        http=http("200 OK", [("Server", "nginx/1.24.0"), ("Content-Type", "text/html; charset=UTF-8"),
                             ("X-Powered-By", "PHP/8.2.12"),
                             ("Set-Cookie", "PHPSESSID=9a1c5e7f3b2d4068ae1b7c9d0e2f4a6b; path=/; secure; HttpOnly")],
                  "Brightwell Track - Customer Login"),
        ssl=le_cert(f"portal.{DOMAIN}", "20261201T081112Z", "20270301T081111Z"))),
    ("21", 443, "2027-01-12T15:20:18.331045", dict(product="nginx", version="1.24.0", module="https",
        http=http("401 Unauthorized", [("Server", "nginx/1.24.0"), ("Content-Type", "application/json"),
                                       ("WWW-Authenticate", 'ApiKey realm="Brightwell Track API"')], None, 61),
        ssl=le_cert(f"api.{DOMAIN}", "20261201T081131Z", "20270301T081130Z"))),
    ("22", 443, "2027-01-14T03:55:27.910448", dict(product="Atlassian Jira", version="9.4.8", module="https",
        http=http("200 OK", [("Content-Type", "text/html;charset=UTF-8"), ("X-AREQUESTID", "235x880x1"),
                             ("X-ASEN", "SEN-L19883045")], "Log in - Brightwell Jira"),
        ssl=le_cert(f"jira.{DOMAIN}", "20261118T100518Z", "20270216T100517Z"))),
    ("25", 25, "2027-01-08T06:33:51.502781", dict(product="Microsoft Exchange smtpd", module="smtp",
        data="220 BWMAIL01.brightwell.local Microsoft ESMTP MAIL Service ready at Fri, 8 Jan 2027 06:33:50 +0000\r\n"
             "250-BWMAIL01.brightwell.local Hello [192.0.2.199]\r\n250-SIZE 37748736\r\n250-PIPELINING\r\n"
             "250-DSN\r\n250-ENHANCEDSTATUSCODES\r\n250-STARTTLS\r\n250-X-ANONYMOUSTLS\r\n250-AUTH NTLM\r\n"
             "250-X-EXPS GSSAPI NTLM\r\n250-8BITMIME\r\n250-BINARYMIME\r\n250-CHUNKING\r\n250 XRDST\r\n")),
    ("25", 80, "2026-12-29T11:08:02.145903", dict(product="Microsoft IIS httpd", version="8.5", module="http",
        http=http("301 Moved Permanently", [("Server", "Microsoft-IIS/8.5"), ("Location", "https://198.51.100.25/owa"),
                                            ("X-Powered-By", "ASP.NET")], "Document Moved", 148))),
    ("25", 443, "2027-01-11T22:14:37.683190", dict(product="Microsoft Exchange Server", version="2013 CU23",
        module="https", vulns=["CVE-2021-26855", "CVE-2021-34473", "CVE-2022-41040"],
        http=http("200 OK", [("Server", "Microsoft-IIS/8.5"), ("X-OWA-Version", "15.0.1497.2"),
                             ("X-Powered-By", "ASP.NET"), ("X-FEServer", "BWMAIL01")], "Outlook"),
        ssl={"cert": {"subject": {"CN": "mail.brightwell-logistics.co.uk"},
                      "issuer": {"C": "US", "O": "Let's Encrypt", "CN": "R3"},
                      "issued": "20210118T060212Z", "expires": "20210418T060211Z", "expired": True,
                      "sig_alg": "sha256WithRSAEncryption", "version": 2},
             "versions": ["TLSv1", "TLSv1.1", "TLSv1.2", "-TLSv1.3", "-SSLv2", "-SSLv3"]})),
    ("30", 80, "2027-01-13T10:41:26.096371", dict(product="Apache httpd", version="2.2.15", module="http",
        vulns=["CVE-2011-3192", "CVE-2012-1823", "CVE-2017-7679"],
        http=http("200 OK", [("Server", "Apache/2.2.15 (CentOS)"), ("X-Powered-By", "PHP/5.3.3"),
                             ("Content-Type", "text/html; charset=UTF-8")], "Brightwell Logistics - Welcome"))),
    ("65", 443, "2027-01-07T17:26:44.350218", dict(product="FortiGate", module="https",
        http=http("200 OK", SVPN, "Brightwell Remote Access"),
        ssl=fortigate_cert("FGT60FTK22091733", "20220927T141855Z", "20380119T031407Z"))),
    ("65", 10443, "2026-12-31T04:19:08.812655", dict(product="FortiGate", module="https",
        http=http("200 OK", SVPN, "Brightwell Remote Access"),
        ssl=fortigate_cert("FGT60FTK22091733", "20220927T141855Z", "20380119T031407Z"))),
    ("66", 443, "2027-01-12T21:02:55.440193", dict(product="nginx", version="1.24.0", module="https",
        http=http("200 OK", [("Server", "nginx/1.24.0 (Ubuntu)"), ("Content-Type", "text/html")],
                  "Development - Brightwell Track"),
        ssl=le_cert(f"*.dev.{DOMAIN}", "20261202T153004Z", "20270302T153003Z"))),
    ("67", 443, "2027-01-14T12:37:19.268804", dict(product="nginx", version="1.24.0", module="https",
        http=http("200 OK", [("Server", "nginx/1.24.0 (Ubuntu)"), ("Content-Type", "text/html")],
                  "Staging - Brightwell Track"),
        ssl=le_cert(f"staging.{DOMAIN}", "20261202T153022Z", "20270302T153021Z"))),
    ("68", 3389, "2027-01-11T01:52:06.127459", dict(product="Remote Desktop Protocol", os="Windows Server 2019",
        module="rdp",
        data="Remote Desktop Protocol\n\\x03\\x00\\x00\\x13\\x0e\\xd0\\x00\\x00\\x124\\x00\\x02\\x1f\\x08\\x00\\x02\\x00\\x00\\x00\n"
             "Remote Desktop Protocol NTLM Info:\n  OS: Windows 10 (version 1809)/Windows Server 2019 (version 1809)\n"
             "  OS Build: 10.0.17763\n  Target Name: BRIGHTWELL\n  NetBIOS Domain Name: BRIGHTWELL\n"
             "  NetBIOS Computer Name: WKF-BKP01\n  DNS Domain Name: brightwell.local\n"
             "  FQDN: WKF-BKP01.brightwell.local\n")),
    ("69", 443, "2027-01-10T14:28:33.905716", dict(product="Gitea", module="https",
        http=http("200 OK", [("Server", "nginx/1.24.0 (Ubuntu)"), ("Content-Type", "text/html; charset=utf-8"),
                             ("Set-Cookie", "i_like_gitea=5b0e93c1a7d24f68; Path=/; HttpOnly; Secure; SameSite=Lax")],
                  "Brightwell Git"),
        ssl=le_cert(f"*.dev.{DOMAIN}", "20261202T153004Z", "20270302T153003Z"))),
    ("70", 80, "2027-01-13T07:15:48.663021", dict(product="Apache httpd", version="2.4.58", module="http",
        http=http("200 OK", [("Server", "Apache/2.4.58 (Ubuntu)"), ("Content-Type", "text/html;charset=UTF-8")],
                  "Index of /"))),
]


def ip_int(ip):
    return struct.unpack("!I", socket.inet_aton(ip))[0]


def shodan_banner(octet, port, ts, f):
    ip = f"198.51.100.{octet}"
    head = f.get("http")
    data = f.get("data") or (head[0] if head else "")
    b = {
        "ip": ip_int(ip), "ip_str": ip, "port": port, "transport": "tcp", "timestamp": ts,
        "hash": int(hashlib.sha1(data.encode()).hexdigest()[:8], 16) - 2 ** 31,
        "org": "Brightwell Logistics Ltd", "isp": "Northlink Ltd", "asn": "AS64510",
        "hostnames": [f"{PTR[octet]}.{DOMAIN}"] if octet in PTR else [],
        "domains": [DOMAIN] if octet in PTR else [],
        "location": dict(LEEDS if int(octet) < 64 else WAKEFIELD),
        "os": f.get("os"),
        "data": data,
        "_shodan": {"module": f["module"], "crawler": "c7a45e1b0f9d2a8e63c4b5d6e7f8091a2b3c4d5e",
                    "id": hashlib.md5(f"{ip}:{port}:{ts}".encode()).hexdigest()[:8] + "-"
                          + hashlib.md5(ts.encode()).hexdigest()[:4] + "-4a1b-9c2d-"
                          + hashlib.md5(ip.encode()).hexdigest()[:12],
                    "ptr": octet in PTR, "region": "eu", "options": {}},
    }
    for k in ("product", "version"):
        if k in f:
            b[k] = f[k]
    if head:
        server = next((v for k, v in [l.split(": ", 1) for l in data.split("\r\n")[1:] if ": " in l]
                       if k == "Server"), None)
        b["http"] = {"status": int(data.split()[1]), "title": head[1], "server": server,
                     "host": ip, "location": "/", "html_hash": b["hash"] + 7, "redirects": []}
    if "ssl" in f:
        b["ssl"] = f["ssl"]
    if "vulns" in f:
        b["vulns"] = {cve: {"verified": False, "cvss": None, "references": [], "summary": ""}
                      for cve in f["vulns"]}
    return b


# Censys: (last octet, [(port, protocol, scan_time, software)], whois name)
SW = lambda *t: [{"vendor": v, "product": p, "version": ver} for v, p, ver in t]
FORTI = SW(("fortinet", "fortigate", None), ("fortinet", "fortios", None))
NGINX = SW(("f5", "nginx", "1.24.0"))
CENSYS = [
    ("10", [(443, "HTTP", "2027-01-14T06:41:09Z", FORTI), (10443, "HTTP", "2027-01-12T04:18:52Z", FORTI)]),
    ("20", [(80, "HTTP", "2027-01-13T17:02:31Z", NGINX),
            (443, "HTTP", "2027-01-14T09:26:47Z", NGINX + SW(("php", "php", "8.2.12")))]),
    ("21", [(443, "HTTP", "2027-01-13T11:49:05Z", NGINX)]),
    ("22", [(443, "HTTP", "2027-01-14T02:12:38Z", SW(("atlassian", "jira", "9.4.8")))]),
    ("25", [(443, "HTTP", "2027-01-13T05:52:17Z",
             SW(("microsoft", "internet_information_services", "8.5"), ("microsoft", "exchange_server", "2013")))]),
    ("30", [(80, "HTTP", "2027-01-12T20:37:14Z",
             SW(("apache", "http_server", "2.2.15"), ("php", "php", "5.3.3"), ("centos", "centos", None)))]),
    ("65", [(443, "HTTP", "2027-01-13T15:04:26Z", FORTI), (10443, "HTTP", "2027-01-10T08:55:40Z", FORTI)]),
    ("66", [(22, "SSH", "2027-01-14T07:33:02Z", SW(("openbsd", "openssh", "9.6p1"), ("canonical", "ubuntu_linux", None))),
            (443, "HTTP", "2027-01-13T22:10:59Z", NGINX)]),
    ("67", [(443, "HTTP", "2027-01-14T10:47:21Z", NGINX)]),
    ("68", [(3389, "RDP", "2027-01-14T22:09:41Z", SW(("microsoft", "windows_server_2019", None)))]),
    ("69", [(22, "SSH", "2027-01-13T19:20:44Z", SW(("openbsd", "openssh", "9.6p1"), ("canonical", "ubuntu_linux", None))),
            (443, "HTTP", "2027-01-12T13:41:16Z", NGINX + SW(("gitea", "gitea", None)))]),
    ("70", [(80, "HTTP", "2027-01-14T04:28:35Z", SW(("apache", "http_server", "2.4.58")))]),
]


def censys_host(octet, services):
    ip = f"198.51.100.{octet}"
    leeds = int(octet) < 64
    loc = LEEDS if leeds else WAKEFIELD
    rec = {
        "ip": ip,
        "location": {"continent": "Europe", "country": "United Kingdom", "country_code": "GB",
                     "city": loc["city"], "province": "England", "timezone": "Europe/London",
                     "coordinates": {"latitude": loc["latitude"], "longitude": loc["longitude"]}},
        "autonomous_system": {"asn": 64510, "name": "NORTHLINK", "description": "Northlink Ltd",
                              "bgp_prefix": "198.51.100.0/24", "country_code": "GB"},
        "whois": {"network": {"handle": "BRIGHTWELL-LEEDS-HQ" if leeds else "BRIGHTWELL-WKF-DR",
                              "name": "Brightwell Logistics Ltd",
                              "cidrs": ["198.51.100.0/27" if leeds else "198.51.100.64/28"]}},
        "services": [{"port": p, "protocol": pr, "transport_protocol": "tcp", "scan_time": t, "software": sw}
                     for p, pr, t, sw in services],
        "service_count": len(services),
    }
    if octet in PTR:
        rec["dns"] = {"reverse_dns": {"names": [f"{PTR[octet]}.{DOMAIN}"]}}
    return rec


def main():
    os.makedirs(OUT, exist_ok=True)
    raw = "".join(json.dumps(shodan_banner(*row), sort_keys=True) + "\n" for row in SHODAN).encode()
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:   # same bytes on every run
        gz.write(raw)
    open(os.path.join(OUT, "shodan-brightwell.json.gz"), "wb").write(buf.getvalue())
    hosts = [censys_host(o, s) for o, s in CENSYS]
    with open(os.path.join(OUT, "censys-brightwell.json"), "w") as f:
        json.dump(hosts, f, indent=2)
        f.write("\n")
    print(f"{len(SHODAN)} Shodan banners, {len(hosts)} Censys hosts written to {OUT}")


if __name__ == "__main__":
    main()
