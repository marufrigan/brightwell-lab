#!/usr/bin/env python3
"""
labnet.py - the Brightwell Lab "mini internet".

Runs, on lab-only addresses:
  * a DNS resolver/authoritative server for the lab zones (other names are forwarded upstream)
  * WHOIS stand-ins for whois.nic.uk (Nominet) and whois.ripe.net (RIPE)
  * an HTTPS server that stands in for rdap.nominet.uk, rdap.db.ripe.net and data.iana.org
  * a crt.sh stand-in on the same HTTPS server, holding fictional Certificate Transparency entries
  * stand-ins for the passive DNS services that Subfinder asks by default (HackerTarget, Anubis
    and others), on the same HTTPS server
  * Brightwell's own web servers (portal, Jira, VPN, dev, staging and more), each on its own
    lab address, for the live-host checks in Chapter 6
  * a search engine (search.example), a copy of the Wayback Machine's CDX API (web.archive.org)
    and the other websites that mention Brightwell, for Chapter 7
  * a Hunter.io API stand-in (api.hunter.io) that knows Brightwell's email addresses, for Chapter 9
  * a code hosting site (codehub.example) with its API (api.codehub.example), standing in for
    GitHub, for Chapter 11
  * cloud stand-ins on 192.0.2.90 for Amazon S3 and STS, Azure Storage and Google Cloud's public
    names, for Chapter 12
  * a stand-in for Brightwell's Microsoft 365 mail server (Exchange Online Protection) on 192.0.2.25,
    port 25, for Chapter 13. It answers SMTP as Microsoft's does, including STARTTLS, and rejects
    unknown recipients at RCPT TO. It keeps nothing: any message sent to it is thrown away.
  * with --active (Chapter 14 onwards, 'sudo ./lab.sh active'): Brightwell as it stands when the
    active testing window opens, for Nmap. The old Exchange server is gone, the FortiGates answer on
    ports 443 and 10443 with their factory certificates, dev and git.dev run SSH, and the web servers
    answer Nmap's version probes as the real products do. Settings in data/active.json; lab.sh adds
    the firewall that makes every other port "filtered".

Everything here is fictional lab data. Nothing describes a real network.
"""
import argparse, base64, hashlib, html, ipaddress, json, os, re, socketserver, ssl, sys, threading, time
from urllib.parse import parse_qs, unquote_plus, urlsplit
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dnslib import DNSRecord, RR, QTYPE, RCODE, A, AAAA, CNAME, MX, NS, TXT, SOA, PTR, DNSLabel
from dnslib.server import DNSServer, BaseResolver

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")


def now():
    """Lab clock. LAB_NOW='2027-01-12 09:12:44' fixes the time shown in WHOIS replies."""
    fixed = os.environ.get("LAB_NOW")
    if fixed:
        return datetime.strptime(fixed, "%Y-%m-%d %H:%M:%S")
    return datetime.now()


# --------------------------------------------------------------------------- DNS
class LabResolver(BaseResolver):
    def __init__(self, zone_file, upstream):
        with open(zone_file) as f:
            z = json.load(f)
        self.ttl = z.get("default_ttl", 3600)
        self.zones = [DNSLabel(n) for n in z["zones"]]
        self.records = {}
        for name, rrs in z["records"].items():
            self.records[DNSLabel(name)] = rrs
        self.upstream = upstream
        self.axfr_from = z.get("axfr_allowed_on", "203.0.113.53")
        self.axfr_zone = DNSLabel(z.get("axfr_zone", "brightwell-logistics.co.uk"))

    def _zone_for(self, qname):
        best = None
        for zn in self.zones:
            if qname.matchSuffix(zn) and (best is None or len(zn.label) > len(best.label)):
                best = zn
        return best

    def _rr(self, name, rtype, value, ttl):
        t = rtype.upper()
        if t == "A":
            rd = A(value)
        elif t == "AAAA":
            rd = AAAA(value)
        elif t == "CNAME":
            rd = CNAME(value)
        elif t == "NS":
            rd = NS(value)
        elif t == "PTR":
            rd = PTR(value)
        elif t == "MX":
            pref, host = value.split(None, 1)
            rd = MX(host, int(pref))
        elif t == "TXT":
            rd = TXT(value)
        elif t == "SOA":
            m, r, serial, refresh, retry, expire, minimum = value.split()
            rd = SOA(m, r, (int(serial), int(refresh), int(retry), int(expire), int(minimum)))
        else:
            return None
        return RR(name, getattr(QTYPE, t), rdata=rd, ttl=ttl)

    def _axfr(self, request, handler, zone):
        """Zone transfer. Only ns1 (203.0.113.53) allows it, and only over TCP: the deliberate
        misconfiguration that Chapter 4 finds. Every other server refuses."""
        reply = request.reply()
        reply.header.aa = 1
        server_ip = handler.server.server_address[0]
        if (zone is None or zone != request.q.qname or zone != self.axfr_zone
                or server_ip != self.axfr_from or handler.protocol != "tcp"):
            reply.header.rcode = RCODE.REFUSED
            return reply
        soa = [r for r in self.records.get(zone, []) if r[0].upper() == "SOA"]
        reply.add_answer(self._rr(zone, "SOA", soa[0][1], self.ttl))
        for name in sorted(self.records, key=lambda n: (len(n.label), str(n))):
            if not name.matchSuffix(zone):
                continue
            # Names inside a child zone (such as dev.brightwell-logistics.co.uk, which Pennine
            # hosts as a zone of its own) are not part of this zone's transfer. The child zone's
            # own name stays, because the main zone holds its A record.
            owner = self._zone_for(name)
            if owner != zone and owner != name:
                continue
            for r in self.records[name]:
                if r[0].upper() != "SOA":
                    reply.add_answer(self._rr(name, r[0], r[1], r[2] if len(r) > 2 else self.ttl))
        reply.add_answer(self._rr(zone, "SOA", soa[0][1], self.ttl))
        return reply

    def resolve(self, request, handler):
        qname = request.q.qname
        qtype = QTYPE[request.q.qtype]
        zone = self._zone_for(qname)
        if qtype == "AXFR":
            return self._axfr(request, handler, zone)
        if zone is None:
            return self._forward(request)
        reply = request.reply()
        reply.header.aa = 1
        reply.header.ra = 1
        name = qname
        for _ in range(8):  # follow CNAME chains inside the lab
            rrs = self.records.get(name)
            if rrs is None:
                rrs = self._wildcard(name, zone)
            if rrs is None:
                break
            cname = [r for r in rrs if r[0].upper() == "CNAME"]
            if cname and qtype != "CNAME":
                reply.add_answer(self._rr(name, "CNAME", cname[0][1], self.ttl))
                target = DNSLabel(cname[0][1])
                if self._zone_for(target) is None:
                    break
                name = target
                continue
            for r in rrs:
                if qtype == "ANY" or r[0].upper() == qtype:
                    rr = self._rr(name, r[0], r[1], r[2] if len(r) > 2 else self.ttl)
                    if rr:
                        reply.add_answer(rr)
            break
        if not reply.rr:
            exists = (name in self.records or any(k.matchSuffix(name) and k != name for k in self.records)
                      or self._wildcard(name, zone) is not None)
            if not exists:
                reply.header.rcode = RCODE.NXDOMAIN
            soa = self.records.get(zone, [])
            for r in soa:
                if r[0].upper() == "SOA":
                    reply.add_auth(self._rr(zone, "SOA", r[1], self.ttl))
        return reply

    def _wildcard(self, name, zone):
        """Wildcard records (*.dev...). A name that does not exist, and has no names below it,
        is answered from the wildcard at its closest existing parent, as a real name server does."""
        def exists(n):
            return n in self.records or any(k.matchSuffix(n) and k != n for k in self.records)
        if zone is None or exists(name):
            return None
        parent = name
        while len(parent.label) > len(zone.label):
            parent = DNSLabel(parent.label[1:])
            if exists(parent):
                return self.records.get(DNSLabel("*." + str(parent)))
        return None

    def _forward(self, request):
        if not self.upstream:
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply
        try:
            data = request.send(self.upstream, 53, timeout=4)
            return DNSRecord.parse(data)
        except Exception:
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply


# --------------------------------------------------------------------------- WHOIS: Nominet stand-in
class NominetHandler(socketserver.StreamRequestHandler):
    def handle(self):
        q = self.rfile.readline(512).decode(errors="ignore").strip().lower()
        with open(os.path.join(DATA, "nominet.json")) as f:
            domains = json.load(f)
        stamp = now().strftime("%H:%M:%S %d-%b-%Y")
        d = domains.get(q)
        if not d:
            body = f"\n    No match for \"{q}\".\n\n    This domain name has not been registered.\n\n    WHOIS lookup made at {stamp}\n"
        else:
            ns = "\n".join(f"        {n}" for n in d["nameservers"])
            body = (
                f"\n    Domain name:\n        {q}\n\n"
                f"    Data validation:\n        {d['validation']}\n\n"
                f"    Registrar:\n        {d['registrar']}\n        URL: {d['registrar_url']}\n\n"
                f"    Relevant dates:\n        Registered on: {d['registered']}\n"
                f"        Expiry date:  {d['expiry']}\n        Last updated:  {d['updated']}\n\n"
                f"    Registration status:\n        {d['status']}\n\n"
                f"    Name servers:\n{ns}\n\n"
                f"    WHOIS lookup made at {stamp}\n"
            )
        body += "\n-- \nBrightwell Lab stand-in for the Nominet .uk WHOIS service.\nLab data only. Nothing here describes a real domain.\n\n"
        self.wfile.write(body.encode())


# --------------------------------------------------------------------------- WHOIS: RIPE stand-in
def load_rpsl(path):
    objs, cur = [], []
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#"):
                continue
            if not line.strip():
                if cur:
                    objs.append(cur); cur = []
                continue
            k, v = line.split(":", 1)
            cur.append((k.strip(), v.strip()))
    if cur:
        objs.append(cur)
    return objs


def attr(obj, key):
    return [v for k, v in obj if k == key]


def fmt(obj, filtered=True):
    out = []
    for k, v in obj:
        if k.startswith("x-"):
            continue
        if filtered and k in ("e-mail", "notify", "changed"):
            continue
        out.append(f"{k + ':':<16}{v}")
    return "\n".join(out)


def inetnum_range(obj):
    a, b = [s.strip() for s in attr(obj, "inetnum")[0].split("-")]
    return ipaddress.ip_address(a), ipaddress.ip_address(b)


RIPE_HEAD = (
    "% This is the Brightwell Lab copy of the RIPE Database query service.\n"
    "% The objects are in RPSL format.\n"
    "%\n"
    "% Lab data only. Nothing here describes a real network.\n\n"
)
RIPE_FILTER = (
    "% Note: this output has been filtered.\n"
    "%       To receive output for a database update, use the \"-B\" flag.\n\n"
)
RIPE_TAIL = "% This query was served by the Brightwell Lab RIPE stand-in (labnet 1.0)\n\n"


class RipeHandler(socketserver.StreamRequestHandler):
    def handle(self):
        q = self.rfile.readline(1024).decode(errors="ignore").strip()
        print(f"ripe query: {q!r}", file=sys.stderr, flush=True)
        objs = load_rpsl(os.path.join(DATA, "ripe.db"))
        toks = q.split()
        recurse, filtered, types, inverse, key = True, True, None, None, []
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in ("-V", "--charset", "-s", "--sources", "-t", "--template", "-v", "--verbose", "-q", "-g", "--client"):
                i += 2; continue   # options that take a value the lab does not need
            if t == "-r":
                recurse = False
            elif t in ("-B", "--no-filtering"):
                filtered = False
            elif t in ("-T", "--select-types"):
                types = toks[i + 1].split(","); i += 1
            elif t in ("-i", "--inverse"):
                inverse = toks[i + 1].split(","); i += 1
            elif t.startswith("-"):
                pass
            else:
                key.append(t)
            i += 1
        key = " ".join(key)
        out = [RIPE_HEAD, RIPE_FILTER if filtered else ""]
        found = []
        if inverse:
            for o in objs:
                if types and o[0][0] not in types:
                    continue
                if any(v.upper() == key.upper() for a in inverse for v in attr(o, a)):
                    found.append((None, o))
        else:
            try:
                ip = ipaddress.ip_address(key)
            except ValueError:
                ip = None
            if ip is not None:
                nets = [o for o in objs if o[0][0] == "inetnum" and inetnum_range(o)[0] <= ip <= inetnum_range(o)[1]]
                if nets:
                    best = min(nets, key=lambda o: int(inetnum_range(o)[1]) - int(inetnum_range(o)[0]))
                    if not types or "inetnum" in types:
                        found.append(("inetnum", best))
                routes = [o for o in objs if o[0][0] == "route" and ip in ipaddress.ip_network(o[0][1])]
                if routes and (not types or "route" in types):
                    r = max(routes, key=lambda o: ipaddress.ip_network(o[0][1]).prefixlen)
                    found.append(("route", r))
            else:
                for o in objs:
                    if o[0][1].upper() == key.upper() and (not types or o[0][0] in types):
                        found.append((o[0][0], o))
        if not found:
            out.append("%ERROR:101: no entries found\n%\n% No entries found in source RIPE.\n\n")
        seen = set()
        for kind, o in found:
            if kind == "inetnum":
                rng = attr(o, "inetnum")[0]
                out.append(f"% Information related to '{rng}'\n\n")
                ab = attr(o, "x-abuse")
                if ab:
                    out.append(f"% Abuse contact for '{rng}' is '{ab[0]}'\n\n")
            elif kind == "route":
                out.append(f"% Information related to '{o[0][1]}{attr(o, 'origin')[0]}'\n\n")
            out.append(fmt(o, filtered) + "\n\n")
            if recurse and not inverse:
                for h in attr(o, "admin-c") + attr(o, "tech-c"):
                    if h in seen:
                        continue
                    seen.add(h)
                    for r in objs:
                        if r[0][0] in ("role", "person") and h in attr(r, "nic-hdl"):
                            out.append(fmt(r, filtered) + "\n\n")
        out.append(RIPE_TAIL)
        self.wfile.write("".join(out).encode())


# --------------------------------------------------------------------------- RDAP / IANA over HTTPS
class RdapHandler(BaseHTTPRequestHandler):
    server_version = "labnet/1.0"
    sys_version = ""

    def log_message(self, *a):
        pass

    def send_json(self, code, obj, ctype="application/rdap+json"):
        body = (json.dumps(obj, indent=2) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def not_found(self):
        self.send_json(404, {"rdapConformance": ["rdap_level_0"], "errorCode": 404, "title": "Not Found",
                             "description": ["No object matches the query."]})

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        path = self.path.split("?")[0]
        if host == "crt.sh":
            return crtsh(self)
        if host in PASSIVE_HOSTS:
            return passive(self, host)
        if host == "search.example":
            return search_page(self)
        if host == "web.archive.org":
            return wayback(self)
        if host == "api.hunter.io":
            return hunter(self)
        if host == "api.codehub.example":
            return codehub_api(self)
        if host in STATIC_HOSTS:
            return serve_static(self, os.path.join(WEB_DIR, "sites", host), path)
        with open(os.path.join(DATA, "rdap.json")) as f:
            rd = json.load(f)
        if host == "data.iana.org" and path == "/rdap/dns.json":
            return self.send_json(200, rd["bootstrap_dns"], "application/json")
        if host == "rdap.nominet.uk" and path.startswith("/uk/domain/"):
            name = path.rsplit("/", 1)[1].lower()
            obj = rd["domains"].get(name)
            return self.send_json(200, obj) if obj else self.not_found()
        if host == "rdap.db.ripe.net" and path.startswith("/ip/"):
            try:
                ip = ipaddress.ip_address(path.rsplit("/", 1)[1])
            except ValueError:
                return self.not_found()
            best = None
            for net in rd["ip_networks"]:
                lo, hi = ipaddress.ip_address(net["startAddress"]), ipaddress.ip_address(net["endAddress"])
                if lo <= ip <= hi and (best is None or int(hi) - int(lo) < int(ipaddress.ip_address(best["endAddress"])) - int(ipaddress.ip_address(best["startAddress"]))):
                    best = net
            return self.send_json(200, best) if best else self.not_found()
        return self.not_found()


# --------------------------------------------------------------------------- crt.sh stand-in
CT_TODAY = datetime(2027, 1, 12, 9, 0, 0)
CT_KEYS = ("issuer_ca_id", "issuer_name", "common_name", "name_value", "id",
           "entry_timestamp", "not_before", "not_after", "serial_number", "result_count")


def ct_search(q, exclude_expired=False, dedup=False):
    """Search the lab CT entries the way crt.sh's identity search does: '%' is a wildcard,
    matching is case-insensitive, and a plain name also matches its subdomains."""
    with open(os.path.join(DATA, "ct.json")) as f:
        entries = json.load(f)["entries"]
    q = q.strip().lower()
    if "%" in q:
        rx = re.compile("^" + ".*".join(re.escape(p) for p in q.split("%")) + "$")
        hit = lambda ident: bool(rx.match(ident))
    else:
        hit = lambda ident: ident == q or ident.endswith("." + q)
    # The lab's crt.sh always behaves as if it is the book's Tuesday, 12 January 2027, so the
    # "expired" filter gives the same answer as Chapter 5 whenever you run it.
    stamp = (now() if os.environ.get("LAB_NOW") else CT_TODAY).strftime("%Y-%m-%dT%H:%M:%S")
    out = []
    for e in entries:
        idents = {e["common_name"].lower(), *e["name_value"].lower().split("\n")}
        matched = sorted(i for i in idents if hit(i))
        if not matched:
            continue
        if exclude_expired and e["not_after"] < stamp:
            continue
        out.append(dict(e, name_value="\n".join(matched), result_count=len(matched)))
    if dedup:
        precert_serials = {e["serial_number"] for e in out if e["precert"]}
        out = [e for e in out if e["precert"] or e["serial_number"] not in precert_serials]
    return out


CRT_STYLE = """body{font-family:Arial,Helvetica,sans-serif;font-size:13px;margin:0;color:#000}
.top{background:#00b373;color:#fff;padding:10px 16px;font-size:22px;font-weight:bold}
.top span{font-size:13px;font-weight:normal;margin-left:14px}
.lab{background:#fff4d6;border-bottom:1px solid #e0b443;padding:6px 16px;font-size:12px}
.wrap{padding:14px 16px}table{border-collapse:collapse}th,td{border:1px solid #cfd8dc;padding:4px 8px;vertical-align:top;text-align:left}
th{background:#eceff1;white-space:nowrap}.k{font-weight:bold;padding-right:12px}td{white-space:nowrap}td.n{white-space:pre-line}td.i{white-space:normal}a{color:#0645ad}"""


def crtsh(h):
    qs = parse_qs(urlsplit(h.path).query)
    q = (qs.get("q") or qs.get("identity") or [""])[0]
    out_fmt = (qs.get("output") or [""])[0].lower()
    rows = ct_search(q, (qs.get("exclude") or [""])[0] == "expired",
                     (qs.get("deduplicate") or [""])[0].upper() == "Y") if q else []
    if out_fmt == "json":
        body = json.dumps([{k: r[k] for k in CT_KEYS} for r in rows], separators=(",", ":")).encode()
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
        return
    e = html.escape
    parts = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>crt.sh | {e(q) or 'Certificate Search'}</title>"
             f"<style>{CRT_STYLE}</style></head><body>",
             "<div class='top'>crt.sh<span>Identity Search</span></div>",
             "<div class='lab'>Brightwell Lab copy of crt.sh. It holds fictional certificates for the lab only.</div><div class='wrap'>"]
    if not q:
        parts.append("<form><input name='q' size='40'> <input type='submit' value='Search'></form>")
    else:
        # Like crt.sh, a search for "%.name" is shown as a single-identity search for the name itself.
        match, shown = ("Single", q[2:].lower()) if q.startswith("%.") and "%" not in q[2:] else ("ILIKE", q.upper())
        parts.append(f"<table><tr><td class='k'>Criteria</td><td>Type: Identity&nbsp;&nbsp;&nbsp;Match: {match}&nbsp;&nbsp;&nbsp;"
                     f"Search: '{e(shown)}'</td></tr></table><p><b>Certificates</b></p>")
        if rows:
            parts.append("<table><tr><th>crt.sh ID</th><th>Logged At</th><th>Not Before</th><th>Not After</th>"
                         "<th>Common Name</th><th>Matching Identities</th><th>Issuer Name</th></tr>")
            for r in rows:
                parts.append(f"<tr><td><a href='?id={r['id']}'>{r['id']}</a></td><td>{r['entry_timestamp'][:10]}</td>"
                             f"<td>{r['not_before'][:10]}</td><td>{r['not_after'][:10]}</td><td>{e(r['common_name'])}</td>"
                             f"<td class='n'>{e(r['name_value'])}</td><td class='i'>{e(r['issuer_name'])}</td></tr>")
            parts.append("</table>")
        else:
            parts.append("<p>Certificate not found</p>")
    parts.append("</div></body></html>")
    body = "".join(parts).encode()
    h.send_response(200)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


# --------------------------------------------------------------------------- passive DNS stand-ins
# The services Subfinder asks by default when it has no API keys. Each answers in the same format
# as the real service. HackerTarget and Anubis hold lab data; the others answer "nothing found".
PASSIVE_HOSTS = ("api.hackertarget.com", "anubisdb.com", "crt.name", "recon.cloud", "scanmalware.com",
                 "api.subdomain.center", "certificatedetails.com", "api.driftnet.io", "leakix.net",
                 "www.reconeer.com", "ctl.shodan.io", "api.sub.md")


def passive(h, host):
    with open(os.path.join(DATA, "passive.json")) as f:
        data = json.load(f)
    u = urlsplit(h.path)
    qs = parse_qs(u.query)

    def lookup(source, domain):
        domain = (domain or "").lower().strip(".")
        return data[source].get(domain, [])

    if host == "api.hackertarget.com" and u.path.startswith("/hostsearch"):
        rows = lookup("hackertarget", (qs.get("q") or [""])[0])
        body, ctype = ("\n".join(f"{n},{ip}" for n, ip in rows) if rows else "error check your search parameter"), "text/plain"
    elif host == "api.hackertarget.com" and u.path.startswith("/reversedns"):
        body, ctype = "No PTR records found", "text/plain"   # theHarvester asks for this too (Chapter 9)
    elif host == "anubisdb.com" and u.path.startswith("/anubis/subdomains/"):
        body, ctype = json.dumps(lookup("anubis", u.path.rsplit("/", 1)[1])), "application/json"
    elif host in ("crt.name", "certificatedetails.com", "api.sub.md"):
        body, ctype = "", "text/plain"
    elif host in ("leakix.net", "ctl.shodan.io"):
        body, ctype = "[]", "application/json"
    elif host == "www.reconeer.com":
        body, ctype = json.dumps({"subdomains": []}), "application/json"
    elif host == "api.driftnet.io":
        body, ctype = json.dumps({"summary": {"other": 0, "values": {}}}), "application/json"
    elif host == "recon.cloud":
        body, ctype = json.dumps({"msg_type": "result", "request_id": "lab", "on_cache": True, "step": "finished",
                                  "cloud_assets_list": []}), "application/json"
    elif host == "scanmalware.com":
        body, ctype = json.dumps({"subdomains": [], "subdomains_truncated": False, "truncated": {}, "results": []}), "application/json"
    elif host == "api.subdomain.center":
        body, ctype = "[]", "application/json"
    else:
        return h.not_found()
    raw = body.encode()
    h.send_response(200)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


# --------------------------------------------------------------------------- Hunter.io stand-in
# Chapter 9. Answers the Hunter API v2 calls that theHarvester and curl make (account, domain-search,
# email-count) in Hunter's own JSON format, from lab/data/hunter.json. Any API key works, and the
# account is on the Free plan, so domain searches return at most 10 addresses, as on the real service.
def hunter(h):
    with open(os.path.join(DATA, "hunter.json")) as f:
        data = json.load(f)
    u = urlsplit(h.path)
    qs = {k: v[0] for k, v in parse_qs(u.query).items()}

    def reply(code, obj):
        body = (json.dumps(obj, indent=2) + "\n").encode()
        h.send_response(code)
        h.send_header("Content-Type", "application/json; charset=utf-8")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    def error(code, eid, details):
        reply(code, {"errors": [{"id": eid, "code": code, "details": details}]})

    domain = (qs.get("domain") or "").lower().strip(".")
    if u.path == "/v2/email-count":
        emails = data["domains"].get(domain, {}).get("emails", [])
        personal = sum(e["type"] == "personal" for e in emails)
        return reply(200, {"data": {"total": len(emails), "personal_emails": personal, "generic_emails": len(emails) - personal},
                           "meta": {"params": {"domain": domain or None, "company": None, "type": None}}})
    if u.path not in ("/v2/account", "/v2/domain-search"):
        return error(404, "not_found", "This endpoint does not exist")
    if not qs.get("api_key"):
        return error(401, "no_valid_api_key", "No valid API key was passed in the request")
    if u.path == "/v2/account":
        return reply(200, {"data": data["account"]})
    if not domain:
        return error(400, "wrong_params", "You are missing the domain or the company parameter")
    try:
        limit, offset = int(qs.get("limit", 10)), int(qs.get("offset", 0))
    except ValueError:
        return error(400, "wrong_params", "limit and offset must be numbers")
    if limit + offset > 10:
        return error(400, "pagination_error", "You're limited to 10 email addresses per domain. Upgrade your plan to get more results.")
    d = data["domains"].get(domain, {"organization": None, "pattern": None, "accept_all": False, "disposable": False,
                                     "webmail": False, "linked_domains": [], "country": None, "state": None,
                                     "city": None, "emails": []})
    emails = [e for e in d["emails"] if not qs.get("type") or e["type"] == qs["type"]]
    out = {k: v for k, v in d.items() if k != "emails"}
    out = {"domain": domain, **out, "emails": emails[offset:offset + limit]}
    return reply(200, {"data": out, "meta": {"results": len(emails), "limit": limit, "offset": offset,
                                             "params": {"domain": domain, "company": None, "type": qs.get("type"),
                                                        "seniority": None, "department": None}}})


# --------------------------------------------------------------------------- search engine stand-in
# Chapter 7. A small search engine at https://search.example that answers the usual search
# operators (site:, inurl:, intitle:, intext:, filetype:, quotes, minus and OR) from a fixed index
# in data/search.json: what a big search engine would have collected about Brightwell by
# 14 January 2027.
SEARCH_STYLE = """body{margin:0;font-family:Arial,Helvetica,sans-serif;color:#202124;background:#fff}
.bar{display:flex;align-items:center;gap:22px;padding:18px 24px 14px;border-bottom:1px solid #e3e5e8}
.logo{font:700 24px Georgia,serif;color:#14213d;white-space:nowrap}.logo span{color:#1f8a5c}
.q{display:flex;align-items:center;border:1px solid #c9ced6;border-radius:22px;padding:0 6px 0 18px;height:42px;width:560px;box-shadow:0 1px 4px rgba(32,33,36,.12)}
.q input{flex:1;border:0;font-size:16px;outline:0;color:#202124;background:transparent}
.q button{border:0;background:#1f8a5c;color:#fff;border-radius:16px;padding:7px 16px;font-size:14px}
.lab{background:#fff4d6;border-bottom:1px solid #e0b443;padding:6px 24px;font-size:12px}
.wrap{padding:10px 24px 30px 168px;max-width:640px}.count{color:#70757a;font-size:14px;margin:6px 0 18px}
.r{margin-bottom:22px}.crumb{font-size:13px;color:#4d5156;line-height:1.3}.crumb b{font-weight:normal;color:#202124}
.t{font-size:19px;line-height:1.35;margin:2px 0 3px}.t a{color:#1a0dab;text-decoration:none}
.ft{display:inline-block;font-size:11px;font-weight:bold;color:#4d5156;border:1px solid #c9ced6;border-radius:3px;padding:0 4px;margin-right:7px;vertical-align:3px}
.s{font-size:14px;line-height:1.55;color:#4d5156}.s .d{color:#70757a}.s em{font-style:normal;font-weight:bold;color:#202124}
.none{font-style:italic}.none a{font-style:normal;color:#1a0dab;text-decoration:none}
.miss{font-size:15px;line-height:1.6}"""


def load_index():
    with open(os.path.join(DATA, "search.json")) as f:
        return json.load(f)["pages"]


SEARCH_OPS = ("site", "inurl", "intitle", "intext", "inbody", "filetype", "ext")


def parse_query(q):
    """Split a query into clauses. Every clause must match; the terms inside one clause are
    joined by OR. Each term is (negated, operator or None, lower-case value)."""
    q = re.sub(r'[()]', " ", q)
    toks = re.findall(r'-?(?:[A-Za-z]+:)?(?:"[^"]*"|\S+)', q)
    clauses, join = [], False
    for t in toks:
        if t in ("OR", "|"):
            join = True
            continue
        neg = t.startswith("-") and len(t) > 1
        if neg:
            t = t[1:]
        op = None
        m = re.match(r'([A-Za-z]+):(.+)$', t)
        if m and m.group(1).lower() in SEARCH_OPS:
            op, t = m.group(1).lower(), m.group(2)
        term = (neg, op, t.strip('"').lower())
        if join and clauses:
            clauses[-1].append(term)
        else:
            clauses.append([term])
        join = False
    return clauses


def term_hit(term, pg):
    neg, op, v = term
    u = urlsplit(pg["url"])
    host, path, url = u.hostname or "", u.path, pg["url"].lower()
    title = pg["title"].lower()
    body = " ".join([pg["title"], pg.get("snippet", ""), pg.get("text", "")]).lower()
    if op == "site":
        v = re.sub(r'^https?://', "", v)
        if "/" in v:
            hit = (host + path).startswith(v)
        else:
            hit = host == v or host.endswith("." + v)
    elif op == "inurl":
        hit = v in url
    elif op == "intitle":
        hit = v in title
    elif op in ("intext", "inbody"):
        hit = not pg.get("blocked") and v in body
    elif op in ("filetype", "ext"):
        hit = path.lower().endswith("." + v)
    elif pg.get("blocked"):
        hit = v in url or v in title
    else:
        hit = v in body or v in url
    return hit != neg


def run_search(q):
    clauses = parse_query(q)
    if not clauses:
        return [], clauses
    return [pg for pg in load_index() if all(any(term_hit(t, pg) for t in c) for c in clauses)], clauses


def bold(text, clauses):
    words = sorted({v for c in clauses for neg, op, v in c if not neg and op in (None, "intext", "inbody") and v},
                   key=len, reverse=True)
    out = html.escape(text)
    if words:
        rx = re.compile("(" + "|".join(re.escape(html.escape(w)) for w in words) + ")", re.I)
        out = rx.sub(r"<em>\1</em>", out)
    return out


def crumb(url):
    u = urlsplit(url)
    parts = [p for p in u.path.split("/") if p]
    shown = parts[:-1] if parts and "." in parts[-1] else parts
    tail = "".join(f" › {html.escape(p)}" for p in shown[:2])
    return f"<b>{html.escape(u.scheme)}://{html.escape(u.hostname or '')}</b>{tail}"


def search_text(q):
    """A plain-text version of the results, for curl in a terminal (add output=text)."""
    rows, clauses = run_search(q)
    if not rows:
        return f"Your search - {q} - did not match any documents.\n"
    out = [f"{len(rows)} result{'s' if len(rows) != 1 else ''}", ""]
    for pg in rows:
        out.append(pg["title"])
        out.append(pg["url"] + (f"  ({pg['date']})" if pg.get("date") else ""))
        out.append("No information is available for this page." if pg.get("blocked") else pg["snippet"])
        out.append("")
    return "\n".join(out) + "\n"


def search_page(h):
    qs = parse_qs(urlsplit(h.path).query)
    q = (qs.get("q") or [""])[0]
    if (qs.get("output") or [""])[0] == "text":
        body = search_text(q).encode()
        h.send_response(200)
        h.send_header("Content-Type", "text/plain; charset=utf-8")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
        return
    e = html.escape
    parts = [f"<!DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'><title>{e(q) + ' - ' if q else ''}Lab Search</title>"
             f"<style>{SEARCH_STYLE}</style></head><body>",
             "<form class='bar' action='/search'><div class='logo'>Lab<span>Search</span></div>"
             f"<div class='q'><input name='q' value='{e(q, quote=True)}' autocomplete='off'><button>Search</button></div></form>",
             "<div class='lab'>Brightwell Lab search engine. It searches a fixed, fictional index for the lab only, "
             "as a real search engine would have seen it on 14 January 2027.</div><div class='wrap'>"]
    if q:
        rows, clauses = run_search(q)
        if rows:
            parts.append(f"<div class='count'>{len(rows)} result{'s' if len(rows) != 1 else ''}</div>")
            for pg in rows:
                ft = f"<span class='ft'>{e(pg['type'])}</span>" if pg.get("type") else ""
                if pg.get("blocked"):
                    snip = "<span class='none'>No information is available for this page.<br><a href='#'>Learn why</a></span>"
                else:
                    d = f"<span class='d'>{e(pg['date'])} — </span>" if pg.get("date") else ""
                    snip = d + bold(pg["snippet"], clauses)
                parts.append(f"<div class='r'><div class='crumb'>{crumb(pg['url'])}</div>"
                             f"<div class='t'>{ft}<a href='{e(pg['url'], quote=True)}'>{e(pg['title'])}</a></div>"
                             f"<div class='s'>{snip}</div></div>")
        else:
            parts.append(f"<p class='miss'>Your search - <b>{e(q)}</b> - did not match any documents.</p>")
    parts.append("</div></body></html>")
    body = "".join(parts).encode()
    h.send_response(200)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


# --------------------------------------------------------------------------- Wayback Machine stand-in
# Chapter 7. The CDX API of the Internet Archive's Wayback Machine, which lists every capture
# of a URL. Same parameters and plain-text output as https://web.archive.org/cdx/search/cdx.
def surt(url):
    u = urlsplit(url if "://" in url else "http://" + url)
    host = (u.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    key = ",".join(reversed(host.split("."))) + ")" + (u.path or "/").lower()
    return key + ("?" + u.query.lower() if u.query else "")


def wayback(h):
    u = urlsplit(h.path)
    if u.path.rstrip("/") != "/cdx/search/cdx":
        return h.not_found()
    qs = parse_qs(u.query)
    url = (qs.get("url") or [""])[0]
    match = (qs.get("matchType") or ["exact"])[0]
    if url.endswith("*"):
        url, match = url[:-1], "prefix"
    if url.startswith("*."):
        url, match = url[2:], "domain"
    want = surt(url)
    host_key = want.split(")")[0]
    with open(os.path.join(DATA, "wayback.json")) as f:
        caps = json.load(f)["captures"]
    names = ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"]
    rows = []
    for ts, orig, mime, status, length in caps:
        k = surt(orig)
        kh = k.split(")")[0]
        ok = {"exact": k == want, "prefix": k.startswith(want), "host": kh == host_key,
              "domain": kh == host_key or kh.startswith(host_key + ",")}.get(match, k == want)
        if not ok:
            continue
        digest = base64.b32encode(hashlib.sha1((orig + ts).encode()).digest()).decode()
        rows.append(dict(zip(names, [k, ts, orig, mime, status, digest, str(length)])))
    rows.sort(key=lambda r: (r["urlkey"], r["timestamp"]))
    for f in qs.get("filter", []):
        neg = f.startswith("!")
        field, _, rx = f.lstrip("!").partition(":")
        rows = [r for r in rows if bool(re.fullmatch(rx, r.get(field, ""))) != neg]
    fr, to = (qs.get("from") or [""])[0], (qs.get("to") or [""])[0]
    if fr:
        rows = [r for r in rows if r["timestamp"] >= fr.ljust(14, "0")]
    if to:
        rows = [r for r in rows if r["timestamp"] <= to.ljust(14, "9")]
    for c in qs.get("collapse", []):
        field, _, n = c.partition(":")
        seen, kept = None, []
        for r in rows:
            v = r.get(field, "")[: int(n)] if n else r.get(field, "")
            if v != seen:
                kept.append(r)
            seen = v
        rows = kept
    if qs.get("limit"):
        rows = rows[: int(qs["limit"][0])]
    fl = (qs.get("fl") or [",".join(names)])[0].split(",")
    if (qs.get("output") or [""])[0] == "json":
        body = json.dumps([fl] + [[r.get(k, "") for k in fl] for r in rows]) if rows else "[]"
    else:
        body = "".join(" ".join(r.get(k, "") for k in fl) + "\n" for r in rows)
    raw = body.encode()
    h.send_response(200)
    h.send_header("Content-Type", "text/plain")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


# --------------------------------------------------------------------------- codehub.example (Chapter 11)
# A stand-in for GitHub. The web pages and the repositories (served to git over plain HTTP) are
# static files in web/sites/codehub.example. The API at api.codehub.example copies the shape of
# GitHub's REST API: code search needs a token (any token works in the lab) and, like GitHub, only
# searches the current files of each repository, never the history.
CODEHUB_DOCS = "https://docs.codehub.example/rest"


def codehub_api(h):
    with open(os.path.join(DATA, "codehub.json")) as f:
        data = json.load(f)
    u = urlsplit(h.path)
    qs = {k: v[0] for k, v in parse_qs(u.query).items()}
    parts = [p for p in u.path.split("/") if p]

    def reply(code, obj):
        body = (json.dumps(obj, indent=2) + "\n").encode()
        h.send_response(code)
        h.send_header("Content-Type", "application/json; charset=utf-8")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    def repo_obj(owner, r):
        full = f"{owner}/{r['name']}"
        return {"name": r["name"], "full_name": full, "private": False, "owner": {"login": owner, "type": "User"},
                "html_url": f"https://codehub.example/{full}", "description": r["description"], "fork": False,
                "clone_url": f"https://codehub.example/{full}.git", "language": r["language"],
                "default_branch": "main", "created_at": r["created_at"], "pushed_at": r["pushed_at"]}

    if len(parts) >= 2 and parts[0] == "users":
        user = data["users"].get(parts[1].lower())
        if not user:
            return reply(404, {"message": "Not Found", "documentation_url": CODEHUB_DOCS, "status": "404"})
        if len(parts) == 2:
            return reply(200, dict(user, html_url=f"https://codehub.example/{user['login']}"))
        if len(parts) == 3 and parts[2] == "repos":
            return reply(200, [repo_obj(user["login"], r) for r in data["repos"].get(user["login"], [])])
    if parts == ["search", "code"]:
        if not (h.headers.get("Authorization") or "").strip():
            return reply(401, {"message": "Requires authentication",
                               "errors": [{"message": "Must be authenticated to access the code search API",
                                           "resource": "Search", "field": "q", "code": "invalid"}],
                               "documentation_url": CODEHUB_DOCS + "/search/search#search-code", "status": "401"})
        q = qs.get("q", "")
        terms, quals = [], []
        for m in re.finditer(r'(\w+):("[^"]*"|\S+)|"([^"]*)"|(\S+)', q):
            if m.group(1):
                quals.append((m.group(1).lower(), m.group(2).strip('"').lower()))
            else:
                terms.append((m.group(3) if m.group(3) is not None else m.group(4)).lower())
        if not terms:
            return reply(422, {"message": "Validation Failed",
                               "errors": [{"message": "Must include at least one search term.", "resource": "Search",
                                           "field": "q", "code": "invalid"}],
                               "documentation_url": CODEHUB_DOCS + "/search/search#search-code", "status": "422"})
        items = []
        for owner, repos in data["repos"].items():
            for r in repos:
                full = f"{owner}/{r['name']}"
                for path, text in r["files"].items():
                    name = path.rsplit("/", 1)[-1]
                    ok = True
                    for k, v in quals:
                        if k in ("user", "org"):
                            ok &= owner == v
                        elif k == "repo":
                            ok &= full.lower() == v
                        elif k == "filename":
                            ok &= name.lower() == v
                        elif k == "extension":
                            ok &= name.lower().endswith("." + v.lstrip("."))
                        elif k == "path":
                            ok &= path.lower().startswith(v.strip("/"))
                        elif k == "language":
                            ok &= r["language"].lower() == v
                    ok &= all(t in text.lower() for t in terms)
                    if ok:
                        sha = hashlib.sha1(f"blob {len(text.encode())}\0".encode() + text.encode()).hexdigest()
                        items.append({"name": name, "path": path, "sha": sha,
                                      "html_url": f"https://codehub.example/{full}/blob/main/{path}",
                                      "repository": repo_obj(owner, r), "score": 1.0})
        return reply(200, {"total_count": len(items), "incomplete_results": False, "items": items})
    return reply(404, {"message": "Not Found", "documentation_url": CODEHUB_DOCS, "status": "404"})


# --------------------------------------------------------------------------- other websites
# Third-party websites that mention Brightwell (a programming Q&A site and a firewall forum).
# Static pages from web/sites/<host>/.
STATIC_HOSTS = ("codeanswers.example", "forum.firewall-users.example", "codehub.example")
CTYPES = {".html": "text/html; charset=utf-8", ".css": "text/css", ".txt": "text/plain; charset=utf-8",
          ".xml": "application/xml", ".pdf": "application/pdf", ".png": "image/png",
          ".jpg": "image/jpeg", ".gif": "image/gif",
          ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}


def static_file(root, path):
    """Find the file for a URL path under root: the file itself, path.html or path/index.html."""
    path = os.path.normpath("/" + path).lstrip("/")
    base = os.path.join(root, path)
    for cand in ([os.path.join(base, "index.html")] if path in ("", ".") or path.endswith("/") else
                 [base, base + ".html", os.path.join(base, "index.html")]):
        if os.path.realpath(cand).startswith(os.path.realpath(root)) and os.path.isfile(cand):
            return cand
    return None


def serve_static(h, root, path):
    f = static_file(root, path)
    if not f:
        return h.send_json(404, {"error": "Not Found"}, "application/json") if hasattr(h, "send_json") else None
    with open(f, "rb") as fh:
        body = fh.read()
    h.send_response(200)
    h.send_header("Content-Type", CTYPES.get(os.path.splitext(f)[1], "application/octet-stream"))
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


# --------------------------------------------------------------------------- Brightwell's web servers
# One small web server per lab address, described in data/web.json. Each answers with the
# status, headers and page that the real kind of server would send, so that httpx and a browser
# see something realistic.
WEB_DIR = os.path.join(HERE, "web")


def load_sites():
    with open(os.path.join(DATA, "web.json")) as f:
        return {s["ip"]: s for s in json.load(f)["sites"]}


def directory_listing(site):
    rows = "".join(
        f'<tr><td valign="top"><img src="/icons/{"folder" if n.endswith("/") else "compressed" if n.endswith("gz") else "text"}.gif" alt="[   ]"></td>'
        f'<td><a href="{n}">{n}</a></td><td align="right">{d}  </td><td align="right">{sz}</td><td>&nbsp;</td></tr>\n'
        for n, d, sz in site["listing"])
    return ("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  <title>Index of /</title>\n </head>\n <body>\n"
            "<h1>Index of /</h1>\n  <table>\n   <tr><th valign=\"top\"><img src=\"/icons/blank.gif\" alt=\"[ICO]\"></th><th><a href=\"?C=N;O=D\">Name</a></th>"
            "<th><a href=\"?C=M;O=A\">Last modified</a></th><th><a href=\"?C=S;O=A\">Size</a></th><th><a href=\"?C=D;O=A\">Description</a></th></tr>\n"
            "   <tr><th colspan=\"5\"><hr></th></tr>\n" + rows +
            "   <tr><th colspan=\"5\"><hr></th></tr>\n</table>\n"
            f"<address>{site['server']} Server at {site['names'][0]} Port 80</address>\n</body></html>\n")


class WebHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    sites = {}

    def log_message(self, *a):
        pass

    def respond(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        site = self.site
        if site.get("tomcat"):
            # Jira runs on Tomcat, which sends no reason phrase ("HTTP/1.1 200 ") and its own
            # headers before the date. Nmap's version detection recognises Jira by exactly this.
            self.log_request(code)
            self._headers_buffer = [f"{self.protocol_version} {code} \r\n".encode("latin-1")]
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Date", self.date_time_string())
        else:
            self.send_response_only(code)
            self.send_header("Date", self.date_time_string())
            if site.get("server"):
                self.send_header("Server", site["server"])
            for k, v in (extra or {}).items():
                self.send_header(k, v)
        if body or code != 304:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # Headers and page in one write, as a real server sends a small page. Nmap's version
        # detection needs both in the first piece it reads (Jira's signature spans the two).
        self._headers_buffer.append(b"\r\n")
        if self.command != "HEAD":
            self._headers_buffer.append(body)
        data = b"".join(self._headers_buffer)
        self._headers_buffer = []
        self.wfile.write(data)

    def send_error(self, code, message=None, explain=None):
        # Errors (bad request, unknown method) must carry the site's own Server header too, or
        # Nmap's odder probes see Python's "BaseHTTP" banner instead of the product.
        self.site = self.sites.get(self.server.server_address[0], {})
        short = self.responses.get(code, ("Error",))[0]
        body = f"<html><head><title>{code} {short}</title></head><body><h1>{short}</h1></body></html>".encode()
        self.close_connection = True
        self.respond(code, body, extra={"Connection": "close"})

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        """Apache answers OPTIONS with the methods it allows (Nmap's http-methods script asks)."""
        self.site = site = self.sites[self.server.server_address[0]]
        if site.get("allow"):
            return self.respond(200, ctype="httpd/unix-directory", extra={"Allow": site["allow"]})
        body = (b"<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n"
                b"<hr><center>" + site.get("server", "").split(" ")[0].encode() + b"</center>\r\n</body>\r\n</html>\r\n")
        return self.respond(405, body)

    # Chapter 15: the FortiGate in front of the customer portal has its web application firewall
    # switched on. Requests that carry a common attack string get FortiGate's block page instead of
    # the site. These are the strings wafw00f and most scanners send.
    WAF_PATTERNS = ("<script", "union select", "../", "/etc/passwd", "<!entity", "/bin/cat", " or sleep(")

    def waf_block(self, host):
        raw = unquote_plus(self.path).lower()
        if not any(p in raw for p in self.WAF_PATTERNS):
            return False
        url = html.escape(f"{host}{self.path}")
        body = (
            "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>Web Application Firewall</title>\n"
            "<style>body{font-family:Arial,Helvetica,sans-serif;background:#f4f4f4;color:#333}"
            ".box{max-width:640px;margin:60px auto;background:#fff;border-top:6px solid #c8102e;padding:24px 32px}"
            "h1{font-size:22px}td{padding:4px 12px 4px 0}</style>\n</head>\n<body>\n<div class=\"box\">\n"
            "<h1>Web Application Firewall</h1>\n"
            "<p>The page cannot be displayed. Please contact your administrator for additional information.</p>\n"
            f"<table>\n<tr><td>URL:</td><td>{url}</td></tr>\n"
            "<tr><td>Event ID:</td><td>10000017</td></tr>\n"
            f"<tr><td>Client IP:</td><td>{html.escape(self.client_address[0])}</td></tr>\n</table>\n"
            "<p><a href=\"https://globalurl.fortinet.net/\">FortiGate</a></p>\n</div>\n</body>\n</html>\n").encode()
        site, self.site = self.site, {}          # the FortiGate answers, not nginx: no Server header
        self.respond(403, body)
        self.site = site
        return True

    def do_GET(self):
        self.site = site = self.sites[self.server.server_address[0]]
        host = (self.headers.get("Host") or self.server.server_address[0]).split(":")[0].lower()
        path = urlsplit(self.path).path
        https = self.server.scheme == "https"
        if site.get("waf") and self.waf_block(host):
            return
        if not https and site.get("http") == "redirect":
            return self.respond(301, ctype="text/html", extra={"Location": f"https://{host}{self.path}"})
        for src, dest in site.get("redirects", {}).items():
            if path == src:
                return self.respond(302, ctype="text/html; charset=utf-8",
                                    extra={"Location": ("https://" if https else "http://") + host + dest.replace("{host}", host)})
        if site.get("docroot"):
            f = static_file(os.path.join(WEB_DIR, site["docroot"]), path)
            if f:
                with open(f, "rb") as fh:
                    body = fh.read()
                return self.respond(200, body, CTYPES.get(os.path.splitext(f)[1], "application/octet-stream"), site.get("headers"))
        if path in site.get("pages", {}):
            fname = site["pages"][path]
            with open(os.path.join(WEB_DIR, fname), "rb") as fh:
                body = fh.read()
            return self.respond(200, body, CTYPES.get(os.path.splitext(fname)[1], "text/html; charset=utf-8"), site.get("headers"))
        page_path = site.get("page_path", "/")
        if not site.get("docroot") and (path == page_path or (page_path == "/" and path in ("/", "/index.html"))):
            if site.get("listing"):
                body = directory_listing(site).encode()
            else:
                with open(os.path.join(WEB_DIR, site["page"]), "rb") as f:
                    body = f.read()
            return self.respond(site.get("status", 200), body, site.get("content_type", "text/html; charset=utf-8"),
                                site.get("headers"))
        body = (b"<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
                b"<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>\n")
        return self.respond(404, body)


def start_web(certdir, active=None):
    """Start every lab website: HTTPS on port 443 and/or HTTP on port 80 of its own address.
    With active (data/active.json), leave out removed hosts and apply the Chapter 14 settings."""
    sites = load_sites()
    if active:
        for ip in active.get("removed", []):
            sites.pop(ip, None)
        for ip, over in active.get("web", {}).items():
            if ip in sites:
                merged = {**sites[ip], **over}
                for key in ("headers", "pages"):    # these add to the site's own, not replace them
                    if key in over:
                        merged[key] = {**sites[ip].get(key, {}), **over[key]}
                sites[ip] = merged
    WebHandler.sites = sites
    for ip, site in sites.items():
        if site.get("https"):
            if site.get("cert") == "forti":
                crt, key = factory_cert(certdir, ip, site["factory_cert"])
            else:
                crt, key = os.path.join(certdir, f"web-{ip}.crt"), os.path.join(certdir, f"web-{ip}.key")
            for port in [443] + site.get("extra_https_ports", []):
                srv = QuickHTTPServer((ip, port), WebHandler)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(crt, key)
                ctx.num_tickets = 0
                srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
                srv.scheme = "https"
                threading.Thread(target=srv.serve_forever, daemon=True).start()
        if site.get("http"):
            srv = QuickHTTPServer((ip, 80), WebHandler)
            srv.scheme = "http"
            threading.Thread(target=srv.serve_forever, daemon=True).start()
    return len(sites)



# --------------------------------------------------------------------------- Active week (Chapter 14)
# Keys and certificates here are made from fixed seeds, so every reader's lab has the same SSH host
# keys and the same FortiGate certificates, and Nmap prints the same fingerprints as the book.
# They are lab keys only: they protect nothing.
@__import__("functools").lru_cache(maxsize=None)
def det_rsa(label, bits=2048):
    """An RSA key that is the same every time for the same label (deterministic prime search)."""
    import random
    from cryptography.hazmat.primitives.asymmetric import rsa
    rng = random.Random(hashlib.sha256(("brightwell-lab rsa " + label).encode()).digest())

    def is_prime(n):
        if n < 2:
            return False
        for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2; r += 1
        for _ in range(24):
            x = pow(rng.randrange(2, n - 2), d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def prime(nbits):
        while True:
            c = rng.getrandbits(nbits) | (3 << (nbits - 2)) | 1
            if c % 65537 != 1 and is_prime(c):
                return c

    e = 65537
    p, q = prime(bits // 2), prime(bits // 2)
    if p < q:
        p, q = q, p
    d = pow(e, -1, (p - 1) * (q - 1))
    nums = rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                 rsa.RSAPublicNumbers(e, p * q))
    return nums.private_key()


def factory_cert(certdir, ip, spec):
    """A FortiGate's factory certificate: self-made, issued by 'fortinet-subca2001', named after the
    unit's serial number. Same bytes every time, so the SHA-1 fingerprint matches the book."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    crt, key = os.path.join(certdir, f"forti-{ip}.crt"), os.path.join(certdir, f"forti-{ip}.key")
    if os.path.exists(crt) and os.path.exists(key):
        return crt, key

    def name(ou, cn):
        return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                          x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
                          x509.NameAttribute(NameOID.LOCALITY_NAME, "Sunnyvale"),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fortinet"),
                          x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
                          x509.NameAttribute(NameOID.COMMON_NAME, cn),
                          x509.NameAttribute(NameOID.EMAIL_ADDRESS, "support@fortinet.com")])
    ca_key, leaf_key = det_rsa("fortinet-subca2001"), det_rsa("forti " + spec["cn"])
    when = lambda d: datetime.strptime(d, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    serial = int.from_bytes(hashlib.sha256(spec["cn"].encode()).digest()[:8], "big")
    cert = (x509.CertificateBuilder()
            .subject_name(name("FortiGate", spec["cn"]))
            .issuer_name(name("Certificate Authority", "fortinet-subca2001"))
            .public_key(leaf_key.public_key()).serial_number(serial)
            .not_valid_before(when(spec["not_before"])).not_valid_after(when(spec["not_after"]))
            .sign(ca_key, hashes.SHA256()))
    with open(key, "wb") as f:
        f.write(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                       serialization.NoEncryption()))
    with open(crt, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return crt, key


def ssh_host_keys(ip, cachedir):
    """RSA, ECDSA and Ed25519 host keys for one lab SSH server, the same set OpenSSH makes.
    Kept in cachedir after the first start, because the RSA key takes a few seconds to make."""
    import io, paramiko
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    seed = lambda kind: hashlib.sha256(f"brightwell-lab ssh {kind} {ip}".encode()).digest()
    n256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    keys = [("rsa", paramiko.RSAKey, lambda: det_rsa("ssh " + ip, 3072)),
            ("ecdsa", paramiko.ECDSAKey,
             lambda: ec.derive_private_key(int.from_bytes(seed("ecdsa"), "big") % (n256 - 1) + 1, ec.SECP256R1())),
            ("ed25519", paramiko.Ed25519Key, lambda: ed25519.Ed25519PrivateKey.from_private_bytes(seed("ed25519")))]
    out = []
    for kind, cls, make in keys:
        path = os.path.join(cachedir, f"ssh-{ip}-{kind}.key")
        if not os.path.exists(path):
            pem = make().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                       serialization.NoEncryption())
            with open(path, "wb") as f:
                f.write(pem)
        with open(path) as f:
            out.append(cls.from_private_key(io.StringIO(f.read())))
    return out


def start_ssh(active, cachedir):
    """SSH servers on dev and git.dev. They introduce themselves as OpenSSH, show their host keys
    and say which login methods they accept, then refuse every login."""
    import logging, warnings
    warnings.filterwarnings("ignore")
    try:
        import paramiko
    except ImportError:
        print("ssh: python3-paramiko is missing, SSH servers not started", flush=True)
        return 0
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    class Server(paramiko.ServerInterface):
        def __init__(self, auth):
            self.auth = auth

        def get_allowed_auths(self, username):
            return self.auth

        def check_auth_none(self, username):
            return paramiko.AUTH_FAILED

        def check_auth_password(self, username, password):
            time.sleep(2)
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            return paramiko.AUTH_FAILED

    for ip, cfg in active.get("ssh", {}).items():
        keys = ssh_host_keys(ip, cachedir)

        class Handler(socketserver.BaseRequestHandler):
            conf, hostkeys = cfg, keys

            def handle(self):
                t = paramiko.Transport(self.request)
                t.local_version = self.conf["banner"]
                for k in self.hostkeys:
                    t.add_server_key(k)
                try:
                    t.start_server(server=Server(self.conf["auth"]))
                    deadline = time.time() + 30
                    while t.is_active() and time.time() < deadline:
                        time.sleep(0.2)
                except Exception:
                    pass
                finally:
                    t.close()

        srv = TS((ip, 22), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return len(active.get("ssh", {}))


# --------------------------------------------------------------------------- Cloud stand-ins (Chapter 12)
# Amazon S3 and STS, Azure Storage and Google Cloud's public names, on 192.0.2.90. Each answers a
# visitor with no key the way the real service does: S3 gives 404 NoSuchBucket for a name nobody owns,
# 403 AccessDenied for a private bucket and an XML listing for a public one. Buckets are in
# data/cloud.json. Fictional lab data only.
S3_NS = "http://s3.amazonaws.com/doc/2006-03-01/"


def load_cloud():
    with open(os.path.join(DATA, "cloud.json")) as f:
        return json.load(f)


def _req_id(seed):
    h = hashlib.sha256(seed.encode()).hexdigest().upper()
    return h[:16], base64.b64encode(hashlib.sha256(("id2" + seed).encode()).digest() * 2).decode()[:76]


class CloudHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    cloud = {}

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/xml", headers=None, reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response_only(code, reason)
        self.send_header("Date", self.date_time_string())
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if body or self.command == "HEAD":
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.dispatch()

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(n) if n else b""
        self.dispatch()

    def dispatch(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower().rstrip(".")
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if host.startswith("sts.") and host.endswith(".amazonaws.com"):
            return self.sts()
        m = re.match(r"^(?:(?P<b>[a-z0-9][a-z0-9.-]*)\.)?s3(?:[.-](?P<r>[a-z0-9-]+))?\.amazonaws\.com$", host)
        if m and m.group("r") != "r-w" and not (m.group("r") or "").startswith("website"):
            bucket, key = m.group("b"), u.path.lstrip("/")
            if not bucket:                      # path-style: s3.amazonaws.com/bucket/key
                bucket, _, key = key.partition("/")
            from urllib.parse import unquote
            return self.s3(bucket, unquote(key), m.group("r"), q)
        m = re.match(r"^([a-z0-9]+)\.(blob|file|queue|table)\.core\.windows\.net$", host)
        if m:
            return self.azure(m.group(1), m.group(2), u.path, q)
        if host == "storage.googleapis.com":
            name = u.path.strip("/").split("/")[0]
            return self.send(404, f"<?xml version='1.0' encoding='UTF-8'?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist.</Message><Details>No such bucket: {html.escape(name)}</Details></Error>")
        return self.send(404, b"<!DOCTYPE html><html><head><title>Error 404 (Not Found)</title></head><body><p><b>404.</b> That's an error.</p><p>The requested URL was not found on this server.</p></body></html>\n",
                         "text/html; charset=UTF-8")

    # ------------------------------------------------------------------ S3
    def s3_error(self, code, status, msg, bucket, extra="", region=None):
        rid, hid = _req_id(f"{bucket}{self.path}{code}")
        h = {"x-amz-request-id": rid, "x-amz-id-2": hid, "Server": "AmazonS3"}
        if region:
            h["x-amz-bucket-region"] = region
        body = (f'<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>{code}</Code><Message>{msg}</Message>'
                f'{extra}<RequestId>{rid}</RequestId><HostId>{hid}</HostId></Error>')
        return self.send(status, body if self.command != "HEAD" else b"", "application/xml", h)

    def s3(self, bucket, key, region, q):
        buckets = self.cloud.get("s3", {})
        b = buckets.get(bucket)
        if not bucket or b is None:
            return self.s3_error("NoSuchBucket", 404, "The specified bucket does not exist", bucket,
                                 f"<BucketName>{html.escape(bucket or '')}</BucketName>")
        breg = b["region"]
        if region and region not in (breg, "external-1") and not (region == "us-east-1" and breg == "us-east-1"):
            return self.s3_error("PermanentRedirect", 301,
                                 "The bucket you are attempting to access must be addressed using the specified endpoint. Please send all future requests to this endpoint.",
                                 bucket, f"<Endpoint>{bucket}.s3.{breg}.amazonaws.com</Endpoint><Bucket>{bucket}</Bucket>", breg)
        rid, hid = _req_id(f"{bucket}{self.path}")
        base = {"x-amz-id-2": hid, "x-amz-request-id": rid, "x-amz-bucket-region": breg, "Server": "AmazonS3"}
        if self.command == "POST":
            return self.s3_error("AccessDenied", 403, "Access Denied", bucket, region=breg)
        if not key:
            if any(k in q for k in ("acl", "policy", "location", "versioning", "website", "cors", "tagging", "uploads", "versions")):
                return self.s3_error("AccessDenied", 403, "Access Denied", bucket, region=breg)
            if not b.get("list"):
                return self.s3_error("AccessDenied", 403, "Access Denied", bucket, region=breg)
            if self.command == "HEAD":
                return self.send(200, b"", "application/xml", base)
            return self.send(200, self.s3_listing(bucket, b, q), "application/xml", dict(base, **{"x-amz-bucket-region": breg}))
        obj = next((o for o in b["objects"] if o[0] == key), None)
        if not b.get("read") or (obj is None and not b.get("list")):
            return self.s3_error("AccessDenied", 403, "Access Denied", bucket)
        if obj is None:
            return self.s3_error("NoSuchKey", 404, "The specified key does not exist.", bucket,
                                 f"<Key>{html.escape(key)}</Key>")
        body = self.s3_body(obj)
        h = {"x-amz-id-2": hid, "x-amz-request-id": rid, "Last-Modified": self.http_date(obj[2]),
             "ETag": '"%s"' % hashlib.md5(body).hexdigest(), "x-amz-server-side-encryption": "AES256",
             "Accept-Ranges": "bytes", "Server": "AmazonS3"}
        ct = CTYPES.get(os.path.splitext(key)[1], "application/octet-stream")
        if key.endswith(".txt"):
            ct = "text/plain"
        return self.send(200, body, ct, h)

    @staticmethod
    def s3_body(obj):
        if len(obj) > 3:
            return obj[3].encode()
        return hashlib.sha256(obj[0].encode()).digest() * (obj[1] // 32) + b"\0" * (obj[1] % 32)

    @staticmethod
    def http_date(iso):
        d = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S.000Z")
        return d.strftime("%a, %d %b %Y %H:%M:%S GMT")

    def s3_listing(self, name, b, q):
        from urllib.parse import quote
        v2 = q.get("list-type", [""])[0] == "2"
        prefix = q.get("prefix", [""])[0]
        delim = q.get("delimiter", [""])[0]
        enc = q.get("encoding-type", [""])[0] == "url"
        e = (lambda s, safe="/": quote(s, safe=safe)) if enc else (lambda s, safe="/": html.escape(s))
        contents, prefixes = [], []
        for o in sorted(b["objects"]):
            k = o[0]
            if not k.startswith(prefix):
                continue
            rest = k[len(prefix):]
            if delim and delim in rest:
                p = prefix + rest.split(delim)[0] + delim
                if p not in prefixes:
                    prefixes.append(p)
                continue
            size = len(o[3].encode()) if len(o) > 3 else o[1]
            etag = hashlib.md5(self.s3_body(o)).hexdigest()
            contents.append(f"<Contents><Key>{e(k)}</Key><LastModified>{o[2]}</LastModified><ETag>&quot;{etag}&quot;</ETag>"
                            f"<ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm><ChecksumType>FULL_OBJECT</ChecksumType>"
                            f"<Size>{size}</Size><StorageClass>STANDARD</StorageClass></Contents>")
        x = f'<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="{S3_NS}"><Name>{name}</Name><Prefix>{e(prefix)}</Prefix>'
        if v2:
            x += f"<KeyCount>{len(contents) + len(prefixes)}</KeyCount>"
        else:
            x += "<Marker></Marker>"
        x += "<MaxKeys>1000</MaxKeys>"
        if delim:
            x += f"<Delimiter>{e(delim, '')}</Delimiter>"
        if enc:
            x += "<EncodingType>url</EncodingType>"
        x += "<IsTruncated>false</IsTruncated>" + "".join(contents)
        x += "".join(f"<CommonPrefixes><Prefix>{e(p)}</Prefix></CommonPrefixes>" for p in prefixes)
        return x + "</ListBucketResult>"

    # ------------------------------------------------------------------ STS
    def sts(self):
        """Every access key in the lab is fictional, and Brightwell disabled the leaked one in Chapter 11,
        so GetCallerIdentity always answers as AWS does for a key that is not active."""
        rid = "%s-%s-%s-%s-%s" % tuple(hashlib.md5(self.headers.get("Authorization", "none").encode()).hexdigest()[i:j]
                                      for i, j in ((0, 8), (8, 12), (12, 16), (16, 20), (20, 32)))
        if not self.headers.get("Authorization"):
            code, msg = "MissingAuthenticationToken", "Request is missing Authentication Token"
        else:
            code, msg = "InvalidClientTokenId", "The security token included in the request is invalid."
        ct = self.headers.get("Content-Type", "")
        if "json" in ct:
            return self.send(403, json.dumps({"__type": f"com.amazon.coral.service#{code}", "message": msg}),
                             "application/x-amz-json-1.0", {"x-amzn-RequestId": rid, "x-amzn-query-error": f"{code};Sender"})
        body = (f'<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">\n  <Error>\n    <Type>Sender</Type>\n'
                f'    <Code>{code}</Code>\n    <Message>{msg}</Message>\n  </Error>\n  <RequestId>{rid}</RequestId>\n</ErrorResponse>\n')
        return self.send(403, body, "text/xml", {"x-amzn-RequestId": rid})

    # ------------------------------------------------------------------ Azure Storage
    def azure(self, account, service, path, q):
        acct = self.cloud.get("azure_storage", {}).get(account)
        if acct is None:   # DNS does not resolve unknown accounts, so this is only reached by address
            return self.send(400, b"", reason="The requested URI does not represent any resource on the server.")
        https = self.server.scheme == "https"
        if acct.get("https_only") and not https:
            return self.send(400, b"", reason="The account being accessed does not support http.")
        parts = [p for p in path.split("/") if p]
        if not parts or service != "blob":
            return self.send(400, b"", reason="Value for one of the query parameters specified in the request URI is invalid.")
        cont = acct.get("containers", {}).get(parts[0])
        if cont is None or not cont.get("public"):
            return self.send(404, b"", reason="The specified resource does not exist.")
        blobs = "".join(f"<Blob><Name>{html.escape(n)}</Name></Blob>" for n in cont.get("blobs", []))
        return self.send(200, f'<?xml version="1.0" encoding="utf-8"?><EnumerationResults ContainerName="https://{account}.blob.core.windows.net/{parts[0]}"><Blobs>{blobs}</Blobs><NextMarker /></EnumerationResults>')


def start_cloud(ip, cert, key):
    CloudHandler.cloud = load_cloud()
    for port, scheme in ((80, "http"), (443, "https")):
        srv = QuickHTTPServer((ip, port), CloudHandler)
        if scheme == "https":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        srv.scheme = scheme
        threading.Thread(target=srv.serve_forever, daemon=True).start()



# --------------------------------------------------------------------------- SMTP: Microsoft 365 stand-in (Chapter 13)
MAIL_HOST = "LO2GBR01FT010.mail.protection.outlook.com"
MAIL_ID = "LO2GBR01FT010.eop-gbr01.prod.protection.outlook.com"


def load_mailboxes():
    with open(os.path.join(DATA, "mail.json")) as f:
        m = json.load(f)
    return {d: set(a.lower() for a in v) for d, v in m["mailboxes"].items()}


def mail_now():
    """Mail server clock. LAB_MAIL_NOW sets the time at start; after that it runs normally."""
    fixed = os.environ.get("LAB_MAIL_NOW")
    t = datetime.now(timezone.utc)
    if fixed:
        start = datetime.strptime(fixed, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        t = start + (t - MAIL_STARTED)
    return t


MAIL_STARTED = datetime.now(timezone.utc)


class SmtpHandler(socketserver.StreamRequestHandler):
    """Answers like Exchange Online Protection. Directory-Based Edge Blocking rejects unknown
    recipients at RCPT TO with 550 5.4.1. Messages are accepted and then thrown away."""
    mailboxes = {}
    tls = None
    timeout = 120

    def send(self, line):
        self.wfile.write((line + "\r\n").encode())
        self.wfile.flush()

    def ref(self):
        return "08DD" + os.urandom(6).hex().upper()

    def handle(self):
        t = mail_now()
        self.send(f"220 {MAIL_HOST} Microsoft ESMTP MAIL Service ready at {t.strftime('%a, %d %b %Y %H:%M:%S +0000')} [{self.ref()}]")
        mail_from, rcpts, in_tls, helo = None, [], False, False
        while True:
            try:
                raw = self.rfile.readline(4096)
            except (OSError, ssl.SSLError):
                return
            if not raw:
                return
            line = raw.decode(errors="replace").rstrip("\r\n")
            verb = line.split(" ", 1)[0].upper()
            arg = line[len(verb):].strip()
            if verb in ("EHLO", "HELO"):
                if not arg:
                    self.send("501 5.5.4 Invalid domain name"); continue
                helo, mail_from, rcpts = True, None, []
                peer = self.client_address[0]
                if verb == "HELO":
                    self.send(f"250 {MAIL_HOST} Hello [{peer}]"); continue
                caps = ["SIZE 157286400", "PIPELINING", "DSN", "ENHANCEDSTATUSCODES"]
                if self.tls and not in_tls:
                    caps.append("STARTTLS")
                caps += ["8BITMIME", "BINARYMIME", "CHUNKING", "SMTPUTF8"]
                self.send(f"250-{MAIL_HOST} Hello [{peer}]")
                for i, c in enumerate(caps):
                    self.send(("250 " if i == len(caps) - 1 else "250-") + c)
            elif verb == "STARTTLS":
                if not self.tls or in_tls:
                    self.send("500 5.3.3 Unrecognized command 'STARTTLS'"); continue
                self.send("220 2.0.0 SMTP server ready")
                try:
                    conn = self.tls.wrap_socket(self.connection, server_side=True)
                except (OSError, ssl.SSLError):
                    return
                self.connection = conn
                self.rfile = conn.makefile("rb")
                self.wfile = conn.makefile("wb")
                in_tls, helo, mail_from, rcpts = True, False, None, []
            elif verb == "MAIL":
                if not helo:
                    self.send("503 5.5.2 Send hello first"); continue
                if mail_from is not None:
                    self.send("503 5.5.2 Sender already specified"); continue
                m = re.match(r"(?i)FROM:\s*<([^>]*)>", arg)
                if not m:
                    self.send("501 5.5.4 Invalid arguments"); continue
                mail_from, rcpts = m.group(1), []
                self.send("250 2.1.0 Sender OK")
            elif verb == "RCPT":
                if mail_from is None:
                    self.send("503 5.5.1 Need mail command"); continue
                m = re.match(r"(?i)TO:\s*<([^>]+)>", arg)
                if not m or "@" not in m.group(1):
                    self.send("501 5.1.3 Invalid address"); continue
                addr = m.group(1).lower()
                local, domain = addr.rsplit("@", 1)
                if domain not in self.mailboxes:
                    self.send(f"550 5.7.64 TenantAttribution; Relay Access Denied [{MAIL_ID} {mail_now().strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]}Z {self.ref()}]")
                elif addr in self.mailboxes[domain]:
                    rcpts.append(addr)
                    self.send("250 2.1.5 Recipient OK")
                else:
                    self.send("550 5.4.1 Recipient address rejected: Access denied. For more information see "
                              f"https://aka.ms/EXOSmtpErrors [{MAIL_ID} {mail_now().strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]}Z {self.ref()}]")
            elif verb == "DATA":
                if not rcpts:
                    self.send("503 5.5.1 Need rcpt command"); continue
                self.send("354 Start mail input; end with <CRLF>.<CRLF>")
                while True:              # read the message and throw it away
                    l = self.rfile.readline(65536)
                    if not l or l.rstrip(b"\r\n") == b".":
                        break
                self.send(f"250 2.6.0 <{self.ref().lower()}@{MAIL_HOST.lower()}> [InternalId={int(time.time() * 1000) % 10**13}, "
                          f"Hostname={MAIL_HOST}] Queued mail for delivery")
                mail_from, rcpts = None, []
            elif verb == "RSET":
                mail_from, rcpts = None, []
                self.send("250 2.0.0 Resetting")
            elif verb == "NOOP":
                self.send("250 2.0.0 OK")
            elif verb == "VRFY":
                self.send("252 2.1.5 Cannot VRFY user")
            elif verb == "QUIT":
                self.send("221 2.0.0 Service closing transmission channel")
                return
            else:
                self.send(f"500 5.3.3 Unrecognized command '{verb}'")


def start_mail(ip, cert, key):
    SmtpHandler.mailboxes = load_mailboxes()
    if cert and os.path.exists(cert):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        SmtpHandler.tls = ctx
    srv = TS((ip, 25), SmtpHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


# --------------------------------------------------------------------------- main
class QuickHTTPServer(ThreadingHTTPServer):
    """HTTPServer.server_bind does a reverse DNS lookup of its own address, which can hang
    while the lab resolver is being set up. Skip it. The listen queue is as long as a real web
    server's: Python's default of 5 drops connections when Nmap probes many ports at once."""
    request_queue_size = 128
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = host, port

    def finish_request(self, request, client_address):
        """Do the TLS handshake in the request's own thread, not in the accept loop. Otherwise one
        client that connects but never starts TLS (Nmap's version scan does this on purpose) holds up
        every other connection to the same port."""
        if isinstance(request, ssl.SSLSocket):
            try:
                request.settimeout(20)
                request.do_handshake()
            except (OSError, ssl.SSLError):
                return
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        pass


class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    request_queue_size = 128
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dns", nargs="+", required=True)
    ap.add_argument("--nominet", required=True)
    ap.add_argument("--ripe", required=True)
    ap.add_argument("--https", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--upstream", default="")
    ap.add_argument("--webcerts", default="")
    ap.add_argument("--cloud", default="")
    ap.add_argument("--cloudcert", default="")
    ap.add_argument("--cloudkey", default="")
    ap.add_argument("--mail", default="")
    ap.add_argument("--mailcert", default="")
    ap.add_argument("--mailkey", default="")
    ap.add_argument("--active", action="store_true", help="Chapter 14 onwards: Brightwell on 25 January 2027")
    a = ap.parse_args()
    active = None
    if a.active:
        with open(os.path.join(DATA, "active.json")) as f:
            active = json.load(f)

    resolver = LabResolver(os.path.join(DATA, "zone.json"), a.upstream)
    from dnslib.server import DNSLogger
    quiet = DNSLogger(log="-request,-reply,-truncated,-error,-recv,-send,-data", prefix=False)
    for addr in a.dns:
        DNSServer(resolver, address=addr, port=53, tcp=False, logger=quiet).start_thread()
        DNSServer(resolver, address=addr, port=53, tcp=True, logger=quiet).start_thread()

    for addr, handler in ((a.nominet, NominetHandler), (a.ripe, RipeHandler)):
        srv = TS((addr, 43), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    httpd = QuickHTTPServer((a.https, 443), RdapHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    if a.webcerts:
        print(f"web servers: {start_web(a.webcerts, active)}", flush=True)
    if active:
        print(f"ssh servers: {start_ssh(active, a.webcerts)}", flush=True)
        print("phase: active", flush=True)

    if a.cloud:
        start_cloud(a.cloud, a.cloudcert, a.cloudkey)
        print(f"cloud stand-ins: {a.cloud}", flush=True)

    if a.mail:
        start_mail(a.mail, a.mailcert, a.mailkey)
        print(f"mail stand-in: {a.mail}", flush=True)

    print("labnet ready", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
