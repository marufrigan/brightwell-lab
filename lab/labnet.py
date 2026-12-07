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

Everything here is fictional lab data. Nothing describes a real network.
"""
import argparse, html, ipaddress, json, os, re, socketserver, ssl, sys, threading, time
from urllib.parse import parse_qs, urlsplit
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
        self.send_response_only(code)
        self.send_header("Date", self.date_time_string())
        if site.get("server"):
            self.send_header("Server", site["server"])
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if body or code != 304:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.site = site = self.sites[self.server.server_address[0]]
        host = (self.headers.get("Host") or self.server.server_address[0]).split(":")[0].lower()
        path = urlsplit(self.path).path
        https = self.server.scheme == "https"
        if not https and site.get("http") == "redirect":
            return self.respond(301, ctype="text/html", extra={"Location": f"https://{host}{self.path}"})
        for src, dest in site.get("redirects", {}).items():
            if path == src:
                return self.respond(302, ctype="text/html; charset=utf-8",
                                    extra={"Location": ("https://" if https else "http://") + host + dest.replace("{host}", host)})
        page_path = site.get("page_path", "/")
        if path == page_path or (page_path == "/" and path in ("/", "/index.html")):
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


def start_web(certdir):
    """Start every lab website: HTTPS on port 443 and/or HTTP on port 80 of its own address."""
    WebHandler.sites = sites = load_sites()
    for ip, site in sites.items():
        if site.get("https"):
            srv = QuickHTTPServer((ip, 443), WebHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(os.path.join(certdir, f"web-{ip}.crt"), os.path.join(certdir, f"web-{ip}.key"))
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            srv.scheme = "https"
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        if site.get("http"):
            srv = QuickHTTPServer((ip, 80), WebHandler)
            srv.scheme = "http"
            threading.Thread(target=srv.serve_forever, daemon=True).start()
    return len(sites)


# --------------------------------------------------------------------------- main
class QuickHTTPServer(ThreadingHTTPServer):
    """HTTPServer.server_bind does a reverse DNS lookup of its own address, which can hang
    while the lab resolver is being set up. Skip it."""
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = host, port


class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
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
    a = ap.parse_args()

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
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    if a.webcerts:
        print(f"web servers: {start_web(a.webcerts)}", flush=True)

    print("labnet ready", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
