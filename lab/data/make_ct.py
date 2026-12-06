#!/usr/bin/env python3
"""Generates ct.json, the lab's fictional Certificate Transparency log entries for Brightwell.

Run once by the authors; the output is committed. Every certificate here is invented for the
lab. Issuer names are real certificate authorities so readers learn to recognise them, but none
of these certificates was ever issued.
"""
import json, random
from datetime import datetime, timedelta

random.seed(20270112)
D = "brightwell-logistics.co.uk"

LE = {
    "X3": "C=US, O=Let's Encrypt, CN=Let's Encrypt Authority X3",
    # Since June 2026 Let's Encrypt issues from its "Generation Y" intermediates (YR1, YR2, ...)
    "YR1": "C=US, O=Let's Encrypt, CN=YR1",
    "YR2": "C=US, O=Let's Encrypt, CN=YR2",
}
GODADDY = ("C=US, ST=Arizona, L=Scottsdale, O=\"GoDaddy.com, Inc.\", OU=http://certs.godaddy.com/repository/, "
           "CN=Go Daddy Secure Certificate Authority - G2")
SECTIGO_DV = ("C=GB, ST=Greater Manchester, L=Salford, O=Sectigo Limited, "
              "CN=Sectigo RSA Domain Validation Secure Server CA")
DIGICERT = "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1"
CA_IDS = {LE["X3"]: 16418, LE["YR1"]: 415093, LE["YR2"]: 415097, GODADDY: 1191, SECTIGO_DV: 1397, DIGICERT: 180753}

def n(*labels):
    return [f"{l}.{D}" if l else D for l in labels]

# (common name, SANs, issuer, not_before, days valid, logged as leaf too?)
CERTS = [
    ("webmail", n("webmail", "mail", "autodiscover"), GODADDY, "2019-03-14 09:21:07", 731, True),
    ("test-portal", n("test-portal"), LE["X3"], "2020-08-18 14:02:51", 90, True),
    ("", n("", "www"), SECTIGO_DV, "2025-03-04 00:00:00", 396, True),
    ("vpn", n("vpn", "wkf-vpn"), DIGICERT, "2026-02-10 00:00:00", 395, False),
    ("", n("", "www"), SECTIGO_DV, "2026-03-05 00:00:00", 396, True),
    ("jira", n("jira"), LE["YR1"], "2026-08-28 06:14:33", 90, False),
    ("staging", n("staging"), LE["YR2"], "2026-10-05 15:47:10", 90, True),
    ("jenkins", n("jenkins"), LE["YR1"], "2026-10-12 21:03:58", 90, False),
    ("jira", n("jira"), LE["YR2"], "2026-10-27 06:15:02", 90, False),
    ("dev", n("dev") + ["*.dev." + D], LE["YR1"], "2026-11-20 10:31:44", 90, True),
    ("portal", n("portal", "api"), LE["YR2"], "2026-11-30 08:02:19", 90, False),
    ("staging", n("staging"), LE["YR1"], "2026-12-04 15:47:31", 90, True),
    ("jenkins", n("jenkins"), LE["YR2"], "2026-12-11 21:04:12", 90, False),
]

rows, next_id = [], 1347000000
for cn, sans, issuer, nb, days, leaf in CERTS:
    nbt = datetime.strptime(nb, "%Y-%m-%d %H:%M:%S")
    na = nbt + timedelta(days=days) - timedelta(seconds=1)
    is_le = "Let's Encrypt" in issuer
    serial_len = 18 if is_le else 16
    serial = "".join(random.choice("0123456789abcdef") for _ in range(serial_len * 2))
    if is_le:
        serial = "0" + serial[1:]
    common = sans[0] if cn == "" else f"{cn}.{D}"
    logged = nbt + timedelta(minutes=random.randint(58, 63), seconds=random.randint(0, 59))
    # crt.sh ids grow with time: roughly 4 million a day by 2026, fewer in earlier years
    base = datetime(2019, 1, 1)
    next_id = 1_400_000_000 + int((logged - base).total_seconds() * 45) + random.randint(0, 9999)
    entry = {
        "issuer_ca_id": CA_IDS[issuer], "issuer_name": issuer, "common_name": common,
        "name_value": "\n".join(sorted(sans)), "id": next_id,
        "entry_timestamp": logged.strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0, 999):03d}",
        "not_before": nbt.strftime("%Y-%m-%dT%H:%M:%S"), "not_after": na.strftime("%Y-%m-%dT%H:%M:%S"),
        "serial_number": serial,
    }
    rows.append(dict(entry, precert=True))
    if leaf:
        later = logged + timedelta(minutes=random.randint(2, 40), seconds=random.randint(0, 59))
        rows.append(dict(entry, id=next_id + random.randint(200000, 900000),
                         entry_timestamp=later.strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0, 999):03d}",
                         precert=False))

rows.sort(key=lambda r: r["id"], reverse=True)
with open("ct.json", "w") as f:
    json.dump({"_comment": "Fictional Certificate Transparency entries for the Brightwell Lab. None of these certificates exists.",
               "entries": rows}, f, indent=1)
print(len(rows), "entries")
