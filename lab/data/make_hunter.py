#!/usr/bin/env python3
"""Builds hunter.json: what the lab's Hunter.io stand-in (api.hunter.io) knows about Brightwell.
Chapter 9. Every person and address here is fictional."""
import json, os

D = "brightwell-logistics.co.uk"
W = f"https://www.{D}"

def src(domain, uri, extracted, last_seen, still):
    return {"domain": domain, "uri": uri, "extracted_on": extracted, "last_seen_on": last_seen, "still_on_page": still}

def person(first, last, local, position, dept, seniority, conf, sources, vdate, vstatus):
    return {"value": f"{local}@{D}", "type": "personal", "provenance": "found", "confidence": conf, "sources": sources,
            "first_name": first, "last_name": last, "position": position, "position_raw": position,
            "seniority": seniority, "department": dept, "decision_maker": seniority == "executive",
            "linkedin": None, "twitter": None, "phone_number": None,
            "verification": {"date": vdate, "status": vstatus}}

def generic(local, dept, conf, sources, vdate, vstatus):
    return {"value": f"{local}@{D}", "type": "generic", "provenance": "found", "confidence": conf, "sources": sources,
            "first_name": None, "last_name": None, "position": None, "position_raw": None,
            "seniority": None, "department": dept, "decision_maker": False,
            "linkedin": None, "twitter": None, "phone_number": None,
            "verification": {"date": vdate, "status": vstatus}}

TEAM = src(f"www.{D}", f"{W}/team.html", "2025-03-14", "2027-01-10", True)
emails = [
    person("Helen", "Marsh", "helen.marsh", "Chief Executive", "executive", "executive", 99,
           [TEAM, src("www.yorkshire-haulage-directory.example", "https://www.yorkshire-haulage-directory.example/companies/brightwell-logistics",
                      "2018-04-11", "2024-08-30", True)], "2027-01-06", "valid"),
    person("Priya", "Shah", "priya.shah", "Finance Director", "finance", "executive", 97, [TEAM], "2027-01-06", "valid"),
    person("Gareth", "Cole", "gareth.cole", "IT Manager", "it", "senior", 97, [TEAM], "2027-01-06", "valid"),
    person("James", "Hartley", "james.hartley", "IT Support Engineer", "it", "junior", 94,
           [src(f"www.{D}", f"{W}/news/2019/new-wakefield-warehouse.html", "2019-07-02", "2021-02-11", False),
            src("events.northern-logistics-expo.example", "https://events.northern-logistics-expo.example/2022/exhibitors",
                "2022-05-19", "2026-12-28", True)], "2026-11-23", "valid"),
    person("Tom", "Riley", "tom.riley", "Software Developer", "it", "junior", 96, [TEAM], "2027-01-06", "valid"),
    person("Rakesh", "Patel", "r.patel", "Accounts Assistant", "finance", "junior", 61,
           [src("www.yorkshire-haulage-directory.example", "https://www.yorkshire-haulage-directory.example/companies/brightwell-logistics",
                "2018-04-11", "2024-08-30", True)], "2025-06-02", "invalid"),
    generic("info", "support", 98, [src(f"www.{D}", f"{W}/contact.html", "2025-03-14", "2027-01-10", True)], "2027-01-06", "valid"),
    generic("careers", "hr", 95, [src(f"www.{D}", f"{W}/careers.html", "2025-03-14", "2027-01-10", True)], "2027-01-06", "valid"),
    generic("accounts", "finance", 90,
            [src("www.yorkshire-haulage-directory.example", "https://www.yorkshire-haulage-directory.example/companies/brightwell-logistics",
                 "2018-04-11", "2024-08-30", True)], "2027-01-06", "valid"),
    generic("it", "it", 88, [src("apps.db.ripe.net", "https://apps.db.ripe.net/db-web-ui/lookup?source=ripe&key=BWL1-RIPE&type=role",
                                 "2023-02-07", "2026-12-19", True)], "2026-12-19", "accept_all"),
]
out = {"_comment": "Fictional Hunter.io data for the Brightwell Lab (Chapter 9). Built by make_hunter.py.",
       "domains": {D: {"organization": "Brightwell Logistics", "pattern": "{first}.{last}", "accept_all": False,
                       "disposable": False, "webmail": False, "linked_domains": [], "country": "GB", "state": None,
                       "city": "Leeds", "emails": emails}},
       "account": {"first_name": "Lab", "last_name": "Reader", "email": "reader@lab.example", "plan_name": "Free",
                   "plan_level": 0, "reset_date": "2027-02-01", "team_id": 0,
                   "requests": {"credits": {"used": 0, "available": 50},
                                "searches": {"used": 0, "available": 25},
                                "verifications": {"used": 0, "available": 50}}}}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hunter.json"), "w") as f:
    json.dump(out, f, indent=1)
    f.write("\n")
print(len(emails), "addresses")
