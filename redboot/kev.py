"""CISA Known Exploited Vulnerabilities data source."""

from dataclasses import dataclass
from datetime import date

from .inspect import CVE

FEEDS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)


@dataclass(frozen=True)
class Entry:
    code: str
    vendor: str
    product: str
    added: str
    action: str
    ransomware: bool


def parse(data):
    rows = data["vulnerabilities"]
    if not rows or data["count"] != len(rows):
        raise ValueError("incomplete feed")
    entries = {}
    for item in rows:
        code = item["cveID"]
        if code in entries or not CVE.fullmatch(code):
            raise ValueError("invalid CVE")
        entries[code] = Entry(
            code,
            item["vendorProject"][:80],
            item["product"][:110],
            date.fromisoformat(item["dateAdded"]).isoformat(),
            " ".join(item["requiredAction"].split())[:400],
            item.get("knownRansomwareCampaignUse") == "Known",
        )
    return dict(sorted(entries.items(), key=lambda pair: pair[1].added, reverse=True))
