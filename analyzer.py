#!/usr/bin/env python3
"""Email Risk Analyzer: flags emails that look like phishing and explains why.

Rule-based (no machine learning). Each rule adds points and a reason.
Score >= 6 -> High, 3-5 -> Medium, 0-2 -> Low.
"""

import csv
import re
import sys
from urllib.parse import urlparse

URGENT_PHRASES = [
    "immediately", "urgent", "account suspended", "suspended", "final notice",
    "within 24 hours", "act now", "verify your account", "expires today",
    "limited time", "or it will be closed",
]
CREDENTIAL_WORDS = [
    "password", "otp", "one-time", "pin", "cvv", "card number",
    "bank details", "account number", "ssn", "log in", "login",
]
RISKY_EXTENSIONS = (".exe", ".zip", ".scr", ".js", ".html", ".htm", ".docm", ".xlsm", ".iso")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy"}
KNOWN_BRANDS = {
    "paypal": "paypal.com", "amazon": "amazon.com", "microsoft": "microsoft.com",
    "google": "google.com", "apple": "apple.com", "netflix": "netflix.com",
}
GENERIC_GREETINGS = ("dear customer", "dear user", "dear client", "dear account holder")

URL_RE = re.compile(r"https?://[^\s<>\"')]+|www\.[^\s<>\"')]+", re.IGNORECASE)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
LEET = str.maketrans({"1": "l", "0": "o", "3": "e", "5": "s", "4": "a"})


def extract_links(text):
    return [u.rstrip(".,;") for u in URL_RE.findall(text)]


def host_of(url):
    if not url.lower().startswith("http"):
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def registered_domain(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def lookalike_brand(host):
    """Return the brand a domain imitates, or None. Real brand domains are fine."""
    domain = registered_domain(host)
    if domain in KNOWN_BRANDS.values():
        return None
    normalized = host.translate(LEET)
    for brand in KNOWN_BRANDS:
        if brand in normalized:
            return brand
    return None


def analyze(email):
    """Return (score, label, reasons) for one email dict."""
    score, reasons = 0, []
    text = f"{email['subject']} {email['body']}".lower()

    # 1. Urgent wording
    found = [p for p in URGENT_PHRASES if p in text]
    if found:
        points = 3 if len(found) >= 2 else 2
        score += points
        reasons.append(f"Urgent wording: {', '.join(found[:3])} (+{points})")

    # 2. Requests for credentials / payment details
    asked = [w for w in CREDENTIAL_WORDS if re.search(r"\b" + re.escape(w) + r"\b", text)]
    if asked:
        score += 3
        reasons.append(f"Mentions sensitive info: {', '.join(asked[:3])} (+3)")

    # 3. Attachments
    for name in filter(None, email["attachments"].split(";")):
        name = name.strip().lower()
        if name.endswith(RISKY_EXTENSIONS):
            score += 3
            reasons.append(f"Risky attachment type: {name} (+3)")
        else:
            score += 1
            reasons.append(f"Has attachment: {name} (+1)")

    # 4. Links
    seen = set()
    for url in extract_links(email["body"]):
        host = host_of(url)
        if url.lower().startswith("http://"):
            if "insecure" not in seen:
                seen.add("insecure")
                score += 1
                reasons.append(f"Link uses http, not https: {url} (+1)")
        if IP_RE.match(host):
            score += 4
            reasons.append(f"Link goes to a raw IP address: {host} (+4)")
        elif host in SHORTENERS:
            score += 3
            reasons.append(f"Shortened link hides the destination: {host} (+3)")
        else:
            brand = lookalike_brand(host)
            if brand and ("brand", host) not in seen:
                seen.add(("brand", host))
                score += 4
                reasons.append(f"Link domain imitates {brand}: {host} (+4)")

    # 5. Sender domain imitating a brand
    sender_host = email["sender"].split("@")[-1].lower()
    brand = lookalike_brand(sender_host)
    if brand:
        score += 4
        reasons.append(f"Sender domain imitates {brand}: {sender_host} (+4)")

    # 6. Generic greeting
    if any(g in text for g in GENERIC_GREETINGS):
        score += 1
        reasons.append("Generic greeting instead of your name (+1)")

    label = "High" if score >= 6 else "Medium" if score >= 3 else "Low"
    # Safety rule: never call something High on a single reason alone.
    if label == "High" and len(reasons) < 2:
        label = "Medium"
    return score, label, reasons


def main(path="emails.csv"):
    with open(path, newline="", encoding="utf-8") as f:
        emails = list(csv.DictReader(f))

    rows = []
    for email in emails:
        score, label, reasons = analyze(email)
        rows.append((email, score, label, reasons))
        print(f"{email['id']}  {label:<6} score={score:<2} (expected {email['expected']})")
        print(f"    Subject: {email['subject']}")
        for r in reasons or ["No warning signs found"]:
            print(f"    - {r}")
        print()

    matches = sum(1 for e, _, l, _ in rows if e["expected"] == l)
    print(f"Matched expected label on {matches} of {len(rows)} emails.")

    with open("results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "expected", "label", "score", "reasons"])
        for e, s, l, rs in rows:
            w.writerow([e["id"], e["expected"], l, s, " | ".join(rs)])


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "emails.csv")
