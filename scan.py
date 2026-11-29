#!/usr/bin/env python3
"""
Cookie Scanner: finds third-party / tracking cookies before and after consent.

Setup:
    pip install selenium tldextract
    Put Disconnect's services.json at data/services.json (or pass --services), then:

    Single site:
        python scan.py https://example.com --max-pages 10 --consent accept

    Batch from CSV (needs a "Domain" column; other columns are kept in the summary):
        python scan.py data/test_domains.csv --limit 10 --max-pages 5

Uses Chrome + the DevTools Protocol, because driver.get_cookies() only returns
cookies for the current domain and would miss third-party cookies.
"""
import argparse
import csv
import json
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlparse

import tldextract
from selenium import webdriver
from selenium.common.exceptions import WebDriverException
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By

SERVICES_FILE = Path("data/services.json")     # Disconnect list, in your local directory
ENTITIES_FILE = Path("data/entities.json")     # Disconnect company -> owned domains map
CUSTOM_FILE = Path("data/entities.csv")  # optional extras: domain,category,company
# Disconnect also has a "Content" category (CDNs, video embeds); skipped by default.
CATEGORIES = {"Advertising", "Analytics", "Social", "Fingerprinting", "Cryptomining"}

SKIP_EXT = (".pdf", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".zip", ".mp4", ".mp3", ".css", ".js")

REPORT_DIR = Path("cookie_reports")  # reports are written to a folder

# Known consent-banner button IDs (OneTrust, Cookiebot, etc.)
CONSENT_SELECTORS = {
    "accept": [
        "#onetrust-accept-btn-handler",
        "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",
        "#truste-consent-button",
        ".cc-allow", ".cc-dismiss",
    ],
    "reject": [
        "#onetrust-reject-all-handler",
        "#CybotCookiebotDialogBodyButtonDecline",
        ".cc-deny",
    ],
}
# Fallback: match visible button/link text
CONSENT_TEXT = {
    "accept": ["accept all", "accept cookies", "accept", "i agree", "agree", "allow all", "got it"],
    "reject": ["reject all", "decline all", "decline", "deny", "only necessary", "necessary only", "reject"],
}

# Security-flag columns (paper-style), one set per phase. All are counts of cookies.
SECURITY_METRICS = [
    "secure", "httponly",
    "samesite_none", "samesite_lax", "samesite_strict", "samesite_unset",
    "session", "persistent",
    "max_lifetime_days", "avg_lifetime_days",   # persistent cookies only
]
SECURITY_FIELDS = [f"{m}_{phase}" for phase in ("before", "after") for m in SECURITY_METRICS]

SUMMARY_FIELDS = [
    "domain",
    "cookies_before_consent", "banned_before_consent",
    "cookies_after_consent", "banned_after_consent",
    "change_cookies",   # after - before, all cookies
    "change_banned",    # after - before, blocklisted cookies only
    "third_party_before", "third_party_after",
    *SECURITY_FIELDS,
    "consent_clicked", "phase2_skipped", "status", "error", "rank", "monthly_visits", "report",
]


# ---------------------------------------------------------------- domains
def registrable(host: str) -> str:
    """example.co.uk for www.example.co.uk (uses the public suffix list)."""
    ext = tldextract.extract((host or "").lstrip("."))
    return getattr(ext, "top_domain_under_public_suffix", None) or ext.registered_domain or host


def report_path(url_host: str, out_dir: Path = REPORT_DIR) -> Path:
    # cookie_reports/<name>_<YYYY-MM-DD>_report.json (youtube_2026-11-13_report.json)
    name = tldextract.extract(url_host).domain or url_host   # www.youtube.com -> youtube
    today = datetime.now().strftime("%Y-%m-%d")
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / f"{name}_{today}_report.json"


def load_blocklist(services_path: Path = SERVICES_FILE) -> dict:
    """Parse Disconnect's services.json into {domain: {category, company}}."""
    if not services_path.exists():
        raise SystemExit(f"Could not find {services_path.resolve()}. "
                         "Put Disconnect's services.json there or pass --services PATH.")
    data = json.loads(services_path.read_text(encoding="utf-8"))
    out = {}
    for category, entries in data["categories"].items():
        if category not in CATEGORIES:
            continue
        for entry in entries:
            for company, sites in entry.items():
                for _homepage, domains in sites.items():
                    if not isinstance(domains, list):
                        continue
                    for d in domains:
                        out[d.lower()] = {"category": category, "company": company}
    return out


def load_entities(entities_path: Path = ENTITIES_FILE) -> dict:
    """Parse Disconnect's entities.json into {domain: company}.

    Each entity lists "properties" (sites it runs) and "resources" (domains it
    serves content/trackers from). Both count as 'owned' by that company.
    """
    if not entities_path.exists():
        print(f"Warning: {entities_path} not found; same-company cookies will be counted as third-party.")
        return {}
    data = json.loads(entities_path.read_text(encoding="utf-8"))
    entities = data.get("entities", data)   # tolerate a file without the "entities" wrapper
    out = {}
    for company, info in entities.items():
        if not isinstance(info, dict):
            continue
        for d in info.get("properties", []) + info.get("resources", []):
            out[d.lower()] = company
    return out


def owner_of(domain: str, entities: dict):
    """Company that owns this domain (or a parent domain), else None."""
    labels = (domain or "").lstrip(".").lower().split(".")
    for i in range(len(labels) - 1):
        hit = entities.get(".".join(labels[i:]))
        if hit:
            return hit
    return None


def match_blocklist(cookie_domain: str, blocklist: dict):
    """Match the domain or any parent domain (a.b.tracker.com -> tracker.com)."""
    labels = cookie_domain.lstrip(".").lower().split(".")
    for i in range(len(labels) - 1):
        hit = blocklist.get(".".join(labels[i:]))
        if hit:
            return hit
    return None


# ---------------------------------------------------------------- csv input
def load_targets(csv_path: Path, start: int = 0, limit: int | None = None) -> list[dict]:
    """Read a CSV with a 'Domain' column (header match is case-insensitive).

    Returns [{"rank": "1", "domain": "google.com", "monthly_visits": "88.4B"}, ...]
    """
    targets, seen = [], set()
    with csv_path.open(newline="", encoding="utf-8-sig") as f:   # utf-8-sig strips an Excel BOM
        reader = csv.DictReader(f)
        fields = {(name or "").strip().lower(): name for name in (reader.fieldnames or [])}
        if "domain" not in fields:
            raise SystemExit(f"{csv_path} has no 'Domain' column (found: {list(fields)}).")
        for row in reader:
            domain = (row.get(fields["domain"]) or "").strip().lower()
            domain = domain.removeprefix("https://").removeprefix("http://").strip("/")
            if not domain or domain in seen:
                continue
            seen.add(domain)
            targets.append({
                "rank": (row.get(fields.get("#", "#")) or "").strip(),
                "domain": domain,
                "monthly_visits": (row.get(fields.get("monthly visits", "Monthly Visits")) or "").strip(),
            })
    targets = targets[start:]
    return targets[:limit] if limit else targets


# ---------------------------------------------------------------- browser
def make_driver(headless: bool):
    opts = Options()
    if headless:
        opts.add_argument("--headless=new")
    opts.add_argument("--window-size=1366,900")
    opts.page_load_strategy = "normal"
    driver = webdriver.Chrome(options=opts)   # Selenium Manager fetches chromedriver
    driver.set_page_load_timeout(30)
    driver.execute_cdp_cmd("Network.enable", {})
    return driver


def find_consent_element(driver, mode: str):
    """Return the visible consent button for `mode` ('accept'/'reject'), or None. Never clicks."""
    for sel in CONSENT_SELECTORS[mode]:
        for el in driver.find_elements(By.CSS_SELECTOR, sel):
            try:
                if el.is_displayed():
                    return el
            except WebDriverException:
                pass
    # Fallback: scan clickable elements by text (exact match first, then contains)
    clickables = driver.find_elements(
        By.XPATH, "//button | //a | //*[@role='button'] | //input[@type='button' or @type='submit']"
    )
    for exact in (True, False):
        for phrase in CONSENT_TEXT[mode]:
            for el in clickables:
                try:
                    text = (el.text or el.get_attribute("value") or "").strip().lower()
                    if not text or not el.is_displayed():
                        continue
                    if (text == phrase) if exact else (phrase in text and len(text) < 40):
                        return el
                except WebDriverException:
                    continue
    return None   # banner may be in an iframe/shadow DOM, or not exist


def click_consent(driver, mode: str) -> bool:
    el = find_consent_element(driver, mode)
    if el is None:
        return False
    try:
        el.click()
        return True
    except WebDriverException:
        return False


def extract_links(driver, site: str):
    links = set()
    for a in driver.find_elements(By.TAG_NAME, "a"):
        try:
            href = a.get_attribute("href")
        except WebDriverException:
            continue
        if not href:
            continue
        href, _ = urldefrag(urljoin(driver.current_url, href))
        p = urlparse(href)
        if p.scheme in ("http", "https") and registrable(p.hostname) == site \
                and not p.path.lower().endswith(SKIP_EXT):
            links.add(href)
    return links


def crawl(driver, start, site, max_pages, wait, consent=None, detect_only=None):
    """consent: click that banner button on the first page loaded.
    detect_only: only check whether such a button exists (no click)."""
    cookies, visited, queue = {}, set(), deque([start])
    clicked = None
    banner_found = None
    while queue and len(visited) < max_pages:
        url = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        print(f"  [{len(visited)}/{max_pages}] {url}")
        try:
            driver.get(url)
        except WebDriverException as e:
            print(f"    ! failed: {str(e).splitlines()[0][:80]}")
            continue
        time.sleep(wait)   # let trackers fire
        if consent and clicked is None:
            clicked = click_consent(driver, consent)
            print(f"    consent '{consent}' clicked: {clicked}")
            time.sleep(wait)
        if detect_only and banner_found is None:
            banner_found = find_consent_element(driver, detect_only) is not None
            print(f"    consent banner detected: {banner_found}")
        for c in driver.execute_cdp_cmd("Network.getAllCookies", {})["cookies"]:
            cookies.setdefault((c["name"], c["domain"], c["path"]), {**c, "first_seen_on": url})
        for link in sorted(extract_links(driver, site)):
            if link not in visited:
                queue.append(link)
    return list(cookies.values()), sorted(visited), clicked, banner_found


# ---------------------------------------------------------------- analysis
def analyze(cookies, site, blocklist, entities):
    rows = []
    site_owner = owner_of(site, entities)
    for c in cookies:
        hit = match_blocklist(c["domain"], blocklist)
        owner = owner_of(c["domain"], entities)
        # first-party if same registrable domain OR same company (e.g. youtube.com / google.com)
        same_entity = registrable(c["domain"]) == site or (site_owner is not None and owner == site_owner)
        exp = c.get("expires", -1)
        rows.append({
            "name": c["name"],
            "domain": c["domain"],
            "path": c["path"],
            "expires": "session" if c.get("session") or exp in (-1, None)
                       else datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
            "lifetime_days": None if (c.get("session") or exp in (-1, None))
                             else round((exp - time.time()) / 86400, 1),
            "secure": c.get("secure"),
            "httpOnly": c.get("httpOnly"),
            "sameSite": c.get("sameSite", "unspecified"),
            "value": c["value"],
            "first_seen_on": c["first_seen_on"],
            "third_party": not same_entity,
            "owner": owner or "",
            "flagged": bool(hit),
            "category": hit["category"] if hit else "",
            "company": hit["company"] if hit else "",
        })
    return rows


def security_stats(rows, phase):
    """Count security flags / expiry buckets over a list of analyzed cookies."""
    def ss(r):
        return str(r["sameSite"]).lower()
    life = [r["lifetime_days"] for r in rows if r["lifetime_days"] is not None]
    stats = {
        "secure": sum(1 for r in rows if r["secure"]),
        "httponly": sum(1 for r in rows if r["httpOnly"]),
        "samesite_none": sum(1 for r in rows if ss(r) == "none"),
        "samesite_lax": sum(1 for r in rows if ss(r) == "lax"),
        "samesite_strict": sum(1 for r in rows if ss(r) == "strict"),
        "samesite_unset": sum(1 for r in rows if ss(r) not in ("none", "lax", "strict")),
        "session": len(rows) - len(life),
        "persistent": len(life),
        "max_lifetime_days": max(life) if life else "",
        "avg_lifetime_days": round(sum(life) / len(life), 1) if life else "",
    }
    return {f"{k}_{phase}": v for k, v in stats.items()}


def print_report(label, rows):
    third = [r for r in rows if r["third_party"]]
    flagged = [r for r in rows if r["flagged"]]
    print(f"\n=== {label} ===")
    print(f"Total cookies:          {len(rows)}")
    print(f"Third-party cookies:    {len(third)}")
    st = security_stats(rows, "x")
    print(f"Secure / HttpOnly:      {st['secure_x']} / {st['httponly_x']}")
    print(f"SameSite none/lax/strict/unset: {st['samesite_none_x']}/{st['samesite_lax_x']}/"
          f"{st['samesite_strict_x']}/{st['samesite_unset_x']}")
    print(f"Session / persistent:   {st['session_x']} / {st['persistent_x']} "
          f"(longest: {st['max_lifetime_days_x'] or '-'} days)")
    print(f"On tracker blocklist:   {len(flagged)}")
    for r in flagged:
        print(f"  - {r['name']:<28} {r['domain']:<32} {r['company']} ({r['category']})")


# ---------------------------------------------------------------- scanning
def scan_site(url: str, args, blocklist: dict, entities: dict, out_path: Path | None = None) -> dict:
    """Run the before/after-consent scan for one URL and write its JSON report."""
    site = registrable(urlparse(url).hostname)
    print(f"\nScanning {url} (first-party site: {site}, owner: {owner_of(site, entities) or 'unknown'}, "
          f"{len(blocklist)} blocklisted domains)")

    # Phase 1: fresh browser, never touch the banner
    print("\nPhase 1: BEFORE consent")
    d = make_driver(not args.headed)
    try:
        raw, pages, _, banner_found = crawl(d, url, site, args.max_pages, args.wait,
                                            detect_only=args.consent)
    finally:
        d.quit()
    before = analyze(raw, site, blocklist, entities)

    # Phase 2: another fresh browser (clean cookie jar), click the banner first
    skip_phase2 = not banner_found and not args.always_rescan
    if skip_phase2:
        print("\nPhase 2: SKIPPED (no consent banner detected, so it would repeat phase 1)")
        after, pages2, clicked = before, pages, False
    else:
        print(f"\nPhase 2: AFTER consent ({args.consent})")
        d = make_driver(not args.headed)
        try:
            raw, pages2, clicked, _ = crawl(d, url, site, args.max_pages, args.wait,
                                            consent=args.consent)
        finally:
            d.quit()
        after = analyze(raw, site, blocklist, entities)

    print_report("BEFORE consent", before)
    print_report(f"AFTER consent ({args.consent}, button found: {clicked})", after)

    pre_flagged = [r for r in before if r["flagged"]]
    if pre_flagged:
        print(f"\n!! {len(pre_flagged)} known tracking cookies were set BEFORE the user interacted with the banner.")

    out_path = out_path or report_path(urlparse(url).hostname)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({
        "url": url, "scanned_at": datetime.now(timezone.utc).isoformat(),
        "pages_before": pages, "pages_after": pages2, "consent_clicked": clicked,
        "phase2_skipped": skip_phase2,
        "before_consent": before, "after_consent": after,
    }, indent=2), encoding="utf-8")
    print(f"\nFull report written to {out_path}")

    def counts(rows):
        return (len(rows),
                sum(r["third_party"] for r in rows),
                sum(r["flagged"] for r in rows))

    b, a = counts(before), counts(after)
    return {
        "cookies_before_consent": b[0], "banned_before_consent": b[2],
        "cookies_after_consent": a[0], "banned_after_consent": a[2],
        "change_cookies": a[0] - b[0], "change_banned": a[2] - b[2],
        "third_party_before": b[1], "third_party_after": a[1],
        **security_stats(before, "before"), **security_stats(after, "after"),
        "consent_clicked": clicked, "phase2_skipped": skip_phase2, "report": str(out_path),
    }


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Third-party cookie scanner")
    ap.add_argument("url", nargs="?",
                    help="a URL/domain to scan, OR the path to a CSV file with a 'Domain' column")
    ap.add_argument("--max-pages", type=int, default=10)
    ap.add_argument("--consent", choices=["accept", "reject"], default="accept",
                    help="which banner button to click for the 'after consent' scan")
    ap.add_argument("--wait", type=float, default=3.0, help="seconds to wait per page")
    ap.add_argument("--headed", action="store_true", help="show the browser window")
    ap.add_argument("--always-rescan", action="store_true",
                    help="run the after-consent phase even when no banner was detected")
    ap.add_argument("--services", default=str(SERVICES_FILE),
                    help=f"path to Disconnect's services.json (default: {SERVICES_FILE})")
    ap.add_argument("--entities", default=str(ENTITIES_FILE),
                    help=f"path to Disconnect's entities.json (default: {ENTITIES_FILE})")
    ap.add_argument("--out", default=None,
                    help="output file. Single-site scan: the JSON report "
                         "(default: cookie_reports/<site>_<date>_report.json). "
                         "CSV input: the summary CSV "
                         "(default: cookie_reports/summary_<timestamp>.csv)")
    ap.add_argument("--start", type=int, default=0, help="CSV mode: skip the first N domains")
    ap.add_argument("--limit", type=int, default=None, help="CSV mode: scan at most N domains")
    args = ap.parse_args()

    if not args.url:
        ap.error("please provide a URL or a CSV file to scan")

    blocklist = load_blocklist(Path(args.services))   # load once, reuse for every site
    entities = load_entities(Path(args.entities))
    arg_path = Path(args.url)

    # ---- Single URL (original behaviour)
    if not (arg_path.suffix.lower() == ".csv" or arg_path.is_file()):
        url = args.url if args.url.startswith("http") else "https://" + args.url
        scan_site(url, args, blocklist, entities, Path(args.out) if args.out else None)
        return

    # ---- CSV batch
    if not arg_path.is_file():
        raise SystemExit(f"CSV file not found: {arg_path.resolve()}")
    targets = load_targets(arg_path, args.start, args.limit)
    if not targets:
        raise SystemExit("No domains found in the CSV.")
    print(f"Loaded {len(targets)} domains from {arg_path}")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    summary_path = Path(args.out) if args.out else \
        REPORT_DIR / f"summary_{datetime.now().strftime('%Y-%m-%d_%H%M%S')}.csv"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        for i, t in enumerate(targets, 1):
            print(f"\n{'=' * 70}\n[{i}/{len(targets)}] {t['domain']} (rank {t['rank']})\n{'=' * 70}")
            row = {"rank": t["rank"], "domain": t["domain"],
                   "monthly_visits": t["monthly_visits"], "status": "ok", "error": ""}
            try:
                row.update(scan_site("https://" + t["domain"], args, blocklist, entities))
            except KeyboardInterrupt:
                print("\nInterrupted; summary so far is saved.")
                break
            except Exception as e:   # one bad site shouldn't kill the whole batch
                row.update(status="error", error=str(e).splitlines()[0][:200])
                print(f"  !! scan failed for {t['domain']}: {row['error']}")
            writer.writerow(row)
            f.flush()   # keep progress on disk after every site

    print(f"\nBatch complete. Summary written to {summary_path}")


if __name__ == "__main__":
    main()