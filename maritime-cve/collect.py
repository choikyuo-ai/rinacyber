#!/usr/bin/env python3
"""해양·선박 사이버 사고 피드 수집기.

공개 RSS와 ransomware.live 무료 API에서 해양 관련 항목만 골라 incidents.json에 누적한다.
표준 라이브러리만 쓴다. 저장하는 것은 날짜, 제목, 분류, 원문 링크뿐이며 기사 본문은 저장하지 않는다.
"""
import gzip, hashlib, json, os, re, sys, time, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "incidents.json")
UA = "maritime-cve-feed/1.0 (+https://github.com/choikyuo-ai/rinacyber)"
SHOW_CLAIM_NAMES = os.environ.get("SHOW_CLAIM_NAMES", "false").lower() == "true"
MAX_AGE_DAYS = 400          # 자동 수집 항목 보존 기간 (seed 항목은 계속 보존)
MAX_ITEMS = 400

# (이름, URL, 종류)  종류 maritime: 해운 매체 → 사이버 키워드 필요 / cyber: 보안 매체 → 해양 키워드 필요
FEEDS = [
    ("gCaptain", "https://gcaptain.com/feed/", "maritime"),
    ("Splash247", "https://splash247.com/feed/", "maritime"),
    ("Marine Insight", "https://www.marineinsight.com/feed/", "maritime"),
    ("The Maritime Executive", "https://maritime-executive.com/articles.rss", "maritime"),
    ("Hellenic Shipping News", "https://www.hellenicshippingnews.com/feed/", "maritime"),
    ("Seatrade Maritime", "https://www.seatrade-maritime.com/rss.xml", "maritime"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "cyber"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "cyber"),
    ("The Record", "https://therecord.media/feed", "cyber"),
    ("Industrial Cyber", "https://industrialcyber.co/feed/", "cyber"),
    # 워드프레스 검색 피드: 최신 글 목록보다 과거까지 거슬러 올라간다
    ("gCaptain (search)", "https://gcaptain.com/?s=cyber&feed=rss2", "maritime"),
    ("Splash247 (search)", "https://splash247.com/?s=cyber&feed=rss2", "maritime"),
    ("Marine Insight (search)", "https://www.marineinsight.com/?s=cyber+attack&feed=rss2", "maritime"),
    ("Hellenic Shipping News (search)", "https://www.hellenicshippingnews.com/?s=cyber+attack&feed=rss2", "maritime"),
    ("SecurityWeek (search)", "https://www.securityweek.com/?s=maritime&feed=rss2", "cyber"),
    ("Industrial Cyber (search)", "https://industrialcyber.co/?s=maritime&feed=rss2", "cyber"),
]
RW_API = "https://api.ransomware.live/v2"
RW_KEYWORDS = ["shipping", "maritime", "marine", "shipyard", "port authority", "ferry", "offshore", "tanker"]

CYBER = re.compile(r"cyber|ransomware|malware|hack(?:ed|er|ing)?\b|data breach|ddos|phishing|spoofing|jamming|gnss interference|gps interference", re.I)
MARITIME = re.compile(r"\bports?\b(?! (?:scan|forward|number|\d))|\bseaport|terminal operator|container terminal|shipping (?:line|company|firm|giant|group)|\bshipp?ing\b|\bvessels?\b|\btankers?\b|\bferr(?:y|ies)\b|cruise (?:line|ship)|maritime|\bmarine\b|shipyard|shipbuilder|offshore|coast guard|\bAIS\b|\bGNSS\b|\bECDIS\b|\bnaval\b|seafarer|classification society", re.I)
# 유출 사이트 항목은 이름을 가리므로 오탐을 눈으로 걸러낼 수 없다. 더 엄격한 조건을 쓴다
MARITIME_STRICT = re.compile(r"maritime|\bmarine\b|shipyard|shipbuild|\bvessels?\b|\btankers?\b|\bferr(?:y|ies)\b|cruise (?:line|ship)|port authority|\bseaport|container terminal|shipping (?:line|company|agency|group)|ship (?:management|owner|operator|repair)|shipowner|ocean freight|sea freight|offshore (?:drilling|vessel|support|energy|oil)|\bnaval\b|dredg", re.I)
# 제목만으로는 사고가 아닌 글(보고서, 의견, 규정 해설)을 덜어 낸다
NOT_INCIDENT = re.compile(r"\b(?:webinar|whitepaper|white paper|guide|guidelines|how to|opinion|podcast|interview|conference|survey|report finds|report:|reports? (?:says|shows|warns)|outlook|checklist|training|course|appoints|launches|partnership|type approval|awarded|surges?|soars?|trebles?|triples?|doubles?|identifies|risks?|potential|vulnerabilit(?:y|ies)|warning|lessons?|trends?|explained|what (?:we|you)|why|how)\b", re.I)
INCIDENT_HINT = re.compile(r"attack|hit by|hits|breach|ransomware|hacked|hackers|disrupt|outage|offline|force majeure|spoof|jamm|leak|stolen|incident|investigat|claims", re.I)

TYPES = [("ransomware", r"ransomware|extortion|lockbit|akira|qilin|play gang"), ("gnss", r"spoof|jamm|gnss|gps"), ("ddos", r"ddos|denial.of.service"),
         ("breach", r"data breach|leak|stolen data|exposed|exfiltrat"), ("malware", r"malware|wiper|trojan|backdoor|virus"),
         ("suspected", r"suspect|possible cyber|investigat"), ("outage", r"outage|offline|systems down|disrupt")]
TARGETS = [("port", r"\bports?\b|terminal|harbou?r"), ("ship", r"\bvessels?\b|\bships?\b|tanker|ferry|cruise ship|onboard|shipboard"), ("yard", r"shipyard|shipbuilder"),
           ("offshore", r"offshore|rig\b|platform|subsea"), ("vendor", r"class(?:ification)? society|software|supplier|vendor|manufacturer|maker"),
           ("company", r"shipping|carrier|line\b|logistics|operator|group|company")]
PRODUCTS = ["navis", "furuno", "kongsberg", "wartsila", "wärtsilä", "cobham", "inmarsat", "iridium", "intellian", "danelec", "navtor", "marlink", "kvh", "shipmanager", "starlink", "vsat", "ecdis"]


def now():
    return datetime.now(timezone.utc)


def get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json, application/rss+xml, application/xml, text/xml, */*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data


def first(patterns, text, default):
    for key, rx in patterns:
        if re.search(rx, text, re.I):
            return key
    return default


def products(text):
    t = text.lower()
    return sorted({("wartsila" if p == "wärtsilä" else p) for p in PRODUCTS if re.search(r"\b" + re.escape(p) + r"\b", t)})


def strip_tags(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip()


def text_of(fields, *names):
    """자식이 없는 Element는 거짓으로 평가되므로 None 여부로만 고른다."""
    for n in names:
        el = fields.get(n)
        if el is not None and el.text:
            return el.text
    return ""


def from_rss(name, url, kind):
    root = ET.fromstring(get(url).lstrip(b"\xef\xbb\xbf \r\n\t"))
    out, seen_items = [], 0
    for it in root.iter():
        tag = it.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        seen_items += 1
        f = {c.tag.split("}")[-1]: c for c in it}
        title = strip_tags(text_of(f, "title"))
        link = ""
        if "link" in f:
            link = (f["link"].text or f["link"].get("href") or "").strip()
        desc = strip_tags(text_of(f, "description", "summary"))[:600]
        raw = text_of(f, "pubDate", "published", "updated", "date")
        try:
            dt = parsedate_to_datetime(raw) if "," in raw else datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except Exception:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if not title or not link.startswith("http"):
            continue
        hay = title + " " + desc
        # 제목에 사고 단서가 있어야 하고, 해양·사이버 두 조건을 함께 만족해야 한다
        if not (CYBER.search(hay) and MARITIME.search(hay)):
            continue
        if not (CYBER.search(title) or MARITIME.search(title)) or NOT_INCIDENT.search(title) or not INCIDENT_HINT.search(title):
            continue
        out.append(dict(
            id="rss-" + hashlib.sha1(link.split("?")[0].encode()).hexdigest()[:14],
            date=dt.astimezone(timezone.utc).strftime("%Y-%m-%d"), place="", country="",
            target=first(TARGETS, title, "company"), type=first(TYPES, hay, "attack"), status="reported",
            title=title[:220], summary="", url=link, source=name.replace(" (search)", ""), origin="rss", products=products(hay)))
    return out, seen_items


def from_ransomware_live():
    out, seen, errors = [], set(), 0
    for kw in RW_KEYWORDS:
        try:
            data = json.loads(get(f"{RW_API}/searchvictims/{urllib.parse.quote(kw)}"))
        except Exception as e:
            print("  ransomware.live", kw, "failed:", e, file=sys.stderr)
            errors += 1
            if errors == len(RW_KEYWORDS):
                raise RuntimeError(f"all {errors} keyword queries failed, last: {e}")
            time.sleep(3)
            continue
        if isinstance(data, dict):
            data = data.get("victims") or data.get("data") or []
        for v in data if isinstance(data, list) else []:
            name = str(v.get("victim") or v.get("post_title") or v.get("name") or "").strip()
            when = str(v.get("attackdate") or v.get("discovered") or v.get("published") or "")[:10]
            group = str(v.get("group") or v.get("group_name") or "").strip()
            text = " ".join(str(v.get(k) or "") for k in ("victim", "post_title", "description", "activity", "website"))
            if not name or not re.match(r"\d{4}-\d{2}-\d{2}", when) or not MARITIME_STRICT.search(text):
                continue
            key = (name.lower(), when)
            if key in seen:
                continue
            seen.add(key)
            country = str(v.get("country") or "")[:2].upper()
            tgt = first(TARGETS, text, "company")
            shown = name if SHOW_CLAIM_NAMES else {"port": "Port or terminal operator", "ship": "Vessel operator", "yard": "Shipyard", "offshore": "Offshore operator", "vendor": "Maritime supplier"}.get(tgt, "Shipping or marine company") + " (name withheld)"
            out.append(dict(
                id="rw-" + hashlib.sha1((name.lower() + when).encode()).hexdigest()[:14],
                date=when, place=country, country=country, target=tgt, type="ransomware", status="claimed", actor=group,
                title=f"{shown}: listed on a leak site by {group or 'a ransomware group'}", summary="",
                url=(str(v.get("permalink") or v.get("url") or "https://www.ransomware.live") if SHOW_CLAIM_NAMES else "https://www.ransomware.live"),
                source="ransomware.live", origin="ransomware.live", products=[]))
        time.sleep(2)
    return out


def main():
    try:
        doc = json.load(open(OUT, encoding="utf-8"))
        items = {i["id"]: i for i in doc.get("incidents", [])}
    except Exception:
        sys.path.insert(0, HERE)
        from seed import SEED
        items = {}
        for s in SEED:
            s = dict(s); s.setdefault("products", []); s.setdefault("origin", "seed")
            s["source"] = urllib.parse.urlparse(s["url"]).netloc.replace("www.", "")
            items[s["id"]] = s
    # 필터를 고친 뒤에는 예전에 들어온 보고서·해설 글도 다시 걸러 낸다
    items = {k: v for k, v in items.items() if not (v.get("origin") == "rss" and NOT_INCIDENT.search(v.get("title", "")))}
    before = len(items)
    ok, failed = [], []
    for name, url, kind in ([] if os.environ.get("SEED_ONLY") else FEEDS):
        try:
            got, n_items = from_rss(name, url, kind)
            ok.append(dict(name=name, items=n_items, matched=len(got)))
            for g in got:
                items.setdefault(g["id"], g)
        except Exception as e:
            failed.append(dict(name=name, error=str(e)[:160]))
        time.sleep(1)
    try:
        got = [] if os.environ.get("SEED_ONLY") else from_ransomware_live()
        if not os.environ.get("SEED_ONLY"):
            ok.append(dict(name="ransomware.live", matched=len(got)))
        for g in got:
            # 주장 항목은 새로 받은 내용으로 바꾼다(이름 표시 설정 반영). 처음 들어온 시각은 유지
            old = items.get(g["id"])
            if old and old.get("added"):
                g["added"] = old["added"]
            items[g["id"]] = g
    except Exception as e:
        failed.append(dict(name="ransomware.live", error=str(e)[:160]))

    stamp = now().strftime("%Y-%m-%dT%H:%M:%SZ")
    cutoff = (now() - timedelta(days=MAX_AGE_DAYS)).strftime("%Y-%m-%d")
    keep = []
    for i in items.values():
        i.setdefault("added", stamp)
        if i.get("origin") == "seed" or i["date"] >= cutoff[:len(i["date"])]:
            keep.append(i)
    keep.sort(key=lambda i: (i["date"] + "-99")[:10], reverse=True)
    seeds = [i for i in keep if i.get("origin") == "seed"]
    auto = [i for i in keep if i.get("origin") != "seed"][: max(0, MAX_ITEMS - len(seeds))]
    keep = sorted(seeds + auto, key=lambda i: (i["date"] + "-99")[:10], reverse=True)
    json.dump(dict(updated=stamp, count=len(keep), sources_ok=ok, sources_failed=failed, incidents=keep),
              open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"incidents: {before} -> {len(keep)} | ok: {ok} | failed: {failed}")


if __name__ == "__main__":
    main()
