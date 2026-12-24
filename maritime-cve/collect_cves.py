#!/usr/bin/env python3
"""해양·선박 CVE 주간 수집기.

NVD API에서 최근 수정된 CVE를 키워드로 조회해 해양·선박 문맥이 확인되는 것만 cves.json에 누적하고,
전체 항목에 CISA KEV 등재 여부와 FIRST EPSS 점수를 붙인다. 표준 라이브러리만 쓴다.
This product uses the NVD API but is not endorsed or certified by the NVD.
"""
import json, os, re, sys, time, urllib.parse, urllib.request, urllib.error
from datetime import datetime, timezone, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "cves.json")
UA = "maritime-cve-feed/1.0 (+https://github.com/choikyuo-ai/rinacyber)"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
API_KEY = os.environ.get("NVD_API_KEY", "").strip()
GAP = 0.8 if API_KEY else 6.5        # NVD 공개 한도: 키 없이 30초에 5회
WINDOW_DAYS = 100                    # 최근 수정분 조회 범위 (NVD 한도 120일)
BACKFILL_MAX = 150                   # 한 번에 다시 받는 예전 레코드 수

KEYWORDS = ["maritime", "shipboard", "ECDIS", "voyage data recorder", "NMEA", "GMDSS", "VSAT", "Cobham SAILOR", "Sea Tel", "Intellian",
            "Furuno", "Kongsberg", "Wärtsilä", "Inmarsat", "Iridium", "Signal K", "Navtor", "Danelec", "Navis N4", "AIS receiver",
            "gpsd", "OpenCPN", "marine", "vessel"]
INC = re.compile(r"maritime|shipboard|\bECDIS\b|automatic identification system|\bAIS (?:sentence|message|transponder|receiver|data|target)s?|\bNMEA\b|\bGMDSS\b|voyage data recorder|ballast water|chart ?plotter|\bmarine\b|\bvessel(?:'s|s)? (?:systems?|position|latitude|internal|network|tracking|traffic|management|operations?)|vessel's|\bboats?\b|signal ?k\b|cobham|intellian(?!ts)|furuno|kongsberg|w[aä]rtsil[aä]|inmarsat|\biridium\b|\bsatcom\b|\bVSAT\b|gat-?ship|auto-maskin|cruise ship|terminal operating system|opencpn|libais|felcom|navarino|navtor|danelec|\bgpsd\b|sea ?tel\b|thrane|cargotec|\bnavis n4", re.I)
EXC = re.compile(r"EXPLORER 710|FURUNO SYSTEMS|ACERA|boat (?:booking|reservation|rental)|yacht (?:listing|rental)|WooCommerce|WordPress|Subrion|Boat Browser|Linux kernel|Marine Species|Aviator|LifterLMS|ash-project|1Panel|Dockhand|Offshore Web Master", re.I)
# 검토에서 해양·선박과 무관하다고 판단해 뺀 항목
EXCLUDED_IDS = set("CVE-2014-0160 CVE-2014-2942 CVE-2014-2964 CVE-2024-57979 CVE-2026-18280 CVE-2026-15461 CVE-2025-4100 CVE-2022-50281 CVE-2026-17433 CVE-2026-68434 CVE-2026-137097".split())
# 분야가 정해지지 않는 항목(일반적인 marine, vessel, boat 언급)은 담지 않는다
CATS = [("satcom", r"cobham|sea ?tel|sailor|intellian|iridium|inmarsat|amosconnect|navarino|idirect|satlink|vsat|felcom|satcom"),
        ("nav", r"FA-50|navtor|navbox|voyage data recorder|\bVDR\b|ecdis|kongsberg|k-bridge"),
        ("auto", r"auto-maskin|w[aä]rtsil[aä]|wago|danfoss|empirbus|k-chief"),
        ("port", r"navis|gullseye|gat-?ship|cruise ship|terminal operating system"),
        ("oss", r"signal ?k|gpsd|nmea|canboat|libais|ais-catcher|opencpn|minmea")]


def now():
    return datetime.now(timezone.utc)


def get(url, headers=None, tries=3, timeout=60):
    last = None
    for n in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429, 503) and n < tries - 1:
                time.sleep(35)
                continue
            raise
        except Exception as e:
            last = e
            if n < tries - 1:
                time.sleep(10)
                continue
            raise
    raise last


def severity(raw, score):
    if isinstance(raw, str) and raw.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
        return raw.upper()
    if score is None:
        return "UNKNOWN"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE"


def parse(c):
    """NVD CVE 레코드를 대시보드 형식으로 줄인다. CVSS는 v3.1, v4.0, v3.0, v2.0 순으로 고른다."""
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "").strip()
    m = c.get("metrics") or {}
    score = ver = vec = raw = None
    for key, v in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        lst = m.get(key)
        if lst:
            p = next((x for x in lst if x.get("type") == "Primary"), lst[0])
            cd = p.get("cvssData", {})
            if isinstance(cd.get("baseScore"), (int, float)):
                score, ver, vec = cd["baseScore"], str(cd.get("version", v)), cd.get("vectorString")
                raw = cd.get("baseSeverity") or p.get("baseSeverity")
                break
    ssvc = {}
    for key in m:
        if key.lower().startswith("ssvc"):
            for s in m.get(key) or []:
                for o in (s.get("ssvcData") or {}).get("options", []) or []:
                    for k, v in o.items():
                        ssvc[k.lower().replace(" ", "")] = str(v).lower()
    expl, auto, impact = ssvc.get("exploitation"), ssvc.get("automatable"), ssvc.get("technicalimpact")
    cwe = sorted({x["value"] for w in c.get("weaknesses", []) or [] for x in w.get("description", []) if str(x.get("value", "")).startswith("CWE-")})
    ven, prod, vr = [], [], []
    for conf in c.get("configurations", []) or []:
        for node in conf.get("nodes", []):
            for mm in node.get("cpeMatch", []):
                p = mm.get("criteria", "").split(":")
                if len(p) > 4 and mm.get("vulnerable", True):
                    if p[3] not in ven: ven.append(p[3])
                    if p[4] not in prod: prod.append(p[4])
                    # 영향 버전: 범위가 있으면 범위, 없으면 CPE의 버전(전체는 *)
                    rng = ", ".join(f"{op} {mm[k]}" for k, op in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                                                                    ("versionEndIncluding", "<="), ("versionEndExcluding", "<")) if mm.get(k))
                    if not rng:
                        v5 = p[5] if len(p) > 5 else "*"
                        rng = "*" if v5 in ("*", "-", "") else "= " + v5.replace("\\", "") + (" " + p[6] if len(p) > 6 and p[6] not in ("*", "-", "") else "")
                    row = [p[4], rng]
                    if row not in vr: vr.append(row)
    if not ven and not prod:
        # NVD가 CPE를 아직 붙이지 않은 CVE는 등록 기관(CNA)이 낸 제품·버전 정보를 쓴다
        blank = lambda x: not x or str(x).strip().lower() in ("n/a", "na", "unknown", "unspecified", "-", "*", "0")
        for a in c.get("affected", []) or []:
            for d in a.get("affectedData", []) or []:
                v, pr = str(d.get("vendor") or "").strip(), str(d.get("product") or "").strip()
                if blank(v) and blank(pr):
                    continue
                if not blank(v) and v not in ven: ven.append(v)
                if not blank(pr) and pr not in prod: prod.append(pr)
                rows = []
                for x in d.get("versions", []) or []:
                    if x.get("status") != "affected" or x.get("versionType") == "git":
                        continue
                    lo = None if blank(x.get("version")) else str(x["version"])
                    hi = f"< {x['lessThan']}" if x.get("lessThan") else f"<= {x['lessThanOrEqual']}" if x.get("lessThanOrEqual") else None
                    rows.append((f">= {lo}, {hi}" if lo and lo != x.get("lessThan") else hi) if hi else ((lo if lo[0] in "<>=" else "= " + lo) if lo else "*"))
                for rng in rows or (["*"] if d.get("defaultStatus") == "affected" else []):
                    row = [pr or v, rng[:80]]
                    if row not in vr: vr.append(row)
    refs, seen = [], set()
    for r in c.get("references", []) or []:
        u = r.get("url")
        if u and u.startswith("http") and u not in seen:
            seen.add(u); refs.append([u, ",".join(r.get("tags", []) or [])])
    return dict(id=c.get("id"), p=str(c.get("published", ""))[:19], m=str(c.get("lastModified", c.get("published", "")))[:19], st=c.get("vulnStatus"),
                d=desc, s=score, v=ver, vec=vec, sev=severity(raw, score), cwe=cwe, ven=ven[:4], prod=prod[:8], refs=refs[:6],
                cat=None, kw=None, ex=expl, auto=auto, ti=impact, xr=any("Exploit" in (r.get("tags") or []) for r in c.get("references", []) or []),
                vr=vr[:12], vrn=len(vr), kev=None, epss=None, pct=None)


def classify(it):
    hay = it["d"] + " " + " ".join(it["ven"]) + " " + " ".join(it["prod"]).replace("_", " ")
    if it["id"] in EXCLUDED_IDS or it.get("st") == "Rejected":
        return None
    hit = INC.search(hay)
    if not hit or EXC.search(hay):
        return None
    cat = next((k for k, rx in CATS if re.search(rx, hay, re.I)), None)
    if not cat:
        return None
    it["cat"], it["kw"] = cat, hit.group(0).lower()
    return it


def keep(it, old):
    """검토해 둔 분류와 이미 붙인 KEV·EPSS 값은 새 레코드로 옮긴다."""
    for k in ("cat", "kw", "kev", "epss", "pct", "e7", "eh"):
        if k in old:
            it[k] = old[k]
    it["ex"] = it["ex"] or old.get("ex")
    return it


def epss_history(items, ids, status):
    """EPSS 30일 추이. eh는 [날짜, 값]을 오래된 순으로, e7은 7일 전 값."""
    got = 0
    for n in range(0, len(ids), 40):
        data = get(f"{EPSS}?cve={','.join(ids[n:n+40])}&scope=time-series").get("data", [])
        for r in data:
            it = items.get(r.get("cve"))
            if not it:
                continue
            pts = [(str(t.get("date"))[:10], float(t["epss"])) for t in (r.get("time-series") or []) if t.get("epss") is not None and t.get("date")]
            if r.get("date") and r.get("epss") is not None:
                pts.append((str(r["date"])[:10], float(r["epss"])))
            pts = sorted(dict(pts).items())[-31:]
            if len(pts) < 2:
                continue
            last = datetime.strptime(pts[-1][0], "%Y-%m-%d")
            week = [v for d, v in pts if (last - datetime.strptime(d, "%Y-%m-%d")).days >= 7]
            it["eh"] = [[d, round(v, 5)] for d, v in pts]
            it["e7"] = round(week[-1], 5) if week else None
            got += 1
        time.sleep(1)
    status["epss_history"] = f"ok ({got}/{len(ids)})"


def main():
    doc = json.load(open(OUT, encoding="utf-8"))
    items = {i["id"]: i for i in doc["items"]}
    status = dict(nvd_queries=0, nvd_failed=0, added=[], updated=0, backfilled=0, removed=[], epss="skipped", epss_history="skipped", kev="skipped")
    end = now(); start = end - timedelta(days=WINDOW_DAYS)
    fmt = lambda d: urllib.parse.quote(d.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"))
    hdr = {"apiKey": API_KEY} if API_KEY else {}
    for kw in ([] if os.environ.get("SEED_ONLY") else KEYWORDS):
        idx = 0
        while True:
            url = f"{NVD}?keywordSearch={urllib.parse.quote(kw)}&lastModStartDate={fmt(start)}&lastModEndDate={fmt(end)}&resultsPerPage=2000&startIndex={idx}"
            try:
                data = get(url, hdr); status["nvd_queries"] += 1
            except Exception as e:
                status["nvd_failed"] += 1
                print("  NVD", kw, "failed:", str(e)[:120], file=sys.stderr)
                time.sleep(GAP); break
            for w in data.get("vulnerabilities", []):
                raw = w.get("cve") or {}
                it = parse(raw)
                if not it["id"]:
                    continue
                old = items.get(it["id"])
                if raw.get("vulnStatus") == "Rejected":
                    if old:
                        items.pop(it["id"]); status["removed"].append(it["id"])
                    continue
                if old:                     # 이미 검토해 담은 항목: 내용만 갱신하고 분류는 유지
                    if old["m"] != it["m"] or "vr" not in old:
                        status["updated" if old["m"] != it["m"] else "backfilled"] += 1
                        items[it["id"]] = keep(it, old)
                elif classify(it):
                    items[it["id"]] = it; status["added"].append(it["id"])
            idx += data.get("resultsPerPage", 0) or 0
            time.sleep(GAP)
            if not data.get("resultsPerPage") or idx >= data.get("totalResults", 0):
                break
    # 새로 추가된 항목(영향 버전, SSVC 자동화 가능 여부 등)이 없는 예전 레코드는 CVE ID로 다시 받아 채운다
    stale = [i for i in sorted(items) if "vr" not in items[i]]
    for cid in ([] if os.environ.get("SEED_ONLY") else stale[:BACKFILL_MAX]):
        try:
            data = get(f"{NVD}?cveId={cid}", hdr); status["nvd_queries"] += 1
            vs = data.get("vulnerabilities") or []
            if vs and (vs[0].get("cve") or {}).get("vulnStatus") != "Rejected":
                items[cid] = keep(parse(vs[0]["cve"]), items[cid]); status["backfilled"] += 1
        except Exception as e:
            status["nvd_failed"] += 1
            print("  NVD", cid, "failed:", str(e)[:120], file=sys.stderr)
        time.sleep(GAP)
    ids = sorted(items)
    if not os.environ.get("SEED_ONLY"):
        try:
            kev = {v["cveID"]: v for v in get(KEV)["vulnerabilities"]}
            for i in items.values():
                k = kev.get(i["id"])
                i["kev"] = dict(added=k["dateAdded"], due=k["dueDate"], rw=k.get("knownRansomwareCampaignUse"), act=k.get("requiredAction")) if k else None
            status["kev"] = "ok"
        except Exception as e:
            status["kev"] = "failed: " + str(e)[:100]
        try:
            got = 0
            for n in range(0, len(ids), 80):
                for r in get(f"{EPSS}?cve={','.join(ids[n:n+80])}").get("data", []):
                    if r.get("cve") in items:
                        items[r["cve"]]["epss"], items[r["cve"]]["pct"] = float(r["epss"]), float(r["percentile"]); got += 1
                time.sleep(1)
            status["epss"] = f"ok ({got}/{len(ids)})"
        except Exception as e:
            status["epss"] = "failed: " + str(e)[:100]
        try:
            epss_history(items, ids, status)
        except Exception as e:
            status["epss_history"] = "failed: " + str(e)[:100]
    out = sorted(items.values(), key=lambda i: i["p"], reverse=True)
    json.dump(dict(updated=now().strftime("%Y-%m-%dT%H:%M:%SZ"), count=len(out), status=status, items=out),
              open(OUT, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    print(f"cves: {len(doc['items'])} -> {len(out)} | {status}")


if __name__ == "__main__":
    main()
