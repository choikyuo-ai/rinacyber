#!/usr/bin/env python3
"""AI 공격 프레임워크 동향 수집기.

CISA의 공식 탐지 규칙 저장소와 ThreatDefence의 공개 규칙 모음을 내려받아
규칙의 메타데이터와 건수만 ai-threat.json에 저장한다.
IP, 해시, 도메인 같은 지표 값은 저장하지 않는다.
"""
import csv, io, json, os, re, sys, urllib.request, zipfile
from collections import Counter
from datetime import datetime, timezone

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "ai-threat.json")
CISA = "cisagov/Detection_Rules"
TD = "ThreatDefence/agentic-attack-detections"
NAMED = ["artex", "cairn", "pentagi", "hexstrike", "cyberstrikeai"]      # CISA 경보가 지목한 5종
TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
           "defense-evasion", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
           "exfiltration", "impact"]
MONTHS = {m: i + 1 for i, m in enumerate("January February March April May June July August September October November December".split())}


def fetch_zip(repo):
    src = os.environ.get("AI_SRC_" + repo.split("/")[0].upper())            # 시험용: 미리 받은 zip 경로
    if src:
        return zipfile.ZipFile(src)
    req = urllib.request.Request(f"https://github.com/{repo}/archive/HEAD.zip", headers={"User-Agent": "maritime-cve-collector"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return zipfile.ZipFile(io.BytesIO(r.read()))


def zmeta(z):
    root = z.namelist()[0].split("/")[0] + "/"
    stamp = max(i.date_time for i in z.infolist())
    return root, z.comment.decode("ascii", "replace")[:12], "%04d-%02d-%02d" % stamp[:3]


def text(z, name):
    return z.read(name).decode("utf-8", "replace")


def load_yaml(raw):
    try:
        d = yaml.safe_load(raw)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def tactics_of(tags):
    out = []
    for t in tags or []:
        t = str(t).lower().replace("_", "-")
        if t.startswith("attack.") and t[7:] in TACTICS and t[7:] not in out:
            out.append(t[7:])
    return out


def count_values(v):
    if isinstance(v, list):
        return sum(count_values(x) if isinstance(x, (list, dict)) else 1 for x in v)
    if isinstance(v, dict):
        return sum(count_values(x) for x in v.values())
    return 1


def day(v):
    m = re.match(r"\d{4}-\d{2}-\d{2}", str(v or "").replace("/", "-"))
    return m.group(0) if m else None


def collect_cisa():
    z = fetch_zip(CISA)
    root, sha, stamp = zmeta(z)
    best = {}
    artex = None
    for name in z.namelist():
        base = name.rsplit("/", 1)[-1]
        if not base.startswith("CISA_SIGMA"):
            continue
        d = load_yaml(text(z, name))
        if not d or not d.get("title"):
            continue
        path = name[len(root):]
        det = d.get("detection") or {}
        sel = {k: v for k, v in det.items() if k != "condition"}
        cves = sorted({re.sub(r"[_\u2011]", "-", c) for c in re.findall(r"CVE[-_\u2011]\d{4}[-_\u2011]\d{4,7}", str(d["title"]) + " " + path)})
        # 파일명과 제목의 번호가 다르면 제목 쪽을 따른다
        in_title = sorted({re.sub(r"[_\u2011]", "-", c) for c in re.findall(r"CVE[-_\u2011]\d{4}[-_\u2011]\d{4,7}", str(d["title"]))})
        fw = next((str(t)[10:] for t in d.get("tags") or [] if str(t).startswith("framework.")), None)
        inc = str(d.get("incident") or base)
        m = re.match(r"(\d+)\.?r?(\d+)?", inc)
        key, rev = (m.group(1), int(m.group(2) or 1)) if m else (base, 1)
        row = dict(id=key, title=str(d["title"]).strip(), kind="aof" if fw else "cve", fw=fw, cves=in_title or cves,
                   bod=path.startswith("BOD-26-04/"), level=str(d.get("level") or "").lower() or None, status=d.get("status"),
                   date=day(d.get("date")), modified=day(d.get("modified")), sels=len(sel), vals=count_values(sel),
                   tactics=tactics_of(d.get("tags")), techs=len([t for t in d.get("tags") or [] if re.match(r"attack\.t\d", str(t).lower())]),
                   refs=len(d.get("references") or []), path=path, rev=rev)
        old = best.get(key)
        # 같은 규칙이 두 폴더에 있거나 개정판이 있으면 한 건으로 센다. BOD-26-04 표시는 유지
        if old:
            row["bod"] = row["bod"] or old["bod"]
            if (rev, row["modified"] or "") < (old["rev"], old["modified"] or ""):
                old["bod"] = row["bod"]
                continue
        best[key] = row
        if fw == "artex":
            groups = Counter()
            for k, v in sel.items():
                kind = {"keywords_sha256": "hash", "keywords_md5": "hash", "keywords_ips": "ip", "keywords_domains": "domain",
                        "keywords_other": "string"}.get(k, "behavior")
                groups[kind] += count_values(v)
            artex = dict(groups=dict(groups), fp=len(d.get("falsepositives") or []))
    rules = sorted(best.values(), key=lambda r: (r["date"] or "", r["id"]), reverse=True)
    for r in rules:
        r.pop("rev")
    return dict(repo=CISA, commit=sha, commit_date=stamp, rules=rules, artex=artex)


def collect_td():
    z = fetch_zip(TD)
    root, sha, stamp = zmeta(z)
    names = set(z.namelist())
    # 프레임워크별 규칙 수: 저장소가 생성해 둔 ATT&CK 범위 표
    cov, total = {}, None
    doc = text(z, root + "docs/attack-coverage.md") if root + "docs/attack-coverage.md" in names else ""
    m = re.search(r"([\d,]+) rules cover ([\d,]+) techniques", doc)
    if m:
        total = dict(rules=int(m.group(1).replace(",", "")), techniques=int(m.group(2).replace(",", "")))
    for line in doc.splitlines():
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        mm = re.match(r"\[([^\]]+)\]", c[0]) if c else None
        if mm and len(c) >= 9:
            num = lambda x: int(x.replace(",", "")) if x.replace(",", "").isdigit() else 0
            cov[mm.group(1)] = dict(rules=num(c[1]), techniques=num(c[2]), sigma=num(c[3]), sentinel=num(c[4]) + num(c[5]),
                                    suricata=num(c[6]), yara=num(c[7]), zeek=num(c[8]))
    # 지표: 건수만
    ioc = dict(total=0, types={}, conf={}, by_month={}, by_fw={}, last={})
    if root + "iocs/indicators.csv" in names:
        rows = list(csv.DictReader(io.StringIO(text(z, root + "iocs/indicators.csv"))))
        ioc["total"] = len(rows)
        ioc["types"] = dict(Counter(r.get("type") or "other" for r in rows).most_common())
        ioc["conf"] = dict(Counter(r.get("confidence") or "unknown" for r in rows))
        ioc["by_month"] = dict(sorted(Counter((day(r.get("reported")) or "")[:7] for r in rows if day(r.get("reported"))).items()))
        ioc["by_fw"] = dict(Counter(r.get("framework") or "" for r in rows))
        for r in rows:
            d = day(r.get("reported"))
            if d and d > ioc["last"].get(r.get("framework") or "", ""):
                ioc["last"][r.get("framework") or ""] = d
    # 노출된 공격 콘솔 수
    expo = []
    if root + "exposure/history.csv" in names:
        for r in csv.DictReader(io.StringIO(text(z, root + "exposure/history.csv"))):
            try:
                expo.append(dict(date=r["date"], fw=r["framework"], active=int(r["active_hosts"]), hosts=int(r["hosts"]), honeypots=int(r["honeypots"])))
            except Exception:
                pass
    # Sigma 규칙: 날짜, 전술, 로그 출처
    by_month, tact, src, levels, recent = Counter(), Counter(), Counter(), Counter(), []
    n_sigma = 0
    for name in z.namelist():
        p = name[len(root):]
        if not p.endswith(".yml") or "/sigma/" not in p or p.split("/")[0] not in ("frameworks", "behaviors", "general"):
            continue
        d = load_yaml(text(z, name))
        if not d or not d.get("title"):
            continue
        n_sigma += 1
        when = day(d.get("date"))
        if when:
            by_month[when] += 1
        for t in tactics_of(d.get("tags")):
            tact[t] += 1
        ls = d.get("logsource") or {}
        s = "correlation" if d.get("correlation") else (ls.get("service") if ls.get("product") in ("aws", "azure", "gcp", "m365") else None) or ls.get("category") or ls.get("product") or "other"
        src[str(s)] += 1
        levels[str(d.get("level") or "none")] += 1
        if p.split("/")[0] in ("behaviors", "general") and when:
            recent.append(dict(title=str(d["title"]).strip()[:120], date=when, level=str(d.get("level") or ""), path=p))
    recent.sort(key=lambda r: (r["date"], r["title"]), reverse=True)
    # 프레임워크 목록
    last_expo = max((e["date"] for e in expo), default=None)
    alias = {"hermes": "hermes-agent", "pentestswarm": "pentest-swarm-ai"}
    ex_now = {alias.get(e["fw"], e["fw"]): e for e in expo if e["date"] == last_expo}
    fws = []
    for d in sorted({n[len(root):].split("/")[1] for n in names if n.startswith(root + "frameworks/") and n.count("/") > 2}):
        title = d
        readme = root + f"frameworks/{d}/README.md"
        if readme in names:
            h = re.search(r"^#\s+(.+)$", text(z, readme), re.M)
            if h:
                title = re.sub(r"\s+(Detection Rules.*|Detections.*|Rules and IOCs.*|IOCs.*)$", "", h.group(1)).strip()
        c = cov.get(d, {})
        e = ex_now.get(d) or ex_now.get(d.replace("-", "")) or {}
        fws.append(dict(key=d, name=title, named=d in NAMED, rules=c.get("rules", 0), sigma=c.get("sigma", 0), suricata=c.get("suricata", 0),
                        yara=c.get("yara", 0), sentinel=c.get("sentinel", 0), techniques=c.get("techniques", 0),
                        iocs=ioc["by_fw"].get(d, 0), last=ioc["last"].get(d), active=e.get("active"), honeypots=e.get("honeypots")))
    ioc.pop("by_fw"); ioc.pop("last")
    # 변경 이력에서 출처와 날짜가 붙은 항목만: 최근 공격·방어 동향
    news, releases, ver = [], [], None
    if root + "CHANGELOG.md" in names:
        for line in text(z, root + "CHANGELOG.md").splitlines():
            h = re.match(r"^## (\d[\d.]*), (\w+) (\d{1,2}), (\d{4})", line)
            if h and h.group(2) in MONTHS:
                ver = h.group(1)
                releases.append(dict(v=ver, date="%s-%02d-%02d" % (h.group(4), MONTHS[h.group(2)], int(h.group(3)))))
                continue
            b = re.match(r"^- \*\*(.+?)\*\*\s*\(\[([^\]]+?), (\w+) (\d{1,2}), (\d{4})\]\((https?://[^)\s]+)\)", line)
            if b and b.group(3) in MONTHS:
                news.append(dict(title=re.sub(r"[`*]", "", b.group(1)).strip(" .:")[:140], source=b.group(2).strip()[:40],
                                 date="%s-%02d-%02d" % (b.group(5), MONTHS[b.group(3)], int(b.group(4))), url=b.group(6)))
    news.sort(key=lambda r: r["date"], reverse=True)
    return dict(repo=TD, commit=sha, commit_date=stamp, version=releases[0]["v"] if releases else None, releases=releases[:12],
                total=total, sigma=n_sigma, sigma_by_day=dict(sorted(by_month.items())), tactics={t: tact[t] for t in TACTICS if tact.get(t)},
                sources=dict(src.most_common(12)), levels=dict(levels), recent=recent[:12], frameworks=fws, ioc=ioc,
                exposure=dict(date=last_expo, rows=[e for e in expo if e["date"] == last_expo]), news=news[:30])


def main():
    old = {}
    if os.path.exists(OUT):
        old = json.load(open(OUT, encoding="utf-8"))
    out = dict(updated=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), status={})
    for key, fn in (("cisa", collect_cisa), ("td", collect_td)):
        try:
            out[key] = fn()
            out["status"][key] = "ok"
        except Exception as e:                      # 한쪽이 실패하면 지난 값을 유지한다
            out[key] = old.get(key)
            out["status"][key] = "failed: " + str(e)[:120]
            print(key, "failed:", e, file=sys.stderr)
    if not out.get("cisa") and not out.get("td"):
        sys.exit("both sources failed")
    json.dump(out, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    c, t = out.get("cisa") or {}, out.get("td") or {}
    print("cisa rules", len(c.get("rules") or []), "| td frameworks", len(t.get("frameworks") or []), "sigma", t.get("sigma"), "iocs", (t.get("ioc") or {}).get("total"), out["status"])


if __name__ == "__main__":
    main()
