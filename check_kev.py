#!/usr/bin/env python3
"""보안 취약점 감시: 두 가지를 확인해 알림을 보내고 이력에 쌓는다.

  1) CISA KEV 신규 등록 건 (악용 확인)      기준: CVSS 7.0 이상
  2) 새로 공개된 CVE 전체 (악용 여부 무관)   기준: CVSS 9.0 이상

  python scripts/check_kev.py          # 확인, 알림 발송, 이력 저장
  python scripts/check_kev.py --test   # 설정된 채널로 시험 메시지만 발송

환경 변수 (필요한 채널만 설정)
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
  SLACK_WEBHOOK_URL
  DISCORD_WEBHOOK_URL
  SITE_URL       알림 끝에 붙일 이력 페이지 주소 (선택)
  MIN_CVSS       KEV 알림 기준 점수 (기본 7.0)
  NEW_MIN_CVSS   신규 CVE 알림 기준 점수 (기본 9.0)

외부 패키지 없이 파이썬 기본 기능만 사용한다.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HISTORY_FILE = ROOT / "data" / "history.json"
STATE_FILE = ROOT / "data" / "state.json"

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # CISA 공식 GitHub 미러 (위 주소 접속 실패 시 사용)
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
CVE_URLS = [
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json",
    "https://cveawg.mitre.org/api/cve/{cve}",
]
# CVE 공식 저장소의 변경 기록 (최근 30일간 새로 공개되거나 수정된 CVE 목록)
DELTA_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"

MIN_CVSS = float(os.environ.get("MIN_CVSS") or "7.0")
NEW_MIN_CVSS = float(os.environ.get("NEW_MIN_CVSS") or "9.0")
NEW_MAX_AGE_DAYS = 30      # 공개된 지 이 기간이 지난 CVE는 신규로 보지 않음
NEW_RETENTION_DAYS = 30    # 신규 CVE 이력 보관 기간 (KEV 이력은 계속 보관)
SEED_DAYS = 7              # 최초 실행 시 거슬러 올라가 이력에 채울 기간
MAX_ALERT_ITEMS = 25       # 한 번에 상세 알림을 보낼 최대 건수
USER_AGENT = "kev-alert/1.1"
CHUNK_LIMIT = 1800         # 디스코드 2000자 제한에 맞춘 메시지 분할 크기


def now_utc():
    return datetime.now(timezone.utc)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ HTTP
def get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_json(url, payload, timeout=20):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp.read()


# ------------------------------------------------------------------ 데이터 수집
def fetch_kev():
    last_error = None
    for url in KEV_URLS:
        try:
            return get_json(url, timeout=60)["vulnerabilities"]
        except Exception as e:  # 다음 주소로 재시도
            last_error = e
            print(f"KEV 목록 접속 실패, 다음 주소 시도: {type(e).__name__}")
    raise RuntimeError(f"KEV 목록을 받지 못했습니다: {last_error}")


def pick_cvss(record):
    """CVE 레코드에서 CVSS 점수를 고른다. 등록 기관(CNA) 점수 우선, 없으면 CISA 등 보충 점수."""
    order = [("cvssV3_1", "3.1"), ("cvssV4_0", "4.0"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")]
    containers = record.get("containers", {})
    sources = [("CNA", containers.get("cna", {}))]
    for adp in containers.get("adp", []) or []:
        name = adp.get("title") or adp.get("providerMetadata", {}).get("shortName") or "ADP"
        sources.append((name, adp))

    candidates = []
    for src_rank, (name, cont) in enumerate(sources):
        for metric in cont.get("metrics", []) or []:
            for ver_rank, (key, ver) in enumerate(order):
                score = (metric.get(key) or {}).get("baseScore")
                if score is not None:
                    candidates.append((ver_rank, src_rank, float(score), ver, name))
    if not candidates:
        return None, None, None
    candidates.sort(key=lambda c: (c[0], c[1]))
    _, _, score, ver, name = candidates[0]
    return score, ver, name


def fetch_record(cve):
    """CVE 레코드 반환. 아직 없으면 None. 접속 오류는 예외로 올려 다음 실행에서 재확인한다."""
    _, year, num = cve.split("-")
    bucket = (num[:-3] or "0") + "xxx"
    last_error = None
    for template in CVE_URLS:
        url = template.format(year=year, bucket=bucket, cve=cve)
        try:
            return get_json(url)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue  # 이 주소에는 아직 없음
            last_error = e
        except Exception as e:
            last_error = e
    if last_error:
        raise last_error
    return None


def fetch_cvss(cve):
    record = fetch_record(cve)
    return pick_cvss(record) if record else (None, None, None)


# ------------------------------------------------------------------ 저장
def load_history():
    if HISTORY_FILE.exists():
        return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    return []


def save_history(items):
    cutoff = (now_utc() - timedelta(days=NEW_RETENTION_DAYS)).strftime("%Y-%m-%d")
    items = [i for i in items if i.get("kev", True) or i["added"] >= cutoff]
    items.sort(key=lambda i: (i["added"], i.get("cvss") or 0, i["cve"]), reverse=True)
    body = ",\n".join(json.dumps(i, ensure_ascii=False) for i in items)
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    HISTORY_FILE.write_text("[\n" + body + "\n]\n", encoding="utf-8")


def save_state(known, pending, new_cursor):
    state = {
        "checkedAt": stamp(now_utc()),
        "newCursor": new_cursor,
        "pending": sorted(pending),
        "known": sorted(known),
    }
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")


def kev_item(v, score, ver, src):
    return {
        "cve": v["cveID"],
        "kev": True,
        "added": v["dateAdded"],
        "vendor": v.get("vendorProject", ""),
        "product": v.get("product", ""),
        "name": v.get("vulnerabilityName", ""),
        "desc": v.get("shortDescription", ""),
        "due": v.get("dueDate", ""),
        "ransom": v.get("knownRansomwareCampaignUse", "Unknown"),
        "cvss": score,
        "cvssVer": ver,
        "cvssSrc": src,
        "alertedAt": stamp(now_utc()),
    }


def clean(text, limit):
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def affected_versions(aff):
    parts = []
    for v in aff.get("versions") or []:
        if v.get("status") != "affected":
            continue
        start = str(v.get("version") or "")
        first = "" if start in ("", "0", "*", "unspecified", "n/a") else start
        if v.get("lessThan"):
            parts.append((f"{first} 이상 " if first else "") + f"{v['lessThan']} 미만")
        elif v.get("lessThanOrEqual"):
            parts.append((f"{first} ~ " if first else "") + f"{v['lessThanOrEqual']} 이하")
        elif first:
            parts.append(first)
    text = ", ".join(parts[:5])
    if len(parts) > 5:
        text += f" 외 {len(parts) - 5}건"
    return clean(text, 200)


def new_item(record, score, ver, src):
    meta = record.get("cveMetadata", {})
    cna = record.get("containers", {}).get("cna", {})
    aff = (cna.get("affected") or [{}])[0]
    descs = cna.get("descriptions") or []
    desc = next((d.get("value") for d in descs if str(d.get("lang", "")).lower().startswith("en")), None)
    desc = clean(desc or (descs[0].get("value") if descs else ""), 320)
    vendor = aff.get("vendor") or ""
    product = aff.get("product") or aff.get("packageName") or ""
    if vendor.lower() in ("n/a", "unknown"):
        vendor = ""
    if product.lower() in ("n/a", "unknown"):
        product = ""
    refs = [r.get("url") for r in (cna.get("references") or []) if r.get("url")][:2]
    return {
        "cve": meta.get("cveId"),
        "kev": False,
        "added": (meta.get("datePublished") or "")[:10],
        "vendor": vendor,
        "product": product,
        "name": clean(cna.get("title") or "", 120),
        "desc": desc,
        "due": "",
        "ransom": "",
        "cvss": score,
        "cvssVer": ver,
        "cvssSrc": src,
        "affected": affected_versions(aff),
        "refs": refs,
        "alertedAt": stamp(now_utc()),
    }


# ------------------------------------------------------------------ 신규 CVE 수집
def collect_new_cves(cursor, by_cve):
    """변경 기록에서 cursor 이후 공개·수정된 CVE 중 기준 점수 이상인 것을 모은다.
    반환: (항목 목록, 새 cursor). 확인에 실패하면 cursor를 그대로 돌려 다음 실행에서 다시 본다."""
    try:
        log = get_json(DELTA_URL, timeout=180)
    except Exception as e:
        print(f"CVE 변경 기록 접속 실패, 다음 실행에서 재시도: {type(e).__name__}")
        return [], cursor

    since = cursor or (now_utc() - timedelta(days=SEED_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    min_year = now_utc().year - 1
    targets = {}
    newest = since
    for entry in log:
        fetched = entry.get("fetchTime", "")
        if fetched <= since:
            continue
        newest = max(newest, fetched)
        for c in (entry.get("new") or []) + (entry.get("updated") or []):
            cve = c.get("cveId", "")
            try:
                year = int(cve.split("-")[1])
            except (IndexError, ValueError):
                continue
            if year < min_year or not c.get("githubLink"):
                continue
            existing = by_cve.get(cve)
            if existing and (existing.get("kev", True) or existing.get("cvss") is not None):
                continue  # 이미 이력에 있음
            targets[cve] = c["githubLink"]

    print(f"신규·수정 CVE {len(targets)}건 확인 대상")
    if not targets:
        return [], newest

    def load(pair):
        cve, url = pair
        for _ in range(2):
            try:
                return cve, get_json(url)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return cve, None
            except Exception:
                pass
        return cve, False  # 확인 실패

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(load, targets.items()))

    failed = sum(1 for _, r in results if r is False)
    oldest_ok = (now_utc() - timedelta(days=NEW_MAX_AGE_DAYS)).strftime("%Y-%m-%d")
    items = []
    for cve, record in results:
        if not record:
            continue
        meta = record.get("cveMetadata", {})
        if meta.get("state") != "PUBLISHED":
            continue
        published = (meta.get("datePublished") or "")[:10]
        if not published or published < oldest_ok:
            continue
        score, ver, src = pick_cvss(record)
        if score is None or score < NEW_MIN_CVSS:
            continue
        items.append(new_item(record, score, ver, src))

    if failed:
        print(f"{failed}건 확인 실패, 다음 실행에서 같은 구간을 다시 확인합니다.")
        return items, cursor
    return items, newest


# ------------------------------------------------------------------ 알림
def severity(score):
    if score is None:
        return "점수 미확정"
    return f"CVSS {score:.1f} " + ("CRITICAL" if score >= 9 else "HIGH")


def nvd_link(cve):
    return f"https://nvd.nist.gov/vuln/detail/{cve}"


def format_kev(i):
    ransom = "악용 확인" if i["ransom"] == "Known" else "Unknown"
    return (
        f"■ {i['cve']} | {severity(i['cvss'])}\n"
        f"{i['vendor']} / {i['product']}\n"
        f"{i['name']}\n"
        f"패치 기한 {i['due']} | 랜섬웨어 {ransom}\n"
        f"{nvd_link(i['cve'])}"
    )


def format_new(i):
    target = " / ".join(p for p in (i["vendor"], i["product"]) if p) or "제품 정보 없음"
    lines = [f"■ {i['cve']} | {severity(i['cvss'])}", target, i["name"] or clean(i["desc"], 120)]
    if i.get("affected"):
        lines.append(f"영향 버전: {i['affected']}")
    lines.append(nvd_link(i["cve"]))
    return "\n".join(lines)


def pack(header, blocks):
    messages, current = [], header
    for block in blocks:
        if len(current) + len(block) + 2 > CHUNK_LIMIT:
            messages.append(current)
            current = block
        else:
            current += "\n\n" + block
    messages.append(current)
    return messages


def build_messages(kev_alerts, new_alerts):
    messages = []
    site = os.environ.get("SITE_URL", "").strip()
    if kev_alerts:
        header = f"[KEV 악용 확인 취약점] {len(kev_alerts)}건 (CVSS {MIN_CVSS:.1f}+)"
        messages += pack(header, [format_kev(i) for i in kev_alerts])
    if new_alerts:
        header = f"[신규 CRITICAL 취약점] {len(new_alerts)}건 (CVSS {NEW_MIN_CVSS:.1f}+, 악용 미확인)"
        shown = new_alerts[:MAX_ALERT_ITEMS]
        blocks = [format_new(i) for i in shown]
        if len(new_alerts) > len(shown):
            blocks.append(f"외 {len(new_alerts) - len(shown)}건은 이력 페이지에서 확인")
        messages += pack(header, blocks)
    if site and messages:
        messages[-1] += f"\n\n이력 보기: {site}"
    return messages


def channels():
    env = {k: os.environ.get(k, "").strip() for k in (
        "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "SLACK_WEBHOOK_URL", "DISCORD_WEBHOOK_URL")}
    result = []
    if env["TELEGRAM_BOT_TOKEN"] and env["TELEGRAM_CHAT_ID"]:
        url = f"https://api.telegram.org/bot{env['TELEGRAM_BOT_TOKEN']}/sendMessage"
        result.append(("텔레그램", lambda text: post_json(url, {
            "chat_id": env["TELEGRAM_CHAT_ID"], "text": text, "disable_web_page_preview": True})))
    if env["SLACK_WEBHOOK_URL"]:
        result.append(("슬랙", lambda text: post_json(env["SLACK_WEBHOOK_URL"], {"text": text})))
    if env["DISCORD_WEBHOOK_URL"]:
        # flags 4: 링크 미리보기 숨김
        result.append(("디스코드", lambda text: post_json(
            env["DISCORD_WEBHOOK_URL"], {"content": text, "flags": 4})))
    return result


def send_all(messages):
    """설정된 모든 채널로 발송. 실패한 채널 이름 목록을 반환."""
    targets = channels()
    if not targets:
        print("설정된 알림 채널이 없어 메시지를 화면에만 출력합니다.\n")
        for m in messages:
            print(m + "\n")
        return []
    failed = []
    for name, send in targets:
        try:
            for m in messages:
                send(m)
            print(f"{name} 발송 완료 ({len(messages)}개 메시지)")
        except Exception as e:
            # 주소에 토큰이 들어 있으므로 오류 종류만 기록
            code = getattr(e, "code", "")
            print(f"{name} 발송 실패: {type(e).__name__} {code}")
            failed.append(name)
    return failed


# ------------------------------------------------------------------ 실행
def main():
    if "--test" in sys.argv:
        failed = send_all(["[취약점 알림] 시험 메시지입니다. 이 메시지가 보이면 채널 설정이 정상입니다."])
        return 1 if failed else 0

    vulns = fetch_kev()
    print(f"KEV 목록 {len(vulns)}건 확인")

    history = load_history()
    by_cve = {i["cve"]: i for i in history}

    if STATE_FILE.exists():
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        known = set(state.get("known", []))
        pending = set(state.get("pending", []))
        cursor = state.get("newCursor")
        kev_baseline = False
    else:
        # 최초 실행: 현재 KEV 목록을 기준선으로 삼고 이후 추가분부터 알림
        known = {v["cveID"] for v in vulns}
        pending, cursor, kev_baseline = set(), None, True
        print("최초 실행이므로 현재 KEV 목록을 기준선으로 저장합니다.")

    # 1) 점수 미확정으로 남아 있던 KEV 건 재확인
    for cve in sorted(pending):
        try:
            score, ver, src = fetch_cvss(cve)
        except Exception as e:
            print(f"{cve} 점수 재확인 실패, 다음 실행에서 재시도: {type(e).__name__}")
            continue
        if score is None:
            continue
        pending.discard(cve)
        if score >= MIN_CVSS:
            if cve in by_cve:
                by_cve[cve].update({"cvss": score, "cvssVer": ver, "cvssSrc": src})
            print(f"{cve} 점수 확정: {score}")
        else:
            history = [i for i in history if i["cve"] != cve]
            by_cve.pop(cve, None)
            print(f"{cve} 점수 확정: {score} (기준 미만, 이력에서 제외)")

    # 2) KEV 신규 등록 건 확인
    kev_alerts = []
    for v in ([] if kev_baseline else vulns):
        cve = v["cveID"]
        if cve in known:
            continue
        try:
            score, ver, src = fetch_cvss(cve)
        except Exception as e:
            print(f"{cve} 점수 확인 실패, 다음 실행에서 재시도: {type(e).__name__}")
            continue
        known.add(cve)
        if score is not None and score < MIN_CVSS:
            print(f"{cve} CVSS {score} (기준 미만, 알림 제외)")
            continue
        if score is None:
            pending.add(cve)
        item = kev_item(v, score, ver, src)
        if cve in by_cve:
            # 신규 CVE로 이미 이력에 있던 건이 KEV에 등록된 경우: 같은 줄을 KEV 건으로 갱신
            by_cve[cve].clear()
            by_cve[cve].update(item)
        else:
            history.append(item)
            by_cve[cve] = item
        kev_alerts.append(item)
        print(f"{cve} {severity(score)} (KEV 알림 대상)")

    # 3) 새로 공개된 CVE 확인
    first_new_run = cursor is None
    new_items, cursor = collect_new_cves(cursor, by_cve)
    new_alerts = []
    for item in new_items:
        if item["cve"] in by_cve:
            continue
        history.append(item)
        by_cve[item["cve"]] = item
        new_alerts.append(item)
    if first_new_run:
        print(f"신규 CVE 최초 실행: 최근 {SEED_DAYS}일분 {len(new_alerts)}건을 알림 없이 이력에 채웠습니다.")
        new_alerts = []
    else:
        print(f"신규 CVE 알림 대상 {len(new_alerts)}건")

    save_history(history)
    save_state(known, pending, cursor)

    if not kev_alerts and not new_alerts:
        print("신규 알림 대상 없음")
        return 0

    kev_alerts.sort(key=lambda i: i.get("cvss") or 10, reverse=True)
    new_alerts.sort(key=lambda i: i.get("cvss") or 0, reverse=True)
    failed = send_all(build_messages(kev_alerts, new_alerts))
    if failed:
        print("발송 실패 채널: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
