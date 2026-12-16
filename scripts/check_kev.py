#!/usr/bin/env python3
"""CISA KEV 신규 등록 건을 확인해 CVSS 기준 이상이면 알림을 보내고 이력에 쌓는다.

  python scripts/check_kev.py          # 신규 건 확인, 알림 발송, 이력 저장
  python scripts/check_kev.py --test   # 설정된 채널로 시험 메시지만 발송

환경 변수 (필요한 채널만 설정)
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
  SLACK_WEBHOOK_URL
  DISCORD_WEBHOOK_URL
  SITE_URL   알림 끝에 붙일 이력 페이지 주소 (선택)
  MIN_CVSS   알림 기준 점수 (기본 7.0)

외부 패키지 없이 파이썬 기본 기능만 사용한다.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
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
MIN_CVSS = float(os.environ.get("MIN_CVSS", "7.0"))
USER_AGENT = "kev-alert/1.0"
CHUNK_LIMIT = 1800  # 디스코드 2000자 제한에 맞춘 메시지 분할 크기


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


def fetch_cvss(cve):
    """(점수, 버전, 출처) 반환. 레코드가 아직 없으면 (None, None, None).
    접속 오류로 확인하지 못한 경우에는 예외를 던져 다음 실행에서 다시 확인하게 한다."""
    _, year, num = cve.split("-")
    bucket = (num[:-3] or "0") + "xxx"
    last_error = None
    for template in CVE_URLS:
        url = template.format(year=year, bucket=bucket, cve=cve)
        try:
            return pick_cvss(get_json(url))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue  # 이 주소에는 아직 없음
            last_error = e
        except Exception as e:
            last_error = e
    if last_error:
        raise last_error
    return None, None, None


# ------------------------------------------------------------------ 저장
def load_history():
    if HISTORY_FILE.exists():
        return json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    return []


def save_history(items):
    items.sort(key=lambda i: (i["added"], i.get("cvss") or 0, i["cve"]), reverse=True)
    body = ",\n".join(json.dumps(i, ensure_ascii=False) for i in items)
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    HISTORY_FILE.write_text("[\n" + body + "\n]\n", encoding="utf-8")


def save_state(known, pending):
    state = {
        "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pending": sorted(pending),
        "known": sorted(known),
    }
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")


def to_item(v, score, ver, src):
    return {
        "cve": v["cveID"],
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
        "alertedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


# ------------------------------------------------------------------ 알림
def severity(score):
    if score is None:
        return "점수 미확정"
    return f"CVSS {score:.1f} " + ("CRITICAL" if score >= 9 else "HIGH")


def format_item(i):
    ransom = "악용 확인" if i["ransom"] == "Known" else "Unknown"
    return (
        f"■ {i['cve']} | {severity(i['cvss'])}\n"
        f"{i['vendor']} / {i['product']}\n"
        f"{i['name']}\n"
        f"패치 기한 {i['due']} | 랜섬웨어 {ransom}\n"
        f"https://nvd.nist.gov/vuln/detail/{i['cve']}"
    )


def build_messages(items):
    header = f"[KEV 신규 악용 취약점] {len(items)}건 (CVSS {MIN_CVSS:.1f}+)"
    blocks = [format_item(i) for i in items]
    site = os.environ.get("SITE_URL", "").strip()
    if site:
        blocks.append(f"이력 보기: {site}")

    messages, current = [], header
    for block in blocks:
        if len(current) + len(block) + 2 > CHUNK_LIMIT:
            messages.append(current)
            current = block
        else:
            current += "\n\n" + block
    messages.append(current)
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
        result.append(("디스코드", lambda text: post_json(env["DISCORD_WEBHOOK_URL"], {"content": text})))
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
        failed = send_all(["[KEV 알림] 시험 메시지입니다. 이 메시지가 보이면 채널 설정이 정상입니다."])
        return 1 if failed else 0

    vulns = fetch_kev()
    print(f"KEV 목록 {len(vulns)}건 확인")

    if not STATE_FILE.exists():
        # 최초 실행: 현재 목록을 기준선으로 저장하고 이후 추가분부터 알림
        save_state({v["cveID"] for v in vulns}, set())
        print("최초 실행이므로 현재 목록을 기준선으로 저장했습니다. 다음 실행부터 신규 건을 알립니다.")
        return 0

    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    known = set(state.get("known", []))
    pending = set(state.get("pending", []))
    history = load_history()
    by_cve = {i["cve"]: i for i in history}

    # 1) 점수 미확정으로 남아 있던 건 재확인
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

    # 2) 신규 등록 건 확인
    alerts = []
    for v in vulns:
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
        item = to_item(v, score, ver, src)
        history.append(item)
        alerts.append(item)
        print(f"{cve} {severity(score)} (알림 대상)")

    save_history(history)
    save_state(known, pending)

    if not alerts:
        print("신규 알림 대상 없음")
        return 0

    alerts.sort(key=lambda i: i.get("cvss") or 10, reverse=True)
    failed = send_all(build_messages(alerts))
    if failed:
        print("발송 실패 채널: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
