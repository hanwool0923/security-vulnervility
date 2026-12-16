# KEV 악용 취약점 알림

CISA KEV(악용 확인 취약점 목록)에 새로 등록된 취약점 중 CVSS 7.0 이상인 건을 1시간마다 확인하여
텔레그램, 슬랙, 디스코드로 알리고, 웹 화면에 이력을 누적한다.

## 구성 파일

| 파일 | 역할 |
|---|---|
| `index.html` | 웹 화면 (이력 조회) |
| `data/history.json` | 알림 이력. 웹 화면이 읽는 파일 |
| `data/state.json` | 이미 확인한 CVE 목록. 중복 알림 방지용 |
| `scripts/check_kev.py` | 감시 및 알림 스크립트 |
| `.github/workflows/kev-check.yml` | 1시간 간격 자동 실행 및 웹 화면 게시 설정 |

## 데이터 출처

- 악용 여부, 패치 기한, 랜섬웨어 항목: CISA KEV
- CVSS 점수: CVE 공식 레코드 (등록 기관 점수 우선, 없으면 CISA 보충 점수)
- 점수가 아직 없는 건은 "점수 미확정"으로 알리고, 이후 점수가 확정되면 이력에 반영한다.
  확정 점수가 7.0 미만이면 이력에서 제외한다.

## 설치 절차

### 1. GitHub 저장소 생성

1. https://github.com 에서 계정을 만들고 로그인한다.
2. 오른쪽 위 `+` > `New repository` 를 선택한다.
3. 저장소 이름을 입력하고(예: `kev-alert`) `Public` 을 선택한 뒤 생성한다.
   무료 계정에서 웹 화면(GitHub Pages)을 쓰려면 공개 저장소여야 한다.

### 2. 파일 올리기

1. 압축을 푼 폴더 안의 모든 파일과 폴더를 저장소 화면의 `uploading an existing file` 영역에 끌어다 놓는다.
2. `.github` 폴더는 숨김 폴더이므로 탐색기에서 숨김 항목 표시를 켠 뒤 함께 올린다.
3. `Commit changes` 를 누른다.

### 3. 웹 화면 게시 설정

1. 저장소의 `Settings` > `Pages` 로 이동한다.
2. `Build and deployment` 의 `Source` 를 `GitHub Actions` 로 바꾼다.
3. 게시가 끝나면 접속 주소는 `https://계정이름.github.io/저장소이름/` 이다.

### 4. 알림 채널 등록

`Settings` > `Secrets and variables` > `Actions` > `New repository secret` 에서 사용할 채널만 등록한다.

| 이름 | 값 |
|---|---|
| `TELEGRAM_BOT_TOKEN` | 텔레그램 봇 토큰 |
| `TELEGRAM_CHAT_ID` | 알림을 받을 대화방 ID |
| `SLACK_WEBHOOK_URL` | 슬랙 수신 웹훅 주소 |
| `DISCORD_WEBHOOK_URL` | 디스코드 웹훅 주소 |

같은 화면의 `Variables` 탭에 `SITE_URL` (3단계의 접속 주소)을 등록하면 알림 끝에 이력 페이지 링크가 붙는다.

**텔레그램**

1. 텔레그램에서 `@BotFather` 와 대화를 열고 `/newbot` 을 보내 봇을 만든다. 발급된 토큰이 `TELEGRAM_BOT_TOKEN` 이다.
2. 만든 봇과 대화를 열고 아무 메시지나 보낸다. 단체방으로 받으려면 봇을 그 방에 초대한 뒤 메시지를 보낸다.
3. 브라우저에서 `https://api.telegram.org/bot토큰/getUpdates` 를 열어 `"chat":{"id":숫자` 의 숫자를 확인한다. 이 값이 `TELEGRAM_CHAT_ID` 이다.

**슬랙**

1. https://api.slack.com/apps 에서 `Create New App` > `From scratch` 로 앱을 만든다.
2. `Incoming Webhooks` 를 켜고 `Add New Webhook to Workspace` 로 채널을 고른다.
3. 생성된 `https://hooks.slack.com/services/...` 주소가 `SLACK_WEBHOOK_URL` 이다.

**디스코드**

1. 알림을 받을 채널의 `채널 편집` > `연동` > `웹후크` > `새 웹후크` 를 선택한다.
2. `웹후크 URL 복사` 로 얻은 주소가 `DISCORD_WEBHOOK_URL` 이다.

### 5. 동작 확인

1. 저장소의 `Actions` 탭에서 `KEV 확인 및 알림` 을 선택하고 `Run workflow` 를 누른다.
2. 실행 기록이 초록색으로 끝나면 정상이다. 신규 건이 없으면 알림은 오지 않는다.
3. 채널 설정만 따로 확인하려면 PC에서 아래와 같이 시험 메시지를 보낸다.

```
set TELEGRAM_BOT_TOKEN=토큰
set TELEGRAM_CHAT_ID=대화방ID
python scripts\check_kev.py --test
```

## 운영 참고

- 확인 주기는 `.github/workflows/kev-check.yml` 의 `cron` 값으로 바꾼다. GitHub 사정에 따라 실행이 수 분에서 수십 분 늦어질 수 있다.
- 알림 기준 점수는 워크플로의 `env` 에 `MIN_CVSS: "8.0"` 처럼 추가하여 바꾼다.
- 웹훅 주소와 토큰은 Secrets 에만 저장한다. 파일에 직접 적어 올리면 공개 저장소에서 누구나 볼 수 있다.
- 저장소에 60일간 변경이 없으면 GitHub가 예약 실행을 멈출 수 있다. 이 경우 `Actions` 탭에서 다시 켠다.
- 알림 발송이 실패하면 해당 실행이 빨간색으로 표시된다. 이력은 저장되므로 같은 건이 다시 발송되지는 않는다.
