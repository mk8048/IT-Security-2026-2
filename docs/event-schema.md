# 보안 이벤트 형식

작성일: **2026-11-26**. 제안서 §4 로그 기록 요구사항을 구현하기 위한 공통 이벤트 형식이다.
gateway 이벤트와 앱 이벤트는 구현되어 있다(`services/events.py`, `services/audit.py`의 `emit()`).
사고 대응·관리자 화면은 이 형식을 따라 추가한다.

## 1. 원칙

- **한 줄에 JSON 하나**로 stdout에 남긴다. 기존 요청 로그(`audit()`의 `http_request`)와 같은 필드 이름을 쓴다.
  `scripts/check_infra.py`가 이 형식으로 요청 ID 연결과 비밀 값 미기록을 검사하므로 기존 필드를 바꾸지 않는다.
- **비밀번호·쿠키·Authorization·세션 토큰 원문은 어떤 필드에도 넣지 않는다.** 공격 문자열이 비밀번호 필드에 있어도 값은 남기지 않는다.
- 의심 입력은 `summary`에만 남기고 **100자로 제한**하며 제어 문자를 공백으로 바꾼다. 화면 출력 인코딩은 조회 화면(8단계)에서 한다.
- 출발지 IP는 신뢰 경로에서 재설정된 값만 쓴다. gateway는 nginx가 덮어쓴 `X-Forwarded-For`, 앱은 `auth.client_ip()`를 쓴다.
- **앱(web·honeypot)은 gateway로 이벤트를 보내지 않는다.** 앱→gateway 접속은 격리상 막혀 있어야 하며(`check_infra.py`가 허니팟에서 검사), 수신 경로를 만들면 이벤트 위조 통로가 된다.
  각 서비스는 **자기 볼륨의 `/data/events.sqlite3`**와 stdout에 남긴다. 여러 서비스의 이벤트를 모아 보는 방법은 8단계에서 gateway→앱 방향으로 설계한다.
- 앱 이벤트 DB는 앱 DB(`app.sqlite3`)와 다른 파일이라 **시연용 DB 초기화(`reset_db`)를 해도 이벤트가 남는다.**
- 관리자 대응 이벤트는 정상 앱의 관리자 화면에서 조회하며, gateway 이벤트는 gateway 로그와 별도 저장소에 남는다.
- **한계:** 앱 이벤트 DB는 앱의 `/data`에 있어 취약 버전에서는 Path Traversal(읽기)과 업로드 경로 이탈(쓰기)로 읽거나 덮어쓸 수 있다.
  gateway 이벤트는 앱에서 닿지 않는다. 분석 시 앱 이벤트는 변조 가능성이 있다는 점을 고려한다.

## 2. 필드

| 구분 | 필드 | 설명 |
| --- | --- | --- |
| 공통 | `timestamp` | ISO 8601 UTC |
| | `request_id` | nginx가 발급한 32자 요청 ID (같은 요청의 nginx·gateway·앱 로그를 연결) |
| | `service` | `nginx`, `gateway`, `web`, `honeypot` |
| | `event_type` | 아래 §3 |
| 요청 | `source_ip`, `method`, `path`(200자), `status`, `result` | `status`는 HTTP 응답 코드, `result`는 처리 결과 |
| 인증 | `account`, `auth_result`, `user_id`, `role` | `account`는 입력 아이디를 정규화한 값, `user_id`·`role`은 서버가 실제로 로그인시킨 계정 |
| 공격 탐지 | `account` | 공격 문자열에서 앞쪽의 아이디 문자(`[A-Za-z0-9_]`, 최대 20자)만 남긴 값. 예: `prof1'--` → `prof1` |
| | `rule_id` | 탐지 규칙 ID (7단계에서 정의) |
| | `attack_type` | 예: `sql_injection`, `xss`, `path_traversal` |
| | `action` | `blocked`, `diverted` |
| | `summary` | 의심 입력 요약 (100자) |
| 성적 변경 | `target`, `old_value`, `new_value` | `target`은 `학생아이디/과목코드`. 새 성적 등록은 `old_value`를 `null`로 둔다 |
| 사고 대응 | `actor`, `reason` | 4단계 (컬럼만 준비됨) |

`events.record()`는 위 필드 외의 키(예: `password`)를 받으면 `ValueError`로 거부한다. 문자열 값은 100자로 자른다.

## 3. 이벤트 종류

| `event_type` | 기록 주체 | 상태 |
| --- | --- | --- | --- |
| `http_request` | nginx·gateway·앱 | 구현됨 |
| `attack_detected` | gateway | 저장소 구현됨, WAF 연결은 7단계 |
| `honeypot_diverted` | gateway | 저장소 구현됨, WAF 연결은 7단계 |
| `login_attempt` | 앱 | 구현됨 |
| `access_denied` | 앱 | 구현됨 |
| `grade_changed` | 앱 | 구현됨 |
| `file_downloaded` | 앱 | 구현됨 |
| `post_created` | 앱 | 구현됨 |
| `honeypot_activity` | 허니팟 | 구현됨 |
| `session_revoked`, `grade_restored`, `ip_blocked`, `ip_unblocked`, `grade_correction_approved` | 앱 | 관리자 대응 화면에서 기록 |

### 앱 이벤트 기록 위치

| `event_type` | 위치 | 남기는 값 |
| --- | --- | --- |
| `login_attempt` | `auth.py` `login()` | `auth_result`(success·fail·error), `account`, `summary`(입력 아이디 원문). 성공 시 `user_id`·`role`과 `result`: 입력 아이디 원문과 실제 계정이 다르면 `account_mismatch`(SQL Injection 우회 흔적, 예: `admin'--`→`admin`) |
| `grade_changed` | `grades.py` `update_grade()` | 커밋된 변경을 **행마다** 기록(`100 WHERE 1=1 --`면 바뀐 행 수만큼). `target`, `old_value`, `new_value`, `summary`(입력 점수). 실패 시 `result: error` |
| `access_denied` | `app.py` `record_security_events()` | 모든 403 응답. 라우트를 추가해도 자동 기록 |
| `file_downloaded` | `app.py` `record_security_events()` | `summary`(요청 파일명, 경로 조작 포함), `result`(success·not_found·bad_request·error) — 시나리오 ① |
| `post_created` | `app.py` `record_security_events()` | `target`(`post:ID`), `summary`(본문 100자) — 시나리오 ③ |
| `honeypot_activity` | `app.py` `record_security_events()` | 허니팟의 모든 요청. `action`(엔드포인트), `summary`(로그인 아이디·파일명·점수·글 제목 중 해당 값, 비밀번호 제외) |

허니팟에서는 `honeypot_activity`와 함께 `login_attempt`·`grade_changed` 등도 같은 규칙으로 남는다.

## 4. gateway 저장소 (`services/events.py`)

- 위치: gateway 볼륨의 `/data/events.sqlite3` (WAL 모드). Gunicorn 워커 2개가 횟수와 전환 상태를 공유하기 위해 메모리가 아니라 DB에 둔다.
- `events` 테이블: §2의 공격 탐지 필드 + 집계용 `ts`(UNIX 초). `(source_ip, account, rule_id, ts)` 인덱스.
- `diversions` 테이블: IP 단위 허니팟 전환 상태(`source_ip`, `account`, `rule_id`, `started_at`, `expires_at`).
- 시나리오 ⑦ 정책 (`events.py` 상수):

| 상수 | 값 | 의미 |
| --- | --- | --- |
| `WINDOW_SECONDS` | 300 | 같은 IP·계정·규칙의 탐지를 세는 시간창 (5분) |
| `DIVERT_THRESHOLD` | 3 | 이 횟수부터 허니팟 전환 (1·2회차는 차단). 차단된 시도도 횟수에 포함 |
| `DIVERT_SECONDS` | 1800 | 전환 유지 시간 (30분) |

- 함수:
  - `record_attack(environ, rule_id=, attack_type=, account=, summary=)` → `(횟수, "blocked"|"diverted")`. 기록·집계·전환 등록을 한 트랜잭션으로 처리한다.
  - `is_diverted(source_ip)` → 전환 상태 여부. 7단계에서 전환된 IP의 이후 요청을 허니팟으로 보내는 데 쓴다.
  - `normalize_account(value)`, `summarize(value)`.

## 5. 예시

```json
{"timestamp": "2026-11-26T07:10:00+00:00", "request_id": "5c1e...", "service": "gateway",
 "event_type": "attack_detected", "source_ip": "100.64.0.12", "method": "POST", "path": "/login",
 "account": "prof1", "rule_id": "SQLI-LOGIN-001", "attack_type": "sql_injection",
 "action": "blocked", "summary": "prof1'--"}
```

## 6. 검증

- `docker compose -f compose.yaml exec -T gateway python < scripts/test_events.py` — 아이디 정규화, 요약 길이 제한, 1·2회차 차단·3회차 전환, 5분 시간창과 키 분리, 전환 만료,
  로그·DB에 쿠키·토큰 미기록, 프로세스 2개 동시 기록 시 횟수 정확성.
- `docker compose -f compose.yaml exec -T web python < scripts/test_app_events.py` (honeypot도 같은 명령) — 정상 로그인·잘못된 비밀번호, 비밀번호 미기록, 권한 거부,
  정상 성적 변경과 패치판의 점수 범위 검증, 파일 다운로드, 글 작성, 허니팟 한정 행위 기록, DB 초기화 후 이벤트 유지, 금지 필드 거부, 기존 DB의 컬럼 마이그레이션.
- 두 테스트 모두 실제 `/data`가 아니라 `/tmp`의 임시 DB를 쓴다.
- `docker compose -f compose.yaml exec -T web python < scripts/test_admin_response.py` — 관리자 이벤트 조회, 세션 폐기 경로, 성적 최초 기록 복구, 다른 관리자 접속을 통한 IP 차단 해제를 확인한다.
- 학생 정정 요청은 `GET /admin/grade-corrections`에서 승인 전 대기하고, 승인 후 성적·`grade_history`·`grade_correction_approved` 이벤트가 함께 갱신된다.
