# 미니 WAF와 허니팟 전환

작성일: **2026-11-26**. 제안서 §2 미니 WAF, §3 WAF 처리 기준, 공격 시나리오 ⑦·⑧을 구현한 내용이다.
코드: `services/waf.py`(규칙), `services/gateway.py`(분기), `services/events.py`(기록·횟수·전환 상태). 이벤트 형식은 [event-schema.md](event-schema.md)를 따른다.

## 1. 모드 (`WAF_MODE`)

gateway 환경변수로만 정한다. 요청 헤더·쿠키·쿼리로는 바꿀 수 없다. 기본값은 `monitor`이다.

| 모드 | 동작 | 쓰는 때 |
| --- | --- | --- |
| `off` | 검사하지 않음 | WAF를 끈 상태에서 코드 패치 효과만 검증 (제안서 §5 코드 패치) |
| `monitor` | 탐지해 `attack_detected`(`action: monitored`)로 기록만 하고 web으로 전달 | 시나리오 ①~⑥. 공격은 성공하고 흔적만 남음 |
| `block` | 일반 공격은 403 차단, 로그인 SQL Injection 반복은 3회차부터 허니팟 전환 | 시나리오 ⑦ 이후, 탐지율·차단율 측정 |

바꾸는 방법 (gateway만 다시 만든다):

```bash
sudo env WAF_MODE=block docker compose up -d --no-deps --force-recreate --wait gateway
sudo docker compose up -d --no-deps --force-recreate --wait gateway   # .env 또는 기본값(monitor)으로 복구
```

## 2. 요청 처리 순서

1. 기존 검사: `/healthz`, 신뢰 프록시(nginx)·요청 ID 확인
2. 본문을 한 번 읽어 크기 제한 확인 (검사와 전달에 같은 본문 사용)
3. `GATEWAY_TARGET=honeypot`이면 모든 요청을 허니팟으로 (점검용, `check_routes.sh`) — WAF 생략
4. 출발지 IP가 **전환 상태**면 허니팟으로 (탐지되면 `action: in_honeypot`으로 기록만)
5. `off`면 web으로 / 탐지 없으면 web으로 / `monitor`면 기록 후 web으로
6. `block`: 전환 대상 규칙은 `events.record_attack()`으로 횟수 집계 → 1·2회차 403, 3회차 이번 요청부터 허니팟. 일반 규칙은 항상 403

- 허니팟이 내려가 있으면 502이다. web으로 폴백하지 않는다.
- 403 차단 화면은 요청 ID만 보여 주고 규칙 내용은 노출하지 않는다.
- gateway 요청 로그의 `result`: `forwarded_to_web`, `forwarded_to_honeypot`, `blocked`, `rejected`(본문 오류), `backend_error`

## 3. 규칙

검사 대상은 경로, 쿼리 매개변수, `application/x-www-form-urlencoded` 폼 값, 멀티파트 본문 전체(업로드 파일명·내용)다. 쿠키·헤더는 검사하지 않는다.
값은 URL 디코딩을 최대 2회(이중 인코딩 대비) 한 뒤 소문자·공백 정리 후 검사한다.

| 규칙 ID | 공격 유형 | 적용 | 탐지 예 | 처리 |
| --- | --- | --- | --- | --- |
| `SQLI-LOGIN-001` | sql_injection | `POST /login`의 `username`·`password` | `prof1'--`, `admin' or '1'='1` | **허니팟 전환 대상** |
| `SQLI-002` | sql_injection | 모든 값 | `100 WHERE 1=1 --`, `union select`, `or 1=1` | 차단 |
| `XSS-001` | xss | 모든 값 | `<script`, `<img ... onerror=`, `javascript:` | 차단 |
| `PATH-001` | path_traversal | 모든 값 | `../`, `%252e%252e%252f`, `/etc/`, 업로드 파일명 `../data/x` | 차단 |

- **오탐 방지:** 작은따옴표 하나, `'A' or 'B'` 같은 일반 문장은 탐지하지 않는다. `or`·`and`는 뒤에 비교식이 올 때만 본다.
  따라서 로그인 화면 가이드의 "`'` 입력으로 SQL 오류 노출"은 WAF에 걸리지 않는다.
- **로그 보호:** 비밀번호 필드에서 탐지되면 `summary`는 값이 아니라 `password 필드`로 남는다.
- 전환 집계 키의 `account`는 `username`을 정규화한 값이다(`prof1'--` → `prof1`).

## 4. 전환 정책 (`events.py` 상수)

| 상수 | 값 | 의미 |
| --- | --- | --- |
| `WINDOW_SECONDS` | 300 | 같은 IP·계정·규칙의 탐지를 세는 시간창 |
| `DIVERT_THRESHOLD` | 3 | 전환 대상 규칙에서 이 횟수부터 허니팟 (1·2회차는 차단) |
| `DIVERT_SECONDS` | 1800 | IP 단위 전환 유지 시간 |

횟수에는 실제로 조치한 탐지(`blocked`·`diverted`)만 넣는다. `monitored`·`in_honeypot` 기록은 세지 않는다.

## 5. 시연 시 주의

- **전환은 IP 단위다.** 공격자와 같은 IP로 접속하는 사람도 30분 동안 허니팟으로 간다. 공격자와 방어자(교수·관리자)는 **다른 PC(다른 Tailscale IP)**로 시연한다.
- 허니팟 데이터는 시드 시점 값으로 고정된다. 시연 전에 두 서비스의 DB를 같은 상태로 맞춘다.
- 전환을 수동으로 해제하는 기능은 아직 없다. 필요하면 gateway의 `/data/events.sqlite3`에서 `diversions` 행을 지운다.

## 6. 검증

```bash
sudo docker compose exec -T gateway python < scripts/test_waf.py
```

- 규칙: 공격 요청 집합 11종 탐지(이중 인코딩·멀티파트 포함), 정상 요청 집합 7종 미탐지
- 흐름: 로그인 SQLi 403·403·허니팟, 전환 후 같은 IP의 정상 요청도 허니팟·다른 IP는 web, 일반 공격은 반복해도 전환 없음,
  정상 요청은 block 모드에서도 통과, monitor는 기록만 하고 횟수 미포함, off는 기록 없음, `GATEWAY_TARGET=honeypot`은 WAF 생략,
  비밀번호 값 미기록, 차단 화면에 규칙 미노출
- 가짜 백엔드와 `/tmp`의 임시 DB를 쓰므로 실제 데이터에 영향이 없다.
