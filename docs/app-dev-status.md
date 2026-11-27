# 애플리케이션 개발 현황 (취약 버전)

작성일: **2026-11-18**, 갱신: **2026-11-26**. 1단계 인프라 이후 진행한 웹 애플리케이션과 보안 기능(허니팟 분리·감사 로거·미니 WAF)의 현재 상태를 팀원이 확인하도록 정리한 문서다.
인프라 구성은 [infra-status.md](infra-status.md), 운영 방법은 [runbook.md](runbook.md), 남은 작업과 단계 번호는 [roadmap.md](roadmap.md)를 따른다.

앱 코드는 취약점 재현용 "취약 버전" 하나뿐이다. 패치 버전(단계별 패치 스위치)은 아직 없다(로드맵 5단계).
WAF는 기본 `monitor` 모드라 공격을 막지 않고 기록만 하므로, 기본 상태에서 아래 취약점은 모두 재현된다.

## 1. 검증 환경과 범위

- 개발·검증은 개인 PC의 로컬 Docker Desktop(Windows)에서 `127.0.0.1:8080` → nginx → gateway → 앱의 실제 경로로 수행했다.
  프로젝트 VM(`team-security`), Tailscale 경로, 다른 팀원 PC에서는 **아직 검증하지 않았다.**
- 자동 테스트 4종이 있다(§5). `check_infra.py`·`check_routes.sh`는 이 PC에 `sudo`가 없어 그 부분만 뺀 사본으로 실행해 모두 PASS했다.
- 브라우저 화면 모양은 일부(XSS `alert` 실행)만 직접 확인했고, 나머지는 응답 HTML로 확인했다.

## 2. 구현 현황

| 구분 | 내용 | 커밋 |
| --- | --- | --- |
| 앱 기반 | SQLite 스키마·시드, 회원가입, 서버 측 세션 로그인, 역할 검사 | `eb0f087`, `2d199de` |
| 성적 | 성적 조회(학생)·목록/수정(교수), 변경 이력 기록 | `20c217b` |
| 게시판 | 게시판 (저장형 XSS 재현) | `b9ff8e8` |
| 파일 | 파일 조회/다운로드 (Path Traversal 재현) | `365b8cf` |
| 화면 | 역할별 메뉴·홈 화면, 교수용 과목 목록 | `b8246a5` |
| 자료 등록 | 게시판 첨부(로그인 사용자), 자료실 업로드(교수·관리자) | `4b5adc7` |
| 시연 지원 | 로그인 화면의 시연용 DB 초기화, 취약점 재현 가이드 | `3e1cbf0` |
| IDOR | 학생 성적 상세(IDOR/BOLA 재현), 페이지별 재현 가이드 | `570f736` |
| 로드맵 1 | 허니팟 분리: 서비스별 비밀번호, `data-service` 식별, 허니팟 화면·기능 제한, 점검 스크립트 수정 | `1f5758a` |
| 로드맵 3 | 감사 로거: 서비스별 이벤트 DB, 로그인·성적 변경·권한 거부·다운로드·글 작성·허니팟 행위 기록, gateway 탐지 저장소 | `eaf9221` |
| 로드맵 7 | 미니 WAF·허니팟 전환: 탐지 규칙 4개, `WAF_MODE`, 로그인 SQLi 반복 시 3회차 허니팟 전환 | `bd946b3` |

### 라우트와 권한

| 경로 | 메서드 | 권한 | 설명 |
| --- | --- | --- | --- |
| `/` | GET | 로그인 | 홈. 비로그인은 `/login`으로 이동 |
| `/login` | GET/POST | 공개 | 로그인 (SQL Injection 재현 지점) |
| `/signup` | GET/POST | 공개 | 가입은 학생 역할로만 생성. 허니팟에서는 404 |
| `/logout` | POST | 로그인 | 세션 폐기 기록 |
| `/db/reset` | GET/POST | 공개 | 시연용 DB 초기화(계정·성적·게시글·세션). web에서 `DEMO_RESET_ENABLED=1`일 때만, 허니팟은 항상 404 |
| `/grades` | GET | 학생 | 본인 성적 목록 조회 |
| `/grades/<id>` | GET | 학생 | 성적 상세 조회 (IDOR/BOLA 재현용) |
| `/courses` | GET | 교수 | 담당 과목의 성적 화면으로 이동 |
| `/courses/<id>/grades` | GET | 교수 | 담당 과목만 허용(아니면 403) |
| `/grades/<id>` | POST | 교수 | 점수 수정, 변경 이력 기록 |
| `/board`, `/board/<id>` | GET | 로그인 | 목록·상세 |
| `/board/write` | GET/POST | 로그인 | 글쓰기, 파일 첨부(선택). 허니팟은 첨부 불가 |
| `/files` | GET | 로그인 | 자료실 목록 |
| `/files` | POST | 교수·관리자 | 자료 업로드. 허니팟에서는 404 |
| `/files/download?name=` | GET | 로그인 | 다운로드 |
| `/healthz` | GET | 내부 | 상태 점검 |

관리자(`admin`) 전용 화면은 아직 없다. 로그인하면 게시판·자료실만 보인다(로드맵 4·8단계).

### 시드 계정 (가상 데이터, 새 DB를 만들 때 한 번만 삽입)

| 아이디 | 역할 | web 비밀번호 | honeypot 비밀번호 |
| --- | --- | --- | --- |
| `admin` | 관리자 | `admin-pass` | `admin1234` |
| `prof1` | 교수 (과목 SEC101 담당) | `prof-pass` | `prof1234` |
| `stu1` | 학생 (점수 85) | `stu1-pass` | `stu1-1234` |
| `stu2` | 학생 (점수 72, 시나리오 피해 학생) | `stu2-pass` | `stu2-1234` |

- 허니팟은 비밀번호만 다르고 계정 ID·학생·점수·공지·파일은 정상 서비스와 같다(전환 후에도 공격자가 같은 화면을 보도록).
  비밀번호가 다르므로 허니팟에서 얻은 계정으로 정상 서비스에 로그인할 수 없다.
- 시드는 `users` 테이블이 비어 있을 때만 실행된다. 기존 볼륨에 새 시드를 반영하려면 `docker compose exec honeypot python -c "import db; db.reset_db('honeypot')"`를 실행한다.

## 3. 의도적 취약점과 재현 방법

취약점은 **기능마다 한 곳에만** 두었다. 그 외 권한 검사·세션·저장 쿼리는 안전하게 작성했다(결과 분석이 섞이지 않게 하기 위함).
코드에는 `[의도적 취약점]` 주석으로 표시했다. 자세한 절차는 [vulnerability-reproduction-guide.md](vulnerability-reproduction-guide.md)를 따른다.

| 취약점 | 위치 | 재현 예시 |
| --- | --- | --- |
| SQL Injection (인증 우회) | `auth.py` `login()` | 아이디 `admin'--`, 비밀번호 임의 → 관리자로 로그인. 오류 시 쿼리가 화면에 노출됨 |
| SQL Injection (성적 변조) | `grades.py` `update_grade()` | 교수로 로그인 후 `score`에 `100 WHERE 1=1 --` → 전체 학생 점수 변경, `grade_history`에는 행마다 기록 |
| 저장형 XSS | `post.html` | 게시글 본문에 `<script>alert(1)</script>` → 글을 여는 모든 사용자에게 실행. 제목·목록은 이스케이프됨 |
| IDOR/BOLA | `grades.py` `grade_detail()` | 학생이 URL의 `grade_id`를 바꾸면 다른 학생 성적 상세 조회 |
| Path Traversal (읽기) | `files.py` `file_download()` | `/files/download?name=../etc/passwd`, `../data/app.sqlite3`(평문 비밀번호 포함), `../app/auth.py` |
| 업로드 취약점 | `files.py` `file_upload()`, `board.py` `board_write()` | 파일명·확장자 검증 없음, 덮어쓰기 허용, 경로 이탈(`../data/...`), `.html` 업로드 시 `text/html`로 응답(저장형 XSS), 설명·파일명이 INSERT에 그대로 이어붙음(SQLi) |

- 허니팟도 같은 코드라 위 취약점이 그대로 있다(공격자가 성공했다고 느끼도록 의도). 패치 이후에도 허니팟은 취약 상태로 고정한다.
- `WAF_MODE=block`이면 위 공격 중 탐지 규칙에 걸리는 요청은 gateway에서 403으로 막힌다([waf.md](waf.md)).

## 4. 구조와 설계 결정

- 구성: `services/app.py`(조립·보안 이벤트 공통 처리) + `auth.py`, `grades.py`, `board.py`, `files.py`(Blueprint) + `db.py`(스키마·시드)
  + `events.py`(이벤트 저장소) + `audit.py`(요청 로그·`emit()`) + `gateway.py`·`waf.py`(gateway 전용) + `templates/`.
- `web`과 `honeypot`은 같은 이미지·같은 `app.py`를 쓰고 `SERVICE_NAME`만 다르다. DB와 `/files`는 서비스별 볼륨이라 데이터는 분리된다.
  템플릿은 `<body data-service="web|honeypot">`로 서비스를 식별하고(점검 스크립트가 사용), 허니팟에서는 실습 계정 표·재현 가이드·가입·DB 초기화·업로드 화면을 숨긴다.
- 세션: 토큰은 `secrets.token_urlsafe(32)`, DB에는 **SHA-256 해시만** 저장. 쿠키는 `HttpOnly`, `SameSite=Lax`. 만료 2시간.
  쿠키가 `HttpOnly`이므로 XSS로 `document.cookie`를 읽을 수 없다. XSS는 교수 브라우저에서 같은 출처 요청을 보내는 방식으로 재현한다.
- 역할은 쿠키가 아니라 DB의 `users.role`로만 판단한다. 출발지 IP는 gateway가 전달한 `X-Forwarded-For`를 신뢰 gateway에서 온 요청에 한해 사용한다.
- 비밀번호는 취약 버전 방침으로 **평문 저장**이다. 패치 시 해시로 바꾼다.
- `grade_history`(변경 전후 점수·변경자·IP)는 성적 복구(로드맵 4단계)의 기반이다. 성적이 한 번에 여러 행 바뀌어도 행마다 기록한다.
- 감사 로거: 각 서비스가 자기 볼륨의 `/data/events.sqlite3`와 stdout(한 줄 JSON)에 보안 이벤트를 남긴다. 서비스끼리 이벤트를 보내지 않는다(앱→gateway 경로는 격리상 막혀 있음).
  앱 DB와 다른 파일이라 시연용 DB 초기화 후에도 이벤트가 남는다. 형식은 [event-schema.md](event-schema.md).
- 미니 WAF: gateway가 앱으로 보내기 전에 검사한다. 일반 공격(XSS·Path Traversal·기타 SQLi)은 차단만, 로그인 SQLi는 5분 안에 같은 IP·계정으로 3회차면 허니팟으로 전환하고 그 IP를 30분간 허니팟으로 보낸다. 자세한 내용은 [waf.md](waf.md).
- 관리자 보안 대응 화면에서 활성 세션 폐기, 최초 `grade_history` 기준 성적 복구, IP 차단·해제를 수행하고 대응 이벤트를 기록한다. 관리자 이벤트 화면은 정상 앱 이벤트 저장소의 최신 100건을 유형·IP로 필터링한다. gateway 이벤트는 gateway 로그에서 확인한다.
- 학생의 성적 정정 요청은 승인 대기 상태로 저장되며 관리자 승인 뒤에만 성적과 변경 이력이 갱신된다.
- 실습 파일 `syllabus.txt`는 `db.seed_files()`가 `/files`에 만든다(이미 있으면 덮어쓰지 않음).

## 5. 실행과 검증

```bash
sudo docker compose exec -T gateway python < scripts/test_waf.py        # WAF 규칙·분기 (11개)
sudo docker compose exec -T gateway python < scripts/test_gateway.py    # gateway 전달 (3개)
sudo docker compose exec -T gateway python < scripts/test_events.py     # 이벤트 저장소·전환 정책 (6개)
sudo docker compose exec -T web python < scripts/test_app_events.py     # 앱 이벤트 (8개, honeypot도 같은 명령)
python3 scripts/check_infra.py
bash scripts/check_routes.sh
```

- 테스트는 `/tmp`의 임시 DB와 가짜 백엔드를 써서 실제 데이터에 영향이 없다. `check_infra.py`는 앱을 재시작하고, `check_routes.sh`는 백엔드를 잠시 중지한다.
- WAF 모드 변경: `sudo env WAF_MODE=block docker compose up -d --no-deps --force-recreate --wait gateway`. 기본값으로 되돌릴 때는 `env WAF_MODE=...` 없이 같은 명령을 실행한다.
- 로컬 PC 참고:
  - 같은 이미지 이름을 `gateway`·`web`·`honeypot`이 병렬로 빌드하면 `image already exists`로 실패할 수 있다. `docker compose build web` 후 `docker compose up -d --no-build --wait`로 기동한다.
  - 호스트의 8080 포트를 다른 프로그램(예: Oracle DB의 TNS 리스너)이 쓰고 있으면 nginx가 기동되지 않는다.
  - 코드를 바꾸면 이미지를 다시 빌드해야 반영된다. `down -v`와 볼륨 삭제는 데이터 삭제이므로 일반 절차로 쓰지 않는다([runbook.md](runbook.md)).

## 6. 알려진 한계

- CSRF 방어 없음, 로그인 시도 횟수 제한 없음, 쿠키 `Secure` 미설정(HTTP 환경), 만료된 세션 정리 로직 없음.
- 점수가 0~100을 벗어나거나 비어 있으면 DB 제약 오류로 500이 난다(취약 버전이라 의도적으로 노출).
- 업로드는 **임의 위치 파일 쓰기**가 가능하다. `../data/app.sqlite3`를 덮어쓰면 DB가 바뀌어 실험 환경이 훼손될 수 있다.
- 자료실 업로드에서 파일명에 따옴표가 있으면 SQL 오류로 500이 나며, 이미 저장된 파일은 `/files`에 남는다(게시판 첨부는 롤백 시 삭제).
- 게시판 첨부 파일은 `files` 테이블에 등록되지 않아 자료실 목록에는 보이지 않고 글의 링크로만 접근된다.
- 같은 이름으로 업로드하면 기존 파일을 덮어쓴다(학생이 교수가 올린 파일을 덮어쓸 수 있음).
- **앱 이벤트 DB는 앱의 `/data`에 있어** 취약 버전에서는 Path Traversal·업로드 경로 이탈로 읽거나 덮어쓸 수 있다. gateway 이벤트는 앱에서 닿지 않는다.
- **허니팟 전환은 IP 단위**라 공격자와 같은 IP의 사용자도 30분간 허니팟으로 간다. 시연은 공격자와 방어자를 다른 PC로 한다. 전환을 수동으로 해제하는 기능은 아직 없다.
- 허니팟 데이터는 시드 시점 값으로 고정된다. 시연 전에 두 서비스를 같은 상태로 맞춰야 한다.
- 같은 이미지를 쓰므로 허니팟에서 `/app/db.py`를 읽으면 정상 서비스의 시드 비밀번호가 보인다(정상 로그인 화면이 이미 표시하는 값).
- 로그아웃·회원가입·시연용 DB 초기화는 보안 이벤트로 기록하지 않는다.

## 7. TODO

단계별 작업과 의존 관계는 [roadmap.md](roadmap.md)를 따른다. 아래는 이 문서 범위에서 놓치기 쉬운 항목이다.

### 패치(로드맵 5단계) 작업 때
- **패치 전에 현재 취약 버전을 git 태그(`vulnerable-v1`)로 보존**한다(AGENTS.md 요구). 2단계(시나리오 보완)를 마친 시점이 적당하다.
- 시나리오가 단계적 패치(1차: 파일 다운로드·로그인, 2차: 게시글 출력)를 요구하므로 단일 `APP_MODE`가 아니라 **취약점별 스위치 또는 단계 레벨**로 나눈다. 허니팟에는 적용하지 않는다.
- 비밀번호를 해시로 바꾸면 시드 형식이 달라지므로 새 DB가 필요하다.
- 패치 대상에 **업로드 취약점(파일명 검증, 경로 이탈, 확장자·Content-Type, INSERT 이어붙임)**도 포함할지 정한다.

### 사고 대응·분석 화면(로드맵 4·8단계)
- 세션 강제 폐기(`sessions.revoked_*`), 성적 복구(`grade_history.restored_at`), IP 차단·해제(`ip_blocks`), 허니팟 전환 수동 해제.
- 대응 이벤트(`session_revoked`, `grade_restored`, `ip_blocked`, `ip_unblocked`)는 [event-schema.md](event-schema.md)에 이름만 예약되어 있다.
- 관리자 화면에서 web·honeypot·gateway의 이벤트를 모으는 경로(gateway→앱 방향)를 설계한다. 관리자만 조회하고 출력 인코딩을 적용한다.

### 결정이 필요한 것
- 업로드의 DB 덮어쓰기(`../data/app.sqlite3`)까지 허용할지, 쓰기 가능한 경로를 `/files` 내부로 제한할지.
- 게시판 첨부를 자료실 목록에도 등록할지.
- 점수 범위 밖 입력을 정상 오류 처리할지(현재는 500).

### 문서·검증
- VM(`team-security`)에 새 코드를 배포해 §5의 검증을 원본 스크립트 그대로 수행하고, 사용자 PC·Tailscale 경로와 **다른 PC 두 대로 IP 단위 전환**을 확인한다.
  기존 볼륨을 쓰는 VM에서는 허니팟 DB를 한 번 초기화해야 새 비밀번호가 반영된다.
- 아래 문서는 1단계 인프라 시점(Hello World 임시 앱, "DB는 메타데이터만", WAF·로그 미구현) 기준 문구가 남아 있다. 팀 합의 후 갱신한다.
  `handoff.md`(§2, §4), `docs/runbook.md`(16·128줄), `docs/infra-status.md`(Hello World 절, 미구현 항목), `docs/vm-migration-guide.md`(53·295줄).
- **VM 이전 시 주의:** 앱이 시작할 때 `init_db()`가 테이블과 더미 계정을, `events.init()`이 이벤트 DB를 자동으로 만든다. 복원 전에 앱을 먼저 기동해 빈 DB를 만들지 않는다는 이전 가이드의 규칙이 더 중요해졌다.
