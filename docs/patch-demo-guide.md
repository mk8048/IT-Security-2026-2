# 패치 버전 시연 가이드

## 시연 순서

1. **기준점 소개** — `no-patch-version` 태그의 커밋 `25e0492`와 [패치 결과서](patch-results.md)의 수정 전후 비교표 표시
2. **자동 검사 시연** — 임시 데이터에 대한 정상 기능과 앱 자체 거부 결과 확인
3. **브라우저 시연** — 패치된 `web`에서 로그인, 본인 성적, 공지와 첨부파일 확인
4. **운영 모드 복구** — 시연이 끝나면 gateway를 팀 운영 설정으로 복구

## 1. VM 터미널에서 자동 검사

프로젝트 디렉터리의 패치 작업본에서 실행. 새 VM에서는 `.env.example`을 `.env`로 복사하고 `HOST_BIND_IP` 확인. 기본값은 localhost이며 팀원 접속 시 해당 VM의 Tailscale IPv4 지정.

```bash
cd /home/ubuntu/security-lab
sudo docker compose -f compose.yaml config --quiet
sudo docker compose -f compose.yaml build web
sudo docker run --rm -i --network none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=32m \
  security-lab-python:patch-version python - < scripts/test_patch.py
```

**발표 화면** — 테스트 결과와 마지막 `OK` 표시. 앱 검증은 Flask 테스트 클라이언트와 임시 SQLite·파일 디렉터리를 사용. gateway를 거치지 않는 상태에서 앱 자체 대응과 정상 기능 확인.

| 보여줄 항목 | 성공 기준 |
| --- | --- |
| 로그인과 기존 계정 | 교수·학생 정상 로그인, 잘못된 비밀번호 `401`, 이전 관리자 계정과 세션의 접근 거부 및 기존 작성 기록 보존 |
| 성적 | 학생 본인 접근 성공, 타인 상세 조회 거부, 담당 교수의 정상 점수 변경과 변경 이력 생성 |
| 게시판 | HTML 형태의 일반 문자열을 화면에서 텍스트로 표시, 정상 첨부 다운로드 |
| 파일 | 정상 자료 등록·다운로드 성공, 허용 범위 밖의 파일 요청 거부 |
| 상태 변경 요청 | 정상 폼 동작 유지, CSRF 검증 조건을 충족하지 않은 요청 `403` |

## 2. 브라우저 시연용 배포 준비

### 패치·취약 버전 전환

VM에서 다음 스크립트를 실행하면 `patch`는 정상 `web`과 `gateway`를 갱신하고, `no-patch`는 정상 `web`을 전환합니다. 허니팟과 앱 데이터 볼륨은 유지됩니다.

```bash
cd /home/ubuntu/security-lab
sudo ./scripts/switch-version.sh patch
sudo ./scripts/switch-version.sh no-patch
```

`patch`는 현재 작업본을 사용하고, `no-patch`는 `no-patch-version` 태그에서 이미지를 다시 빌드합니다. 전환 후 네 서비스 상태가 `healthy`인지 확인합니다.

- **VM 터미널** — 기존 `web`의 SQLite·파일 백업 확보. 패치 버전은 기존 평문 비밀번호를 해시로 변환하며, 이전 버전에서 DB를 초기화한 뒤에도 변환을 적용합니다. 변환이 실행되면 기존 로그인 세션이 폐기되어 다시 로그인해야 합니다. 사고 대응 화면은 패치 버전에서 사용할 수 있습니다. 이전 이미지로 복구하려면 전환 전 웹 DB 백업이 필요합니다. [백업 방법](runbook.md#저장소와-백업)
- **보존된 허니팟 이미지** — 태그의 코드로 로컬 이미지를 준비하고 패치 이미지와 구분. 프로젝트에 실행 중인 앱 구성과 별도의 빌드 작업.

```bash
git archive no-patch-version services \
  | sudo docker build --tag security-lab-python:no-patch-version \
      --file services/Dockerfile -
```

- **Compose 파일 선택** — 이 VM의 로컬 오버라이드가 이전 `web` 이미지를 지정하므로 아래 운영 명령에 `-f compose.yaml` 명시.
- **운영 설정 전환** — 팀원과 합의한 시연 시간에 실행. 기존 데이터 보호를 위해 백업 확인 후 기동.

```bash
sudo env GATEWAY_TARGET=web WAF_MODE=off DEMO_RESET_ENABLED=1 \
  docker compose -f compose.yaml up -d --no-build --wait --wait-timeout 120
sudo docker compose -f compose.yaml ps
sudo docker compose -f compose.yaml exec -T gateway printenv GATEWAY_TARGET WAF_MODE
sudo docker compose -f compose.yaml exec -T web printenv DEMO_RESET_ENABLED
```

**기동 확인** — 서비스 4개 `healthy`, 환경값 `web`, `off`, `1`, 브라우저의 `/healthz` 준비 응답. [준비 상태 페이지](http://100.102.19.44:8080/healthz)

## 3. 팀원 PC의 브라우저 시연

Tailscale 연결 뒤 [로그인 화면](http://100.102.19.44:8080/login) 열기. 정상 앱과 허니팟의 로그인 쿠키는 게이트웨이가 서비스별로 분리. 쿠키 분리 버전으로 처음 전환한 뒤에는 새 로그인 필요. `F12` → `Elements`의 `<body data-service="web">`으로 정상 서비스 응답 확인. 기존 자동 전환 유지 대상 IP에서는 만료 후 정상 화면 확인.

1. **인증** — 팀에서 보관한 가상 학생 계정으로 정상 로그인. 최초 패치 기동 뒤에는 이전 로그인 세션의 재인증 필요.
2. **성적** — 메뉴에서 본인 성적 목록과 상세 화면 표시. 타인 접근 및 권한 없는 변경의 거부 증빙은 1단계 격리 테스트 결과 사용.
3. **게시판·자료실** — 게시판에서 성적 확인 공지를 확인하고, 자료실에서 등록된 파일만 다운로드되는지 확인. 추가 화면이 필요할 때 일반 문구 `<b>표시 테스트</b>`를 포함한 가상 게시글을 작성해 꺾쇠까지 텍스트로 표시되는지 확인.
4. **DB 초기화 화면** — 시연 플래그가 켜져 있으면 로그인 화면의 **시연용 DB 초기화** 링크에서 바로 확인 화면을 열 수 있음. CSRF 토큰이 포함된 정상 POST만 처리하며, 계정·성적·게시글·세션을 시드로 복구.
5. **보안 이벤트 조회** — 교수 계정으로 홈의 **보안 이벤트 조회**를 열고 유형 또는 출발지 IP로 필터링. 화면에는 현재 서비스의 최신 100건만 표시되며 gateway 이벤트는 VM 터미널의 gateway 로그에서 확인.
6. **사고 대응** — 교수 계정으로 **보안 대응**을 열고 활성 세션 폐기, 특정 성적의 최초 기록 복구, IP 차단·해제를 순서대로 확인. 차단된 IP는 비차단 IP에서 교수 계정으로 접속하여 해제.
7. **성적 정정 승인** — 학생 성적 상세에서 정정 점수와 사유를 제출. 교수 계정의 **정정 요청**에서 승인 전 점수가 유지되는지 확인한 뒤 승인하고, 학생 화면과 변경 이력에서 승인된 점수를 확인.

패치 앱의 관리 기능은 교수 계정으로 사용. 기존 `/admin/...` 주소는 교수 메뉴에서 연결되며, 이전 관리자 계정은 기존 게시글과 변경 이력에 작성자 정보를 남기기 위해 DB에 보존됨.

### 전체 시나리오 확인표

| 순서 | 화면·기능 | 확인할 결과 |
| --- | --- | --- |
| 1 | 학생 성적 | 본인 성적만 조회되고 다른 성적 ID는 거부됨 |
| 2 | 교수 성적 관리 | 담당 과목의 0~100점 변경과 변경 이력 생성 |
| 3 | 게시판·자료실 | 게시글 HTML이 텍스트로 표시되고 등록된 파일만 다운로드됨 |
| 4 | WAF 차단 모드 | 반복 탐지 요청은 차단되고 전환 조건에서 허니팟으로 이동 |
| 5 | 허니팟 | 미끼 데이터와 행위 로그가 정상 서비스와 분리됨 |
| 6 | 교수의 보안 대응 | 이벤트 조회, 세션 폐기, 성적 복구, IP 차단·해제 결과 확인 |

## 4. 시연 후 복구

패치된 `web`을 운영하면서 WAF를 팀의 기존 탐지·기록 모드로 되돌리는 예시.

```bash
sudo env GATEWAY_TARGET=web WAF_MODE=monitor DEMO_RESET_ENABLED=0 \
  docker compose -f compose.yaml up -d --no-build --wait --wait-timeout 120 web gateway
sudo docker compose -f compose.yaml ps
```

**복구 확인** — 로그인 화면에서 초기화 링크가 사라졌는지 확인. 서비스 상태, `/healthz`, 로그인 페이지 확인. 별도 허니팟 시연에서도 운영 명령에 `-f compose.yaml` 지정. 기존 WAF·허니팟 가이드의 화면 표시 기준은 패치 전 버전 기준. [WAF·허니팟 시연 가이드](waf-honeypot-demo.md)
