# WAF·허니팟 시연 가이드

## 시연 전 준비

- **시연 PC** — Tailscale 연결, 브라우저의 로그인 탭과 개발자 도구 준비
- **VM 터미널** — 프로젝트 디렉터리에서 실행 서비스 확인

```bash
cd /home/ubuntu/security-lab
sudo docker compose -f compose.yaml ps
```

- **준비 완료 기준** — `nginx`, `gateway`, `web`, `honeypot` 모두 `healthy` 표시와 브라우저 준비 상태 페이지의 `"status":"ready"` 응답 확인. [준비 상태 페이지](http://100.102.19.44:8080/healthz)
- **시연 데이터** — 기존 볼륨 유지. 아래 절차는 로그인 화면과 임시 테스트 DB만 사용하므로 시연용 앱 DB 초기화 불필요

## 1. 브라우저에서 정상 화면과 WAF 차단 비교

1. **VM 터미널** — gateway를 `web` 대상, WAF를 `block` 모드로 설정. 명령 완료 후 브라우저 확인

   ```bash
   sudo env GATEWAY_TARGET=web WAF_MODE=block \
     docker compose -f compose.yaml up -d --no-deps --force-recreate --wait gateway
   ```

2. **정상 요청** — 시연 PC의 브라우저에서 로그인 폼과 재현 가이드 표시 확인. [정상 로그인 주소](http://100.102.19.44:8080/login)
3. **차단 확인용 요청** — 브라우저에서 아래 주소 열기. 쿼리에 탐지용 문자열만 포함. **요청 차단** 문구와 **요청 ID** 표시 확인. [차단 확인용 주소](http://100.102.19.44:8080/login?demo=javascript%3A)
4. **응답 코드 확인** — `F12` → `Network`를 열고 차단 확인용 주소 새로고침. `login?demo=…` 문서 요청의 상태 코드 **403** 확인

## 2. 반복 탐지와 자동 전환 정책 확인

**VM 터미널**에서 임시 SQLite DB를 사용하는 이벤트 저장소 테스트 실행.

```bash
sudo docker compose -f compose.yaml exec -T gateway python < scripts/test_events.py
```

- **성공 기준** — `test_policy_blocks_twice_then_diverts`가 `ok`로 표시되고 전체 결과가 `OK`로 종료
- **발표 포인트** — 5분 안에 같은 출발지 IP·계정·규칙에 해당하는 반복 탐지의 1·2회차 차단, 3회차 허니팟 전환, 전환 시점부터 30분 뒤 만료를 임시 DB에서 검증

## 3. 브라우저에서 허니팟 화면 확인

1. **VM 터미널** — 점검용 설정으로 gateway의 대상을 허니팟으로 지정. 이 설정은 시연 중 모든 접속자에게 적용

   ```bash
   sudo env GATEWAY_TARGET=honeypot WAF_MODE=monitor \
     docker compose -f compose.yaml up -d --no-deps --force-recreate --wait gateway
   ```

2. **시연 PC** — 주소창의 `?demo=…`를 제거하거나 아래 링크로 이동. 정상 화면과 같은 로그인 폼, 실습용 계정 표와 재현 가이드 숨김 확인. [허니팟 로그인 화면 확인 주소](http://100.102.19.44:8080/login)
3. **응답 서비스 확인** — `F12` → `Elements`에서 `<body data-service="honeypot">` 확인

- **발표 포인트** — 2단계는 자동 전환 정책 검증, 3단계는 운영자가 허니팟을 지정한 상태의 브라우저 화면 확인

## 4. 시연 후 정상 운영 설정 복구

1. **VM 터미널** — 정상 웹 서비스 `web`과 탐지·기록 모드 `monitor`로 복구

   ```bash
   sudo env GATEWAY_TARGET=web WAF_MODE=monitor \
     docker compose -f compose.yaml up -d --no-deps --force-recreate --wait gateway
   sudo docker compose -f compose.yaml ps
   ```

2. **시연 PC** — 로그인 페이지를 다시 열고 실습용 계정 표와 재현 가이드 표시 확인. `F12` → `Elements`에서 `<body data-service="web">` 확인. [복구 확인 주소](http://100.102.19.44:8080/login)

- **기존 전환 상태가 있는 경우** — 모드 복구 후에도 해당 IP의 전환은 원래 만료 시각까지 유지. 만료 후 또는 전환 이력이 없는 팀원 PC에서 정상 화면 확인

관련 문서 [WAF 처리 기준](waf.md) · [보안 이벤트 형식](event-schema.md)
