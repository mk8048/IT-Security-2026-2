# 성적 위조 공격 및 보안 패치 시연 가이드

## 시연 구성

학생 PC와 관리자 PC를 분리하고 각 장치에서 `tailscale ip -4`로 서로 다른 Tailscale 출발지 IP 확인.

학생 PC는 학생 계정과 공격 요청에 사용하고, 관리자 PC는 교수 계정과 사고 대응에 사용.

같은 컴퓨터에서 두 계정을 사용할 경우 일반 창과 시크릿 창을 사용하되, IP 차단과 허니팟 전환 상태는 공유.

## 1. 취약 버전 전환

VM 터미널에서 실행.

```bash
cd ~/security-lab
sudo ./scripts/switch-version.sh no-patch
```

서비스 상태 확인.

```bash
sudo docker compose -f compose.yaml ps
```

## 2. 성적 발표 확인

학생 PC에서 로그인 화면 접속 후 `stu2 / stu2-pass`로 로그인.

학생 성적 화면에서 기본 성적 72점 확인.

## 3. 취약점 공격 재현

### Path Traversal

공지 첨부파일 요청의 경로를 조작해 교수 로그인 ID 또는 허용 범위 밖 파일 정보 확인.

### IDOR/BOLA 성적 조회

학생 PC에서 `stu1 / stu1-pass`로 로그인하고 `/grades`에서 본인 성적 상세 URL 확인.

주소창의 성적 ID를 다른 값으로 바꿔 다른 학생의 성적 상세 조회 시도.

```text
http://100.102.19.44:8080/grades/2
```

취약 버전에서 다른 학생의 이름과 성적이 표시되는지 확인.

이 단계는 URL의 성적 ID만 확인하고 로그인한 학생과 성적 소유자의 일치 여부를 확인하지 않는 IDOR/BOLA 취약점 재현.

### SQL Injection

취약 로그인 화면에서 아이디에 `prof1'--` 또는 `admin'--` 입력 후 비밀번호 조건 우회 확인.

교수 권한으로 로그인된 화면과 학생 성적 관리 화면 표시.

### 성적 변조

교수 권한 화면에서 `stu2`의 성적을 72점에서 95점으로 변경.

학생 PC에서 새로고침해 성적 변조 결과 확인.

### 저장형 XSS

이의 신청 게시글에 시연용 스크립트를 저장하고 교수 화면에서 게시글 열기.

스크립트 실행에 따른 교수 세션 사용과 추가 성적 변경 시도 확인.

## 4. 사고 대응

관리자 PC에서 교수 또는 관리자 계정으로 로그인.

보안 이벤트 조회에서 로그인 우회, 성적 변경, 의심 요청 기록 확인.

보안 대응 화면에서 다음 순서로 처리.

1. 의심 교수 세션 폐기.
2. 공격자 출발지 IP 차단.
3. `grade_history`에서 최초 성적 72점 확인.
4. 변경된 성적을 최초 기록으로 복구.

학생 PC에서 성적이 72점으로 복구됐는지 확인.

## 5. 패치 버전 전환

VM 터미널에서 실행.

```bash
sudo ./scripts/switch-version.sh patch
```

학생 PC에서 다음 패치 결과 확인.

- 잘못된 비밀번호 로그인 거부.
- 학생 본인 성적만 조회 가능.
- 다른 학생 성적 접근 거부.
- CSRF 토큰 없는 상태 변경 요청 거부.
- 게시글의 HTML 입력이 실행되지 않고 텍스트로 표시.
- 허용되지 않은 파일 경로 접근 거부.

관리자 PC에서 교수 계정으로 다음 관리 기능 확인.

- 담당 과목 성적만 수정 가능.
- 점수 0~100 범위 검사.
- 성적 변경 이력 생성.
- 정정 요청 승인 메뉴 접근.

## 6. WAF 차단 및 허니팟 전환

VM 터미널에서 WAF 차단 모드 실행.

```bash
sudo env GATEWAY_TARGET=web WAF_MODE=block \
  docker compose -f compose.yaml up -d --no-deps --wait gateway
```

학생 PC에서 동일한 SQL Injection 탐지 요청을 세 번 전송.

```text
1회차 요청 → 403 차단 및 이벤트 기록
2회차 요청 → 403 차단 및 이벤트 기록
3회차 요청 → 허니팟 전환
```

허니팟 활동 로그 확인.

```bash
sudo docker compose logs -f --tail=20 honeypot \
  | grep --line-buffered -F 'honeypot_activity'
```

허니팟에서 로그인 또는 성적 변경을 수행한 뒤 다음 결과 확인.

- 허니팟 활동 로그 기록.
- 허니팟 미끼 성적만 변경.
- 정상 `web` 서비스의 `stu2` 성적은 72점 유지.

## 7. 정상 업무 복귀

학생 PC에서 성적 상세 화면의 정정 요청 폼에 점수와 사유 제출.

관리자 PC에서 정정 요청 메뉴를 열어 승인 전 기존 점수 유지 확인.

교수 또는 관리자가 요청 승인 후 학생 화면에서 승인된 점수 확인.

`grade_history`와 승인 이벤트 기록 확인.

## 8. IP 차단 및 전환 상태 초기화

시연 중 IP 차단이 남아 로그인할 수 없을 때 VM 터미널에서 실행.

```bash
sudo docker compose exec -T web python -c \
'import db; c=db.connect(); c.execute("UPDATE ip_blocks SET released_at=datetime(\"now\") WHERE released_at IS NULL"); c.commit()'
```

게이트웨이의 허니팟 전환 상태는 만료 시간까지 유지되므로, 필요한 경우 gateway 이벤트 DB의 `diversions` 상태를 시연용 절차에 따라 만료 처리.

## 시연 종료 기준

취약 버전에서 72점 성적의 위조와 사고 대응 결과 확인.

패치 버전에서 동일 공격의 거부와 정상 기능 유지 확인.

WAF의 403 차단, 3회차 허니팟 전환, 활동 로그 및 정상 DB 분리 확인.

정정 요청 승인과 최종 변경 이력 확인.

현재 전환 스크립트는 `no-patch-version`과 최종 `patch-version`을 전환하며, 1차 패치와 2차 패치 사이의 중간 버전은 별도로 제공하지 않음.
