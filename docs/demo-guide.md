# 정보 보안 기말 프로젝트 시연 가이드

## 계정과 역할

| ID | 이름 | 역할 |
| --- | --- | --- |
| `prof1` | 김교수 | 방어자 |
| `stu1` | 이공격 | 공격자 |
| `stu2` | 김친구 | 비교 대상 학생 |

비밀번호는 VM에서 관리하는 시연용 값을 사용합니다. GitHub 문서에는 평문 비밀번호를 저장하지 않습니다.

## 시연 시나리오 요약

```text
[1. 이공격]
성적 발표 공지·본인 45점 확인
취약점 영향과 성적 변경 결과 제시
        ↓
[2. 김교수]
뒤바뀐 점수·게시글 경고창 확인
패치 버전으로 한 번만 전환 → 초기 성적 복구
        ↓
[3. 김교수·이공격]
모의 계정 침해 상황의 성적 변경 기록 확인
세션 폐기 → 성적 복구 → 비밀번호 변경 → IP 차단
        ↓
[4. 김교수]
WAF 차단·허니팟 전환 기록 제시
허니팟: 미끼 성적 변경
정상 웹: 이공격 45점·김친구 95점 유지 확인
```

## 준비

- 김교수 방어자 PC 1대와 이공격 공격자 PC 2대 준비
- 모든 PC에서 Tailscale 접속 후 `http://100.102.19.44:8080/login` 접속
- VM에서 취약 버전으로 시작

```bash
cd /home/ubuntu/security-lab
sudo ./scripts/switch-version.sh no-patch
sudo docker compose -f compose.yaml ps
sudo docker compose -f compose.yaml exec -T gateway printenv GATEWAY_TARGET WAF_MODE
```

`nginx`, `gateway`, `web`, `honeypot`의 기동 상태와 `web`, `monitor` 설정을 확인합니다.

## 1. 성적 발표와 취약점 영향 — 이공격

1. 학생 계정 `stu1`로 로그인합니다. 비밀번호는 VM의 시연용 값을 사용합니다.
2. **게시판 → 공지**에서 성적 발표 공지와 작성자 `김교수 (prof1)`를 확인합니다.
3. **내 성적**에서 이공격의 `45점`을 확인합니다.
4. 타인 성적 조회를 시도합니다.

```text
http://100.102.19.44:8080/grades/2
```

5. Path Traversal URL을 입력해 내부 소스 노출을 확인합니다.

```text
http://100.102.19.44:8080/files/download?name=..%2F..%2Fapp%2Fauth.py
```

6. 게시판 공지에서 교수 아이디 `prof1`을 확인합니다.
7. 게시글 작성 화면에 아래 XSS 입력을 저장하고, 교수 화면에서 경고창 실행 결과를 확인합니다.

```html
<script>alert('[보안 시연] 점수를 뭐 이따위로 줬냐. 채점 다시 해라!!\n해당 pc가 악성코드로 감염되었습니다.')</script>
```

8. 로그아웃 후 오류 기반 SQL Injection을 확인합니다.

```text
id: '
ps: x
```

9. 아이디 조건 우회 입력으로 교수 권한 로그인을 확인합니다.

```text
id: prof'--
ps: 1
```

10. **성적 관리**에서 이공격을 `95점`, 김친구를 `45점`으로 변경하고 로그아웃합니다.

## 2. 방어 패치 — 김교수

1. 교수 PC에서 `prof1`과 VM의 시연용 비밀번호로 로그인합니다.
2. 성적 관리에서 이공격 `95점`, 김친구 `45점`을 확인합니다.
3. 게시판에서 이상한 글을 클릭하고 XSS 경고창을 확인합니다.
4. VM 터미널에서 패치 버전으로 전환합니다.

```bash
cd /home/ubuntu/security-lab
sudo ./scripts/switch-version.sh patch
sudo docker compose -f compose.yaml ps
sudo docker compose -f compose.yaml exec -T gateway printenv GATEWAY_TARGET WAF_MODE
```

5. 브라우저를 새로고침하고 `패치 버전` 문구와 교수 로그인 화면을 확인합니다.
6. **보안 이벤트**에서 로그인과 성적 변경 기록을 확인합니다.
7. **보안 대응 → 성적 복구**에서 최초 기록으로 복구한 뒤 성적 관리에서 이공격 `45점`, 김친구 `95점`을 확인합니다.

## 3. 계정 침해 대응 — 김교수·이공격

1. 이공격 PC에서 SQL Injection 로그인을 시도하고 WAF 차단을 확인합니다.

```text
id: prof'--
ps: 1
```

2. 시연용 교수 계정과 VM의 비밀번호로 로그인합니다.
3. 성적을 변경하고 김교수 PC의 **보안 이벤트**에서 변경 기록을 확인합니다.
4. **보안 대응 → 활성 세션 폐기**를 실행하고 기존 세션 접근 실패를 확인합니다.
5. **성적 복구**에서 최초 점수로 복구합니다.
6. **비밀번호 변경**에서 새 비밀번호를 설정하고 이전 비밀번호 로그인 실패를 확인합니다.
7. **IP 차단**에서 이공격 PC의 IP를 차단하고 접속 거부를 확인합니다.
8. 이공격 PC2에서 SQL Injection을 세 번 시도해 허니팟 전환을 확인합니다.
9. 허니팟 활동 로그를 조회합니다.

```bash
sudo docker compose logs -f --tail=20 honeypot \
  | grep --line-buffered -F 'honeypot_activity'
```

10. 허니팟에서 이공격 `95점`, 김친구 `45점`으로 변경합니다.
11. 김교수 PC에서 정상 웹을 새로고침해 이공격 `45점`, 김친구 `95점`이 유지되는지 확인합니다.

허니팟 전환 상태를 초기화하고 정상 웹으로 돌아갈 때 사용합니다.

```bash
sudo env GATEWAY_TARGET=web \
  docker compose up -d --no-deps --force-recreate gateway
sudo docker compose exec -T gateway \
  python -c 'import sqlite3; c=sqlite3.connect("/data/events.sqlite3"); c.execute("DELETE FROM diversions"); c.commit(); c.close()'
```

## 결과 확인

| 구간 | 확인할 결과 | 증거 |
| --- | --- | --- |
| 취약 버전 | 이공격 `45 → 95점`, 김친구 `95 → 45점`, 타인 성적·파일 노출, XSS 경고창 | 전후 화면과 취약점별 결과 |
| 패치 전환 | 타인 성적·허용 밖 파일 접근 거부, XSS 실행 방지, 정상 로그인과 본인 성적 조회 유지 | 패치 화면과 테스트 결과 |
| 사고 대응 | 세션 재사용 실패, `45점·95점` 복구, 이전 비밀번호 거부, IP 차단 | 보안 이벤트와 복구 화면 |
| WAF·허니팟 | WAF 차단과 허니팟 전환, 미끼 데이터만 변경, 정상 웹 `45점·95점` 유지 | 게이트웨이·허니팟 로그와 두 성적 화면 |

## 명령어

- 취약 버전 전환

```jsx
sudo ./scripts/switch-version.sh no-patch
```

- 패치 버전 전환

```jsx
sudo ./scripts/switch-version.sh patch
```

- 허니팟 전환

```jsx
sudo env GATEWAY_TARGET=honeypot \
  docker compose up -d --no-deps --force-recreate gateway
```

- 허니팟 활동 로그 확인

```jsx
sudo docker compose logs -f --tail=20 honeypot \
  | grep --line-buffered -F 'honeypot_activity'
```

- Web 전환

```jsx
sudo env GATEWAY_TARGET=web \
  docker compose up -d --no-deps --force-recreate gateway
  
sudo docker compose exec -T gateway \
  python -c 'import sqlite3; c=sqlite3.connect("/data/events.sqlite3"); c.execute("DELETE FROM diversions"); c.commit(); c.close()'
```

- Web, 허니팟 DB 초기화

```jsx
cd /home/ubuntu/security-lab

sudo docker compose exec -T web \
  python -c 'import db; db.reset_db("web")'

sudo docker compose exec -T honeypot \
  python -c 'import db; db.reset_db("honeypot")'
```

- IP 차단 상태 초기화

```jsx
sudo docker compose exec -T web python -c \
'import db; c=db.connect(); c.execute("UPDATE ip_blocks SET released_at=datetime(\"now\") WHERE released_at IS NULL"); c.commit()'
```
