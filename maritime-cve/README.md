# 해양·선박 CVE·사고 피드

해양·선박 CVE 관제 화면이 읽는 데이터입니다. 취약점은 주 1회, 사고는 매일 갱신됩니다.

| 파일 | 내용 |
|---|---|
| `ai-threat.json` | AI 공격 프레임워크 동향. CISA 공식 탐지 규칙(cisagov/Detection_Rules)과 ThreatDefence 공개 규칙 모음의 메타데이터와 건수. 지표 값(IP, 해시, 도메인)은 담지 않음 |
| `collect_ai.py` | 위 파일을 만드는 수집기. 매일 06:41 KST 실행 |
| `cves.json` | 취약점 목록 (CVSS, EPSS와 30일 추이, KEV, SSVC, 영향 버전 포함). 화면이 주 1회 읽는 파일 |
| `collect_cves.py` | 취약점 수집기. NVD API에서 최근 수정분을 키워드로 조회해 해양·선박 문맥이 확인되는 것만 누적합니다 |
| `incidents.json` | 사고 목록. 화면이 읽는 파일 |
| `collect.py` | 수집기. 해운·보안 매체의 공개 RSS와 ransomware.live 무료 API에서 해양 관련 사고만 고릅니다 |
| `seed.py` | 공개 보도로 확인한 초기 사고 목록 |

- `.github/workflows/maritime-cves.yml`이 매주 월요일 06:23(KST)에 취약점 수집기를 실행합니다. 저장소 Secrets에 `NVD_API_KEY`를 넣으면 조회가 빨라지지만 없어도 동작합니다. 결과는 `cves.json`의 `status`에서 확인합니다.
- `.github/workflows/maritime-incidents.yml`이 매일 06:17(KST)에 수집기를 실행하고, 바뀐 내용이 있으면 `incidents.json`을 커밋합니다. Actions 탭에서 직접 실행할 수도 있습니다.
- 저장하는 것은 날짜, 제목, 분류, 원문 링크뿐입니다. 기사 본문은 저장하지 않습니다.
- 유출 사이트에 올라온 랜섬웨어 항목은 공격자의 주장이며 확인된 사실이 아닙니다. 조직 이름은 유출 사이트에 게시된 그대로 표시하며, 화면에는 항목마다 확인되지 않은 주장이라는 안내가 붙습니다. 워크플로의 `SHOW_CLAIM_NAMES`를 `false`로 바꾸면 이름을 가립니다.
- 수집 결과는 `incidents.json`의 `sources_ok`, `sources_failed`에서 확인할 수 있습니다.
- 직접 사고를 추가하려면 `incidents.json`의 `incidents` 배열에 같은 형식으로 넣으면 됩니다. `origin`을 `seed`로 두면 보존 기간과 무관하게 남습니다.

This product uses the NVD API but is not endorsed or certified by the NVD.
