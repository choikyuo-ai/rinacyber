# 해양·선박 사이버 사고 피드

해양·선박 CVE 관제 대시보드가 동기화할 때 읽는 사고 목록입니다.

| 파일 | 내용 |
|---|---|
| `incidents.json` | 사고 목록. 대시보드가 읽는 파일 |
| `collect.py` | 수집기. 해운·보안 매체의 공개 RSS와 ransomware.live 무료 API에서 해양 관련 사고만 고릅니다 |
| `seed.py` | 공개 보도로 확인한 초기 사고 목록 |

- `.github/workflows/maritime-incidents.yml`이 매일 06:17(KST)에 수집기를 실행하고, 바뀐 내용이 있으면 `incidents.json`을 커밋합니다. Actions 탭에서 직접 실행할 수도 있습니다.
- 저장하는 것은 날짜, 제목, 분류, 원문 링크뿐입니다. 기사 본문은 저장하지 않습니다.
- 유출 사이트에 올라온 랜섬웨어 항목은 공격자의 주장이며 확인된 사실이 아닙니다. 기본 설정에서는 조직 이름을 가립니다. 워크플로의 `SHOW_CLAIM_NAMES`를 `true`로 바꾸면 이름을 표시합니다.
- 수집 결과는 `incidents.json`의 `sources_ok`, `sources_failed`에서 확인할 수 있습니다.
- 직접 사고를 추가하려면 `incidents.json`의 `incidents` 배열에 같은 형식으로 넣으면 됩니다. `origin`을 `seed`로 두면 보존 기간과 무관하게 남습니다.
