# macOS·Windows 호환성 조사
작성 일시: 2026-11-30 17:08 KST (UTC+09:00)
수정 일시: 2026-12-09 13:30 KST (UTC+09:00)

최초 조사 기준: `main`의 `0480af8`. 표의 보관본 뷰어 빌드 항목에는 `19c28e2` 이후의 [검토된 빌드 변경](#claude-code-독립-검토-기록)을 반영했다. **macOS는 일부 기능의 과거 실행 근거가 있으나 전체 지원으로 판정할 수 없다. Windows 네이티브에서는 현재 작업 서버를 시작할 수 없다.** 패키지 설치, 명령행 설정 검사, 읽기 서버, 작업 서버, 선택 기능은 서로 다른 판정 대상이다. Windows에서 브라우저로 다른 호스트의 UI를 보는 것과 Windows에서 백엔드를 실행하는 것도 구분한다.

| 사용자가 하려는 일 | macOS | Windows 네이티브 | 근거 |
|---|---|---|---|
| 의존성 설치·설정 검사 | 현 리비전 미실측 | 현 리비전 미실측. PowerShell/cmd는 `setup.sh`의 실행 환경이 아니다 | [`pyproject.toml`](../../pyproject.toml)은 Python ≥3.12, [`.python-version`](../../.python-version)은 3.12를 지정한다. [`setup.sh`](../../setup.sh)는 Bash·uv·Git을 사용한다. 설치 성공만으로 서비스 기동을 증명할 수 없다. |
| Artex UI와 작업 서버 함께 시작 | 기본 Bash 3.2로는 런처 마지막 `wait -n`이 실패하고 `EXIT` 정리가 기동한 자식을 종료한다. `env bash`가 선택한 버전이 중요하다. | Bash를 추가해도 네이티브 Python의 `run-jobs-server`가 `fcntl` import에서 중단된다 | [`start-server.sh`](../../start-server.sh)는 Node ≥22·npm·uv, `/dev/tcp`, Bash 4.3 이상의 `wait -n`을 사용한다. [`ui_jobs.py`](../../src/base_harness/ui_jobs.py)는 모듈 로드 시 `fcntl`·`termios`를 가져온다. |
| 프런트엔드 빌드·조회 | Node 단독 기동과 백엔드 연결은 별도 검증 필요 | 보관본 뷰어의 `build:mounted`는 npm 스크립트 이름으로 마운트 모드를 선택한다. Windows 네이티브 빌드는 미실측이다. Artex의 `build:static`은 기본 npm 셸과 호환되지 않는 `VAR=값 명령` 문법을 쓴다. | [`web/package.json`](../../web/package.json), [`artex-web/package.json`](../../artex-web/package.json). `start-server.sh`가 띄우는 것은 작업 서버와 Artex이며 보관본 읽기 서버는 별도다. |
| 게시된 리비전·트래픽 읽기 | 이 경로의 macOS 시험 근거는 확인하지 못했다. Linux 전용 트래픽 페이지 캐시를 쓸 수 없는 경우 일반 읽기 경로가 있다. | 디렉터리 기반 리비전 읽기를 지원하지 않으면 목록은 `latest_only: true`, 개별 리비전 메타데이터 조회는 `501 revision_unavailable`이다. 게시 첨부에는 SQLite 조회 경로가 있다. Windows 실측은 없다. | [`readonly.py`](../../src/base_harness/server/readonly.py), [축소 모드 시험](../../tests/test_artex_published_report.py), [`page_snapshot.py`](../../src/base_harness/traffic/page_snapshot.py). |
| 라이브러리에서 새 공개 DB 예약 | Linux 전용이므로 이 경로 사용 불가. 현재 CLI·UI 진입점에서 이 예약으로 이어지는 경로는 확인되지 않았다. | 동일한 예약 방식 사용 불가. 모듈 수준 POSIX 파일 플래그도 선행 장벽이다. | [`ApprovalInitializationStore`](../../src/base_harness/approval_initialization.py)는 이름 없는 파일(`O_TMPFILE`)에 소유 토큰을 xattr로 기록하고 `/proc/self/fd`를 통해 연결한다. macOS용 [`F_GETPATH` 분기](../../src/base_harness/reviewer_vault.py)는 검토자 파일 식별에만 해당한다. |
| CLI 작업 종료·시간 초과 | POSIX 프로세스 그룹 사용. 현 macOS에서 종료·정리는 미실측이다. | 실행 모듈을 불러오는 데 성공해도 자식 그룹 정리 시 `os.killpg`에 의존하는 경로는 호환되지 않는다. | [`postprocess.py`](../../src/base_harness/postprocess.py). 정상 import나 설정 검사로 작업 전체를 판정하지 않는다. |
| 실행 후 Layer 3 판정 게시 | 판정 게시자([`judge_post_run.py`](../../src/base_harness/judge_post_run.py))가 실행 폴더 안의 임시 커밋 디렉터리를 `renameatx_np(RENAME_EXCL)`로 `judge/`에 옮긴다. 볼륨이 이를 지원하지 않아 `ENOTSUP`이면 덮어쓰는 rename으로 대체하지 않고 게시하지 않는다(`JUDGE_UNAVAILABLE`). `os.fsync`는 macOS에서 `F_FULLFSYNC`를 요청하지 않으므로 전원 손실 시 저장 장치까지의 내구성은 Linux와 같다고 보지 않는다. macOS 실기 게시는 미실측이다. | 플랫폼 표에 없는 `sys.platform`이므로 `ENOSYS`로 게시하지 않는다. 그 전에 모듈 로드 시 `fcntl` import가 선행 장벽이다. | Linux는 `renameat2(RENAME_NOREPLACE)`를 쓴다. [플랫폼별 호출·미지원 거부 시험](../../tests/test_judge_post_run.py)은 Linux에서 libc를 대체해 호출 인자만 확인하며 macOS 커널 동작의 증거가 아니다. |
| 첨부 PDF 분석 | 표준 설치에는 지정된 Linux `prlimit`가 없어 분석 불가 | 작업 서버 기동 문제 외에도 같은 실행 파일·자원 제한 방식에 의존한다 | [`ui_pdf.py`](../../src/base_harness/ui_pdf.py)는 `/usr/bin/prlimit`와 `/usr/bin/pdfinfo` 또는 `/usr/bin/pdftotext` 실행 가능 여부를 검사한다. 누락 시 파서 오류는 `503 pdf_parser_unavailable`이다. |

## 확인한 근거와 한계

- **보관본 뷰어 빌드:** `19c28e2`의 추적된 `web/`에 뷰어 빌드 변경을 적용한 임시 디렉터리에서 Linux x86_64, Node 26.13.1, npm 12.2.3으로 `npm ci --offline --no-audit --no-fund`, `npm run build`, `npm run build:mounted`가 모두 성공했다. 일반 빌드는 `web/out/`, 마운트 빌드는 `web/out-mounted/`에 내보냈다. 두 디렉터리의 `index.html`, `runs/detail.html`에서 참조한 Next 정적 자산의 경로가 각각 `/_next/`, `/harness-viewer/_next/`로 시작하고 해당 파일이 모두 존재함을 확인했다.
- **읽기 서버 조사 당시 실행:** Linux x86_64, CPython 3.12.14, SQLite 3.53.1. `.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider tests/test_read_runs.py tests/test_revision_views.py`에서 21개 통과, 건너뜀 0개. Node와 기존 `web/out/index.html`이 있어 Next 빌드 조건부 시험도 실행됐다. macOS·Windows 네이티브, WSL2, 전체 테스트, 실제 브라우저·제공자는 실행하지 않았다.
- **과거 macOS 근거:** [오프라인 관련 시험 418개](../reviews/run08ce6506-acceptance.md)와 [macOS arm64/Python 3.12 시험 561개](../reviews/run2949533b-acceptance.md)는 각 문서의 당시 작업 트리와 선별 범위에 대한 기록이다. 현 리비전 전체, Intel Mac 또는 승인 DB 생성에 대한 인증은 아니다.
- **Windows 장애 근거:** [`pyproject.toml`](../../pyproject.toml)의 `run-jobs-server` 진입점은 `ui_jobs:main`이며 [`fcntl`](https://docs.python.org/3.12/library/fcntl.html)과 [`termios`](https://docs.python.org/3.12/library/termios.html)는 Unix 모듈이다. Linux에서 `fcntl`과 두 파일 플래그를 가린 보조 확인에서도 `ui_jobs` import는 7행에서 중단됐다. 같은 조건에서 `run_plan`, `run_worker`, `read_runs`의 모듈 import는 성공했다. 이 확인은 Windows 실행이나 각 명령의 기능 시험이 아니다.
- **WSL2:** 네이티브 Windows와 다른 Linux 실행 환경이다. Windows 사용자에게 후보가 될 수 있지만 배포판 내부 파일시스템과 `/mnt/c`에서 소유권·잠금·xattr 동작이 같다고 전제하지 않는다. 둘 다 이번 조사에서 검증하지 않았다.

## macOS 현장 제보: 설정이 계속 로딩되고 Offensive 하위 메뉴가 보이지 않음

사용자는 Mac에서 `./start-server.sh`로 시작한 뒤 Chrome에서 여러 설정이 로딩 상태에 머물고 Offensive 하위 메뉴가 보이지 않으며 터미널에는 별도 오류가 없다고 보고했다. 요청 상태는 `200`으로 제보됐다. 그 응답이 화면 문서(`/system/worker-profiles/`)인지 화면이 보낸 설정 API(`/api/harness/worker-profiles`)인지, Chrome Console에 어떤 오류가 있는지는 확인되지 않았다. 이 제보의 원인을 위 표의 Bash 버전으로 단정할 수 없다.

- **메뉴는 API를 기다리지 않는다.** [메뉴 정의](../../artex-web/src/navigation/sidebar/sidebar-items.ts)에 자식 5개가 고정돼 있다. [사이드바](../../artex-web/src/app/(main)/_components/sidebar/nav-main.tsx)는 설정 화면에서 처음에는 접힌 상태일 수 있다. 펼친 사이드바에서는 부모 클릭으로 열리고, 아이콘 전용 데스크톱 모드에서는 옆에 팝업으로 열린다. Linux의 `node --test artex-web/src/lib/dashboard-navigation.test.mjs` 3개 통과는 정의와 링크만 확인한 결과이며 Mac에서 클릭된다는 증거는 아니다.
- **진단 기준 화면은 `System → 워커 프로필`이다.** [이 화면](../../artex-web/src/app/(main)/system/worker-profiles/page.tsx)은 처음에 로딩 문구를 표시하고 브라우저의 `useEffect`에서 `GET /api/harness/worker-profiles`를 보낸다. 실패 응답까지 받으면 오류 상태로 바뀌어야 한다. [Artex 서버](../../artex-web/server.mjs)는 연결 실패를 통상 `502 upstream_unavailable` 응답으로 전달한다. 이때 터미널에 예외가 출력될 필요는 없다.

| Mac에서 새로고침·메뉴 클릭 후 관찰 | 판별할 수 있는 범위 |
|---|---|
| 개발자 도구의 Network에 위 요청이 **없고** 메뉴도 반응하지 않음 | 작업 서버보다 먼저 브라우저가 페이지 스크립트를 받아 실행했는지 확인한다. 첫 Console 오류와 `/_next/` 스크립트 상태를 확인한다. |
| 요청이 **pending**이거나 **502** | 전자는 응답이 아직 끝나지 않은 상태이고, 후자는 Artex와 작업 서버 사이의 실패다. 메뉴 클릭은 별도로 판별한다. |
| 화면이 보낸 API 요청이 **200**인데 로딩이 지속됨 | Network의 Preview에서 최상위 `profiles` 배열이 있는지 확인한다. 이 요청이 완료됐다면 화면의 초기 조회 코드는 이미 실행된 것이다. 정상 형식이면 목록 또는 빈 목록으로, 형식 오류면 사용 불가로 바뀌도록 되어 있다. 계속 로딩이라면 Console의 첫 오류와 실제 로딩 문구가 어느 화면 것인지 대조한다. 화면 문서의 `200`만으로는 이 분기를 선택할 수 없다. |
| **403/404** | 어느 서버·경로에서 난 응답인지 본다. 기본 Artex는 `127.0.0.1:3000` Host를 검사한다. 정적 내보내기만 서빙하는 구성은 작업 API를 제공하지 않는다. |

다음 실기 관찰은 **Network → Fetch/XHR에서 위 API 요청 유무·응답 형태**, **Console의 첫 오류 한 줄(또는 오류 없음)**이다. 응답 본문이나 설정값은 필요 없다.

## Claude Code 독립 검토 기록

**Mac Chrome 현장 제보 (`ce7bc6d`, `task_ebceab24f2f0`):** Claude Code는 시작 스크립트, Artex 서버, 설정 조회 및 메뉴 컴포넌트를 정적으로 검토했다. Mac이나 브라우저에서 증상을 재현하지 않았고 사용자 환경의 Next·Chrome 버전도 확인하지 못했다.

- **우선 확인할 가설:** 워커 프로필과 LLM 제공자 목록은 서버가 보낸 초기 HTML에서 로딩 상태다. 브라우저 JavaScript가 실행돼야 설정 조회를 시작하고 메뉴 클릭에 반응한다. 설정 화면에서 Offensive를 **클릭한 뒤에도** 반응이 없다면, 스크립트 다운로드 지연·실패 또는 실행 중 예외가 두 증상을 함께 설명한다. 처음부터 메뉴가 접혀 있다는 관찰만으로는 오류가 아니다.
- **반증:** 같은 화면을 새로고침했을 때 그 화면이 보낸 `/api/harness/worker-profiles` 요청이 보이면 적어도 해당 컴포넌트의 조회 코드는 실행됐다. 완료된 `200` JSON 응답이라면 페이지 전체의 JavaScript 미실행보다는 응답 처리·화면 갱신과 메뉴 클릭을 따로 확인한다. 반대로 문서만 `200`이고 API 요청이 없다면 Network의 `/_next/static/chunks/` 자산 상태와 첫 Console 오류가 우선이다.
- **Bash 가설의 한계:** `wait -n` 미지원이라면 런처는 옵션 오류를 출력하고 자식 서버들을 종료한다. 동일 실행의 서버가 계속 응답하고 터미널도 조용했다면 이 경로만으로 제보를 설명하기 어렵다.

뷰어 빌드 구현: Claude Code(`task_eb79a0b825a5`)가 `19c28e2` 대비 변경분 `c0a3389b3ba1bf2f880b21e1a79a11c2414515c4`를 승인했다. npm 스크립트 이름과 기존 `HARNESS_VIEWER_MOUNTED=1` 입력을 포함한 환경 조합 7개에서 출력 설정을 대조했다. 검토 후 조사 기준 표기와 Windows용 빌드 명령 예시를 보완했다. Windows 네이티브 실행은 검토 범위에 포함되지 않았다.

기준 `0480af8`의 초안을 macOS 담당 `task_d0b93c4e311e`와 Windows 담당 `task_f46ae5560a22`가 각각 읽기 전용으로 검토했다. 양쪽 모두 수정 조건부 판정이었다. macOS의 과거 시험을 읽기 서버 근거에서 제외하고 예약 라이브러리와 제품 진입점을 구분했다. Windows의 축소 읽기 모드와 프로세스 정리 제약을 추가했다. `setup.sh`는 `uv sync`와 외부 저장소 복제를 사용하며 아래의 잠금 설치 검증과 다르다. 두 검토는 실기 시험이 아니며, 새 현장 제보의 원인을 확인한 결과도 아니다.

## 승인 후 확인할 순서

1. **설치·시작:** 깨끗한 macOS arm64와 Windows x64 환경에서 Python 3.12 잠금 의존성 설치, `run-plan check experiments/local-baseline.json`, 읽기 서버와 작업 서버 각각의 시작·종료를 기록한다. macOS는 시스템 Bash와 최신 Bash, Windows는 네이티브와 WSL2 결과를 분리한다. 시작 직후 포트 응답뿐 아니라 정상 종료 후 포트 해제까지 확인한다.
2. **읽기 전용 지원 결정:** 테스트 작성자가 보관한 고정 입력·기대 보고서 바이트 및 증거 참조를 기준으로, 별도 디렉터리의 닫힌 `run.sqlite3`에서 읽기 서버 응답을 대조한다. 정상·거부 양쪽에서 원본 및 sidecar 변경 여부도 확인한다. Linux의 읽기 테스트 통과를 대체 근거로 쓰지 않는다.
3. **범위 결정 후 변경:** 런처와 프런트엔드만 지원할지, 네이티브 백엔드의 파일 소유권·잠금·안전한 예약·자식 프로세스 정리까지 지원할지 별도로 승인한다. PDF 자원 제한이나 심링크·소유권 검사 생략은 동등한 구현이 아니다. 최초 조사 이후 제품 변경 범위는 보관본 뷰어의 마운트 빌드 설정이다.
