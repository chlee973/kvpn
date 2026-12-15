# KVPN (KAIST VPN 메뉴 막대 앱)

대전(`kvpn.kaist.ac.kr`) 및 서울(`kvpns.kaist.ac.kr`) 캠퍼스 VPN을 메뉴 막대에서 간편하게 연결/해제할 수 있는 macOS 앱입니다.

## 설치 방법 (Homebrew)

```bash
brew install --cask chlee973/tap/kvpn
```

- `openconnect`가 자동으로 함께 설치됩니다.
- 업데이트: `brew upgrade --cask chlee973/tap/kvpn`
- 삭제: `brew uninstall --cask chlee973/tap/kvpn`

### 수동 설치 (`.zip`)

1. `brew install openconnect`
2. [Releases](https://github.com/chlee973/kvpn/releases)에서 `KVPN.zip` 다운로드 후 압축 해제, `KVPN.app`을 `/Applications`로 이동
3. `xattr -cr /Applications/KVPN.app`

## 사용 방법

- `KVPN.app`을 실행하면 상단 메뉴 막대에 `KVPN` 아이콘이 나타납니다.
- 메뉴 막대의 `KVPN`을 클릭해 **대전 VPN 연결** 또는 **서울 VPN 연결**을 선택하세요.
- Ghostty가 설치되어 있으면 Ghostty 창에서, 없으면 macOS 기본 **Terminal.app**에서 학교 로그인 및 2차 인증을 진행합니다.
- 인증 후 Touch ID 또는 macOS 관리자 암호 창에서 VPN 연결을 승인합니다.

## URL 스킴 (선택)

터미널이나 단축어 등에서 바로 실행할 수 있습니다.

- 대전 연결: `open kaist-vpn://connect`
- 서울 연결: `open kaist-vpn://connect-seoul`
- 연결 해제: `open kaist-vpn://disconnect`

## 직접 빌드

```bash
./build.sh
```

빌드 결과물은 `dist/KVPN.app`과 `dist/KVPN.zip`에 생성됩니다.

## 라이선스 및 출처

- KAIST 포털 인증 클라이언트: [predict-woo/kaist-openconnect](https://github.com/predict-woo/kaist-openconnect) (MIT License, [LICENSE](resources/terminal-auth/upstream/LICENSE))
