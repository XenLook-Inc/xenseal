<p align="center">
  <a href="https://xenlook.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/www/brand/xenlook-lockup-dark.svg">
      <img src="web/www/brand/xenlook-lockup-light.svg" alt="XenLook" height="40">
    </picture>
  </a>
</p>

# XenSeal

[English](README.md) · **한국어** · [설계 논문](docs/paper-ko.md) ([English](docs/paper-en.md))

오래 남는 파일 서명을 위한 양자내성(post-quantum) 서명 도구입니다. Rust로
만들었고, 명령줄과 브라우저에서 씁니다. RFC 10073 복합 서명(ML-DSA-65 +
Ed25519)과, 파일 옆에 따로 붙는 「seal(봉인) 파일」을 만듭니다.

**[브라우저에서 바로 써 보기 →](https://xenlook-inc.github.io/xenseal/)**
파일은 어디에도 올라가지 않습니다. 서명과 검사는 내 컴퓨터 안의
WebAssembly에서만 돌아갑니다.

```console
$ curl -fsSL https://xenlook-inc.github.io/xenseal/install.sh | sh
$ xenseal keygen                    # 처음 한 번: 내 키 한 쌍을 만듭니다
$ xenseal sign contract.pdf         # contract.pdf.xenseal.json 을 만듭니다
$ xenseal verify contract.pdf --pub alice.pub
  ✓ VALID  contract.pdf
```

> **상태: 초기 버전, 외부 감사 받지 않음.** xenseal은 제3자 검토를 받지
> 않았습니다. 안에서 쓰는 ML-DSA 구현(RustCrypto
> [`ml-dsa`](https://crates.io/crates/ml-dsa) 크레이트)도 1.0 이전이고 독립
> 감사를 받지 않았습니다. 중요한 일에 쓰기 전에 영어 README의
> [Security](README.md#security) 절을 읽어 주세요. 이 한국어 안내는 요약이며,
> 내용이 다르면 [영어 README](README.md)가 기준입니다.

## 왜 필요한가

계약서, 배포 파일, 보관 기록에 붙인 서명은 10년, 20년 뒤에도 확인해야 할 수
있습니다. Ed25519 같은 기존 서명은 큰 양자컴퓨터가 나오면 위조될 수 있습니다.
ML-DSA(FIPS 204)는 양자 공격에 견디도록 설계됐지만 아직 역사가 짧습니다.

**복합(composite) 서명**은 둘을 함께 씁니다. 두 서명이 모두 맞아야 통과하므로,
위조하려면 ML-DSA-65 *와* Ed25519를 둘 다 깨야 합니다. 로그인 토큰처럼 금방
버리는 서명에는 지금 큰 이득이 없고, 몇 년 동안 확인 가능해야 하는 자료에
의미가 있습니다.

## 설치

```sh
# macOS / Linux
curl -fsSL https://xenlook-inc.github.io/xenseal/install.sh | sh
# Windows (PowerShell)
irm https://xenlook-inc.github.io/xenseal/install.ps1 | iex
# Homebrew (macOS / Linux)
brew install xenlook-inc/tap/xenseal
# Node.js, 전역 설치 없이 (모든 OS)
npx xenseal --version
# 또는 Rust 1.89 이상: cargo install xenseal-cli
```

설치가 싫으면 [웹 앱](https://xenlook-inc.github.io/xenseal/)을 여세요.

GitHub Actions에서는 [`XenLook-Inc/setup-xenseal@v1`](https://github.com/XenLook-Inc/setup-xenseal)
으로 설치와 검사를 한 단계에서 할 수 있습니다.

```yaml
- uses: XenLook-Inc/setup-xenseal@v1
  with:
    verify: dist/app.tar.gz
    public-key: keys/release.pub
```

## 사용법

```console
$ xenseal keygen                   # 처음 한 번; 암호(passphrase)를 묻습니다
$ xenseal sign report.pdf          # report.pdf.xenseal.json 을 만듭니다
$ xenseal verify report.pdf        # 종료 코드 0 = 맞음, 1 = 틀림
  ✓ VALID  report.pdf
```

`verify`는 기본으로 `report.pdf.xenseal.json`과 내 공개 키를 찾습니다. 다른
사람의 키로 검사하려면 `--pub`을 주세요. 파일이 바뀌었거나 다른 키로 만든
seal이면 그 이유를 쉬운 말로 알려 주고 1로 끝납니다.

공개 키(`~/.xenseal/` 안의 `.pub` 파일)는 나눠 줘도 됩니다. 비밀 키와 암호는
누구에게도 보내지 마세요.

## 할 수 있는 것과 없는 것

할 수 있는 것:

* 파일이 서명된 뒤 한 글자라도 바뀌었는지 확인
* 누가(어떤 키가) 서명했는지 확인
* RFC 3161 타임스탬프 기관(TSA)의 시각 증명을 seal에 붙이기
* RFC 10073 표준 키 형식(SPKI, PKCS#8)으로 다른 구현과 키 주고받기

할 수 없는 것:

* 서명자가 적은 시각(`signed_at`)만으로 「언제」를 증명하지는 못합니다. 시각
  증명이 필요하면 TSA 토큰을 붙이세요.
* 인증서 발급·폐기(PKI), X.509 인증서 검사, CMS는 하지 않습니다.
* 암호화나 키 교환 도구가 아닙니다.
* 한국형 서명 HAETAE(KpqC) 조합은 실험 기능(`kpqc-experimental`, 기본 꺼짐)
  입니다. 라이브러리와, 직접 빌드한 명령줄 도구(`--suite`)에만 있고 배포
  바이너리·npm·Homebrew에는 들어 있지 않습니다. 감사받지 않은 `kpqc`
  크레이트를 쓰며, KCMVP 검증을 받지 않았습니다. `kpqc` 0.3.0의 서명 바이트는
  공식 HAETAE 1.1.2 KAT와 다릅니다(가우스 샘플러가 다름). 그래서 이 조합의
  합격 기준은 서명 바이트 일치가 아니라 양방향 검증입니다. 키는 100건 모두
  같고, 공식 서명 100건이 `kpqc`에서, `kpqc` 서명 100건이 공식 C 검증기에서
  검증됩니다(뒤쪽은 한 번 손으로 확인, CI 아님). 원작자에게 알린 곳:
  [KpqC/kpqc-test-vectors#1](https://github.com/KpqC/kpqc-test-vectors/issues/1).
  자세한 내용은 README.md를 보세요.

## 문서

| 하고 싶은 일 | 문서 |
|---|---|
| 모든 명령, 종료 코드, 환경 변수 | [cli/README.md](cli/README.md) |
| 자주 묻는 질문, 오류 메시지 뜻 | [docs/FAQ.md](docs/FAQ.md) |
| 문서 전체 목록 | [docs/README.md](docs/README.md) |
| Rust 라이브러리 API | [docs.rs/xenseal](https://docs.rs/xenseal) |
| 위협 모델 | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) |
| 설계 논문 (왜 이렇게 만들었나, 참고문헌 37편) | [한국어](docs/paper-ko.md) · [English](docs/paper-en.md) |
| 보안 문제 알리기 | [SECURITY.md](SECURITY.md) |

문서는 영어가 기준이며, 이 페이지만 한국어로 제공합니다.

## 만든 사람

* 프로듀싱·기획·설계·감수: **남현우 교수 (Hyunwoo Nam, Prof.)**, XenLook
* 코딩: **Claude Opus 5.5** (Anthropic), 위 기획·감수 아래에서 작성

자세한 내용은 [AUTHORS.md](AUTHORS.md).

## 라이선스

[Apache License 2.0](LICENSE-APACHE) 또는 [MIT](LICENSE-MIT) 중 원하는 쪽을
고를 수 있습니다.

Copyright (c) 2026 [XenLook](https://xenlook.com). XenLook 이름과 로고는 위
라이선스에 포함되지 않습니다. [NOTICE](NOTICE)를 보세요.
