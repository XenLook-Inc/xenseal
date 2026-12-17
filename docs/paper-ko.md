# 양자컴퓨터 시대에도 믿을 수 있는 파일 서명 만들기
### — 오픈소스 양자내성 서명 도구 XenSeal의 설계와 구현

**남현우** (서경대학교 교수, Seokyeong University)
구현(코딩): Claude Opus 5.5 (Anthropic) — 연구 기획·설계·감수는 저자가 수행하였다.

*English version: [paper-en.md](paper-en.md)*

---

### 요약

본 연구는 양자컴퓨터가 실용화된 이후에도 위조할 수 없는 파일 전자서명 도구 XenSeal을 설계하고 오픈소스로 공개하였다. XenSeal은 미국 국립표준기술연구소(NIST)의 양자내성 서명 표준 ML-DSA-65와 기존의 Ed25519를 하나로 묶은 IETF 합성 서명 형식(RFC 10073)을 채택하여, 두 알고리즘 중 하나가 깨지더라도 서명의 안전성이 유지되도록 하였다. 본 도구는 명령줄 프로그램, Rust 라이브러리, 브라우저 데모의 세 형태로 제공되며, 58개의 자동 시험, 4종의 퍼징, OpenSSL 3.5와의 양방향 교차 검증을 통하여 검증되었다. 한국 인터넷 서비스의 양자내성암호 키 교환 지원율이 2.3%로 지원 서비스 10만 개 이상 국가 가운데 가장 낮다는 측정 결과(Censys, 2026)에 비추어, 본 연구는 누구나 무료로 쓰고 고칠 수 있는 기반 도구를 제공함으로써 한국은 물론 세계의 양자내성암호 전환에 기여하고자 한다.

---

### 1. 연구배경

공개키 암호는 인터넷 보안의 근간이다. 오늘날 널리 쓰이는 RSA와 타원곡선 암호는 큰 수의 소인수분해와 이산로그 문제가 어렵다는 가정에 기대고 있으나, Shor(1997)는 충분한 규모의 양자컴퓨터가 이 두 문제를 다항 시간 안에 풀 수 있음을 보였다[1]. 이에 따라 NIST는 2024년 8월 양자내성 키 교환 표준 FIPS 203과 서명 표준 FIPS 204·205를 확정하였고[2][3][4], 고전 공개키 알고리즘의 단계적 폐기 일정을 제시하였다[5]. 2026년 12월 1일에는 미국 국가안보국(NSA)이 양자내성암호 전환을 앞당기기 위해 지금 바로 실행할 조치를 정리한 사이버보안 권고문(CSA)을 공개하였다[6].

전자서명은 이 위협에 특히 취약하다. 계약서, 소프트웨어 배포 파일, 연구 데이터, 저작물과 같이 수십 년 동안 진위를 증명해야 하는 파일에 오늘 붙인 서명은, 미래에 양자컴퓨터가 등장하면 위조와 구별할 수 없게 된다. 암호문을 지금 수집해 두었다가 나중에 해독하는 「지금 저장, 나중 해독(Harvest Now, Decrypt Later)」 위협이 키 교환의 문제라면, 장기 보존 서명의 위조 가능성은 서명의 문제이며, 두 경우 모두 전환을 미룰수록 피해가 커진다.

그러나 한국의 전환 속도는 주요국에 비하여 현저히 느리다. 인터넷 측정 기업 Censys가 2026년 12월 공개한 조사에 따르면, 전 세계에서 TLS를 사용하는 인터넷 서비스 133,947,623개 가운데 키 교환에 양자내성암호를 하나 이상 지원하는 서비스는 26,922,311개(20.1%)였다[8]. 한국은 TLS 서비스 수가 15,192,245개로 미국(32,965,666개)에 이어 두 번째로 많았으나, 그 가운데 양자내성암호를 지원하는 서비스는 355,676개(2.3%)에 그쳤다[8]. 같은 조사에서 미국은 27.1%, 일본은 18.2%, 중국은 8.4%였으며, 양자내성암호 지원 서비스가 10만 개 이상 관측된 국가 가운데 한국의 비율이 가장 낮았다[8]. 이 결과는 국내 언론에도 보도되었다[7]. Censys가 매일 갱신하는 공개 측정판에서도 2026년 12월 17일 기준 한국의 IP 서비스 지원율은 2.5%로, 같은 조건(지원 서비스 10만 개 이상)을 충족하는 32개국 가운데 가장 낮아 위 결과가 재현되었다[36].

다만 이 수치를 해석할 때에는 두 가지 한계를 함께 고려해야 한다. 첫째, 측정 단위는 웹사이트가 아니라 IP 주소와 포트로 구분되는 '서비스'이며, HTTPS뿐 아니라 TLS를 쓰는 모든 프로토콜을 포함한다[8]. 둘째, 같은 측정판에서 한국 IP 서비스 약 1,326만 개 가운데 약 1,005만 개가 단일 통신사 망(AS4766)에 있고 그 지원율이 0.7%여서, 소수 대형 망의 설정이 국가 전체 비율을 크게 좌우한다[36]. 실제로 측정판의 '이름 있는 사이트(named sites)' 집계에서는 한국의 지원율이 35.7%로 일본(36.4%)과 비슷하다[36]. 그럼에도 국가 인터넷 기반 시설 전체로 보면 전환이 늦다는 사실은 변하지 않는다. 또한 이 수치는 모두 키 교환에 관한 것이며, 전자서명 영역의 전환은 표준화가 더 늦게 진행된 만큼 이보다 앞서 있다고 보기 어렵다.

정책적 기반은 마련되고 있다. 정부는 2023년 7월 「범국가 양자내성암호 전환 마스터플랜」을 통하여 2030년까지 기술·제도 기반을 확보하고 2035년까지 국가 전반을 양자내성암호로 전환한다는 목표를 세웠다[9][10]. 이어 2025년 「범국가 양자내성 암호체계 전환 종합 추진계획」을 거쳐, 2026년 11월에는 관계부처 합동 회의에서 국가 기밀·기반시설 등 중요시스템의 전환 목표 시점을 2035년에서 2031년으로 앞당겼으며, 국가정보원은 국가·공공기관용 「암호 안전성 기준」과 「양자내성암호 전환 가이드북」 초안을 공개하였다[10]. 한국형 양자내성암호 공모(KpqC)는 2025년 1월 HAETAE, AIMer, SMAUG-T, NTRU+를 최종 선정하였다[11][12]. 한국인터넷진흥원(KISA)은 2025년 에너지·의료·행정 3개 분야에서, 2026년에는 통신·금융 등 5개 분야에서 시범 전환을 진행하였고, 2026년 12월 「민간 양자내성암호 전환 가이드」 초안을 배포하였다[13][14]. 그러나 민간 부문은 아직 정부가 참가 기업을 공모하여 분야별로 지원하는 시범 전환 단계에 있으며[37], KISA 역시 전환 준비가 「현재 암호 사용 현황」 파악에서부터 시작되어야 한다고 강조하는 상황이다[14].

이처럼 제도와 실제 사용 사이의 간극이 큰 원인 가운데 하나는, 개발자와 일반 사용자가 지금 바로 내려받아 쓸 수 있는 표준 기반 양자내성 도구가 드물다는 데 있다. 본 연구는 이 간극을 메우는 데서 출발하였다.

### 2. 연구목적

본 연구의 목적은 다음 세 가지이다.

첫째, 국제 표준을 그대로 따르는 양자내성 파일 서명 도구를 구현하는 것이다. 독자 형식을 만들지 않고 NIST FIPS 204와 IETF RFC 10073을 따름으로써, XenSeal로 만든 서명을 다른 표준 구현체로도 검증할 수 있게 하였다.

둘째, 전환기의 위험을 줄이는 것이다. 양자내성 알고리즘은 역사가 짧아 아직 발견되지 않은 약점이 있을 수 있다. 본 연구는 새 알고리즘(ML-DSA-65)과 검증된 기존 알고리즘(Ed25519)을 함께 요구하는 합성 서명을 채택하여, 어느 한쪽만 깨져서는 서명을 위조할 수 없도록 하였다.

셋째, 누구나 쉽게 쓸 수 있게 하는 것이다. 한국의 낮은 도입률이 보여 주듯, 표준이 있어도 쓰기 어려우면 전환은 일어나지 않는다. 본 연구는 한 줄 설치, 여섯 개의 단순한 명령, 설치 없이 쓰는 브라우저 데모를 제공하고, MIT 또는 Apache-2.0 이중 라이선스로 공개하여 기업과 기관이 비용 없이 도입하고 고칠 수 있게 하였다. 이를 통하여 한국의 양자내성암호 전환에 실질적인 도구를 보태고, 나아가 세계의 오픈소스 생태계에 기여하고자 한다.

### 3. 연구방법

본 연구는 문헌 조사, 기존 도구 비교 분석, 설계, 구현, 검증의 순서로 수행되었다.

문헌 조사에서는 NIST 표준 문서(FIPS 203·204·205, IR 8547)와 IETF 문서(RFC 10073, RFC 3161, RFC 8032, RFC 5958, RFC 8018, RFC 7914)를 기준 자료로 삼았다. 기존 도구 비교에서는 GitHub에서 별을 많이 받은 서명·양자내성 프로젝트(age, Sigstore cosign, liboqs, minisign, Cloudflare CIRCL, RustCrypto 등)의 기능과 문서 구성, 공개 방식을 분석하였다.

구현에는 메모리 안전성을 언어 차원에서 보장하는 Rust를 사용하였으며, 라이브러리 전체에 안전하지 않은 코드(unsafe)의 사용을 컴파일러 수준에서 금지하였다. 코드 작성은 생성형 AI(Claude Opus 5.5)가 담당하였고, 저자는 요구사항 정의, 구조 설계, 표준 적합성 판단, 결과 검토와 승인을 맡았다. AI가 작성한 코드의 신뢰성은 사람의 판단만이 아니라 표준 시험 벡터, 다른 구현체와의 상호운용 시험, 퍼징, 정적 분석 등 기계적으로 재현 가능한 방법으로 확인하였으며, 이 과정은 모두 공개 저장소의 자동화 작업(GitHub Actions)으로 누구나 다시 실행할 수 있다.

### 4. 기존사례

파일 서명 분야의 대표 도구는 다음과 같이 정리된다. 표의 내용은 2026년 12월 17일 기준 각 프로젝트의 공개 자료에 근거한다.

**표 1. 주요 서명 도구의 양자내성 지원 비교**

| 도구 | 양자내성 서명 | 방식 | 비고 |
|---|---|---|---|
| minisign 2 [15] | 지원 (2026-12-04 발표) | SLH-DSA 단독 | 공개키 32바이트, 독자 형식, IETF 합성 형식 아님 |
| OpenSSL 3.5 [16] | 지원 | ML-DSA 등 | 범용 암호 라이브러리, 파일 서명 전용 도구 아님 |
| liboqs [17] | 지원 | 다수 알고리즘 | 연구·시험용 C 라이브러리 |
| Sigstore cosign [18] | 기본은 고전 서명 | — | 컨테이너·바이너리 투명성 서명 |
| GnuPG [19] | 서명은 고전 방식 | — | 범용 암호화·서명 도구 |
| **XenSeal** | **지원** | **ML-DSA-65 + Ed25519 합성 (RFC 10073)** | 파일 서명 전용, 브라우저 데모, RFC 3161 타임스탬프 |

가장 가까운 비교 대상은 minisign 2이다. minisign은 「단순한 파일 서명 도구」로 널리 쓰여 왔으며[15], 2026년 12월 발표된 2판은 해시 기반 서명 SLH-DSA를 채택하였다. 해시 기반 서명은 안전성 가정이 보수적이고 공개키가 32바이트로 매우 작다는 장점이 있으나, 서명이 FIPS 205 기준 128비트 보안 매개변수에서 7,856~17,088바이트로 크고[4], 기존 알고리즘과 결합하지 않은 단독 방식이며, IETF 표준 형식이 아닌 자체 형식을 쓴다. XenSeal은 공개키가 약 1.9KB로 더 크지만, 서명은 약 3.3KB로 더 작고, 두 알고리즘을 함께 요구하는 표준 합성 형식을 쓴다는 점에서 설계 방향이 다르다. 두 도구는 경쟁 관계라기보다 서로 다른 위험 판단에 따른 선택지로 보는 것이 타당하다.

OpenSSL 3.5와 liboqs는 양자내성 알고리즘을 제공하는 라이브러리이며, 일반 사용자가 파일에 서명하고 검증하는 도구는 아니다. Sigstore와 GnuPG는 널리 쓰이는 서명 체계이지만, 본 연구 시점에 기본 서명 방식은 고전 알고리즘이다.

### 5. 연구내용

#### 5.1 전체 구조

XenSeal은 하나의 Rust 핵심 라이브러리 위에 세 가지 사용 형태를 얹은 구조이다. 첫째는 명령줄 프로그램(CLI)으로 일반 사용자와 자동화 작업을 위한 것이고, 둘째는 다른 프로그램에 넣어 쓸 수 있는 Rust 라이브러리(crates.io 게시)이며, 셋째는 WebAssembly로 컴파일하여 브라우저 안에서 동작하는 웹 데모이다. 핵심 라이브러리의 소스는 약 2,600줄로, 외부 검토가 가능하도록 작게 유지하였다.

암호 연산을 실제로 수행하는 하부 구현(백엔드)은 교체할 수 있게 설계하였다. 기본값은 순수 Rust 구현인 RustCrypto이며[20], 선택적으로 형식 검증을 거친 libcrux[21] 또는 AWS의 aws-lc-rs[22]를 쓸 수 있다. 이는 특정 구현체에 결함이 발견되더라도 서명 형식을 바꾸지 않고 하부 구현만 교체할 수 있게 하기 위한 것이다.

#### 5.2 합성 서명 알고리즘

XenSeal의 서명 알고리즘은 RFC 10073이 정의한 MLDSA65-Ed25519 합성 서명이다[23]. 하나의 서명은 ML-DSA-65 서명(3,309바이트)과 Ed25519 서명(64바이트)으로 이루어지며, 공개키도 ML-DSA-65 공개키(1,952바이트)와 Ed25519 공개키(32바이트)로 구성된다. 검증은 두 서명이 모두 유효할 때에만 성공한다. 따라서 공격자는 격자 기반 문제(ML-DSA)와 타원곡선 문제(Ed25519)를 동시에 깨야 서명을 위조할 수 있다. 양자컴퓨터가 Ed25519를 무력화하더라도 ML-DSA-65가 보호를 유지하고, 반대로 ML-DSA-65에서 예상치 못한 약점이 발견되더라도 양자컴퓨터가 실용화되기 전까지는 Ed25519가 보호를 유지한다.

ML-DSA-65는 NIST 보안 범주 3에 해당하는 매개변수 집합이다[2]. 또한 XenSeal은 서명 대상 앞에 `xenseal.seal.v1`이라는 고유 문맥 문자열을 붙여 서명한다. 이는 같은 키로 만든 서명이 다른 용도의 서명으로 오인되는 것을 막는 영역 분리(domain separation) 장치이다.

#### 5.3 서명 파일(seal) 형식

XenSeal은 원본 파일을 건드리지 않고, 사람이 읽을 수 있는 JSON 형식의 별도 서명 파일(seal)을 만든다. seal에는 형식 버전(`xenseal`), 알고리즘 식별자(`alg`), 서명자 공개키의 지문(`signer`), 서명 시각(`signed_at`), 원본 파일의 길이(`content_length`)와 SHA-512 요약값(`content_sha512`), 선택 항목인 파일 이름(`name`)과 미디어 형식(`media_type`), 서명값(`signature`), 그리고 선택 항목인 RFC 3161 타임스탬프(`timestamp`)가 담긴다. 정의되지 않은 항목이나 중복된 항목이 있는 seal은 해석 단계에서 거부된다.

서명의 대상은 문맥 문자열, 형식 버전, 서명자 공개키 전체의 SHA-256 요약값, 서명 시각, 파일 길이, 파일의 SHA-512 요약값, 파일 이름, 미디어 형식을 정해진 순서로 이어 붙인 값이다. 즉, 파일 내용뿐 아니라 파일 이름, 길이, 서명 시각, 서명자 키도 서명의 보호를 받으므로, 누군가 seal의 이름이나 시각만 고쳐 다른 파일의 서명처럼 쓰는 것을 막을 수 있다. 다만 타임스탬프는 서명이 끝난 뒤에 덧붙이는 항목이어서 서명의 보호 범위 밖에 있으며, 이를 변조하면 시각 증명이 사라질 수는 있어도 서명을 위조할 수는 없다. 형식에 버전 번호를 둔 것은 향후 알고리즘이 바뀌더라도 이전 서명을 계속 검증할 수 있게 하기 위함이다.

#### 5.4 검증 절차

seal에는 공개키 자체가 아니라 그 지문만 담기므로, 검증자는 자신이 따로 확보한 서명자의 공개키 파일로 검증하여야 한다(지정하지 않으면 검증자 자신의 키가 쓰인다). 이는 seal에 적힌 키를 그대로 믿고 통과시키는 오류를 구조적으로 막기 위한 설계이다. 검증기는 먼저 seal의 지문이 주어진 공개키와 일치하는지 확인하고, 이어 합성 서명의 두 부분을 모두 검증한 다음, 마지막으로 원본 파일의 길이와 SHA-512 요약값을 seal의 값과 대조한다. 어느 단계에서든 하나라도 실패하면 서명은 거부되며, 일부만 통과한 상태를 「부분적으로 유효」로 취급하지 않는다.

#### 5.5 키 관리

개인키는 국제 표준 형식인 PKCS#8(RFC 5958)로 저장된다[24]. 사용자가 암호를 지정하면 키 파일은 PBES2(RFC 8018) 방식으로 암호화되며[25], 암호에서 암호화 키를 만드는 과정에는 무차별 대입을 어렵게 하는 scrypt(RFC 7914)를[26], 실제 암호화에는 AES-256-CBC를 사용한다. scrypt의 비용 매개변수는 N = 2^17(메모리 약 128MiB)로 설정하였다. 암호 입력은 세 번까지 시도할 수 있고, 자동화 환경을 위해 환경 변수(`XENSEAL_PASSPHRASE`)로도 전달할 수 있다. 다만 이 메모리 요구량은 OpenSSL의 기본 scrypt 메모리 한도(32MB)를 넘기 때문에, 키 파일이 표준 PKCS#8 형식이라 하더라도 OpenSSL이 기본 설정으로 바로 열 수는 없다.

#### 5.6 장기 유효성: 타임스탬프

서명이 수십 년 뒤에도 의미를 가지려면 「그 서명이 언제 만들어졌는가」를 제3자가 증명할 수 있어야 한다. XenSeal은 RFC 3161 시점확인(타임스탬프) 프로토콜을 지원하여[27], 서명을 외부 시점확인기관(TSA)에 보내 받은 시각 증명을 seal에 함께 담을 수 있게 하였다. 다만 현재 대부분의 TSA는 고전 알고리즘으로 서명하므로, 시각 증명 자체의 수명은 그 TSA 알고리즘의 수명을 넘지 못한다. 본 연구는 이 한계를 문서에 명시하였다.

#### 5.7 사용자 인터페이스와 설치

명령은 키 생성(keygen), 서명(sign), 검증(verify), 서명 내용 보기(inspect), 공개키 내보내기(pubkey), 타임스탬프 추가(timestamp)의 여섯 개로 한정하였다. 설치는 Rust 패키지 관리자(cargo), Node.js(npm 및 `npx xenseal`), macOS·Linux용 Homebrew, 한 줄 설치 스크립트, 그리고 GitHub Actions 작업 단계(`setup-xenseal`)로 제공된다. 웹 데모는 설치 없이 브라우저만으로 키 생성, 서명, 검증을 해 볼 수 있으며, 모든 연산은 사용자의 브라우저 안에서 WebAssembly로 수행되어 파일이 서버로 전송되지 않는다[28].

#### 5.8 검증과 품질 보증

본 연구는 구현의 정확성을 다음 다섯 가지 방법으로 확인하였다.

첫째, 자동 시험이다. 단위 시험과 통합 시험을 합하여 58개의 시험이 있으며, 여기에는 IETF LAMPS 작업반이 공개한 표준 시험 벡터와 알려진 정답 시험(KAT)이 포함된다.

둘째, 상호운용 시험이다. 현재 어떤 OpenSSL 판도 RFC 10073 합성 서명을 하나의 알고리즘으로 구현하고 있지 않으므로, 본 연구는 합성 서명을 이루는 두 부분을 OpenSSL 3.5로 각각 대조하는 방식을 택하였다. XenSeal이 만든 서명의 ML-DSA-65 부분과 Ed25519 부분을 OpenSSL이 각각 검증하고, 반대로 OpenSSL이 만든 두 서명을 XenSeal이 합성 서명으로 묶어 검증한다. 여기에 잘못된 문맥 문자열과 변조된 서명이 반드시 거부되는지 확인하는 음성 대조 시험을 더하였다. 같은 코드가 서명과 검증을 모두 하면 메시지 구성의 오류가 있어도 시험이 통과하므로, 독립 구현체와의 대조는 XenSeal이 독자 해석이 아닌 표준 그대로 구현되었는지를 확인하는 절차가 된다.

셋째, 퍼징이다. 합성 서명 검증, 키 파일 해석, seal JSON 해석, 타임스탬프 해석의 네 영역에 무작위 입력을 대량으로 넣어 비정상 종료나 오동작이 없는지 시험한다.

넷째, 정적 분석과 공급망 보안이다. 저장소에는 11개의 자동화 작업이 있으며, CodeQL 정적 분석, 의존성 점검(cargo deny), 태그 기준의 CI 릴리스 빌드와 해시 목록·빌드 출처 증명·SBOM 발행이 포함된다. 다만 릴리스 바이너리의 비트 단위 재현 가능성은 아직 입증하지 않았으며, 위협 모델 문서에 미비점으로 밝혀 두었다. 오픈소스 보안 평가 지표인 OpenSSF Scorecard에서 7.7점을 받았고[29], OpenSSF Best Practices 배지(passing)를 취득하였다[30].

다섯째, 언어 수준의 안전성이다. 라이브러리 전체에서 unsafe 코드를 금지하여 메모리 오류에 따른 취약점의 범주를 원천적으로 줄였다.

#### 5.9 성능

Arm 서버 CPU(Cortex-X925/A725) 한 코어에서 1KiB 메시지를 대상으로 300회 평균을 측정한 결과, 서명은 약 0.56ms, 검증은 약 0.07ms, 키 생성은 약 0.38ms가 소요되었다. ML-DSA의 서명 시간은 내부 재시도 구조 때문에 실행마다 달라질 수 있으며, 큰 파일에서는 서명 연산보다 파일 요약(해시) 시간이 전체 시간을 좌우한다. 이 수치는 단일 환경의 측정값으로, 다른 하드웨어에서의 결과는 다를 수 있다.

#### 5.10 위협 모델과 한계

본 연구는 보호 대상, 공격자 유형, 각 방어 수단과 그 검증 방법, 신뢰 경계, 범위 밖 항목, 알려진 미비점을 위협 모델 문서로 공개하였다[31]. 주요 한계는 다음과 같다. XenSeal은 인증서 체계나 CMS 서명 데이터를 만드는 범용 PKI 라이브러리가 아니며, 공개키를 누구의 것으로 믿을지는 사용자가 별도 경로로 확인해야 한다. 타임스탬프의 수명은 5.6절에서 밝힌 바와 같이 TSA의 알고리즘에 의존한다. 릴리스 바이너리의 비트 단위 재현 가능성도 아직 입증되지 않았다. 또한 본 도구는 아직 외부 기관의 독립적인 보안 감사를 받지 않았으며, 공개 저장소에서 외부 검토를 요청하고 있다[32]. 본 연구는 XenSeal이 다른 도구보다 「더 안전하다」고 주장하지 않으며, 위의 설계 목표를 투명하게 제시하는 데 목적을 둔다.

### 6. 기대 및 성과

본 연구의 성과는 다음과 같다. XenSeal 0.1.2가 GitHub[33], Rust 패키지 저장소 crates.io[34], npm[35], Homebrew를 통하여 공개되었으며, 웹 데모가 운영되고 있다[28]. 구현은 NIST와 IETF의 최신 표준을 따르며, 합성 서명을 이루는 두 부분이 독립 구현체인 OpenSSL 3.5와 양방향으로 일치함이 자동 시험으로 확인되었다.

기대 효과는 세 가지이다. 첫째, 한국의 양자내성암호 전환에 즉시 쓸 수 있는 실용 도구를 제공한다. 2.3%라는 낮은 지원율은 앞서 보았듯 소수 대형 망의 설정에 크게 좌우되지만, 개별 기업과 기관이 전환을 시작하는 데 필요한 도구와 경험도 아직 부족하다. 무료 오픈소스 도구는 기업과 기관이 비용 부담 없이 시험 전환을 시작하는 출발점이 될 수 있다. 둘째, 교육과 연구의 자료가 된다. 약 2,600줄의 작은 코드, 공개된 위협 모델, 재현 가능한 시험은 대학과 연구기관에서 양자내성 서명을 가르치고 실습하는 교재로 활용될 수 있다. 셋째, 세계 오픈소스 생태계에 기여한다. 표준 합성 형식을 따르는 독립 구현이 늘어날수록 표준의 해석 오류가 드러나고 상호운용성이 높아지며, 이는 한국만이 아니라 전 세계의 양자내성암호 전환을 앞당기는 데 보탬이 된다.

향후 과제로는 외부 보안 감사, 한국형 양자내성 서명(HAETAE, AIMer) 지원 검토, 양자내성 타임스탬프 연계, Windows 패키지 관리자(winget) 등록 완료를 계획하고 있다. 본 연구가 한국의 양자내성암호 전환에 작은 디딤돌이 되고, 나아가 세계의 안전한 디지털 미래에 기여하기를 바란다.

---

### 참고문헌

(모든 URL은 2026-12-17 접속 확인)

[1] P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer," *SIAM Journal on Computing*, vol. 26, no. 5, 1997. https://arxiv.org/abs/quant-ph/9508027

[2] NIST, FIPS 204, *Module-Lattice-Based Digital Signature Standard*, 2024. https://csrc.nist.gov/pubs/fips/204/final

[3] NIST, FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024. https://csrc.nist.gov/pubs/fips/203/final

[4] NIST, FIPS 205, *Stateless Hash-Based Digital Signature Standard*, 2024. https://csrc.nist.gov/pubs/fips/205/final

[5] NIST, IR 8547 (초안), *Transition to Post-Quantum Cryptography Standards*. https://csrc.nist.gov/pubs/ir/8547/ipd

[6] NSA, "Cybersecurity Advisory: Immediate Actions to Push Toward Post-Quantum," 2026-12-01 (PDF, 7쪽). https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF (보관본: http://web.archive.org/web/20261205150110/https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)

[7] 아시아경제, "PQC Support Rate in the 2% Range... South Korea's Security Industry Steps…," 2026-12-11. https://view.asiae.co.kr/en/article/2026121108590094017

[8] Censys, "How ready is the Internet for the post-quantum transition?," *Censys Blog*, 2026-12-03 (1차 자료: 국가별 TLS 서비스 수·PQC 지원 수 표 포함). https://censys.com/blog/how-ready-is-the-internet-for-the-post-quantum-transition/

[9] 삼성SDS, 「미래 전장의 새로운 방패, 양자내성암호로의 대전환」 (국가정보원 관계부처 합동 마스터플랜 2023.07.12 로드맵 인용). https://www.samsungsds.com/kr/insights/the-great-transition-to-pqc.html

[10] 국가정보원, 「국정원, 양자시대 대비 안전한 '암호 사용기준ㆍ지침' 제시」, 보도자료, 2026-11-16 (1차 자료: 2023 마스터플랜·2025 종합 추진계획 언급, 중요시스템 전환 목표 2035→2031). https://www.nis.go.kr:4016/CM/1_4/view.do?seq=433

[11] PostQuantum.com, "How PQC Migration Differs Around the World in 2026." https://postquantum.com/post-quantum/pqc-migration-global-divergence/

[12] 양자내성암호연구단(KpqC). https://kpqc.or.kr/

[13] ZDNet Korea, 「'2026 PQC 전환 성과공유회' 열려...통신·금융 등 5개 분야 시행」, 2026-12-09. https://zdnet.co.kr/view?no=20261209141619

[14] 바이라인네트워크, 「KISA "양자내성암호 전환, 현재 암호 사용 현황부터 파악해야"」, 2026-12. https://byline.network/2026/12/7-539/

[15] F. Denis, "Minisign 2 is here," 2026-12-04. https://00f.net/2026/12/04/minisign2/ ; https://github.com/jedisct1/minisign

[16] OpenSSL, *OpenSSL 3.5 Series Release Notes*. https://openssl-library.org/news/openssl-3.5-notes/

[17] Open Quantum Safe, liboqs. https://github.com/open-quantum-safe/liboqs

[18] Sigstore, cosign. https://github.com/sigstore/cosign

[19] The GNU Privacy Guard. https://gnupg.org/

[20] RustCrypto, ml-dsa. https://crates.io/crates/ml-dsa

[21] libcrux, *The formally verified crypto library for Rust*. https://github.com/celabshq/libcrux

[22] AWS, aws-lc-rs. https://github.com/aws/aws-lc-rs

[23] IETF, RFC 10073, *Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 PKI and CMS*. https://www.rfc-editor.org/rfc/rfc10073

[24] IETF, RFC 5958, *Asymmetric Key Packages*. https://www.rfc-editor.org/rfc/rfc5958

[25] IETF, RFC 8018, *PKCS #5: Password-Based Cryptography Specification Version 2.1*. https://www.rfc-editor.org/rfc/rfc8018

[26] IETF, RFC 7914, *The scrypt Password-Based Key Derivation Function*. https://www.rfc-editor.org/rfc/rfc7914

[27] IETF, RFC 3161, *Internet X.509 PKI Time-Stamp Protocol (TSP)*. https://www.rfc-editor.org/rfc/rfc3161

[28] XenSeal 웹 데모. https://xenlook-inc.github.io/xenseal/

[29] OpenSSF Scorecard, XenLook-Inc/xenseal. https://securityscorecards.dev/viewer/?uri=github.com/XenLook-Inc/xenseal

[30] OpenSSF Best Practices, XenSeal (project 18267). https://www.bestpractices.dev/projects/18267

[31] XenSeal Threat Model. https://github.com/XenLook-Inc/xenseal/blob/main/docs/THREAT-MODEL.md

[32] XenSeal Issue #2, "External security review welcome." https://github.com/XenLook-Inc/xenseal/issues/2

[33] XenSeal 저장소. https://github.com/XenLook-Inc/xenseal

[34] crates.io, xenseal. https://crates.io/crates/xenseal

[35] npm, xenseal. https://www.npmjs.com/package/xenseal

[36] Censys, *Post-Quantum Cryptography Adoption Dashboard*, 2026-12-17 갱신 자료(국가별·망별 IP 서비스, 이름 있는 사이트 집계). https://pqc.censys.com/

[37] 과학기술정보통신부·한국인터넷진흥원, 「2026년 양자내성암호 시범전환 사업 참가기업 모집 공고」(과학기술정보통신부 공고 제2026-0094호), 2026-01-30 (1차 자료: 통신·금융·교통·국방·우주 분야). https://www.kisa.or.kr/401/form?postSeq=3592&lang_type=KO&page=1

