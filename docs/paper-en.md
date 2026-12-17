# Building File Signatures That Stay Trustworthy in the Quantum Era
### — Design and Implementation of XenSeal, an Open-Source Post-Quantum Signing Tool

**Hyunwoo Nam** (Professor, Seokyeong University)
Implementation (coding): Claude Opus 5.5 (Anthropic). Research planning, design and review were carried out by the author.

*This is the English version of the paper. The Korean original is [paper-ko.md](paper-ko.md).*

---

### Abstract

This study designs XenSeal, a file signing tool whose signatures cannot be forged even after quantum computers become practical, and releases it as open source. XenSeal adopts the IETF composite signature format (RFC 10073), which binds the NIST post-quantum signature standard ML-DSA-65 to the established Ed25519 algorithm, so that a signature remains secure even if one of the two algorithms is broken. The tool is offered in three forms: a command-line program, a Rust library and a browser demo. It has been checked with 58 automated tests, four fuzzing targets, and two-way cross-verification against OpenSSL 3.5. Measurements show that only 2.3% of Korean Internet services support post-quantum key exchange, the lowest share among countries with more than 100,000 supporting services (Censys, 2026). Against this background, the study aims to contribute to the post-quantum transition in Korea and worldwide by providing a foundational tool that anyone can use and modify free of charge.

---

### 1. Background

Public-key cryptography is the foundation of Internet security. The RSA and elliptic-curve schemes in wide use today rest on the assumed hardness of integer factorization and the discrete logarithm problem, but Shor (1997) showed that a sufficiently large quantum computer can solve both problems in polynomial time [1]. In response, NIST finalized the post-quantum key-encapsulation standard FIPS 203 and the signature standards FIPS 204 and 205 in August 2024 [2][3][4], and proposed a schedule for phasing out classical public-key algorithms [5]. On 1 December 2026 the U.S. National Security Agency (NSA) published a Cybersecurity Advisory (CSA) listing actions to take now in order to accelerate the transition to post-quantum cryptography [6].

Digital signatures are particularly exposed to this threat. A signature applied today to a file whose authenticity must be provable for decades, such as a contract, a software release, research data or a creative work, will become indistinguishable from a forgery once quantum computers arrive. If the "Harvest Now, Decrypt Later" threat, in which ciphertext is collected today and decrypted later, is a problem of key exchange, then the forgeability of long-lived signatures is a problem of signatures; in both cases the damage grows the longer the transition is postponed.

Korea's transition, however, is markedly slower than that of other major countries. According to a survey published by the Internet measurement company Censys in December 2026, 26,922,311 (20.1%) of the 133,947,623 Internet services worldwide that use TLS supported at least one post-quantum algorithm for key exchange [8]. Korea had the second-largest number of TLS services, 15,192,245, after the United States (32,965,666), yet only 355,676 (2.3%) of them supported post-quantum cryptography [8]. In the same survey the share was 27.1% for the United States, 18.2% for Japan and 8.4% for China, and Korea had the lowest share among all countries with more than 100,000 observed supporting services [8]. The result was also reported in the Korean press [7]. Censys's publicly available dashboard, updated daily, reproduced the finding: as of 17 December 2026, 2.5% of Korean IP services offered support, the lowest of the 32 countries meeting the same condition (more than 100,000 supporting services) [36].

Two limitations must be kept in mind when interpreting these figures. First, the unit of measurement is not a website but a "service" identified by IP address and port, and it covers every protocol that uses TLS, not only HTTPS [8]. Second, on the same dashboard about 10.05 million of the roughly 13.26 million Korean IP services sit in a single carrier network (AS4766) whose support rate is 0.7%, so the configuration of a few large networks heavily shapes the national figure [36]. Indeed, the dashboard's "named sites" count puts Korea's support rate at 35.7%, close to Japan's 36.4% [36]. Even so, the transition of the national Internet infrastructure as a whole is clearly lagging. Moreover, all of these figures concern key exchange; since standardization of digital signatures has progressed later, there is little reason to believe that the signature side of the transition is any further ahead.

The policy groundwork is being laid. In July 2023 the government's "National Post-Quantum Cryptography Transition Master Plan" set the goals of securing the technical and institutional basis by 2030 and moving the whole country to post-quantum cryptography by 2035 [9][10]. Following the 2025 "Comprehensive Plan for the National Post-Quantum Cryptosystem Transition", a joint inter-ministerial meeting in November 2026 brought the target date for critical systems, such as national secrets and infrastructure, forward from 2035 to 2031, and the National Intelligence Service published drafts of its "Cryptographic Security Standards" and "Post-Quantum Cryptography Transition Guidebook" for national and public institutions [10]. The Korean post-quantum cryptography competition (KpqC) selected HAETAE, AIMer, SMAUG-T and NTRU+ as its final algorithms in January 2025 [11][12]. The Korea Internet & Security Agency (KISA) ran pilot transitions in three sectors (energy, healthcare and public administration) in 2025 and in five sectors, including telecommunications and finance, in 2026, and circulated a draft "Private-Sector Post-Quantum Cryptography Transition Guide" in December 2026 [13][14]. The private sector, however, is still at the pilot stage, in which the government recruits participating companies and supports them sector by sector [37], and KISA itself stresses that preparation must begin with an inventory of "current cryptography use" [14].

One reason for this wide gap between policy and practice is that standards-based post-quantum tools that developers and ordinary users can download and use today remain scarce. This study set out to help close that gap.

### 2. Objectives

The study has three objectives.

First, to implement a post-quantum file signing tool that follows international standards exactly. Rather than inventing a proprietary format, XenSeal follows NIST FIPS 204 and IETF RFC 10073, so that signatures created with XenSeal can also be verified by other standard implementations.

Second, to reduce the risks of the transition period. Post-quantum algorithms have a short history and may contain weaknesses that have not yet been found. The study therefore adopts a composite signature that requires both a new algorithm (ML-DSA-65) and a proven classical one (Ed25519), so that breaking only one of them is not enough to forge a signature.

Third, to make the tool easy for anyone to use. As Korea's low adoption rate shows, a transition does not happen when a standard exists but is hard to use. The study provides a one-line installation, six simple commands and a browser demo that needs no installation, and releases the work under a dual MIT or Apache-2.0 license so that companies and institutions can adopt and modify it at no cost. Through this, the study seeks to contribute a practical tool to Korea's post-quantum transition and, beyond that, to the worldwide open-source ecosystem.

### 3. Method

The study proceeded in the order of literature review, comparative analysis of existing tools, design, implementation and verification.

The literature review took as its reference material the NIST standards (FIPS 203, 204 and 205; IR 8547) and the IETF documents RFC 10073, RFC 3161, RFC 8032, RFC 5958, RFC 8018 and RFC 7914. The comparison of existing tools analyzed the features, documentation and release practices of widely starred signing and post-quantum projects on GitHub, including age, Sigstore cosign, liboqs, minisign, Cloudflare CIRCL and RustCrypto.

The implementation uses Rust, which guarantees memory safety at the language level, and the use of unsafe code is forbidden throughout the library at the compiler level. The code was written by a generative AI (Claude Opus 5.5), while the author defined the requirements, designed the structure, judged conformance to the standards, and reviewed and approved the results. The reliability of the AI-written code was established not by human judgment alone but by mechanically reproducible methods, namely standard test vectors, interoperability tests against another implementation, fuzzing and static analysis, all of which run as automated jobs (GitHub Actions) in the public repository and can be re-run by anyone.

### 4. Prior Work

The leading tools in file signing can be summarized as follows. The table is based on each project's public material as of 17 December 2026.

**Table 1. Post-quantum support in major signing tools**

| Tool | Post-quantum signatures | Scheme | Notes |
|---|---|---|---|
| minisign 2 [15] | Supported (announced 2026-12-04) | SLH-DSA alone | 32-byte public key, own format, not the IETF composite format |
| OpenSSL 3.5 [16] | Supported | ML-DSA and others | General-purpose crypto library, not a dedicated file signing tool |
| liboqs [17] | Supported | Many algorithms | C library for research and testing |
| Sigstore cosign [18] | Classical by default | — | Transparency-log signing for containers and binaries |
| GnuPG [19] | Classical signatures | — | General-purpose encryption and signing tool |
| **XenSeal** | **Supported** | **ML-DSA-65 + Ed25519 composite (RFC 10073)** | Dedicated file signing, browser demo, RFC 3161 timestamps |

The closest point of comparison is minisign 2. Minisign has long been used as "a dead simple tool to sign files" [15], and its second version, announced in December 2026, adopts the hash-based signature SLH-DSA. Hash-based signatures rest on conservative security assumptions and have a very small 32-byte public key, but their signatures are large, 7,856 to 17,088 bytes at the 128-bit security parameter sets of FIPS 205 [4]; minisign 2 uses SLH-DSA alone without combining it with a classical algorithm, and it uses its own format rather than an IETF standard one. XenSeal's public key is larger, about 1.9 KB, but its signature is smaller, about 3.3 KB, and it uses a standard composite format that requires both algorithms, so the two tools differ in design direction. It is more appropriate to see them as options reflecting different risk judgments than as competitors.

OpenSSL 3.5 and liboqs are libraries that provide post-quantum algorithms; they are not tools with which ordinary users sign and verify files. Sigstore and GnuPG are widely used signing systems, but at the time of this study their default signature schemes are classical.

### 5. Design and Implementation

#### 5.1 Overall architecture

XenSeal places three forms of use on top of a single Rust core library. The first is a command-line program (CLI) for ordinary users and automation; the second is a Rust library that other programs can embed (published on crates.io); and the third is a web demo compiled to WebAssembly that runs inside the browser. The core library is about 2,600 lines of source, kept small so that outside review is feasible.

The underlying implementation that actually performs the cryptographic operations (the backend) is designed to be replaceable. The default is RustCrypto, a pure-Rust implementation [20]; optionally, the formally verified libcrux [21] or AWS's aws-lc-rs [22] can be used. The purpose is that, should a defect be found in one implementation, only the backend needs to be replaced while the signature format stays the same.

#### 5.2 Composite signature algorithm

XenSeal's signature algorithm is the MLDSA65-Ed25519 composite signature defined in RFC 10073 [23]. A signature consists of an ML-DSA-65 signature (3,309 bytes) and an Ed25519 signature (64 bytes), and a public key likewise consists of an ML-DSA-65 public key (1,952 bytes) and an Ed25519 public key (32 bytes). Verification succeeds only if both signatures are valid. An attacker must therefore break a lattice problem (ML-DSA) and an elliptic-curve problem (Ed25519) at the same time to forge a signature. If a quantum computer defeats Ed25519, ML-DSA-65 keeps the protection in place; conversely, if an unexpected weakness is found in ML-DSA-65, Ed25519 keeps the protection in place until quantum computers become practical.

ML-DSA-65 is the parameter set corresponding to NIST security category 3 [2]. In addition, XenSeal signs with a unique context string, `xenseal.seal.v1`, prefixed to the data being signed. This is a domain-separation measure that prevents a signature made with the same key from being mistaken for a signature intended for a different purpose.

#### 5.3 Signature file (seal) format

XenSeal leaves the original file untouched and produces a separate, human-readable signature file in JSON (the seal). A seal contains the format version (`xenseal`), the algorithm identifier (`alg`), the fingerprint of the signer's public key (`signer`), the signing time (`signed_at`), the length (`content_length`) and SHA-512 digest (`content_sha512`) of the original file, the optional file name (`name`) and media type (`media_type`), the signature value (`signature`), and an optional RFC 3161 timestamp (`timestamp`). A seal containing undefined or duplicated fields is rejected at the parsing stage.

The data that is signed is the concatenation, in a fixed order, of the context string, the format version, the SHA-256 digest of the signer's complete public key, the signing time, the file length, the file's SHA-512 digest, the file name and the media type. In other words, not only the file content but also the file name, length, signing time and signer key are protected by the signature, which prevents anyone from altering only the name or time in a seal and passing it off as the signature of another file. The timestamp, however, is added after signing is complete and therefore lies outside the scope of the signature; tampering with it can remove the proof of time but cannot forge the signature. The format carries a version number so that earlier signatures can continue to be verified even if the algorithm changes in the future.

#### 5.4 Verification procedure

Because a seal contains only the fingerprint of the public key and not the key itself, the verifier must verify against a public-key file of the signer obtained separately (if none is given, the verifier's own key is used). This design structurally prevents the error of trusting and accepting whatever key a seal names. The verifier first checks that the fingerprint in the seal matches the given public key, then verifies both parts of the composite signature, and finally compares the length and SHA-512 digest of the original file with the values in the seal. If any step fails, the signature is rejected; a state in which only some checks pass is never treated as "partially valid".

#### 5.5 Key management

Private keys are stored in the international standard format PKCS#8 (RFC 5958) [24]. When the user sets a passphrase, the key file is encrypted with PBES2 (RFC 8018) [25], using scrypt (RFC 7914), which makes brute-force guessing expensive, to derive the encryption key from the passphrase [26], and AES-256-CBC for the encryption itself. The scrypt cost parameter is set to N = 2^17 (about 128 MiB of memory). The passphrase may be entered up to three times, and for automated environments it can also be supplied through an environment variable (`XENSEAL_PASSPHRASE`). Because this memory requirement exceeds OpenSSL's default scrypt memory limit (32 MB), however, OpenSSL cannot open the key file with its default settings even though the file is in standard PKCS#8 format.

#### 5.6 Long-term validity: timestamps

For a signature to remain meaningful decades later, a third party must be able to prove when it was made. XenSeal supports the RFC 3161 Time-Stamp Protocol [27], so a signature can be sent to an external Time-Stamping Authority (TSA) and the resulting proof of time stored in the seal. Most TSAs today, however, sign with classical algorithms, so the lifetime of the time proof itself cannot exceed the lifetime of the TSA's algorithm. The study states this limitation in its documentation.

#### 5.7 User interface and installation

The commands are limited to six: key generation (keygen), signing (sign), verification (verify), viewing a seal (inspect), exporting the public key (pubkey) and adding a timestamp (timestamp). Installation is offered through the Rust package manager (cargo), Node.js (npm and `npx xenseal`), Homebrew for macOS and Linux, a one-line install script, and a GitHub Actions step (`setup-xenseal`). The web demo lets users try key generation, signing and verification with only a browser and no installation; every operation runs inside the user's browser in WebAssembly, and files are never sent to a server [28].

#### 5.8 Verification and quality assurance

The study checked the correctness of the implementation in the following five ways.

First, automated tests. There are 58 unit and integration tests in total, including the standard test vectors and known-answer tests (KAT) published by the IETF LAMPS working group.

Second, interoperability tests. Since no release of OpenSSL currently implements the RFC 10073 composite signature as a single algorithm, the study checks the two parts of the composite signature separately against OpenSSL 3.5. OpenSSL verifies the ML-DSA-65 part and the Ed25519 part of a signature made by XenSeal, and conversely XenSeal combines two signatures made by OpenSSL into a composite signature and verifies it. Negative control tests were added to confirm that a wrong context string and a tampered signature are always rejected. When the same code both signs and verifies, a test can pass even if the message is constructed incorrectly; cross-checking against an independent implementation is thus the procedure that confirms XenSeal implements the standard as written rather than an idiosyncratic reading of it.

Third, fuzzing. Large volumes of random input are fed into four areas, composite signature verification, key file parsing, seal JSON parsing and timestamp parsing, to test for crashes and misbehavior.

Fourth, static analysis and supply-chain security. The repository has eleven automated workflows, including CodeQL static analysis, dependency checks (cargo deny), and tag-triggered CI release builds that publish checksum lists, build provenance attestations and SBOMs. Bit-for-bit reproducibility of the release binaries has not yet been demonstrated, however, and this is recorded as a gap in the threat model document. The project scored 7.7 on the OpenSSF Scorecard, an open-source security assessment [29], and holds the OpenSSF Best Practices badge (passing) [30].

Fifth, language-level safety. Forbidding unsafe code throughout the library removes, at the source, a whole class of vulnerabilities caused by memory errors.

#### 5.9 Performance

Averaged over 300 runs on a 1 KiB message on one core of an Arm server CPU (Cortex-X925/A725), signing took about 0.56 ms, verification about 0.07 ms and key generation about 0.38 ms. ML-DSA signing time can vary from run to run because of its internal retry structure, and for large files the time to hash the file dominates over the signature operation. These figures come from a single environment, and results on other hardware may differ.

#### 5.10 Threat model and limitations

The study publishes a threat model document covering the assets protected, attacker types, each defense and how it is verified, trust boundaries, out-of-scope items and known gaps [31]. The main limitations are as follows. XenSeal is not a general-purpose PKI library that produces certificate hierarchies or CMS signed data, and users must confirm through a separate channel whose public key they are trusting. As noted in Section 5.6, the lifetime of timestamps depends on the TSA's algorithm. Bit-for-bit reproducibility of the release binaries has not yet been demonstrated. In addition, the tool has not yet undergone an independent security audit by an outside organization, and external review is being requested in the public repository [32]. The study does not claim that XenSeal is "more secure" than other tools; its aim is to present the design goals above transparently.

### 6. Expected Impact and Results

The results of the study are as follows. XenSeal 0.1.2 has been released through GitHub [33], the Rust package registry crates.io [34], npm [35] and Homebrew, and the web demo is in operation [28]. The implementation follows the latest NIST and IETF standards, and automated tests confirm that the two parts of the composite signature agree in both directions with OpenSSL 3.5, an independent implementation.

Three effects are expected. First, the tool offers a practical instrument that can be used immediately in Korea's post-quantum transition. As discussed above, the low support rate of 2.3% is heavily shaped by the configuration of a few large networks, but individual companies and institutions also still lack the tools and experience needed to begin the transition. A free open-source tool can be a starting point for them to begin pilot transitions without cost. Second, it serves as material for education and research. A small codebase of about 2,600 lines, a published threat model and reproducible tests can be used as teaching material for instruction and hands-on practice in post-quantum signatures at universities and research institutes. Third, it contributes to the worldwide open-source ecosystem. The more independent implementations follow the standard composite format, the more misreadings of the standard come to light and the better interoperability becomes, which helps accelerate the post-quantum transition not only in Korea but around the world.

Future work includes an external security audit, consideration of support for the Korean post-quantum signatures (HAETAE, AIMer), integration with post-quantum timestamps, and completing registration with the Windows package manager (winget). It is hoped that this study will be a small stepping stone for Korea's post-quantum transition and, beyond that, contribute to a safe digital future for the world.

---

### References

(All URLs accessed and checked on 2026-12-17. Titles of Korean-language sources are given in English translation.)

[1] P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer," *SIAM Journal on Computing*, vol. 26, no. 5, 1997. https://arxiv.org/abs/quant-ph/9508027

[2] NIST, FIPS 204, *Module-Lattice-Based Digital Signature Standard*, 2024. https://csrc.nist.gov/pubs/fips/204/final

[3] NIST, FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024. https://csrc.nist.gov/pubs/fips/203/final

[4] NIST, FIPS 205, *Stateless Hash-Based Digital Signature Standard*, 2024. https://csrc.nist.gov/pubs/fips/205/final

[5] NIST, IR 8547 (Initial Public Draft), *Transition to Post-Quantum Cryptography Standards*. https://csrc.nist.gov/pubs/ir/8547/ipd

[6] NSA, "Cybersecurity Advisory: Immediate Actions to Push Toward Post-Quantum," 2026-12-01 (PDF, 7 pp.). https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF (archived copy: http://web.archive.org/web/20261205150110/https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)

[7] The Asia Business Daily, "PQC Support Rate in the 2% Range... South Korea's Security Industry Steps…," 2026-12-11. https://view.asiae.co.kr/en/article/2026121108590094017

[8] Censys, "How ready is the Internet for the post-quantum transition?," *Censys Blog*, 2026-12-03 (primary source: tables of TLS services and PQC-supporting services by country). https://censys.com/blog/how-ready-is-the-internet-for-the-post-quantum-transition/

[9] Samsung SDS, "A New Shield for the Future Battlefield: The Great Transition to Post-Quantum Cryptography" (in Korean; cites the roadmap of the inter-ministerial master plan of 2023-07-12). https://www.samsungsds.com/kr/insights/the-great-transition-to-pqc.html

[10] National Intelligence Service (Korea), "NIS Presents Secure 'Cryptography Use Standards and Guidelines' for the Quantum Era," press release, 2026-11-16 (in Korean; primary source: mentions the 2023 master plan and the 2025 comprehensive plan; target for critical systems moved from 2035 to 2031). https://www.nis.go.kr:4016/CM/1_4/view.do?seq=433

[11] PostQuantum.com, "How PQC Migration Differs Around the World in 2026." https://postquantum.com/post-quantum/pqc-migration-global-divergence/

[12] Korean Post-Quantum Cryptography research group (KpqC). https://kpqc.or.kr/

[13] ZDNet Korea, "'2026 PQC Transition Results Sharing Session' Held... Pilots in Five Sectors Including Telecommunications and Finance," 2026-12-09 (in Korean). https://zdnet.co.kr/view?no=20261209141619

[14] Byline Network, "KISA: 'Post-Quantum Transition Must Start with an Inventory of Current Cryptography Use'," 2026-12 (in Korean). https://byline.network/2026/12/7-539/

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

[28] XenSeal web demo. https://xenlook-inc.github.io/xenseal/

[29] OpenSSF Scorecard, XenLook-Inc/xenseal. https://securityscorecards.dev/viewer/?uri=github.com/XenLook-Inc/xenseal

[30] OpenSSF Best Practices, XenSeal (project 18267). https://www.bestpractices.dev/projects/18267

[31] XenSeal Threat Model. https://github.com/XenLook-Inc/xenseal/blob/main/docs/THREAT-MODEL.md

[32] XenSeal Issue #2, "External security review welcome." https://github.com/XenLook-Inc/xenseal/issues/2

[33] XenSeal repository. https://github.com/XenLook-Inc/xenseal

[34] crates.io, xenseal. https://crates.io/crates/xenseal

[35] npm, xenseal. https://www.npmjs.com/package/xenseal

[36] Censys, *Post-Quantum Cryptography Adoption Dashboard*, data as updated on 2026-12-17 (IP services by country and by network; named-sites count). https://pqc.censys.com/

[37] Ministry of Science and ICT and Korea Internet & Security Agency, "Call for Participating Companies in the 2026 Post-Quantum Cryptography Pilot Transition Program" (MSIT Notice No. 2026-0094), 2026-01-30 (in Korean; primary source: telecommunications, finance, transportation, defense and space sectors). https://www.kisa.or.kr/401/form?postSeq=3592&lang_type=KO&page=1
