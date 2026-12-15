//! Minimal strict DER reader, used only to locate fields inside RFC 3161
//! timestamp tokens. It understands definite lengths in minimal form and
//! nothing else; anything unexpected is an error.

/// One TLV: its tag byte and its value bytes.
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// Reads TLVs one after another from a byte string.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Reads the next TLV. Only low tag numbers (single tag byte) are
    /// accepted; lengths must be definite and minimally encoded.
    pub fn next(&mut self) -> Option<Tlv<'a>> {
        let (&tag, rest) = self.rest.split_first()?;
        if tag & 0x1f == 0x1f {
            return None; // high tag number form
        }
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return None; // indefinite or absurd length
            }
            let (bytes, after) = rest.split_at(n);
            rest = after;
            if bytes[0] == 0 {
                return None; // not minimal
            }
            let len = bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            if len < 0x80 {
                return None; // should have used the short form
            }
            len
        };
        if rest.len() < len {
            return None;
        }
        let (value, after) = rest.split_at(len);
        self.rest = after;
        Some(Tlv { tag, value })
    }

    /// The bytes not yet read.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Reads the next TLV and requires the given tag.
    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let tlv = self.next()?;
        (tlv.tag == tag).then_some(tlv.value)
    }
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const CONTEXT_0: u8 = 0xa0;
pub(crate) const CONTEXT_1: u8 = 0xa1;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;

/// DER content of OID 1.2.840.113549.1.7.2 (id-signedData).
pub(crate) const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// DER content of OID 1.2.840.113549.1.9.16.1.4 (id-ct-TSTInfo).
pub(crate) const OID_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
/// DER content of OID 2.16.840.1.101.3.4.2.3 (id-sha512).
pub(crate) const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// Fields of an RFC 3161 `TimeStampToken` that xenseal looks at.
pub(crate) struct TstInfo<'a> {
    /// `messageImprint.hashAlgorithm` OID content.
    pub hash_oid: &'a [u8],
    /// `messageImprint.hashedMessage`.
    pub hashed_message: &'a [u8],
    /// `genTime` as written (GeneralizedTime characters).
    pub gen_time: &'a [u8],
}

/// Walks `ContentInfo { signedData { encapContentInfo { TSTInfo } } }` and
/// returns the message imprint and time. This does NOT check the TSA's
/// signature or certificate.
pub(crate) fn parse_timestamp_token(token: &[u8]) -> Option<TstInfo<'_>> {
    let mut outer = Reader::new(token);
    let content_info = outer.expect(SEQUENCE)?;
    if !outer.is_empty() {
        return None;
    }
    let mut ci = Reader::new(content_info);
    if ci.expect(OID)? != OID_SIGNED_DATA {
        return None;
    }
    let explicit = ci.expect(CONTEXT_0)?;
    let mut ex = Reader::new(explicit);
    let signed_data = ex.expect(SEQUENCE)?;
    if !ex.is_empty() || !ci.is_empty() {
        return None;
    }

    let mut sd = Reader::new(signed_data);
    // RFC 3161 2.4.2 / RFC 5652: SignedData version 3 (eContentType is not id-data).
    if sd.expect(INTEGER)? != [3] {
        return None;
    }
    // digestAlgorithms: a non-empty SET of AlgorithmIdentifier.
    let mut algs = Reader::new(sd.expect(SET)?);
    if algs.is_empty() {
        return None;
    }
    while !algs.is_empty() {
        algorithm_identifier(algs.expect(SEQUENCE)?)?;
    }
    let encap = sd.expect(SEQUENCE)?;
    let mut ec = Reader::new(encap);
    if ec.expect(OID)? != OID_TST_INFO {
        return None;
    }
    let mut econtent = Reader::new(ec.expect(CONTEXT_0)?);
    let tst_der = econtent.expect(OCTET_STRING)?;
    if !econtent.is_empty() || !ec.is_empty() {
        return None;
    }
    // Optional [0] certificates and [1] crls, then signerInfos, which must
    // hold at least one SignerInfo. An unsigned token is not a token. The
    // signature itself is not checked here.
    let mut next = sd.next()?;
    if next.tag == CONTEXT_0 {
        next = sd.next()?;
    }
    if next.tag == CONTEXT_1 {
        next = sd.next()?;
    }
    if next.tag != SET || !sd.is_empty() {
        return None;
    }
    let mut signers = Reader::new(next.value);
    if signers.is_empty() {
        return None;
    }
    while !signers.is_empty() {
        signers.expect(SEQUENCE)?;
    }

    let mut outer_tst = Reader::new(tst_der);
    let tst = outer_tst.expect(SEQUENCE)?;
    if !outer_tst.is_empty() {
        return None;
    }
    let mut t = Reader::new(tst);
    if t.expect(INTEGER)? != [1] {
        return None; // TSTInfo version v1
    }
    if t.expect(OID)?.is_empty() {
        return None; // policy
    }
    let mut imprint = Reader::new(t.expect(SEQUENCE)?);
    let hash_oid = algorithm_identifier(imprint.expect(SEQUENCE)?)?;
    let hashed_message = imprint.expect(OCTET_STRING)?;
    if !imprint.is_empty() {
        return None;
    }
    if t.expect(INTEGER)?.is_empty() {
        return None; // serialNumber
    }
    let gen_time = t.expect(GENERALIZED_TIME)?;
    if !is_generalized_time(gen_time) {
        return None;
    }
    Some(TstInfo {
        hash_oid,
        hashed_message,
        gen_time,
    })
}

/// Encodes an RFC 3161 `TimeStampReq` for a SHA-512 imprint, asking the
/// TSA to include its certificate.
pub(crate) fn timestamp_request(imprint: &[u8; 64], nonce: &[u8; 8]) -> Vec<u8> {
    let mut alg = vec![SEQUENCE, 13, OID, 9];
    alg.extend_from_slice(OID_SHA512);
    alg.extend_from_slice(&[0x05, 0x00]);
    let mut mi = vec![SEQUENCE, 0x51];
    mi.extend_from_slice(&alg);
    mi.extend_from_slice(&[OCTET_STRING, 0x40]);
    mi.extend_from_slice(imprint);
    // Nonce as a positive minimal INTEGER.
    let first = nonce.iter().position(|&b| b != 0).unwrap_or(7);
    let mut n = nonce[first..].to_vec();
    if n[0] & 0x80 != 0 {
        n.insert(0, 0);
    }
    let mut body = vec![INTEGER, 1, 1];
    body.extend_from_slice(&mi);
    body.push(INTEGER);
    body.push(n.len() as u8);
    body.extend_from_slice(&n);
    body.extend_from_slice(&[0x01, 0x01, 0xff]); // certReq TRUE
    let mut out = vec![SEQUENCE, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Takes an RFC 3161 `TimeStampResp` and returns the `TimeStampToken`
/// (the full DER `ContentInfo`) if the status is granted (0) or
/// grantedWithMods (1). `Err` carries a short reason.
pub(crate) fn token_from_response(resp: &[u8]) -> Result<&[u8], &'static str> {
    let mut outer = Reader::new(resp);
    let body = outer.expect(SEQUENCE).ok_or("not an RFC 3161 response")?;
    if !outer.is_empty() {
        return Err("trailing bytes after the response");
    }
    let mut r = Reader::new(body);
    let mut status = Reader::new(r.expect(SEQUENCE).ok_or("not an RFC 3161 response")?);
    match status.expect(INTEGER).ok_or("not an RFC 3161 response")? {
        [0] | [1] => {}
        [2] => return Err("the TSA rejected the request"),
        [3] => return Err("the TSA is waiting; try again later"),
        _ => return Err("the TSA refused the request"),
    }
    let token = r.rest();
    let mut t = Reader::new(token);
    t.expect(SEQUENCE).ok_or("response holds no token")?;
    if !t.is_empty() {
        return Err("trailing bytes after the token");
    }
    Ok(token)
}

/// Parses an `AlgorithmIdentifier` body: an OID with absent or NULL
/// parameters. Returns the OID content.
fn algorithm_identifier(body: &[u8]) -> Option<&[u8]> {
    let mut alg = Reader::new(body);
    let oid = alg.expect(OID)?;
    if oid.is_empty() {
        return None;
    }
    if let Some(p) = alg.next() {
        if p.tag != 0x05 || !p.value.is_empty() || !alg.is_empty() {
            return None;
        }
    }
    Some(oid)
}

/// DER GeneralizedTime as RFC 3161 requires: `YYYYMMDDHHMMSS[.f+]Z`, ASCII
/// digits, UTC, no trailing zero in the fraction.
pub(crate) fn is_generalized_time(t: &[u8]) -> bool {
    let Some((&b'Z', body)) = t.split_last() else {
        return false;
    };
    if body.len() < 14 || !body[..14].iter().all(u8::is_ascii_digit) {
        return false;
    }
    match &body[14..] {
        [] => true,
        [b'.', frac @ ..] => {
            !frac.is_empty() && frac.iter().all(u8::is_ascii_digit) && frac.last() != Some(&b'0')
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_minimal_and_truncated_lengths() {
        assert!(Reader::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5])
            .next()
            .is_none());
        assert!(Reader::new(&[0x04, 0x82, 0x00, 0x80]).next().is_none());
        assert!(Reader::new(&[0x04, 0x80]).next().is_none());
        assert!(Reader::new(&[0x04, 0x03, 1]).next().is_none());
        assert!(Reader::new(&[0x1f, 0x01, 0x00]).next().is_none());
        let ok = [0x04, 0x02, 9, 9];
        assert_eq!(Reader::new(&ok).expect(OCTET_STRING), Some(&[9u8, 9][..]));
    }

    #[test]
    fn generalized_time_format() {
        assert!(is_generalized_time(b"20261215093000Z"));
        assert!(is_generalized_time(b"20261215093000.123Z"));
        assert!(!is_generalized_time(b"20261215093000.120Z"));
        assert!(!is_generalized_time(b"20261215093000.Z"));
        assert!(!is_generalized_time(b"20261215093000"));
        assert!(!is_generalized_time(b"2026121509300Z"));
        assert!(!is_generalized_time(b"20261215093000+0900"));
        assert!(!is_generalized_time(b"\n<script>\x01 helloZ"));
    }

    #[test]
    fn garbage_is_not_a_token() {
        assert!(parse_timestamp_token(&[]).is_none());
        assert!(parse_timestamp_token(&[0x30, 0x00]).is_none());
        assert!(parse_timestamp_token(&[0x30, 0x03, 0x06, 0x01, 0x00]).is_none());
    }
}
