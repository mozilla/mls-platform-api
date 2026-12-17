// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use alloc::{vec, vec::Vec};
use core::fmt::{self, Debug};

use mls_rs_crypto_traits::Curve;
use nss_rs::{der, ec as nss_ec, hash::HashAlgorithm, PrivateKey, PublicKey};

#[derive(Debug)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
pub enum EcError {
    #[cfg_attr(feature = "std", error("unsupported curve type"))]
    UnsupportedCurve,
    #[cfg_attr(feature = "std", error("invalid key data"))]
    EcKeyInvalidKeyData,
    #[cfg_attr(feature = "std", error("invalid signature encoding"))]
    InvalidSignatureEncoding,
    #[cfg_attr(feature = "std", error("ec key is not a signature key"))]
    EcKeyNotSignature,
    #[cfg_attr(feature = "std", error("ec key is not an ecdh key"))]
    EcKeyNotEcdh,
    #[cfg_attr(feature = "std", error("nss failure: {0:?}"))]
    Nss(nss_rs::Error),
}

impl From<nss_rs::Error> for EcError {
    fn from(e: nss_rs::Error) -> Self {
        EcError::Nss(e)
    }
}

const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const ID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const ID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

fn nist_oid(curve: Curve) -> Option<&'static [u8]> {
    match curve {
        Curve::P256 => Some(SECP256R1),
        Curve::P384 => Some(SECP384R1),
        _ => None,
    }
}

fn check_supported(curve: Curve) -> Result<(), EcError> {
    match curve {
        Curve::P256 | Curve::P384 | Curve::X25519 | Curve::Ed25519 => Ok(()),
        _ => Err(EcError::UnsupportedCurve),
    }
}

fn to_nss(curve: Curve) -> Result<nss_ec::Curve, EcError> {
    match curve {
        Curve::P256 => Ok(nss_ec::Curve::P256),
        Curve::P384 => Ok(nss_ec::Curve::P384),
        Curve::X25519 => Ok(nss_ec::Curve::X25519),
        Curve::Ed25519 => Ok(nss_ec::Curve::Ed25519),
        _ => Err(EcError::UnsupportedCurve),
    }
}

/// Length of a raw private key as stored. Ed25519 keys are stored as the 32-byte seed.
pub fn private_key_len(curve: Curve) -> usize {
    match curve {
        Curve::Ed25519 => 32,
        c => c.secret_key_size(),
    }
}

pub fn public_key_len(curve: Curve) -> usize {
    match curve {
        Curve::Ed25519 => 32,
        c => c.public_key_size(),
    }
}

fn algorithm_identifier(curve: Curve) -> Result<Vec<u8>, EcError> {
    let ai = match (curve, nist_oid(curve)) {
        (_, Some(oid)) => {
            der::sequence(&[&der::object_id(ID_EC_PUBLIC_KEY)?, &der::object_id(oid)?])?
        }
        (Curve::X25519, _) => der::sequence(&[&der::object_id(ID_X25519)?])?,
        (Curve::Ed25519, _) => der::sequence(&[&der::object_id(ID_ED25519)?])?,
        _ => return Err(EcError::UnsupportedCurve),
    };
    Ok(ai)
}

pub fn import_public(curve: Curve, raw: &[u8]) -> Result<PublicKey, EcError> {
    check_supported(curve)?;
    if raw.len() != public_key_len(curve) || (nist_oid(curve).is_some() && raw[0] != 0x04) {
        return Err(EcError::EcKeyInvalidKeyData);
    }
    let spki = der::sequence(&[&algorithm_identifier(curve)?, &der::bit_string(raw)?])?;
    nss_ec::import_spki(&spki).map_err(|_| EcError::EcKeyInvalidKeyData)
}

pub fn export_public(curve: Curve, key: &PublicKey) -> Result<Vec<u8>, EcError> {
    let raw = match key.key_data() {
        Ok(raw) => raw.to_vec(),
        Err(_) => key.key_data_alt()?,
    };
    let len = public_key_len(curve);
    match raw.len() {
        l if l == len => Ok(raw),
        l if l == len + 2 && raw[0] == 0x04 && usize::from(raw[1]) == len => Ok(raw[2..].to_vec()),
        _ => Err(EcError::EcKeyInvalidKeyData),
    }
}

/// Strip an appended public key and left-pad short scalars.
fn normalize_private(curve: Curve, raw: &[u8]) -> Result<Vec<u8>, EcError> {
    let len = private_key_len(curve);
    let raw = if raw.len() == len + public_key_len(curve) {
        &raw[..len]
    } else {
        raw
    };
    if raw.len() > len {
        return Err(EcError::EcKeyInvalidKeyData);
    }
    let mut out = vec![0u8; len - raw.len()];
    out.extend_from_slice(raw);
    Ok(out)
}

pub fn import_private(curve: Curve, raw: &[u8]) -> Result<PrivateKey, EcError> {
    check_supported(curve)?;
    let scalar = normalize_private(curve, raw)?;
    let inner = if nist_oid(curve).is_some() {
        der::sequence(&[&der::integer(&[1])?, &der::octet_string(&scalar)?])?
    } else {
        der::octet_string(&scalar)?
    };
    let pki = der::sequence(&[
        &der::integer(&[0])?,
        &algorithm_identifier(curve)?,
        &der::octet_string(&inner)?,
    ])?;
    nss_ec::import_pkcs8(&pki).map_err(|_| EcError::EcKeyInvalidKeyData)
}

pub fn export_private(curve: Curve, key: &PrivateKey) -> Result<Vec<u8>, EcError> {
    normalize_private(curve, &nss_ec::export_raw(key)?)
}

pub fn private_to_public(curve: Curve, raw: &[u8]) -> Result<Vec<u8>, EcError> {
    let len = private_key_len(curve);
    if raw.len() == len + public_key_len(curve) {
        return Ok(raw[len..].to_vec());
    }
    let sk = import_private(curve, raw)?;
    export_public(curve, &nss_ec::convert_to_public(&sk)?)
}

#[derive(Clone, Default)]
pub struct KeyPair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}

impl Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &mls_rs_core::debug::pretty_bytes(&self.public))
            .field("secret", &"<redacted>")
            .finish()
    }
}

pub fn generate_keypair(curve: Curve) -> Result<KeyPair, EcError> {
    let nss_curve = to_nss(curve)?;
    let kp = match curve {
        Curve::X25519 => nss_ec::ecdh_keygen_extractable(nss_curve),
        Curve::Ed25519 => nss_ec::eddsa_keygen_extractable(nss_curve),
        _ => nss_ec::ecdsa_keygen_extractable(nss_curve),
    }?;
    Ok(KeyPair {
        secret: export_private(curve, &kp.private)?,
        public: export_public(curve, &kp.public)?,
    })
}

pub fn ecdh(curve: Curve, secret: &[u8], public: &[u8]) -> Result<Vec<u8>, EcError> {
    if curve == Curve::Ed25519 {
        return Err(EcError::EcKeyNotEcdh);
    }
    let sk = import_private(curve, secret)?;
    let pk = import_public(curve, public)?;
    Ok(nss_ec::ecdh(&sk, &pk)?)
}

fn ecdsa_hash(curve: Curve) -> Result<HashAlgorithm, EcError> {
    match curve {
        Curve::P256 => Ok(HashAlgorithm::SHA2_256),
        Curve::P384 => Ok(HashAlgorithm::SHA2_384),
        _ => Err(EcError::EcKeyNotSignature),
    }
}

fn scalar_len(curve: Curve) -> usize {
    curve.secret_key_size()
}

fn ecdsa_to_der(rs: &[u8]) -> Result<Vec<u8>, EcError> {
    let (r, s) = rs.split_at(rs.len() / 2);
    Ok(der::sequence(&[&der::integer(r)?, &der::integer(s)?])?)
}

/// Parse a DER `Ecdsa-Sig-Value` into fixed-length `r || s`.
fn ecdsa_from_der(curve: Curve, sig: &[u8]) -> Result<Vec<u8>, EcError> {
    let n = scalar_len(curve);
    let bad = || EcError::InvalidSignatureEncoding;

    fn take_tlv(buf: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, rest) = buf.split_first()?;
        let (&len, rest) = rest.split_first()?;
        if t != tag || len >= 0x80 || rest.len() < usize::from(len) {
            return None;
        }
        Some(rest.split_at(usize::from(len)))
    }

    let (body, rest) = take_tlv(sig, 0x30).ok_or_else(bad)?;
    if !rest.is_empty() {
        return Err(bad());
    }
    let (r, body) = take_tlv(body, 0x02).ok_or_else(bad)?;
    let (s, body) = take_tlv(body, 0x02).ok_or_else(bad)?;
    if !body.is_empty() {
        return Err(bad());
    }

    let mut out = Vec::with_capacity(2 * n);
    for int in [r, s] {
        let minimal = match int {
            [] => false,
            [0, next, ..] => next & 0x80 != 0,
            [first, ..] => first & 0x80 == 0,
        };
        let int = if int.len() > 1 && int[0] == 0 {
            &int[1..]
        } else {
            int
        };
        if !minimal || int.len() > n {
            return Err(bad());
        }
        out.resize(out.len() + n - int.len(), 0);
        out.extend_from_slice(int);
    }
    Ok(out)
}

pub fn sign(curve: Curve, secret: &[u8], data: &[u8]) -> Result<Vec<u8>, EcError> {
    let sk = import_private(curve, secret)?;
    match curve {
        Curve::Ed25519 => Ok(nss_ec::sign_eddsa(&sk, data)?),
        _ => ecdsa_to_der(&nss_ec::sign_ecdsa(&sk, ecdsa_hash(curve)?, data)?),
    }
}

/// Verify a DER-encoded ECDSA signature, rejecting any other encoding.
pub fn verify_der(
    curve: Curve,
    public: &[u8],
    signature: &[u8],
    data: &[u8],
) -> Result<bool, EcError> {
    let pk = import_public(curve, public)?;
    let Ok(rs) = ecdsa_from_der(curve, signature) else {
        return Ok(false);
    };
    Ok(nss_ec::verify_ecdsa(&pk, ecdsa_hash(curve)?, data, &rs)?)
}

/// Verify a signature. ECDSA signatures are DER per RFC 9420; fixed-length `r || s`
/// is also accepted for compatibility with earlier versions of this crate.
pub fn verify(curve: Curve, public: &[u8], signature: &[u8], data: &[u8]) -> Result<bool, EcError> {
    let pk = import_public(curve, public)?;
    match curve {
        Curve::Ed25519 => Ok(nss_ec::verify_eddsa(&pk, data, signature)?),
        _ => {
            let hash = ecdsa_hash(curve)?;
            let rs = if signature.len() == 2 * scalar_len(curve) {
                signature.to_vec()
            } else {
                match ecdsa_from_der(curve, signature) {
                    Ok(rs) => rs,
                    Err(_) => return Ok(false),
                }
            };
            Ok(nss_ec::verify_ecdsa(&pk, hash, data, &rs)?)
        }
    }
}

#[cfg(test)]
pub(crate) mod test_utils {
    use alloc::vec::Vec;
    use serde::Deserialize;

    use super::Curve;

    #[derive(Deserialize)]
    pub(crate) struct TestKeys {
        #[serde(with = "hex::serde")]
        p256: Vec<u8>,
        #[serde(with = "hex::serde")]
        x25519: Vec<u8>,
        #[serde(with = "hex::serde")]
        ed25519: Vec<u8>,
    }

    impl TestKeys {
        pub(crate) fn get_key_from_curve(&self, curve: Curve) -> Vec<u8> {
            match curve {
                Curve::P256 => self.p256.clone(),
                Curve::X25519 => self.x25519.clone(),
                Curve::Ed25519 => self.ed25519.clone(),
                _ => Vec::new(),
            }
        }
    }

    pub(crate) fn get_test_public_keys() -> TestKeys {
        serde_json::from_str(include_str!("../test_data/test_public_keys.json")).unwrap()
    }

    pub(crate) fn get_test_secret_keys() -> TestKeys {
        serde_json::from_str(include_str!("../test_data/test_private_keys.json")).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use serde::Deserialize;

    use super::{
        ecdsa_from_der, ecdsa_to_der, export_private, generate_keypair, import_private,
        import_public, private_to_public, sign,
        test_utils::{get_test_public_keys, get_test_secret_keys},
        verify, Curve,
    };

    const SUPPORTED_CURVES: [Curve; 4] = [Curve::Ed25519, Curve::P256, Curve::P384, Curve::X25519];
    const VECTOR_CURVES: [Curve; 3] = [Curve::Ed25519, Curve::P256, Curve::X25519];

    #[test]
    fn key_pair_generation() {
        for curve in SUPPORTED_CURVES {
            let a = generate_keypair(curve).unwrap();
            let b = generate_keypair(curve).unwrap();
            assert_ne!(a.secret, b.secret, "{curve:?}");
            assert_eq!(a.public.len(), super::public_key_len(curve), "{curve:?}");
            assert_eq!(
                private_to_public(curve, &a.secret).unwrap(),
                a.public,
                "{curve:?}"
            );
        }
    }

    #[test]
    fn private_key_import_export() {
        for curve in VECTOR_CURVES {
            let raw = get_test_secret_keys().get_key_from_curve(curve);
            let sk = import_private(curve, &raw).unwrap();
            assert_eq!(export_private(curve, &sk).unwrap(), raw, "{curve:?}");
        }
    }

    #[test]
    fn public_key_import_export() {
        for curve in VECTOR_CURVES {
            let raw = get_test_public_keys().get_key_from_curve(curve);
            let pk = import_public(curve, &raw).unwrap();
            assert_eq!(super::export_public(curve, &pk).unwrap(), raw, "{curve:?}");
        }
    }

    #[test]
    fn secret_to_public() {
        for curve in VECTOR_CURVES {
            let sk = get_test_secret_keys().get_key_from_curve(curve);
            let pk = get_test_public_keys().get_key_from_curve(curve);
            assert_eq!(private_to_public(curve, &sk).unwrap(), pk, "{curve:?}");
        }
    }

    #[test]
    fn invalid_public_keys() {
        assert!(import_public(Curve::P384, &[4; 97]).is_err());
        assert!(import_public(Curve::P384, &[4; 96]).is_err());
        assert!(import_public(Curve::P256, &[4; 97]).is_err());
    }

    #[test]
    fn ecdsa_is_der() {
        for curve in [Curve::P256, Curve::P384] {
            let kp = generate_keypair(curve).unwrap();
            let sig = sign(curve, &kp.secret, b"data").unwrap();
            assert_eq!(sig[0], 0x30);
            let rs = ecdsa_from_der(curve, &sig).unwrap();
            assert_eq!(rs.len(), 2 * curve.secret_key_size());
            assert_eq!(ecdsa_to_der(&rs).unwrap(), sig);
            assert!(verify(curve, &kp.public, &sig, b"data").unwrap());
            assert!(verify(curve, &kp.public, &rs, b"data").unwrap());
            assert!(!verify(curve, &kp.public, &sig, b"other").unwrap());

            let mut trailing = sig.clone();
            trailing.push(0);
            assert!(!verify(curve, &kp.public, &trailing, b"data").unwrap());
        }
    }

    #[test]
    fn der_rejects_non_minimal() {
        let mut r = Vec::from([0x02, 0x02, 0x00, 0x01]);
        let s = [0x02, 0x01, 0x01];
        r.extend_from_slice(&s);
        let mut sig = Vec::from([0x30, r.len() as u8]);
        sig.extend_from_slice(&r);
        assert!(ecdsa_from_der(Curve::P256, &sig).is_err());
    }

    #[derive(Deserialize)]
    struct TestCaseSignature {
        algorithm: String,
        #[serde(with = "hex::serde")]
        private_key: Vec<u8>,
        #[serde(with = "hex::serde")]
        public_key: Vec<u8>,
        #[serde(with = "hex::serde")]
        hash: Vec<u8>,
        #[serde(with = "hex::serde")]
        signature: Vec<u8>,
    }

    #[test]
    fn test_ecdsa_eddsa() {
        let cases: Vec<TestCaseSignature> =
            serde_json::from_str(include_str!("../test_data/test_ecdsa_eddsa.json")).unwrap();
        for case in cases {
            let curve = match case.algorithm.as_str() {
                "ECDSA" => Curve::P256,
                "EDDSA" => Curve::Ed25519,
                a => panic!("unexpected algorithm {a}"),
            };
            let sig = sign(curve, &case.private_key, &case.hash).unwrap();
            assert!(verify(curve, &case.public_key, &sig, &case.hash).unwrap());
            if curve == Curve::Ed25519 {
                assert_eq!(sig, case.signature);
            }
        }
    }
}
