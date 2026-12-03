//! Pure-Rust PKCS#12 (`PFX`) keystore reader supporting all encryption and MAC schemes
//! used by Kazakhstan NCA RK keys (3DES, 2DES, DES, RC2-40/64/128, RC4-40/128,
//! AES-128/192/256, GOST 28147-89 CBC/CFB, PKCS#12 PBES1, PKCS#5 PBES1, PBES2/PBKDF2,
//! SHA-1/SHA-2/MD5/GOST/Streebog MACs, and BER indefinite-length encodings).

use aes::{Aes128, Aes192, Aes256};
use base64::Engine as _;
use cbc::cipher::{BlockDecryptMut as _, KeyIvInit as _};
use des::{Des, TdesEde3};
use ncanode_types::{AppError, SignerRequest, messages};

use crate::asn1::{self, Asn1Elem};
use crate::digest::{HashKind, hmac_compute, pbkdf2_compute};
use crate::gost28147::{Gost28147, SBOX_E_A, sbox_by_oid_or_name, unpad_pkcs7};
use crate::oid::oids;
use crate::sign::parse_pkcs8_private_key;
use crate::x509::parse_x509_der;
use crate::{ParsedCert, Pkcs12KeyEntry};

/// Alias matching `GLOSSARY.md`.
pub type Pkcs12Entry = Pkcs12KeyEntry;

/// RFC 2268 RC2 substitution table (`piTable`).
const RC2_PI_TABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

#[derive(Debug, Clone)]
struct RawKeyBag {
    pkcs8_der: Vec<u8>,
    friendly_name: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct RawCertBag {
    cert: ParsedCert,
    friendly_name: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

struct ParsedKeystore {
    aliases: Vec<String>,
    key_bags: Vec<(String, RawKeyBag)>,
    cert_bags: Vec<RawCertBag>,
}

/// Lists all aliases inside a Base64-encoded PKCS#12 keystore.
pub fn list_aliases(p12_base64: &str, password: &str) -> Result<Vec<String>, AppError> {
    list_pkcs12_aliases(p12_base64, password)
}

/// Lists all aliases inside a Base64-encoded PKCS#12 keystore.
pub fn list_pkcs12_aliases(p12_base64: &str, password: &str) -> Result<Vec<String>, AppError> {
    let der = decode_p12_base64(p12_base64)?;
    list_pkcs12_aliases_bytes(&der, password)
}

/// Lists all aliases inside raw PKCS#12 DER/BER bytes.
pub fn list_pkcs12_aliases_bytes(
    p12_bytes: &[u8],
    password: &str,
) -> Result<Vec<String>, AppError> {
    let ks = load_pkcs12_internal(p12_bytes, password)?;
    if ks.aliases.is_empty() {
        return Err(AppError::key(messages::KEY_ALIASES_NOT_FOUND));
    }
    Ok(ks.aliases)
}

/// Reads a private key, leaf X.509 certificate, and certificate chain from a Base64 PKCS#12 keystore.
pub fn read_pkcs12(
    p12_base64: &str,
    alias: Option<&str>,
    password: &str,
) -> Result<Pkcs12KeyEntry, AppError> {
    let der = decode_p12_base64(p12_base64)?;
    read_pkcs12_bytes(&der, alias, password)
}

/// Reads a private key, leaf X.509 certificate, and certificate chain from raw PKCS#12 DER/BER bytes.
pub fn read_pkcs12_bytes(
    p12_bytes: &[u8],
    alias: Option<&str>,
    password: &str,
) -> Result<Pkcs12KeyEntry, AppError> {
    let ks = load_pkcs12_internal(p12_bytes, password)?;
    if ks.aliases.is_empty() {
        return Err(AppError::key(messages::KEY_ALIASES_NOT_FOUND));
    }

    let target_alias = match alias {
        Some(req) => {
            if let Some(found) = ks
                .aliases
                .iter()
                .find(|a| *a == req || a.eq_ignore_ascii_case(req))
            {
                found.clone()
            } else {
                return Err(AppError::key(messages::key_alias_not_found(req)));
            }
        }
        None => ks.aliases[0].clone(),
    };

    let (_, key_bag) = ks
        .key_bags
        .iter()
        .find(|(a, _)| a.eq_ignore_ascii_case(&target_alias))
        .ok_or_else(|| AppError::key(messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?;

    let leaf_cert = find_matching_cert(key_bag, &target_alias, &ks.cert_bags)
        .ok_or_else(|| AppError::key(messages::KEY_CANT_EXTRACT_CERTIFICATE))?;

    let private_key = parse_pkcs8_private_key(&key_bag.pkcs8_der, Some(&leaf_cert.sign_alg_oid))?;
    let chain = build_cert_chain(&leaf_cert, &ks.cert_bags);

    Ok(Pkcs12KeyEntry {
        alias: target_alias,
        private_key,
        certificate: leaf_cert,
        chain,
    })
}

/// Reads an array of `SignerRequest`s matching `KalkanWrapper.read(List<SignerRequest>)`:
/// wraps `AppError::Key` at index `i` into `AppError::Server("signers[{i}]: {msg}")`.
pub fn read_signers(signers: &[SignerRequest]) -> Result<Vec<Pkcs12KeyEntry>, AppError> {
    let mut entries = Vec::with_capacity(signers.len());
    for (idx, req) in signers.iter().enumerate() {
        match read_pkcs12(&req.key, req.key_alias.as_deref(), &req.password) {
            Ok(entry) => entries.push(entry),
            Err(AppError::Key { message, .. }) => {
                return Err(AppError::server(format!("signers[{idx}]: {message}")));
            }
            Err(other) => return Err(other),
        }
    }
    Ok(entries)
}

fn decode_p12_base64(p12_base64: &str) -> Result<Vec<u8>, AppError> {
    let cleaned: String = p12_base64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .map_err(|_| AppError::key(messages::KEY_INVALID_BASE64))
}

fn load_pkcs12_internal(p12_bytes: &[u8], password: &str) -> Result<ParsedKeystore, AppError> {
    if p12_bytes.first() != Some(&0x30) {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let (pfx_elem, _) =
        asn1::parse_one(p12_bytes).map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if pfx_elem.tag != 0x30 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let pfx_items = pfx_elem
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if pfx_items.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }

    let version = pfx_items[0]
        .as_u32()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if version != 3 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }

    // authSafe ContentInfo
    let auth_safe_items = pfx_items[1]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if auth_safe_items.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let auth_safe_oid = auth_safe_items[0]
        .as_oid()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if auth_safe_oid != oids::PKCS7_DATA {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let auth_safe_content = extract_explicit_0_octets(&auth_safe_items[1])
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    // Verify MacData if present (determines whether empty password uses wrongPKCS12Zero)
    let mut wrong_pkcs12_zero = false;
    if pfx_items.len() >= 3 {
        wrong_pkcs12_zero = verify_pfx_mac(&pfx_items[2], &auth_safe_content, password)?;
    }

    // Parse AuthenticatedSafe ::= SEQUENCE OF ContentInfo
    let safe_seq = asn1::parse_single(&auth_safe_content)
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let content_infos = safe_seq
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    let mut raw_keys = Vec::new();
    let mut raw_certs = Vec::new();

    for ci in content_infos {
        let ci_items = ci
            .children()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        if ci_items.len() < 2 {
            continue;
        }
        let ctype = ci_items[0]
            .as_oid()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        if ctype == oids::PKCS7_DATA {
            let safe_bytes = extract_explicit_0_octets(&ci_items[1])
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            parse_safe_contents(
                &safe_bytes,
                password,
                wrong_pkcs12_zero,
                &mut raw_keys,
                &mut raw_certs,
            )?;
        } else if ctype == oids::PKCS7_ENCRYPTED_DATA {
            let enc_wrapper = ci_items[1]
                .children()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            let Some(enc_data_seq) = enc_wrapper.first() else {
                return Err(AppError::key(messages::KEY_INVALID_FORMAT));
            };
            let ed_items = enc_data_seq
                .children()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            if ed_items.len() < 2 {
                return Err(AppError::key(messages::KEY_INVALID_FORMAT));
            }
            let eci_items = ed_items[1]
                .children()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            if eci_items.len() >= 3 {
                let alg_id = &eci_items[1];
                let ciphertext = extract_implicit_0_octets(&eci_items[2])
                    .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
                let plain = decrypt_pbe_or_pbes2(alg_id, &ciphertext, password, wrong_pkcs12_zero)?;
                parse_safe_contents(
                    &plain,
                    password,
                    wrong_pkcs12_zero,
                    &mut raw_keys,
                    &mut raw_certs,
                )?;
            }
        }
    }

    // Build alias list matching JDKPKCS12KeyStore
    let mut aliases = Vec::new();
    let mut key_bags = Vec::with_capacity(raw_keys.len());
    for kb in raw_keys {
        let alias = if let Some(ref name) = kb.friendly_name {
            name.clone()
        } else if let Some(ref id) = kb.local_key_id {
            hex::encode(id)
        } else {
            "unmarked".to_string()
        };
        if !aliases
            .iter()
            .any(|a: &String| a.eq_ignore_ascii_case(&alias))
        {
            aliases.push(alias.clone());
        }
        key_bags.push((alias, kb));
    }

    // Include standalone cert entries if no keys share their alias/localKeyId
    for cb in &raw_certs {
        let has_matching_key = key_bags.iter().any(|(_, kb)| {
            (kb.local_key_id.is_some() && kb.local_key_id == cb.local_key_id)
                || (kb.friendly_name.is_some() && kb.friendly_name == cb.friendly_name)
        });
        if !has_matching_key {
            let cert_alias = cb
                .friendly_name
                .clone()
                .or_else(|| cb.local_key_id.as_ref().map(hex::encode));
            if let Some(ca) = cert_alias
                && !aliases.iter().any(|a| a.eq_ignore_ascii_case(&ca))
            {
                aliases.push(ca);
            }
        }
    }

    Ok(ParsedKeystore {
        aliases,
        key_bags,
        cert_bags: raw_certs,
    })
}

fn parse_safe_contents(
    safe_bytes: &[u8],
    password: &str,
    wrong_pkcs12_zero: bool,
    raw_keys: &mut Vec<RawKeyBag>,
    raw_certs: &mut Vec<RawCertBag>,
) -> Result<(), AppError> {
    let seq =
        asn1::parse_single(safe_bytes).map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let bags = seq
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    for bag in bags {
        let items = bag
            .children()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        if items.len() < 2 {
            continue;
        }
        let bag_oid = items[0]
            .as_oid()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        let val_children = items[1]
            .children()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        let Some(bag_value) = val_children.first() else {
            continue;
        };

        let (friendly_name, local_key_id) = if items.len() >= 3 && items[2].tag == 0x31 {
            parse_bag_attributes(&items[2])
        } else {
            (None, None)
        };

        match bag_oid.as_str() {
            oids::PKCS12_KEY_BAG => {
                raw_keys.push(RawKeyBag {
                    pkcs8_der: bag_value.full.to_vec(),
                    friendly_name,
                    local_key_id,
                });
            }
            oids::PKCS12_SHROUDED_KEY_BAG => {
                let epki_items = bag_value
                    .children()
                    .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
                if epki_items.len() < 2 {
                    return Err(AppError::key(messages::KEY_INVALID_FORMAT));
                }
                let alg_id = &epki_items[0];
                let ciphertext = epki_items[1]
                    .as_octet_bytes()
                    .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
                let pkcs8_der =
                    decrypt_pbe_or_pbes2(alg_id, &ciphertext, password, wrong_pkcs12_zero)?;
                raw_keys.push(RawKeyBag {
                    pkcs8_der,
                    friendly_name,
                    local_key_id,
                });
            }
            oids::PKCS12_CERT_BAG => {
                let cb_items = bag_value
                    .children()
                    .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
                if cb_items.len() >= 2
                    && let Ok(cert_type_oid) = cb_items[0].as_oid()
                    && cert_type_oid == oids::PKCS9_X509_CERTIFICATE
                    && let Ok(cert_der) = extract_explicit_0_octets(&cb_items[1])
                    && let Ok(cert) = parse_x509_der(&cert_der)
                {
                    raw_certs.push(RawCertBag {
                        cert,
                        friendly_name,
                        local_key_id,
                    });
                }
            }
            oids::PKCS12_SAFE_CONTENTS_BAG => {
                parse_safe_contents(
                    bag_value.full,
                    password,
                    wrong_pkcs12_zero,
                    raw_keys,
                    raw_certs,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_bag_attributes(attr_set: &Asn1Elem<'_>) -> (Option<String>, Option<Vec<u8>>) {
    let mut friendly_name = None;
    let mut local_key_id = None;
    let Ok(attrs) = attr_set.children() else {
        return (None, None);
    };
    for attr in attrs {
        let Ok(kv) = attr.children() else {
            continue;
        };
        if kv.len() < 2 {
            continue;
        }
        let Ok(oid) = kv[0].as_oid() else {
            continue;
        };
        let Ok(vals) = kv[1].children() else {
            continue;
        };
        let Some(first) = vals.first() else {
            continue;
        };
        if oid == oids::PKCS9_FRIENDLY_NAME {
            if let Ok(s) = first.as_string() {
                friendly_name = Some(s);
            }
        } else if oid == oids::PKCS9_LOCAL_KEY_ID
            && let Ok(oct) = first.as_octet_bytes()
        {
            local_key_id = Some(oct);
        }
    }
    (friendly_name, local_key_id)
}

fn find_matching_cert(
    key_bag: &RawKeyBag,
    alias: &str,
    cert_bags: &[RawCertBag],
) -> Option<ParsedCert> {
    if let Some(ref kid) = key_bag.local_key_id
        && let Some(cb) = cert_bags
            .iter()
            .find(|c| c.local_key_id.as_ref() == Some(kid))
    {
        return Some(cb.cert.clone());
    }
    if let Some(cb) = cert_bags.iter().find(|c| {
        c.friendly_name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(alias))
    }) {
        return Some(cb.cert.clone());
    }
    if let Some(ref kid) = key_bag.local_key_id
        && let Some(cb) = cert_bags
            .iter()
            .find(|c| c.cert.subject_key_id.as_ref() == Some(kid))
    {
        return Some(cb.cert.clone());
    }
    if cert_bags.len() == 1 {
        return Some(cert_bags[0].cert.clone());
    }
    None
}

fn build_cert_chain(leaf: &ParsedCert, cert_bags: &[RawCertBag]) -> Vec<ParsedCert> {
    let mut chain = vec![leaf.clone()];
    loop {
        let cur = chain.last().expect("non-empty chain");
        if cur.issuer_dn_der == cur.subject_dn_der {
            break;
        }
        let next = cert_bags.iter().map(|cb| &cb.cert).find(|cand| {
            !chain.iter().any(|existing| existing.der == cand.der)
                && cand.subject_dn_der == cur.issuer_dn_der
                && match (&cur.authority_key_id, &cand.subject_key_id) {
                    (Some(aki), Some(ski)) => aki == ski,
                    _ => true,
                }
        });
        match next {
            Some(issuer) => chain.push(issuer.clone()),
            None => break,
        }
    }
    chain
}

fn extract_explicit_0_octets(elem: &Asn1Elem<'_>) -> Result<Vec<u8>, &'static str> {
    if elem.tag != 0xa0 {
        return Err("expected [0] EXPLICIT");
    }
    let children = elem.children()?;
    let first = children.first().ok_or("empty [0] EXPLICIT")?;
    first.as_octet_bytes()
}

fn extract_implicit_0_octets(elem: &Asn1Elem<'_>) -> Result<Vec<u8>, &'static str> {
    if elem.tag == 0x80 {
        return Ok(elem.value.to_vec());
    }
    if elem.tag == 0xa0 {
        let mut out = Vec::new();
        for ch in elem.children()? {
            out.extend_from_slice(&ch.as_octet_bytes()?);
        }
        return Ok(out);
    }
    elem.as_octet_bytes()
}

/// Verifies `MacData` over `auth_safe_content`. Returns `Ok(wrong_pkcs12_zero)` or `KEY_INVALID_PASSWORD`.
fn verify_pfx_mac(
    mac_elem: &Asn1Elem<'_>,
    auth_safe_content: &[u8],
    password: &str,
) -> Result<bool, AppError> {
    let mac_items = mac_elem
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if mac_items.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }

    // DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
    let di_items = mac_items[0]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if di_items.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let alg_items = di_items[0]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if alg_items.is_empty() {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let mac_oid = alg_items[0]
        .as_oid()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let expected_mac = di_items[1]
        .as_octet_bytes()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    // PBMAC1 (RFC 9579 / PKCS#12 v1.1) support
    if mac_oid == oids::ID_PBMAC1 && alg_items.len() >= 2 {
        if verify_pbmac1(&alg_items[1], &expected_mac, auth_safe_content, password)? {
            return Ok(false);
        }
        return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
    }

    let salt = mac_items[1]
        .as_octet_bytes()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let iterations = if mac_items.len() >= 3 {
        mac_items[2]
            .as_u32()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?
    } else {
        1
    };

    let hash_kind = HashKind::from_oid_or_prf(&mac_oid)
        .ok_or_else(|| AppError::key(messages::KEY_UNKNOWN_ERROR))?;

    let mac_key = pkcs12_kdf(
        hash_kind,
        3,
        &pkcs12_password_bytes(password, false),
        &salt,
        iterations,
        hash_kind.output_len(),
    );
    let computed = hmac_compute(hash_kind, &mac_key, auth_safe_content);
    if ct_eq(&computed, &expected_mac) {
        return Ok(false);
    }

    if password.is_empty() {
        let mac_key_zero = pkcs12_kdf(
            hash_kind,
            3,
            &pkcs12_password_bytes(password, true),
            &salt,
            iterations,
            hash_kind.output_len(),
        );
        let computed_zero = hmac_compute(hash_kind, &mac_key_zero, auth_safe_content);
        if ct_eq(&computed_zero, &expected_mac) {
            return Ok(true);
        }
    }

    Err(AppError::key(messages::KEY_INVALID_PASSWORD))
}

fn verify_pbmac1(
    params_elem: &Asn1Elem<'_>,
    expected_mac: &[u8],
    data: &[u8],
    password: &str,
) -> Result<bool, AppError> {
    let params = params_elem
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if params.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let kdf_seq = params[0]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let mac_seq = params[1]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if kdf_seq.len() < 2 || mac_seq.is_empty() {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let mac_alg_oid = mac_seq[0]
        .as_oid()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let mac_hash = HashKind::from_oid_or_prf(&mac_alg_oid)
        .ok_or_else(|| AppError::key(messages::KEY_UNKNOWN_ERROR))?;
    let key = derive_pbkdf2_key(&kdf_seq[1], password, mac_hash.output_len())?;
    let computed = hmac_compute(mac_hash, &key, data);
    Ok(ct_eq(&computed, expected_mac))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn pkcs12_password_bytes(password: &str, wrong_pkcs12_zero: bool) -> Vec<u8> {
    if password.is_empty() {
        if wrong_pkcs12_zero {
            return vec![0x00, 0x00];
        }
        return Vec::new();
    }
    let mut out = Vec::with_capacity((password.len() + 1) * 2);
    for unit in password.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.push(0x00);
    out.push(0x00);
    out
}

/// RFC 7292 Appendix B.2 PKCS#12 key/IV/MAC derivation function.
fn pkcs12_kdf(
    hash_kind: HashKind,
    id: u8,
    pw_bytes: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Vec<u8> {
    let u = hash_kind.output_len();
    let v = hash_kind.block_len();
    let iters = iterations.max(1);

    let d = vec![id; v];

    let s_len = if salt.is_empty() {
        0
    } else {
        v * salt.len().div_ceil(v)
    };
    let p_len = if pw_bytes.is_empty() {
        0
    } else {
        v * pw_bytes.len().div_ceil(v)
    };

    let mut i_buf = Vec::with_capacity(s_len + p_len);
    for idx in 0..s_len {
        i_buf.push(salt[idx % salt.len()]);
    }
    for idx in 0..p_len {
        i_buf.push(pw_bytes[idx % pw_bytes.len()]);
    }

    let c = out_len.div_ceil(u);
    let mut derived = Vec::with_capacity(c * u);
    let mut b_buf = vec![0u8; v];

    for _ in 0..c {
        let mut hash_in = Vec::with_capacity(d.len() + i_buf.len());
        hash_in.extend_from_slice(&d);
        hash_in.extend_from_slice(&i_buf);
        let mut a = hash_kind.hash(&hash_in);
        for _ in 1..iters {
            a = hash_kind.hash(&a);
        }
        derived.extend_from_slice(&a);

        for idx in 0..v {
            b_buf[idx] = a[idx % a.len()];
        }
        for chunk in i_buf.chunks_exact_mut(v) {
            let mut carry = 1u16;
            for j in (0..v).rev() {
                let sum = (chunk[j] as u16) + (b_buf[j] as u16) + carry;
                chunk[j] = sum as u8;
                carry = sum >> 8;
            }
        }
    }

    derived.truncate(out_len);
    derived
}

fn decrypt_pbe_or_pbes2(
    alg_id: &Asn1Elem<'_>,
    ciphertext: &[u8],
    password: &str,
    wrong_pkcs12_zero: bool,
) -> Result<Vec<u8>, AppError> {
    let alg_items = alg_id
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if alg_items.is_empty() {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let enc_oid = alg_items[0]
        .as_oid()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    if enc_oid == oids::ID_PBES2 {
        let params = alg_items
            .get(1)
            .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?;
        return decrypt_pbes2(params, ciphertext, password);
    }

    let params = alg_items
        .get(1)
        .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let pbe_seq = params
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if pbe_seq.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let salt = pbe_seq[0]
        .as_octet_bytes()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let iterations = pbe_seq[1]
        .as_u32()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    let pw_bytes = pkcs12_password_bytes(password, wrong_pkcs12_zero);
    let sha1 = HashKind::Alg(crate::DigestAlg::Sha1);
    let sha256 = HashKind::Alg(crate::DigestAlg::Sha256);
    let md5 = HashKind::Alg(crate::DigestAlg::Md5);
    let gost = HashKind::Alg(crate::DigestAlg::Gost95);

    match enc_oid.as_str() {
        oids::PBE_SHA1_3DES => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 24);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 8);
            decrypt_3des_cbc(&key, &iv, ciphertext)
        }
        oids::PBE_SHA1_2DES => {
            let k16 = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 16);
            let mut key = [0u8; 24];
            key[..16].copy_from_slice(&k16);
            key[16..24].copy_from_slice(&k16[..8]);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 8);
            decrypt_3des_cbc(&key, &iv, ciphertext)
        }
        oids::PBE_SHA1_RC2_40 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 5);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 8);
            decrypt_rc2_cbc(&key, 40, &iv, ciphertext)
        }
        oids::PBE_SHA1_RC2_128 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 16);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 8);
            decrypt_rc2_cbc(&key, 128, &iv, ciphertext)
        }
        oids::PBE_SHA1_RC4_128 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 16);
            Ok(rc4_crypt(&key, ciphertext))
        }
        oids::PBE_SHA1_RC4_40 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 5);
            Ok(rc4_crypt(&key, ciphertext))
        }
        oids::BC_PBE_SHA1_AES128 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 16);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 16);
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::BC_PBE_SHA1_AES192 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 24);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 16);
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::BC_PBE_SHA1_AES256 => {
            let key = pkcs12_kdf(sha1, 1, &pw_bytes, &salt, iterations, 32);
            let iv = pkcs12_kdf(sha1, 2, &pw_bytes, &salt, iterations, 16);
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::BC_PBE_SHA256_AES128 => {
            let key = pkcs12_kdf(sha256, 1, &pw_bytes, &salt, iterations, 16);
            let iv = pkcs12_kdf(sha256, 2, &pw_bytes, &salt, iterations, 16);
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::BC_PBE_SHA256_AES192 => {
            let key = pkcs12_kdf(sha256, 1, &pw_bytes, &salt, iterations, 24);
            let iv = pkcs12_kdf(sha256, 2, &pw_bytes, &salt, iterations, 16);
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::BC_PBE_SHA256_AES256 => {
            let key = pkcs12_kdf(sha256, 1, &pw_bytes, &salt, iterations, 32);
            let iv = pkcs12_kdf(sha256, 2, &pw_bytes, &salt, iterations, 16);
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::PBE_MD5_DES => {
            let dk = pkcs5_s1_kdf(md5, password.as_bytes(), &salt, iterations);
            decrypt_des_cbc(&dk[0..8], &dk[8..16], ciphertext)
        }
        oids::PBE_SHA1_DES => {
            let dk = pkcs5_s1_kdf(sha1, password.as_bytes(), &salt, iterations);
            decrypt_des_cbc(&dk[0..8], &dk[8..16], ciphertext)
        }
        oids::PBE_MD5_RC2 => {
            let dk = pkcs5_s1_kdf(md5, password.as_bytes(), &salt, iterations);
            decrypt_rc2_cbc(&dk[0..8], 64, &dk[8..16], ciphertext)
        }
        oids::PBE_SHA1_RC2_64 => {
            let dk = pkcs5_s1_kdf(sha1, password.as_bytes(), &salt, iterations);
            decrypt_rc2_cbc(&dk[0..8], 64, &dk[8..16], ciphertext)
        }
        oids::GOST28147_CBC => {
            let key: [u8; 32] = pkcs12_kdf(gost, 1, &pw_bytes, &salt, iterations, 32)
                .try_into()
                .unwrap();
            let iv: [u8; 8] = pkcs12_kdf(gost, 2, &pw_bytes, &salt, iterations, 8)
                .try_into()
                .unwrap();
            decrypt_gost28147(&key, &iv, None, ciphertext)
        }
        _ => Err(AppError::key(messages::KEY_UNKNOWN_ERROR)),
    }
}

fn pkcs5_s1_kdf(hash_kind: HashKind, pw: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut input = Vec::with_capacity(pw.len() + salt.len());
    input.extend_from_slice(pw);
    input.extend_from_slice(salt);
    let mut h = hash_kind.hash(&input);
    for _ in 1..iterations.max(1) {
        h = hash_kind.hash(&h);
    }
    h
}

fn decrypt_pbes2(
    params_elem: &Asn1Elem<'_>,
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>, AppError> {
    let pbes2 = params_elem
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if pbes2.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let kdf_seq = pbes2[0]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let enc_seq = pbes2[1]
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if kdf_seq.len() < 2 || enc_seq.is_empty() {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let kdf_oid = kdf_seq[0]
        .as_oid()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if kdf_oid != oids::ID_PBKDF2 {
        return Err(AppError::key(messages::KEY_UNKNOWN_ERROR));
    }

    let cipher_oid = enc_seq[0]
        .as_oid()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let cipher_param = enc_seq.get(1);

    match cipher_oid.as_str() {
        oids::AES128_CBC => {
            let iv = cipher_param
                .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?
                .as_octet_bytes()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            let key = derive_pbkdf2_key(&kdf_seq[1], password, 16)?;
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::AES192_CBC => {
            let iv = cipher_param
                .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?
                .as_octet_bytes()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            let key = derive_pbkdf2_key(&kdf_seq[1], password, 24)?;
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::AES256_CBC => {
            let iv = cipher_param
                .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?
                .as_octet_bytes()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            let key = derive_pbkdf2_key(&kdf_seq[1], password, 32)?;
            decrypt_aes_cbc(&key, &iv, ciphertext)
        }
        oids::DES_EDE3_CBC => {
            let iv = cipher_param
                .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?
                .as_octet_bytes()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            let key = derive_pbkdf2_key(&kdf_seq[1], password, 24)?;
            decrypt_3des_cbc(&key, &iv, ciphertext)
        }
        oids::DES_CBC => {
            let iv = cipher_param
                .ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?
                .as_octet_bytes()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
            let key = derive_pbkdf2_key(&kdf_seq[1], password, 8)?;
            decrypt_des_cbc(&key, &iv, ciphertext)
        }
        oids::RC2_CBC => {
            let (eff_bits, iv) = parse_rc2_cbc_param(cipher_param)?;
            let default_key_len = eff_bits.div_ceil(8).max(5);
            let key = derive_pbkdf2_key(&kdf_seq[1], password, default_key_len)?;
            decrypt_rc2_cbc(&key, eff_bits, &iv, ciphertext)
        }
        oids::GOST28147_CBC => {
            let (iv, sbox_oid) = parse_gost28147_param(cipher_param)?;
            let key_vec = derive_pbkdf2_key(&kdf_seq[1], password, 32)?;
            let key: [u8; 32] = key_vec.try_into().unwrap();
            decrypt_gost28147(&key, &iv, sbox_oid.as_deref(), ciphertext)
        }
        _ => Err(AppError::key(messages::KEY_UNKNOWN_ERROR)),
    }
}

fn derive_pbkdf2_key(
    pbkdf2_params_elem: &Asn1Elem<'_>,
    password: &str,
    default_dk_len: usize,
) -> Result<Vec<u8>, AppError> {
    let items = pbkdf2_params_elem
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if items.len() < 2 {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let salt = items[0]
        .as_octet_bytes()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let iterations = items[1]
        .as_u32()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;

    let mut dk_len = default_dk_len;
    let mut prf = HashKind::Alg(crate::DigestAlg::Sha1);

    for item in &items[2..] {
        if item.tag == 0x02 {
            dk_len = item
                .as_u32()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?
                as usize;
        } else if item.tag == 0x30
            && let Ok(prf_seq) = item.children()
            && let Some(first) = prf_seq.first()
            && let Ok(prf_oid) = first.as_oid()
        {
            prf = HashKind::from_oid_or_prf(&prf_oid)
                .ok_or_else(|| AppError::key(messages::KEY_UNKNOWN_ERROR))?;
        }
    }

    Ok(pbkdf2_compute(
        prf,
        password.as_bytes(),
        &salt,
        iterations,
        dk_len,
    ))
}

fn parse_rc2_cbc_param(param: Option<&Asn1Elem<'_>>) -> Result<(usize, Vec<u8>), AppError> {
    let p = param.ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if p.tag == 0x04 {
        return Ok((
            128,
            p.as_octet_bytes()
                .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?,
        ));
    }
    let items = p
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if items.len() == 1 {
        let iv = items[0]
            .as_octet_bytes()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        return Ok((32, iv));
    }
    if items.len() >= 2 {
        let ver = items[0]
            .as_u32()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        let eff_bits = match ver {
            160 => 40,
            120 => 64,
            58 => 128,
            v if v >= 256 => v as usize,
            v => v as usize,
        };
        let iv = items[1]
            .as_octet_bytes()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        return Ok((eff_bits, iv));
    }
    Err(AppError::key(messages::KEY_INVALID_FORMAT))
}

fn parse_gost28147_param(
    param: Option<&Asn1Elem<'_>>,
) -> Result<([u8; 8], Option<String>), AppError> {
    let p = param.ok_or_else(|| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if p.tag == 0x04 {
        let iv: [u8; 8] = p
            .value
            .try_into()
            .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
        return Ok((iv, None));
    }
    let items = p
        .children()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    if items.is_empty() {
        return Err(AppError::key(messages::KEY_INVALID_FORMAT));
    }
    let iv_vec = items[0]
        .as_octet_bytes()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let iv: [u8; 8] = iv_vec
        .try_into()
        .map_err(|_| AppError::key(messages::KEY_INVALID_FORMAT))?;
    let sbox_oid = if items.len() >= 2 && items[1].tag == 0x06 {
        items[1].as_oid().ok()
    } else {
        None
    };
    Ok((iv, sbox_oid))
}

fn decrypt_gost28147(
    key: &[u8; 32],
    iv: &[u8; 8],
    sbox_oid: Option<&str>,
    ciphertext: &[u8],
) -> Result<Vec<u8>, AppError> {
    let primary_sbox = match sbox_oid {
        Some(oid) => sbox_by_oid_or_name(oid),
        None => &crate::gost28147::SBOX_D_TEST,
    };
    let cipher = Gost28147::new(key, primary_sbox);
    if let Ok(plain) = cipher.decrypt_cbc_padded(iv, ciphertext)
        && plain.first() == Some(&0x30)
    {
        return Ok(plain);
    }
    // Fallback to CryptoPro E-A S-box CBC or CFB
    let cipher_ea = Gost28147::new(key, sbox_oid.map_or(&SBOX_E_A, sbox_by_oid_or_name));
    if let Ok(plain) = cipher_ea.decrypt_cbc_padded(iv, ciphertext)
        && plain.first() == Some(&0x30)
    {
        return Ok(plain);
    }
    let cfb_plain = cipher_ea.decrypt_cfb(iv, ciphertext);
    if cfb_plain.first() == Some(&0x30) && asn1::parse_single(&cfb_plain).is_ok() {
        return Ok(cfb_plain);
    }
    Err(AppError::key(messages::KEY_INVALID_PASSWORD))
}

fn decrypt_3des_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
    if key.len() != 24
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
    }
    let mut buf = ciphertext.to_vec();
    let dec = cbc::Decryptor::<TdesEde3>::new_from_slices(key, iv)
        .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
    dec.decrypt_padded_mut::<cbc::cipher::block_padding::NoPadding>(&mut buf)
        .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
    unpad_pkcs7(&mut buf)?;
    Ok(buf)
}

fn decrypt_des_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
    if key.len() != 8
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
    }
    let mut buf = ciphertext.to_vec();
    let dec = cbc::Decryptor::<Des>::new_from_slices(key, iv)
        .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
    dec.decrypt_padded_mut::<cbc::cipher::block_padding::NoPadding>(&mut buf)
        .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
    unpad_pkcs7(&mut buf)?;
    Ok(buf)
}

fn decrypt_aes_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
    if iv.len() != 16 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
    }
    let mut buf = ciphertext.to_vec();
    match key.len() {
        16 => {
            let dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
                .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
            dec.decrypt_padded_mut::<cbc::cipher::block_padding::NoPadding>(&mut buf)
                .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
        }
        24 => {
            let dec = cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
                .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
            dec.decrypt_padded_mut::<cbc::cipher::block_padding::NoPadding>(&mut buf)
                .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
        }
        32 => {
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
            dec.decrypt_padded_mut::<cbc::cipher::block_padding::NoPadding>(&mut buf)
                .map_err(|_| AppError::key(messages::KEY_INVALID_PASSWORD))?;
        }
        _ => return Err(AppError::key(messages::KEY_INVALID_PASSWORD)),
    }
    unpad_pkcs7(&mut buf)?;
    Ok(buf)
}

/// Pure-Rust RFC 2268 RC2-CBC decryption with PKCS#7 unpadding.
fn decrypt_rc2_cbc(
    key: &[u8],
    effective_bits: usize,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AppError> {
    if key.is_empty()
        || key.len() > 128
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
    }
    let k = rc2_expand_key(key, effective_bits);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev: [u8; 8] = iv.try_into().unwrap();
    for chunk in ciphertext.as_chunks::<8>().0 {
        let blk: [u8; 8] = *chunk;
        let mut dec = rc2_decrypt_block(&k, &blk);
        for i in 0..8 {
            dec[i] ^= prev[i];
        }
        prev = blk;
        out.extend_from_slice(&dec);
    }
    unpad_pkcs7(&mut out)?;
    Ok(out)
}

fn rc2_expand_key(key: &[u8], effective_bits: usize) -> [u16; 64] {
    let mut l = [0u8; 128];
    l[..key.len()].copy_from_slice(key);
    for i in key.len()..128 {
        l[i] = RC2_PI_TABLE[(l[i - 1].wrapping_add(l[i - key.len()])) as usize];
    }
    let t1 = effective_bits.clamp(1, 1024);
    let tm: u8 = (0xffu16 >> ((8 - (t1 % 8)) % 8)) as u8;
    let t8 = t1.div_ceil(8);
    l[128 - t8] = RC2_PI_TABLE[(l[128 - t8] & tm) as usize];
    for i in (0..128 - t8).rev() {
        l[i] = RC2_PI_TABLE[(l[i + 1] ^ l[i + t8]) as usize];
    }
    let mut k = [0u16; 64];
    for i in 0..64 {
        k[i] = u16::from_le_bytes([l[2 * i], l[2 * i + 1]]);
    }
    k
}

fn rc2_decrypt_block(k: &[u16; 64], block: &[u8; 8]) -> [u8; 8] {
    let mut r0 = u16::from_le_bytes([block[0], block[1]]);
    let mut r1 = u16::from_le_bytes([block[2], block[3]]);
    let mut r2 = u16::from_le_bytes([block[4], block[5]]);
    let mut r3 = u16::from_le_bytes([block[6], block[7]]);

    let r_mix = |r0: &mut u16, r1: &mut u16, r2: &mut u16, r3: &mut u16, j: &mut usize| {
        *j -= 1;
        *r3 = r3
            .rotate_right(5)
            .wrapping_sub(k[*j])
            .wrapping_sub(*r2 & *r1)
            .wrapping_sub(!*r2 & *r0);
        *j -= 1;
        *r2 = r2
            .rotate_right(3)
            .wrapping_sub(k[*j])
            .wrapping_sub(*r1 & *r0)
            .wrapping_sub(!*r1 & *r3);
        *j -= 1;
        *r1 = r1
            .rotate_right(2)
            .wrapping_sub(k[*j])
            .wrapping_sub(*r0 & *r3)
            .wrapping_sub(!*r0 & *r2);
        *j -= 1;
        *r0 = r0
            .rotate_right(1)
            .wrapping_sub(k[*j])
            .wrapping_sub(*r3 & *r2)
            .wrapping_sub(!*r3 & *r1);
    };

    let r_mash = |r0: &mut u16, r1: &mut u16, r2: &mut u16, r3: &mut u16| {
        *r3 = r3.wrapping_sub(k[(*r2 & 63) as usize]);
        *r2 = r2.wrapping_sub(k[(*r1 & 63) as usize]);
        *r1 = r1.wrapping_sub(k[(*r0 & 63) as usize]);
        *r0 = r0.wrapping_sub(k[(*r3 & 63) as usize]);
    };

    let mut j = 64usize;
    for _ in 0..5 {
        r_mix(&mut r0, &mut r1, &mut r2, &mut r3, &mut j);
    }
    r_mash(&mut r0, &mut r1, &mut r2, &mut r3);
    for _ in 0..6 {
        r_mix(&mut r0, &mut r1, &mut r2, &mut r3, &mut j);
    }
    r_mash(&mut r0, &mut r1, &mut r2, &mut r3);
    for _ in 0..5 {
        r_mix(&mut r0, &mut r1, &mut r2, &mut r3, &mut j);
    }

    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&r0.to_le_bytes());
    out[2..4].copy_from_slice(&r1.to_le_bytes());
    out[4..6].copy_from_slice(&r2.to_le_bytes());
    out[6..8].copy_from_slice(&r3.to_le_bytes());
    out
}

fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (i, b) in s.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i = 0u8;
    j = 0;
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(byte ^ k);
    }
    out
}
