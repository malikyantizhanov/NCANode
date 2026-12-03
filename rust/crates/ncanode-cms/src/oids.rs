//! ASN.1 Object Identifiers (OIDs) and algorithm mapping helpers for PKCS#7, CMS, CAdES,
//! RFC 3161 TSP, RFC 6960 OCSP, and Kazakhstan PKI (GOST 34.310-2004 / GOST R 34.10-2015).

// --- PKCS#7 / CMS Content Types ---
pub const OID_ID_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_ID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_ID_CT_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

// --- CMS / ESS / CAdES Attributes ---
pub const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
pub const OID_CMS_ALGORITHM_PROTECTION: &str = "1.2.840.113549.1.9.52";
pub const OID_SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.12";
pub const OID_SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
pub const OID_SIGNATURE_TIME_STAMP_TOKEN: &str = "1.2.840.113549.1.9.16.2.14";
pub const OID_ETS_ARCHIVE_TIMESTAMP_V3: &str = "0.4.0.1733.2.4";
pub const OID_ATS_HASH_INDEX_V3: &str = "0.4.0.19122.1.5";

// --- OCSP ---
pub const OID_RI_OCSP_RESPONSE: &str = "1.3.6.1.5.5.7.16.2";
pub const OID_PKIX_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";

// --- Digest Algorithms ---
pub const OID_DIGEST_MD5: &str = "1.2.840.113549.2.5";
pub const OID_DIGEST_SHA1: &str = "1.3.14.3.2.26";
pub const OID_DIGEST_SHA224: &str = "2.16.840.1.101.3.4.2.4";
pub const OID_DIGEST_SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const OID_DIGEST_SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub const OID_DIGEST_SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const OID_DIGEST_RIPEMD128: &str = "1.3.36.3.2.2";
pub const OID_DIGEST_RIPEMD160: &str = "1.3.36.3.2.1";
pub const OID_DIGEST_RIPEMD256: &str = "1.3.36.3.2.3";
pub const OID_DIGEST_GOST3411_CP: &str = "1.2.643.2.2.9";
pub const OID_DIGEST_GOST34311_95: &str = "1.2.398.3.10.1.3.1";
pub const OID_DIGEST_GOST3411_2015_256: &str = "1.2.398.3.10.1.3.2";
pub const OID_DIGEST_GOST3411_2015_512: &str = "1.2.398.3.10.1.3.3";
pub const OID_DIGEST_STREEBOG_256_TC26: &str = "1.2.643.7.1.1.2.2";
pub const OID_DIGEST_STREEBOG_512_TC26: &str = "1.2.643.7.1.1.2.3";

// --- Signature / Public Key Algorithms ---
pub const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
pub const OID_SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
pub const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
pub const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
pub const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";

pub const OID_DSA_WITH_SHA1: &str = "1.2.840.10040.4.3";
pub const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const OID_ECDSA_WITH_SHA1: &str = "1.2.840.10045.4.1";
pub const OID_ECDSA_WITH_SHA224: &str = "1.2.840.10045.4.3.1";
pub const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
pub const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
pub const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";

pub const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";
pub const OID_SECP384R1: &str = "1.3.132.0.34";
pub const OID_SECP521R1: &str = "1.3.132.0.35";

pub const OID_KZ_GOST34310_2004: &str = "1.2.398.3.10.1.1.1.1";
pub const OID_KZ_GOST34311_95_WITH_GOST34310_2004: &str = "1.2.398.3.10.1.1.1.2";
pub const OID_CP_GOST3411_94_WITH_GOST3410_2001: &str = "1.2.643.2.2.3";
pub const OID_KZ_GOST3410_2015_256: &str = "1.2.398.3.10.1.1.2.1";
pub const OID_KZ_GOST3410_2015_512: &str = "1.2.398.3.10.1.1.2.2";
pub const OID_KZ_GOST3411_2015_WITH_GOST3410_2015_256: &str = "1.2.398.3.10.1.1.2.3.1";
pub const OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512: &str = "1.2.398.3.10.1.1.2.3.2";

/// Matches `kz.ncanode.util.Util.getDigestAlgorithmOidBYSignAlgorithmOid` (plus ECDSA/RSA-384/512).
pub fn digest_oid_by_sign_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        OID_SHA1_WITH_RSA | OID_ECDSA_WITH_SHA1 | OID_DSA_WITH_SHA1 => OID_DIGEST_SHA1,
        OID_SHA256_WITH_RSA | OID_ECDSA_WITH_SHA256 => OID_DIGEST_SHA256,
        OID_SHA384_WITH_RSA | OID_ECDSA_WITH_SHA384 => OID_DIGEST_SHA384,
        OID_SHA512_WITH_RSA | OID_ECDSA_WITH_SHA512 => OID_DIGEST_SHA512,
        OID_ECDSA_WITH_SHA224 => OID_DIGEST_SHA224,
        OID_KZ_GOST3411_2015_WITH_GOST3410_2015_256 | OID_KZ_GOST3410_2015_256 => {
            OID_DIGEST_GOST3411_2015_256
        }
        OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512 | OID_KZ_GOST3410_2015_512 => {
            OID_DIGEST_GOST3411_2015_512
        }
        _ => OID_DIGEST_GOST34311_95,
    }
}

/// Matches `KalkanUtil.getTspHashAlgorithmByOid` (used by `TspService.addTspToSigner`).
pub fn tsp_hash_oid_by_sign_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        OID_SHA1_WITH_RSA | OID_ECDSA_WITH_SHA1 => OID_DIGEST_SHA1,
        OID_SHA256_WITH_RSA | OID_ECDSA_WITH_SHA256 => OID_DIGEST_SHA256,
        OID_SHA384_WITH_RSA | OID_ECDSA_WITH_SHA384 => OID_DIGEST_SHA384,
        OID_SHA512_WITH_RSA | OID_ECDSA_WITH_SHA512 => OID_DIGEST_SHA512,
        _ => OID_DIGEST_GOST34311_95,
    }
}

/// Matches `KalkanUtil.getXadesTspImprintDigest` (used by `CmsService.applyCadesLevel` for LTA archive digest).
pub fn ades_tsp_imprint_digest_oid(cert_sign_alg_oid: &str) -> &'static str {
    match cert_sign_alg_oid {
        OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512 | OID_KZ_GOST3410_2015_512 => {
            OID_DIGEST_GOST3411_2015_512
        }
        OID_KZ_GOST3411_2015_WITH_GOST3410_2015_256 | OID_KZ_GOST3410_2015_256 => {
            OID_DIGEST_GOST3411_2015_256
        }
        OID_SHA256_WITH_RSA | OID_ECDSA_WITH_SHA256 => OID_DIGEST_SHA256,
        OID_SHA384_WITH_RSA | OID_ECDSA_WITH_SHA384 => OID_DIGEST_SHA384,
        OID_SHA512_WITH_RSA | OID_ECDSA_WITH_SHA512 => OID_DIGEST_SHA512,
        OID_SHA1_WITH_RSA | OID_ECDSA_WITH_SHA1 => OID_DIGEST_SHA1,
        _ => OID_DIGEST_GOST34311_95,
    }
}

/// Matches `KalkanUtil.getTspImprintDigestForPolicy`.
pub fn tsp_imprint_digest_for_policy(tsa_policy_oid: &str) -> &'static str {
    if tsa_policy_oid == "1.2.398.3.3.2.6.4" {
        OID_DIGEST_GOST3411_2015_512
    } else {
        OID_DIGEST_GOST34311_95
    }
}

/// Matches `KalkanUtil.getHashingAlgorithmByOID` (used when building `TspInfo.tspHashAlgorithm`).
pub fn hashing_algorithm_name_by_oid(oid: &str) -> Option<&'static str> {
    match oid {
        OID_DIGEST_MD5 => Some("MD5"),
        OID_DIGEST_SHA1 => Some("SHA1"),
        OID_DIGEST_SHA224 => Some("SHA224"),
        OID_DIGEST_SHA256 => Some("SHA256"),
        OID_DIGEST_SHA384 => Some("SHA384"),
        OID_DIGEST_SHA512 => Some("SHA512"),
        OID_DIGEST_RIPEMD128 => Some("RIPEMD128"),
        OID_DIGEST_RIPEMD160 => Some("RIPEMD160"),
        OID_DIGEST_RIPEMD256 => Some("RIPEMD256"),
        OID_DIGEST_GOST3411_CP => Some("GOST34311GT"),
        OID_DIGEST_GOST34311_95 => Some("GOST34311"),
        _ => None,
    }
}

/// Resolves the `SignerInfo.signatureAlgorithm` OID when creating a CMS signature, matching Kalkan `CMSSignedGenerator`.
pub fn cms_signature_alg_oid(cert_or_key_sign_oid: &str, digest_oid: &str) -> &'static str {
    match cert_or_key_sign_oid {
        OID_SHA1_WITH_RSA => OID_SHA1_WITH_RSA,
        OID_SHA256_WITH_RSA => OID_SHA256_WITH_RSA,
        OID_SHA384_WITH_RSA => OID_SHA384_WITH_RSA,
        OID_SHA512_WITH_RSA => OID_SHA512_WITH_RSA,
        OID_RSA_ENCRYPTION => match digest_oid {
            OID_DIGEST_SHA1 => OID_SHA1_WITH_RSA,
            OID_DIGEST_SHA384 => OID_SHA384_WITH_RSA,
            OID_DIGEST_SHA512 => OID_SHA512_WITH_RSA,
            _ => OID_SHA256_WITH_RSA,
        },
        OID_ECDSA_WITH_SHA1 => OID_ECDSA_WITH_SHA1,
        OID_ECDSA_WITH_SHA224 => OID_ECDSA_WITH_SHA224,
        OID_ECDSA_WITH_SHA256 => OID_ECDSA_WITH_SHA256,
        OID_ECDSA_WITH_SHA384 => OID_ECDSA_WITH_SHA384,
        OID_ECDSA_WITH_SHA512 => OID_ECDSA_WITH_SHA512,
        OID_EC_PUBLIC_KEY => match digest_oid {
            OID_DIGEST_SHA1 => OID_ECDSA_WITH_SHA1,
            OID_DIGEST_SHA224 => OID_ECDSA_WITH_SHA224,
            OID_DIGEST_SHA384 => OID_ECDSA_WITH_SHA384,
            OID_DIGEST_SHA512 => OID_ECDSA_WITH_SHA512,
            _ => OID_ECDSA_WITH_SHA256,
        },
        OID_KZ_GOST3411_2015_WITH_GOST3410_2015_256 | OID_KZ_GOST3410_2015_256 => {
            OID_KZ_GOST3411_2015_WITH_GOST3410_2015_256
        }
        OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512 | OID_KZ_GOST3410_2015_512 => {
            OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512
        }
        OID_CP_GOST3411_94_WITH_GOST3410_2001 => OID_CP_GOST3411_94_WITH_GOST3410_2001,
        _ => OID_KZ_GOST34311_95_WITH_GOST34310_2004,
    }
}

/// Resolves a combined `(digestAlgorithm, signatureAlgorithm)` pair from a `SignerInfo` into a single signature OID
/// suitable for `ncanode_kalkan::verify_data`.
pub fn resolve_verify_sign_alg_oid(digest_oid: &str, sig_alg_oid: &str) -> String {
    match sig_alg_oid {
        OID_RSA_ENCRYPTION => match digest_oid {
            OID_DIGEST_SHA1 => OID_SHA1_WITH_RSA.to_string(),
            OID_DIGEST_SHA256 => OID_SHA256_WITH_RSA.to_string(),
            OID_DIGEST_SHA384 => OID_SHA384_WITH_RSA.to_string(),
            OID_DIGEST_SHA512 => OID_SHA512_WITH_RSA.to_string(),
            _ => OID_SHA256_WITH_RSA.to_string(),
        },
        OID_EC_PUBLIC_KEY => match digest_oid {
            OID_DIGEST_SHA1 => OID_ECDSA_WITH_SHA1.to_string(),
            OID_DIGEST_SHA224 => OID_ECDSA_WITH_SHA224.to_string(),
            OID_DIGEST_SHA256 => OID_ECDSA_WITH_SHA256.to_string(),
            OID_DIGEST_SHA384 => OID_ECDSA_WITH_SHA384.to_string(),
            OID_DIGEST_SHA512 => OID_ECDSA_WITH_SHA512.to_string(),
            _ => OID_ECDSA_WITH_SHA256.to_string(),
        },
        OID_KZ_GOST34310_2004 => OID_KZ_GOST34311_95_WITH_GOST34310_2004.to_string(),
        OID_KZ_GOST3410_2015_256 => OID_KZ_GOST3411_2015_WITH_GOST3410_2015_256.to_string(),
        OID_KZ_GOST3410_2015_512 => OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512.to_string(),
        other => other.to_string(),
    }
}

/// Matches `CMSSignedGenerator.NO_PARAMS`: DSA & ECDSA `AlgorithmIdentifier`s omit `NULL` parameters,
/// while RSA, GOST, and digest algorithms include `NULL` (`05 00`).
pub fn sig_alg_omits_null_params(sig_alg_oid: &str) -> bool {
    matches!(
        sig_alg_oid,
        OID_DSA_WITH_SHA1
            | OID_EC_PUBLIC_KEY
            | OID_ECDSA_WITH_SHA1
            | OID_ECDSA_WITH_SHA224
            | OID_ECDSA_WITH_SHA256
            | OID_ECDSA_WITH_SHA384
            | OID_ECDSA_WITH_SHA512
    )
}
