//! Kazakhstan PKI & W3C XML Security algorithm OIDs and URI mappings (`KalkanUtil.java` parity).

use ncanode_kalkan::{DigestAlg, SignAlg};
use ncanode_types::AppError;

// XML Namespaces
pub const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const XADES_NS: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub const XADES141_NS: &str = "http://uri.etsi.org/01903/v1.4.1#";
pub const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";

// Signature Algorithm OIDs
pub const OID_RSA_SHA1: &str = "1.2.840.113549.1.1.5";
pub const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
pub const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
pub const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";
pub const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
pub const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
pub const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
pub const OID_GOST3410_2004: &str = "1.2.398.3.10.1.1.1.1";
pub const OID_GOST3411_95_WITH_GOST3410_2004: &str = "1.2.398.3.10.1.1.1.2";
pub const OID_GOST3410_2015_256: &str = "1.2.398.3.10.1.1.2.3.1";
pub const OID_GOST3410_2015_512: &str = "1.2.398.3.10.1.1.2.3.2";

// Digest Algorithm OIDs
pub const OID_MD5: &str = "1.2.840.113549.2.5";
pub const OID_SHA1: &str = "1.3.14.3.2.26";
pub const OID_SHA224: &str = "2.16.840.1.101.3.4.2.4";
pub const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const OID_GOST34311_95: &str = "1.2.398.3.10.1.3.1";
pub const OID_GOST34311_GT: &str = "1.2.643.2.2.9";
pub const OID_GOST3411_2015_256: &str = "1.2.398.3.10.1.3.2";
pub const OID_GOST3411_2015_512: &str = "1.2.398.3.10.1.3.3";

// XML SignatureMethod URIs
pub const URI_SIGN_RSA_SHA1: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha1";
pub const URI_SIGN_RSA_SHA1_STD: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
pub const URI_SIGN_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const URI_SIGN_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
pub const URI_SIGN_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
pub const URI_SIGN_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
pub const URI_SIGN_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
pub const URI_SIGN_ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
pub const URI_SIGN_GOST2004: &str = "http://www.w3.org/2001/04/xmldsig-more#gost34310-gost34311";
pub const URI_SIGN_GOST2015_256: &str =
    "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34102015-gostr34112015-256";
pub const URI_SIGN_GOST2015_512: &str =
    "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34102015-gostr34112015-512";

// XML DigestMethod URIs
pub const URI_DIGEST_SHA1_MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#sha1";
pub const URI_DIGEST_SHA1_STD: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
pub const URI_DIGEST_SHA224: &str = "http://www.w3.org/2001/04/xmldsig-more#sha224";
pub const URI_DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const URI_DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
pub const URI_DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
pub const URI_DIGEST_GOST95: &str = "http://www.w3.org/2001/04/xmldsig-more#gost34311";
pub const URI_DIGEST_GOST2015_256: &str =
    "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34112015-256";
pub const URI_DIGEST_GOST2015_512: &str =
    "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34112015-512";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlSignMethodUris {
    pub sign_uri: &'static str,
    pub digest_uri: &'static str,
}

/// Exact port of `KalkanUtil.getSignMethodByOID(String oid)`.
pub fn get_sign_method_by_oid(oid: &str) -> XmlSignMethodUris {
    match oid {
        OID_RSA_SHA1 => XmlSignMethodUris {
            sign_uri: URI_SIGN_RSA_SHA1,
            digest_uri: URI_DIGEST_SHA1_MORE,
        },
        OID_RSA_SHA256 => XmlSignMethodUris {
            sign_uri: URI_SIGN_RSA_SHA256,
            digest_uri: URI_DIGEST_SHA256,
        },
        OID_RSA_SHA384 => XmlSignMethodUris {
            sign_uri: URI_SIGN_RSA_SHA384,
            digest_uri: URI_DIGEST_SHA384,
        },
        OID_RSA_SHA512 => XmlSignMethodUris {
            sign_uri: URI_SIGN_RSA_SHA512,
            digest_uri: URI_DIGEST_SHA512,
        },
        OID_ECDSA_SHA256 => XmlSignMethodUris {
            sign_uri: URI_SIGN_ECDSA_SHA256,
            digest_uri: URI_DIGEST_SHA256,
        },
        OID_ECDSA_SHA384 => XmlSignMethodUris {
            sign_uri: URI_SIGN_ECDSA_SHA384,
            digest_uri: URI_DIGEST_SHA384,
        },
        OID_ECDSA_SHA512 => XmlSignMethodUris {
            sign_uri: URI_SIGN_ECDSA_SHA512,
            digest_uri: URI_DIGEST_SHA512,
        },
        OID_GOST3410_2015_512 => XmlSignMethodUris {
            sign_uri: URI_SIGN_GOST2015_512,
            digest_uri: URI_DIGEST_GOST2015_512,
        },
        OID_GOST3410_2015_256 => XmlSignMethodUris {
            sign_uri: URI_SIGN_GOST2015_256,
            digest_uri: URI_DIGEST_GOST2015_256,
        },
        _ => XmlSignMethodUris {
            sign_uri: URI_SIGN_GOST2004,
            digest_uri: URI_DIGEST_GOST95,
        },
    }
}

/// Resolves `(XmlSignMethodUris, effective SignAlg)` from private key + certificate so the XML
/// `SignatureMethod` URI and private-key signature generation always agree.
pub fn resolve_sign_method_and_alg(
    key_sign_alg: SignAlg,
    cert_sign_alg_oid: &str,
) -> (XmlSignMethodUris, SignAlg) {
    match key_sign_alg {
        SignAlg::Gost2015_256 => (
            XmlSignMethodUris {
                sign_uri: URI_SIGN_GOST2015_256,
                digest_uri: URI_DIGEST_GOST2015_256,
            },
            SignAlg::Gost2015_256,
        ),
        SignAlg::Gost2015_512 => (
            XmlSignMethodUris {
                sign_uri: URI_SIGN_GOST2015_512,
                digest_uri: URI_DIGEST_GOST2015_512,
            },
            SignAlg::Gost2015_512,
        ),
        SignAlg::Gost2004 => (
            XmlSignMethodUris {
                sign_uri: URI_SIGN_GOST2004,
                digest_uri: URI_DIGEST_GOST95,
            },
            SignAlg::Gost2004,
        ),
        SignAlg::RsaSha1 | SignAlg::RsaSha256 | SignAlg::RsaSha384 | SignAlg::RsaSha512 => {
            if cert_sign_alg_oid == OID_RSA_SHA1 || key_sign_alg == SignAlg::RsaSha1 {
                (get_sign_method_by_oid(OID_RSA_SHA1), SignAlg::RsaSha1)
            } else if cert_sign_alg_oid == OID_RSA_SHA384 || key_sign_alg == SignAlg::RsaSha384 {
                (get_sign_method_by_oid(OID_RSA_SHA384), SignAlg::RsaSha384)
            } else if cert_sign_alg_oid == OID_RSA_SHA512 || key_sign_alg == SignAlg::RsaSha512 {
                (get_sign_method_by_oid(OID_RSA_SHA512), SignAlg::RsaSha512)
            } else {
                (get_sign_method_by_oid(OID_RSA_SHA256), SignAlg::RsaSha256)
            }
        }
        SignAlg::EcdsaP256Sha256 => (
            get_sign_method_by_oid(OID_ECDSA_SHA256),
            SignAlg::EcdsaP256Sha256,
        ),
        SignAlg::EcdsaP384Sha384 => (
            get_sign_method_by_oid(OID_ECDSA_SHA384),
            SignAlg::EcdsaP384Sha384,
        ),
        SignAlg::EcdsaP521Sha512 => (
            get_sign_method_by_oid(OID_ECDSA_SHA512),
            SignAlg::EcdsaP521Sha512,
        ),
    }
}

/// Maps an XML `<ds:SignatureMethod Algorithm="...">` URI to its signature OID for verification.
pub fn sign_alg_oid_from_xml_uri(uri: &str) -> Result<&'static str, AppError> {
    match uri {
        URI_SIGN_RSA_SHA1 | URI_SIGN_RSA_SHA1_STD => Ok(OID_RSA_SHA1),
        URI_SIGN_RSA_SHA256 => Ok(OID_RSA_SHA256),
        URI_SIGN_RSA_SHA384 => Ok(OID_RSA_SHA384),
        URI_SIGN_RSA_SHA512 => Ok(OID_RSA_SHA512),
        URI_SIGN_ECDSA_SHA256 => Ok(OID_ECDSA_SHA256),
        URI_SIGN_ECDSA_SHA384 => Ok(OID_ECDSA_SHA384),
        URI_SIGN_ECDSA_SHA512 => Ok(OID_ECDSA_SHA512),
        URI_SIGN_GOST2004
        | "urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102001-gostr3411" => {
            Ok(OID_GOST3411_95_WITH_GOST3410_2004)
        }
        URI_SIGN_GOST2015_256 => Ok(OID_GOST3410_2015_256),
        URI_SIGN_GOST2015_512 => Ok(OID_GOST3410_2015_512),
        other => Err(AppError::client(format!(
            "Unsupported XML SignatureMethod algorithm: {other}"
        ))),
    }
}

/// Maps an XML `<ds:DigestMethod Algorithm="...">` URI to `DigestAlg`.
pub fn digest_alg_from_xml_uri(uri: &str) -> Result<DigestAlg, AppError> {
    match uri {
        URI_DIGEST_SHA1_MORE | URI_DIGEST_SHA1_STD => Ok(DigestAlg::Sha1),
        URI_DIGEST_SHA224 => Ok(DigestAlg::Sha224),
        URI_DIGEST_SHA256 => Ok(DigestAlg::Sha256),
        URI_DIGEST_SHA384 => Ok(DigestAlg::Sha384),
        URI_DIGEST_SHA512 => Ok(DigestAlg::Sha512),
        "http://www.w3.org/2001/04/xmldsig-more#md5" => Ok(DigestAlg::Md5),
        URI_DIGEST_GOST95 | "urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr3411" => {
            Ok(DigestAlg::Gost95)
        }
        URI_DIGEST_GOST2015_256 => Ok(DigestAlg::Gost2015_256),
        URI_DIGEST_GOST2015_512 => Ok(DigestAlg::Gost2015_512),
        other => Err(AppError::client(format!(
            "Unsupported XML DigestMethod algorithm: {other}"
        ))),
    }
}

/// Exact port of `KalkanUtil.getDigestJcaNameByXmlUri(String xmlDigestUri)`.
pub fn get_digest_jca_name_by_xml_uri(xml_digest_uri: &str) -> &'static str {
    match xml_digest_uri {
        URI_DIGEST_GOST2015_512 => OID_GOST3411_2015_512,
        URI_DIGEST_GOST2015_256 => OID_GOST3411_2015_256,
        URI_DIGEST_SHA256 => "SHA-256",
        URI_DIGEST_SHA1_MORE | URI_DIGEST_SHA1_STD => "SHA-1",
        _ => "GOST34311",
    }
}

/// Exact port of `KalkanUtil.getXadesTspImprintDigest(String certSignAlgOid)`.
pub fn get_xades_tsp_imprint_digest(cert_sign_alg_oid: &str) -> &'static str {
    match cert_sign_alg_oid {
        OID_GOST3410_2015_512 => OID_GOST3411_2015_512,
        OID_GOST3410_2015_256 => OID_GOST3411_2015_256,
        OID_RSA_SHA256 => OID_SHA256,
        OID_RSA_SHA1 => OID_SHA1,
        _ => OID_GOST34311_95,
    }
}

/// Exact port of `KalkanUtil.getHashingAlgorithmByOID(String oid)` for `TspInfo.tspHashAlgorithm`.
pub fn get_hashing_algorithm_by_oid(oid: &str) -> Option<&'static str> {
    match oid {
        OID_MD5 => Some("MD5"),
        OID_SHA1 => Some("SHA1"),
        OID_SHA224 => Some("SHA224"),
        OID_SHA256 => Some("SHA256"),
        OID_SHA384 => Some("SHA384"),
        OID_SHA512 => Some("SHA512"),
        "1.3.36.3.2.2" => Some("RIPEMD128"),
        "1.3.36.3.2.1" => Some("RIPEMD160"),
        "1.3.36.3.2.3" => Some("RIPEMD256"),
        OID_GOST34311_GT => Some("GOST34311GT"),
        OID_GOST34311_95 => Some("GOST34311"),
        _ => None,
    }
}
