//! Kazakhstan PKI & Kalkan OIDs, XMLDSig URIs, and algorithm mapping utilities
//! matching `KalkanUtil.java`, `Util.java`, `TSPAlgorithms`, and `X509SignatureUtil`.

use crate::{DigestAlg, SignAlg};

/// Standard and Kazakhstan NCA RK (`1.2.398.*`) Object Identifiers.
pub mod oids {
    // Digests
    pub const MD5: &str = "1.2.840.113549.2.5";
    pub const SHA1: &str = "1.3.14.3.2.26";
    pub const SHA224: &str = "2.16.840.1.101.3.4.2.4";
    pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";
    pub const RIPEMD128: &str = "1.3.36.3.2.2";
    pub const RIPEMD160: &str = "1.3.36.3.2.1";
    pub const RIPEMD256: &str = "1.3.36.3.2.3";

    // KZ GOST Digests
    pub const GOST34311_95: &str = "1.2.398.3.10.1.3.1";
    pub const GOST34311_95_TEST_PARAM_SET: &str = "1.2.398.3.10.1.3.1.1.0";
    pub const GOST3411_2015_256: &str = "1.2.398.3.10.1.3.2";
    pub const GOST3411_2015_512: &str = "1.2.398.3.10.1.3.3";

    // CryptoPro / TC26 GOST Digests
    pub const CRYPTOPRO_GOSTR3411_94: &str = "1.2.643.2.2.9";
    pub const CRYPTOPRO_GOSTR3411_94_PARAM_SET: &str = "1.2.643.2.2.30.1";
    pub const GOSTR3411_GT: &str = "1.3.6.1.4.1.6801.1.2.1";
    pub const TC26_GOSTR3411_2012_256: &str = "1.2.643.7.1.1.2.2";
    pub const TC26_GOSTR3411_2012_512: &str = "1.2.643.7.1.1.2.3";

    // RSA Key & Signatures
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    pub const MD5_WITH_RSA: &str = "1.2.840.113549.1.1.4";
    pub const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
    pub const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
    pub const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
    pub const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
    pub const SHA224_WITH_RSA: &str = "1.2.840.113549.1.1.14";

    // ECDSA Key, Curves & Signatures
    pub const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    pub const ECDSA_WITH_SHA1: &str = "1.2.840.10045.4.1";
    pub const ECDSA_WITH_SHA224: &str = "1.2.840.10045.4.3.1";
    pub const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
    pub const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
    pub const ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";
    pub const SECP256R1: &str = "1.2.840.10045.3.1.7";
    pub const SECP384R1: &str = "1.3.132.0.34";
    pub const SECP521R1: &str = "1.3.132.0.35";

    // KZ GOST 34.310-2004
    pub const GOST34310_2004_KEY: &str = "1.2.398.3.10.1.1.1.1";
    pub const GOST34311_95_WITH_GOST34310_2004: &str = "1.2.398.3.10.1.1.1.2";
    pub const GOST34310_2004_PKIGOVKZ_A: &str = "1.2.398.3.10.1.1.1.1.1";

    // KZ GOST R 34.10-2015 (256 & 512)
    pub const GOST3410_2015_256_KEY: &str = "1.2.398.3.10.1.1.2.1";
    pub const GOST3410_2015_512_KEY: &str = "1.2.398.3.10.1.1.2.2";
    pub const GOST3410_2015_256_PARAM_SET_A: &str = "1.2.398.3.10.1.1.2.1.1";
    pub const GOST3410_2015_512_PARAM_SET_A: &str = "1.2.398.3.10.1.1.2.2.1";
    pub const GOST3411_2015_WITH_GOST3410_2015_256: &str = "1.2.398.3.10.1.1.2.3.1";
    pub const GOST3411_2015_WITH_GOST3410_2015_512: &str = "1.2.398.3.10.1.1.2.3.2";

    // CryptoPro / Gamma GOST 2001/2004
    pub const CRYPTOPRO_GOSTR3410_2001_KEY: &str = "1.2.643.2.2.19";
    pub const CRYPTOPRO_GOSTR3411_94_WITH_GOSTR3410_2001: &str = "1.2.643.2.2.3";
    pub const GAMMA_GOSTR34310_2004_KEY: &str = "1.3.6.1.4.1.6801.1.5.8";
    pub const GAMMA_GOSTR3411_94_WITH_GOSTR34310_2004: &str = "1.3.6.1.4.1.6801.1.2.2";
    pub const CRYPTOPRO_2001_A: &str = "1.2.643.2.2.35.1";
    pub const CRYPTOPRO_2001_B: &str = "1.2.643.2.2.35.2";
    pub const CRYPTOPRO_2001_C: &str = "1.2.643.2.2.35.3";
    pub const CRYPTOPRO_2001_XCH_A: &str = "1.2.643.2.2.36.0";
    pub const CRYPTOPRO_2001_XCH_B: &str = "1.2.643.2.2.36.1";

    // KZ TSA Policies
    pub const TSA_GOST_POLICY: &str = "1.2.398.3.3.2.6.1";
    pub const TSA_RSA_POLICY: &str = "1.2.398.3.3.2.6.2";
    pub const TSA_GOSTGT_POLICY: &str = "1.2.398.3.3.2.6.3";
    pub const TSA_GOST2015_POLICY: &str = "1.2.398.3.3.2.6.4";

    // Symmetric / PKCS#12 / PBES2 / CMS OIDs
    pub const GOST28147_CBC: &str = "1.2.643.2.2.21";
    pub const DES_CBC: &str = "1.3.14.3.2.7";
    pub const DES_EDE3_CBC: &str = "1.2.840.113549.3.7";
    pub const RC2_CBC: &str = "1.2.840.113549.3.2";
    pub const AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
    pub const AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
    pub const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";

    pub const PKCS7_DATA: &str = "1.2.840.113549.1.7.1";
    pub const PKCS7_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
    pub const PKCS12_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
    pub const PKCS12_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
    pub const PKCS12_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
    pub const PKCS12_SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
    pub const PKCS9_X509_CERTIFICATE: &str = "1.2.840.113549.1.9.22.1";
    pub const PKCS9_FRIENDLY_NAME: &str = "1.2.840.113549.1.9.20";
    pub const PKCS9_LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";
    pub const ID_AA_SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";

    pub const PBE_SHA1_RC4_128: &str = "1.2.840.113549.1.12.1.1";
    pub const PBE_SHA1_RC4_40: &str = "1.2.840.113549.1.12.1.2";
    pub const PBE_SHA1_3DES: &str = "1.2.840.113549.1.12.1.3";
    pub const PBE_SHA1_2DES: &str = "1.2.840.113549.1.12.1.4";
    pub const PBE_SHA1_RC2_128: &str = "1.2.840.113549.1.12.1.5";
    pub const PBE_SHA1_RC2_40: &str = "1.2.840.113549.1.12.1.6";

    pub const PBE_MD2_DES: &str = "1.2.840.113549.1.5.1";
    pub const PBE_MD5_DES: &str = "1.2.840.113549.1.5.3";
    pub const PBE_MD2_RC2: &str = "1.2.840.113549.1.5.4";
    pub const PBE_MD5_RC2: &str = "1.2.840.113549.1.5.6";
    pub const PBE_SHA1_DES: &str = "1.2.840.113549.1.5.10";
    pub const PBE_SHA1_RC2_64: &str = "1.2.840.113549.1.5.11";
    pub const ID_PBKDF2: &str = "1.2.840.113549.1.5.12";
    pub const ID_PBES2: &str = "1.2.840.113549.1.5.13";
    pub const ID_PBMAC1: &str = "1.2.840.113549.1.5.14";

    // BouncyCastle PKCS#12 AES PBE OIDs
    pub const BC_PBE_SHA1_AES128: &str = "1.3.6.1.4.1.22554.1.1.2.1.2";
    pub const BC_PBE_SHA1_AES192: &str = "1.3.6.1.4.1.22554.1.1.2.1.22";
    pub const BC_PBE_SHA1_AES256: &str = "1.3.6.1.4.1.22554.1.1.2.1.42";
    pub const BC_PBE_SHA256_AES128: &str = "1.3.6.1.4.1.22554.1.1.2.2.2";
    pub const BC_PBE_SHA256_AES192: &str = "1.3.6.1.4.1.22554.1.1.2.2.22";
    pub const BC_PBE_SHA256_AES256: &str = "1.3.6.1.4.1.22554.1.1.2.2.42";

    // HMAC PRF OIDs (PBKDF2 / PBMAC1)
    pub const HMAC_WITH_SHA1: &str = "1.2.840.113549.2.7";
    pub const HMAC_WITH_SHA224: &str = "1.2.840.113549.2.8";
    pub const HMAC_WITH_SHA256: &str = "1.2.840.113549.2.9";
    pub const HMAC_WITH_SHA384: &str = "1.2.840.113549.2.10";
    pub const HMAC_WITH_SHA512: &str = "1.2.840.113549.2.11";
    pub const HMAC_WITH_GOSTR3411_94: &str = "1.2.643.2.2.10";
    pub const HMAC_WITH_GOSTR3411_2012_256: &str = "1.2.643.7.1.1.4.1";
    pub const HMAC_WITH_GOSTR3411_2012_512: &str = "1.2.643.7.1.1.4.2";
}

/// XMLDSig & Kazakhstan XML Security algorithm URIs.
pub mod xml_uris {
    pub const RSA_SHA1: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha1";
    pub const RSA_SHA1_W3C: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    pub const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    pub const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

    pub const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    pub const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    pub const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

    pub const GOST2004_SIGN: &str = "http://www.w3.org/2001/04/xmldsig-more#gost34310-gost34311";
    pub const GOST2004_DIGEST: &str = "http://www.w3.org/2001/04/xmldsig-more#gost34311";

    pub const GOST2015_256_SIGN: &str =
        "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34102015-gostr34112015-256";
    pub const GOST2015_256_DIGEST: &str =
        "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34112015-256";

    pub const GOST2015_512_SIGN: &str =
        "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34102015-gostr34112015-512";
    pub const GOST2015_512_DIGEST: &str =
        "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34112015-512";

    pub const SHA1_MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#sha1";
    pub const SHA1_W3C: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
    pub const SHA224: &str = "http://www.w3.org/2001/04/xmldsig-more#sha224";
    pub const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
    pub const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    pub const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
}

impl DigestAlg {
    pub fn oid(self) -> &'static str {
        match self {
            Self::Md5 => oids::MD5,
            Self::Sha1 => oids::SHA1,
            Self::Sha224 => oids::SHA224,
            Self::Sha256 => oids::SHA256,
            Self::Sha384 => oids::SHA384,
            Self::Sha512 => oids::SHA512,
            Self::Gost95 => oids::GOST34311_95,
            Self::Gost2015_256 => oids::GOST3411_2015_256,
            Self::Gost2015_512 => oids::GOST3411_2015_512,
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 | Self::Gost95 | Self::Gost2015_256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Gost2015_512 => 64,
        }
    }

    pub fn block_len(self) -> usize {
        match self {
            Self::Gost95 => 32,
            Self::Md5
            | Self::Sha1
            | Self::Sha224
            | Self::Sha256
            | Self::Gost2015_256
            | Self::Gost2015_512 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }

    pub fn from_oid_or_name(oid_or_name: &str) -> Option<Self> {
        let s = oid_or_name.trim();
        match s {
            oids::MD5 | "MD5" | "md5" => Some(Self::Md5),
            oids::SHA1
            | "SHA-1"
            | "SHA1"
            | "sha-1"
            | "sha1"
            | xml_uris::SHA1_MORE
            | xml_uris::SHA1_W3C => Some(Self::Sha1),
            oids::SHA224 | "SHA-224" | "SHA224" | "sha-224" | "sha224" | xml_uris::SHA224 => {
                Some(Self::Sha224)
            }
            oids::SHA256 | "SHA-256" | "SHA256" | "sha-256" | "sha256" | xml_uris::SHA256 => {
                Some(Self::Sha256)
            }
            oids::SHA384 | "SHA-384" | "SHA384" | "sha-384" | "sha384" | xml_uris::SHA384 => {
                Some(Self::Sha384)
            }
            oids::SHA512 | "SHA-512" | "SHA512" | "sha-512" | "sha512" | xml_uris::SHA512 => {
                Some(Self::Sha512)
            }
            oids::GOST34311_95
            | oids::GOST34311_95_TEST_PARAM_SET
            | "GOST3411"
            | "GOST34311"
            | "GOST-3411"
            | "gost34311"
            | "GOST"
            | xml_uris::GOST2004_DIGEST => Some(Self::Gost95),
            oids::GOST3411_2015_256
            | oids::TC26_GOSTR3411_2012_256
            | "GOST3411-2015-256"
            | "GOST-3411-2015-256"
            | "STREEBOG-256"
            | "STREEBOG256"
            | xml_uris::GOST2015_256_DIGEST => Some(Self::Gost2015_256),
            oids::GOST3411_2015_512
            | oids::TC26_GOSTR3411_2012_512
            | "GOST3411-2015-512"
            | "GOST-3411-2015-512"
            | "STREEBOG-512"
            | "STREEBOG512"
            | xml_uris::GOST2015_512_DIGEST => Some(Self::Gost2015_512),
            _ => None,
        }
    }
}

impl SignAlg {
    pub fn oid(self) -> &'static str {
        match self {
            Self::RsaSha1 => oids::SHA1_WITH_RSA,
            Self::RsaSha256 => oids::SHA256_WITH_RSA,
            Self::RsaSha384 => oids::SHA384_WITH_RSA,
            Self::RsaSha512 => oids::SHA512_WITH_RSA,
            Self::EcdsaP256Sha256 => oids::ECDSA_WITH_SHA256,
            Self::EcdsaP384Sha384 => oids::ECDSA_WITH_SHA384,
            Self::EcdsaP521Sha512 => oids::ECDSA_WITH_SHA512,
            Self::Gost2004 => oids::GOST34311_95_WITH_GOST34310_2004,
            Self::Gost2015_256 => oids::GOST3411_2015_WITH_GOST3410_2015_256,
            Self::Gost2015_512 => oids::GOST3411_2015_WITH_GOST3410_2015_512,
        }
    }

    pub fn key_oid(self) -> &'static str {
        match self {
            Self::RsaSha1 | Self::RsaSha256 | Self::RsaSha384 | Self::RsaSha512 => {
                oids::RSA_ENCRYPTION
            }
            Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384 | Self::EcdsaP521Sha512 => {
                oids::ID_EC_PUBLIC_KEY
            }
            Self::Gost2004 => oids::GOST34310_2004_KEY,
            Self::Gost2015_256 => oids::GOST3410_2015_256_KEY,
            Self::Gost2015_512 => oids::GOST3410_2015_512_KEY,
        }
    }

    pub fn digest_alg(self) -> DigestAlg {
        match self {
            Self::RsaSha1 => DigestAlg::Sha1,
            Self::RsaSha256 | Self::EcdsaP256Sha256 => DigestAlg::Sha256,
            Self::RsaSha384 | Self::EcdsaP384Sha384 => DigestAlg::Sha384,
            Self::RsaSha512 | Self::EcdsaP521Sha512 => DigestAlg::Sha512,
            Self::Gost2004 => DigestAlg::Gost95,
            Self::Gost2015_256 => DigestAlg::Gost2015_256,
            Self::Gost2015_512 => DigestAlg::Gost2015_512,
        }
    }

    pub fn jca_name(self) -> &'static str {
        match self {
            Self::RsaSha1 => "SHA1WithRSAEncryption",
            Self::RsaSha256 => "SHA256WithRSAEncryption",
            Self::RsaSha384 => "SHA384WithRSAEncryption",
            Self::RsaSha512 => "SHA512WithRSAEncryption",
            Self::EcdsaP256Sha256 => "SHA256withECDSA",
            Self::EcdsaP384Sha384 => "SHA384withECDSA",
            Self::EcdsaP521Sha512 => "SHA512withECDSA",
            Self::Gost2004 => "ECGOST34310",
            Self::Gost2015_256 => "ECGOST3410-2015-256",
            Self::Gost2015_512 => "ECGOST3410-2015-512",
        }
    }

    pub fn xml_uris(self) -> (&'static str, &'static str) {
        match self {
            Self::RsaSha1 => (xml_uris::RSA_SHA1, xml_uris::SHA1_MORE),
            Self::RsaSha256 => (xml_uris::RSA_SHA256, xml_uris::SHA256),
            Self::RsaSha384 => (xml_uris::RSA_SHA384, xml_uris::SHA384),
            Self::RsaSha512 => (xml_uris::RSA_SHA512, xml_uris::SHA512),
            Self::EcdsaP256Sha256 => (xml_uris::ECDSA_SHA256, xml_uris::SHA256),
            Self::EcdsaP384Sha384 => (xml_uris::ECDSA_SHA384, xml_uris::SHA384),
            Self::EcdsaP521Sha512 => (xml_uris::ECDSA_SHA512, xml_uris::SHA512),
            Self::Gost2004 => (xml_uris::GOST2004_SIGN, xml_uris::GOST2004_DIGEST),
            Self::Gost2015_256 => (xml_uris::GOST2015_256_SIGN, xml_uris::GOST2015_256_DIGEST),
            Self::Gost2015_512 => (xml_uris::GOST2015_512_SIGN, xml_uris::GOST2015_512_DIGEST),
        }
    }

    pub fn from_oid_or_name(s: &str) -> Option<Self> {
        match s.trim() {
            oids::SHA1_WITH_RSA
            | "SHA1WithRSAEncryption"
            | "SHA1withRSA"
            | xml_uris::RSA_SHA1
            | xml_uris::RSA_SHA1_W3C => Some(Self::RsaSha1),
            oids::SHA256_WITH_RSA
            | "SHA256WithRSAEncryption"
            | "SHA256withRSA"
            | xml_uris::RSA_SHA256 => Some(Self::RsaSha256),
            oids::SHA384_WITH_RSA
            | "SHA384WithRSAEncryption"
            | "SHA384withRSA"
            | xml_uris::RSA_SHA384 => Some(Self::RsaSha384),
            oids::SHA512_WITH_RSA
            | "SHA512WithRSAEncryption"
            | "SHA512withRSA"
            | xml_uris::RSA_SHA512 => Some(Self::RsaSha512),
            oids::ECDSA_WITH_SHA256
            | "SHA256withECDSA"
            | "SHA256WITHECDSA"
            | xml_uris::ECDSA_SHA256 => Some(Self::EcdsaP256Sha256),
            oids::ECDSA_WITH_SHA384
            | "SHA384withECDSA"
            | "SHA384WITHECDSA"
            | xml_uris::ECDSA_SHA384 => Some(Self::EcdsaP384Sha384),
            oids::ECDSA_WITH_SHA512
            | "SHA512withECDSA"
            | "SHA512WITHECDSA"
            | xml_uris::ECDSA_SHA512 => Some(Self::EcdsaP521Sha512),
            oids::GOST34311_95_WITH_GOST34310_2004
            | oids::GOST34310_2004_KEY
            | oids::GAMMA_GOSTR3411_94_WITH_GOSTR34310_2004
            | oids::GAMMA_GOSTR34310_2004_KEY
            | oids::CRYPTOPRO_GOSTR3411_94_WITH_GOSTR3410_2001
            | oids::CRYPTOPRO_GOSTR3410_2001_KEY
            | "ECGOST34310"
            | "ECGOST3410"
            | "GOST34311withECGOST34310"
            | xml_uris::GOST2004_SIGN => Some(Self::Gost2004),
            oids::GOST3411_2015_WITH_GOST3410_2015_256
            | oids::GOST3410_2015_256_KEY
            | "ECGOST3410-2015-256"
            | xml_uris::GOST2015_256_SIGN => Some(Self::Gost2015_256),
            oids::GOST3411_2015_WITH_GOST3410_2015_512
            | oids::GOST3410_2015_512_KEY
            | "ECGOST3410-2015-512"
            | "ECGOST3410-2015"
            | xml_uris::GOST2015_512_SIGN => Some(Self::Gost2015_512),
            _ => None,
        }
    }
}

/// Matches `X509CertificateObject.getSigAlgName()` with KalkanProvider registered.
pub fn sig_alg_name_from_oid(oid: &str) -> String {
    match oid {
        oids::MD5_WITH_RSA => "MD5WithRSAEncryption".to_string(),
        oids::SHA1_WITH_RSA => "SHA1WithRSAEncryption".to_string(),
        oids::SHA224_WITH_RSA => "SHA224WithRSAEncryption".to_string(),
        oids::SHA256_WITH_RSA => "SHA256WithRSAEncryption".to_string(),
        oids::SHA384_WITH_RSA => "SHA384WithRSAEncryption".to_string(),
        oids::SHA512_WITH_RSA => "SHA512WithRSAEncryption".to_string(),
        oids::ECDSA_WITH_SHA1 => "SHA1withECDSA".to_string(),
        oids::ECDSA_WITH_SHA224 => "SHA224withECDSA".to_string(),
        oids::ECDSA_WITH_SHA256 => "SHA256withECDSA".to_string(),
        oids::ECDSA_WITH_SHA384 => "SHA384withECDSA".to_string(),
        oids::ECDSA_WITH_SHA512 => "SHA512withECDSA".to_string(),
        oids::GOST34311_95_WITH_GOST34310_2004
        | oids::GOST34310_2004_KEY
        | oids::GAMMA_GOSTR3411_94_WITH_GOSTR34310_2004
        | oids::GAMMA_GOSTR34310_2004_KEY => "ECGOST34310".to_string(),
        oids::CRYPTOPRO_GOSTR3411_94_WITH_GOSTR3410_2001 | oids::CRYPTOPRO_GOSTR3410_2001_KEY => {
            "ECGOST3410".to_string()
        }
        oids::GOST3411_2015_WITH_GOST3410_2015_256 | oids::GOST3410_2015_256_KEY => {
            "ECGOST3410-2015-256".to_string()
        }
        oids::GOST3411_2015_WITH_GOST3410_2015_512 | oids::GOST3410_2015_512_KEY => {
            "ECGOST3410-2015-512".to_string()
        }
        other => other.to_string(),
    }
}

/// Matches `KalkanUtil.getSignMethodByOID(String oid)` 1-to-1:
/// returns `(xml_sign_algorithm_uri, xml_digest_algorithm_uri)`.
pub fn get_sign_method_by_oid(oid: &str) -> (&'static str, &'static str) {
    match oid {
        oids::SHA1_WITH_RSA => (xml_uris::RSA_SHA1, xml_uris::SHA1_MORE),
        oids::SHA256_WITH_RSA => (xml_uris::RSA_SHA256, xml_uris::SHA256),
        oids::GOST3411_2015_WITH_GOST3410_2015_512 | oids::GOST3410_2015_512_KEY => {
            (xml_uris::GOST2015_512_SIGN, xml_uris::GOST2015_512_DIGEST)
        }
        oids::GOST3411_2015_WITH_GOST3410_2015_256 | oids::GOST3410_2015_256_KEY => {
            (xml_uris::GOST2015_256_SIGN, xml_uris::GOST2015_256_DIGEST)
        }
        _ => (xml_uris::GOST2004_SIGN, xml_uris::GOST2004_DIGEST),
    }
}

/// Matches `Util.getDigestAlgorithmOidBYSignAlgorithmOid(String signOid)` (used by CMS & PDF).
pub fn get_digest_algorithm_oid_by_sign_algorithm_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        oids::SHA1_WITH_RSA | oids::ECDSA_WITH_SHA1 => oids::SHA1,
        oids::SHA256_WITH_RSA | oids::ECDSA_WITH_SHA256 => oids::SHA256,
        oids::SHA384_WITH_RSA | oids::ECDSA_WITH_SHA384 => oids::SHA384,
        oids::SHA512_WITH_RSA | oids::ECDSA_WITH_SHA512 => oids::SHA512,
        oids::GOST3411_2015_WITH_GOST3410_2015_256 | oids::GOST3410_2015_256_KEY => {
            oids::GOST3411_2015_256
        }
        oids::GOST3411_2015_WITH_GOST3410_2015_512 | oids::GOST3410_2015_512_KEY => {
            oids::GOST3411_2015_512
        }
        _ => oids::GOST34311_95,
    }
}

/// Matches `KalkanUtil.getDigestAlgorithmOidBYSignAlgorithmOid(String signOid)` (legacy overload).
pub fn get_kalkan_util_digest_oid_by_sign_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        oids::SHA1_WITH_RSA => oids::SHA1,
        oids::SHA256_WITH_RSA => oids::SHA256,
        _ => oids::GOST34311_95,
    }
}

/// Matches `KalkanUtil.getTspHashAlgorithmByOid(String signOid)`.
pub fn get_tsp_hash_algorithm_by_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        oids::SHA1_WITH_RSA => oids::SHA1,
        oids::SHA256_WITH_RSA => oids::SHA256,
        _ => oids::GOST34311_95,
    }
}

/// Matches `KalkanUtil.getDigestJcaNameByXmlUri(String xmlDigestUri)`.
pub fn get_digest_jca_name_by_xml_uri(xml_digest_uri: &str) -> &'static str {
    match xml_digest_uri {
        xml_uris::GOST2015_512_DIGEST => oids::GOST3411_2015_512,
        xml_uris::GOST2015_256_DIGEST => oids::GOST3411_2015_256,
        xml_uris::SHA256 => "SHA-256",
        xml_uris::SHA1_MORE => "SHA-1",
        _ => "GOST34311",
    }
}

/// Matches `KalkanUtil.getXadesTspImprintDigest(String certSignAlgOid)`.
pub fn get_xades_tsp_imprint_digest(cert_sign_alg_oid: &str) -> &'static str {
    match cert_sign_alg_oid {
        oids::GOST3411_2015_WITH_GOST3410_2015_512 => oids::GOST3411_2015_512,
        oids::GOST3411_2015_WITH_GOST3410_2015_256 => oids::GOST3411_2015_256,
        oids::SHA256_WITH_RSA => oids::SHA256,
        oids::SHA1_WITH_RSA => oids::SHA1,
        _ => oids::GOST34311_95,
    }
}

/// Matches `KalkanUtil.getTspImprintDigestForPolicy(String tsaPolicyOid)`.
pub fn get_tsp_imprint_digest_for_policy(tsa_policy_oid: &str) -> &'static str {
    if tsa_policy_oid == oids::TSA_GOST2015_POLICY {
        oids::GOST3411_2015_512
    } else {
        oids::GOST34311_95
    }
}

/// Matches `KalkanUtil.getHashingAlgorithmByOID(String oid)` 1-to-1.
/// Note: in Java `KalkanUtil.getHashingAlgorithmByOID`, only `TSPAlgorithms` OIDs are in the map
/// (so Streebog OIDs return `None` -> serialized as omitted/null unless handled separately).
pub fn get_hashing_algorithm_by_oid(oid: &str) -> Option<&'static str> {
    match oid {
        oids::MD5 => Some("MD5"),
        oids::SHA1 => Some("SHA1"),
        oids::SHA224 => Some("SHA224"),
        oids::SHA256 => Some("SHA256"),
        oids::SHA384 => Some("SHA384"),
        oids::SHA512 => Some("SHA512"),
        oids::RIPEMD128 => Some("RIPEMD128"),
        oids::RIPEMD160 => Some("RIPEMD160"),
        oids::RIPEMD256 => Some("RIPEMD256"),
        oids::GOSTR3411_GT => Some("GOST34311GT"),
        oids::GOST34311_95 => Some("GOST34311"),
        _ => None,
    }
}

/// Matches `Util.bytesToHex(byte[] bytes)` (UPPERCASE hex).
pub fn bytes_to_hex_upper(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

/// Matches `Util.sha1(String data)` (UPPERCASE hex SHA-1 of UTF-8 string).
pub fn sha1_hex_upper(data: &str) -> String {
    use sha1::Digest as _;
    let hash = sha1::Sha1::digest(data.as_bytes());
    hex::encode_upper(hash)
}

/// Matches `Util.findAllUrls(String str)` (`Pattern.compile("https?://[^\\s]+", CASE_INSENSITIVE)`).
pub fn find_all_urls(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut urls = Vec::new();
    let mut i = 0;
    while i + 7 <= bytes.len() {
        let rem = &s[i..];
        let is_http = rem
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
        let is_https = rem
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        if is_http || is_https {
            let prefix_len = if is_https { 8 } else { 7 };
            let mut end = i + prefix_len;
            while end < s.len() {
                let ch = s[end..].chars().next().unwrap_or(' ');
                if ch.is_whitespace() {
                    break;
                }
                end += ch.len_utf8();
            }
            if end > i + prefix_len {
                urls.push(s[i..end].to_string());
                i = end;
                continue;
            }
        }
        let step = s[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    urls
}

/// Encodes an RFC 5035 `SigningCertificateV2` DER value (`SEQUENCE { certs SEQUENCE { ESSCertIDv2 { certHash } } }`)
/// using the default SHA-256 hash of `cert_der`, matching `KalkanUtil.signingCertificateV2Attribute`.
pub fn encode_signing_certificate_v2(cert_der: &[u8]) -> Vec<u8> {
    let sha256_hash = crate::digest::digest(DigestAlg::Sha256, cert_der).expect("SHA-256");
    let cert_hash_oct = crate::asn1::encode_octet_string(&sha256_hash);
    let ess_cert_id_v2 = crate::asn1::encode_sequence(&[&cert_hash_oct]);
    let certs_seq = crate::asn1::encode_sequence(&[&ess_cert_id_v2]);
    crate::asn1::encode_sequence(&[&certs_seq])
}

/// Checks whether the first `ESSCertIDv2` in a DER-encoded `SigningCertificateV2` value matches `cert_der`,
/// matching `KalkanUtil.signingCertificateV2HashMatches`.
pub fn signing_certificate_v2_hash_matches(signing_cert_v2_der: &[u8], cert_der: &[u8]) -> bool {
    let Ok(sc) = crate::asn1::parse_single(signing_cert_v2_der) else {
        return false;
    };
    let Ok(sc_items) = sc.children() else {
        return false;
    };
    let Some(certs_seq) = sc_items.first() else {
        return false;
    };
    let Ok(certs) = certs_seq.children() else {
        return false;
    };
    let Some(ess_id) = certs.first() else {
        return false;
    };
    let Ok(ess_items) = ess_id.children() else {
        return false;
    };
    if ess_items.is_empty() {
        return false;
    }
    let (hash_oid, cert_hash_elem) = if ess_items[0].tag == 0x30 {
        let Ok(alg_items) = ess_items[0].children() else {
            return false;
        };
        let Some(first_oid) = alg_items.first().and_then(|e| e.as_oid().ok()) else {
            return false;
        };
        let Some(ch) = ess_items.get(1) else {
            return false;
        };
        (first_oid, ch)
    } else {
        (oids::SHA256.to_string(), &ess_items[0])
    };
    let Ok(expected_hash) = cert_hash_elem.as_octet_bytes() else {
        return false;
    };
    let Ok(actual_hash) = crate::digest::digest_by_oid(&hash_oid, cert_der) else {
        return false;
    };
    expected_hash == actual_hash
}
