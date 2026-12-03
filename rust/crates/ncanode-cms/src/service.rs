//! CMS & CAdES B / T / LT / LTA operations matching `CmsService.java`, `CadesSignatureWrapper.java`,
//! and `AdesVerificationService.java` 1-to-1, plus reusable builders/verifiers for `ncanode-pdf`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
use ncanode_pki::{
    AdesSignatureReport, AdesValidationData, ParsedTspToken, RevocationOutcome, detect_ades_level,
};
use ncanode_types::{
    AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, CertificateInfo,
    CertificateRevocationStatus, SignerRequest, TsaPolicy, TspInfo,
};
use serde::{Deserialize, Serialize};

use crate::cms_types::{
    AlgorithmIdentifier, CmsAttribute, CmsSignedData, CmsSigner, EncapsulatedContentInfo,
    SignerIdentifier, signing_certificate_v2_hash_matches,
};
use crate::oids::{
    OID_SIGNATURE_TIME_STAMP_TOKEN, ades_tsp_imprint_digest_oid, cms_signature_alg_oid,
    digest_oid_by_sign_oid, resolve_verify_sign_alg_oid, tsp_hash_oid_by_sign_oid,
};
use crate::x509_support::{
    check_embedded_crl, check_embedded_ocsp, compute_digest_by_oid, parse_cert_der,
    parse_tsp_token_der, verify_signature_default,
};

/// Input parameters for `/cms/sign` and `/cms/sign/add` (matching `CmsCreateRequest`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsCreateParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cms: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default)]
    pub signers: Vec<SignerRequest>,
    #[serde(default)]
    pub with_tsp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
    #[serde(default)]
    pub detached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cades_level: Option<AdesLevel>,
}

/// Input parameters for `/cms/extend` (matching `CmsExtendRequest`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsExtendParams {
    pub cms: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    pub cades_level: AdesLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
}

/// Per-signer verification output matching `kz.ncanode.dto.cms.CmsSignerInfo` & `openapi.yml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsSignerInfo {
    pub certificates: Vec<CertificateInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsp: Option<TspInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ades_level: Option<AdesLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_signature_time: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<AdesValidationStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_indication: Option<AdesSubIndication>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Result of `/cms/verify` matching `CmsVerificationResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsVerifyResult {
    pub valid: bool,
    pub signers: Vec<CmsSignerInfo>,
}

/// Detailed per-signer verification result (reusable by `ncanode-pdf` for `/pdf/verify`).
#[derive(Debug, Clone)]
pub struct DetailedSignerVerification {
    pub info: CmsSignerInfo,
    pub signer_cert: Option<ParsedCert>,
    pub digest_algorithm_oid: String,
    pub signature_algorithm_oid: String,
    pub signing_time: Option<DateTime<Utc>>,
    pub report: AdesSignatureReport,
}

/// Three-state online revocation outcome for a single check source (OCSP or CRL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnlineRevocationState {
    Active,
    Revoked {
        revocation_time: Option<DateTime<Utc>>,
    },
    Unknown,
}

/// Chain & online revocation data returned by [`CmsPkiProvider::validate_signer_certificate`].
#[derive(Debug, Clone, Default)]
pub struct CertChainAndRevocation {
    /// Issuer certificate if found in CA cache or embedded chain.
    pub issuer_cert: Option<ParsedCert>,
    /// Revocation entries formatted for `CertificateInfo.revocations`.
    pub revocations: Vec<CertificateRevocationStatus>,
    /// Online OCSP outcomes (when `check_ocsp == true`).
    pub ocsp_states: Vec<OnlineRevocationState>,
    /// Online CRL outcome (when `check_crl == true`).
    pub crl_state: Option<OnlineRevocationState>,
}

/// Pluggable cryptographic provider for CMS signing, digesting, PKCS#12 loading, and signature verification.
pub trait CmsCryptoProvider: Send + Sync {
    fn load_signer(&self, req: &SignerRequest) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(&req.key, req.key_alias.as_deref(), &req.password)
    }

    fn parse_cert(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
        parse_cert_der(der)
    }

    fn digest(&self, digest_oid: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        compute_digest_by_oid(digest_oid, data)
    }

    fn sign(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
        match ncanode_kalkan::sign_data(key, data) {
            Ok(sig) => Ok(sig),
            Err(e) if !e.to_string().contains("pending implementation") => Err(e),
            Err(_) => sign_builtin_fallback(key, data),
        }
    }

    fn verify(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        verify_signature_default(spki_der, sign_alg_oid, data, signature)
    }
}

/// Default crypto provider backed by `ncanode-kalkan` (with built-in SHA/Streebog/RSA/ECDSA support).
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultCmsCrypto;

impl CmsCryptoProvider for DefaultCmsCrypto {}

fn sign_builtin_fallback(key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
    match key.sign_alg {
        SignAlg::RsaSha1 => sign_rsa_pkcs8::<sha1::Sha1>(&key.pkcs8_der, data),
        SignAlg::RsaSha256 => sign_rsa_pkcs8::<sha2::Sha256>(&key.pkcs8_der, data),
        SignAlg::RsaSha384 => sign_rsa_pkcs8::<sha2::Sha384>(&key.pkcs8_der, data),
        SignAlg::RsaSha512 => sign_rsa_pkcs8::<sha2::Sha512>(&key.pkcs8_der, data),
        SignAlg::EcdsaP256Sha256 => {
            use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
            use p256::pkcs8::DecodePrivateKey as _;
            let sk = if !key.pkcs8_der.is_empty() {
                SigningKey::from_pkcs8_der(&key.pkcs8_der)
                    .map_err(|e| AppError::server(format!("Invalid P-256 PKCS#8 key: {e}")))?
            } else {
                SigningKey::from_slice(&key.key_bytes)
                    .map_err(|e| AppError::server(format!("Invalid P-256 secret scalar: {e}")))?
            };
            let sig: Signature = sk.sign(data);
            Ok(sig.to_der().as_bytes().to_vec())
        }
        other => Err(AppError::server(format!(
            "Signing algorithm {other:?} requires Kalkan crypto provider"
        ))),
    }
}

fn sign_rsa_pkcs8<D>(pkcs8_der: &[u8], data: &[u8]) -> Result<Vec<u8>, AppError>
where
    D: sha2::Digest + der::oid::AssociatedOid,
{
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::DecodePrivateKey as _;
    use rsa::signature::{SignatureEncoding as _, Signer as _};

    let priv_key = rsa::RsaPrivateKey::from_pkcs8_der(pkcs8_der)
        .map_err(|e| AppError::server(format!("Invalid RSA PKCS#8 private key: {e}")))?;
    let signing_key = SigningKey::<D>::new(priv_key);
    Ok(signing_key.sign(data).to_vec())
}

/// Pluggable PKI / TSA / OCSP / CRL provider for CMS & CAdES operations.
pub trait CmsPkiProvider: Send + Sync {
    /// Requests a DER RFC 3161 `TimeStampToken` over `data` using `hash_alg_oid` and `tsa_policy_oid`.
    fn create_timestamp(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError>;

    /// Verifies a DER `TimeStampToken` (both TSA signature at `genTime` and message imprint over `timestamped_data`).
    fn verify_timestamp(
        &self,
        token_der: &[u8],
        timestamped_data: &[u8],
        crypto: &dyn CmsCryptoProvider,
    ) -> Option<ParsedTspToken> {
        verify_tsp_token_with_crypto(token_der, timestamped_data, crypto)
    }

    /// Collects CAdES-LT validation material (chain certificates, CRLs, OCSP responses) for `signer_cert` + `extra_certs`.
    fn collect_ades_validation_data(
        &self,
        signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError>;

    /// Resolves issuer chain and online OCSP/CRL revocation status for `signer_cert`.
    fn validate_signer_certificate(
        &self,
        signer_cert: &ParsedCert,
        embedded_certs: &[ParsedCert],
        check_ocsp: bool,
        check_crl: bool,
    ) -> CertChainAndRevocation {
        let issuer_cert = find_issuer_in_certs(signer_cert, embedded_certs);
        let _ = (check_ocsp, check_crl);
        CertChainAndRevocation {
            issuer_cert,
            revocations: Vec::new(),
            ocsp_states: Vec::new(),
            crl_state: None,
        }
    }
}

/// Minimal offline PKI provider that resolves chains from embedded certificates only and rejects online TSP/LT calls.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfflineCmsPki;

impl CmsPkiProvider for OfflineCmsPki {
    fn create_timestamp(
        &self,
        _data: &[u8],
        _hash_alg_oid: &str,
        _tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        Err(AppError::server("TSP service is not configured"))
    }

    fn collect_ades_validation_data(
        &self,
        _signer_cert: &ParsedCert,
        _extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        Err(AppError::client(
            "No revocation data (OCSP/CRL) available in offline mode",
        ))
    }
}

/// Finds an issuer certificate for `cert` inside `candidates` by subject/issuer DN (and AKI/SKI when both are present).
pub fn find_issuer_in_certs(cert: &ParsedCert, candidates: &[ParsedCert]) -> Option<ParsedCert> {
    candidates
        .iter()
        .find(|cand| {
            if cand.subject_dn_der != cert.issuer_dn_der {
                return false;
            }
            if cand.der == cert.der && cert.subject_dn_der != cert.issuer_dn_der {
                return false;
            }
            if let (Some(aki), Some(ski)) = (&cert.authority_key_id, &cand.subject_key_id) {
                return aki == ski;
            }
            true
        })
        .cloned()
}

/// Verifies a DER RFC 3161 `TimeStampToken` against `timestamped_data` (matching `TspService.verify` + `TimeStampToken.validate`).
pub fn verify_tsp_token_with_crypto(
    token_der: &[u8],
    timestamped_data: &[u8],
    crypto: &dyn CmsCryptoProvider,
) -> Option<ParsedTspToken> {
    let parsed = parse_tsp_token_der(token_der).ok()?;
    let expected_imprint = crypto
        .digest(&parsed.imprint_alg_oid, timestamped_data)
        .ok()?;
    if expected_imprint != parsed.imprint_digest {
        return None;
    }

    let tst_cms = CmsSignedData::from_der(token_der).ok()?;
    let ts_signer = tst_cms.signer_infos.first()?;
    let tsa_cert = parsed
        .tsa_certs
        .iter()
        .find(|c| ts_signer.sid.matches_cert(c))?;

    // TSA certificate must be within its validity period at `tstInfo.genTime` (matching Kalkan `TimeStampToken.validate`)
    if parsed.info.gen_time < tsa_cert.not_before || parsed.info.gen_time > tsa_cert.not_after {
        return None;
    }

    let tst_content = tst_cms.encap_content_info.e_content.as_deref()?;
    let sig_ok =
        verify_cms_signer_crypto(&tst_cms, ts_signer, tsa_cert, tst_content, crypto).ok()?;
    if !sig_ok {
        return None;
    }

    Some(parsed)
}

/// Verifies a single `CmsSigner`'s cryptographic signature, `contentType` attribute, and `messageDigest` attribute
/// over `content_bytes` (matching Kalkan `SignerInformation.doVerify`).
pub fn verify_cms_signer_crypto(
    cms: &CmsSignedData,
    signer: &CmsSigner,
    signer_cert: &ParsedCert,
    content_bytes: &[u8],
    crypto: &dyn CmsCryptoProvider,
) -> Result<bool, AppError> {
    let resolved_sig_oid = resolve_verify_sign_alg_oid(
        &signer.digest_algorithm.oid,
        &signer.signature_algorithm.oid,
    );

    if signer.signed_attrs.is_some() {
        let Some(ct_oid) = signer.content_type_attr()? else {
            return Ok(false);
        };
        if ct_oid != cms.encap_content_info.e_content_type {
            return Ok(false);
        }

        let Some(attr_digest) = signer.message_digest_attr()? else {
            return Ok(false);
        };
        let actual_digest = crypto.digest(&signer.digest_algorithm.oid, content_bytes)?;
        if attr_digest != actual_digest {
            return Ok(false);
        }

        let Some(encoded_set) = signer.encoded_signed_attrs_set()? else {
            return Ok(false);
        };
        crypto.verify(
            &signer_cert.spki_der,
            &resolved_sig_oid,
            &encoded_set,
            &signer.signature,
        )
    } else {
        crypto.verify(
            &signer_cert.spki_der,
            &resolved_sig_oid,
            content_bytes,
            &signer.signature,
        )
    }
}

/// Extracts `(signer_cert, tsa_certs)` for each signer in `cms` — reusable by `ncanode-pdf` for `/pdf/extend` (`/DSS`).
pub fn extract_signers_and_tsa_certs(
    cms: &CmsSignedData,
    crypto: &dyn CmsCryptoProvider,
) -> Result<Vec<(ParsedCert, Vec<ParsedCert>)>, AppError> {
    let mut embedded_certs = Vec::new();
    for der in cms.x509_certificates_der() {
        embedded_certs.push(crypto.parse_cert(der)?);
    }

    let mut out = Vec::new();
    for signer in &cms.signer_infos {
        let Some(signer_cert) = embedded_certs
            .iter()
            .find(|c| signer.sid.matches_cert(c))
            .cloned()
        else {
            continue;
        };
        let tsa_certs = signer
            .signature_timestamp_der()
            .and_then(|der| parse_tsp_token_der(der).ok())
            .map(|t| t.tsa_certs)
            .unwrap_or_default();
        out.push((signer_cert, tsa_certs));
    }
    Ok(out)
}

/// Extracts encapsulated content bytes from a Base64-encoded CMS `SignedData` (`/cms/extract`).
///
/// Matches `CmsService.extract`:
/// - Invalid Base64 or malformed CMS DER -> `AppError::Server` (`ServerException`)
/// - Detached CMS (no `eContent`) -> `AppError::Client("CMS doesn't have signed content")` (`ClientException`)
pub fn extract_cms_data(cms_base64: &str) -> Result<Vec<u8>, AppError> {
    let der = BASE64
        .decode(cms_base64.trim())
        .map_err(|e| AppError::server(format!("Invalid CMS Base64: {e}")))?;
    let cms = CmsSignedData::from_der(&der)
        .map_err(|e| AppError::server(format!("Invalid CMS SignedData: {e}")))?;
    cms.encap_content_info
        .e_content
        .ok_or_else(|| AppError::client("CMS doesn't have signed content"))
}

/// Extracts Base64-encoded encapsulated content string for `/cms/extract` (`CmsDataResponse.data`).
pub fn cms_extract(cms_base64: &str) -> Result<String, AppError> {
    let bytes = extract_cms_data(cms_base64)?;
    Ok(BASE64.encode(bytes))
}

/// Options for low-level CMS / CAdES / PAdES signature construction over raw bytes.
#[derive(Debug, Clone)]
pub struct CmsSignBytesOptions {
    pub detached: bool,
    /// Adds `id-aa-signingCertificateV2` (mandatory for CAdES-B and PAdES-B).
    pub include_signing_cert_v2: bool,
    /// Optional `signingTime` signed attribute (`Some(t)` in CMS/CAdES; may be `None` or `Some(t)` in PDF).
    pub signing_time: Option<DateTime<Utc>>,
    /// Adds `id-aa-signatureTimeStampToken` to every signer when `cades_level` is `None`.
    pub with_tsp: bool,
    pub tsa_policy: TsaPolicy,
    /// Optional full CAdES profile (`B`, `T`, `LT`, `LTA`).
    pub cades_level: Option<AdesLevel>,
}

impl Default for CmsSignBytesOptions {
    fn default() -> Self {
        Self {
            detached: false,
            include_signing_cert_v2: false,
            signing_time: None,
            with_tsp: false,
            tsa_policy: TsaPolicy::TSA_GOST2015_POLICY,
            cades_level: None,
        }
    }
}

/// Signs raw `data` bytes with already-loaded `Pkcs12KeyEntry` signers, returning raw DER `ContentInfo` bytes.
/// Directly reusable by `ncanode-pdf` for PDF `ByteRange` CMS/PAdES signing!
pub fn sign_cms_bytes(
    data: &[u8],
    signers: &[Pkcs12KeyEntry],
    options: &CmsSignBytesOptions,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<Vec<u8>, AppError> {
    if signers.is_empty() {
        return Err(AppError::client("At least one signer is required"));
    }

    let cades = options.cades_level.is_some() || options.include_signing_cert_v2;
    let encap = EncapsulatedContentInfo::new_data(if options.detached {
        None
    } else {
        Some(data.to_vec())
    })?;

    let mut cms = CmsSignedData {
        version: 1,
        digest_algorithms: Vec::new(),
        encap_content_info: encap,
        certificates: Vec::new(),
        crls: Vec::new(),
        signer_infos: Vec::new(),
    };

    let mut signer_certs = Vec::with_capacity(signers.len());
    for entry in signers {
        let si = build_cms_signer_for_entry(
            entry,
            data,
            &cms.encap_content_info.e_content_type,
            options.signing_time,
            cades,
            crypto,
        )?;
        cms.signer_infos.push(si);
        cms.add_certificate_distinct(entry.certificate.der.clone());
        signer_certs.push(entry.certificate.clone());
    }
    cms.sync_digest_algorithms();
    cms.recalculate_version();

    let policy_oid = options.tsa_policy.oid();
    if let Some(level) = options.cades_level {
        apply_cades_level(&mut cms, &signer_certs, level, policy_oid, crypto, pki)?;
    } else if options.with_tsp {
        for (i, cert) in signer_certs.iter().enumerate() {
            add_tsp_to_signer(&mut cms.signer_infos[i], cert, policy_oid, pki)?;
        }
    }

    cms.to_der()
}

fn build_cms_signer_for_entry(
    entry: &Pkcs12KeyEntry,
    data: &[u8],
    content_type_oid: &str,
    signing_time: Option<DateTime<Utc>>,
    include_signing_cert_v2: bool,
    crypto: &dyn CmsCryptoProvider,
) -> Result<CmsSigner, AppError> {
    let cert = &entry.certificate;
    let digest_oid = digest_oid_by_sign_oid(&cert.sign_alg_oid);
    let sig_alg_oid = cms_signature_alg_oid(&cert.sign_alg_oid, digest_oid);
    let msg_digest = crypto.digest(digest_oid, data)?;

    let built = CmsSigner::build_signed_attributes(
        content_type_oid,
        &msg_digest,
        signing_time,
        if include_signing_cert_v2 {
            Some(cert.der.as_slice())
        } else {
            None
        },
    )?;

    let signature = crypto.sign(&entry.private_key, &built.set_0x31_der)?;
    Ok(CmsSigner::new(
        SignerIdentifier::from_cert(cert),
        AlgorithmIdentifier::with_null(digest_oid),
        Some((built.attrs, built.raw_inner)),
        AlgorithmIdentifier::for_signature(sig_alg_oid),
        signature,
        None,
    ))
}

fn load_signer_entries(
    requests: &[SignerRequest],
    crypto: &dyn CmsCryptoProvider,
) -> Result<Vec<Pkcs12KeyEntry>, AppError> {
    if requests.is_empty() {
        return Err(AppError::client("Signers list must not be empty"));
    }
    let mut entries = Vec::with_capacity(requests.len());
    for (idx, req) in requests.iter().enumerate() {
        match crypto.load_signer(req) {
            Ok(entry) => entries.push(entry),
            Err(AppError::Key { message, .. }) => {
                // Match `KalkanWrapper.tryReadKey`: wraps KeyException in ServerException("signers[i]: ...")
                return Err(AppError::server(format!("signers[{idx}]: {message}")));
            }
            Err(other) => return Err(other),
        }
    }
    Ok(entries)
}

fn add_tsp_to_signer(
    signer: &mut CmsSigner,
    signer_cert: &ParsedCert,
    tsa_policy_oid: &str,
    pki: &dyn CmsPkiProvider,
) -> Result<(), AppError> {
    let hash_oid = tsp_hash_oid_by_sign_oid(&signer_cert.sign_alg_oid);
    let token_der = pki.create_timestamp(&signer.signature, hash_oid, tsa_policy_oid)?;
    let ts_attr = CmsAttribute::new_single(OID_SIGNATURE_TIME_STAMP_TOKEN, token_der)?;
    signer.append_unsigned_attr(ts_attr);
    Ok(())
}

/// `/cms/sign` (`CmsService.create`): creates a Base64 CMS or CAdES (`B`/`T`/`LT`/`LTA`) signature.
/// Accepts explicit `signing_time: DateTime<Utc>` so callers/tests never depend on wall-clock `Utc::now()`.
pub fn cms_sign(
    params: &CmsCreateParams,
    signing_time: DateTime<Utc>,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<String, AppError> {
    let data_b64 = params
        .data
        .as_deref()
        .ok_or_else(|| AppError::client("Data must not be empty"))?;
    let data = BASE64
        .decode(data_b64.trim())
        .map_err(|e| AppError::server(format!("Invalid Base64 data: {e}")))?;

    let entries = load_signer_entries(&params.signers, crypto)?;
    let opts = CmsSignBytesOptions {
        detached: params.detached,
        include_signing_cert_v2: params.cades_level.is_some(),
        signing_time: Some(signing_time),
        with_tsp: params.with_tsp,
        tsa_policy: params.tsa_policy.unwrap_or_default(),
        cades_level: params.cades_level,
    };
    let der = sign_cms_bytes(&data, &entries, &opts, crypto, pki)?;
    Ok(BASE64.encode(der))
}

/// `/cms/sign/add` (`CmsService.addSigners`): co-signs an existing CMS `SignedData`.
/// Rejects non-null `cades_level` with `AppError::Client` pointing to `/cms/extend`, matching `CmsService.java`!
pub fn cms_add_signers(
    params: &CmsCreateParams,
    signing_time: DateTime<Utc>,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<String, AppError> {
    let cms_b64 = params
        .cms
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::client("CMS argument not specified"))?;

    if params.cades_level.is_some() {
        return Err(AppError::client(
            "Co-signing with a CAdES profile is not supported: use /cms/sign for a fresh signature or /cms/extend to raise an existing one to LT/LTA",
        ));
    }

    let decoded_cms = BASE64
        .decode(cms_b64.trim())
        .map_err(|e| AppError::server(format!("Invalid Base64 CMS: {e}")))?;
    let mut cms = CmsSignedData::from_der(&decoded_cms)
        .map_err(|e| AppError::server(format!("Invalid CMS SignedData: {e}")))?;

    let data_bytes = if let Some(attached) = cms.encap_content_info.e_content.clone() {
        attached
    } else {
        let data_b64 = params
            .data
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::client("Data must be specifieed for detached CMS"))?;
        BASE64
            .decode(data_b64.trim())
            .map_err(|e| AppError::server(format!("Invalid Base64 data: {e}")))?
    };

    let previous_sids: Vec<SignerIdentifier> =
        cms.signer_infos.iter().map(|s| s.sid.clone()).collect();

    let entries = load_signer_entries(&params.signers, crypto)?;
    let policy_oid = params.tsa_policy.unwrap_or_default().oid();

    for entry in &entries {
        let mut new_signer = build_cms_signer_for_entry(
            entry,
            &data_bytes,
            &cms.encap_content_info.e_content_type,
            Some(signing_time),
            false,
            crypto,
        )?;
        // Only add TSP to newly added signers whose SID was not already in the previous CMS
        if params.with_tsp && !previous_sids.contains(&new_signer.sid) {
            add_tsp_to_signer(&mut new_signer, &entry.certificate, policy_oid, pki)?;
        }
        cms.signer_infos.push(new_signer);
        cms.add_certificate_distinct(entry.certificate.der.clone());
    }

    cms.encap_content_info.e_content = if params.detached {
        None
    } else {
        Some(data_bytes)
    };
    cms.sync_digest_algorithms();
    cms.recalculate_version();

    Ok(BASE64.encode(cms.to_der()?))
}

/// `/cms/extend` (`CmsService.extend`): idempotently raises an existing CMS signature to `B`/`T`/`LT`/`LTA`
/// without duplicating already-embedded timestamps or revocation values.
pub fn cms_extend(
    params: &CmsExtendParams,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<String, AppError> {
    if params.cms.trim().is_empty() {
        return Err(AppError::client("CMS argument not specified"));
    }
    let decoded_cms = BASE64
        .decode(params.cms.trim())
        .map_err(|e| AppError::server(format!("Invalid Base64 CMS: {e}")))?;
    let mut cms = CmsSignedData::from_der(&decoded_cms)
        .map_err(|e| AppError::server(format!("Invalid CMS SignedData: {e}")))?;

    if cms.encap_content_info.is_detached() {
        let data_b64 = params
            .data
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::client("Data must be specified for a detached CMS"))?;
        let _decoded_data = BASE64
            .decode(data_b64.trim())
            .map_err(|e| AppError::server(format!("Invalid Base64 data: {e}")))?;
    }

    let mut embedded_certs = Vec::new();
    for der in cms.x509_certificates_der() {
        embedded_certs.push(crypto.parse_cert(der)?);
    }

    let mut signer_certs = Vec::with_capacity(cms.signer_infos.len());
    for signer in &cms.signer_infos {
        let Some(cert) = embedded_certs
            .iter()
            .find(|c| signer.sid.matches_cert(c))
            .cloned()
        else {
            return Err(AppError::client(
                "Cannot extend: not every signer certificate is embedded in the CMS",
            ));
        };
        signer_certs.push(cert);
    }

    let policy_oid = params.tsa_policy.unwrap_or_default().oid();
    apply_cades_level(
        &mut cms,
        &signer_certs,
        params.cades_level,
        policy_oid,
        crypto,
        pki,
    )?;

    Ok(BASE64.encode(cms.to_der()?))
}

/// Raises `cms` in-place to `level` (`B` -> `T` -> `LT` -> `LTA`), idempotently skipping
/// already-present signature timestamps, LT revocation data, and archive timestamps.
pub fn apply_cades_level(
    cms: &mut CmsSignedData,
    signer_certs: &[ParsedCert],
    level: AdesLevel,
    tsa_policy_oid: &str,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<(), AppError> {
    if level == AdesLevel::B {
        return Ok(());
    }

    // T: add id-aa-signatureTimeStampToken to each signer that doesn't already have one
    for (idx, signer) in cms.signer_infos.iter_mut().enumerate() {
        if !signer.has_signature_timestamp() {
            add_tsp_to_signer(signer, &signer_certs[idx], tsa_policy_oid, pki)?;
        }
    }

    if level == AdesLevel::T {
        return Ok(());
    }

    // LT: collect and embed chains + CRLs/OCSPs (skip if revocation info is already embedded)
    let mut lt_updated = false;
    if cms.revocation_info_count() == 0 {
        let mut all_cert_ders: Vec<Vec<u8>> = Vec::new();
        let mut all_crls: Vec<Vec<u8>> = Vec::new();
        let mut all_ocsps: Vec<Vec<u8>> = Vec::new();

        for cert in signer_certs {
            push_distinct(&mut all_cert_ders, cert.der.clone());
        }

        for (idx, cert) in signer_certs.iter().enumerate() {
            let tsa_certs = cms.signer_infos[idx]
                .signature_timestamp_der()
                .and_then(|der| parse_tsp_token_der(der).ok())
                .map(|t| t.tsa_certs)
                .unwrap_or_default();

            let val_data = pki.collect_ades_validation_data(cert, &tsa_certs)?;
            for c in val_data.certificates {
                push_distinct(&mut all_cert_ders, c.der);
            }
            for crl in val_data.crls_der {
                push_distinct(&mut all_crls, crl);
            }
            for ocsp in val_data.ocsps_der {
                push_distinct(&mut all_ocsps, ocsp);
            }
        }

        cms.embed_validation_data(&all_cert_ders, &all_crls, &all_ocsps)?;
        lt_updated = true;
    }

    if level == AdesLevel::LT {
        return Ok(());
    }

    // LTA: add id-aa-ets-archiveTimestampV3 (idempotent if already LTA and LT wasn't newly added)
    let all_already_archived = !cms.signer_infos.is_empty()
        && cms
            .signer_infos
            .iter()
            .all(CmsSigner::has_archive_timestamp_v3);
    if all_already_archived && !lt_updated {
        return Ok(());
    }

    let archive_digest_oid = ades_tsp_imprint_digest_oid(&signer_certs[0].sign_alg_oid);
    cms.add_archive_timestamps(
        archive_digest_oid,
        |oid, bytes| crypto.digest(oid, bytes),
        |imprint_input, digest_oid| pki.create_timestamp(imprint_input, digest_oid, tsa_policy_oid),
    )
}

fn push_distinct(list: &mut Vec<Vec<u8>>, item: Vec<u8>) {
    if !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

/// External AdES context for verifying detached CMS signatures inside containers like PAdES (`/DSS` + `/DocTimeStamp`).
#[derive(Debug, Clone, Default)]
pub struct ExternalAdesContext<'a> {
    pub extra_crls_der: &'a [Vec<u8>],
    pub extra_ocsps_der: &'a [Vec<u8>],
    pub has_external_lt: bool,
    pub has_external_lta: bool,
}

/// Verifies a parsed `CmsSignedData` against `content_bytes` at explicit `validation_time`,
/// returning detailed per-signer results (used by both `/cms/verify` and `ncanode-pdf` `/pdf/verify`).
#[allow(clippy::too_many_arguments)]
pub fn verify_cms_detailed(
    cms: &CmsSignedData,
    content_bytes: &[u8],
    validation_time: DateTime<Utc>,
    check_ocsp: bool,
    check_crl: bool,
    external_ctx: &ExternalAdesContext<'_>,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<Vec<DetailedSignerVerification>, AppError> {
    let mut embedded_certs = Vec::new();
    for der in cms.x509_certificates_der() {
        if let Ok(parsed) = crypto.parse_cert(der) {
            embedded_certs.push(parsed);
        }
    }

    let mut embedded_crls = cms.embedded_crls_der();
    embedded_crls.extend_from_slice(external_ctx.extra_crls_der);

    let mut embedded_ocsps = cms.embedded_ocsps_der();
    embedded_ocsps.extend_from_slice(external_ctx.extra_ocsps_der);

    let has_validation_data = cms.revocation_info_count() > 0 || external_ctx.has_external_lt;

    let mut results = Vec::with_capacity(cms.signer_infos.len());

    for signer in &cms.signer_infos {
        let raw_sig_ts_der = signer.signature_timestamp_der();
        let verified_sig_ts =
            raw_sig_ts_der.and_then(|der| pki.verify_timestamp(der, &signer.signature, crypto));

        let has_archive_ts = signer.has_archive_timestamp_v3() || external_ctx.has_external_lta;
        let best_signature_time = verified_sig_ts
            .as_ref()
            .map(|t| t.info.gen_time)
            .unwrap_or(validation_time);

        let ades_level = detect_ades_level(
            verified_sig_ts.is_some(),
            has_validation_data,
            has_archive_ts,
        );

        let signer_cert = embedded_certs
            .iter()
            .find(|c| signer.sid.matches_cert(c))
            .cloned();

        let mut crypto_ok = false;
        let mut ess_hash_ok = true;
        let mut certificates_vec = Vec::new();
        let mut issuer_valid_at_best_time = false;
        let mut revocation = RevocationOutcome::Missing;

        if let Some(ref cert) = signer_cert {
            crypto_ok = verify_cms_signer_crypto(cms, signer, cert, content_bytes, crypto)?;
            ess_hash_ok = signing_certificate_v2_hash_matches(signer, &cert.der, |oid, bytes| {
                crypto.digest(oid, bytes)
            });

            let mut chain_rev =
                pki.validate_signer_certificate(cert, &embedded_certs, check_ocsp, check_crl);
            if chain_rev.issuer_cert.is_none() {
                chain_rev.issuer_cert = find_issuer_in_certs(cert, &embedded_certs);
            }

            issuer_valid_at_best_time = chain_rev
                .issuer_cert
                .as_ref()
                .is_some_and(|iss| iss.is_date_valid(best_signature_time));

            let ocsp_all_active = !check_ocsp
                || (!chain_rev.ocsp_states.is_empty()
                    && chain_rev
                        .ocsp_states
                        .iter()
                        .all(|s| *s == OnlineRevocationState::Active));
            let crl_is_active =
                !check_crl || chain_rev.crl_state == Some(OnlineRevocationState::Active);
            let cert_valid_bool = cert.is_date_valid(best_signature_time)
                && issuer_valid_at_best_time
                && ocsp_all_active
                && crl_is_active;

            certificates_vec
                .push(cert.to_certificate_info(cert_valid_bool, chain_rev.revocations.clone()));

            revocation = evaluate_revocation(
                cert,
                best_signature_time,
                &embedded_crls,
                &embedded_ocsps,
                &chain_rev,
                check_ocsp,
                check_crl,
            );
        }

        let report = grade_ades_signature(
            signer_cert.is_some(),
            crypto_ok,
            ess_hash_ok,
            raw_sig_ts_der.is_some(),
            verified_sig_ts.is_some(),
            signer_cert.as_ref(),
            issuer_valid_at_best_time,
            best_signature_time,
            revocation,
        );

        let info = CmsSignerInfo {
            certificates: certificates_vec,
            tsp: verified_sig_ts.map(|t| t.info),
            ades_level: Some(ades_level),
            best_signature_time: Some(best_signature_time),
            status: Some(report.status),
            sub_indication: report.sub_indication,
            message: Some(report.message.clone()),
        };

        results.push(DetailedSignerVerification {
            info,
            signer_cert,
            digest_algorithm_oid: signer.digest_algorithm.oid.clone(),
            signature_algorithm_oid: signer.signature_algorithm.oid.clone(),
            signing_time: signer.signing_time().ok().flatten(),
            report,
        });
    }

    Ok(results)
}

/// `/cms/verify` (`CmsService.verify`): verifies a Base64-encoded CMS signature (and optional Base64 detached data)
/// at explicit `validation_time`.
///
/// Matches `ServerOp.callClient`: malformed Base64 / malformed CMS / missing detached data returns `AppError::Client`.
pub fn cms_verify(
    signed_cms_base64: &str,
    detached_data_base64: Option<&str>,
    check_ocsp: bool,
    check_crl: bool,
    validation_time: DateTime<Utc>,
    crypto: &dyn CmsCryptoProvider,
    pki: &dyn CmsPkiProvider,
) -> Result<CmsVerifyResult, AppError> {
    let cms_der = BASE64
        .decode(signed_cms_base64.trim())
        .map_err(|e| AppError::client(format!("Invalid CMS Base64: {e}")))?;
    let cms = CmsSignedData::from_der(&cms_der)
        .map_err(|e| AppError::client(format!("Invalid CMS SignedData: {e}")))?;

    let content_bytes = if let Some(ref attached) = cms.encap_content_info.e_content {
        attached.clone()
    } else if let Some(data_b64) = detached_data_base64 {
        BASE64
            .decode(data_b64.trim())
            .map_err(|e| AppError::client(format!("Invalid detached data Base64: {e}")))?
    } else {
        return Err(AppError::client(
            "Detached CMS verification requires external data",
        ));
    };

    let detailed = verify_cms_detailed(
        &cms,
        &content_bytes,
        validation_time,
        check_ocsp,
        check_crl,
        &ExternalAdesContext::default(),
        crypto,
        pki,
    )
    .map_err(|e| match e {
        AppError::Client { .. } => e,
        other => AppError::client(other.to_string()),
    })?;

    let valid = detailed.iter().all(|d| d.report.is_valid());
    let signers = detailed.into_iter().map(|d| d.info).collect();

    Ok(CmsVerifyResult { valid, signers })
}

/// Evaluates revocation status with embedded OCSP/CRL priority and POE by revocation date,
/// matching `AdesVerificationService.checkRevocation` 1-to-1.
pub fn evaluate_revocation(
    signer_cert: &ParsedCert,
    best_signature_time: DateTime<Utc>,
    embedded_crls_der: &[Vec<u8>],
    embedded_ocsps_der: &[Vec<u8>],
    online: &CertChainAndRevocation,
    check_ocsp: bool,
    check_crl: bool,
) -> RevocationOutcome {
    if !check_ocsp && !check_crl {
        return RevocationOutcome::Skipped;
    }

    let mut seen_before = false;
    let mut seen_after = false;
    let mut seen_unknown = false;
    let mut seen_good = false;

    let mut record = |o: RevocationOutcome| match o {
        RevocationOutcome::RevokedBeforeSigning => seen_before = true,
        RevocationOutcome::RevokedAfterSigning => seen_after = true,
        RevocationOutcome::Unknown => seen_unknown = true,
        RevocationOutcome::Good => seen_good = true,
        RevocationOutcome::Missing | RevocationOutcome::Skipped => {}
    };

    for ocsp_der in embedded_ocsps_der {
        if let Some(outcome) =
            check_embedded_ocsp(ocsp_der, &signer_cert.serial_bytes, best_signature_time)
        {
            record(outcome);
        }
    }

    for crl_der in embedded_crls_der {
        if let Some(outcome) = check_embedded_crl(
            crl_der,
            &signer_cert.issuer_dn_der,
            &signer_cert.serial_bytes,
            best_signature_time,
        ) {
            record(outcome);
        }
    }

    if check_ocsp {
        for state in &online.ocsp_states {
            match state {
                OnlineRevocationState::Active => record(RevocationOutcome::Good),
                OnlineRevocationState::Revoked { revocation_time } => {
                    if revocation_time.is_some_and(|dt| dt > best_signature_time) {
                        record(RevocationOutcome::RevokedAfterSigning);
                    } else {
                        record(RevocationOutcome::RevokedBeforeSigning);
                    }
                }
                OnlineRevocationState::Unknown => {}
            }
        }
    }

    if check_crl && let Some(state) = online.crl_state {
        match state {
            OnlineRevocationState::Active => record(RevocationOutcome::Good),
            OnlineRevocationState::Revoked { revocation_time } => {
                if revocation_time.is_some_and(|dt| dt > best_signature_time) {
                    record(RevocationOutcome::RevokedAfterSigning);
                } else {
                    record(RevocationOutcome::RevokedBeforeSigning);
                }
            }
            OnlineRevocationState::Unknown => {}
        }
    }

    // Strictest outcome wins: REVOKED_BEFORE_SIGNING > REVOKED_AFTER_SIGNING > UNKNOWN > GOOD > MISSING
    if seen_before {
        RevocationOutcome::RevokedBeforeSigning
    } else if seen_after {
        RevocationOutcome::RevokedAfterSigning
    } else if seen_unknown {
        RevocationOutcome::Unknown
    } else if seen_good {
        RevocationOutcome::Good
    } else {
        RevocationOutcome::Missing
    }
}

/// Grades a signature into `(AdesValidationStatus, Option<AdesSubIndication>, message)`
/// matching `AdesVerificationService.grade` 1-to-1.
#[allow(clippy::too_many_arguments)]
pub fn grade_ades_signature(
    signer_certificate_present: bool,
    cryptographically_valid: bool,
    signing_certificate_hash_valid: bool,
    signature_timestamp_present: bool,
    signature_timestamp_valid: bool,
    signer_certificate: Option<&ParsedCert>,
    issuer_valid_at_best_time: bool,
    best_signature_time: DateTime<Utc>,
    revocation: RevocationOutcome,
) -> AdesSignatureReport {
    let Some(cert) = signer_certificate.filter(|_| signer_certificate_present) else {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::NO_SIGNING_CERTIFICATE_FOUND),
            message: "Signer certificate not found".to_string(),
        };
    };

    if !cryptographically_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INVALID,
            sub_indication: Some(AdesSubIndication::SIG_CRYPTO_FAILURE),
            message: "Signature value does not verify".to_string(),
        };
    }

    if !signing_certificate_hash_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INVALID,
            sub_indication: Some(AdesSubIndication::CERT_HASH_MISMATCH),
            message: "SigningCertificateV2 digest does not match the signer certificate"
                .to_string(),
        };
    }

    if signature_timestamp_present && !signature_timestamp_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::TIMESTAMP_INVALID),
            message: "Signature timestamp failed verification".to_string(),
        };
    }

    if !cert.is_date_valid(best_signature_time) {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE),
            message: format!(
                "Signer certificate outside its validity period at {best_signature_time}"
            ),
        };
    }

    if !issuer_valid_at_best_time {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::CHAIN_INCOMPLETE),
            message: "No trusted issuer certificate for the signer".to_string(),
        };
    }

    match revocation {
        RevocationOutcome::RevokedBeforeSigning => AdesSignatureReport {
            status: AdesValidationStatus::INVALID,
            sub_indication: Some(AdesSubIndication::CERT_REVOKED),
            message: "Signer certificate was revoked before the proven signing time".to_string(),
        },
        RevocationOutcome::RevokedAfterSigning
        | RevocationOutcome::Good
        | RevocationOutcome::Skipped => AdesSignatureReport {
            status: AdesValidationStatus::VALID,
            sub_indication: None,
            message: "OK".to_string(),
        },
        RevocationOutcome::Missing => AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::REVOCATION_DATA_MISSING),
            message: format!("No revocation data covering {best_signature_time}"),
        },
        RevocationOutcome::Unknown => AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::REVOCATION_DATA_MISSING),
            message: "Revocation status unknown for the signer certificate".to_string(),
        },
    }
}
