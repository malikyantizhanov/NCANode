use crate::cms_asn1::{
    ParsedCmsSignedData, build_detached_cms_for_pdf, compute_digest_by_oid, ess_cert_v2_hash_matches,
    evaluate_crl_der_for_cert, evaluate_ocsp_der_for_cert, parse_cms_signed_data,
    parse_rfc3161_token, parse_x509_cert_der, resolve_cms_sign_alg_oid,
    sign_data_standalone_or_kalkan, trim_der_envelope, tsp_imprint_oid_for_policy,
    verify_signature_standalone_or_kalkan,
};
use crate::incremental::{
    SignatureFieldSpec, append_dss_revision, append_signature_revision, inspect_pdf,
};
use crate::types::{
    ExtractedDss, ExtractedPdfSignature, PdfExtendRequest, PdfSigKind, PdfSignRequest,
    PdfSignResponse, PdfSignerInfo, PdfVerificationResponse, PdfVerifyRequest,
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial};
use ncanode_pki::{
    AdesSignatureReport, AdesValidationData, ParsedTspToken, RevocationOutcome, detect_ades_level,
};
use ncanode_types::{
    AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, CertificateRevocation,
    CertificateRevocationStatus,
};
use std::sync::Arc;

pub const NO_SIGNATURES_MESSAGE: &str = "PDF document contains no digital signatures";

/// Returns `true` if `err` represents `NoSignaturesFoundException` (unsigned PDF).
pub fn is_no_signatures_error(err: &AppError) -> bool {
    err.to_string().contains(NO_SIGNATURES_MESSAGE)
}

/// Issuer & online revocation resolution returned by [`PdfBackend::resolve_signer_validation`].
#[derive(Debug, Clone, Default)]
pub struct SignerValidationContext {
    pub issuer_cert: Option<ParsedCert>,
    pub ocsp_outcomes: Vec<(RevocationOutcome, CertificateRevocationStatus)>,
    pub crl_outcome: Option<(RevocationOutcome, CertificateRevocationStatus)>,
}

/// Pluggable cryptographic, timestamping, and PKI backend for PDF / PAdES operations.
pub trait PdfBackend: Send + Sync {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(p12_base64, alias, password)
    }

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
        parse_x509_cert_der(der)
    }

    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        compute_digest_by_oid(oid_or_name, data)
    }

    fn sign_data(
        &self,
        private_key: &PrivateKeyMaterial,
        data: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        sign_data_standalone_or_kalkan(private_key, data)
    }

    fn verify_data(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        verify_signature_standalone_or_kalkan(spki_der, sign_alg_oid, data, signature)
    }

    /// Requests an RFC 3161 `TimeStampToken` (DER `ContentInfo`) covering `data`.
    fn create_timestamp(
        &self,
        _data: &[u8],
        _hash_alg_oid: &str,
        _tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        Err(AppError::server(
            "TSP client is not configured on default PdfBackend",
        ))
    }

    fn parse_tsp_token(&self, token_der: &[u8]) -> Result<ParsedTspToken, AppError> {
        parse_rfc3161_token(token_der)
    }

    /// Verifies an RFC 3161 `TimeStampToken` (both TSA CMS signature & `MessageImprint` over `timestamped_data`).
    fn verify_timestamp(
        &self,
        token_der: &[u8],
        timestamped_data: &[u8],
    ) -> Option<ParsedTspToken> {
        let trimmed = trim_der_envelope(token_der).ok()?;
        let parsed = self.parse_tsp_token(trimmed).ok()?;
        let expected_imprint = self
            .digest_by_oid(&parsed.imprint_alg_oid, timestamped_data)
            .ok()?;
        if expected_imprint != parsed.imprint_digest {
            return None;
        }

        let cms = parse_cms_signed_data(trimmed).ok()?;
        let si = cms.signers.first()?;
        let tsa_cert = ParsedCmsSignedData::find_signer_cert(si, &cms.certificates)?;

        // TSA cert must be valid at genTime (deterministic — never wall-clock now()!)
        if !tsa_cert.is_date_valid(parsed.info.gen_time) {
            return None;
        }
        if !ess_cert_v2_hash_matches(si, tsa_cert) {
            return None;
        }

        let tst_bytes = cms.encap_content.as_deref()?;
        if let Some(ref md_attr) = si.message_digest_attr {
            let calc_md = self.digest_by_oid(&si.digest_alg_oid, tst_bytes).ok()?;
            if &calc_md != md_attr {
                return None;
            }
        }

        let sig_input = si.signed_attrs_set_der.as_deref().unwrap_or(tst_bytes);
        let sig_oid =
            resolve_cms_sign_alg_oid(&si.sig_alg_oid, &si.digest_alg_oid, &tsa_cert.sign_alg_oid);
        if !self
            .verify_data(&tsa_cert.spki_der, sig_oid, sig_input, &si.signature)
            .ok()?
        {
            return None;
        }

        Some(parsed)
    }

    /// Collects certificate chain + CRL/OCSP DER validation material for PAdES-LT / LTA `/DSS`.
    fn collect_ades_validation_data(
        &self,
        _signer_cert: &ParsedCert,
        _extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        Err(AppError::client(
            "Revocation data source (OCSP/CRL) is not configured for PAdES-LT/LTA",
        ))
    }

    /// Resolves issuer certificate (from `extra_certs` or CA store) and optional online OCSP/CRL statuses.
    fn resolve_signer_validation(
        &self,
        signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
        _best_signature_time: DateTime<Utc>,
        _check_ocsp: bool,
        _check_crl: bool,
    ) -> Result<SignerValidationContext, AppError> {
        let issuer_cert = find_issuer_in_slice(signer_cert, extra_certs);
        Ok(SignerValidationContext {
            issuer_cert,
            ocsp_outcomes: Vec::new(),
            crl_outcome: None,
        })
    }
}

/// Finds an issuer certificate for `leaf` inside `candidates` by matching `issuer_dn_der == subject_dn_der`
/// (and AKI == SKI when both are present).
pub fn find_issuer_in_slice(leaf: &ParsedCert, candidates: &[ParsedCert]) -> Option<ParsedCert> {
    candidates
        .iter()
        .find(|cand| {
            if cand.subject_dn_der != leaf.issuer_dn_der {
                return false;
            }
            if let (Some(aki), Some(ski)) = (&leaf.authority_key_id, &cand.subject_key_id) {
                return aki == ski;
            }
            true
        })
        .cloned()
}

/// Default production backend delegating to `ncanode-kalkan` / `ncanode-pki` with pure-Rust
/// fallback support for X.509, CMS, TSTInfo, Streebog, SHA, RSA, ECDSA, and GOST-2015-512.
#[derive(Default, Clone)]
pub struct KalkanPdfBackend {
    pub trusted_ca_certs: Vec<ParsedCert>,
}

impl KalkanPdfBackend {
    pub fn with_ca_certs(trusted_ca_certs: Vec<ParsedCert>) -> Self {
        Self { trusted_ca_certs }
    }
}

impl PdfBackend for KalkanPdfBackend {
    fn resolve_signer_validation(
        &self,
        signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
        _best_signature_time: DateTime<Utc>,
        _check_ocsp: bool,
        _check_crl: bool,
    ) -> Result<SignerValidationContext, AppError> {
        let issuer_cert = find_issuer_in_slice(signer_cert, extra_certs)
            .or_else(|| find_issuer_in_slice(signer_cert, &self.trusted_ca_certs));
        Ok(SignerValidationContext {
            issuer_cert,
            ocsp_outcomes: Vec::new(),
            crl_outcome: None,
        })
    }
}

/// High-level stateless PDF / PAdES service wrapping a [`PdfBackend`].
#[derive(Clone)]
pub struct PdfService {
    backend: Arc<dyn PdfBackend>,
}

impl Default for PdfService {
    fn default() -> Self {
        Self::new(Arc::new(KalkanPdfBackend::default()))
    }
}

impl PdfService {
    pub fn new(backend: Arc<dyn PdfBackend>) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &dyn PdfBackend {
        self.backend.as_ref()
    }

    /// Signs a PDF document (`POST /pdf/sign`) at an explicit `signing_time`.
    pub fn sign(
        &self,
        request: &PdfSignRequest,
        signing_time: DateTime<Utc>,
    ) -> Result<PdfSignResponse, AppError> {
        pdf_sign(self.backend.as_ref(), request, signing_time)
    }

    /// Idempotently extends an already-signed PDF to PAdES-LT or PAdES-LTA (`POST /pdf/extend`).
    pub fn extend(&self, request: &PdfExtendRequest) -> Result<PdfSignResponse, AppError> {
        pdf_extend(self.backend.as_ref(), request)
    }

    /// Verifies all digital signatures in a PDF (`POST /pdf/verify`) at explicit `validation_time`.
    pub fn verify(
        &self,
        request: &PdfVerifyRequest,
        validation_time: DateTime<Utc>,
    ) -> Result<PdfVerificationResponse, AppError> {
        pdf_verify(self.backend.as_ref(), request, validation_time)
    }

    /// Extracts raw `/Sig`, `/DocTimeStamp`, and `/DSS` dictionaries from PDF bytes.
    pub fn inspect(
        &self,
        pdf_bytes: &[u8],
    ) -> Result<(Vec<ExtractedPdfSignature>, ExtractedDss), AppError> {
        inspect_pdf(pdf_bytes)
    }
}

fn decode_pdf_base64(pdf_b64: &str) -> Result<Vec<u8>, AppError> {
    let clean: String = pdf_b64.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Err(AppError::client("pdf argument not specified"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(clean)
        .map_err(|e| AppError::client(format!("Invalid Base64 PDF: {e}")))
}

/// Signs a PDF document (`POST /pdf/sign`) matching `PdfService.sign` 1-to-1.
pub fn pdf_sign(
    backend: &dyn PdfBackend,
    request: &PdfSignRequest,
    signing_time: DateTime<Utc>,
) -> Result<PdfSignResponse, AppError> {
    let mut pdf_bytes = decode_pdf_base64(&request.pdf)?;
    if request.signers.is_empty() {
        return Err(AppError::client("signers argument not specified"));
    }

    let level = request.pades_level;
    let pades = level.is_some();
    let with_tsp = request.with_tsp
        || matches!(
            level,
            Some(AdesLevel::T | AdesLevel::LT | AdesLevel::LTA)
        );
    let tsa_policy_oid = request.tsa_policy.unwrap_or_default().oid();

    // Apply each signer in its own incremental load -> addSignature -> saveIncremental cycle
    for pdf_signer in &request.signers {
        let entry = backend.read_pkcs12(
            &pdf_signer.signer.key,
            pdf_signer
                .signer
                .key_alias
                .as_deref()
                .filter(|s| !s.is_empty()),
            &pdf_signer.signer.password,
        )?;

        let signer_name = entry
            .certificate
            .subject
            .dn
            .clone()
            .or_else(|| entry.certificate.subject.common_name.clone());

        let spec = SignatureFieldSpec {
            kind: PdfSigKind::Signature,
            sub_filter: "ETSI.CAdES.detached".to_string(),
            signer_name,
            reason: pdf_signer.reason.clone(),
            location: pdf_signer.location.clone(),
            contact_info: pdf_signer.contact_info.clone(),
            sign_date: Some(signing_time),
            preferred_contents_bytes: 18944,
        };

        pdf_bytes = append_signature_revision(&pdf_bytes, &spec, |byte_range_content| {
            build_detached_cms_for_pdf(
                &entry.certificate,
                &entry.chain,
                byte_range_content,
                signing_time,
                pades,
                with_tsp,
                tsa_policy_oid,
                |signed_attrs_der| backend.sign_data(&entry.private_key, signed_attrs_der),
                |sig_bytes, imprint_oid, policy_oid| {
                    backend.create_timestamp(sig_bytes, imprint_oid, policy_oid)
                },
            )
        })?;
    }

    if matches!(level, Some(AdesLevel::LT | AdesLevel::LTA)) {
        pdf_bytes = add_document_security_store(backend, &pdf_bytes)?;
        if level == Some(AdesLevel::LTA) {
            pdf_bytes = add_document_timestamp(backend, &pdf_bytes, tsa_policy_oid)?;
            pdf_bytes = add_document_security_store(backend, &pdf_bytes)?;
        }
    }

    Ok(PdfSignResponse::ok(
        base64::engine::general_purpose::STANDARD.encode(&pdf_bytes),
    ))
}

/// Idempotently extends an existing signed PDF to PAdES-LT or PAdES-LTA (`POST /pdf/extend`).
pub fn pdf_extend(
    backend: &dyn PdfBackend,
    request: &PdfExtendRequest,
) -> Result<PdfSignResponse, AppError> {
    if !matches!(request.pades_level, AdesLevel::LT | AdesLevel::LTA) {
        return Err(AppError::client(
            "PAdES extension supports only LT and LTA; sign at B or T level",
        ));
    }

    let mut pdf_bytes = decode_pdf_base64(&request.pdf)?;
    let tsa_policy_oid = request.tsa_policy.unwrap_or_default().oid();

    let (sigs, dss) = inspect_pdf(&pdf_bytes)?;
    if !sigs.iter().any(|s| s.kind == PdfSigKind::Signature) {
        return Err(AppError::client(NO_SIGNATURES_MESSAGE));
    }

    // Idempotent LT step: only write /DSS if missing or not covering every current signature VRI
    let all_vri_present = dss.present && sigs.iter().all(|s| dss.vri.contains_key(&s.vri_key()));
    if !all_vri_present {
        pdf_bytes = add_document_security_store(backend, &pdf_bytes)?;
    }

    // Idempotent LTA step: only append /DocTimeStamp if the latest revision is not already a /DocTimeStamp
    if request.pades_level == AdesLevel::LTA {
        let (sigs_after_lt, dss_after_lt) = inspect_pdf(&pdf_bytes)?;
        let trailing_is_doc_ts =
            sigs_after_lt.last().map(|s| s.kind) == Some(PdfSigKind::DocTimeStamp);
        if !trailing_is_doc_ts {
            pdf_bytes = add_document_timestamp(backend, &pdf_bytes, tsa_policy_oid)?;
            pdf_bytes = add_document_security_store(backend, &pdf_bytes)?;
        } else {
            let doc_ts_covered = dss_after_lt.present
                && sigs_after_lt
                    .iter()
                    .all(|s| dss_after_lt.vri.contains_key(&s.vri_key()));
            if !doc_ts_covered {
                pdf_bytes = add_document_security_store(backend, &pdf_bytes)?;
            }
        }
    }

    Ok(PdfSignResponse::ok(
        base64::engine::general_purpose::STANDARD.encode(&pdf_bytes),
    ))
}

/// Collects validation data for signatures not yet recorded in `/DSS /VRI` and writes an
/// incremental `/DSS` revision matching `PdfService.addDocumentSecurityStore` & `PadesLtvBuilder`.
fn add_document_security_store(
    backend: &dyn PdfBackend,
    pdf_bytes: &[u8],
) -> Result<Vec<u8>, AppError> {
    let (sigs, existing_dss) = inspect_pdf(pdf_bytes)?;
    let mut new_vri_entries: Vec<(String, AdesValidationData)> = Vec::new();

    for sig in &sigs {
        if sig.raw_contents.is_empty() {
            continue;
        }
        let vri_key = sig.vri_key();
        if existing_dss.vri.contains_key(&vri_key) {
            continue;
        }
        let cms = parse_cms_signed_data(&sig.raw_contents)?;
        for si in &cms.signers {
            let Some(signer_cert) = ParsedCmsSignedData::find_signer_cert(si, &cms.certificates)
            else {
                continue;
            };
            let mut extra_certs = cms.certificates.clone();
            if let Some(ref tsp_der) = si.signature_tsp_token_der
                && let Ok(parsed_tsp) = backend.parse_tsp_token(tsp_der)
            {
                for tc in parsed_tsp.tsa_certs {
                    if !extra_certs.iter().any(|c| c.der == tc.der) {
                        extra_certs.push(tc);
                    }
                }
            }
            let data = backend.collect_ades_validation_data(signer_cert, &extra_certs)?;
            new_vri_entries.push((vri_key.clone(), data));
        }
    }

    append_dss_revision(pdf_bytes, &new_vri_entries)
}

/// Appends a `/DocTimeStamp` (`/SubFilter /ETSI.RFC3161`) incremental revision matching `PdfService.addDocumentTimestamp`.
fn add_document_timestamp(
    backend: &dyn PdfBackend,
    pdf_bytes: &[u8],
    tsa_policy_oid: &str,
) -> Result<Vec<u8>, AppError> {
    let spec = SignatureFieldSpec {
        kind: PdfSigKind::DocTimeStamp,
        sub_filter: "ETSI.RFC3161".to_string(),
        signer_name: None,
        reason: None,
        location: None,
        contact_info: None,
        sign_date: None,
        preferred_contents_bytes: 24576,
    };
    let imprint_oid = tsp_imprint_oid_for_policy(tsa_policy_oid);
    append_signature_revision(pdf_bytes, &spec, |byte_range_content| {
        backend.create_timestamp(byte_range_content, imprint_oid, tsa_policy_oid)
    })
}

/// Verifies all signatures in a PDF (`POST /pdf/verify`) at explicit `validation_time`.
pub fn pdf_verify(
    backend: &dyn PdfBackend,
    request: &PdfVerifyRequest,
    validation_time: DateTime<Utc>,
) -> Result<PdfVerificationResponse, AppError> {
    // Keep ncanode-cms linked cleanly for workspace integration
    let _ = ncanode_cms::extract_cms_data as fn(&str) -> Result<Vec<u8>, AppError>;

    let pdf_bytes = decode_pdf_base64(&request.pdf)?;
    let (all_sigs, dss) = inspect_pdf(&pdf_bytes)?;

    if all_sigs.is_empty() || !all_sigs.iter().any(|s| s.kind == PdfSigKind::Signature) {
        return Err(AppError::client(NO_SIGNATURES_MESSAGE));
    }

    // Verify /DocTimeStamp revisions (both ByteRange bounds & RFC 3161 token over ByteRange)
    let mut has_doc_timestamp = false;
    for ts_sig in all_sigs.iter().filter(|s| s.kind == PdfSigKind::DocTimeStamp) {
        if let Ok(ts_signed_bytes) = ts_sig.extract_signed_bytes(&pdf_bytes)
            && backend
                .verify_timestamp(&ts_sig.raw_contents, &ts_signed_bytes)
                .is_some()
        {
            has_doc_timestamp = true;
        }
    }

    let dss_certs: Vec<ParsedCert> = dss
        .certs_der
        .iter()
        .filter_map(|der| backend.parse_x509_der(der).ok())
        .collect();

    let with_ocsp = request
        .revocation_check
        .contains(&CertificateRevocation::OCSP);
    let with_crl = request
        .revocation_check
        .contains(&CertificateRevocation::CRL);

    let mut signer_infos = Vec::new();
    let mut all_valid = true;

    for sig in all_sigs.iter().filter(|s| s.kind == PdfSigKind::Signature) {
        let info = verify_single_pdf_signature(
            backend,
            sig,
            &pdf_bytes,
            validation_time,
            dss.present,
            has_doc_timestamp,
            &dss,
            &dss_certs,
            with_ocsp,
            with_crl,
        );
        if !info.valid {
            all_valid = false;
        }
        signer_infos.push(info);
    }

    Ok(PdfVerificationResponse::ok(all_valid, signer_infos))
}

#[allow(clippy::too_many_arguments)]
fn verify_single_pdf_signature(
    backend: &dyn PdfBackend,
    sig: &ExtractedPdfSignature,
    pdf_bytes: &[u8],
    validation_time: DateTime<Utc>,
    has_dss: bool,
    has_doc_timestamp: bool,
    dss: &ExtractedDss,
    dss_certs: &[ParsedCert],
    with_ocsp: bool,
    with_crl: bool,
) -> PdfSignerInfo {
    if sig.raw_contents.is_empty() {
        return PdfSignerInfo {
            valid: false,
            reason: Some("Empty signature contents".to_string()),
            location: sig.location.clone(),
            contact_info: sig.contact_info.clone(),
            sign_date: sig.sign_date,
            certificate: None,
            signature_algorithm: sig.sub_filter.clone(),
            digest_algorithm: None,
            ades_level: None,
            tsp: None,
            best_signature_time: None,
            status: Some(AdesValidationStatus::INVALID),
            sub_indication: Some(AdesSubIndication::FORMAT_FAILURE),
        };
    }

    let signed_content = match sig.extract_signed_bytes(pdf_bytes) {
        Ok(b) => b,
        Err(e) => {
            return PdfSignerInfo {
                valid: false,
                reason: Some(format!("Verification error: {e}")),
                location: sig.location.clone(),
                contact_info: sig.contact_info.clone(),
                sign_date: sig.sign_date,
                certificate: None,
                signature_algorithm: sig.sub_filter.clone(),
                digest_algorithm: None,
                ades_level: None,
                tsp: None,
                best_signature_time: None,
                status: Some(AdesValidationStatus::INVALID),
                sub_indication: Some(AdesSubIndication::FORMAT_FAILURE),
            };
        }
    };

    let cms = match parse_cms_signed_data(&sig.raw_contents) {
        Ok(c) => c,
        Err(e) => {
            return PdfSignerInfo {
                valid: false,
                reason: Some(format!("Verification error: {e}")),
                location: sig.location.clone(),
                contact_info: sig.contact_info.clone(),
                sign_date: sig.sign_date,
                certificate: None,
                signature_algorithm: sig.sub_filter.clone(),
                digest_algorithm: None,
                ades_level: None,
                tsp: None,
                best_signature_time: None,
                status: Some(AdesValidationStatus::INVALID),
                sub_indication: Some(AdesSubIndication::FORMAT_FAILURE),
            };
        }
    };

    let si = cms.signers.first();
    let signer_cert = si.and_then(|s| {
        ParsedCmsSignedData::find_signer_cert(s, &cms.certificates)
            .or_else(|| ParsedCmsSignedData::find_signer_cert(s, dss_certs))
    });

    let raw_tsp_present = si
        .and_then(|s| s.signature_tsp_token_der.as_ref())
        .is_some();
    let verified_tsp = si.and_then(|s| {
        let tok_der = s.signature_tsp_token_der.as_deref()?;
        backend.verify_timestamp(tok_der, &s.signature)
    });

    let best_signature_time = verified_tsp
        .as_ref()
        .map(|t| t.info.gen_time)
        .unwrap_or(validation_time);
    let ades_level = detect_ades_level(verified_tsp.is_some(), has_dss, has_doc_timestamp);
    let tsp_info = verified_tsp.as_ref().map(|t| t.info.clone());

    let mut cms_crypto_ok = false;
    let mut ess_hash_ok = true;
    let mut digest_alg_reported: Option<String> = None;
    let mut extra_certs = cms.certificates.clone();
    for dc in dss_certs {
        if !extra_certs.iter().any(|c| c.der == dc.der) {
            extra_certs.push(dc.clone());
        }
    }

    if let (Some(s), Some(cert)) = (si, signer_cert) {
        digest_alg_reported = Some(s.digest_alg_oid.clone());
        ess_hash_ok = ess_cert_v2_hash_matches(s, cert);

        let md_matches = match s.message_digest_attr {
            Some(ref expected_md) => backend
                .digest_by_oid(&s.digest_alg_oid, &signed_content)
                .map(|actual| &actual == expected_md)
                .unwrap_or(false),
            None => true,
        };

        if md_matches {
            let sig_input = s
                .signed_attrs_set_der
                .as_deref()
                .unwrap_or(&signed_content);
            let resolved_sig_oid =
                resolve_cms_sign_alg_oid(&s.sig_alg_oid, &s.digest_alg_oid, &cert.sign_alg_oid);
            cms_crypto_ok = backend
                .verify_data(&cert.spki_der, resolved_sig_oid, sig_input, &s.signature)
                .unwrap_or(false);
        }
    }

    let validation_ctx = match signer_cert {
        Some(cert) => backend
            .resolve_signer_validation(cert, &extra_certs, best_signature_time, with_ocsp, with_crl)
            .unwrap_or_default(),
        None => SignerValidationContext::default(),
    };

    let (revocation_outcome, revocations_list) = match signer_cert {
        Some(cert) => evaluate_combined_revocation(
            cert,
            best_signature_time,
            dss,
            &cms.crls_der,
            &cms.ocsps_der,
            &validation_ctx,
            with_ocsp,
            with_crl,
        ),
        None => (RevocationOutcome::Missing, Vec::new()),
    };

    let report = grade_ades_signature(
        signer_cert.is_some(),
        cms_crypto_ok,
        ess_hash_ok,
        raw_tsp_present,
        verified_tsp.is_some(),
        signer_cert,
        validation_ctx.issuer_cert.as_ref(),
        best_signature_time,
        revocation_outcome,
    );

    let cert_info = signer_cert.map(|cert| {
        let issuer_ok = validation_ctx
            .issuer_cert
            .as_ref()
            .is_some_and(|iss| iss.is_date_valid(best_signature_time));
        let rev_ok = matches!(
            revocation_outcome,
            RevocationOutcome::Skipped
                | RevocationOutcome::Good
                | RevocationOutcome::RevokedAfterSigning
        );
        let cert_valid = cert.is_date_valid(best_signature_time) && issuer_ok && rev_ok;
        cert.to_certificate_info(cert_valid, revocations_list)
    });

    PdfSignerInfo {
        valid: report.is_valid(),
        reason: sig.reason.clone(),
        location: sig.location.clone(),
        contact_info: sig.contact_info.clone(),
        sign_date: sig.sign_date,
        certificate: cert_info,
        signature_algorithm: sig.sub_filter.clone(),
        digest_algorithm: Some(digest_alg_reported.unwrap_or_else(|| "unknown".to_string())),
        ades_level: Some(ades_level),
        tsp: tsp_info,
        best_signature_time: signer_cert.map(|_| best_signature_time),
        status: Some(report.status),
        sub_indication: report.sub_indication,
    }
}

/// Evaluates embedded (`/DSS` + CMS) and online OCSP/CRL revocation data with strictest-wins
/// semantics matching `AdesVerificationService.checkRevocation`.
#[allow(clippy::too_many_arguments)]
fn evaluate_combined_revocation(
    cert: &ParsedCert,
    best_signature_time: DateTime<Utc>,
    dss: &ExtractedDss,
    cms_crls_der: &[Vec<u8>],
    cms_ocsps_der: &[Vec<u8>],
    ctx: &SignerValidationContext,
    check_ocsp: bool,
    check_crl: bool,
) -> (RevocationOutcome, Vec<CertificateRevocationStatus>) {
    let mut rev_statuses: Vec<CertificateRevocationStatus> = Vec::new();
    if let Some((_, ref st)) = ctx.crl_outcome {
        rev_statuses.push(st.clone());
    }
    for (_, st) in &ctx.ocsp_outcomes {
        rev_statuses.push(st.clone());
    }

    if !check_ocsp && !check_crl {
        return (RevocationOutcome::Skipped, rev_statuses);
    }

    let mut seen: Vec<RevocationOutcome> = Vec::new();

    for ocsp_der in dss.ocsps_der.iter().chain(cms_ocsps_der.iter()) {
        if let Some(outcome) = evaluate_ocsp_der_for_cert(ocsp_der, cert, best_signature_time) {
            seen.push(outcome);
        }
    }

    for crl_der in dss.crls_der.iter().chain(cms_crls_der.iter()) {
        if let Some(outcome) = evaluate_crl_der_for_cert(crl_der, cert, best_signature_time) {
            seen.push(outcome);
        }
    }

    if check_ocsp {
        for (outcome, _) in &ctx.ocsp_outcomes {
            seen.push(*outcome);
        }
    }
    if check_crl
        && let Some((outcome, _)) = ctx.crl_outcome
    {
        seen.push(outcome);
    }

    // Strictest outcome wins: REVOKED_BEFORE_SIGNING > REVOKED_AFTER_SIGNING > UNKNOWN > GOOD
    for candidate in [
        RevocationOutcome::RevokedBeforeSigning,
        RevocationOutcome::RevokedAfterSigning,
        RevocationOutcome::Unknown,
        RevocationOutcome::Good,
    ] {
        if seen.contains(&candidate) {
            return (candidate, rev_statuses);
        }
    }

    (RevocationOutcome::Missing, rev_statuses)
}

/// Grades a signature per ETSI EN 319 102-1 subset matching `AdesVerificationService.grade` 1-to-1.
#[allow(clippy::too_many_arguments)]
pub fn grade_ades_signature(
    signer_certificate_present: bool,
    cryptographically_valid: bool,
    signing_certificate_hash_valid: bool,
    signature_timestamp_present: bool,
    signature_timestamp_valid: bool,
    signer_certificate: Option<&ParsedCert>,
    issuer_certificate: Option<&ParsedCert>,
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
    let Some(issuer) = issuer_certificate else {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::CHAIN_INCOMPLETE),
            message: "No trusted issuer certificate for the signer".to_string(),
        };
    };
    if !issuer.is_date_valid(best_signature_time) {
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
