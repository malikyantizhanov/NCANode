//! Shared AdES verification engine for XAdES, CAdES, and PAdES (`AdesVerificationService.java` counterpart):
//! timestamp POE verification, level detection, embedded CRL/OCSP priority & POE check, and ETSI EN 319 102-1 grading.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ncanode_types::{AdesLevel, AdesSubIndication, AdesValidationStatus, TspInfo};

use crate::cert::ValidatedCertificate;
use crate::crl::{CrlResult, CrlStatus, ParsedCrl};
use crate::crypto::{CryptoProvider, KalkanCryptoProvider};
use crate::ocsp::{OcspCertStatus, OcspResult, parse_ocsp_response};
use crate::tsp::verify_tsp_token;
use crate::{AdesSignatureReport, ParsedTspToken, RevocationOutcome, detect_ades_level};

/// Embedded CRL and OCSP revocation material extracted from a signature (`AdesVerificationService.EmbeddedRevocation`).
#[derive(Debug, Clone, Default)]
pub struct EmbeddedRevocation {
    pub crls: Vec<ParsedCrl>,
    pub ocsp_responses: Vec<Vec<u8>>,
}

impl EmbeddedRevocation {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.crls.is_empty() && self.ocsp_responses.is_empty()
    }

    /// Parses raw DER CRLs into `ParsedCrl`s (logging & skipping corrupt CRL blobs) alongside raw DER OCSP responses.
    pub fn from_der(crls_der: &[Vec<u8>], ocsp_responses: Vec<Vec<u8>>) -> Self {
        let mut crls = Vec::with_capacity(crls_der.len());
        for der in crls_der {
            match ParsedCrl::from_bytes(der) {
                Ok(c) => crls.push(c),
                Err(e) => tracing::warn!("Cannot parse embedded CRL: {e}"),
            }
        }
        Self {
            crls,
            ocsp_responses,
        }
    }
}

/// Format-neutral AdES verification service (`AdesVerificationService.java` counterpart).
pub struct AdesVerifier {
    crypto: Arc<dyn CryptoProvider>,
}

impl Default for AdesVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl AdesVerifier {
    pub fn new() -> Self {
        Self {
            crypto: Arc::new(KalkanCryptoProvider),
        }
    }

    pub fn with_crypto(crypto: Arc<dyn CryptoProvider>) -> Self {
        Self { crypto }
    }

    /// Returns `Some(token)` iff `token` is present, cryptographically valid, and its imprint covers `timestamped_data`.
    pub fn verified_timestamp(
        &self,
        token: Option<&ParsedTspToken>,
        timestamped_data: &[u8],
    ) -> Option<ParsedTspToken> {
        let tok = token?;
        if verify_tsp_token(tok, timestamped_data, self.crypto.as_ref()) {
            Some(tok.clone())
        } else {
            None
        }
    }

    /// Proven signing time (`genTime` of the verified signature timestamp if present, else `fallback` validation time).
    pub fn best_signature_time(
        &self,
        verified_signature_timestamp: Option<&ParsedTspToken>,
        fallback: DateTime<Utc>,
    ) -> DateTime<Utc> {
        verified_signature_timestamp
            .map(|t| t.info.gen_time)
            .unwrap_or(fallback)
    }

    /// Detects AdES profile level (`B`, `T`, `LT`, `LTA`).
    pub fn detect_level(
        &self,
        has_verified_timestamp: bool,
        has_validation_data: bool,
        has_archive_timestamp: bool,
    ) -> AdesLevel {
        detect_ades_level(
            has_verified_timestamp,
            has_validation_data,
            has_archive_timestamp,
        )
    }

    /// Extracts `TspInfo` from a `ParsedTspToken`.
    pub fn to_tsp_info(&self, token: &ParsedTspToken) -> TspInfo {
        token.info.clone()
    }

    /// POE check for CRL revocation: if revoked strictly AFTER `best_signature_time`, it was still valid at signing time.
    pub fn revocation_acceptable(
        &self,
        crl_status: Option<&CrlStatus>,
        best_signature_time: DateTime<Utc>,
    ) -> bool {
        let Some(st) = crl_status else {
            return true;
        };
        if st.result != CrlResult::REVOKED {
            return true;
        }
        st.revocation_date
            .is_some_and(|rev_date| rev_date > best_signature_time)
    }

    /// Evaluates signer certificate revocation at `best_signature_time`, combining embedded OCSP/CRL values
    /// and attached online OCSP/CRL statuses (`AdesVerificationService.checkRevocation`).
    ///
    /// Strictest outcome wins: `RevokedBeforeSigning > RevokedAfterSigning > Unknown > Good`, or `Missing` if none answered.
    pub fn check_revocation(
        &self,
        signer: &ValidatedCertificate,
        best_signature_time: DateTime<Utc>,
        embedded: &EmbeddedRevocation,
        check_ocsp: bool,
        check_crl: bool,
    ) -> RevocationOutcome {
        if !check_ocsp && !check_crl {
            return RevocationOutcome::Skipped;
        }

        let mut seen: HashSet<RevocationOutcome> = HashSet::new();

        // 1. Embedded OCSP responses (both full OCSPResponse and bare BasicOCSPResponse supported)
        for der in &embedded.ocsp_responses {
            if let Some(outcome) =
                from_embedded_ocsp(der, &signer.cert.serial_bytes, best_signature_time)
            {
                seen.insert(outcome);
            }
        }

        // 2. Embedded CRLs covering the signer's issuer
        for crl in &embedded.crls {
            if crl.issuer_dn_der() != signer.cert.issuer_dn_der.as_slice() {
                continue;
            }
            match crl.get_revoked_for_cert(&signer.cert) {
                None => {
                    seen.insert(RevocationOutcome::Good);
                }
                Some(revoked) => {
                    if revoked.revocation_time() > best_signature_time {
                        seen.insert(RevocationOutcome::RevokedAfterSigning);
                    } else {
                        seen.insert(RevocationOutcome::RevokedBeforeSigning);
                    }
                }
            }
        }

        // 3. Online OCSP statuses
        if check_ocsp
            && let Some(ref statuses) = signer.ocsp_status
        {
            for st in statuses {
                match st.result {
                    OcspResult::REVOKED => {
                        if st.revocation_time.is_some_and(|t| t > best_signature_time) {
                            seen.insert(RevocationOutcome::RevokedAfterSigning);
                        } else {
                            seen.insert(RevocationOutcome::RevokedBeforeSigning);
                        }
                    }
                    OcspResult::ACTIVE => {
                        seen.insert(RevocationOutcome::Good);
                    }
                    OcspResult::UNKOWN => {}
                }
            }
        }

        // 4. Online CRL status
        if check_crl
            && let Some(ref crl_st) = signer.crl_status
        {
            match crl_st.result {
                CrlResult::REVOKED => {
                    if crl_st
                        .revocation_date
                        .is_some_and(|d| d > best_signature_time)
                    {
                        seen.insert(RevocationOutcome::RevokedAfterSigning);
                    } else {
                        seen.insert(RevocationOutcome::RevokedBeforeSigning);
                    }
                }
                CrlResult::ACTIVE => {
                    seen.insert(RevocationOutcome::Good);
                }
            }
        }

        // Strictest outcome wins (matching AdesVerificationService.java lines 178-184)
        for candidate in [
            RevocationOutcome::RevokedBeforeSigning,
            RevocationOutcome::RevokedAfterSigning,
            RevocationOutcome::Unknown,
            RevocationOutcome::Good,
        ] {
            if seen.contains(&candidate) {
                return candidate;
            }
        }

        RevocationOutcome::Missing
    }

    /// Grades signature verification checks into an ETSI EN 319 102-1-aligned `AdesSignatureReport`
    /// (`AdesVerificationService.grade`).
    #[allow(clippy::too_many_arguments)]
    pub fn grade(
        &self,
        signer_certificate_present: bool,
        cryptographically_valid: bool,
        signing_certificate_hash_valid: bool,
        signature_timestamp_present: bool,
        signature_timestamp_valid: bool,
        signer_certificate: Option<&ValidatedCertificate>,
        best_signature_time: DateTime<Utc>,
        revocation: RevocationOutcome,
    ) -> AdesSignatureReport {
        let Some(signer_cert) = signer_certificate.filter(|_| signer_certificate_present) else {
            return report(
                AdesValidationStatus::INDETERMINATE,
                Some(AdesSubIndication::NO_SIGNING_CERTIFICATE_FOUND),
                "Signer certificate not found",
            );
        };

        if !cryptographically_valid {
            return report(
                AdesValidationStatus::INVALID,
                Some(AdesSubIndication::SIG_CRYPTO_FAILURE),
                "Signature value does not verify",
            );
        }

        if !signing_certificate_hash_valid {
            return report(
                AdesValidationStatus::INVALID,
                Some(AdesSubIndication::CERT_HASH_MISMATCH),
                "SigningCertificateV2 digest does not match the signer certificate",
            );
        }

        if signature_timestamp_present && !signature_timestamp_valid {
            return report(
                AdesValidationStatus::INDETERMINATE,
                Some(AdesSubIndication::TIMESTAMP_INVALID),
                "Signature timestamp failed verification",
            );
        }

        if !signer_cert.is_date_valid(best_signature_time) {
            return report(
                AdesValidationStatus::INDETERMINATE,
                Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE),
                format!(
                    "Signer certificate outside its validity period at {best_signature_time}"
                ),
            );
        }

        let issuer_valid = signer_cert
            .issuer
            .as_ref()
            .is_some_and(|iss| iss.is_date_valid(best_signature_time));
        if !issuer_valid {
            return report(
                AdesValidationStatus::INDETERMINATE,
                Some(AdesSubIndication::CHAIN_INCOMPLETE),
                "No trusted issuer certificate for the signer",
            );
        }

        match revocation {
            RevocationOutcome::RevokedBeforeSigning => report(
                AdesValidationStatus::INVALID,
                Some(AdesSubIndication::CERT_REVOKED),
                "Signer certificate was revoked before the proven signing time",
            ),
            RevocationOutcome::RevokedAfterSigning
            | RevocationOutcome::Good
            | RevocationOutcome::Skipped => {
                report(AdesValidationStatus::VALID, None, "OK")
            }
            RevocationOutcome::Missing => report(
                AdesValidationStatus::INDETERMINATE,
                Some(AdesSubIndication::REVOCATION_DATA_MISSING),
                format!("No revocation data covering {best_signature_time}"),
            ),
            RevocationOutcome::Unknown => report(
                AdesValidationStatus::INDETERMINATE,
                Some(AdesSubIndication::REVOCATION_DATA_MISSING),
                "Revocation status unknown for the signer certificate",
            ),
        }
    }

    /// Legacy boolean certificate validity helper (`AdesVerificationService.signerCertificateValid`).
    pub fn signer_certificate_valid(
        &self,
        signer: &ValidatedCertificate,
        best_signature_time: DateTime<Utc>,
        timestamped: bool,
        check_ocsp: bool,
        check_crl: bool,
    ) -> bool {
        if timestamped {
            signer.is_date_valid(best_signature_time)
                && signer
                    .issuer
                    .as_ref()
                    .is_some_and(|iss| iss.is_date_valid(best_signature_time))
                && self.revocation_acceptable(signer.crl_status.as_ref(), best_signature_time)
        } else {
            signer.is_valid(best_signature_time, check_ocsp, check_crl)
        }
    }
}

fn from_embedded_ocsp(
    response_der: &[u8],
    signer_serial_bytes: &[u8],
    best_signature_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let parsed = match parse_ocsp_response(response_der) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("Cannot parse embedded OCSP response: {e}");
            return None;
        }
    };
    if parsed.response_status != 0 {
        return None;
    }
    let basic = parsed.basic?;
    for single in &basic.responses {
        if !single.cert_id.matches_serial(signer_serial_bytes) {
            continue;
        }
        return Some(match single.cert_status {
            OcspCertStatus::Good => RevocationOutcome::Good,
            OcspCertStatus::Revoked {
                revocation_time, ..
            } => {
                if revocation_time > best_signature_time {
                    RevocationOutcome::RevokedAfterSigning
                } else {
                    RevocationOutcome::RevokedBeforeSigning
                }
            }
            OcspCertStatus::Unknown => RevocationOutcome::Unknown,
        });
    }
    None
}

fn report(
    status: AdesValidationStatus,
    sub_indication: Option<AdesSubIndication>,
    message: impl Into<String>,
) -> AdesSignatureReport {
    AdesSignatureReport {
        status,
        sub_indication,
        message: message.into(),
    }
}
