//! Certificate validation, AdES-LT validation material collection, PKCS#12 info/aliases,
//! and X.509 SBA sign/verify/info (`CertificateService.java` counterpart).

use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::{
    AppError, CertificateInfo, CertificateRevocationStatus, SignerRequest, messages,
};
use serde::{Deserialize, Serialize};

use crate::AdesValidationData;
use crate::ca::{CaService, push_distinct_cert};
use crate::crl::{CrlResult, CrlService, CrlStatus};
use crate::crypto::{CryptoProvider, KalkanCryptoProvider};
use crate::ocsp::{OcspService, OcspStatus};

/// Parsed X.509 certificate paired with attached issuer and online OCSP/CRL statuses
/// (`CertificateWrapper.java` counterpart).
#[derive(Debug, Clone)]
pub struct ValidatedCertificate {
    pub cert: ParsedCert,
    pub issuer: Option<ParsedCert>,
    pub ocsp_status: Option<Vec<OcspStatus>>,
    pub crl_status: Option<CrlStatus>,
}

impl ValidatedCertificate {
    pub fn from_cert(cert: ParsedCert) -> Self {
        Self {
            cert,
            issuer: None,
            ocsp_status: None,
            crl_status: None,
        }
    }

    pub fn is_date_valid(&self, at: DateTime<Utc>) -> bool {
        self.cert.is_date_valid(at)
    }

    /// Evaluates full certificate validity at `at` (`CertificateWrapper.isValid`).
    pub fn is_valid(&self, at: DateTime<Utc>, check_ocsp: bool, check_crl: bool) -> bool {
        let issuer_ok = self
            .issuer
            .as_ref()
            .is_some_and(|iss| iss.is_date_valid(at));
        let ocsp_ok = !check_ocsp
            || self
                .ocsp_status
                .as_ref()
                .is_some_and(|list| list.iter().all(OcspStatus::is_active));
        let crl_ok = !check_crl
            || self
                .crl_status
                .as_ref()
                .is_some_and(|st| st.result == CrlResult::ACTIVE);

        self.cert.is_date_valid(at) && issuer_ok && ocsp_ok && crl_ok
    }

    /// Converts into `CertificateInfo` DTO (`CertificateWrapper.toCertificateInfo`).
    pub fn to_certificate_info(
        &self,
        at: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> CertificateInfo {
        let mut revocations: Vec<CertificateRevocationStatus> = Vec::new();
        if let Some(ref crl) = self.crl_status {
            revocations.push(crl.to_certificate_revocation_status());
        }
        if let Some(ref ocsps) = self.ocsp_status {
            for ocsp in ocsps {
                revocations.push(ocsp.to_certificate_revocation_status());
            }
        }
        let valid = self.is_valid(at, check_ocsp, check_crl);
        self.cert.to_certificate_info(valid, revocations)
    }
}

/// Response payload for `/x509/info`, `/x509/verify`, and `/pkcs12/info` (`VerificationResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X509VerificationResult {
    pub status: u16,
    pub message: String,
    pub valid: bool,
    /// Note: invalid certificate slots in `/x509/info` and `/x509/verify` serialize as JSON `null`,
    /// matching `CertificateService.java` (`certs.add(null)`).
    pub signers: Vec<Option<CertificateInfo>>,
}

/// Response payload for `/x509/sign` (`SbaSignResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbaSignResult {
    pub status: u16,
    pub message: String,
    pub certificate: String,
    pub signature: String,
}

/// Central certificate validation & X.509/PKCS#12 service (`CertificateService.java` counterpart).
pub struct CertificateService {
    pub crl_service: Arc<CrlService>,
    pub ocsp_service: Arc<OcspService>,
    pub ca_service: Arc<CaService>,
    pub crypto: Arc<dyn CryptoProvider>,
}

impl CertificateService {
    pub fn new(
        crl_service: Arc<CrlService>,
        ocsp_service: Arc<OcspService>,
        ca_service: Arc<CaService>,
    ) -> Self {
        Self::with_crypto(
            crl_service,
            ocsp_service,
            ca_service,
            Arc::new(KalkanCryptoProvider),
        )
    }

    pub fn with_crypto(
        crl_service: Arc<CrlService>,
        ocsp_service: Arc<OcspService>,
        ca_service: Arc<CaService>,
        crypto: Arc<dyn CryptoProvider>,
    ) -> Self {
        Self {
            crl_service,
            ocsp_service,
            ca_service,
            crypto,
        }
    }

    /// Attaches trusted issuer, optional OCSP statuses, and optional CRL status (`CertificateService.attachValidationData`).
    pub async fn attach_validation_data(
        &self,
        cert: &ParsedCert,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<ValidatedCertificate, AppError> {
        self.attach_validation_data_with_extra(cert, check_ocsp, check_crl, &[])
            .await
    }

    /// Attaches validation data using both the CA cache and `extra_certs` (for embedded CMS/XML/PDF chains).
    pub async fn attach_validation_data_with_extra(
        &self,
        cert: &ParsedCert,
        check_ocsp: bool,
        check_crl: bool,
        extra_certs: &[ParsedCert],
    ) -> Result<ValidatedCertificate, AppError> {
        let issuer = self.ca_service.find_issuer_for(cert, extra_certs)?;
        let ocsp_status = if check_ocsp {
            Some(self.ocsp_service.verify(cert, issuer.as_ref()).await)
        } else {
            None
        };
        let crl_status = if check_crl {
            Some(self.crl_service.verify(cert)?)
        } else {
            None
        };

        Ok(ValidatedCertificate {
            cert: cert.clone(),
            issuer,
            ocsp_status,
            crl_status,
        })
    }

    /// Collects AdES-LT validation material (`CertificateService.collectAdesValidationData`):
    /// full certificate chain (+ `extra_certs`), OCSP responses (or fallback CRLs) for the leaf signer,
    /// CRLs for non-self-signed intermediate CAs, and best-effort CRLs for non-self-signed TSA `extra_certs`.
    ///
    /// Returns `AppError::Client` (HTTP 400) if neither OCSP nor CRL data is available for the signer chain.
    pub async fn collect_ades_validation_data(
        &self,
        signer: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        let chain = self.ca_service.build_chain(signer, extra_certs)?;
        let mut certificates: Vec<ParsedCert> = Vec::new();
        let mut crls_der: Vec<Vec<u8>> = Vec::new();
        let mut ocsps_der: Vec<Vec<u8>> = Vec::new();

        for c in &chain {
            push_distinct_cert(&mut certificates, c.clone());
        }
        for c in extra_certs {
            push_distinct_cert(&mut certificates, c.clone());
        }

        // Leaf certificate: prefer OCSP, fall back to cached CRL
        let issuer = chain.get(1);
        let signer_ocsp = self.ocsp_service.get_raw_responses(signer, issuer).await;
        if !signer_ocsp.is_empty() {
            for o in signer_ocsp {
                push_distinct_bytes(&mut ocsps_der, o);
            }
        } else {
            for c in self
                .crl_service
                .get_encoded_crls_for(&signer.issuer_dn_der)?
            {
                push_distinct_bytes(&mut crls_der, c);
            }
        }

        // Intermediate CAs (excluding self-signed root): cached CRLs
        for ca in chain.iter().skip(1) {
            if ca.issuer_dn_der == ca.subject_dn_der {
                continue;
            }
            for c in self.crl_service.get_encoded_crls_for(&ca.issuer_dn_der)? {
                push_distinct_bytes(&mut crls_der, c);
            }
        }

        // TSA / extra certificates (best-effort, excluding self-signed roots): cached CRLs
        for tsa in extra_certs {
            if tsa.issuer_dn_der == tsa.subject_dn_der {
                continue;
            }
            if let Ok(tsa_crls) = self.crl_service.get_encoded_crls_for(&tsa.issuer_dn_der) {
                for c in tsa_crls {
                    push_distinct_bytes(&mut crls_der, c);
                }
            }
        }

        if crls_der.is_empty() && ocsps_der.is_empty() {
            return Err(AppError::client(
                "Cannot build AdES-LT: no OCSP or CRL data available for the signer chain. \
                 Configure NCANODE_OCSP_URL / NCANODE_CRL_URL / NCANODE_CA_CRL_URL.",
            ));
        }

        Ok(AdesValidationData {
            certificates,
            crls_der,
            ocsps_der,
        })
    }

    /// Inspects and validates Base64-encoded X.509 certificates at `validation_time` (`/x509/info`).
    pub async fn x509_info(
        &self,
        certs_base64: &[String],
        check_ocsp: bool,
        check_crl: bool,
        validation_time: DateTime<Utc>,
    ) -> Result<X509VerificationResult, AppError> {
        let mut valid = !certs_base64.is_empty();
        let mut message = "OK".to_owned();
        let mut signers = Vec::with_capacity(certs_base64.len());

        for (i, cert_b64) in certs_base64.iter().enumerate() {
            let cleaned: String = cert_b64.chars().filter(|c| !c.is_whitespace()).collect();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .map_err(|e| {
                    AppError::server(format!("Invalid Base64 certificate at [{i}]: {e}"))
                })?;

            let Ok(cert) = self.crypto.parse_x509_pem_or_der(&decoded) else {
                message = messages::cert_invalid(i);
                signers.push(None);
                valid = false;
                continue;
            };

            let validated = self
                .attach_validation_data(&cert, check_ocsp, check_crl)
                .await?;
            if !validated.is_valid(validation_time, check_ocsp, check_crl) {
                valid = false;
            }
            signers.push(Some(validated.to_certificate_info(
                validation_time,
                check_ocsp,
                check_crl,
            )));
        }

        Ok(X509VerificationResult {
            status: 200,
            message,
            valid,
            signers,
        })
    }

    /// Inspects and validates PKCS#12 keys at `validation_time` (`/pkcs12/info`).
    pub async fn pkcs12_info(
        &self,
        keys: &[SignerRequest],
        check_ocsp: bool,
        check_crl: bool,
        validation_time: DateTime<Utc>,
    ) -> Result<X509VerificationResult, AppError> {
        let mut valid = true;
        let mut signers = Vec::with_capacity(keys.len());

        for req in keys {
            let entry =
                self.crypto
                    .read_pkcs12(&req.key, req.key_alias.as_deref(), &req.password)?;
            let validated = self
                .attach_validation_data_with_extra(
                    &entry.certificate,
                    check_ocsp,
                    check_crl,
                    &entry.chain,
                )
                .await?;
            if !validated.is_valid(validation_time, check_ocsp, check_crl) {
                valid = false;
            }
            signers.push(Some(validated.to_certificate_info(
                validation_time,
                check_ocsp,
                check_crl,
            )));
        }

        Ok(X509VerificationResult {
            status: 200,
            message: "OK".to_owned(),
            valid,
            signers,
        })
    }

    /// Lists aliases for each PKCS#12 key (`/pkcs12/aliases`).
    pub fn pkcs12_aliases(&self, keys: &[SignerRequest]) -> Result<Vec<Vec<String>>, AppError> {
        let mut out = Vec::with_capacity(keys.len());
        for req in keys {
            out.push(self.crypto.list_pkcs12_aliases(&req.key, &req.password)?);
        }
        Ok(out)
    }

    /// Signs UTF-8 `data` using a PKCS#12 `signer` (`/x509/sign`, `CertificateService.create`).
    pub fn sba_sign(&self, signer: &SignerRequest, data: &str) -> Result<SbaSignResult, AppError> {
        let entry = self
            .crypto
            .read_pkcs12(&signer.key, signer.key_alias.as_deref(), &signer.password)
            .map_err(|e| AppError::server(e.to_string()))?;

        let sig_bytes = self
            .crypto
            .sign_data(&entry.private_key, data.as_bytes())
            .map_err(|e| AppError::server(e.to_string()))?;

        Ok(SbaSignResult {
            status: 200,
            message: "OK".to_owned(),
            certificate: base64::engine::general_purpose::STANDARD.encode(&entry.certificate.der),
            signature: base64::engine::general_purpose::STANDARD.encode(&sig_bytes),
        })
    }

    /// Verifies a raw signature over UTF-8 `data` against `cert_base64` at `validation_time` (`/x509/verify`).
    pub async fn sba_verify(
        &self,
        cert_base64: &str,
        signature_base64: &str,
        data: &str,
        check_ocsp: bool,
        check_crl: bool,
        validation_time: DateTime<Utc>,
    ) -> Result<X509VerificationResult, AppError> {
        let cleaned_cert: String = cert_base64.chars().filter(|c| !c.is_whitespace()).collect();
        let cert_bytes = base64::engine::general_purpose::STANDARD
            .decode(&cleaned_cert)
            .map_err(|e| AppError::server(format!("Invalid Base64 certificate: {e}")))?;

        let Ok(cert) = self.crypto.parse_x509_pem_or_der(&cert_bytes) else {
            return Ok(X509VerificationResult {
                status: 200,
                message: messages::cert_invalid(0),
                valid: false,
                signers: vec![None],
            });
        };

        let cleaned_sig: String = signature_base64
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&cleaned_sig)
            .map_err(|e| AppError::server(format!("Invalid Base64 signature: {e}")))?;

        let sig_ok = self.crypto.verify_data(
            &cert.spki_der,
            &cert.sign_alg_oid,
            data.as_bytes(),
            &sig_bytes,
        )?;

        let validated = self
            .attach_validation_data(&cert, check_ocsp, check_crl)
            .await?;
        let cert_ok = validated.is_valid(validation_time, check_ocsp, check_crl);

        Ok(X509VerificationResult {
            status: 200,
            message: "OK".to_owned(),
            valid: sig_ok && cert_ok,
            signers: vec![Some(validated.to_certificate_info(
                validation_time,
                check_ocsp,
                check_crl,
            ))],
        })
    }
}

fn push_distinct_bytes(list: &mut Vec<Vec<u8>>, value: Vec<u8>) {
    if !list.iter().any(|existing| existing == &value) {
        list.push(value);
    }
}
