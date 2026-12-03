//! Pluggable `ServiceBackend` trait for all 20 NCANode REST operations
//! and `DefaultServiceBackend` wiring `ncanode-{kalkan,pki,cms,xml,jose,pdf}`.

use ncanode_kalkan::{DigestAlg, ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial};
use ncanode_pki::{
    AdesValidationData, CaService, CaServiceConfig, CertificateService, CrlResult, CrlService,
    CrlServiceConfig, CrlTierConfig, HttpClientConfig as PkiHttpConfig, OcspResult, OcspService,
    OcspServiceConfig, ParsedTspToken, PkiHttpClient, ReqwestHttpClient, RevocationOutcome,
    TspService, TspServiceConfig,
};
use ncanode_types::chrono::{DateTime, Utc};
use ncanode_types::{
    AdesLevel, AppError, CertificateRevocationStatus, CmsCreateRequest, CmsDataResponse,
    CmsExtendRequest, CmsResponse, CmsSignerInfo, CmsVerificationResponse, CmsVerifyRequest,
    DecodedJwt, JwsSignRequest, JwsSignResponse, JwsSignerInfo, JwsVerifyRequest,
    JwsVerifyResponse, JwtDecodeRequest, JwtDecodeResponse, JwtEncodeRequest, JwtEncodeResponse,
    NcanodeConfig, PdfExtendRequest, PdfSignRequest, PdfSignResponse, PdfSignerInfo,
    PdfVerificationResponse, PdfVerifyRequest, Pkcs12AliasesResponse, Pkcs12InfoRequest,
    RevocationCheckRequest, SbaSignRequest, SbaSignResponse, SbaVerifyRequest,
    VerificationResponse, WsseSignRequest, X509InfoRequest, XmlSignRequest, XmlSignResponse,
    XmlVerifyRequest, messages,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub type ServiceFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AppError>> + Send + 'a>>;

pub fn box_fut<'a, T, F>(fut: F) -> ServiceFuture<'a, T>
where
    F: Future<Output = Result<T, AppError>> + Send + 'a,
{
    Box::pin(fut)
}

pub fn ready_res<T: Send + 'static>(res: Result<T, AppError>) -> ServiceFuture<'static, T> {
    Box::pin(std::future::ready(res))
}

/// Unified backend interface serving all NCANode controllers (`Pkcs12`, `X509`, `Cms`, `Xml`, `Wsse`, `Jwt`, `Jws`, `Pdf`).
///
/// Per ADR-003, every verification operation receives an explicit `at: DateTime<Utc>` validation timestamp
/// produced by `self.now()` at the outer HTTP boundary (allowing deterministic fixed-date testing).
pub trait ServiceBackend: Send + Sync {
    /// Current validation clock (`Utc::now()` in production, fixed timestamp in tests).
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    /// Whether CA root/intermediate cache is warmed up (`WarmupService.isCaReady`).
    fn is_ca_ready(&self) -> bool {
        true
    }

    /// Whether CRL cache is warmed up (`WarmupService.isCrlReady`).
    fn is_crl_ready(&self) -> bool {
        true
    }

    /// Overall server readiness (`WarmupService.isReady`).
    fn is_ready(&self) -> bool {
        self.is_ca_ready() && self.is_crl_ready()
    }

    // --- PKCS#12 ---
    fn pkcs12_aliases<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
    ) -> ServiceFuture<'a, Pkcs12AliasesResponse>;

    fn pkcs12_info<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse>;

    // --- X.509 ---
    fn x509_info<'a>(
        &'a self,
        req: X509InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse>;

    fn x509_sign<'a>(&'a self, req: SbaSignRequest) -> ServiceFuture<'a, SbaSignResponse>;

    fn x509_verify<'a>(
        &'a self,
        req: SbaVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse>;

    // --- CMS / CAdES ---
    fn cms_sign<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse>;

    fn cms_sign_add<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse>;

    fn cms_extend<'a>(&'a self, req: CmsExtendRequest) -> ServiceFuture<'a, CmsResponse>;

    fn cms_verify<'a>(
        &'a self,
        req: CmsVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, CmsVerificationResponse>;

    fn cms_extract<'a>(&'a self, req: CmsVerifyRequest) -> ServiceFuture<'a, CmsDataResponse>;

    // --- XML / XAdES ---
    fn xml_sign<'a>(&'a self, req: XmlSignRequest) -> ServiceFuture<'a, XmlSignResponse>;

    fn xml_verify<'a>(
        &'a self,
        req: XmlVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse>;

    // --- WSSE ---
    fn wsse_sign<'a>(&'a self, req: WsseSignRequest) -> ServiceFuture<'a, XmlSignResponse>;

    fn wsse_verify<'a>(
        &'a self,
        req: XmlVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse>;

    // --- JWT ---
    fn jwt_encode<'a>(&'a self, req: JwtEncodeRequest) -> ServiceFuture<'a, JwtEncodeResponse>;

    fn jwt_decode<'a>(
        &'a self,
        req: JwtDecodeRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwtDecodeResponse>;

    // --- JWS ---
    fn jws_sign<'a>(&'a self, req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse>;

    fn jws_sign_add<'a>(&'a self, req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse>;

    fn jws_verify<'a>(
        &'a self,
        req: JwsVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwsVerifyResponse>;

    // --- PDF / PAdES ---
    fn pdf_sign<'a>(&'a self, req: PdfSignRequest) -> ServiceFuture<'a, PdfSignResponse>;

    fn pdf_extend<'a>(&'a self, req: PdfExtendRequest) -> ServiceFuture<'a, PdfSignResponse>;

    fn pdf_verify<'a>(
        &'a self,
        req: PdfVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, PdfVerificationResponse>;
}

/// Default production backend delegating to `ncanode-{kalkan,pki,cms,xml,jose,pdf}`.
pub struct DefaultServiceBackend {
    pub config: NcanodeConfig,
    pub crl_service: Arc<CrlService>,
    pub ca_crl_service: Arc<CrlService>,
    pub ca_service: Arc<CaService>,
    pub ocsp_service: Arc<OcspService>,
    pub tsp_service: Arc<TspService>,
    pub cert_service: Arc<CertificateService>,
    pub fixed_clock: Option<DateTime<Utc>>,
}

impl DefaultServiceBackend {
    pub fn new(config: NcanodeConfig) -> Result<Self, AppError> {
        let http_cfg = PkiHttpConfig {
            connect_timeout: Duration::from_secs(config.http_client.connect_timeout.max(1)),
            request_timeout: Duration::from_secs(config.http_client.socket_timeout.max(1)),
            user_agent: (!config.http_client.user_agent.trim().is_empty())
                .then(|| config.http_client.user_agent.clone()),
            proxy_url: config
                .http_client
                .proxy
                .is_configured()
                .then(|| config.http_client.proxy.url.clone()),
            proxy_username: config
                .http_client
                .proxy
                .has_credentials()
                .then(|| config.http_client.proxy.username.clone()),
            proxy_password: config
                .http_client
                .proxy
                .has_credentials()
                .then(|| config.http_client.proxy.password.clone()),
        };
        let http: Arc<dyn PkiHttpClient> = Arc::new(ReqwestHttpClient::new(&http_cfg)?);
        Self::with_http_client(config, http, None)
    }

    pub fn with_http_client(
        config: NcanodeConfig,
        http: Arc<dyn PkiHttpClient>,
        fixed_clock: Option<DateTime<Utc>>,
    ) -> Result<Self, AppError> {
        let cache_root = config.system.cache_path();

        let crl_cfg = CrlServiceConfig {
            full: CrlTierConfig::new(
                config.crl.enabled,
                (config.crl.ttl > 0).then_some(config.crl.ttl),
                &config.crl.url,
            ),
            delta: CrlTierConfig::new(
                config.crl.enabled && config.crl.delta.enabled,
                (config.crl.delta.ttl > 0).then_some(config.crl.delta.ttl),
                &config.crl.delta.url,
            ),
            service_type: ncanode_pki::crl::CRL_DEFAULT.to_owned(),
        };
        let crl_service = Arc::new(CrlService::new(
            cache_root.clone(),
            crl_cfg,
            Arc::clone(&http),
        ));

        let ca_crl_root = cache_root.join("ca-crl");
        let ca_crl_cfg = CrlServiceConfig {
            full: CrlTierConfig::new(
                config.ca.crl.enabled,
                (config.ca.crl.ttl > 0).then_some(config.ca.crl.ttl),
                &config.ca.crl.url,
            ),
            delta: CrlTierConfig::new(
                config.ca.crl.enabled && config.ca.crl.delta.enabled,
                (config.ca.crl.delta.ttl > 0).then_some(config.ca.crl.delta.ttl),
                &config.ca.crl.delta.url,
            ),
            service_type: ncanode_pki::crl::CRL_CA.to_owned(),
        };
        let ca_crl_service = Arc::new(CrlService::new(ca_crl_root, ca_crl_cfg, Arc::clone(&http)));

        let ca_cfg = CaServiceConfig::new(
            config.ca.enabled,
            (config.ca.ttl > 0).then_some(config.ca.ttl),
            &config.ca.url,
        );
        let ca_service = Arc::new(CaService::new(
            cache_root,
            ca_cfg,
            Arc::clone(&http),
            Some(Arc::clone(&ca_crl_service)),
        ));

        let ocsp_service = Arc::new(OcspService::new(
            OcspServiceConfig::new(&config.ocsp.url),
            Arc::clone(&http),
        ));

        let tsp_url = (!config.tsp.url.trim().is_empty()).then(|| config.tsp.url.clone());
        let tsp_service = Arc::new(TspService::new(
            TspServiceConfig::new(tsp_url, config.tsp.retries as usize),
            http,
        ));

        let cert_service = Arc::new(CertificateService::new(
            Arc::clone(&crl_service),
            Arc::clone(&ocsp_service),
            Arc::clone(&ca_service),
        ));

        Ok(Self {
            config,
            crl_service,
            ca_crl_service,
            ca_service,
            ocsp_service,
            tsp_service,
            cert_service,
            fixed_clock,
        })
    }

    pub fn with_fixed_clock(mut self, clock: DateTime<Utc>) -> Self {
        self.fixed_clock = Some(clock);
        self
    }

    /// Spawns periodic background tasks refreshing CA, full CRL, delta CRL, and CA CRL caches
    /// (matching Spring `@PostConstruct` `PeriodicTrigger` with initial delay 0).
    pub fn spawn_schedulers(&self) {
        if self.config.ca.enabled && self.config.ca.ttl > 0 {
            let ca = Arc::clone(&self.ca_service);
            let ca_crl = Arc::clone(&self.ca_crl_service);
            let ca_crl_enabled = self.config.ca.crl.enabled && self.config.ca.crl.ttl > 0;
            let period = Duration::from_secs(self.config.ca.ttl.saturating_mul(60).max(60));
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                loop {
                    ticker.tick().await;
                    let now = Utc::now();
                    if ca_crl_enabled {
                        let _ = ca_crl.update_full_cache(false, now).await;
                    }
                    if let Err(e) = ca.update_cache(false, now).await {
                        tracing::warn!("CA cache refresh failed: {e}");
                    }
                }
            });
        }

        if self.config.crl.enabled && self.config.crl.ttl > 0 {
            let crl = Arc::clone(&self.crl_service);
            let period = Duration::from_secs(self.config.crl.ttl.saturating_mul(60).max(60));
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                loop {
                    ticker.tick().await;
                    let _ = crl.update_full_cache(false, Utc::now()).await;
                }
            });
        }

        if self.config.crl.enabled && self.config.crl.delta.enabled && self.config.crl.delta.ttl > 0
        {
            let crl = Arc::clone(&self.crl_service);
            let period = Duration::from_secs(self.config.crl.delta.ttl.saturating_mul(60).max(60));
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                loop {
                    ticker.tick().await;
                    let _ = crl.update_delta_cache(false, Utc::now()).await;
                }
            });
        }
    }

    fn bridge_ctx(&self) -> PkiBridgeContext {
        PkiBridgeContext {
            rt: tokio::runtime::Handle::current(),
            cert_service: Arc::clone(&self.cert_service),
            tsp_service: Arc::clone(&self.tsp_service),
        }
    }
}

/// Synchronous-to-async bridge used inside `tokio::task::spawn_blocking` workers
/// so CPU-heavy CMS, XML/XAdES, JOSE, and PDF/PAdES operations run off the async reactor
/// while still reaching async `TspService` and `CertificateService` over the runtime handle.
#[derive(Clone)]
struct PkiBridgeContext {
    rt: tokio::runtime::Handle,
    cert_service: Arc<CertificateService>,
    tsp_service: Arc<TspService>,
}

async fn run_blocking<T, F>(f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::server(format!("Worker task panicked: {e}")))?
}

impl ncanode_cms::CmsPkiProvider for PkiBridgeContext {
    fn create_timestamp(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        let tok = self
            .rt
            .block_on(self.tsp_service.create(data, hash_alg_oid, tsa_policy_oid))?;
        Ok(tok.der)
    }

    fn collect_ades_validation_data(
        &self,
        signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        self.rt.block_on(
            self.cert_service
                .collect_ades_validation_data(signer_cert, extra_certs),
        )
    }

    fn validate_signer_certificate(
        &self,
        signer_cert: &ParsedCert,
        embedded_certs: &[ParsedCert],
        check_ocsp: bool,
        check_crl: bool,
    ) -> ncanode_cms::CertChainAndRevocation {
        let Ok(validated) = self
            .rt
            .block_on(self.cert_service.attach_validation_data_with_extra(
                signer_cert,
                check_ocsp,
                check_crl,
                embedded_certs,
            ))
        else {
            return ncanode_cms::CertChainAndRevocation {
                issuer_cert: ncanode_cms::find_issuer_in_certs(signer_cert, embedded_certs),
                revocations: Vec::new(),
                ocsp_states: Vec::new(),
                crl_state: None,
            };
        };

        let mut revocations = Vec::new();
        let mut crl_state = None;
        if let Some(ref crl) = validated.crl_status {
            revocations.push(crl.to_certificate_revocation_status());
            crl_state = Some(match crl.result {
                CrlResult::ACTIVE => ncanode_cms::OnlineRevocationState::Active,
                CrlResult::REVOKED => ncanode_cms::OnlineRevocationState::Revoked {
                    revocation_time: crl.revocation_date,
                },
            });
        }

        let mut ocsp_states = Vec::new();
        if let Some(ref ocsps) = validated.ocsp_status {
            for o in ocsps {
                revocations.push(o.to_certificate_revocation_status());
                ocsp_states.push(match o.result {
                    OcspResult::ACTIVE => ncanode_cms::OnlineRevocationState::Active,
                    OcspResult::REVOKED => ncanode_cms::OnlineRevocationState::Revoked {
                        revocation_time: o.revocation_time,
                    },
                    OcspResult::UNKOWN => ncanode_cms::OnlineRevocationState::Unknown,
                });
            }
        }

        ncanode_cms::CertChainAndRevocation {
            issuer_cert: validated.issuer,
            revocations,
            ocsp_states,
            crl_state,
        }
    }
}

impl ncanode_xml::XmlBackend for PkiBridgeContext {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(p12_base64, alias, password)
    }

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
        ncanode_kalkan::parse_x509_der(der)
    }

    fn digest(&self, alg: DigestAlg, data: &[u8]) -> Result<Vec<u8>, AppError> {
        ncanode_kalkan::digest(alg, data)
    }

    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        ncanode_kalkan::digest_by_oid(oid_or_name, data)
    }

    fn sign_data(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
        ncanode_kalkan::sign_data(key, data)
    }

    fn verify_data(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        ncanode_kalkan::verify_data(spki_der, sign_alg_oid, data, signature)
    }

    fn create_timestamp(
        &self,
        data: &[u8],
        imprint_digest_oid: &str,
        policy_oid: &str,
    ) -> Result<ParsedTspToken, AppError> {
        self.rt.block_on(
            self.tsp_service
                .create(data, imprint_digest_oid, policy_oid),
        )
    }

    fn parse_tsp_token(&self, token_der: &[u8]) -> Result<ParsedTspToken, AppError> {
        ncanode_pki::parse_tsp_token(token_der)
    }

    fn verify_timestamp(
        &self,
        token_der: &[u8],
        timestamped_data: &[u8],
    ) -> Result<Option<ParsedTspToken>, AppError> {
        let Ok(token) = ncanode_pki::parse_tsp_token(token_der) else {
            return Ok(None);
        };
        if self.tsp_service.verify(&token, timestamped_data) {
            Ok(Some(token))
        } else {
            Ok(None)
        }
    }

    fn collect_ades_validation_data(
        &self,
        signer: &ParsedCert,
        tsa_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        self.rt.block_on(
            self.cert_service
                .collect_ades_validation_data(signer, tsa_certs),
        )
    }

    fn validate_signer_cert(
        &self,
        cert: &ParsedCert,
        validation_time: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<ncanode_xml::SignerCertValidation, AppError> {
        let validated = self.rt.block_on(
            self.cert_service
                .attach_validation_data(cert, check_ocsp, check_crl),
        )?;

        let issuer_present = validated.issuer.is_some();
        let issuer_date_valid = validated
            .issuer
            .as_ref()
            .is_some_and(|iss| iss.is_date_valid(validation_time));

        let mut revocations = Vec::new();
        let mut online_crl_outcome = None;
        if let Some(ref crl) = validated.crl_status {
            revocations.push(crl.to_certificate_revocation_status());
            online_crl_outcome = Some(match crl.result {
                CrlResult::ACTIVE => RevocationOutcome::Good,
                CrlResult::REVOKED => match crl.revocation_date {
                    Some(d) if d > validation_time => RevocationOutcome::RevokedAfterSigning,
                    _ => RevocationOutcome::RevokedBeforeSigning,
                },
            });
        }

        let mut online_ocsp_outcomes = Vec::new();
        if let Some(ref ocsps) = validated.ocsp_status {
            for o in ocsps {
                revocations.push(o.to_certificate_revocation_status());
                online_ocsp_outcomes.push(match o.result {
                    OcspResult::ACTIVE => RevocationOutcome::Good,
                    OcspResult::REVOKED => match o.revocation_time {
                        Some(d) if d > validation_time => RevocationOutcome::RevokedAfterSigning,
                        _ => RevocationOutcome::RevokedBeforeSigning,
                    },
                    OcspResult::UNKOWN => RevocationOutcome::Unknown,
                });
            }
        }

        Ok(ncanode_xml::SignerCertValidation {
            issuer_present,
            issuer_date_valid,
            revocations,
            online_ocsp_outcomes,
            online_crl_outcome,
        })
    }
}

impl ncanode_jose::JoseBackend for PkiBridgeContext {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(p12_base64, alias, password)
    }

    fn sign_jws_input(
        &self,
        alg: ncanode_jose::JoseAlg,
        entry: &Pkcs12KeyEntry,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        ncanode_jose::sign_with_standard_or_kalkan(alg, &entry.private_key, signing_input)
    }

    fn verify_jws_input(
        &self,
        alg: ncanode_jose::JoseAlg,
        cert: &ParsedCert,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        ncanode_jose::verify_with_standard_or_kalkan(alg, &cert.spki_der, signing_input, signature)
    }

    fn check_certificate(
        &self,
        cert: &ParsedCert,
        extra_chain: &[ParsedCert],
        validation_time: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<(bool, Vec<CertificateRevocationStatus>), AppError> {
        if !check_ocsp && !check_crl {
            return Ok((false, Vec::new()));
        }
        let validated = self
            .rt
            .block_on(self.cert_service.attach_validation_data_with_extra(
                cert,
                check_ocsp,
                check_crl,
                extra_chain,
            ))?;
        let info = validated.to_certificate_info(validation_time, check_ocsp, check_crl);
        Ok((info.valid, info.revocations))
    }
}

impl ncanode_pdf::PdfBackend for PkiBridgeContext {
    fn create_timestamp(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        let tok = self
            .rt
            .block_on(self.tsp_service.create(data, hash_alg_oid, tsa_policy_oid))?;
        Ok(tok.der)
    }

    fn collect_ades_validation_data(
        &self,
        signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        self.rt.block_on(
            self.cert_service
                .collect_ades_validation_data(signer_cert, extra_certs),
        )
    }

    fn resolve_signer_validation(
        &self,
        signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
        best_signature_time: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<ncanode_pdf::SignerValidationContext, AppError> {
        let validated = self
            .rt
            .block_on(self.cert_service.attach_validation_data_with_extra(
                signer_cert,
                check_ocsp,
                check_crl,
                extra_certs,
            ))?;

        let crl_outcome = validated.crl_status.as_ref().map(|crl| {
            let outcome = match crl.result {
                CrlResult::ACTIVE => RevocationOutcome::Good,
                CrlResult::REVOKED => match crl.revocation_date {
                    Some(d) if d > best_signature_time => RevocationOutcome::RevokedAfterSigning,
                    _ => RevocationOutcome::RevokedBeforeSigning,
                },
            };
            (outcome, crl.to_certificate_revocation_status())
        });

        let ocsp_outcomes = validated
            .ocsp_status
            .as_ref()
            .map(|list| {
                list.iter()
                    .map(|o| {
                        let outcome = match o.result {
                            OcspResult::ACTIVE => RevocationOutcome::Good,
                            OcspResult::REVOKED => match o.revocation_time {
                                Some(d) if d > best_signature_time => {
                                    RevocationOutcome::RevokedAfterSigning
                                }
                                _ => RevocationOutcome::RevokedBeforeSigning,
                            },
                            OcspResult::UNKOWN => RevocationOutcome::Unknown,
                        };
                        (outcome, o.to_certificate_revocation_status())
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(ncanode_pdf::SignerValidationContext {
            issuer_cert: validated.issuer,
            ocsp_outcomes,
            crl_outcome,
        })
    }
}

pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode_stripped(s: &str) -> Result<Vec<u8>, AppError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let filtered: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    if !filtered.len().is_multiple_of(4) {
        return Err(AppError::client(messages::KEY_INVALID_BASE64));
    }

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    let (quads, _) = filtered.as_chunks::<4>();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = (idx + 1) * 4 == filtered.len();
        let pad = if quad[3] == b'=' {
            if !is_last {
                return Err(AppError::client(messages::KEY_INVALID_BASE64));
            }
            if quad[2] == b'=' { 2 } else { 1 }
        } else {
            if quad[2] == b'=' {
                return Err(AppError::client(messages::KEY_INVALID_BASE64));
            }
            0
        };

        let c0 = val(quad[0]).ok_or_else(|| AppError::client(messages::KEY_INVALID_BASE64))?;
        let c1 = val(quad[1]).ok_or_else(|| AppError::client(messages::KEY_INVALID_BASE64))?;
        let c2 = if pad >= 2 {
            0
        } else {
            val(quad[2]).ok_or_else(|| AppError::client(messages::KEY_INVALID_BASE64))?
        };
        let c3 = if pad >= 1 {
            0
        } else {
            val(quad[3]).ok_or_else(|| AppError::client(messages::KEY_INVALID_BASE64))?
        };

        let triple =
            (u32::from(c0) << 18) | (u32::from(c1) << 12) | (u32::from(c2) << 6) | u32::from(c3);
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn to_legacy_signer(s: &ncanode_types::SignerRequest) -> ncanode_types::SignerRequest {
    s.clone()
}

fn map_cms_signer_info(s: ncanode_cms::CmsSignerInfo) -> CmsSignerInfo {
    CmsSignerInfo {
        certificates: s.certificates,
        tsp: s.tsp,
        ades_level: s.ades_level,
        best_signature_time: s.best_signature_time,
        status: s.status,
        sub_indication: s.sub_indication,
        message: s.message,
    }
}

fn map_xml_verify_result(r: ncanode_xml::XmlVerifyResult) -> VerificationResponse {
    VerificationResponse {
        status: 200,
        message: "OK".to_owned(),
        valid: r.valid,
        signers: r.signers.into_iter().map(Some).collect(),
        ades_level: r.ades_level,
        signature_timestamp: r.signature_timestamp,
        best_signature_time: r.best_signature_time,
        ades_status: r.ades_status,
        ades_sub_indication: r.ades_sub_indication,
    }
}

fn map_pdf_signer_info(s: ncanode_pdf::PdfSignerInfo) -> PdfSignerInfo {
    PdfSignerInfo {
        valid: s.valid,
        reason: s.reason,
        location: s.location,
        contact_info: s.contact_info,
        sign_date: s.sign_date,
        certificate: s.certificate,
        signature_algorithm: s.signature_algorithm,
        digest_algorithm: s.digest_algorithm,
        ades_level: s.ades_level,
        tsp: s.tsp,
        best_signature_time: s.best_signature_time,
        status: s.status,
        sub_indication: s.sub_indication,
    }
}

impl ServiceBackend for DefaultServiceBackend {
    fn now(&self) -> DateTime<Utc> {
        self.fixed_clock.unwrap_or_else(Utc::now)
    }

    fn is_ca_ready(&self) -> bool {
        self.ca_service.is_cache_ready()
    }

    fn is_crl_ready(&self) -> bool {
        self.crl_service.is_cache_ready()
    }

    fn pkcs12_aliases<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
    ) -> ServiceFuture<'a, Pkcs12AliasesResponse> {
        let cert_svc = Arc::clone(&self.cert_service);
        box_fut(async move {
            let aliases = run_blocking(move || cert_svc.pkcs12_aliases(&req.keys)).await?;
            Ok(Pkcs12AliasesResponse::ok(aliases))
        })
    }

    fn pkcs12_info<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let cert_svc = Arc::clone(&self.cert_service);
        box_fut(async move {
            let res = cert_svc
                .pkcs12_info(&req.keys, req.check_ocsp(), req.check_crl(), at)
                .await?;
            Ok(VerificationResponse::with_optional_certs(
                res.valid,
                res.signers,
                res.message,
            ))
        })
    }

    fn x509_info<'a>(
        &'a self,
        req: X509InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let cert_svc = Arc::clone(&self.cert_service);
        box_fut(async move {
            let res = cert_svc
                .x509_info(&req.certs, req.check_ocsp(), req.check_crl(), at)
                .await?;
            Ok(VerificationResponse::with_optional_certs(
                res.valid,
                res.signers,
                res.message,
            ))
        })
    }

    fn x509_sign<'a>(&'a self, req: SbaSignRequest) -> ServiceFuture<'a, SbaSignResponse> {
        let cert_svc = Arc::clone(&self.cert_service);
        box_fut(async move {
            let res = run_blocking(move || cert_svc.sba_sign(&req.signer, &req.data)).await?;
            Ok(SbaSignResponse::ok(res.certificate, res.signature))
        })
    }

    fn x509_verify<'a>(
        &'a self,
        req: SbaVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let cert_svc = Arc::clone(&self.cert_service);
        box_fut(async move {
            let res = cert_svc
                .sba_verify(
                    &req.certificate,
                    &req.signature,
                    &req.data,
                    req.check_ocsp(),
                    req.check_crl(),
                    at,
                )
                .await?;
            Ok(VerificationResponse::with_optional_certs(
                res.valid,
                res.signers,
                res.message,
            ))
        })
    }

    fn cms_sign<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse> {
        let ctx = self.bridge_ctx();
        let signing_time = self.now();
        box_fut(async move {
            let params = ncanode_cms::CmsCreateParams {
                cms: req.cms,
                data: req.data,
                signers: req.signers.iter().map(to_legacy_signer).collect(),
                with_tsp: req.with_tsp,
                tsa_policy: req.tsa_policy,
                detached: req.detached,
                cades_level: req.cades_level,
            };
            let cms = run_blocking(move || {
                ncanode_cms::cms_sign(&params, signing_time, &ncanode_cms::DefaultCmsCrypto, &ctx)
            })
            .await?;
            Ok(CmsResponse::ok(cms))
        })
    }

    fn cms_sign_add<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse> {
        let ctx = self.bridge_ctx();
        let signing_time = self.now();
        box_fut(async move {
            let params = ncanode_cms::CmsCreateParams {
                cms: req.cms,
                data: req.data,
                signers: req.signers.iter().map(to_legacy_signer).collect(),
                with_tsp: req.with_tsp,
                tsa_policy: req.tsa_policy,
                detached: req.detached,
                cades_level: req.cades_level,
            };
            let cms = run_blocking(move || {
                ncanode_cms::cms_add_signers(
                    &params,
                    signing_time,
                    &ncanode_cms::DefaultCmsCrypto,
                    &ctx,
                )
            })
            .await?;
            Ok(CmsResponse::ok(cms))
        })
    }

    fn cms_extend<'a>(&'a self, req: CmsExtendRequest) -> ServiceFuture<'a, CmsResponse> {
        if !req.cades_level.is_at_least(AdesLevel::T) {
            return ready_res(Err(AppError::client(
                "CAdES extension requires at least level T, LT, or LTA",
            )));
        }
        let ctx = self.bridge_ctx();
        box_fut(async move {
            let params = ncanode_cms::CmsExtendParams {
                cms: req.cms,
                data: req.data,
                cades_level: req.cades_level,
                tsa_policy: req.tsa_policy,
            };
            let cms = run_blocking(move || {
                ncanode_cms::cms_extend(&params, &ncanode_cms::DefaultCmsCrypto, &ctx)
            })
            .await?;
            Ok(CmsResponse::ok(cms))
        })
    }

    fn cms_verify<'a>(
        &'a self,
        req: CmsVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, CmsVerificationResponse> {
        let ctx = self.bridge_ctx();
        let check_ocsp = req.check_ocsp();
        let check_crl = req.check_crl();
        box_fut(async move {
            let res = run_blocking(move || {
                ncanode_cms::cms_verify(
                    &req.cms,
                    req.data.as_deref(),
                    check_ocsp,
                    check_crl,
                    at,
                    &ncanode_cms::DefaultCmsCrypto,
                    &ctx,
                )
            })
            .await?;
            Ok(CmsVerificationResponse::ok(
                res.valid,
                res.signers.into_iter().map(map_cms_signer_info).collect(),
            ))
        })
    }

    fn cms_extract<'a>(&'a self, req: CmsVerifyRequest) -> ServiceFuture<'a, CmsDataResponse> {
        box_fut(async move {
            let data_b64 = run_blocking(move || ncanode_cms::cms_extract(&req.cms)).await?;
            Ok(CmsDataResponse::ok(data_b64))
        })
    }

    fn xml_sign<'a>(&'a self, req: XmlSignRequest) -> ServiceFuture<'a, XmlSignResponse> {
        let ctx = self.bridge_ctx();
        let signing_time = self.now();
        box_fut(async move {
            let opts = ncanode_xml::XmlSignOptions {
                xml: req.xml,
                signers: req.signers,
                clear_signatures: req.clear_signatures,
                trim_xml: req.trim_xml,
                xades_level: req.xades_level,
                tsa_policy: req.tsa_policy,
            };
            let xml =
                run_blocking(move || ncanode_xml::xml_sign(&opts, signing_time, &ctx)).await?;
            Ok(XmlSignResponse::ok(xml))
        })
    }

    fn xml_verify<'a>(
        &'a self,
        req: XmlVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let ctx = self.bridge_ctx();
        let check_ocsp = req.check_ocsp();
        let check_crl = req.check_crl();
        box_fut(async move {
            let res = run_blocking(move || {
                ncanode_xml::xml_verify(&req.xml, check_ocsp, check_crl, at, &ctx)
            })
            .await?;
            Ok(map_xml_verify_result(res))
        })
    }

    fn wsse_sign<'a>(&'a self, req: WsseSignRequest) -> ServiceFuture<'a, XmlSignResponse> {
        let ctx = self.bridge_ctx();
        box_fut(async move {
            let opts = ncanode_xml::WsseSignOptions {
                xml: req.xml,
                key: req.key,
                password: req.password,
                key_alias: req.key_alias,
                trim_xml: req.trim_xml,
                token_mode: ncanode_xml::WsseTokenMode::default(),
            };
            let xml = run_blocking(move || ncanode_xml::wsse_sign(&opts, &ctx)).await?;
            Ok(XmlSignResponse::ok(xml))
        })
    }

    fn wsse_verify<'a>(
        &'a self,
        req: XmlVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let ctx = self.bridge_ctx();
        let check_ocsp = req.check_ocsp();
        let check_crl = req.check_crl();
        box_fut(async move {
            let res = run_blocking(move || {
                ncanode_xml::wsse_verify(&req.xml, check_ocsp, check_crl, at, &ctx)
            })
            .await?;
            Ok(map_xml_verify_result(res))
        })
    }

    fn jwt_encode<'a>(&'a self, req: JwtEncodeRequest) -> ServiceFuture<'a, JwtEncodeResponse> {
        let ctx = Arc::new(self.bridge_ctx());
        box_fut(async move {
            let jose_req = ncanode_jose::JwtEncodeRequest {
                jwt: ncanode_jose::JwtRequest {
                    header: ncanode_jose::JwtHeader::new(req.jwt.header.alg, req.jwt.header.typ),
                    payload: ncanode_jose::JwtPayload {
                        claims: req.jwt.payload.claims,
                    },
                },
                key: req.key,
                password: req.password,
                key_alias: req.key_alias,
                include_x5c: false,
            };
            let res =
                run_blocking(move || ncanode_jose::JoseService::new(ctx).jwt_encode(&jose_req))
                    .await?;
            Ok(JwtEncodeResponse::ok(res.jwt))
        })
    }

    fn jwt_decode<'a>(
        &'a self,
        req: JwtDecodeRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwtDecodeResponse> {
        let ctx = Arc::new(self.bridge_ctx());
        box_fut(async move {
            let jose_req = ncanode_jose::JwtDecodeRequest {
                jwt: req.jwt,
                key: req.key,
            };
            let res =
                run_blocking(move || ncanode_jose::JoseService::new(ctx).jwt_decode(&jose_req, at))
                    .await?;
            Ok(JwtDecodeResponse::ok(
                res.valid,
                DecodedJwt {
                    header: res.jwt.header,
                    payload: res.jwt.payload,
                },
            ))
        })
    }

    fn jws_sign<'a>(&'a self, req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse> {
        let ctx = Arc::new(self.bridge_ctx());
        box_fut(async move {
            let jose_req = ncanode_jose::JwsSignRequest {
                jws: req.jws,
                payload: req.payload,
                detached: req.detached,
                typ: req.typ,
                signers: req
                    .signers
                    .into_iter()
                    .map(|s| ncanode_jose::JwsSignerRequest {
                        alg: s.alg,
                        key: s.key,
                        password: s.password,
                        key_alias: s.key_alias,
                    })
                    .collect(),
            };
            let res = run_blocking(move || ncanode_jose::JoseService::new(ctx).jws_sign(&jose_req))
                .await?;
            Ok(JwsSignResponse::ok(res.jws))
        })
    }

    fn jws_sign_add<'a>(&'a self, req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse> {
        let ctx = Arc::new(self.bridge_ctx());
        box_fut(async move {
            let jose_req = ncanode_jose::JwsSignRequest {
                jws: req.jws,
                payload: req.payload,
                detached: req.detached,
                typ: req.typ,
                signers: req
                    .signers
                    .into_iter()
                    .map(|s| ncanode_jose::JwsSignerRequest {
                        alg: s.alg,
                        key: s.key,
                        password: s.password,
                        key_alias: s.key_alias,
                    })
                    .collect(),
            };
            let res = run_blocking(move || {
                ncanode_jose::JoseService::new(ctx).jws_add_signers(&jose_req)
            })
            .await?;
            Ok(JwsSignResponse::ok(res.jws))
        })
    }

    fn jws_verify<'a>(
        &'a self,
        req: JwsVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwsVerifyResponse> {
        let ctx = Arc::new(self.bridge_ctx());
        box_fut(async move {
            let jose_req = ncanode_jose::JwsVerifyRequest {
                jws: req.jws,
                payload: req.payload,
                revocation_check: req.revocation_check.into_iter().collect(),
            };
            let res =
                run_blocking(move || ncanode_jose::JoseService::new(ctx).jws_verify(&jose_req, at))
                    .await?;
            let signers = res
                .signers
                .into_iter()
                .map(|s| JwsSignerInfo {
                    valid: s.valid,
                    header: s.header,
                    certificate: Some(s.certificate),
                })
                .collect();
            Ok(JwsVerifyResponse::ok(res.valid, signers, res.payload))
        })
    }

    fn pdf_sign<'a>(&'a self, req: PdfSignRequest) -> ServiceFuture<'a, PdfSignResponse> {
        let ctx = self.bridge_ctx();
        let signing_time = self.now();
        box_fut(async move {
            let pdf_req = ncanode_pdf::PdfSignRequest {
                pdf: req.pdf,
                signers: req
                    .signers
                    .into_iter()
                    .map(|s| ncanode_pdf::PdfSignerEntry {
                        reason: s.reason,
                        location: s.location,
                        contact_info: s.contact_info,
                        signer: s.signer,
                    })
                    .collect(),
                with_tsp: req.with_tsp,
                tsa_policy: req.tsa_policy,
                pades_level: req.pades_level,
            };
            let res =
                run_blocking(move || ncanode_pdf::pdf_sign(&ctx, &pdf_req, signing_time)).await?;
            Ok(PdfSignResponse::ok(res.pdf))
        })
    }

    fn pdf_extend<'a>(&'a self, req: PdfExtendRequest) -> ServiceFuture<'a, PdfSignResponse> {
        if !req.pades_level.is_at_least(AdesLevel::LT) {
            return ready_res(Err(AppError::client(
                "PAdES extension supports only LT and LTA; sign at B or T level",
            )));
        }
        let ctx = self.bridge_ctx();
        box_fut(async move {
            let pdf_req = ncanode_pdf::PdfExtendRequest {
                pdf: req.pdf,
                pades_level: req.pades_level,
                tsa_policy: req.tsa_policy,
            };
            let res = run_blocking(move || ncanode_pdf::pdf_extend(&ctx, &pdf_req)).await?;
            Ok(PdfSignResponse::ok(res.pdf))
        })
    }

    fn pdf_verify<'a>(
        &'a self,
        req: PdfVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, PdfVerificationResponse> {
        let ctx = self.bridge_ctx();
        box_fut(async move {
            let pdf_req = ncanode_pdf::PdfVerifyRequest {
                pdf: req.pdf,
                revocation_check: req.revocation_check.into_iter().collect(),
            };
            let res = run_blocking(move || ncanode_pdf::pdf_verify(&ctx, &pdf_req, at)).await?;
            Ok(PdfVerificationResponse::ok(
                res.valid,
                res.signers.into_iter().map(map_pdf_signer_info).collect(),
            ))
        })
    }
}
