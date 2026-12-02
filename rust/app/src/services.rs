//! Pluggable `ServiceBackend` trait for all 20 NCANode REST operations
//! and `DefaultServiceBackend` wiring `ncanode-{kalkan,pki,cms,xml,jose,pdf}`.

use ncanode_types::chrono::{DateTime, Utc};
use ncanode_types::{
    AdesLevel, AppError, CmsCreateRequest, CmsDataResponse, CmsExtendRequest, CmsResponse,
    CmsVerificationResponse, CmsVerifyRequest, JwsSignRequest, JwsSignResponse, JwsVerifyRequest,
    JwsVerifyResponse, JwtDecodeRequest, JwtDecodeResponse, JwtEncodeRequest, JwtEncodeResponse,
    NcanodeConfig, PdfExtendRequest, PdfSignRequest, PdfSignResponse, PdfVerificationResponse,
    PdfVerifyRequest, Pkcs12AliasesResponse, Pkcs12InfoRequest, RevocationCheckRequest,
    SbaSignRequest, SbaSignResponse, SbaVerifyRequest, VerificationResponse, WsseSignRequest,
    X509InfoRequest, XmlSignRequest, XmlSignResponse, XmlVerifyRequest, messages,
};
use std::future::Future;
use std::pin::Pin;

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
}

impl DefaultServiceBackend {
    pub fn new(config: NcanodeConfig) -> Result<Self, AppError> {
        Ok(Self { config })
    }
}

pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

impl ServiceBackend for DefaultServiceBackend {
    fn pkcs12_aliases<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
    ) -> ServiceFuture<'a, Pkcs12AliasesResponse> {
        box_fut(async move {
            let mut aliases = Vec::with_capacity(req.keys.len());
            for key in &req.keys {
                aliases.push(ncanode_kalkan::list_pkcs12_aliases(
                    &key.key,
                    &key.password,
                )?);
            }
            Ok(Pkcs12AliasesResponse::ok(aliases))
        })
    }

    fn pkcs12_info<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        box_fut(async move {
            let _check_ocsp = req.check_ocsp();
            let _check_crl = req.check_crl();
            let mut all_valid = true;
            let mut certs = Vec::with_capacity(req.keys.len());
            for key in &req.keys {
                let entry =
                    ncanode_kalkan::read_pkcs12(&key.key, key.key_alias.as_deref(), &key.password)?;
                let valid = entry.certificate.is_date_valid(at);
                if !valid {
                    all_valid = false;
                }
                certs.push(entry.certificate.to_certificate_info(valid, Vec::new()));
            }
            Ok(VerificationResponse::from_certs(all_valid, certs))
        })
    }

    fn x509_info<'a>(
        &'a self,
        req: X509InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        box_fut(async move {
            if req.certs.is_empty() {
                return Ok(VerificationResponse::from_certs(false, Vec::new()));
            }
            let mut all_valid = true;
            let mut message = "OK".to_string();
            let mut certs = Vec::with_capacity(req.certs.len());

            for (idx, cert_b64) in req.certs.iter().enumerate() {
                let Ok(raw) = base64_decode_stripped(cert_b64) else {
                    message = messages::cert_invalid(idx);
                    all_valid = false;
                    certs.push(None);
                    continue;
                };
                match ncanode_kalkan::parse_x509_pem_or_der(&raw) {
                    Ok(parsed) => {
                        let valid = parsed.is_date_valid(at);
                        if !valid {
                            all_valid = false;
                        }
                        certs.push(Some(parsed.to_certificate_info(valid, Vec::new())));
                    }
                    Err(_) => {
                        message = messages::cert_invalid(idx);
                        all_valid = false;
                        certs.push(None);
                    }
                }
            }
            Ok(VerificationResponse::with_optional_certs(
                all_valid, certs, message,
            ))
        })
    }

    fn x509_sign<'a>(&'a self, req: SbaSignRequest) -> ServiceFuture<'a, SbaSignResponse> {
        box_fut(async move {
            let entry = ncanode_kalkan::read_pkcs12(
                &req.signer.key,
                req.signer.key_alias.as_deref(),
                &req.signer.password,
            )?;
            let sig_bytes = ncanode_kalkan::sign_data(&entry.private_key, req.data.as_bytes())?;
            Ok(SbaSignResponse::ok(
                base64_encode(&entry.certificate.der),
                base64_encode(&sig_bytes),
            ))
        })
    }

    fn x509_verify<'a>(
        &'a self,
        req: SbaVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        box_fut(async move {
            let Ok(raw_cert) = base64_decode_stripped(&req.certificate) else {
                return Ok(VerificationResponse::with_optional_certs(
                    false,
                    vec![None],
                    messages::cert_invalid(0),
                ));
            };
            let Ok(cert) = ncanode_kalkan::parse_x509_pem_or_der(&raw_cert) else {
                return Ok(VerificationResponse::with_optional_certs(
                    false,
                    vec![None],
                    messages::cert_invalid(0),
                ));
            };
            let sig_bytes = base64_decode_stripped(&req.signature)?;
            let sig_ok = ncanode_kalkan::verify_data(
                &cert.spki_der,
                &cert.sign_alg_oid,
                req.data.as_bytes(),
                &sig_bytes,
            )?;
            let cert_valid = cert.is_date_valid(at);
            let info = cert.to_certificate_info(cert_valid, Vec::new());
            Ok(VerificationResponse::from_certs(
                sig_ok && cert_valid,
                vec![info],
            ))
        })
    }

    fn cms_sign<'a>(&'a self, _req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse> {
        ready_res(Err(AppError::server(
            "CMS sign backend pending crate merge",
        )))
    }

    fn cms_sign_add<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse> {
        if req.cades_level.is_some() {
            return ready_res(Err(AppError::client(
                "CAdES profile is not supported on /cms/sign/add; use /cms/extend after co-signing",
            )));
        }
        ready_res(Err(AppError::server(
            "CMS co-sign backend pending crate merge",
        )))
    }

    fn cms_extend<'a>(&'a self, req: CmsExtendRequest) -> ServiceFuture<'a, CmsResponse> {
        if !req.cades_level.is_at_least(AdesLevel::T) {
            return ready_res(Err(AppError::client(
                "CAdES extension requires at least level T, LT, or LTA",
            )));
        }
        ready_res(Err(AppError::server(
            "CMS extend backend pending crate merge",
        )))
    }

    fn cms_verify<'a>(
        &'a self,
        _req: CmsVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, CmsVerificationResponse> {
        let _ = ncanode_pki::detect_ades_level(false, false, false);
        ready_res(Err(AppError::server(
            "CMS verify backend pending crate merge",
        )))
    }

    fn cms_extract<'a>(&'a self, req: CmsVerifyRequest) -> ServiceFuture<'a, CmsDataResponse> {
        box_fut(async move {
            let bytes = ncanode_cms::extract_cms_data(&req.cms)?;
            Ok(CmsDataResponse::ok(base64_encode(&bytes)))
        })
    }

    fn xml_sign<'a>(&'a self, req: XmlSignRequest) -> ServiceFuture<'a, XmlSignResponse> {
        box_fut(async move {
            let _ = ncanode_xml::canonicalize_exclusive(&req.xml)?;
            Err(AppError::server("XML sign backend pending crate merge"))
        })
    }

    fn xml_verify<'a>(
        &'a self,
        req: XmlVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        box_fut(async move {
            let _ = ncanode_xml::canonicalize_exclusive(&req.xml)?;
            Err(AppError::server("XML verify backend pending crate merge"))
        })
    }

    fn wsse_sign<'a>(&'a self, req: WsseSignRequest) -> ServiceFuture<'a, XmlSignResponse> {
        box_fut(async move {
            let _ = ncanode_xml::canonicalize_exclusive(&req.xml)?;
            Err(AppError::server("WSSE sign backend pending crate merge"))
        })
    }

    fn wsse_verify<'a>(
        &'a self,
        req: XmlVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        box_fut(async move {
            let _ = ncanode_xml::canonicalize_exclusive(&req.xml)?;
            Err(AppError::server("WSSE verify backend pending crate merge"))
        })
    }

    fn jwt_encode<'a>(&'a self, req: JwtEncodeRequest) -> ServiceFuture<'a, JwtEncodeResponse> {
        box_fut(async move {
            let _alg = ncanode_jose::supported_jose_alg(&req.jwt.header.alg)?;
            Err(AppError::server("JWT encode backend pending crate merge"))
        })
    }

    fn jwt_decode<'a>(
        &'a self,
        _req: JwtDecodeRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwtDecodeResponse> {
        ready_res(Err(AppError::server(
            "JWT decode backend pending crate merge",
        )))
    }

    fn jws_sign<'a>(&'a self, req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse> {
        box_fut(async move {
            if req.payload.is_none() {
                return Err(AppError::client("payload argument not specified"));
            }
            for s in &req.signers {
                ncanode_jose::supported_jose_alg(&s.alg)?;
            }
            Err(AppError::server("JWS sign backend pending crate merge"))
        })
    }

    fn jws_sign_add<'a>(&'a self, req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse> {
        box_fut(async move {
            if !req.jws.as_ref().is_some_and(|v| v.is_object()) {
                return Err(AppError::client("jws argument not specified"));
            }
            for s in &req.signers {
                ncanode_jose::supported_jose_alg(&s.alg)?;
            }
            Err(AppError::server("JWS co-sign backend pending crate merge"))
        })
    }

    fn jws_verify<'a>(
        &'a self,
        req: JwsVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwsVerifyResponse> {
        if !req.jws.is_object() {
            return ready_res(Err(AppError::client("jws argument not specified")));
        }
        ready_res(Err(AppError::server(
            "JWS verify backend pending crate merge",
        )))
    }

    fn pdf_sign<'a>(&'a self, req: PdfSignRequest) -> ServiceFuture<'a, PdfSignResponse> {
        box_fut(async move {
            let pdf_bytes = base64_decode_stripped(&req.pdf)?;
            ncanode_pdf::verify_pdf_placeholder(&pdf_bytes)?;
            Err(AppError::server("PDF sign backend pending crate merge"))
        })
    }

    fn pdf_extend<'a>(&'a self, req: PdfExtendRequest) -> ServiceFuture<'a, PdfSignResponse> {
        if !req.pades_level.is_at_least(AdesLevel::LT) {
            return ready_res(Err(AppError::client(
                "PAdES extension supports only LT and LTA; sign at B or T level",
            )));
        }
        ready_res(Err(AppError::server(
            "PDF extend backend pending crate merge",
        )))
    }

    fn pdf_verify<'a>(
        &'a self,
        req: PdfVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, PdfVerificationResponse> {
        box_fut(async move {
            let pdf_bytes = base64_decode_stripped(&req.pdf)?;
            ncanode_pdf::verify_pdf_placeholder(&pdf_bytes)?;
            Err(AppError::server("PDF verify backend pending crate merge"))
        })
    }
}
