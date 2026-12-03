//! Comprehensive deterministic test suite for `ncanode-pki`.
//!
//! Per ADR-003 and AGENTS.md, NO test in this suite calls `Utc::now()` — every date/time
//! validation uses fixed, deterministic `DateTime<Utc>` constants.

#![allow(clippy::type_complexity)]

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
use ncanode_pki::asn1::{
    DerCursor, TAG_ENUMERATED, TAG_GENERALIZED_TIME, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    TAG_SET, TAG_UTC_TIME, decode_oid, encode_alg_id_with_null, encode_boolean, encode_der_uint,
    encode_octet_string, encode_oid_tlv, encode_sequence, encode_tlv, read_single_tlv,
};
use ncanode_pki::crl::{CRL_CACHE_DELTA_DIR_NAME, CRL_CACHE_FULL_DIR_NAME, CRL_DEFAULT};
use ncanode_pki::http::{HttpFuture, atomic_write_via_part};
use ncanode_pki::{
    AdesVerifier, CaService, CaServiceConfig, CertificateService, CrlIndex, CrlReason, CrlResult,
    CrlService, CrlServiceConfig, CrlStatus, CrlTierConfig, CryptoProvider, EmbeddedRevocation,
    KalkanCryptoProvider, OcspCertStatus, OcspHashAlg, OcspResult, OcspService, OcspServiceConfig,
    ParsedCrl, PkiHttpClient, RevocationOutcome, TspService, TspServiceConfig,
    ValidatedCertificate, build_ocsp_cert_id_der, build_ocsp_request, build_ocsp_request_with_alg,
    build_tsp_request, copy_stream_bounded, detect_ades_level, ensure_full_ocsp_response_der,
    evaluate_ocsp_response, hashing_algorithm_by_oid, parse_ocsp_response, parse_tsp_response,
    parse_tsp_token, read_stream_bounded, sha1_hex_upper, url_map,
};
use ncanode_types::{AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, SignerRequest};

const NCA_2004_GOST_CERT_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tDQpNSUlDOVRDQ0FwK2dBd0lCQWdJVUVqYm84V0dSSTlIcGJ3RGxaNUg0VmVMY3RGY3dEUVlKS29NT0F3b0JBUUVDDQpCUUF3TnpFb01DWUdBMVVFQXd3ZjBKM1FsZENUMEliUWw5Q1QwSVlnMEpyUW5pQlVSVk5VSUNoSFQxTlVLVEVMDQpNQWtHQTFVRUJoTUNTMW93SGhjTk1Ua3dNekUwTVRFek5EQTNXaGNOTWpRd016RXlNVEV6TkRBM1dqQXVNUXN3DQpDUVlEVlFRR0V3SkxXakVmTUIwR0ExVUVBd3dXMHJEUW10Q2VJRE11TUNBb1IwOVRWQ0JVUlZOVUtUQnNNQ1VHDQpDU3FERGdNS0FRRUJBVEFZQmdvcWd3NERDZ0VCQVFFQkJnb3FndzREQ2dFREFRRUFBME1BQkVCMStDRVFJb0FDDQpTYjlDdWovcElNTm0zWjBpbk1SS01rQmplVXdzaWZkYVJ3V3BVNmRQUWZER0ZoNnVHMEVSUGtZNHN6MEZCVWpoDQprZGhtVlFBT3lUcjBvNElCZWpDQ0FYWXdIUVlEVlIwT0JCWUVGQWUrMGh4Z0NFUldzQ2NWNkZjM1EwZTcxMVJRDQpNSElHQTFVZEl3UnJNR21BRkFMSDVQb3lPakRjL1pBczJYWWVJeTRvL1dhQW9UdWtPVEEzTVNnd0pnWURWUVFEDQpEQi9RbmRDVjBKUFFodENYMEpQUWhpRFFtdENlSUZSRlUxUWdLRWRQVTFRcE1Rc3dDUVlEVlFRR0V3SkxXb0lVDQpBc2ZrK2pJNk1OejlrQ3paZGg0akxpajlab0F3RHdZRFZSMFRBUUgvQkFVd0F3RUIvekFPQmdOVkhROEJBZjhFDQpCQU1DQVFZd1NnWUlLd1lCQlFVSEFRRUVQakE4TURvR0NDc0dBUVVGQnpBQ2hpNW9kSFJ3T2k4dmRHVnpkQzV3DQphMmt1WjI5MkxtdDZMMk5sY25RdmNtOXZkRjluYjNOMFgzUmxjM1F1WTJWeU1Ea0dBMVVkSUFReU1EQXdMZ1lIDQpLb01PQXdNQkFUQWpNQ0VHQ0NzR0FRVUZCd0lCRmhWb2RIUndPaTh2Y0d0cExtZHZkaTVyZWk5amNITXdPUVlEDQpWUjBmQkRJd01EQXVvQ3lnS29Zb2FIUjBjRG92TDNSbGMzUXVjR3RwTG1kdmRpNXJlaTlqY213dmNtOXZkRjluDQpiM04wTG1OeWJEQU5CZ2txZ3c0RENnRUJBUUlGQUFOQkFNN0E3NHF2TmRzS0hqTTZUYVU5eW1WczdBMlhPc0NIDQpLVEdMS2cxeE5kOUdkZllDWCszeUJHSVRHdkorU25FUG9UZW5lbVFJbmRnY1ErMWhqNERqZUgwPQ0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQ0K";
const NCA_2004_RSA_CERT_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tDQpNSUlHYWpDQ0JGS2dBd0lCQWdJVVJTcGtOMkVjR0QrL0hzV2h1a2tnM1hJVWlwc3dEUVlKS29aSWh2Y05BUUVMDQpCUUF3TmpFbk1DVUdBMVVFQXd3ZTBKM1FsZENUMEliUWw5Q1QwSVlnMEpyUW5pQlVSVk5VSUNoU1UwRXBNUXN3DQpDUVlEVlFRR0V3SkxXakFlRncweE9UQXpNVFV3TXpReU1UZGFGdzB5TkRBek1UTXdNelF5TVRkYU1DMHhDekFKDQpCZ05WQkFZVEFrdGFNUjR3SEFZRFZRUUREQlhTc05DYTBKNGdNeTR3SUNoU1UwRWdWRVZUVkNrd2dnSWlNQTBHDQpDU3FHU0liM0RRRUJBUVVBQTRJQ0R3QXdnZ0lLQW9JQ0FRRFUyL1ZFSGZhQThJbXoyY0puK3FpcTR2Q3FOTmNLDQpnQ280Mm1MVDJhbHJJajhlajM0TytZNytHMWR5VGVmZlZZUWpHakRnTHB0V292Z1RSMVBkbWN5SnNGeDJkTGJJDQp0bk9PRUF6OUFTNnpUM1JVY3RnaXU5T0dDbFM2SXptOUx1RTUxMzRKYmpVZjFlVXFCNVo0ekx6RTBncXJ1MGV6DQpvWmoxdVNDVTRvRnZRd0dKcjhqZDZIczNxR3N4cGRHQWxMSTN3WHVqTkdWK1JFWGdNRGdGSW50MUhrdS81UHBTDQpndlJFMFVYYVF3NHQ1MEsrU2gxN1loWkJ4YnMyMk5nNER2d2VrYS9BYXI3QVFFSGZmOCtUcWgzdzZUUDRhV1BDDQpJUnRpcHhqYVVjNWtHVjYzRXc5OVQ5RmxscEt0ZVh2d1VRSEUxclRDSThxL01QcS82MElBbWJ2SnBDRk4zamtMDQpVakZWRE15SCtCbFhRNFJiMFRqU1VPdndHMlpoMTZJOWhPVmlZQWdBbVozWWdjNElyTy9XSFlWUVpjLzQ3bDNBDQpHSWR4UWlaUFppdDhMWWVLUnViZ1NOdGxUUGd3RXRvaUpQQkE1eENPQzhkNGhoZWtJaUtMNlZYVWVnUk9ra0QyDQpzbXlTalREZGNybks5Y0lkQi8vZ2RPOVJMZ053b2xpK09IQ3VSdXdNQVdudXdOUVNLWnVReVhyT25ETy9RcndsDQptalpIa2JtT2IwcUlpdHBGRFg3aTh0cmdyNy9hTXlxUUQvTVUvcmpLNEtNVzR0em9XUzJmanZhSk5ZSUZGZERxDQpDSzBIUEd0aWh5RDU1R1M5WGplV2FieTBlRHFNOU9VSHZud1J6N1RpUDlYejJSSGxBZXRkV081YTN4c0dzckNDDQp2OTE0RmFub3A5Ymtsd0lEQVFBQm80SUJkekNDQVhNd0hRWURWUjBPQkJZRUZLYU1Gak44dU9nMVp3WStYa0ZYDQpWYUt2TkZCb01IRUdBMVVkSXdScU1HaUFGTlBIZmYrc292VU93V01aVzYvK2NuZFhzanppb1Rxa09EQTJNU2N3DQpKUVlEVlFRRERCN1FuZENWMEpQUWh0Q1gwSlBRaGlEUW10Q2VJRlJGVTFRZ0tGSlRRU2t4Q3pBSkJnTlZCQVlUDQpBa3RhZ2hSVHgzMy9yS0wxRHNGakdWdXYvbkozVjdJODRqQVBCZ05WSFJNQkFmOEVCVEFEQVFIL01BNEdBMVVkDQpEd0VCL3dRRUF3SUJCakJKQmdnckJnRUZCUWNCQVFROU1Ec3dPUVlJS3dZQkJRVUhNQUtHTFdoMGRIQTZMeTkwDQpaWE4wTG5CcmFTNW5iM1l1YTNvdlkyVnlkQzl5YjI5MFgzSnpZVjkwWlhOMExtTmxjakE1QmdOVkhTQUVNakF3DQpNQzRHQnlxRERnTURBUUV3SXpBaEJnZ3JCZ0VGQlFjQ0FSWVZhSFIwY0RvdkwzQnJhUzVuYjNZdWEzb3ZZM0J6DQpNRGdHQTFVZEh3UXhNQzh3TGFBcm9DbUdKMmgwZEhBNkx5OTBaWE4wTG5CcmFTNW5iM1l1YTNvdlkzSnNMM0p2DQpiM1JmY25OaExtTnliREFOQmdrcWhraUc5dzBCQVFzRkFBT0NBZ0VBcU9zRXIrYmUrcHJOL2NJbm1NR1BmTDhRDQpIaEN3NndHMG5QRUd4UTg5VitkejlxbXBnaEZnQzNEdTFGUm0reDFadEo5dFhRRHA5MFdaWXBGeXc1bkVEeW9RDQpXSUt5eWFqNmwxUHVRbnZqOHhLbGErRmJSb3ZzRFYrZzg1SkEwNWI1bGtvS1JGdFVCY0g5L1ZXM2NKNFBMUUtlDQpqR2F3NzNoZldycEtuU2FJL2JyYnRNMnVpaWM2VTA4N09TcUtpTVRlMW93TTVXUXhMZzBtVmdoMVBaL3dOMnZqDQpIU0x1N0dYajYyK3VnUHhocjhGaFRmQ0Y4MHZldkxMbW9Jc1JqVTYzNUp5blNKaHU0VUlhZ1dCSFA0MkJsTHZODQppcXpEVTVzeG8vTjByd0QxNzEvajIxWGNxYU9rdHBGdWpqWS8rWkgyTUx5VVZLWkIrUDMyTGhNck5EcTlaY2RoDQppdTBXcXZ3dXZHZHN6dlQ3U252dERQVlVVSzk2ZmRDWjQ0K0NZN0VaeVhMY0Z5UFhsTVI2VUZuSXJXSnZTMVNZDQpvSnNPeEdtMTV2b2ZEanFZbXY4aldnRVpGSWZmcDc0ZEx4V0s2UTJGUHdxWHNtVDN0eVYrTkROTnRKbzV3bmIvDQpFMjR0ZDBSL1loclhiVDFjV3BRQlFzcFFpY1BWczloNjBvYXkzakx2aUMrak5IbTV1M0lwbEsvc040QWtUSXJyDQpkNmNPdlVGVm1STXorK0pGQ1BWUGlLOXNPUExITzNmUEk1UjBCQ3NqNHlRbTlDdlhCK3J2ME9nM2xFbE9oWE5UDQpiRUN6WU5BZHc2OG1WZTNyNVJkcWJKOTJnS2h1UGdlRTY4RmpTS0VBUktMaWRDMnhMVUJEYXpIMlgvdFBZSU0rDQpGQTE3eG1Rd0dXWHNmZndwSzEwPQ0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQ0K";
const NCA_2015_CERT_B64: &str = "MIID/TCCA2WgAwIBAgIUetJLG6OgyWH+HKhQPmqiu0UNuKMwDgYKKoMOAwoBAQIDAgUAMF8xUDBOBgNVBAMMR9Cd0JXQk9CG0JfQk9CGINCa0KPTmNCb0JDQndCU0KvQoNCj0KjQqyDQntCg0KLQkNCb0KvSmiAoR09TVCkgVEVTVCAyMDIyMQswCQYDVQQGEwJLWjAeFw0yMjA3MDcwOTU1MjNaFw0zMjA3MDQwOTU1MjNaMF0xTjBMBgNVBAMMRdKw0JvQotCi0KvSmiDQmtCj05jQm9CQ0J3QlNCr0KDQo9Co0Ksg0J7QoNCi0JDQm9Cr0pogKEdPU1QpIFRFU1QgMjAyMjELMAkGA1UEBhMCS1owgawwIwYJKoMOAwoBAQICMBYGCiqDDgMKAQECAgEGCCqDDgMKAQMDA4GEAASBgLg6ffxI/sxPLaDh3hLsK8f9P7PMFjc56V21F+SDFKNkURgSXG93YnmPUuKv6NqP8flHGTFV+gpGiM4p3XPRbdE3sg0hQ8SaoHXR2h6hofM3OycgAFJHIBHDsrM5McqfgkuVVgnP/FnUkzmEG3/sC0Z9c7Ux27UsnudfeVvVEBhro4IBpzCCAaMwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2NybC5yb290Lmdvdi5rei9nb3N0X3Rlc3RfMjAyMi5jcmwwHQYDVR0OBBYEFPrSSxujoMlh/hyoUD5qortFDbijMIGcBgNVHSMEgZQwgZGAFKfTq3eQNy5baYFw3eYMzKOLw6SyoWOkYTBfMVAwTgYDVQQDDEfQndCV0JPQhtCX0JPQhiDQmtCj05jQm9CQ0J3QlNCr0KDQo9Co0Ksg0J7QoNCi0JDQm9Cr0pogKEdPU1QpIFRFU1QgMjAyMjELMAkGA1UEBhMCS1qCFCfTq3eQNy5baYFw3eYMzKOLw6SyMEsGCCsGAQUFBwEBBD8wPTA7BggrBgEFBQcwAoYvaHR0cDovL3Jvb3QuZ292Lmt6L2NlcnQvcm9vdF90ZXN0X2dvc3RfMjAyMi5jZXIwOQYDVR0gBDIwMDAuBgYqgw4DAwIwJDAiBggrBgEFBQcCARYWIGh0dHA6Ly9wa2kuZ292Lmt6L2NwczAOBgoqgw4DCgEBAgMCBQADgYEAF1XLtw6Fcdzrl33J2DaP125p+nQviyEddDJxb0mUlxbWUTAZlKsAqphfN/SxEd2w0pJL39hTysG0rAC6Lp5bdMdmsclPZqdn22SqiCluNXUpTj84jh8hdT9QVB6Ll4yYlBf9WlZUFqzWF6oR151h1xL1D1wcq8c2SQpMUZFOKHU=";
const CERT_INDIVIDUAL_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUYrekNDQStPZ0F3SUJBZ0lVUWVSY3lLQk1jRmxqNWMxbmFZU0trMDJPcnZVd0RRWUpLb1pJaHZjTkFRRUwKQlFBd0xURUxNQWtHQTFVRUJoTUNTMW94SGpBY0JnTlZCQU1NRmRLdzBKclFuaUF6TGpBZ0tGSlRRU0JVUlZOVQpLVEFlRncweU1qQXhNVGd3TkRNNE5UQmFGdzB5TXpBeE1UZ3dORE00TlRCYU1Ia3hIakFjQmdOVkJBTU1GZENpCjBKWFFvZENpMEo3UWtpRFFvdENWMEtIUW9qRVZNQk1HQTFVRUJBd00wS0xRbGRDaDBLTFFudENTTVJnd0ZnWUQKVlFRRkV3OUpTVTR4TWpNME5UWTNPRGt3TVRFeEN6QUpCZ05WQkFZVEFrdGFNUmt3RndZRFZRUXFEQkRRb3RDVgowS0hRb3RDZTBKTFFtTkNuTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUF5eFRFCnVSb250SzgvUVFDMWVoWnlGdmFHYStLOXM1YmlWRXc5VGRhSEJSeERlWVV1V1d3K1Nqc21OVEhEUzBLYmYvOWUKSUxwMG9weUVTL0NaclFPaUVQeUlQRW03QmNsRGlzRmt2UTFBT3RSWjlmWnhYTVdpeFR2MDA0VVA0ZUFDMXBFKwpLbWxORlAxSHdVbkdhWTBrOUxrdk45aVVoR2d6KzViUUluOW1Ib21qME5WZnUyaml3ZjQ4bXhaaTZHYzM1OEIxCkhOSTVvK3BFdzduUFN4TWpsNmVHamc2SWkrUWNZZGhMN2NtTWZER2Y4RFIvWjEvczlBUUg4K294WlkrMy9icE4KSE1PaHZjMXUzejZrWEp5bUpuSUJ0RnRyR1V6eGtzdHlFcFNpbzJOYmxlZnk3NzVyckhMbXpXZmdOV0h6SDZJKwpmdTJ3UGhIVW9EWkRaR0wydndJREFRQUJvNElCeFRDQ0FjRXdEZ1lEVlIwUEFRSC9CQVFEQWdiQU1CMEdBMVVkCkpRUVdNQlFHQ0NzR0FRVUZCd01FQmdncWd3NERBd1FCQVRBZkJnTlZIU01FR0RBV2dCU21qQll6Zkxqb05XY0cKUGw1QlYxV2lyelJRYURBZEJnTlZIUTRFRmdRVXBQV2gvNDlWcTZXYnNrU2lWZFNscVlEZEJvc3dYZ1lEVlIwZwpCRmN3VlRCVEJnY3FndzREQXdJRE1FZ3dJUVlJS3dZQkJRVUhBZ0VXRldoMGRIQTZMeTl3YTJrdVoyOTJMbXQ2CkwyTndjekFqQmdnckJnRUZCUWNDQWpBWERCVm9kSFJ3T2k4dmNHdHBMbWR2ZGk1cmVpOWpjSE13UEFZRFZSMGYKQkRVd016QXhvQytnTFlZcmFIUjBjRG92TDNSbGMzUXVjR3RwTG1kdmRpNXJlaTlqY213dmJtTmhYM0p6WVY5MApaWE4wTG1OeWJEQStCZ05WSFM0RU56QTFNRE9nTWFBdmhpMW9kSFJ3T2k4dmRHVnpkQzV3YTJrdVoyOTJMbXQ2CkwyTnliQzl1WTJGZlpGOXljMkZmZEdWemRDNWpjbXd3Y2dZSUt3WUJCUVVIQVFFRVpqQmtNRGdHQ0NzR0FRVUYKQnpBQ2hpeG9kSFJ3T2k4dmRHVnpkQzV3YTJrdVoyOTJMbXQ2TDJObGNuUXZibU5oWDNKellWOTBaWE4wTG1ObApjakFvQmdnckJnRUZCUWN3QVlZY2FIUjBjRG92TDNSbGMzUXVjR3RwTG1kdmRpNXJlaTl2WTNOd0x6QU5CZ2txCmhraUc5dzBCQVFzRkFBT0NBZ0VBRUNiYXBwT3VYT2kvZUJsSFArU29vTkIzSDd4MmEyeC9hWC8zeWNHbGVVYU8KbnpPRlQvMVA4N1gyaHAzRkxGQ0JUWlVJN1FWQ1ZlQVVWVkE1eVJtOFZmQ1pENjBoZ2lzQmFobDdHbVdtUlkxMQo0ZGNRWlgzRVZZUVJYUlp4d3l6UUZUZjBTNTBPRnIwWGUxU3hBMG1iNTA2MUpDT2F2OVUzN1lXSE9Mci8wMlZ4ClFsS2x5TSs2UEU1R1o1bzM2ZVphZXNNazcyUVNKejlyMStmZDVjWUd1QlNOUWppR0xXMjc5cTlrMTJLRWJmYlQKaFk2M1VyMFBBTkNZSmVieGhDN3F1ckIrb3pvNnpvcnVvSWl6V0ttSmRZblFyT0hZSHUybG9wOWVGdkRLc0V6bwpQbzluaFMvSUNjUzUrNWh2aE9lVWxLaUU5S2w2NllNRytnOVR4dWFXTUV3ODl2L3ZGMzh4U3JvVnpvVklhRGFRCmFWMmlBdG16b3BkQ1MvZ2szVXZrS3BrZytVQmxmWlRVZEFSdUIrL3hnS2N3MGlkVk94S0VkV2ZzYVZTVU14SUEKSVRwem8rVU1TMkJoVUR1dDlObVRJVGllWFpGU0twMVh5VW00ODNlR0pvRzBNcjRBeG9YRDRHL2NPc0V1OFVsUgpCZThkbEJHZEZOSXR6R29TUnVvaERSMEl2a0pvcUN0S0QwVGtmRlJzUk90NS9EcWNUWG4xTll1Tkg0d2QwT3dhCkF4R1FMcjc2VURPbm1EU3d5V005YXJ5SG10WG8vME1kOHVnSzFCamErdTR0WFVnMlNnWlZ6R3BxV0ZDL3JkRkUKRU85cU5UWTdJK2x3MDA2Yk1BVWlUWFRoWGhweDRJczQ1UnY1a0N5SGlabnFZalB0VS93ckxHS2FjV3lLb0NVPQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg==";

fn fixed_dt(iso: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(iso)
        .expect("valid RFC3339 timestamp")
        .with_timezone(&Utc)
}

fn repo_resource(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../src/test/resources")
        .join(rel)
}

fn load_resource_bytes(rel: &str) -> Vec<u8> {
    std::fs::read(repo_resource(rel)).expect("read test resource")
}

fn parse_cert_b64(b64: &str) -> ParsedCert {
    let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .expect("valid base64 cert");
    KalkanCryptoProvider
        .parse_x509_pem_or_der(&bytes)
        .expect("parse x509 cert")
}

fn parse_cert_resource(rel: &str) -> ParsedCert {
    let bytes = load_resource_bytes(rel);
    KalkanCryptoProvider
        .parse_x509_pem_or_der(&bytes)
        .expect("parse resource cert")
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ncanode_pki_test_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct MockHttpClient {
    get_responses: Mutex<HashMap<String, VecDeque<Result<Vec<u8>, AppError>>>>,
    post_responses: Mutex<HashMap<String, VecDeque<Result<(u16, Vec<u8>), AppError>>>>,
    last_post_body: Mutex<Option<Vec<u8>>>,
    get_calls: AtomicU64,
    post_calls: AtomicU64,
}

impl MockHttpClient {
    fn push_get(&self, url: &str, resp: Result<Vec<u8>, AppError>) {
        self.get_responses
            .lock()
            .unwrap()
            .entry(url.to_owned())
            .or_default()
            .push_back(resp);
    }

    fn push_post(&self, url: &str, resp: Result<(u16, Vec<u8>), AppError>) {
        self.post_responses
            .lock()
            .unwrap()
            .entry(url.to_owned())
            .or_default()
            .push_back(resp);
    }
}

impl PkiHttpClient for MockHttpClient {
    fn get_to_file<'a>(
        &'a self,
        url: &'a str,
        target_path: &'a Path,
        max_bytes: usize,
    ) -> HttpFuture<'a, u64> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        let next = self
            .get_responses
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| Err(AppError::server(format!("Unmocked GET {url}"))));

        Box::pin(async move {
            let data = next?;
            atomic_write_via_part(target_path, |file| {
                copy_stream_bounded(
                    Some(data.len() as u64),
                    std::io::Cursor::new(&data),
                    file,
                    max_bytes,
                )
            })
        })
    }

    fn post_bytes<'a>(
        &'a self,
        url: &'a str,
        _content_type: &'a str,
        body: &'a [u8],
        max_bytes: usize,
    ) -> HttpFuture<'a, (u16, Vec<u8>)> {
        self.post_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_post_body.lock().unwrap() = Some(body.to_vec());
        let next = self
            .post_responses
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| Err(AppError::server(format!("Unmocked POST {url}"))));

        Box::pin(async move {
            let (status, resp_body) = next?;
            let bounded = read_stream_bounded(
                Some(resp_body.len() as u64),
                std::io::Cursor::new(&resp_body),
                max_bytes,
            )?;
            Ok((status, bounded))
        })
    }
}

/// Builds a synthetic X.509 v2 DER CRL for testing indirect `certificateIssuer` (`2.5.29.29`)
/// and duplicate serial fallback behavior.
fn build_synthetic_crl_der(
    crl_issuer_dn_der: &[u8],
    entries: &[(&[u8], &[u8], Option<u8>, Option<&[u8]>)],
) -> Vec<u8> {
    let ver = [0x02, 0x01, 0x01]; // v2
    let sig_alg = encode_alg_id_with_null("1.2.840.113549.1.1.11").unwrap();
    let this_update = encode_tlv(TAG_UTC_TIME, b"220727112606Z");
    let next_update = encode_tlv(TAG_UTC_TIME, b"320727112606Z");

    let mut encoded_entries = Vec::new();
    for &(serial, utc_bytes, reason_opt, cert_issuer_opt) in entries {
        let serial_der = encode_der_uint(serial);
        let rev_date_der = encode_tlv(TAG_UTC_TIME, utc_bytes);

        let mut exts = Vec::new();
        if let Some(reason_code) = reason_opt {
            let oid = encode_oid_tlv("2.5.29.21").unwrap();
            let val = encode_octet_string(&encode_tlv(TAG_ENUMERATED, &[reason_code]));
            exts.push(encode_sequence(&[&oid, &val]));
        }
        if let Some(cert_issuer_dn) = cert_issuer_opt {
            let oid = encode_oid_tlv("2.5.29.29").unwrap();
            let crit = encode_boolean(true);
            // GeneralNames ::= SEQUENCE { [4] EXPLICIT Name }
            let gn = encode_tlv(0xA4, cert_issuer_dn);
            let gns = encode_sequence(&[&gn]);
            let val = encode_octet_string(&gns);
            exts.push(encode_sequence(&[&oid, &crit, &val]));
        }

        if exts.is_empty() {
            encoded_entries.push(encode_sequence(&[&serial_der, &rev_date_der]));
        } else {
            let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
            let exts_seq = encode_sequence(&ext_refs);
            encoded_entries.push(encode_sequence(&[&serial_der, &rev_date_der, &exts_seq]));
        }
    }

    let mut tbs_parts: Vec<Vec<u8>> = vec![
        ver.to_vec(),
        sig_alg.clone(),
        crl_issuer_dn_der.to_vec(),
        this_update,
        next_update,
    ];
    if !encoded_entries.is_empty() {
        let entry_refs: Vec<&[u8]> = encoded_entries.iter().map(Vec::as_slice).collect();
        tbs_parts.push(encode_sequence(&entry_refs));
    }
    let tbs_refs: Vec<&[u8]> = tbs_parts.iter().map(Vec::as_slice).collect();
    let tbs_der = encode_sequence(&tbs_refs);
    let sig_bits = encode_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
    encode_sequence(&[&tbs_der, &sig_alg, &sig_bits])
}

// ============================================================================
// 1. Streaming DER CRL Parser, Compact Index, & Disk Cache Tests
// ============================================================================

#[test]
fn crl_index_parses_all_real_crl_fixtures_and_matches_known_entries() {
    let gost2022_bytes = load_resource_bytes("crl/nca_gost2022_test.crl");
    let gost2004_bytes = load_resource_bytes("crl/nca_gost_test.crl");
    let rsa_bytes = load_resource_bytes("crl/nca_rsa_test.crl");

    let idx_2022 = CrlIndex::try_from_der(&gost2022_bytes)
        .expect("parse gost2022 crl")
        .expect("unique serials in gost2022 crl");
    assert_eq!(
        idx_2022.header.this_update,
        fixed_dt("2022-07-27T11:26:06Z")
    );
    assert_eq!(
        idx_2022.header.next_update,
        Some(fixed_dt("2023-01-23T11:26:06Z"))
    );
    assert!(idx_2022.total_entries() >= 4);

    // Revoked CEO 2015 serial from nca_gost2022_test.crl & ocsp_response_ceo_2015_revoked.bin:
    // 3A90343E720594C55204B19CB9A402422EF0E622 -> 2022-07-27T10:25:30Z, CERTIFICATE_HOLD (6)
    let ceo_2015_serial = hex::decode("3A90343E720594C55204B19CB9A402422EF0E622").unwrap();
    let nca_2015_ca = parse_cert_b64(NCA_2015_CERT_B64);
    assert_eq!(idx_2022.header.issuer_dn_der, nca_2015_ca.subject_dn_der);

    let found = idx_2022
        .get_revoked_entry(&nca_2015_ca.subject_dn_der, &ceo_2015_serial)
        .expect("ceo 2015 serial must be revoked in gost2022 crl");
    assert_eq!(found.revocation_time(), fixed_dt("2022-07-27T10:25:30Z"));
    assert_eq!(found.reason, Some(CrlReason::CertificateHold));
    assert_eq!(found.reason.unwrap().as_java_str(), "CERTIFICATE_HOLD");

    // Leading 0x00 padded serial matches identically
    let mut padded_serial = vec![0x00, 0x00];
    padded_serial.extend_from_slice(&ceo_2015_serial);
    assert_eq!(
        idx_2022.get_revoked_entry(&nca_2015_ca.subject_dn_der, &padded_serial),
        Some(found)
    );

    // Same serial under a foreign issuer DN is NOT revoked (CrlWrapperTest: foreign issuer)
    let rsa_ca = parse_cert_b64(NCA_2004_RSA_CERT_B64);
    assert!(
        idx_2022
            .get_revoked_entry(&rsa_ca.subject_dn_der, &ceo_2015_serial)
            .is_none()
    );

    // Active 2015 individual serial (8ff06211dc82beb00253ffa000f1de84abef454f) is NOT revoked
    let active_2015_serial = hex::decode("8ff06211dc82beb00253ffa000f1de84abef454f").unwrap();
    assert!(
        idx_2022
            .get_revoked_entry(&nca_2015_ca.subject_dn_der, &active_2015_serial)
            .is_none()
    );

    // GOST 2004 CRL: verify AFFILIATION_CHANGED (3) entry
    let idx_gost = CrlIndex::try_from_der(&gost2004_bytes)
        .expect("parse gost crl")
        .expect("unique serials in gost crl");
    let gost_ca = parse_cert_b64(NCA_2004_GOST_CERT_B64);
    let gost_rev_serial = hex::decode("5E5D1C4849CBF6F9EFB9BCCE9178BAF65C660D8F").unwrap();
    let gost_entry = idx_gost
        .get_revoked_entry(&gost_ca.subject_dn_der, &gost_rev_serial)
        .expect("revoked in gost crl");
    assert_eq!(gost_entry.reason, Some(CrlReason::AffiliationChanged));
    assert_eq!(
        gost_entry.revocation_time(),
        fixed_dt("2021-06-03T11:35:43Z")
    );

    // RSA CRL: verify entry WITH reason (KEY_COMPROMISE = 1) and entry WITHOUT reason (None -> "")
    let idx_rsa = CrlIndex::try_from_der(&rsa_bytes)
        .expect("parse rsa crl")
        .expect("unique serials in rsa crl");
    let key_comp_serial = hex::decode("4B779CB5647C4DA7B07327C503EAB1656D716ED8").unwrap();
    let key_comp_entry = idx_rsa
        .get_revoked_entry(&rsa_ca.subject_dn_der, &key_comp_serial)
        .expect("revoked key compromise");
    assert_eq!(key_comp_entry.reason, Some(CrlReason::KeyCompromise));

    let no_reason_serial = hex::decode("1F6DE34F4F4BB353DD57EF15E4E6DDB8363F6D00").unwrap();
    let no_reason_entry = idx_rsa
        .get_revoked_entry(&rsa_ca.subject_dn_der, &no_reason_serial)
        .expect("revoked without reason");
    assert_eq!(no_reason_entry.reason, None);
    let status = CrlStatus::revoked("nca_rsa_test.crl", &no_reason_entry);
    assert_eq!(status.reason, "");

    // Active RSA cert (individual_valid_sign_2004_rsa.cer) is NOT in RSA CRL
    let active_rsa_cert = parse_cert_resource("certs/individual_valid_sign_2004_rsa.cer");
    assert!(idx_rsa.get_revoked_for_cert(&active_rsa_cert).is_none());

    // PEM-armored CRL parses identically
    let pem_crl = format!(
        "-----BEGIN X509 CRL-----\r\n{}\r\n-----END X509 CRL-----\r\n",
        base64::engine::general_purpose::STANDARD.encode(&gost2022_bytes)
    );
    let from_pem = ParsedCrl::from_bytes(pem_crl.as_bytes()).expect("parse PEM CRL");
    assert_eq!(from_pem.der(), gost2022_bytes.as_slice());
    assert!(
        from_pem
            .get_revoked_entry(&nca_2015_ca.subject_dn_der, &ceo_2015_serial)
            .is_some()
    );
}

#[test]
fn crl_indirect_certificate_issuer_and_duplicate_serial_sequential_fallback() {
    let crl_issuer = parse_cert_b64(NCA_2015_CERT_B64).subject_dn_der;
    let cert_issuer = parse_cert_b64(NCA_2004_RSA_CERT_B64).subject_dn_der;

    // 1. Indirect CRL with sticky 2.5.29.29 certificateIssuer across entries
    let indirect_der = build_synthetic_crl_der(
        &crl_issuer,
        &[
            (&[0x01], b"220101000000Z", None, None), // defaults to crl_issuer
            (&[0x02], b"220202000000Z", Some(1), Some(&cert_issuer)), // switches to cert_issuer
            (&[0x03], b"220303000000Z", Some(4), None), // sticky: stays cert_issuer!
        ],
    );

    let idx = CrlIndex::try_from_der(&indirect_der)
        .expect("valid indirect crl")
        .expect("unique serials");
    assert!(idx.get_revoked_entry(&crl_issuer, &[0x01]).is_some());
    assert!(idx.get_revoked_entry(&cert_issuer, &[0x01]).is_none());

    assert!(idx.get_revoked_entry(&cert_issuer, &[0x02]).is_some());
    assert!(idx.get_revoked_entry(&crl_issuer, &[0x02]).is_none());

    let sticky = idx
        .get_revoked_entry(&cert_issuer, &[0x03])
        .expect("sticky certificateIssuer");
    assert_eq!(sticky.reason, Some(CrlReason::Superseded));
    assert!(idx.get_revoked_entry(&crl_issuer, &[0x03]).is_none());

    // 2. Duplicate (issuer, serial) -> CrlIndex returns None, ParsedCrl uses sequential last-entry-wins fallback
    let dup_der = build_synthetic_crl_der(
        &crl_issuer,
        &[
            (&[0x0A], b"220101000000Z", Some(6), None),
            (&[0x0A], b"220601000000Z", Some(1), None),
        ],
    );
    assert!(
        CrlIndex::try_from_der(&dup_der)
            .expect("valid crl syntax")
            .is_none(),
        "duplicate serial must refuse compact sorted index just like CrlWrapper.java"
    );

    let parsed_dup = ParsedCrl::from_bytes(&dup_der).expect("ParsedCrl handles duplicates");
    assert!(!parsed_dup.is_indexed());
    let fallback_entry = parsed_dup
        .get_revoked_entry(&crl_issuer, &[0x0A])
        .expect("sequential fallback finds duplicate entry");
    assert_eq!(
        fallback_entry.revocation_time(),
        fixed_dt("2022-06-01T00:00:00Z")
    );
    assert_eq!(fallback_entry.reason, Some(CrlReason::KeyCompromise));

    // 3. Empty CRL (no revokedCertificates sequence)
    let empty_der = build_synthetic_crl_der(&crl_issuer, &[]);
    let empty_idx = CrlIndex::try_from_der(&empty_der)
        .expect("parse empty crl")
        .expect("empty crl indexed");
    assert_eq!(empty_idx.total_entries(), 0);
    assert!(empty_idx.get_revoked_entry(&crl_issuer, &[0x01]).is_none());
}

#[tokio::test]
async fn crl_service_disk_cache_invalidation_atomic_download_and_issuer_filtering() {
    let tmp = TempDirGuard::new("crl_service");
    let http = Arc::new(MockHttpClient::default());
    let crl_url = "http://example.test/nca.crl";
    let config = CrlServiceConfig {
        full: CrlTierConfig::new(true, Some(10), crl_url),
        delta: CrlTierConfig::disabled(),
        service_type: CRL_DEFAULT.to_owned(),
    };

    let service = CrlService::new(&tmp.path, config, http.clone());
    assert!(!service.is_cache_ready());

    // Put stale file not in config + fresh download
    let full_dir = tmp.path.join(CRL_CACHE_FULL_DIR_NAME);
    std::fs::create_dir_all(&full_dir).unwrap();
    let stale_path = full_dir.join("stale.crl");
    std::fs::write(&stale_path, b"stale").unwrap();

    let rsa_crl = load_resource_bytes("crl/nca_rsa_test.crl");
    let gost2022_crl = load_resource_bytes("crl/nca_gost2022_test.crl");
    http.push_get(crl_url, Ok(rsa_crl.clone()));

    // Use a future reference timestamp so `stale.crl` exceeds the 10-minute TTL deterministically!
    let far_future = fixed_dt("2099-01-01T00:00:00Z");
    let updated = service
        .update_full_cache(true, far_future)
        .await
        .expect("update cache");
    assert_eq!(updated, 1);
    assert!(
        !stale_path.exists(),
        "stale unconfigured CRL must be purged"
    );
    assert!(service.is_cache_ready());

    let nca_2015_ca = parse_cert_b64(NCA_2015_CERT_B64);
    let real_ceo_serial = hex::decode("3A90343E720594C55204B19CB9A402422EF0E622").unwrap();

    // Currently cached CRL is RSA, so GOST-2015 serial is ACTIVE, parsed once across 3 calls
    for _ in 0..3 {
        let st = service
            .verify_by_issuer_and_serial(&nca_2015_ca.subject_dn_der, &real_ceo_serial)
            .unwrap();
        assert_eq!(st.result, CrlResult::ACTIVE);
    }
    assert_eq!(
        service.parse_count(),
        1,
        "CRL must be parsed only once per file version"
    );

    // Overwrite via download_crl with gost2022 CRL -> index invalidated, now REVOKED!
    http.push_get(crl_url, Ok(gost2022_crl.clone()));
    assert!(service.download_crl(CRL_CACHE_FULL_DIR_NAME, crl_url).await);
    let st_after = service
        .verify_by_issuer_and_serial(&nca_2015_ca.subject_dn_der, &real_ceo_serial)
        .unwrap();
    assert_eq!(st_after.result, CrlResult::REVOKED);
    assert_eq!(st_after.reason, "CERTIFICATE_HOLD");

    // Failed download keeps previous CRL intact and leaves zero .part files
    http.push_get(crl_url, Err(AppError::server("HTTP 500")));
    assert!(!service.download_crl(CRL_CACHE_FULL_DIR_NAME, crl_url).await);
    let st_still_revoked = service
        .verify_by_issuer_and_serial(&nca_2015_ca.subject_dn_der, &real_ceo_serial)
        .unwrap();
    assert_eq!(st_still_revoked.result, CrlResult::REVOKED);
    let part_files: Vec<_> = std::fs::read_dir(&full_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(
        part_files.is_empty(),
        "temporary .part files must be cleaned up"
    );

    // get_encoded_crls_for filters by certificate issuer DN
    let delta_dir = tmp.path.join(CRL_CACHE_DELTA_DIR_NAME);
    std::fs::create_dir_all(&delta_dir).unwrap();
    std::fs::write(delta_dir.join("rsa.crl"), &rsa_crl).unwrap();

    let matching_2015 = service
        .get_encoded_crls_for(&nca_2015_ca.subject_dn_der)
        .unwrap();
    assert_eq!(matching_2015.len(), 1);
    assert_eq!(matching_2015[0], gost2022_crl);

    // Corrupt CRL file yields Server error (status 500)
    let bad_path = full_dir.join("corrupt.crl");
    std::fs::write(&bad_path, b"not a crl").unwrap();
    let err = service.load_crl_file(&bad_path).unwrap_err();
    assert_eq!(err.status_code(), 500);
}

// ============================================================================
// 2. CA Cache & Chain Builder Tests
// ============================================================================

#[tokio::test]
async fn ca_service_loads_der_and_pem_certs_and_builds_chains() {
    let tmp = TempDirGuard::new("ca_service");
    let ca_dir = tmp.path.join("ca");
    std::fs::create_dir_all(&ca_dir).unwrap();

    std::fs::write(
        ca_dir.join("nca_gost2015_test.cer"),
        load_resource_bytes("ca/nca_gost2015_test.cer"),
    )
    .unwrap();
    std::fs::write(
        ca_dir.join("nca_gost_test.crt"),
        load_resource_bytes("ca/nca_gost_test.crt"),
    )
    .unwrap();
    std::fs::write(
        ca_dir.join("nca_rsa_test.crt"),
        load_resource_bytes("ca/nca_rsa_test.crt"),
    )
    .unwrap();

    let http = Arc::new(MockHttpClient::default());
    let ca_service = CaService::new(
        &tmp.path,
        CaServiceConfig::new(true, Some(60), "http://ca.test/root.cer"),
        http.clone(),
        None,
    );

    assert!(ca_service.is_cache_ready());
    let roots = ca_service.get_root_certificates().unwrap();
    assert_eq!(roots.len(), 3);

    let leaf_rsa_sign = parse_cert_resource("certs/individual_valid_sign_2004_rsa.cer");
    let leaf_rsa_auth = parse_cert_resource("certs/individual_valid_sign_2004_rsa_auth.cer");
    let leaf_gost = parse_cert_resource("certs/ceo_valid_sign_2004_gost.cer");
    let expected_rsa_ca = parse_cert_resource("ca/nca_rsa_test.crt");
    let expected_gost_ca = parse_cert_resource("ca/nca_gost_test.crt");

    // RSA cryptographic signature + AKI/DN chain match
    let found_rsa = ca_service
        .get_root_certificate_for(&leaf_rsa_sign)
        .unwrap()
        .expect("find RSA CA");
    assert_eq!(found_rsa.spki_der, expected_rsa_ca.spki_der);

    let found_rsa_auth = ca_service
        .get_root_certificate_for(&leaf_rsa_auth)
        .unwrap()
        .expect("find RSA CA for auth cert");
    assert_eq!(found_rsa_auth.spki_der, expected_rsa_ca.spki_der);

    // GOST 2004 chain match
    let found_gost = ca_service
        .get_root_certificate_for(&leaf_gost)
        .unwrap()
        .expect("find GOST CA");
    assert_eq!(found_gost.spki_der, expected_gost_ca.spki_der);

    let chain = ca_service.build_chain(&leaf_rsa_sign, &[]).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].der, leaf_rsa_sign.der);
    assert_eq!(chain[1].der, expected_rsa_ca.der);

    // Unknown issuer returns [leaf] only
    let empty_ca = CaService::new(
        TempDirGuard::new("empty_ca").path.clone(),
        CaServiceConfig::disabled(),
        http.clone(),
        None,
    );
    assert_eq!(empty_ca.build_chain(&leaf_rsa_sign, &[]).unwrap().len(), 1);

    // Atomic CA download via update_cache at fixed date inside validity (2026-09-02T11:00:00Z)
    let dl_tmp = TempDirGuard::new("ca_download");
    let dl_url = "http://root.test/nca_gost2015.cer";
    http.push_get(dl_url, Ok(load_resource_bytes("ca/nca_gost2015_test.cer")));
    let dl_ca = CaService::new(
        &dl_tmp.path,
        CaServiceConfig::new(true, Some(60), dl_url),
        http,
        None,
    );
    let count = dl_ca
        .update_cache(true, fixed_dt("2026-09-02T11:00:00Z"))
        .await
        .expect("download CA");
    assert_eq!(count, 1);
}

// ============================================================================
// 3. OCSP Request Builder, Bare & Full Response Parser, & Client Tests
// ============================================================================

#[tokio::test]
async fn ocsp_parses_all_four_fixtures_bare_and_full_and_builds_matching_cert_ids() {
    let cases: &[(&str, [i8; 8], OcspResult, Option<&str>, i32)] = &[
        (
            "ocsp/ocsp_response_ceo_2015_revoked.bin",
            [21, 123, 40, -3, 26, -57, 118, 30],
            OcspResult::REVOKED,
            Some("2022-07-27T10:25:30Z"),
            6, // CERTIFICATE_HOLD
        ),
        (
            "ocsp/ocsp_response_ceo_sign_2004_revoked.bin",
            [-117, 107, -97, 16, 13, 107, 0, 5],
            OcspResult::REVOKED,
            Some("2022-01-18T06:30:55Z"),
            4, // SUPERSEDED
        ),
        (
            "ocsp/ocsp_response_individual_2015.bin",
            [-28, 8, -1, -73, -112, -125, 74, -14],
            OcspResult::REVOKED,
            Some("1970-01-01T00:00:00Z"),
            6,
        ),
        (
            "ocsp/ocsp_response_individual_sign_2004.bin",
            [-75, -27, -55, -75, 82, -53, -54, -60],
            OcspResult::ACTIVE,
            None,
            0,
        ),
    ];

    for &(rel_path, nonce_i8, expected_res, expected_rev_iso, expected_reason) in cases {
        let bytes = load_resource_bytes(rel_path);
        let nonce: Vec<u8> = nonce_i8.iter().map(|&b| b as u8).collect();

        let status = evaluate_ocsp_response(&bytes, Some(&nonce)).expect("evaluate full OCSP");
        assert_eq!(status.result, expected_res, "fixture {rel_path}");
        assert_eq!(
            status.revocation_time,
            expected_rev_iso.map(fixed_dt),
            "fixture {rel_path}"
        );
        if expected_res == OcspResult::REVOKED {
            assert_eq!(status.revocation_reason, expected_reason);
        }

        // Wrong nonce must yield UNKOWN ("Nonce aren't equals")
        let bad_nonce = [0xFFu8, 2, 0xFD, 4, 0xFB, 6, 0xF9, 8];
        let bad_status = evaluate_ocsp_response(&bytes, Some(&bad_nonce)).unwrap();
        assert_eq!(bad_status.result, OcspResult::UNKOWN);
        assert_eq!(bad_status.message.as_deref(), Some("Nonce aren't equals"));

        // Extract bare BasicOCSPResponse DER and verify bare BasicOCSPResponse parsing + re-wrapping!
        let outer = read_single_tlv(&bytes, false).unwrap();
        let mut c = DerCursor::new(outer.value);
        let _enum = c.next_tlv().unwrap();
        let rb_tagged = c.next_tlv().unwrap();
        let rb_seq = read_single_tlv(rb_tagged.value, false).unwrap();
        let mut rbc = DerCursor::new(rb_seq.value);
        let _oid = rbc.next_tlv().unwrap();
        let bare_basic_der = rbc.next_tlv().unwrap().value;

        let parsed_bare =
            parse_ocsp_response(bare_basic_der).expect("parse bare BasicOCSPResponse");
        assert_eq!(parsed_bare.response_status, 0);
        assert!(parsed_bare.basic.is_some());
        let bare_eval = evaluate_ocsp_response(bare_basic_der, Some(&nonce)).unwrap();
        assert_eq!(bare_eval.result, expected_res);

        let rewrapped = ensure_full_ocsp_response_der(bare_basic_der).unwrap();
        assert_eq!(
            rewrapped, bytes,
            "re-wrapped BasicOCSPResponse must match full OCSPResponse byte-for-byte"
        );
    }

    // Verify our CertID builder matches the exact issuerNameHash & issuerKeyHash inside the real OCSP fixtures!
    let nca_2015 = parse_cert_b64(NCA_2015_CERT_B64);
    let ceo_2015_serial = hex::decode("3A90343E720594C55204B19CB9A402422EF0E622").unwrap();
    let built_cid_der =
        build_ocsp_cert_id_der(&ceo_2015_serial, &nca_2015, OcspHashAlg::Sha256).unwrap();
    let parsed_2015 = parse_ocsp_response(&load_resource_bytes(
        "ocsp/ocsp_response_ceo_2015_revoked.bin",
    ))
    .unwrap()
    .basic
    .unwrap();
    let expected_cid = &parsed_2015.responses[0].cert_id;

    let cid_seq = read_single_tlv(&built_cid_der, true).unwrap();
    let mut cid_cur = DerCursor::new(cid_seq.value);
    let _alg = cid_cur.next_tlv().unwrap();
    let built_name_hash = cid_cur.next_tlv().unwrap().value;
    let built_key_hash = cid_cur.next_tlv().unwrap().value;
    assert_eq!(built_name_hash, expected_cid.issuer_name_hash.as_slice());
    assert_eq!(built_key_hash, expected_cid.issuer_key_hash.as_slice());

    // Verify SHA-1 OCSPRequest builder (RFC 6960 default) structure + nonce extension
    let req_sha1 = build_ocsp_request(&ceo_2015_serial, &nca_2015, Some(&[1, 2, 3, 4, 5, 6, 7, 8]))
        .expect("build SHA-1 OCSPRequest");
    let req_seq = read_single_tlv(&req_sha1, true).unwrap();
    assert_eq!(req_seq.tag, TAG_SEQUENCE);
    let req_sha256 = build_ocsp_request_with_alg(
        &ceo_2015_serial,
        &nca_2015,
        Some(&[1, 2, 3, 4, 5, 6, 7, 8]),
        OcspHashAlg::Sha256,
    )
    .unwrap();
    assert_ne!(req_sha1, req_sha256);

    // Verify OcspService missing issuer & HTTP mock flow
    let http = Arc::new(MockHttpClient::default());
    let ocsp_url = "http://ocsp.test/";
    let ocsp_svc = OcspService::new(OcspServiceConfig::new(ocsp_url), http.clone());
    let leaf_rsa = parse_cert_resource("certs/individual_valid_sign_2004_rsa.cer");
    let rsa_ca = parse_cert_b64(NCA_2004_RSA_CERT_B64);

    let missing_issuer = ocsp_svc.verify(&leaf_rsa, None).await;
    assert_eq!(missing_issuer.len(), 1);
    assert_eq!(missing_issuer[0].result, OcspResult::UNKOWN);
    assert!(ocsp_svc.get_raw_responses(&leaf_rsa, None).await.is_empty());

    let valid_resp_bytes = load_resource_bytes("ocsp/ocsp_response_individual_sign_2004.bin");
    http.push_post(ocsp_url, Ok((200, valid_resp_bytes.clone())));
    let nonce_2004: Vec<u8> = [-75i8, -27, -55, -75, 82, -53, -54, -60]
        .iter()
        .map(|&b| b as u8)
        .collect();
    let verified = ocsp_svc
        .verify_with_nonce_fn(&leaf_rsa, Some(&rsa_ca), || nonce_2004.clone())
        .await;
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].result, OcspResult::ACTIVE);

    http.push_post(ocsp_url, Ok((200, valid_resp_bytes)));
    let raw = ocsp_svc.get_raw_responses(&leaf_rsa, Some(&rsa_ca)).await;
    assert_eq!(raw.len(), 1);
    let parsed_raw = parse_ocsp_response(&raw[0]).unwrap();
    assert_eq!(parsed_raw.response_status, 0);
    assert!(matches!(
        parsed_raw.basic.unwrap().responses[0].cert_status,
        OcspCertStatus::Good
    ));
}

// ============================================================================
// 4. TSP Request Builder, Token/Response Parser, Verifier, & Client Tests
// ============================================================================

#[tokio::test]
async fn tsp_parses_and_verifies_real_tsp_fixtures_cades_tokens_and_retries() {
    let sample_data = [0xCAu8, 0xFE, 0xBA, 0xBE];
    let sample_nonce: u64 = 1_663_507_112_663;
    let nonce_bytes = sample_nonce.to_be_bytes();

    let token_bytes = load_resource_bytes("tsp/tsp_token.bin");
    let resp_bytes = load_resource_bytes("tsp/tsp_response.bin");

    // 1. Parse standalone TimeStampToken
    let parsed_tok = parse_tsp_token(&token_bytes).expect("parse tsp_token.bin");
    assert_eq!(
        parsed_tok.info.serial_number,
        "5e846dd75d861154db10f13c54dc1f8d33fe6adc"
    );
    assert_eq!(parsed_tok.info.gen_time, fixed_dt("2022-09-18T13:20:14Z"));
    assert_eq!(parsed_tok.info.policy, "1.2.398.3.3.2.6.1");
    assert_eq!(parsed_tok.info.tsp_hash_algorithm.as_deref(), Some("SHA1"));
    assert_eq!(parsed_tok.tsa_certs.len(), 1);
    assert_eq!(
        parsed_tok.tsa_certs[0].subject.common_name.as_deref(),
        Some("СЕРВИС МЕТКИ ВРЕМЕНИ")
    );

    // 2. Verify imprint + TSA cert ESS hash + EKU + validity at genTime
    let http = Arc::new(MockHttpClient::default());
    let tsp_url = "http://tsp.test/";
    let tsp_svc = TspService::new(
        TspServiceConfig::new(Some(tsp_url.to_owned()), 3),
        http.clone(),
    );

    assert!(tsp_svc.info(&token_bytes).is_some());
    assert!(tsp_svc.verify(&parsed_tok, &sample_data));
    assert!(!tsp_svc.verify(&parsed_tok, &[1, 2, 3]));
    assert!(!tsp_svc.extract_certificates(Some(&parsed_tok)).is_empty());
    assert!(tsp_svc.extract_certificates(None).is_empty());

    // 3. Non-TSP CMS (cades-test-signed-b.p7s) must return None / Err
    let cades_b = load_resource_bytes("cades/cades-test-signed-b.p7s");
    assert!(parse_tsp_token(&cades_b).is_err());
    assert!(tsp_svc.info(&cades_b).is_none());

    // 4. Extract real GOST-2015 Streebog-512 signatureTimeStampToken from cades-test-signed-t.p7s
    // and verify its imprint over SignerInfo.signature!
    let cades_t = load_resource_bytes("cades/cades-test-signed-t.p7s");
    let (signer_sig, sig_tst_der) = extract_cades_sig_and_tst(&cades_t);
    let cades_tok = parse_tsp_token(&sig_tst_der).expect("parse CAdES-T timestamp token");
    assert_eq!(cades_tok.imprint_alg_oid, "1.2.398.3.10.1.3.3");
    assert_eq!(
        cades_tok.info.tsp_hash_algorithm,
        hashing_algorithm_by_oid("1.2.398.3.10.1.3.3")
    );
    assert!(cades_tok.info.tsp_hash_algorithm.is_none()); // matches KalkanUtil.getHashingAlgorithmByOID!
    assert!(tsp_svc.verify(&cades_tok, &signer_sig));
    assert!(!tsp_svc.verify(&cades_tok, b"wrong signature bytes"));

    // 5. Parse TimeStampResp directly & test TspService::create_with_nonce with retry recovery
    let parsed_resp = parse_tsp_response(&resp_bytes).expect("parse tsp_response.bin");
    assert_eq!(parsed_resp.status, 0);

    // First attempt returns HTTP 500, second attempt returns 200 with tsp_response.bin -> succeeds!
    http.push_post(tsp_url, Ok((500, Vec::new())));
    http.push_post(tsp_url, Ok((200, resp_bytes)));
    let created = tsp_svc
        .create_with_nonce(
            &sample_data,
            "1.3.14.3.2.26",
            "1.2.398.3.3.2.6.1",
            &nonce_bytes,
        )
        .await
        .expect("create TSP token after retry");
    assert_eq!(created.info.gen_time, fixed_dt("2022-09-18T13:20:14Z"));
    assert_eq!(http.post_calls.load(Ordering::SeqCst), 2);

    // Verify TimeStampReq DER sent in POST body
    let sent_req = http.last_post_body.lock().unwrap().clone().unwrap();
    let expected_req = build_tsp_request(
        "1.3.14.3.2.26",
        &created.imprint_digest,
        Some("1.2.398.3.3.2.6.1"),
        Some(&nonce_bytes),
        true,
    )
    .unwrap();
    assert_eq!(sent_req, expected_req);

    // Missing URL fails immediately
    let no_url_svc = TspService::new(TspServiceConfig::new(None, 2), http.clone());
    assert!(
        no_url_svc
            .create_with_nonce(
                &sample_data,
                "1.3.14.3.2.26",
                "1.2.398.3.3.2.6.1",
                &nonce_bytes
            )
            .await
            .is_err()
    );

    // Exhausted retries fail with Server error
    http.push_post(tsp_url, Ok((500, Vec::new())));
    http.push_post(tsp_url, Ok((500, Vec::new())));
    http.push_post(tsp_url, Ok((500, Vec::new())));
    assert!(
        tsp_svc
            .create_with_nonce(
                &sample_data,
                "1.3.14.3.2.26",
                "1.2.398.3.3.2.6.1",
                &nonce_bytes
            )
            .await
            .is_err()
    );
}

/// Helper to pull `(signerInfo.signature, id-aa-signatureTimeStampToken ContentInfo DER)` out of a CAdES `.p7s`.
fn extract_cades_sig_and_tst(cms_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let ci = read_single_tlv(cms_der, false).unwrap();
    let mut ci_cur = DerCursor::new(ci.value);
    let _oid = ci_cur.next_tlv().unwrap();
    let sd_tagged = ci_cur.next_tlv().unwrap();
    let sd = read_single_tlv(sd_tagged.value, false).unwrap();
    let mut sd_cur = DerCursor::new(sd.value);
    let _ver = sd_cur.next_tlv().unwrap();
    let _algs = sd_cur.next_tlv().unwrap();
    let _eci = sd_cur.next_tlv().unwrap();
    while matches!(sd_cur.peek_tag(), Some(0xA0 | 0xA1)) {
        let _ = sd_cur.next_tlv().unwrap();
    }
    let sis = sd_cur.next_expected(TAG_SET).unwrap();
    let mut sis_cur = DerCursor::new(sis.value);
    let si = sis_cur.next_expected(TAG_SEQUENCE).unwrap();
    let mut si_cur = DerCursor::new(si.value);
    let _si_ver = si_cur.next_tlv().unwrap();
    let _sid = si_cur.next_tlv().unwrap();
    let _dig_alg = si_cur.next_tlv().unwrap();
    if si_cur.peek_tag() == Some(0xA0) {
        let _sa = si_cur.next_tlv().unwrap();
    }
    let _sig_alg = si_cur.next_tlv().unwrap();
    let sig_oct = si_cur.next_expected(TAG_OCTET_STRING).unwrap();
    let unsigned_tlv = si_cur.next_expected(0xA1).unwrap();
    let mut u_cur = DerCursor::new(unsigned_tlv.value);
    while !u_cur.is_empty() {
        let attr = u_cur.next_expected(TAG_SEQUENCE).unwrap();
        let mut a_cur = DerCursor::new(attr.value);
        let oid = decode_oid(a_cur.next_expected(TAG_OID).unwrap().value).unwrap();
        let vals = a_cur.next_expected(TAG_SET).unwrap();
        if oid == "1.2.840.113549.1.9.16.2.14" {
            let tok = read_single_tlv(vals.value, false).unwrap();
            return (sig_oct.value.to_vec(), tok.full.to_vec());
        }
    }
    panic!("signatureTimeStampToken not found in CAdES fixture");
}

// ============================================================================
// 5. AdesVerifier & CertificateService Tests (AdesVerificationSpec parity)
// ============================================================================

#[test]
fn ades_verifier_detect_level_and_grade_all_scenarios() {
    let ades = AdesVerifier::new();

    // detectLevel table from AdesVerificationSpec.groovy
    assert_eq!(detect_ades_level(false, false, false), AdesLevel::B);
    assert_eq!(detect_ades_level(true, false, false), AdesLevel::T);
    assert_eq!(detect_ades_level(true, true, false), AdesLevel::LT);
    assert_eq!(detect_ades_level(true, true, true), AdesLevel::LTA);
    assert_eq!(detect_ades_level(false, true, true), AdesLevel::LTA);

    // Synthetic cert valid 2022-01-18..2023-01-18 and CA valid 2019-03-15..2024-03-13
    let leaf = parse_cert_resource("certs/individual_valid_sign_2004_rsa.cer");
    let issuer = parse_cert_resource("ca/nca_rsa_test.crt");
    let valid_sign_time = fixed_dt("2022-06-01T00:00:00Z");
    let expired_sign_time = fixed_dt("2026-09-02T11:00:00Z");

    let mut with_issuer = ValidatedCertificate::from_cert(leaf.clone());
    with_issuer.issuer = Some(issuer);

    let without_issuer = ValidatedCertificate::from_cert(leaf);

    // Row 1: signer cert missing -> INDETERMINATE / NO_SIGNING_CERTIFICATE_FOUND
    let r1 = ades.grade(
        false,
        false,
        true,
        false,
        false,
        None,
        valid_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r1.status, AdesValidationStatus::INDETERMINATE);
    assert_eq!(
        r1.sub_indication,
        Some(AdesSubIndication::NO_SIGNING_CERTIFICATE_FOUND)
    );
    assert!(!r1.is_valid());

    // Row 2: crypto invalid -> INVALID / SIG_CRYPTO_FAILURE
    let r2 = ades.grade(
        true,
        false,
        true,
        false,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r2.status, AdesValidationStatus::INVALID);
    assert_eq!(
        r2.sub_indication,
        Some(AdesSubIndication::SIG_CRYPTO_FAILURE)
    );

    // Row 3: ESS cert hash mismatch -> INVALID / CERT_HASH_MISMATCH
    let r3 = ades.grade(
        true,
        true,
        false,
        false,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r3.status, AdesValidationStatus::INVALID);
    assert_eq!(
        r3.sub_indication,
        Some(AdesSubIndication::CERT_HASH_MISMATCH)
    );

    // Row 4: timestamp present but invalid -> INDETERMINATE / TIMESTAMP_INVALID
    let r4 = ades.grade(
        true,
        true,
        true,
        true,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r4.status, AdesValidationStatus::INDETERMINATE);
    assert_eq!(
        r4.sub_indication,
        Some(AdesSubIndication::TIMESTAMP_INVALID)
    );

    // Row 5: cert outside validity period at bestSignatureTime -> INDETERMINATE / OUT_OF_BOUNDS_NO_POE
    let r5 = ades.grade(
        true,
        true,
        true,
        false,
        false,
        Some(&with_issuer),
        expired_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r5.status, AdesValidationStatus::INDETERMINATE);
    assert_eq!(
        r5.sub_indication,
        Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE)
    );

    // Row 6: missing issuer -> INDETERMINATE / CHAIN_INCOMPLETE
    let r6 = ades.grade(
        true,
        true,
        true,
        false,
        false,
        Some(&without_issuer),
        valid_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r6.status, AdesValidationStatus::INDETERMINATE);
    assert_eq!(r6.sub_indication, Some(AdesSubIndication::CHAIN_INCOMPLETE));

    // Row 7: REVOKED_BEFORE_SIGNING -> INVALID / CERT_REVOKED
    let r7 = ades.grade(
        true,
        true,
        true,
        false,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::RevokedBeforeSigning,
    );
    assert_eq!(r7.status, AdesValidationStatus::INVALID);
    assert_eq!(r7.sub_indication, Some(AdesSubIndication::CERT_REVOKED));

    // Row 8: REVOKED_AFTER_SIGNING (POE!) -> VALID / None
    let r8 = ades.grade(
        true,
        true,
        true,
        true,
        true,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::RevokedAfterSigning,
    );
    assert_eq!(r8.status, AdesValidationStatus::VALID);
    assert_eq!(r8.sub_indication, None);
    assert!(r8.is_valid());

    // Row 9: MISSING -> INDETERMINATE / REVOCATION_DATA_MISSING
    let r9 = ades.grade(
        true,
        true,
        true,
        false,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::Missing,
    );
    assert_eq!(r9.status, AdesValidationStatus::INDETERMINATE);
    assert_eq!(
        r9.sub_indication,
        Some(AdesSubIndication::REVOCATION_DATA_MISSING)
    );

    // Row 10: GOOD -> VALID / None
    let r10 = ades.grade(
        true,
        true,
        true,
        false,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::Good,
    );
    assert_eq!(r10.status, AdesValidationStatus::VALID);
    assert_eq!(r10.sub_indication, None);

    // Row 11: UNKNOWN -> INDETERMINATE / REVOCATION_DATA_MISSING
    let r11 = ades.grade(
        true,
        true,
        true,
        false,
        false,
        Some(&with_issuer),
        valid_sign_time,
        RevocationOutcome::Unknown,
    );
    assert_eq!(r11.status, AdesValidationStatus::INDETERMINATE);
    assert_eq!(
        r11.sub_indication,
        Some(AdesSubIndication::REVOCATION_DATA_MISSING)
    );
}

#[test]
fn ades_verifier_check_revocation_embedded_and_online_poe_scenarios() {
    let ades = AdesVerifier::new();
    let early = fixed_dt("2000-01-01T00:00:00Z");
    let late = fixed_dt("2100-01-01T00:00:00Z");

    // 1. Both checks off -> Skipped
    let rsa_leaf = parse_cert_resource("certs/individual_valid_sign_2004_rsa.cer");
    let val_rsa = ValidatedCertificate::from_cert(rsa_leaf.clone());
    assert_eq!(
        ades.check_revocation(&val_rsa, early, &EmbeddedRevocation::empty(), false, false),
        RevocationOutcome::Skipped
    );

    // 2. Embedded OCSP GOOD for individual 2004 RSA
    // Wait: check serial inside ocsp_response_individual_sign_2004.bin (4279390A141F5353A62947B61ED65E81741467D1 = SIGNED_CMS cert!)
    let mut matching_2004_cert = rsa_leaf.clone();
    matching_2004_cert.serial_bytes =
        hex::decode("4279390A141F5353A62947B61ED65E81741467D1").unwrap();
    let val_matching_2004 = ValidatedCertificate::from_cert(matching_2004_cert);
    let embedded_good_ocsp = EmbeddedRevocation {
        crls: Vec::new(),
        ocsp_responses: vec![load_resource_bytes(
            "ocsp/ocsp_response_individual_sign_2004.bin",
        )],
    };
    assert_eq!(
        ades.check_revocation(&val_matching_2004, early, &embedded_good_ocsp, true, false),
        RevocationOutcome::Good
    );

    // 3. Embedded OCSP REVOKED for CEO 2015: POE early -> RevokedAfterSigning, late -> RevokedBeforeSigning
    let nca_2015_ca = parse_cert_b64(NCA_2015_CERT_B64);
    let mut ceo_2015_cert = nca_2015_ca.clone();
    ceo_2015_cert.issuer_dn_der = nca_2015_ca.subject_dn_der.clone();
    ceo_2015_cert.serial_bytes = hex::decode("3A90343E720594C55204B19CB9A402422EF0E622").unwrap();
    let val_ceo_2015 = ValidatedCertificate::from_cert(ceo_2015_cert);

    let embedded_rev_ocsp = EmbeddedRevocation {
        crls: Vec::new(),
        ocsp_responses: vec![load_resource_bytes(
            "ocsp/ocsp_response_ceo_2015_revoked.bin",
        )],
    };
    assert_eq!(
        ades.check_revocation(&val_ceo_2015, early, &embedded_rev_ocsp, true, false),
        RevocationOutcome::RevokedAfterSigning
    );
    assert_eq!(
        ades.check_revocation(&val_ceo_2015, late, &embedded_rev_ocsp, true, false),
        RevocationOutcome::RevokedBeforeSigning
    );

    // 4. Embedded OCSP with non-matching serial -> Missing
    let mut active_2015_cert = val_ceo_2015.cert.clone();
    active_2015_cert.serial_bytes =
        hex::decode("8ff06211dc82beb00253ffa000f1de84abef454f").unwrap();
    let val_active_2015 = ValidatedCertificate::from_cert(active_2015_cert);
    assert_eq!(
        ades.check_revocation(&val_active_2015, early, &embedded_rev_ocsp, true, false),
        RevocationOutcome::Missing
    );

    // 5. Embedded CRL: revoking signer (early vs late), non-revoking signer -> Good, foreign CRL -> Missing
    let gost2022_crl =
        ParsedCrl::from_bytes(&load_resource_bytes("crl/nca_gost2022_test.crl")).unwrap();
    let rsa_crl = ParsedCrl::from_bytes(&load_resource_bytes("crl/nca_rsa_test.crl")).unwrap();
    let embedded_2022_crl = EmbeddedRevocation {
        crls: vec![gost2022_crl],
        ocsp_responses: Vec::new(),
    };
    assert_eq!(
        ades.check_revocation(&val_ceo_2015, early, &embedded_2022_crl, false, true),
        RevocationOutcome::RevokedAfterSigning
    );
    assert_eq!(
        ades.check_revocation(&val_ceo_2015, late, &embedded_2022_crl, false, true),
        RevocationOutcome::RevokedBeforeSigning
    );
    assert_eq!(
        ades.check_revocation(&val_active_2015, early, &embedded_2022_crl, false, true),
        RevocationOutcome::Good
    );

    let embedded_foreign_crl = EmbeddedRevocation {
        crls: vec![rsa_crl],
        ocsp_responses: Vec::new(),
    };
    assert_eq!(
        ades.check_revocation(&val_active_2015, early, &embedded_foreign_crl, false, true),
        RevocationOutcome::Missing
    );

    // 6. Strictest outcome wins when embedded says Good and online CRL says RevokedBeforeSigning
    let mut online_revoked = val_active_2015.clone();
    online_revoked.crl_status = Some(CrlStatus {
        result: CrlResult::REVOKED,
        file: Some("online.crl".to_owned()),
        revocation_date: Some(fixed_dt("2025-01-01T00:00:00Z")),
        reason: "KEY_COMPROMISE".to_owned(),
    });
    assert_eq!(
        ades.check_revocation(
            &online_revoked,
            fixed_dt("2026-09-02T11:00:00Z"),
            &embedded_2022_crl,
            false,
            true
        ),
        RevocationOutcome::RevokedBeforeSigning
    );

    // 7. bestSignatureTime & verifiedTimestamp
    let tsp_tok = parse_tsp_token(&load_resource_bytes("tsp/tsp_token.bin")).unwrap();
    let verified_ok = ades.verified_timestamp(Some(&tsp_tok), &[0xCA, 0xFE, 0xBA, 0xBE]);
    assert!(verified_ok.is_some());
    assert!(
        ades.verified_timestamp(Some(&tsp_tok), &[1, 2, 3])
            .is_none()
    );
    assert!(
        ades.verified_timestamp(None, &[0xCA, 0xFE, 0xBA, 0xBE])
            .is_none()
    );
    assert_eq!(
        ades.best_signature_time(verified_ok.as_ref(), early),
        fixed_dt("2022-09-18T13:20:14Z")
    );
    assert_eq!(ades.best_signature_time(None, early), early);
}

#[tokio::test]
async fn certificate_service_lt_collection_x509_info_and_sba_sign_verify() {
    let tmp = TempDirGuard::new("cert_service");
    let http = Arc::new(MockHttpClient::default());
    let ocsp_url = "http://ocsp.test/";

    let crl_svc = Arc::new(CrlService::new(
        &tmp.path,
        CrlServiceConfig {
            full: CrlTierConfig::new(true, Some(10), ""),
            delta: CrlTierConfig::disabled(),
            service_type: CRL_DEFAULT.to_owned(),
        },
        http.clone(),
    ));
    let ocsp_svc = Arc::new(OcspService::new(
        OcspServiceConfig::new(ocsp_url),
        http.clone(),
    ));
    let ca_svc = Arc::new(CaService::new(
        &tmp.path,
        CaServiceConfig::disabled(),
        http.clone(),
        None,
    ));

    let rsa_ca = parse_cert_resource("ca/nca_rsa_test.crt");
    let leaf_rsa = parse_cert_resource("certs/individual_valid_sign_2004_rsa.cer");
    ca_svc.set_certificates(vec![rsa_ca.clone()]);

    let cert_svc = CertificateService::new(crl_svc.clone(), ocsp_svc, ca_svc);

    // 1. No OCSP and no CRL -> ClientError (HTTP 400)
    http.push_post(ocsp_url, Err(AppError::server("offline")));
    let err = cert_svc
        .collect_ades_validation_data(&leaf_rsa, &[])
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 400);

    // 2. OCSP available -> embeds OCSP and skips leaf CRL
    let ocsp_bytes = load_resource_bytes("ocsp/ocsp_response_individual_sign_2004.bin");
    http.push_post(ocsp_url, Ok((200, ocsp_bytes)));
    let lt_with_ocsp = cert_svc
        .collect_ades_validation_data(&leaf_rsa, &[])
        .await
        .expect("LT data with OCSP");
    assert_eq!(lt_with_ocsp.certificates.len(), 2);
    assert_eq!(lt_with_ocsp.ocsps_der.len(), 1);
    assert!(lt_with_ocsp.crls_der.is_empty());

    // 3. OCSP unavailable, cached CRL available -> falls back to CRL!
    let full_crl_dir = tmp.path.join(CRL_CACHE_FULL_DIR_NAME);
    std::fs::create_dir_all(&full_crl_dir).unwrap();
    std::fs::write(
        full_crl_dir.join("nca_rsa_test.crl"),
        load_resource_bytes("crl/nca_rsa_test.crl"),
    )
    .unwrap();
    http.push_post(ocsp_url, Err(AppError::server("offline")));
    let lt_with_crl = cert_svc
        .collect_ades_validation_data(&leaf_rsa, std::slice::from_ref(&rsa_ca))
        .await
        .expect("LT data with fallback CRL");
    assert_eq!(
        lt_with_crl.certificates.len(),
        2,
        "extra_certs deduped against chain"
    );
    assert!(lt_with_crl.ocsps_der.is_empty());
    assert_eq!(lt_with_crl.crls_der.len(), 1);

    // 4. x509_info: valid at 2022-06-01, expired at 2026-09-02, empty list -> !valid, invalid cert -> "[0]: Invalid certificate given."
    let leaf_b64 = base64::engine::general_purpose::STANDARD.encode(&leaf_rsa.der);
    let info_valid = cert_svc
        .x509_info(
            std::slice::from_ref(&leaf_b64),
            false,
            true,
            fixed_dt("2022-06-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(info_valid.valid);
    assert_eq!(info_valid.signers.len(), 1);
    assert_eq!(
        info_valid.signers[0]
            .as_ref()
            .unwrap()
            .subject
            .as_ref()
            .unwrap()
            .iin
            .as_deref(),
        Some("123456789011")
    );

    let info_expired = cert_svc
        .x509_info(
            &[CERT_INDIVIDUAL_B64.to_owned()],
            false,
            false,
            fixed_dt("2026-09-02T11:00:00Z"),
        )
        .await
        .unwrap();
    assert!(!info_expired.valid);
    assert_eq!(info_expired.signers.len(), 1);

    let info_empty = cert_svc
        .x509_info(&[], false, false, fixed_dt("2026-09-02T11:00:00Z"))
        .await
        .unwrap();
    assert!(!info_empty.valid);
    assert!(info_empty.signers.is_empty());

    let info_bad = cert_svc
        .x509_info(
            &["YXNkYXNk".to_owned()],
            false,
            false,
            fixed_dt("2026-09-02T11:00:00Z"),
        )
        .await
        .unwrap();
    assert!(!info_bad.valid);
    assert_eq!(info_bad.message, "[0]: Invalid certificate given.");
    assert_eq!(info_bad.signers, vec![None]);

    // 5. sba_sign + sba_verify + pkcs12_info + pkcs12_aliases via mock CryptoProvider
    struct MockKeyCrypto {
        cert: ParsedCert,
    }
    impl CryptoProvider for MockKeyCrypto {
        fn digest_by_oid(&self, oid: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
            KalkanCryptoProvider.digest_by_oid(oid, data)
        }
        fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
            KalkanCryptoProvider.parse_x509_der(der)
        }
        fn parse_x509_pem_or_der(&self, bytes: &[u8]) -> Result<ParsedCert, AppError> {
            KalkanCryptoProvider.parse_x509_pem_or_der(bytes)
        }
        fn verify_cert_signature(&self, c: &ParsedCert, i: &ParsedCert) -> Result<bool, AppError> {
            KalkanCryptoProvider.verify_cert_signature(c, i)
        }
        fn verify_data(
            &self,
            _spki: &[u8],
            _oid: &str,
            data: &[u8],
            sig: &[u8],
        ) -> Result<bool, AppError> {
            let expected = KalkanCryptoProvider.digest_by_oid("SHA-256", data)?;
            Ok(sig == expected.as_slice())
        }
        fn sign_data(&self, _key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
            KalkanCryptoProvider.digest_by_oid("SHA-256", data)
        }
        fn list_pkcs12_aliases(&self, _b64: &str, _pw: &str) -> Result<Vec<String>, AppError> {
            Ok(vec!["mock-alias".to_owned()])
        }
        fn read_pkcs12(
            &self,
            b64: &str,
            _alias: Option<&str>,
            _pw: &str,
        ) -> Result<Pkcs12KeyEntry, AppError> {
            if b64 == "bad" {
                return Err(AppError::key("bad key"));
            }
            Ok(Pkcs12KeyEntry {
                alias: "mock-alias".to_owned(),
                private_key: PrivateKeyMaterial {
                    sign_alg: SignAlg::RsaSha256,
                    key_bytes: vec![1, 2, 3],
                    params_oid: None,
                    pkcs8_der: vec![1, 2, 3],
                },
                certificate: self.cert.clone(),
                chain: Vec::new(),
            })
        }
    }

    let mock_crypto = Arc::new(MockKeyCrypto {
        cert: leaf_rsa.clone(),
    });
    let sba_svc = CertificateService::with_crypto(
        crl_svc,
        Arc::new(OcspService::new(OcspServiceConfig::empty(), http)),
        cert_svc.ca_service.clone(),
        mock_crypto,
    );

    let signer_req = SignerRequest {
        key: "good".to_owned(),
        password: "pw".to_owned(),
        key_alias: None,
        reference_uri: None,
    };
    let signed = sba_svc.sba_sign(&signer_req, "hello sba").unwrap();
    let verified = sba_svc
        .sba_verify(
            &signed.certificate,
            &signed.signature,
            "hello sba",
            false,
            true,
            fixed_dt("2022-06-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(verified.valid);

    let bad_verify = sba_svc
        .sba_verify(
            "YXNkYXNk",
            "YXNk",
            "x",
            false,
            false,
            fixed_dt("2022-06-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(!bad_verify.valid);
    assert_eq!(bad_verify.message, "[0]: Invalid certificate given.");

    let p12_res = sba_svc
        .pkcs12_info(
            std::slice::from_ref(&signer_req),
            false,
            true,
            fixed_dt("2022-06-01T00:00:00Z"),
        )
        .await
        .unwrap();
    assert!(p12_res.valid);
    assert_eq!(
        sba_svc.pkcs12_aliases(&[signer_req]).unwrap(),
        vec![vec!["mock-alias".to_owned()]]
    );

    let bad_signer = SignerRequest {
        key: "bad".to_owned(),
        password: "pw".to_owned(),
        key_alias: None,
        reference_uri: None,
    };
    assert_eq!(
        sba_svc
            .sba_sign(&bad_signer, "x")
            .unwrap_err()
            .status_code(),
        500
    );
}

// ============================================================================
// 6. Bounded HTTP Stream & Utility Parity Tests (UtilBoundedHttpTest)
// ============================================================================

#[test]
fn bounded_http_readers_and_sha1_url_map_match_java_util() {
    assert_eq!(
        read_stream_bounded(Some(5), std::io::Cursor::new(b"hello"), 1024).unwrap(),
        b"hello"
    );

    // Poisoned stream must NEVER be read when Content-Length exceeds limit
    struct PoisonReader;
    impl Read for PoisonReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            panic!("body must not be read when Content-Length > max_bytes");
        }
    }
    assert!(read_stream_bounded(Some(5000), PoisonReader, 1024).is_err());

    let mut sink = Vec::new();
    assert!(copy_stream_bounded(Some(5000), PoisonReader, &mut sink, 1024).is_err());

    // Chunked stream (declared length None) exceeding limit is aborted mid-stream
    let big = vec![0u8; 4096];
    assert!(read_stream_bounded(None, std::io::Cursor::new(&big), 1024).is_err());
    let mut sink2 = Vec::new();
    assert!(copy_stream_bounded(None, std::io::Cursor::new(&big), &mut sink2, 1024).is_err());
    assert!(sink2.len() <= 1024);

    // Uppercase SHA-1 hex + url_map parity
    let h = sha1_hex_upper("http://crl.pki.gov.kz/nca_rsa_2022.crl");
    assert_eq!(h.len(), 40);
    assert!(
        h.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
    );

    let map = url_map("http://a.test/1.crl   http://b.test/2.crl not-a-url");
    assert_eq!(map.len(), 2);

    // Fractional GeneralizedTime parsing sanity check
    let frac_tlv = encode_tlv(TAG_GENERALIZED_TIME, b"20260902110000.250Z");
    let parsed_frac =
        ncanode_pki::asn1::parse_asn1_time(read_single_tlv(&frac_tlv, true).unwrap()).unwrap();
    assert_eq!(
        parsed_frac,
        Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap() + chrono::Duration::milliseconds(250)
    );
}
