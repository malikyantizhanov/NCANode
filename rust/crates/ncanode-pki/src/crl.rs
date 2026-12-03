//! Streaming zero-bloat ASN.1 DER CRL parser, compact binary-search index, and disk cache (`CrlWrapper` + `CrlService`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, TimeZone, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::{AppError, CertificateRevocation, CertificateRevocationStatus};
use serde::{Deserialize, Serialize};

use crate::asn1::{
    DerCursor, TAG_BOOLEAN, TAG_ENUMERATED, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING,
    TAG_OID, TAG_SEQUENCE, TAG_UTC_TIME, cmp_normalized_serial, decode_oid, decode_pem_or_der,
    normalize_serial_bytes, parse_asn1_time, read_single_tlv,
};
use crate::http::{MAX_CRL_DOWNLOAD_BYTES, PkiHttpClient, sha1_hex_upper, url_map};

pub const CRL_DEFAULT: &str = "default";
pub const CRL_CA: &str = "ca-crl";
pub const CRL_CACHE_FULL_DIR_NAME: &str = "crl/full";
pub const CRL_CACHE_DELTA_DIR_NAME: &str = "crl/delta";
const CRL_FILE_EXTENSION: &str = ".crl";

/// RFC 5280 §5.3.1 `CRLReason` codes matching `java.security.cert.CRLReason` ordinals & names 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CrlReason {
    Unspecified = 0,
    KeyCompromise = 1,
    CaCompromise = 2,
    AffiliationChanged = 3,
    Superseded = 4,
    CessationOfOperation = 5,
    CertificateHold = 6,
    Unused = 7,
    RemoveFromCrl = 8,
    PrivilegeWithdrawn = 9,
    AaCompromise = 10,
}

impl CrlReason {
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Unspecified),
            1 => Some(Self::KeyCompromise),
            2 => Some(Self::CaCompromise),
            3 => Some(Self::AffiliationChanged),
            4 => Some(Self::Superseded),
            5 => Some(Self::CessationOfOperation),
            6 => Some(Self::CertificateHold),
            7 => Some(Self::Unused),
            8 => Some(Self::RemoveFromCrl),
            9 => Some(Self::PrivilegeWithdrawn),
            10 => Some(Self::AaCompromise),
            _ => None,
        }
    }

    /// Returns the exact Java `CRLReason.toString()` enum identifier.
    pub fn as_java_str(self) -> &'static str {
        match self {
            Self::Unspecified => "UNSPECIFIED",
            Self::KeyCompromise => "KEY_COMPROMISE",
            Self::CaCompromise => "CA_COMPROMISE",
            Self::AffiliationChanged => "AFFILIATION_CHANGED",
            Self::Superseded => "SUPERSEDED",
            Self::CessationOfOperation => "CESSATION_OF_OPERATION",
            Self::CertificateHold => "CERTIFICATE_HOLD",
            Self::Unused => "UNUSED",
            Self::RemoveFromCrl => "REMOVE_FROM_CRL",
            Self::PrivilegeWithdrawn => "PRIVILEGE_WITHDRAWN",
            Self::AaCompromise => "AA_COMPROMISE",
        }
    }
}

impl std::fmt::Display for CrlReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_java_str())
    }
}

/// Revocation lookup result for a single revoked certificate entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedEntry {
    pub revocation_millis: i64,
    pub reason: Option<CrlReason>,
}

impl RevokedEntry {
    pub fn revocation_time(&self) -> DateTime<Utc> {
        Utc.timestamp_millis_opt(self.revocation_millis)
            .single()
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
    }
}

/// Result enum matching `kz.ncanode.dto.crl.CrlResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrlResult {
    ACTIVE,
    REVOKED,
}

/// CRL check outcome matching `kz.ncanode.dto.crl.CrlStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlStatus {
    pub result: CrlResult,
    pub file: Option<String>,
    pub revocation_date: Option<DateTime<Utc>>,
    pub reason: String,
}

impl CrlStatus {
    pub fn active() -> Self {
        Self {
            result: CrlResult::ACTIVE,
            file: None,
            revocation_date: None,
            reason: String::new(),
        }
    }

    pub fn revoked(file: impl Into<String>, entry: &RevokedEntry) -> Self {
        Self {
            result: CrlResult::REVOKED,
            file: Some(file.into()),
            revocation_date: Some(entry.revocation_time()),
            reason: entry
                .reason
                .map(|r| r.as_java_str().to_owned())
                .unwrap_or_default(),
        }
    }

    pub fn to_certificate_revocation_status(&self) -> CertificateRevocationStatus {
        CertificateRevocationStatus {
            revoked: self.result == CrlResult::REVOKED,
            by: CertificateRevocation::CRL,
            revocation_time: self.revocation_date,
            reason: self.reason.clone(),
        }
    }
}

/// Parsed CRL header metadata (without allocating entry objects).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlHeader {
    pub issuer_dn_der: Vec<u8>,
    pub this_update: DateTime<Utc>,
    pub next_update: Option<DateTime<Utc>>,
}

/// Compact flat-memory sorted index for one effective issuer inside a CRL.
#[derive(Debug, Clone)]
struct IssuerRevokedIndex {
    /// Contiguous packed normalized serial bytes in sorted order.
    serial_arena: Box<[u8]>,
    /// Start/end offsets into `serial_arena` (`len == entry_count + 1`).
    serial_offsets: Box<[u32]>,
    /// Unix epoch milliseconds for each entry (`len == entry_count`).
    revocation_millis: Box<[i64]>,
    /// `CrlReason` code (`0..=10`) or `-1` when absent (`len == entry_count`).
    reasons: Box<[i8]>,
}

impl IssuerRevokedIndex {
    #[inline]
    fn len(&self) -> usize {
        self.revocation_millis.len()
    }

    #[inline]
    fn serial_at(&self, idx: usize) -> &[u8] {
        let start = self.serial_offsets[idx] as usize;
        let end = self.serial_offsets[idx + 1] as usize;
        &self.serial_arena[start..end]
    }

    /// Sub-microsecond binary search over contiguous normalized serial bytes.
    pub fn find(&self, normalized_serial: &[u8]) -> Option<RevokedEntry> {
        let mut low = 0usize;
        let mut high = self.len();
        while low < high {
            let mid = low + ((high - low) >> 1);
            match cmp_normalized_serial(self.serial_at(mid), normalized_serial) {
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Greater => high = mid,
                std::cmp::Ordering::Equal => {
                    let reason_raw = self.reasons[mid];
                    let reason = if reason_raw < 0 {
                        None
                    } else {
                        CrlReason::from_code(reason_raw as u8)
                    };
                    return Some(RevokedEntry {
                        revocation_millis: self.revocation_millis[mid],
                        reason,
                    });
                }
            }
        }
        None
    }
}

/// Compact sorted CRL index (`CrlWrapper.java` counterpart).
///
/// Keyed by effective X.500 issuer DN DER bytes (supporting RFC 5280 §5.3.3 indirect CRL
/// `certificateIssuer` extension `2.5.29.29`).
#[derive(Debug, Clone)]
pub struct CrlIndex {
    pub header: CrlHeader,
    by_issuer: HashMap<Vec<u8>, IssuerRevokedIndex>,
}

#[derive(Clone, Copy)]
struct TempEntry {
    offset: u32,
    len: u16,
    revocation_millis: i64,
    reason: i8,
}

struct IssuerStaging {
    arena: Vec<u8>,
    entries: Vec<TempEntry>,
}

impl IssuerStaging {
    fn new() -> Self {
        Self {
            arena: Vec::new(),
            entries: Vec::new(),
        }
    }

    fn push(
        &mut self,
        norm_serial: &[u8],
        revocation_millis: i64,
        reason: Option<CrlReason>,
    ) -> Result<(), AppError> {
        let offset = u32::try_from(self.arena.len())
            .map_err(|_| AppError::server("CRL serial arena exceeds 4 GiB"))?;
        let len = u16::try_from(norm_serial.len())
            .map_err(|_| AppError::client("CRL serial number exceeds 65535 bytes"))?;
        self.arena.extend_from_slice(norm_serial);
        self.entries.push(TempEntry {
            offset,
            len,
            revocation_millis,
            reason: reason.map(|r| r as i8).unwrap_or(-1),
        });
        Ok(())
    }

    /// Sorts entries and returns `None` if duplicate serials exist for this issuer (matching `CrlWrapper.java`).
    fn into_sorted_index(mut self) -> Option<IssuerRevokedIndex> {
        let arena_ref = &self.arena;
        self.entries.sort_by(|a, b| {
            let sa = &arena_ref[a.offset as usize..(a.offset as usize + a.len as usize)];
            let sb = &arena_ref[b.offset as usize..(b.offset as usize + b.len as usize)];
            cmp_normalized_serial(sa, sb)
        });

        let count = self.entries.len();
        let mut sorted_arena = Vec::with_capacity(self.arena.len());
        let mut offsets = Vec::with_capacity(count + 1);
        let mut millis = Vec::with_capacity(count);
        let mut reasons = Vec::with_capacity(count);

        let mut prev_range: Option<(usize, usize)> = None;
        for entry in &self.entries {
            let cur_slice =
                &self.arena[entry.offset as usize..(entry.offset as usize + entry.len as usize)];
            if let Some((ps, pe)) = prev_range
                && &sorted_arena[ps..pe] == cur_slice
            {
                // Duplicate (issuer, serial) detected — caller must fall back to sequential scan!
                return None;
            }
            let start = sorted_arena.len();
            offsets.push(start as u32);
            sorted_arena.extend_from_slice(cur_slice);
            let end = sorted_arena.len();
            prev_range = Some((start, end));
            millis.push(entry.revocation_millis);
            reasons.push(entry.reason);
        }
        offsets.push(sorted_arena.len() as u32);

        Some(IssuerRevokedIndex {
            serial_arena: sorted_arena.into_boxed_slice(),
            serial_offsets: offsets.into_boxed_slice(),
            revocation_millis: millis.into_boxed_slice(),
            reasons: reasons.into_boxed_slice(),
        })
    }
}

impl CrlIndex {
    /// Streams a DER (or PEM) CRL into a compact `CrlIndex`.
    ///
    /// Returns `Ok(None)` if the same `(issuer, serial)` appears more than once in `revokedCertificates`,
    /// preserving exact `CrlWrapper.fromX509Crl` duplicate detection semantics.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Option<Self>, AppError> {
        let der = decode_pem_or_der(bytes)?;
        Self::try_from_der(&der)
    }

    /// Streams a DER `CertificateList` into a compact `CrlIndex`.
    pub fn try_from_der(der: &[u8]) -> Result<Option<Self>, AppError> {
        let mut staging: HashMap<Vec<u8>, IssuerStaging> = HashMap::new();
        let header = stream_crl_der(
            der,
            |effective_issuer_der, norm_serial, revocation_millis, reason| {
                if let Some(bucket) = staging.get_mut(effective_issuer_der) {
                    bucket.push(norm_serial, revocation_millis, reason)?;
                } else {
                    let mut bucket = IssuerStaging::new();
                    bucket.push(norm_serial, revocation_millis, reason)?;
                    staging.insert(effective_issuer_der.to_vec(), bucket);
                }
                Ok(())
            },
        )?;

        let mut by_issuer = HashMap::with_capacity(staging.len());
        for (issuer_der, bucket) in staging {
            let Some(sorted) = bucket.into_sorted_index() else {
                return Ok(None);
            };
            by_issuer.insert(issuer_der, sorted);
        }

        Ok(Some(Self { header, by_issuer }))
    }

    /// Looks up `(cert_issuer_dn_der, serial_bytes)` in `O(log N)` time.
    pub fn get_revoked_entry(
        &self,
        cert_issuer_dn_der: &[u8],
        serial_bytes: &[u8],
    ) -> Option<RevokedEntry> {
        let issuer_idx = self.by_issuer.get(cert_issuer_dn_der)?;
        issuer_idx.find(normalize_serial_bytes(serial_bytes))
    }

    /// Convenience lookup for a `ParsedCert`.
    pub fn get_revoked_for_cert(&self, cert: &ParsedCert) -> Option<RevokedEntry> {
        self.get_revoked_entry(&cert.issuer_dn_der, &cert.serial_bytes)
    }

    /// Total number of indexed revoked entries across all issuers.
    pub fn total_entries(&self) -> usize {
        self.by_issuer.values().map(IssuerRevokedIndex::len).sum()
    }
}

/// Complete CRL handle combining fast `CrlIndex` lookup with automatic sequential-scan fallback
/// when a CRL contains duplicate `(issuer, serial)` entries, plus retained DER bytes for LT embedding.
#[derive(Debug, Clone)]
pub struct ParsedCrl {
    pub header: CrlHeader,
    der: Vec<u8>,
    index: Option<CrlIndex>,
}

impl ParsedCrl {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        let der_cow = decode_pem_or_der(bytes)?;
        // Canonicalize to exact outer SEQUENCE slice
        let root = read_single_tlv(&der_cow, false)?;
        if root.tag != TAG_SEQUENCE {
            return Err(AppError::server("Invalid CRL: root is not a SEQUENCE"));
        }
        let der = root.full.to_vec();

        let mut staging: HashMap<Vec<u8>, IssuerStaging> = HashMap::new();
        let header = stream_crl_der(
            &der,
            |effective_issuer_der, norm_serial, revocation_millis, reason| {
                if let Some(bucket) = staging.get_mut(effective_issuer_der) {
                    bucket.push(norm_serial, revocation_millis, reason)?;
                } else {
                    let mut bucket = IssuerStaging::new();
                    bucket.push(norm_serial, revocation_millis, reason)?;
                    staging.insert(effective_issuer_der.to_vec(), bucket);
                }
                Ok(())
            },
        )?;

        let mut by_issuer = HashMap::with_capacity(staging.len());
        let mut all_unique = true;
        for (issuer_der, bucket) in staging {
            match bucket.into_sorted_index() {
                Some(sorted) => {
                    by_issuer.insert(issuer_der, sorted);
                }
                None => {
                    all_unique = false;
                    break;
                }
            }
        }

        let index = if all_unique {
            Some(CrlIndex {
                header: header.clone(),
                by_issuer,
            })
        } else {
            None
        };

        Ok(Self { header, der, index })
    }

    /// Returns `true` if the compact binary-search index was built (`false` if duplicate serials triggered fallback).
    pub fn is_indexed(&self) -> bool {
        self.index.is_some()
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn issuer_dn_der(&self) -> &[u8] {
        &self.header.issuer_dn_der
    }

    /// Looks up `(cert_issuer_dn_der, serial_bytes)` using the `O(log N)` index when unique,
    /// or streaming sequential scan (matching `X509CRL.getRevokedCertificate` last-entry-wins) on duplicate serials.
    pub fn get_revoked_entry(
        &self,
        cert_issuer_dn_der: &[u8],
        serial_bytes: &[u8],
    ) -> Option<RevokedEntry> {
        if let Some(ref idx) = self.index {
            idx.get_revoked_entry(cert_issuer_dn_der, serial_bytes)
        } else {
            let target_norm = normalize_serial_bytes(serial_bytes);
            let mut matched: Option<RevokedEntry> = None;
            let _ = stream_crl_der(
                &self.der,
                |eff_issuer, norm_serial, revocation_millis, reason| {
                    if eff_issuer == cert_issuer_dn_der && norm_serial == target_norm {
                        matched = Some(RevokedEntry {
                            revocation_millis,
                            reason,
                        });
                    }
                    Ok(())
                },
            );
            matched
        }
    }

    pub fn get_revoked_for_cert(&self, cert: &ParsedCert) -> Option<RevokedEntry> {
        self.get_revoked_entry(&cert.issuer_dn_der, &cert.serial_bytes)
    }
}

/// Core zero-allocation streaming parser over X.509 DER `CertificateList`.
fn stream_crl_der<'a, F>(der: &'a [u8], mut on_entry: F) -> Result<CrlHeader, AppError>
where
    F: FnMut(&'a [u8], &'a [u8], i64, Option<CrlReason>) -> Result<(), AppError>,
{
    let cert_list = read_single_tlv(der, false)
        .map_err(|e| AppError::server(format!("Malformed CRL outer TLV: {e}")))?;
    if cert_list.tag != TAG_SEQUENCE {
        return Err(AppError::server("CRL outer element is not a SEQUENCE"));
    }

    let mut outer_cur = DerCursor::new(cert_list.value);
    let tbs_tlv = outer_cur
        .next_expected(TAG_SEQUENCE)
        .map_err(|e| AppError::server(format!("Malformed CRL tbsCertList: {e}")))?;
    let _sig_alg = outer_cur
        .next_expected(TAG_SEQUENCE)
        .map_err(|e| AppError::server(format!("Malformed CRL signatureAlgorithm: {e}")))?;
    let _sig_val = outer_cur
        .next_tlv()
        .map_err(|e| AppError::server(format!("Malformed CRL signatureValue: {e}")))?;

    let mut tbs_cur = DerCursor::new(tbs_tlv.value);

    // Optional version INTEGER (v1 = 0, v2 = 1)
    if tbs_cur.peek_tag() == Some(TAG_INTEGER) {
        let ver_tlv = tbs_cur.next_tlv()?;
        if ver_tlv.value != [0x00] && ver_tlv.value != [0x01] {
            return Err(AppError::server("Invalid X.509 CRL version"));
        }
    }

    // signature AlgorithmIdentifier
    let _inner_sig_alg = tbs_cur
        .next_expected(TAG_SEQUENCE)
        .map_err(|e| AppError::server(format!("Malformed CRL inner signature alg: {e}")))?;

    // issuer Name
    let issuer_tlv = tbs_cur
        .next_expected(TAG_SEQUENCE)
        .map_err(|e| AppError::server(format!("Malformed CRL issuer DN: {e}")))?;
    if issuer_tlv.value.is_empty() {
        return Err(AppError::server("Empty issuer DN not allowed in X.509 CRL"));
    }
    let crl_issuer_der: &'a [u8] = issuer_tlv.full;

    // thisUpdate Time
    let this_update_tlv = tbs_cur
        .next_tlv()
        .map_err(|e| AppError::server(format!("Missing CRL thisUpdate: {e}")))?;
    let this_update = parse_asn1_time(this_update_tlv)
        .map_err(|e| AppError::server(format!("Invalid CRL thisUpdate: {e}")))?;

    // Optional nextUpdate Time
    let mut next_update = None;
    if matches!(
        tbs_cur.peek_tag(),
        Some(TAG_UTC_TIME | TAG_GENERALIZED_TIME)
    ) {
        let next_tlv = tbs_cur.next_tlv()?;
        next_update = Some(
            parse_asn1_time(next_tlv)
                .map_err(|e| AppError::server(format!("Invalid CRL nextUpdate: {e}")))?,
        );
    }

    // Optional revokedCertificates SEQUENCE OF SEQUENCE
    if tbs_cur.peek_tag() == Some(TAG_SEQUENCE) {
        let revoked_seq = tbs_cur.next_tlv()?;
        let mut entries_cur = DerCursor::new(revoked_seq.value);
        // Sticky effective issuer per RFC 5280 §5.3.3 & OpenJDK X509CRLImpl
        let mut current_issuer_der: &'a [u8] = crl_issuer_der;

        while !entries_cur.is_empty() {
            let entry_tlv = entries_cur
                .next_expected(TAG_SEQUENCE)
                .map_err(|e| AppError::server(format!("Malformed CRL entry: {e}")))?;
            let mut entry_cur = DerCursor::new(entry_tlv.value);

            let serial_tlv = entry_cur
                .next_expected(TAG_INTEGER)
                .map_err(|e| AppError::server(format!("Malformed CRL entry serial: {e}")))?;
            if serial_tlv.value.is_empty() {
                return Err(AppError::server("Empty serial INTEGER in CRL entry"));
            }
            let norm_serial = normalize_serial_bytes(serial_tlv.value);

            let rev_date_tlv = entry_cur
                .next_tlv()
                .map_err(|e| AppError::server(format!("Missing CRL entry revocationDate: {e}")))?;
            let rev_dt = parse_asn1_time(rev_date_tlv)
                .map_err(|e| AppError::server(format!("Invalid CRL entry revocationDate: {e}")))?;
            let rev_millis = rev_dt.timestamp_millis();

            let mut reason: Option<CrlReason> = None;

            if !entry_cur.is_empty() {
                let exts_tlv = entry_cur
                    .next_expected(TAG_SEQUENCE)
                    .map_err(|e| AppError::server(format!("Malformed crlEntryExtensions: {e}")))?;
                let mut ext_cur = DerCursor::new(exts_tlv.value);

                while !ext_cur.is_empty() {
                    let ext_seq = ext_cur.next_expected(TAG_SEQUENCE).map_err(|e| {
                        AppError::server(format!("Malformed CRL entry Extension: {e}"))
                    })?;
                    let mut fields = DerCursor::new(ext_seq.value);
                    let oid_tlv = fields.next_expected(TAG_OID)?;
                    if fields.peek_tag() == Some(TAG_BOOLEAN) {
                        let _crit = fields.next_tlv()?;
                    }
                    let ext_val_oct = fields.next_expected(TAG_OCTET_STRING)?;

                    // Fast byte comparison before stringifying OID!
                    // 2.5.29.21 (cRLReason) = [0x55, 0x1D, 0x15]
                    // 2.5.29.29 (certificateIssuer) = [0x55, 0x1D, 0x1D]
                    if oid_tlv.value == [0x55, 0x1D, 0x15] {
                        let enum_tlv = read_single_tlv(ext_val_oct.value, false)?;
                        if enum_tlv.tag == TAG_ENUMERATED && enum_tlv.value.len() == 1 {
                            reason = CrlReason::from_code(enum_tlv.value[0]);
                        }
                    } else if oid_tlv.value == [0x55, 0x1D, 0x1D] {
                        current_issuer_der = extract_certificate_issuer_dn_der(ext_val_oct.value)?;
                    } else {
                        let _ = decode_oid(oid_tlv.value)?;
                    }
                }
            }

            on_entry(current_issuer_der, norm_serial, rev_millis, reason)?;
        }
    }

    Ok(CrlHeader {
        issuer_dn_der: crl_issuer_der.to_vec(),
        this_update,
        next_update,
    })
}

/// Extracts X.500 `directoryName` (`[4] EXPLICIT Name`) DER slice from `CertificateIssuer` (`GeneralNames`).
fn extract_certificate_issuer_dn_der(extn_value: &[u8]) -> Result<&[u8], AppError> {
    let gns_seq = read_single_tlv(extn_value, false)
        .map_err(|e| AppError::server(format!("Invalid certificateIssuer GeneralNames: {e}")))?;
    if gns_seq.tag != TAG_SEQUENCE {
        return Err(AppError::server(
            "certificateIssuer extension is not GeneralNames SEQUENCE",
        ));
    }
    let mut cur = DerCursor::new(gns_seq.value);
    while !cur.is_empty() {
        let gn = cur.next_tlv()?;
        // directoryName is [4] EXPLICIT Name (tag 0xA4)
        if gn.tag == 0xA4 {
            let name_tlv = read_single_tlv(gn.value, false)?;
            if name_tlv.tag == TAG_SEQUENCE && !name_tlv.value.is_empty() {
                return Ok(name_tlv.full);
            }
        }
    }
    Err(AppError::server(
        "CertificateIssuer extension does not contain an X.500 directoryName",
    ))
}

/// Configuration for a single CRL tier (full or delta).
#[derive(Debug, Clone)]
pub struct CrlTierConfig {
    pub enabled: bool,
    pub ttl_minutes: Option<u64>,
    pub urls: BTreeMap<String, String>,
}

impl CrlTierConfig {
    pub fn new(enabled: bool, ttl_minutes: Option<u64>, space_separated_urls: &str) -> Self {
        Self {
            enabled,
            ttl_minutes,
            urls: url_map(space_separated_urls),
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ttl_minutes: None,
            urls: BTreeMap::new(),
        }
    }
}

/// Full + Delta CRL configuration for `CrlService`.
#[derive(Debug, Clone)]
pub struct CrlServiceConfig {
    pub full: CrlTierConfig,
    pub delta: CrlTierConfig,
    pub service_type: String,
}

impl CrlServiceConfig {
    pub fn disabled() -> Self {
        Self {
            full: CrlTierConfig::disabled(),
            delta: CrlTierConfig::disabled(),
            service_type: CRL_DEFAULT.to_owned(),
        }
    }
}

/// Cache invalidation key matching `CrlService.CrlFileKey(cacheDirectory, fileName, lastModified, size)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CrlFileKey {
    pub cache_directory: String,
    pub file_name: String,
    pub last_modified_nanos: u128,
    pub size: u64,
}

/// Disk-backed CRL cache & verifier (`CrlService.java` counterpart).
pub struct CrlService {
    cache_root: PathBuf,
    config: CrlServiceConfig,
    http: Arc<dyn PkiHttpClient>,
    indexes: RwLock<HashMap<CrlFileKey, Arc<ParsedCrl>>>,
    load_counter: AtomicUsize,
}

impl CrlService {
    pub fn new(
        cache_root: impl Into<PathBuf>,
        config: CrlServiceConfig,
        http: Arc<dyn PkiHttpClient>,
    ) -> Self {
        Self {
            cache_root: cache_root.into(),
            config,
            http,
            indexes: RwLock::new(HashMap::new()),
            load_counter: AtomicUsize::new(0),
        }
    }

    /// Number of times CRL files were parsed from disk (for cache-hit verification in unit tests).
    pub fn parse_count(&self) -> usize {
        self.load_counter.load(AtomicOrdering::SeqCst)
    }

    /// Number of currently cached CRL file entries in memory.
    pub fn cached_index_count(&self) -> usize {
        self.indexes.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn config(&self) -> &CrlServiceConfig {
        &self.config
    }

    /// Returns `true` when at least one full CRL file is present on disk or CRL scheduling is disabled.
    pub fn is_cache_ready(&self) -> bool {
        if !self.config.full.enabled
            || self.config.full.ttl_minutes.is_none()
            || self.config.full.ttl_minutes == Some(0)
        {
            return true;
        }
        match self.get_crl_files(CRL_CACHE_FULL_DIR_NAME) {
            Ok(files) => !files.is_empty(),
            Err(_) => false,
        }
    }

    /// Verifies `cert` against cached delta and full CRLs (`crl/delta` first, then `crl/full`).
    pub fn verify(&self, cert: &ParsedCert) -> Result<CrlStatus, AppError> {
        self.verify_by_issuer_and_serial(&cert.issuer_dn_der, &cert.serial_bytes)
    }

    /// Verifies `(issuer_dn_der, serial_bytes)` against cached delta and full CRLs.
    pub fn verify_by_issuer_and_serial(
        &self,
        issuer_dn_der: &[u8],
        serial_bytes: &[u8],
    ) -> Result<CrlStatus, AppError> {
        if !self.config.full.enabled {
            return Ok(CrlStatus::active());
        }

        for cache_dir in [CRL_CACHE_DELTA_DIR_NAME, CRL_CACHE_FULL_DIR_NAME] {
            let files = self.get_crl_files(cache_dir)?;
            self.forget_removed_crl_files(cache_dir, &files);

            for path in files {
                let parsed = self.get_or_load_crl(cache_dir, &path)?;
                if let Some(revoked) = parsed.get_revoked_entry(issuer_dn_der, serial_bytes) {
                    let file_name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_owned();
                    return Ok(CrlStatus::revoked(file_name, &revoked));
                }
            }
        }

        Ok(CrlStatus::active())
    }

    /// Returns DER-encoded CRLs from `crl/full` and `crl/delta` whose CRL issuer matches `cert_issuer_dn_der`.
    /// Used for embedding in XAdES-LT / CAdES-LT / PAdES-LT (`CrlService.getEncodedCrlsFor`).
    pub fn get_encoded_crls_for(
        &self,
        cert_issuer_dn_der: &[u8],
    ) -> Result<Vec<Vec<u8>>, AppError> {
        let mut result = Vec::new();
        for cache_dir in [CRL_CACHE_FULL_DIR_NAME, CRL_CACHE_DELTA_DIR_NAME] {
            for path in self.get_crl_files(cache_dir)? {
                let parsed = self.get_or_load_crl(cache_dir, &path)?;
                if parsed.issuer_dn_der() == cert_issuer_dn_der {
                    result.push(parsed.der().to_vec());
                }
            }
        }
        Ok(result)
    }

    /// Updates full CRL cache (`crl/full`) without holding locks across network I/O.
    pub async fn update_full_cache(
        &self,
        force: bool,
        now: DateTime<Utc>,
    ) -> Result<usize, AppError> {
        self.update_cache(force, &self.config.full, CRL_CACHE_FULL_DIR_NAME, now)
            .await
    }

    /// Updates delta CRL cache (`crl/delta`) without holding locks across network I/O.
    pub async fn update_delta_cache(
        &self,
        force: bool,
        now: DateTime<Utc>,
    ) -> Result<usize, AppError> {
        self.update_cache(force, &self.config.delta, CRL_CACHE_DELTA_DIR_NAME, now)
            .await
    }

    /// Updates a specific CRL cache directory (`crl/full` or `crl/delta`) matching `CrlService.updateCache`.
    pub async fn update_cache(
        &self,
        force: bool,
        tier: &CrlTierConfig,
        cache_dir_name: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, AppError> {
        let Some(ttl_min) = tier.ttl_minutes else {
            return Ok(0);
        };
        if !tier.enabled || ttl_min == 0 {
            return Ok(0);
        }

        let now_millis = now.timestamp_millis();
        let ttl_millis = (ttl_min as i64).saturating_mul(60_000);
        let mut own_file_names = HashSet::new();
        let mut updated_count = 0usize;

        for (hash_key, url) in &tier.urls {
            let file_name = format!("{hash_key}{CRL_FILE_EXTENSION}");
            let path = self.ensure_cache_dir(cache_dir_name)?.join(&file_name);
            own_file_names.insert(file_name.clone());

            if !force && is_file_actual(&path, now_millis, ttl_millis) {
                continue;
            }

            if self.refresh_crl(cache_dir_name, url).await {
                updated_count += 1;
            }
        }

        // Remove stale files whose URLs are no longer in configuration
        for path in self.get_crl_files(cache_dir_name)? {
            let Some(fname) = path.file_name().and_then(|s| s.to_str()).map(str::to_owned) else {
                continue;
            };
            if own_file_names.contains(&fname) || is_file_actual(&path, now_millis, ttl_millis) {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                self.forget_crl_file(cache_dir_name, &fname);
            } else {
                tracing::error!("Cannot delete stale CRL cache file: {:?}", path);
            }
        }

        Ok(updated_count)
    }

    /// Downloads a single CRL URL into `cache_dir_name` via atomic `.part` replacement, swallowing transport failures
    /// so existing cached CRLs continue serving (`CrlService.downloadCrl`).
    pub async fn download_crl(&self, cache_dir_name: &str, url: &str) -> bool {
        self.refresh_crl(cache_dir_name, url).await
    }

    async fn refresh_crl(&self, cache_dir_name: &str, url: &str) -> bool {
        let Ok(dir) = self.ensure_cache_dir(cache_dir_name) else {
            return false;
        };
        let file_name = format!("{}{CRL_FILE_EXTENSION}", sha1_hex_upper(url));
        let target = dir.join(&file_name);

        match self
            .http
            .get_to_file(url, &target, MAX_CRL_DOWNLOAD_BYTES)
            .await
        {
            Ok(bytes) => {
                self.forget_crl_file(cache_dir_name, &file_name);
                tracing::info!("CRL file \"{file_name}\" downloaded ({bytes} bytes)");
                true
            }
            Err(e) => {
                tracing::error!("CRL download failure from {url}: {e}");
                false
            }
        }
    }

    /// Lists readable `.crl` files in `cache_dir_name` (ignoring `.part` temporary downloads).
    pub fn get_crl_files(&self, cache_dir_name: &str) -> Result<Vec<PathBuf>, AppError> {
        let dir = self.ensure_cache_dir(cache_dir_name)?;
        let read_dir = std::fs::read_dir(&dir)
            .map_err(|e| AppError::server(format!("Cannot read CRL directory {dir:?}: {e}")))?;

        let mut files = Vec::new();
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(CRL_FILE_EXTENSION))
            {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }

    /// Loads and parses a CRL file directly from disk (`ServerException` on corrupt CRL, matching `CrlService.loadCrl`).
    pub fn load_crl_file(&self, path: &Path) -> Result<ParsedCrl, AppError> {
        self.load_counter.fetch_add(1, AtomicOrdering::SeqCst);
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.crl");
        let bytes = std::fs::read(path)
            .map_err(|e| AppError::server(format!("Cannot load CRL file \"{name}\": {e}")))?;
        ParsedCrl::from_bytes(&bytes)
            .map_err(|e| AppError::server(format!("Cannot load CRL file \"{name}\": {e}")))
    }

    fn get_or_load_crl(
        &self,
        cache_dir_name: &str,
        path: &Path,
    ) -> Result<Arc<ParsedCrl>, AppError> {
        let key = crl_file_key(cache_dir_name, path)?;
        {
            let guard = self.indexes.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(&key) {
                return Ok(Arc::clone(existing));
            }
        }

        let loaded = Arc::new(self.load_crl_file(path)?);
        let mut guard = self.indexes.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(key).or_insert_with(|| Arc::clone(&loaded));
        Ok(Arc::clone(entry))
    }

    fn ensure_cache_dir(&self, sub_dir: &str) -> Result<PathBuf, AppError> {
        let dir = self.cache_root.join(sub_dir);
        if !dir.is_dir() {
            std::fs::create_dir_all(&dir).map_err(|e| {
                AppError::server(format!("Cannot create CRL cache directory {dir:?}: {e}"))
            })?;
        }
        Ok(dir)
    }

    fn forget_removed_crl_files(&self, cache_dir_name: &str, files: &[PathBuf]) {
        let mut actual = HashSet::with_capacity(files.len());
        for f in files {
            if let Ok(k) = crl_file_key(cache_dir_name, f) {
                actual.insert(k);
            }
        }
        let mut guard = self.indexes.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|k, _| k.cache_directory != cache_dir_name || actual.contains(k));
    }

    fn forget_crl_file(&self, cache_dir_name: &str, file_name: &str) {
        let mut guard = self.indexes.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|k, _| k.cache_directory != cache_dir_name || k.file_name != file_name);
    }
}

fn crl_file_key(cache_dir_name: &str, path: &Path) -> Result<CrlFileKey, AppError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| AppError::server(format!("Cannot stat CRL file {path:?}: {e}")))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_owned();
    Ok(CrlFileKey {
        cache_directory: cache_dir_name.to_owned(),
        file_name,
        last_modified_nanos: mtime,
        size: meta.len(),
    })
}

fn is_file_actual(path: &Path, now_millis: i64, ttl_millis: i64) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Some(mtime_millis) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
    else {
        return false;
    };
    now_millis.saturating_sub(mtime_millis) <= ttl_millis
}
