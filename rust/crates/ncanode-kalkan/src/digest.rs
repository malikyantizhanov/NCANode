//! Cryptographic hash functions and HMAC/PBKDF2 primitives for Kazakhstan PKI:
//! MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, KZ GOST 34.311-95 (`D-TEST`),
//! CryptoPro GOST R 34.11-94 (`D-A`), and GOST R 34.11-2015 Streebog-256 / Streebog-512.

use md5::Md5;
use ncanode_types::AppError;
use sha1::Sha1;
use sha2::{Digest as _, Sha224, Sha256, Sha384, Sha512};
use streebog::{Streebog256, Streebog512};

use crate::DigestAlg;
use crate::gost28147::{Gost28147, SBOX_D_A, SBOX_D_TEST};
use crate::oid::oids;

const C2: [u8; 32] = [
    0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff,
    0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00,
    0x00, 0xff, 0xff, 0x00, 0xff, 0x00, 0x00, 0xff,
    0xff, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0xff,
];

/// Streaming GOST 34.311-95 / GOST R 34.11-94 digest matching Kalkan `GOST3411Digest`.
#[derive(Clone)]
pub struct Gost3411_95 {
    h: [u8; 32],
    sum: [u8; 32],
    x_buf: [u8; 32],
    x_buf_off: usize,
    byte_count: u64,
    sbox: [u8; 128],
}

impl Gost3411_95 {
    /// Kazakhstan GOST 34.311-95 (`1.2.398.3.10.1.3.1`, `D-TEST` S-box).
    pub fn new_kz() -> Self {
        Self::new_with_sbox(&SBOX_D_TEST)
    }

    /// CryptoPro GOST R 34.11-94 (`1.2.643.2.2.9`, `D-A` S-box).
    pub fn new_cryptopro() -> Self {
        Self::new_with_sbox(&SBOX_D_A)
    }

    pub fn new_with_sbox(sbox: &[u8; 128]) -> Self {
        Self {
            h: [0u8; 32],
            sum: [0u8; 32],
            x_buf: [0u8; 32],
            x_buf_off: 0,
            byte_count: 0,
            sbox: *sbox,
        }
    }

    pub fn digest_kz(data: &[u8]) -> [u8; 32] {
        let mut d = Self::new_kz();
        d.update(data);
        d.finalize()
    }

    pub fn digest_cryptopro(data: &[u8]) -> [u8; 32] {
        let mut d = Self::new_cryptopro();
        d.update(data);
        d.finalize()
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while self.x_buf_off != 0 && !data.is_empty() {
            self.update_byte(data[0]);
            data = &data[1..];
        }
        while data.len() > 32 {
            let mut blk = [0u8; 32];
            blk.copy_from_slice(&data[..32]);
            self.sum_byte_array(&blk);
            self.process_block(&blk);
            data = &data[32..];
            self.byte_count += 32;
        }
        for &b in data {
            self.update_byte(b);
        }
    }

    fn update_byte(&mut self, b: u8) {
        self.x_buf[self.x_buf_off] = b;
        self.x_buf_off += 1;
        if self.x_buf_off == 32 {
            let blk = self.x_buf;
            self.sum_byte_array(&blk);
            self.process_block(&blk);
            self.x_buf_off = 0;
        }
        self.byte_count += 1;
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.byte_count.wrapping_mul(8);
        let mut l = [0u8; 32];
        l[0..8].copy_from_slice(&bit_len.to_le_bytes());

        while self.x_buf_off != 0 {
            self.update_byte(0);
        }

        self.process_block(&l);
        let sum = self.sum;
        self.process_block(&sum);
        self.h
    }

    fn sum_byte_array(&mut self, blk: &[u8; 32]) {
        let mut carry = 0u16;
        for i in 0..32 {
            let s = (self.sum[i] as u16) + (blk[i] as u16) + carry;
            self.sum[i] = s as u8;
            carry = s >> 8;
        }
    }

    #[inline]
    fn perm_p(w: &[u8; 32]) -> [u8; 32] {
        let mut k = [0u8; 32];
        for i in 0..8 {
            k[4 * i] = w[i];
            k[4 * i + 1] = w[8 + i];
            k[4 * i + 2] = w[16 + i];
            k[4 * i + 3] = w[24 + i];
        }
        k
    }

    #[inline]
    fn trans_a(x: &mut [u8; 32]) {
        let mut a = [0u8; 8];
        for i in 0..8 {
            a[i] = x[i] ^ x[i + 8];
        }
        x.copy_within(8..32, 0);
        x[24..32].copy_from_slice(&a);
    }

    #[inline]
    fn fw(s: &mut [u8; 32]) {
        let mut ws = [0u16; 16];
        for i in 0..16 {
            ws[i] = u16::from_le_bytes([s[2 * i], s[2 * i + 1]]);
        }
        let next_last = ws[0] ^ ws[1] ^ ws[2] ^ ws[3] ^ ws[12] ^ ws[15];
        for i in 0..15 {
            let bytes = ws[i + 1].to_le_bytes();
            s[2 * i] = bytes[0];
            s[2 * i + 1] = bytes[1];
        }
        let last_bytes = next_last.to_le_bytes();
        s[30] = last_bytes[0];
        s[31] = last_bytes[1];
    }

    fn process_block(&mut self, m: &[u8; 32]) {
        let mut u = self.h;
        let mut v = *m;
        let mut w = [0u8; 32];
        for i in 0..32 {
            w[i] = u[i] ^ v[i];
        }

        let mut s = [0u8; 32];
        let k0 = Self::perm_p(&w);
        let mut cipher = Gost28147::new(&k0, &self.sbox);
        let h0: [u8; 8] = self.h[0..8].try_into().unwrap();
        s[0..8].copy_from_slice(&cipher.encrypt_block(&h0));

        for step in 1..4 {
            Self::trans_a(&mut u);
            if step == 2 {
                for i in 0..32 {
                    u[i] ^= C2[i];
                }
            }
            Self::trans_a(&mut v);
            Self::trans_a(&mut v);
            for i in 0..32 {
                w[i] = u[i] ^ v[i];
            }
            let ki = Self::perm_p(&w);
            cipher.set_key(&ki);
            let off = step * 8;
            let hi: [u8; 8] = self.h[off..off + 8].try_into().unwrap();
            s[off..off + 8].copy_from_slice(&cipher.encrypt_block(&hi));
        }

        for _ in 0..12 {
            Self::fw(&mut s);
        }
        for i in 0..32 {
            s[i] ^= m[i];
        }
        Self::fw(&mut s);
        for i in 0..32 {
            s[i] ^= self.h[i];
        }
        for _ in 0..61 {
            Self::fw(&mut s);
        }
        self.h = s;
    }
}

/// Computes `alg` digest over `data`.
pub fn digest(alg: DigestAlg, data: &[u8]) -> Result<Vec<u8>, AppError> {
    Ok(match alg {
        DigestAlg::Md5 => Md5::digest(data).to_vec(),
        DigestAlg::Sha1 => Sha1::digest(data).to_vec(),
        DigestAlg::Sha224 => Sha224::digest(data).to_vec(),
        DigestAlg::Sha256 => Sha256::digest(data).to_vec(),
        DigestAlg::Sha384 => Sha384::digest(data).to_vec(),
        DigestAlg::Sha512 => Sha512::digest(data).to_vec(),
        DigestAlg::Gost95 => Gost3411_95::digest_kz(data).to_vec(),
        DigestAlg::Gost2015_256 => Streebog256::digest(data).to_vec(),
        DigestAlg::Gost2015_512 => Streebog512::digest(data).to_vec(),
    })
}

/// Computes digest by OID, JCA algorithm name, or XMLDSig algorithm URI.
pub fn digest_by_oid(oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
    let trimmed = oid_or_name.trim();
    if let Some(alg) = DigestAlg::from_oid_or_name(trimmed) {
        return digest(alg, data);
    }
    match trimmed {
        oids::CRYPTOPRO_GOSTR3411_94
        | oids::CRYPTOPRO_GOSTR3411_94_PARAM_SET
        | "GOSTR341194"
        | "GOSTR3411" => Ok(Gost3411_95::digest_cryptopro(data).to_vec()),
        _ => Err(AppError::client(format!(
            "Unsupported digest algorithm: {oid_or_name}"
        ))),
    }
}

/// Internal hash selector supporting all `DigestAlg`s plus CryptoPro GOST R 34.11-94.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashKind {
    Alg(DigestAlg),
    Gost94CryptoPro,
}

impl HashKind {
    pub(crate) fn from_oid_or_prf(oid: &str) -> Option<Self> {
        if let Some(a) = DigestAlg::from_oid_or_name(oid) {
            return Some(Self::Alg(a));
        }
        match oid {
            oids::HMAC_WITH_SHA1 => Some(Self::Alg(DigestAlg::Sha1)),
            oids::HMAC_WITH_SHA224 => Some(Self::Alg(DigestAlg::Sha224)),
            oids::HMAC_WITH_SHA256 => Some(Self::Alg(DigestAlg::Sha256)),
            oids::HMAC_WITH_SHA384 => Some(Self::Alg(DigestAlg::Sha384)),
            oids::HMAC_WITH_SHA512 => Some(Self::Alg(DigestAlg::Sha512)),
            oids::HMAC_WITH_GOSTR3411_94 | oids::CRYPTOPRO_GOSTR3411_94 => {
                Some(Self::Gost94CryptoPro)
            }
            oids::HMAC_WITH_GOSTR3411_2012_256 => Some(Self::Alg(DigestAlg::Gost2015_256)),
            oids::HMAC_WITH_GOSTR3411_2012_512 => Some(Self::Alg(DigestAlg::Gost2015_512)),
            _ => None,
        }
    }

    pub(crate) fn output_len(self) -> usize {
        match self {
            Self::Alg(a) => a.output_len(),
            Self::Gost94CryptoPro => 32,
        }
    }

    pub(crate) fn block_len(self) -> usize {
        match self {
            // Note: in BouncyCastle/Kalkan PKCS12ParametersGenerator & HMac:
            // GOST3411Digest.getByteLength() == 32!
            Self::Alg(a) => a.block_len(),
            Self::Gost94CryptoPro => 32,
        }
    }

    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Alg(a) => digest(a, data).expect("infallible digest"),
            Self::Gost94CryptoPro => Gost3411_95::digest_cryptopro(data).to_vec(),
        }
    }

    /// HMAC block length matching Kalkan's `HMac.blockLength` table (RFC 2104 / RFC 4357).
    pub(crate) fn hmac_block_len(self) -> usize {
        match self {
            Self::Alg(DigestAlg::Gost95) | Self::Gost94CryptoPro => 32,
            Self::Alg(a) => a.block_len(),
        }
    }
}

/// Generic RFC 2104 HMAC over `HashKind` (matching BouncyCastle/Kalkan `HMac`).
pub(crate) fn hmac_compute(kind: HashKind, key: &[u8], data: &[u8]) -> Vec<u8> {
    let block_len = kind.hmac_block_len();
    let effective_key = if key.len() > block_len {
        kind.hash(key)
    } else {
        key.to_vec()
    };

    let mut ipad = vec![0x36u8; block_len];
    let mut opad = vec![0x5cu8; block_len];
    for (i, &kb) in effective_key.iter().enumerate() {
        ipad[i] ^= kb;
        opad[i] ^= kb;
    }

    let mut inner_in = Vec::with_capacity(block_len + data.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(data);
    let inner_hash = kind.hash(&inner_in);

    let mut outer_in = Vec::with_capacity(block_len + inner_hash.len());
    outer_in.extend_from_slice(&opad);
    outer_in.extend_from_slice(&inner_hash);
    kind.hash(&outer_in)
}

/// Generic RFC 8018 PBKDF2-HMAC over `HashKind`.
pub(crate) fn pbkdf2_compute(
    kind: HashKind,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Vec<u8> {
    let iters = iterations.max(1);
    // Fast paths through the audited `pbkdf2` crate for the common SHA-2/SHA-1 PRFs.
    match kind {
        HashKind::Alg(DigestAlg::Sha1) => {
            let mut out = vec![0u8; dk_len];
            pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, iters, &mut out);
            return out;
        }
        HashKind::Alg(DigestAlg::Sha256) => {
            let mut out = vec![0u8; dk_len];
            pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iters, &mut out);
            return out;
        }
        HashKind::Alg(DigestAlg::Sha512) => {
            let mut out = vec![0u8; dk_len];
            pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iters, &mut out);
            return out;
        }
        _ => {}
    }
    let h_len = kind.output_len();
    let blocks = dk_len.div_ceil(h_len);
    let mut out = Vec::with_capacity(blocks * h_len);

    for block_idx in 1..=(blocks as u32) {
        let mut salt_block = Vec::with_capacity(salt.len() + 4);
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&block_idx.to_be_bytes());

        let mut u = hmac_compute(kind, password, &salt_block);
        let mut t = u.clone();
        for _ in 1..iters {
            u = hmac_compute(kind, password, &u);
            for (ti, &ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}
