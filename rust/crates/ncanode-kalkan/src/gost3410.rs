//! Pure-Rust Kazakhstan ECGOST 34.310-2004 & ECGOST R 34.10-2015 (256/512) elliptic-curve
//! cryptography, exact Kalkan curves, SPKI/PKCS#8 key codecs, and `r_LE || s_LE` signatures.

use ncanode_types::AppError;
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer as _;
use num_traits::{One as _, Zero as _};
use rand::RngCore as _;

use crate::SignAlg;
use crate::asn1::{
    self, Asn1Elem, encode_bit_string, encode_octet_string, encode_oid, encode_sequence,
};
use crate::oid::oids;

/// Elliptic curve $y^2 \equiv x^3 + a x + b \pmod p$ domain parameters.
#[derive(Debug, Clone)]
pub struct GostCurve {
    pub name: &'static str,
    pub oid: &'static str,
    pub coord_len: usize,
    pub p: BigUint,
    pub a: BigUint,
    pub b: BigUint,
    pub n: BigUint,
    pub gx: BigUint,
    pub gy: BigUint,
}

#[derive(Debug, Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl JacPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::one(),
            y: BigUint::one(),
            z: BigUint::zero(),
        }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    fn from_affine(x: BigUint, y: BigUint) -> Self {
        Self {
            x,
            y,
            z: BigUint::one(),
        }
    }
}

#[inline]
fn mod_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    let s = a + b;
    if s >= *p { s - p } else { s }
}

#[inline]
fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b { a - b } else { p - (b - a) }
}

#[inline]
fn mod_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

#[inline]
fn mod_sqr(a: &BigUint, p: &BigUint) -> BigUint {
    (a * a) % p
}

pub fn mod_inv(a: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    if a.is_zero() {
        return None;
    }
    let ai = BigInt::from_biguint(Sign::Plus, a.clone());
    let mi = BigInt::from_biguint(Sign::Plus, modulus.clone());
    let egcd = ai.extended_gcd(&mi);
    if !egcd.gcd.is_one() {
        return None;
    }
    let mut x = egcd.x % &mi;
    if x.sign() == Sign::Minus {
        x += &mi;
    }
    x.to_biguint()
}

impl GostCurve {
    #[allow(clippy::too_many_arguments)]
    fn from_hex(
        name: &'static str,
        oid: &'static str,
        coord_len: usize,
        p_hex: &str,
        a_hex: &str,
        b_hex: &str,
        n_hex: &str,
        gx_hex: &str,
        gy_hex: &str,
    ) -> Self {
        Self {
            name,
            oid,
            coord_len,
            p: BigUint::parse_bytes(p_hex.as_bytes(), 16).expect("valid p"),
            a: BigUint::parse_bytes(a_hex.as_bytes(), 16).expect("valid a"),
            b: BigUint::parse_bytes(b_hex.as_bytes(), 16).expect("valid b"),
            n: BigUint::parse_bytes(n_hex.as_bytes(), 16).expect("valid n"),
            gx: BigUint::parse_bytes(gx_hex.as_bytes(), 16).expect("valid gx"),
            gy: BigUint::parse_bytes(gy_hex.as_bytes(), 16).expect("valid gy"),
        }
    }

    pub fn by_oid(oid: &str) -> Option<Self> {
        match oid {
            // KZ GOST 34.310-2004 PKIGOVKZ-A / Gamma 2004 / CryptoPro-A / XchA
            oids::GOST34310_2004_PKIGOVKZ_A
            | oids::GAMMA_GOSTR34310_2004_KEY
            | oids::CRYPTOPRO_2001_A
            | oids::CRYPTOPRO_2001_XCH_A => Some(Self::from_hex(
                "Gost34310-2004-PKIGOVKZ-A",
                oids::GOST34310_2004_PKIGOVKZ_A,
                32,
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
                "a6",
                "ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893",
                "1",
                "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
            )),
            // CryptoPro-B
            oids::CRYPTOPRO_2001_B => Some(Self::from_hex(
                "GostR3410-2001-CryptoPro-B",
                oids::CRYPTOPRO_2001_B,
                32,
                "8000000000000000000000000000000000000000000000000000000000000c99",
                "8000000000000000000000000000000000000000000000000000000000000c96",
                "3e1af419a269a5f866a7d3c25c3df80ae979259373ff2b182f49d4ce7e1bbc8b",
                "800000000000000000000000000000015f700cfff1a624e5e497161bcc8a198f",
                "1",
                "3fa8124359f96680b83d1c3eb2c070e5c545c9858d03ecfb744bf8d717717efc",
            )),
            // CryptoPro-C / XchB
            oids::CRYPTOPRO_2001_C | oids::CRYPTOPRO_2001_XCH_B => Some(Self::from_hex(
                "GostR3410-2001-CryptoPro-C",
                oids::CRYPTOPRO_2001_C,
                32,
                "9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d759b",
                "9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d7598",
                "805a",
                "9b9f605f5a858107ab1ec85e6b41c8aa582ca3511eddfb74f02f3a6598980bb9",
                "0",
                "41ece55743711a8c3cbf3783cd08c0ee4d4dc440d4641a8f366e550dfdb3bb67",
            )),
            // Gamma 384-bit curve
            oids::GAMMA_GOSTR3411_94_WITH_GOSTR34310_2004 => Some(Self::from_hex(
                "Gost34310_2004_384",
                oids::GAMMA_GOSTR3411_94_WITH_GOSTR34310_2004,
                48,
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
                "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            )),
            // KZ GOST R 34.10-2015 256-bit ParamSetA (and TC26 256-A alias)
            oids::GOST3410_2015_256_PARAM_SET_A | "1.2.643.7.1.2.1.1.1" => Some(Self::from_hex(
                "Gost3410-2015-256-ParamSetA",
                oids::GOST3410_2015_256_PARAM_SET_A,
                32,
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
                "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335",
                "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513",
                "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67",
                "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28",
                "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c",
            )),
            // KZ GOST R 34.10-2015 512-bit ParamSetA (and TC26 512-A alias)
            oids::GOST3410_2015_512_PARAM_SET_A | "1.2.643.7.1.2.1.2.1" => Some(Self::from_hex(
                "Gost3410-2015-512-ParamSetA",
                oids::GOST3410_2015_512_PARAM_SET_A,
                64,
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7",
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc4",
                "e8c2505dedfc86ddc1bd0b2b6667f1da34b82574761cb0e879bd081cfd0b6265ee3cb090f30d27614cb4574010da90dd862ef9d4ebee4761503190785a71c760",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff27e69532f48d89116ff22b8d4e0560609b4b38abfad2b85dcacdb1411f10b275",
                "3",
                "7503cfe87a836ae3a61b8816e25450e6ce5e1c93acf1abc1778064fdcbefa921df1626be4fd036e93d75e6a50e3a41e98028fe5fc235f5b889a589cb5215f2a4",
            )),
            _ => None,
        }
    }

    pub fn default_for_sign_alg(alg: SignAlg) -> Option<Self> {
        match alg {
            SignAlg::Gost2004 => Self::by_oid(oids::GOST34310_2004_PKIGOVKZ_A),
            SignAlg::Gost2015_256 => Self::by_oid(oids::GOST3410_2015_256_PARAM_SET_A),
            SignAlg::Gost2015_512 => Self::by_oid(oids::GOST3410_2015_512_PARAM_SET_A),
            _ => None,
        }
    }

    pub fn is_on_curve(&self, x: &BigUint, y: &BigUint) -> bool {
        if x >= &self.p || y >= &self.p {
            return false;
        }
        let lhs = mod_sqr(y, &self.p);
        let x2 = mod_sqr(x, &self.p);
        let x3 = mod_mul(&x2, x, &self.p);
        let ax = mod_mul(&self.a, x, &self.p);
        let rhs = mod_add(&mod_add(&x3, &ax, &self.p), &self.b, &self.p);
        lhs == rhs
    }

    fn point_double(&self, pt: &JacPoint) -> JacPoint {
        if pt.is_infinity() || pt.y.is_zero() {
            return JacPoint::infinity();
        }
        let p = &self.p;
        // Standard EFD dbl-2007-bl Jacobian doubling for general `a`:
        // XX = X1^2, YY = Y1^2, YYYY = YY^2, ZZ = Z1^2
        // S = 2 * ((X1 + YY)^2 - XX - YYYY)
        // M = 3 * XX + a * ZZ^2
        // X3 = M^2 - 2*S
        // Y3 = M * (S - X3) - 8 * YYYY
        // Z3 = (Y1 + Z1)^2 - YY - ZZ
        let xx = mod_sqr(&pt.x, p);
        let yy = mod_sqr(&pt.y, p);
        let yyyy = mod_sqr(&yy, p);
        let zz = mod_sqr(&pt.z, p);

        let x_plus_yy = mod_add(&pt.x, &yy, p);
        let s_half = mod_sub(&mod_sub(&mod_sqr(&x_plus_yy, p), &xx, p), &yyyy, p);
        let s = mod_add(&s_half, &s_half, p);

        let three_xx = mod_add(&mod_add(&xx, &xx, p), &xx, p);
        let zz2 = mod_sqr(&zz, p);
        let a_zz2 = mod_mul(&self.a, &zz2, p);
        let m = mod_add(&three_xx, &a_zz2, p);

        let two_s = mod_add(&s, &s, p);
        let x3 = mod_sub(&mod_sqr(&m, p), &two_s, p);

        let two_yyyy = mod_add(&yyyy, &yyyy, p);
        let four_yyyy = mod_add(&two_yyyy, &two_yyyy, p);
        let eight_yyyy = mod_add(&four_yyyy, &four_yyyy, p);
        let y3 = mod_sub(&mod_mul(&m, &mod_sub(&s, &x3, p), p), &eight_yyyy, p);

        let y_plus_z = mod_add(&pt.y, &pt.z, p);
        let z3 = mod_sub(&mod_sub(&mod_sqr(&y_plus_z, p), &yy, p), &zz, p);

        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn point_add(&self, p1: &JacPoint, p2: &JacPoint) -> JacPoint {
        if p1.is_infinity() {
            return p2.clone();
        }
        if p2.is_infinity() {
            return p1.clone();
        }
        let p = &self.p;
        // Standard EFD add-2007-bl Jacobian addition:
        let z1z1 = mod_sqr(&p1.z, p);
        let z2z2 = mod_sqr(&p2.z, p);
        let u1 = mod_mul(&p1.x, &z2z2, p);
        let u2 = mod_mul(&p2.x, &z1z1, p);
        let s1 = mod_mul(&p1.y, &mod_mul(&p2.z, &z2z2, p), p);
        let s2 = mod_mul(&p2.y, &mod_mul(&p1.z, &z1z1, p), p);

        if u1 == u2 {
            if s1 == s2 {
                return self.point_double(p1);
            } else {
                return JacPoint::infinity();
            }
        }

        let h = mod_sub(&u2, &u1, p);
        let two_h = mod_add(&h, &h, p);
        let i = mod_sqr(&two_h, p);
        let j = mod_mul(&h, &i, p);
        let r_diff = mod_sub(&s2, &s1, p);
        let r = mod_add(&r_diff, &r_diff, p);
        let v = mod_mul(&u1, &i, p);

        let two_v = mod_add(&v, &v, p);
        let x3 = mod_sub(&mod_sub(&mod_sqr(&r, p), &j, p), &two_v, p);

        let two_s1_j = {
            let s1j = mod_mul(&s1, &j, p);
            mod_add(&s1j, &s1j, p)
        };
        let y3 = mod_sub(&mod_mul(&r, &mod_sub(&v, &x3, p), p), &two_s1_j, p);

        let z1_plus_z2 = mod_add(&p1.z, &p2.z, p);
        let z_base = mod_sub(&mod_sub(&mod_sqr(&z1_plus_z2, p), &z1z1, p), &z2z2, p);
        let z3 = mod_mul(&z_base, &h, p);

        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_affine(&self, pt: &JacPoint) -> Option<(BigUint, BigUint)> {
        if pt.is_infinity() {
            return None;
        }
        let z_inv = mod_inv(&pt.z, &self.p)?;
        let z_inv2 = mod_sqr(&z_inv, &self.p);
        let z_inv3 = mod_mul(&z_inv2, &z_inv, &self.p);
        let x = mod_mul(&pt.x, &z_inv2, &self.p);
        let y = mod_mul(&pt.y, &z_inv3, &self.p);
        Some((x, y))
    }

    pub fn scalar_mul_base(&self, k: &BigUint) -> Option<(BigUint, BigUint)> {
        self.scalar_mul(k, &self.gx, &self.gy)
    }

    pub fn scalar_mul(
        &self,
        k: &BigUint,
        px: &BigUint,
        py: &BigUint,
    ) -> Option<(BigUint, BigUint)> {
        if k.is_zero() {
            return None;
        }
        let base = JacPoint::from_affine(px.clone(), py.clone());
        let mut acc = JacPoint::infinity();
        let bits = k.bits();
        for bit in (0..bits).rev() {
            acc = self.point_double(&acc);
            if k.bit(bit) {
                acc = self.point_add(&acc, &base);
            }
        }
        self.to_affine(&acc)
    }

    /// Shamir's trick: computes $z_1 \cdot G + z_2 \cdot Q$ in a single pass.
    pub fn double_scalar_mul(
        &self,
        z1: &BigUint,
        z2: &BigUint,
        qx: &BigUint,
        qy: &BigUint,
    ) -> Option<(BigUint, BigUint)> {
        let g = JacPoint::from_affine(self.gx.clone(), self.gy.clone());
        let q = JacPoint::from_affine(qx.clone(), qy.clone());
        let g_plus_q = self.point_add(&g, &q);

        let mut acc = JacPoint::infinity();
        let max_bits = z1.bits().max(z2.bits());
        for bit in (0..max_bits).rev() {
            acc = self.point_double(&acc);
            match (z1.bit(bit), z2.bit(bit)) {
                (true, true) => acc = self.point_add(&acc, &g_plus_q),
                (true, false) => acc = self.point_add(&acc, &g),
                (false, true) => acc = self.point_add(&acc, &q),
                (false, false) => {}
            }
        }
        self.to_affine(&acc)
    }
}

/// Converts a `BigUint` into a fixed-length little-endian byte array.
pub fn uint_to_le_padded(val: &BigUint, len: usize) -> Vec<u8> {
    let mut le = val.to_bytes_le();
    le.resize(len, 0u8);
    le
}

/// Converts a `BigUint` into a fixed-length big-endian byte array.
pub fn uint_to_be_padded(val: &BigUint, len: usize) -> Vec<u8> {
    let be = val.to_bytes_be();
    if be.len() >= len {
        be[be.len() - len..].to_vec()
    } else {
        let mut out = vec![0u8; len];
        out[len - be.len()..].copy_from_slice(&be);
        out
    }
}

/// Signs a raw digest using Kalkan's exact `ECGOST3410Signer` + `r_LE || s_LE` serialization.
pub fn gost_sign_digest(
    curve: &GostCurve,
    d: &BigUint,
    digest: &[u8],
) -> Result<Vec<u8>, AppError> {
    if d.is_zero() || d >= &curve.n {
        return Err(AppError::server("Invalid GOST private scalar d"));
    }
    // Kalkan `ECGOST3410Signer`: reverse digest bytes, interpret as unsigned big-endian (= from_bytes_le(digest)).
    let e = BigUint::from_bytes_le(digest);
    let n_bits = curve.n.bits() as usize;
    let rand_bytes_len = n_bits.div_ceil(8);
    let top_mask = if n_bits.is_multiple_of(8) {
        0xffu8
    } else {
        (1u8 << (n_bits % 8)) - 1
    };

    let mut rng = rand::rngs::OsRng;
    loop {
        let mut k_bytes = vec![0u8; rand_bytes_len];
        rng.fill_bytes(&mut k_bytes);
        k_bytes[0] &= top_mask;
        let k = BigUint::from_bytes_be(&k_bytes);
        if k.is_zero() || k >= curve.n {
            continue;
        }
        let Some((cx, _)) = curve.scalar_mul_base(&k) else {
            continue;
        };
        let r = cx % &curve.n;
        if r.is_zero() {
            continue;
        }
        let s = ((&k * &e) + (d * &r)) % &curve.n;
        if s.is_zero() {
            continue;
        }
        let mut sig = Vec::with_capacity(curve.coord_len * 2);
        sig.extend_from_slice(&uint_to_le_padded(&r, curve.coord_len));
        sig.extend_from_slice(&uint_to_le_padded(&s, curve.coord_len));
        return Ok(sig);
    }
}

/// Verifies a GOST signature over a raw digest.
/// Uses Kalkan's `r_LE || s_LE` order, with `JDKGOST3410Signer`'s `s_BE || r_BE` fallback when `allow_be_fallback` is true.
pub fn gost_verify_digest(
    curve: &GostCurve,
    qx: &BigUint,
    qy: &BigUint,
    digest: &[u8],
    signature: &[u8],
    allow_be_fallback: bool,
) -> Result<bool, AppError> {
    if signature.len() != curve.coord_len * 2 {
        return Ok(false);
    }
    if !curve.is_on_curve(qx, qy) {
        return Ok(false);
    }
    let e = BigUint::from_bytes_le(digest);
    let e_mod = &e % &curve.n;
    if e_mod.is_zero() {
        return Ok(false);
    }
    let Some(v) = mod_inv(&e_mod, &curve.n) else {
        return Ok(false);
    };

    let half = curve.coord_len;
    let r_le = BigUint::from_bytes_le(&signature[..half]);
    let s_le = BigUint::from_bytes_le(&signature[half..]);
    if verify_rs(curve, qx, qy, &v, &r_le, &s_le) {
        return Ok(true);
    }

    if allow_be_fallback {
        let s_be = BigUint::from_bytes_be(&signature[..half]);
        let r_be = BigUint::from_bytes_be(&signature[half..]);
        if verify_rs(curve, qx, qy, &v, &r_be, &s_be) {
            return Ok(true);
        }
    }

    Ok(false)
}

fn verify_rs(
    curve: &GostCurve,
    qx: &BigUint,
    qy: &BigUint,
    v: &BigUint,
    r: &BigUint,
    s: &BigUint,
) -> bool {
    if r.is_zero() || r >= &curve.n || s.is_zero() || s >= &curve.n {
        return false;
    }
    let z1 = (s * v) % &curve.n;
    let z2 = ((&curve.n - r) * v) % &curve.n;
    let Some((cx, _)) = curve.double_scalar_mul(&z1, &z2, qx, qy) else {
        return false;
    };
    (cx % &curve.n) == *r
}

/// Decodes a GOST `SubjectPublicKeyInfo` DER into `(GostCurve, qx, qy)`.
pub fn decode_gost_spki(spki_der: &[u8]) -> Result<(GostCurve, BigUint, BigUint), AppError> {
    let spki = asn1::parse_single(spki_der)
        .map_err(|e| AppError::client(format!("Invalid GOST SPKI DER: {e}")))?;
    let parts = spki
        .children()
        .map_err(|e| AppError::client(format!("Invalid GOST SPKI sequence: {e}")))?;
    if parts.len() < 2 {
        return Err(AppError::client("Truncated GOST SubjectPublicKeyInfo"));
    }
    let alg_seq = parts[0]
        .children()
        .map_err(|e| AppError::client(format!("Invalid GOST AlgorithmIdentifier: {e}")))?;
    if alg_seq.is_empty() {
        return Err(AppError::client("Empty GOST AlgorithmIdentifier"));
    }
    let alg_oid = alg_seq[0]
        .as_oid()
        .map_err(|e| AppError::client(format!("Invalid GOST key OID: {e}")))?;

    let curve = if alg_seq.len() >= 2 {
        resolve_gost_curve_params(&alg_oid, &alg_seq[1])?
    } else {
        default_curve_for_key_oid(&alg_oid)?
    };

    let (_, bit_bytes) = parts[1]
        .as_bit_string()
        .map_err(|e| AppError::client(format!("Invalid GOST public key BIT STRING: {e}")))?;

    let raw_xy = if let Ok(oct) = asn1::parse_single(bit_bytes)
        && oct.tag == 0x04
    {
        oct.value
    } else {
        bit_bytes
    };

    let expected = curve.coord_len * 2;
    if raw_xy.len() != expected {
        return Err(AppError::client(format!(
            "Unexpected GOST public key point length: got {}, expected {expected}",
            raw_xy.len()
        )));
    }

    let qx = BigUint::from_bytes_le(&raw_xy[..curve.coord_len]);
    let qy = BigUint::from_bytes_le(&raw_xy[curve.coord_len..]);
    if !curve.is_on_curve(&qx, &qy) {
        return Err(AppError::client("GOST public key point is not on curve"));
    }
    Ok((curve, qx, qy))
}

fn resolve_gost_curve_params(alg_oid: &str, params: &Asn1Elem<'_>) -> Result<GostCurve, AppError> {
    if params.tag == 0x06 {
        let oid = params
            .as_oid()
            .map_err(|e| AppError::client(format!("Bad GOST curve OID: {e}")))?;
        return GostCurve::by_oid(&oid)
            .ok_or_else(|| AppError::client(format!("Unsupported GOST curve OID: {oid}")));
    }
    if params.tag == 0x30 {
        let items = params
            .children()
            .map_err(|e| AppError::client(format!("Bad GOST params sequence: {e}")))?;
        if let Some(first) = items.first()
            && first.tag == 0x06
        {
            let oid = first
                .as_oid()
                .map_err(|e| AppError::client(format!("Bad GOST paramSet OID: {e}")))?;
            return GostCurve::by_oid(&oid).ok_or_else(|| {
                AppError::client(format!("Unsupported GOST publicKeyParamSet OID: {oid}"))
            });
        }
    }
    default_curve_for_key_oid(alg_oid)
}

fn default_curve_for_key_oid(alg_oid: &str) -> Result<GostCurve, AppError> {
    let oid = match alg_oid {
        oids::GOST3410_2015_512_KEY | oids::GOST3411_2015_WITH_GOST3410_2015_512 => {
            oids::GOST3410_2015_512_PARAM_SET_A
        }
        oids::GOST3410_2015_256_KEY | oids::GOST3411_2015_WITH_GOST3410_2015_256 => {
            oids::GOST3410_2015_256_PARAM_SET_A
        }
        _ => oids::GOST34310_2004_PKIGOVKZ_A,
    };
    GostCurve::by_oid(oid)
        .ok_or_else(|| AppError::client(format!("No default GOST curve for OID {alg_oid}")))
}

/// Parses a GOST `PrivateKeyInfo` (`PKCS#8`) into `(SignAlg, GostCurve, scalar_d)`.
pub fn decode_gost_pkcs8(pkcs8_der: &[u8]) -> Result<(SignAlg, GostCurve, BigUint), AppError> {
    let pki = asn1::parse_single(pkcs8_der)
        .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?;
    let parts = pki
        .children()
        .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?;
    if parts.len() < 3 {
        return Err(AppError::key(
            ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
        ));
    }
    let alg_items = parts[1]
        .children()
        .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?;
    if alg_items.is_empty() {
        return Err(AppError::key(
            ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
        ));
    }
    let alg_oid = alg_items[0]
        .as_oid()
        .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?;

    let curve = if alg_items.len() >= 2 {
        resolve_gost_curve_params(&alg_oid, &alg_items[1])
            .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?
    } else {
        default_curve_for_key_oid(&alg_oid)
            .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?
    };

    let sign_alg = match alg_oid.as_str() {
        oids::GOST3410_2015_512_KEY | oids::GOST3411_2015_WITH_GOST3410_2015_512 => {
            SignAlg::Gost2015_512
        }
        oids::GOST3410_2015_256_KEY | oids::GOST3411_2015_WITH_GOST3410_2015_256 => {
            SignAlg::Gost2015_256
        }
        _ if curve.coord_len == 64 => SignAlg::Gost2015_512,
        _ if curve.oid == oids::GOST3410_2015_256_PARAM_SET_A => SignAlg::Gost2015_256,
        _ => SignAlg::Gost2004,
    };

    let priv_octets = parts[2]
        .as_octet_bytes()
        .map_err(|_| AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY))?;

    let d = if let Ok(inner) = asn1::parse_single(&priv_octets) {
        match inner.tag {
            0x02 => {
                // DER INTEGER: big-endian unsigned value (Kalkan GOST-2004 JCEECPrivateKey)
                let raw = asn1::strip_leading_zeros(inner.value);
                BigUint::from_bytes_be(raw)
            }
            0x04 => {
                // DER OCTET STRING: little-endian scalar bytes (Kalkan GOST-2015 EcGost3410_2015PrivateKey)
                BigUint::from_bytes_le(inner.value)
            }
            0x30 => {
                // RFC 5915 ECPrivateKeyStructure: SEQUENCE { version INTEGER, privateKey OCTET STRING (BE), ... }
                let seq = inner.children().map_err(|_| {
                    AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
                })?;
                if seq.len() < 2 {
                    return Err(AppError::key(
                        ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
                    ));
                }
                let key_oct = seq[1].as_octet_bytes().map_err(|_| {
                    AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
                })?;
                BigUint::from_bytes_be(&key_oct)
            }
            _ => BigUint::from_bytes_le(&priv_octets),
        }
    } else {
        BigUint::from_bytes_le(&priv_octets)
    };

    if d.is_zero() || d >= curve.n {
        return Err(AppError::key(
            ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
        ));
    }

    Ok((sign_alg, curve, d))
}

/// Encodes a GOST public key `(qx, qy)` on `curve` into a `SubjectPublicKeyInfo` DER matching Kalkan.
pub fn encode_gost_spki(
    sign_alg: SignAlg,
    curve: &GostCurve,
    qx: &BigUint,
    qy: &BigUint,
) -> Vec<u8> {
    let (key_oid, digest_param_oid) = match sign_alg {
        SignAlg::Gost2015_512 => (oids::GOST3410_2015_512_KEY, oids::GOST3411_2015_512),
        SignAlg::Gost2015_256 => (oids::GOST3410_2015_256_KEY, oids::GOST3411_2015_256),
        _ => (oids::GOST34310_2004_KEY, oids::GOST34311_95_TEST_PARAM_SET),
    };
    let curve_oid_der = encode_oid(curve.oid).expect("valid curve oid");
    let digest_oid_der = encode_oid(digest_param_oid).expect("valid digest oid");
    let params_seq = encode_sequence(&[&curve_oid_der, &digest_oid_der]);
    let key_oid_der = encode_oid(key_oid).expect("valid key oid");
    let alg_id = encode_sequence(&[&key_oid_der, &params_seq]);

    let mut xy = Vec::with_capacity(curve.coord_len * 2);
    xy.extend_from_slice(&uint_to_le_padded(qx, curve.coord_len));
    xy.extend_from_slice(&uint_to_le_padded(qy, curve.coord_len));
    let inner_oct = encode_octet_string(&xy);
    let pub_bits = encode_bit_string(&inner_oct);
    encode_sequence(&[&alg_id, &pub_bits])
}
