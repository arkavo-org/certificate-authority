//! Pure-Rust FIPS 202 SHAKE256 and FIPS 204 ML-DSA `EXTERNAL_MU` ($\mu$) computation.
//!
//! Computes the exact 64-byte FIPS 204 message representative $\mu$ for AWS KMS
//! `MessageType = "EXTERNAL_MU"` (`SigningAlgorithm = "ML_DSA_SHAKE_256"`):
//! - $\text{tr} = \text{SHAKE256}(\text{pk}_{\text{raw}}, 64)$ where $\text{pk}_{\text{raw}}$
//!   is the raw FIPS 204 public key (1312, 1952, or 2592 bytes — NEVER SPKI DER).
//! - $M' = \text{0x00} \parallel \text{len}(\text{ctx}) \parallel \text{ctx} \parallel M$
//!   for pure ML-DSA (empty context yields $\text{0x00} \parallel \text{0x00} \parallel M$).
//! - $\mu = \text{SHAKE256}(\text{tr} \parallel M', 64)$.

use crate::AwsError;

/// SHAKE256 sponge rate in bytes (`(1600 - 2 * 256) / 8 = 136`).
const SHAKE256_RATE: usize = 136;

/// Valid raw FIPS 204 ML-DSA public key sizes (ML-DSA-44, ML-DSA-65, ML-DSA-87).
const VALID_ML_DSA_RAW_PK_LENS: [usize; 3] = [1312, 1952, 2592];

/// 24 Keccak-f[1600] round constants (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets for the 24 non-origin lanes in the pi-permutation cycle.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Lane destination indices for the 24 non-origin lanes in the pi-permutation cycle.
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho + Pi
        let mut current = state[1];
        for i in 0..24 {
            let next = state[PI[i]];
            state[PI[i]] = current.rotate_left(RHO[i]);
            current = next;
        }

        // Chi
        for y in 0..5 {
            let base = 5 * y;
            let row = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

/// Incremental FIPS 202 SHAKE256 sponge.
pub struct Shake256 {
    state: [u64; 25],
    buf: [u8; SHAKE256_RATE],
    pos: usize,
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256 {
    /// Creates a new SHAKE256 sponge state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; SHAKE256_RATE],
            pos: 0,
        }
    }

    /// Absorbs `data` into the sponge.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (SHAKE256_RATE - self.pos).min(data.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == SHAKE256_RATE {
                self.absorb_block();
            }
        }
    }

    /// Finalizes absorption with FIPS 202 SHAKE domain padding (`0x1F .. 0x80`)
    /// and squeezes `out.len()` bytes.
    pub fn squeeze_into(mut self, mut out: &mut [u8]) {
        for b in &mut self.buf[self.pos..SHAKE256_RATE] {
            *b = 0;
        }
        self.buf[self.pos] ^= 0x1F;
        self.buf[SHAKE256_RATE - 1] ^= 0x80;
        self.absorb_block();

        while !out.is_empty() {
            let take = SHAKE256_RATE.min(out.len());
            let mut offset = 0;
            for lane in &self.state[..17] {
                if offset >= take {
                    break;
                }
                let lane_bytes = lane.to_le_bytes();
                let copy_len = (take - offset).min(8);
                out[offset..offset + copy_len].copy_from_slice(&lane_bytes[..copy_len]);
                offset += copy_len;
            }
            out = &mut out[take..];
            if !out.is_empty() {
                keccak_f1600(&mut self.state);
            }
        }
    }

    fn absorb_block(&mut self) {
        let (chunks, _) = self.buf.as_chunks::<8>();
        for (i, chunk) in chunks.iter().enumerate() {
            self.state[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }
}

/// Computes `SHAKE256(parts[0] || parts[1] || ..., 64)`.
#[must_use]
pub fn shake256_64(parts: &[&[u8]]) -> [u8; 64] {
    let mut sponge = Shake256::new();
    for part in parts {
        sponge.update(part);
    }
    let mut out = [0u8; 64];
    sponge.squeeze_into(&mut out);
    out
}

/// Computes the 64-byte FIPS 204 pure ML-DSA external message representative $\mu$
/// for AWS KMS `MessageType = "EXTERNAL_MU"`.
///
/// # Errors
///
/// Fails closed if `pk_raw` is not an exact raw FIPS 204 ML-DSA public key length
/// (`1312`, `1952`, or `2592` bytes — rejecting SPKI DER inputs) or if `ctx.len() > 255`.
pub fn ml_dsa_external_mu(pk_raw: &[u8], ctx: &[u8], msg: &[u8]) -> Result<[u8; 64], AwsError> {
    if !VALID_ML_DSA_RAW_PK_LENS.contains(&pk_raw.len()) {
        return Err(AwsError::Crypto(
            "ML-DSA raw public key length must be 1312, 1952, or 2592 bytes (not SPKI DER)",
        ));
    }
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| AwsError::Crypto("ML-DSA context exceeds 255 bytes"))?;
    let tr = shake256_64(&[pk_raw]);
    let domain_prefix = [0x00u8, ctx_len];
    Ok(shake256_64(&[&tr, &domain_prefix, ctx, msg]))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    #[test]
    fn nist_fips202_shake256_vectors() {
        // NIST FIPS 202 / CAVP official SHAKE256("") first 32 bytes:
        let mut empty_32 = [0u8; 32];
        Shake256::new().squeeze_into(&mut empty_32);
        assert_eq!(
            hex(&empty_32),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );

        // NIST FIPS 202 SHAKE256("abc") first 32 bytes:
        let mut abc_32 = [0u8; 32];
        let mut s = Shake256::new();
        s.update(b"abc");
        s.squeeze_into(&mut abc_32);
        assert_eq!(
            hex(&abc_32),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );

        // Multi-block input (> 136 bytes) + multi-block squeeze (> 136 bytes):
        let payload = vec![0xA5u8; 300];
        let mut one_shot = [0u8; 200];
        let mut s1 = Shake256::new();
        s1.update(&payload);
        s1.squeeze_into(&mut one_shot);

        let mut streamed = [0u8; 200];
        let mut s2 = Shake256::new();
        for chunk in payload.chunks(17) {
            s2.update(chunk);
        }
        s2.squeeze_into(&mut streamed);
        assert_eq!(one_shot, streamed);
    }

    #[test]
    fn external_mu_rejects_spki_length_and_matches_two_step_definition() {
        // SPKI DER for ML-DSA-44 is 1334 bytes (22-byte header + 1312 raw bytes) -> MUST fail!
        let fake_spki = vec![0x30u8; 1334];
        assert!(ml_dsa_external_mu(&fake_spki, b"", b"hello").is_err());

        // Valid raw ML-DSA-44 key (1312 bytes):
        let pk_raw = vec![0x42u8; 1312];
        let msg = b"checkpoint-body";
        let mu = ml_dsa_external_mu(&pk_raw, b"", msg).expect("mu");

        // Independently build tr || 0x00 || 0x00 || msg and hash as a single slice:
        let tr = shake256_64(&[&pk_raw]);
        let mut combined = Vec::new();
        combined.extend_from_slice(&tr);
        combined.push(0x00);
        combined.push(0x00);
        combined.extend_from_slice(msg);
        let expected = shake256_64(&[&combined]);
        assert_eq!(mu, expected);
    }

    #[test]
    fn independent_multiblock_shake256_and_fips204_external_mu_kats() {
        // Independent known-answer vectors generated by OpenSSL/Python hashlib.shake_256
        // across exact rate=136 boundary lengths (135, 136, 137, 271, 272) and ML-DSA-44 pk len (1312).
        let cases: [(usize, &str); 6] = [
            (
                135,
                "8718c5da8c17af4eddafe058d4d6cdb76d17fed735aea8367049bd5cf34fc69c4c858bfaea7db94370390ea21fa709a1ac133a47901ee708190342d659b1d6a5",
            ),
            (
                136,
                "579616897b9db8dc567cd07f9b81d4e4a2d823203b5ae45e9d285fd909705860130d55b7d9525249700802ece60854a318b30b90950a615f4cb015a3eb334401",
            ),
            (
                137,
                "59df4c6a3829eaceca408cdbab359adc237e09090b085c98709ba7424cfe72a50ea77c38803a5355c00123bf4db292d2377675a18fe7694dc20e076697944295",
            ),
            (
                271,
                "7f28cd284adf124b8fd7c0ff572aa5b1ce2c98b748df1e9e898f2773398bba9deebdffdcbafb250fafa4ebb771759cfe49dd384efb0722c247b278a5e5b36664",
            ),
            (
                272,
                "c68aea1d0cb8c6a6d3cc6c37cb5c5ecc00a2706df5913e94ee308700eab564dfe4b167e40854407d21f281547ff8a0804588805f83c6e2b9c410ebe01e857320",
            ),
            (
                1312,
                "67c1df37f0cc621f58032295c7e28b91307ed9383d42ea06bcd0024f0530fa71c5f834dee020045e99d7f5f076238443d9551364ce8e81294d3fddb248f5ce17",
            ),
        ];
        for (len, expected_hex) in cases {
            let input: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            let got = shake256_64(&[&input]);
            assert_eq!(
                hex(&got),
                expected_hex,
                "SHAKE256 KAT mismatch at len={len}"
            );
        }

        // Independent FIPS 204 EXTERNAL_MU KAT with 1312-byte ML-DSA-44 pk_raw and >5 KiB message.
        let pk: Vec<u8> = (0..1312).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
        let mut msg = b"arkavo-mtc-fips204-external-mu-kat-v1:".to_vec();
        for _ in 0..20 {
            msg.extend(0u8..=255u8);
        }
        let mu = ml_dsa_external_mu(&pk, b"", &msg).expect("mu");
        assert_eq!(
            hex(&mu),
            "9c005b373e19077cd16da6fee2142c29a29f331bb481c3720fe2d670d42421d9e0e8bbff3239566739892271b2b9825a30c888f30580634b34bb73ee60b8664e"
        );
    }
}
