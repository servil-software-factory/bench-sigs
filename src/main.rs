//! Head-to-head single-core benchmark: BLINCS-128 (SLINCS-128[BLAKE3], rev 2026-12-10-r2) vs Bonsai (Regular & Custody, 0.4.0-rc.2) vs leanSPHINCS (symbolicsoft/leansphincs-rs 0.1.0) vs pre-quantum Ed25519, ECDSA and RSA-2048 vs SLH-DSA-SHA2-128s/128f vs ML-DSA-44 vs FN-DSA-512 vs FAEST-EM-128s.
//! Uses bench-hashes' `clocks` crate (wall time + core cycles + instructions + cache misses + load/power).

use blincs::{IMPRINT_LEN, Imprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet};
use blincs_verify::SignetId as VerifySignetId;
use leansphincs::{
    MESSAGE_LEN as LEAN_MSG_BYTES, PUBLIC_KEY_LEN as LEAN_PK_BYTES, Profile as LeanProfile, SEED_LEN as LEAN_SEED_BYTES,
    SIGNATURE_LEN as LEAN_SIG_BYTES, SigningKey as LeanSigner, VerifyingKey as LeanVk,
};
use ring::signature::KeyPair as _;
use std::env;
use std::fs;
use std::hint::black_box;
use std::process;
use verified_garbage::mldsa44::{SigningKey44 as VgSk44, VerifyingKey44 as VgVk44};
use uov_signatures::{Params as UovParams, PublicKey as UovPk, SecretKey as UovSk, UOV_IP, UOV_IS};
use zpq_blake2_160::{KeyMode as BonsaiMode, PUBLIC_KEY_BYTES as BONSAI_PK_BYTES, SIGNATURE_BYTES as BONSAI_SIG_BYTES, SigningKey as BonsaiSk, verify as bonsai_verify};

/// Fast deterministic SplitMix64 RNG implementing `rand_core::TryCryptoRng` for reproducible UOV signing salts.
struct BenchDetRng(u64);

impl BenchDetRng {
    fn next_word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for BenchDetRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let b = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for BenchDetRng {}

const BENCH_CTX_BYTES: &[u8] = b"sig-bench v1";
const POOL_SIZE: usize = 16;

unsafe extern "C" {
    fn bench_mldsa44_pk_bytes() -> usize;
    fn bench_mldsa44_sk_bytes() -> usize;
    fn bench_mldsa44_sig_bytes() -> usize;
    fn bench_mldsa44_keygen(pk: *mut u8, sk: *mut u8, seed32: *const u8) -> i32;
    fn bench_mldsa44_sign(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        rnd32: *const u8,
        sk: *const u8,
    ) -> i32;
    fn bench_mldsa44_verify(
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        pk: *const u8,
    ) -> i32;

    fn bench_faest_pk_bytes() -> usize;
    fn bench_faest_sk_bytes() -> usize;
    fn bench_faest_sig_bytes() -> usize;
    fn bench_faest_keygen(pk: *mut u8, sk: *mut u8, seed32: *const u8) -> i32;
    fn bench_faest_sign(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        sk: *const u8,
        rho: *const u8,
        rho_len: usize,
    ) -> i32;
    fn bench_faest_verify(sig: *const u8, msg: *const u8, msg_len: usize, pk: *const u8) -> i32;

    fn bench_libfaest_init_and_name() -> *const std::ffi::c_char;
    fn bench_libfaest_pk_bytes() -> usize;
    fn bench_libfaest_sk_bytes() -> usize;
    fn bench_libfaest_sig_bytes() -> usize;
    fn bench_libfaest_keygen(pk: *mut u8, sk: *mut u8, seed32: *const u8) -> i32;
    fn bench_libfaest_sign(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        sk: *const u8,
        noise16: *const u8,
    ) -> i32;
    fn bench_libfaest_verify(sig: *const u8, msg: *const u8, msg_len: usize, pk: *const u8) -> i32;

    fn bench_slhdsa_pk_bytes() -> usize;
    fn bench_slhdsa_sk_bytes() -> usize;
    fn bench_slhdsa_sig_bytes() -> usize;
    fn bench_slhdsa_seed_bytes() -> usize;
    fn bench_slhdsa_keygen(pk: *mut u8, sk: *mut u8, seed48: *const u8) -> i32;
    fn bench_slhdsa_sign(sig: *mut u8, msg: *const u8, msg_len: usize, sk: *const u8) -> i32;
    fn bench_slhdsa_verify(sig: *const u8, msg: *const u8, msg_len: usize, pk: *const u8) -> i32;

    fn bench_slhdsa128f_pk_bytes() -> usize;
    fn bench_slhdsa128f_sk_bytes() -> usize;
    fn bench_slhdsa128f_sig_bytes() -> usize;
    fn bench_slhdsa128f_seed_bytes() -> usize;
    fn bench_slhdsa128f_keygen(pk: *mut u8, sk: *mut u8, seed48: *const u8) -> i32;
    fn bench_slhdsa128f_sign(sig: *mut u8, msg: *const u8, msg_len: usize, sk: *const u8) -> i32;
    fn bench_slhdsa128f_verify(sig: *const u8, msg: *const u8, msg_len: usize, pk: *const u8) -> i32;

    fn bench_fndsa512_seed(seed: u64);
    fn bench_fndsa512_pk_bytes() -> usize;
    fn bench_fndsa512_sk_bytes() -> usize;
    fn bench_fndsa512_sig_bytes() -> usize;
    fn bench_fndsa512_keygen(pk: *mut u8, sk: *mut u8) -> i32;
    fn bench_fndsa512_sign(sig: *mut u8, msg: *const u8, msg_len: usize, sk: *const u8) -> i32;
    fn bench_fndsa512_verify(sig: *const u8, msg: *const u8, msg_len: usize, pk: *const u8) -> i32;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Contender {
    Blincs128,
    BonsaiRegular,
    BonsaiCustody,
    LeanSphincs,
    Ed25519,
    EcdsaP256,
    EcdsaSecp256k1,
    Rsa2048,
    Ed25519Vg,
    EcdsaP256Vg,
    EcdsaSecp256k1Vg,
    Rsa2048Vg,
    Mldsa44,
    Mldsa44Vg,
    FnDsa512,
    FaestEm128s,
    FaestEm128sLibfaest,
    UovIs,
    UovIp,
    SlhDsaSha2_128s,
    SlhDsaSha2_128f,
}

impl Contender {
    fn from_str(s: &str) -> Self {
        match s {
            "blincs_128" => Self::Blincs128,
            "bonsai_regular" => Self::BonsaiRegular,
            "bonsai_custody" => Self::BonsaiCustody,
            "leansphincs" => Self::LeanSphincs,
            "ed25519" => Self::Ed25519,
            "ecdsa_p256" => Self::EcdsaP256,
            "ecdsa_secp256k1" => Self::EcdsaSecp256k1,
            "rsa2048" => Self::Rsa2048,
            "ed25519_vg" => Self::Ed25519Vg,
            "ecdsa_p256_vg" => Self::EcdsaP256Vg,
            "ecdsa_secp256k1_vg" => Self::EcdsaSecp256k1Vg,
            "rsa2048_vg" => Self::Rsa2048Vg,
            "mldsa44" => Self::Mldsa44,
            "mldsa44_vg" => Self::Mldsa44Vg,
            "fndsa512" => Self::FnDsa512,
            "faest_em_128s" => Self::FaestEm128s,
            "faest_em_128s_libfaest" => Self::FaestEm128sLibfaest,
            "uov_is" => Self::UovIs,
            "uov_ip" => Self::UovIp,
            "slh_dsa_sha2_128s" => Self::SlhDsaSha2_128s,
            "slh_dsa_sha2_128f" => Self::SlhDsaSha2_128f,
            other => panic!("unknown contender: {other}"),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Blincs128 => "blincs_128",
            Self::BonsaiRegular => "bonsai_regular",
            Self::BonsaiCustody => "bonsai_custody",
            Self::LeanSphincs => "leansphincs",
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256 => "ecdsa_p256",
            Self::EcdsaSecp256k1 => "ecdsa_secp256k1",
            Self::Rsa2048 => "rsa2048",
            Self::Ed25519Vg => "ed25519_vg",
            Self::EcdsaP256Vg => "ecdsa_p256_vg",
            Self::EcdsaSecp256k1Vg => "ecdsa_secp256k1_vg",
            Self::Rsa2048Vg => "rsa2048_vg",
            Self::Mldsa44 => "mldsa44",
            Self::Mldsa44Vg => "mldsa44_vg",
            Self::FnDsa512 => "fndsa512",
            Self::FaestEm128s => "faest_em_128s",
            Self::FaestEm128sLibfaest => "faest_em_128s_libfaest",
            Self::UovIs => "uov_is",
            Self::UovIp => "uov_ip",
            Self::SlhDsaSha2_128s => "slh_dsa_sha2_128s",
            Self::SlhDsaSha2_128f => "slh_dsa_sha2_128f",
        }
    }

    /// (repo_url, version_or_branch, commit_40hex, b3_git_archive_tar)
    fn provenance(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Blincs128 => (
                "https://github.com/servil-software-factory/blincs",
                "0.1.0 (BLINCS-128 = SLINCS-128[BLAKE3], rev 2026-12-10-r2 + blake3-servil-core 0.18.0)",
                "99b5a194039ebf5abdb48a085d5bd97db8f2b6a5",
                "7330aa29e1f74b37f69c8702cb3e97fb845f9ab07aad9c51840f12488bf2c415",
            ),
            Self::BonsaiRegular | Self::BonsaiCustody => (
                "https://github.com/valargroup/bonsai",
                "zpq-blake2-160 0.4.0-rc.2 (BLAKE2s FORS/XMSS parents + personalized context + zeroize)",
                "8b4c6d7087b2683f7feca6bfa0b8f242496d946d",
                "de91ebf2c1d3727862f3a40dbe1085afc71d825f9f8d91db1999268dd6552207",
            ),
            Self::LeanSphincs => (
                "https://github.com/symbolicsoft/leansphincs-rs",
                "leansphincs 0.1.0 (ethereum/lean-sphincs Profile::Standard, default-features=false, signing)",
                "466894536bf9032231f72fb170184fa564bf1796",
                "90afb50b8a5c41abeef1f460f46961412d3c0ddf5a5fc9496539d0f838244ecb",
            ),
            Self::Rsa2048 => (
                "https://github.com/openssl/openssl",
                OPENSSL_PROVENANCE.0,
                OPENSSL_PROVENANCE.1,
                OPENSSL_PROVENANCE.2,
            ),
            Self::Ed25519 | Self::EcdsaP256 => (
                "https://github.com/briansmith/ring",
                "ring 0.17.14 from crates.io (.crate SHA-256 a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7)",
                "2723abbca9e83347d82b056d5b239c6604f786df",
                "32243fdb313430f742b18c45e0c69ff0601865bc6389d5d2340fb132599f4d5f",
            ),
            Self::EcdsaSecp256k1 => (
                "https://github.com/rust-bitcoin/rust-secp256k1",
                "secp256k1 0.33.1 from crates.io (.crate SHA-256 d7f404a8dab7a7a5a631e741d8699aa9c8e1d689fc26ccf897c7187565490b69; libsecp256k1 6e2c8bc4ecdc via secp256k1-sys 0.14.1)",
                "8820a6e310be639d27ded9e3cc9bf3895fde545a",
                "f41c99abc14a746965d8909596ec7152fb53439819a5f656d913d441e6ab4f59",
            ),
            Self::Mldsa44 => (
                "https://github.com/pq-code-package/mldsa-native",
                "v2.1.0",
                "c9999d77599a9f0f0281ad745ad59a83f177b22c",
                "1ecc48438eab906b00f808196fb90400ff9a4435d251b5a417f14f9f4bd09985",
            ),
            Self::Mldsa44Vg | Self::Ed25519Vg | Self::EcdsaP256Vg | Self::EcdsaSecp256k1Vg | Self::Rsa2048Vg => (
                "https://github.com/pyca/verified-garbage",
                "verified-garbage 0.1.0 (main)",
                "ca960e35dc7d360654daab8d593d1396a9f6dfcb",
                "cd52d03c1224202715f474134a83d8654595293bca78dbaf3f2356bee06b9412",
            ),
            Self::FnDsa512 => (
                "https://github.com/PQClean/PQClean",
                "master (0586a82)",
                "0586a824fc0d49df0b6b6e9179d8d15d06d0974f",
                "963e93b5b270a26d310a51315b9004498a1c820ed756b00392672f437a6d45ba",
            ),
            Self::FaestEm128s => (
                "https://github.com/faest-sign/faest-arch-opt",
                "v3.0.0 (1d83309)",
                "1d8330979cb467c54edac43ffe695da249fa3417",
                "ef2e8417736ffa62c2d6652e82a495d8ffe69c46a206572c59169939e53311e5",
            ),
            Self::FaestEm128sLibfaest => (
                "https://github.com/jedisct1/libfaest",
                "main (15018b7)",
                "15018b708fcc28f9698b6b8c86ed7306798b7d51",
                "ad49030f2ec0fe70b792676abac6af34b11597a8b8934a2ddd1f42789e9a4a48",
            ),
            Self::UovIs => (
                "https://github.com/jedisct1/rust-uov",
                "uov-signatures 0.9.7 (OV(16,160,64)-classic; .crate SHA-256 f9fe41f88b62f252269b59346f996b57f86ae3609a4e0e6d8ee74539f5da8db2)",
                "6ac149a6c2fe619b8b3a0fc7845dda4ea78a5888",
                "f5f39c2c8637afeb8896570d27ff9931ab695c5b4cedd7528da4939e9b01479b",
            ),
            Self::UovIp => (
                "https://github.com/jedisct1/rust-uov",
                "uov-signatures 0.9.7 (OV(256,119,45)-classic; .crate SHA-256 f9fe41f88b62f252269b59346f996b57f86ae3609a4e0e6d8ee74539f5da8db2)",
                "6ac149a6c2fe619b8b3a0fc7845dda4ea78a5888",
                "f5f39c2c8637afeb8896570d27ff9931ab695c5b4cedd7528da4939e9b01479b",
            ),
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => (
                "https://github.com/sphincs/sphincsplus",
                "master (7ec789a)",
                "7ec789ace6874d875f4bb84cb61b81155398167e",
                "752d4a6809ac304e53a3a34dc8629c1fe08d178e453c445487d23aafa77c03ec",
            ),
        }
    }

    fn sizes(self) -> (usize, usize, usize) {
        match self {
            Self::Blincs128 => (SIGNET_ID_LEN, SEED_LEN, IMPRINT_LEN),
            Self::BonsaiRegular | Self::BonsaiCustody => (BONSAI_PK_BYTES, 60, BONSAI_SIG_BYTES),
            Self::LeanSphincs => (LEAN_PK_BYTES, LEAN_SEED_BYTES, LEAN_SIG_BYTES),
            Self::Ed25519 | Self::Ed25519Vg => (32, 32, 64),
            // P-256: uncompressed point, as ring and TLS carry it; fixed-width r ‖ s.
            Self::EcdsaP256 | Self::EcdsaP256Vg => (65, 32, 64),
            // secp256k1: compressed point and compact r ‖ s, as Bitcoin carries them.
            Self::EcdsaSecp256k1 | Self::EcdsaSecp256k1Vg => (33, 32, 64),
            // RSA-2048: the DER RSAPublicKey (modulus and exponent); the PKCS#8 private key is
            // about this long (its length moves a few bytes from key to key).
            Self::Rsa2048 | Self::Rsa2048Vg => (270, 1218, 256),
            Self::Mldsa44 | Self::Mldsa44Vg => unsafe {
                (
                    bench_mldsa44_pk_bytes(),
                    bench_mldsa44_sk_bytes(),
                    bench_mldsa44_sig_bytes(),
                )
            },
            Self::FnDsa512 => unsafe {
                (
                    bench_fndsa512_pk_bytes(),
                    bench_fndsa512_sk_bytes(),
                    bench_fndsa512_sig_bytes(),
                )
            },
            Self::FaestEm128s => unsafe {
                (
                    bench_faest_pk_bytes(),
                    bench_faest_sk_bytes(),
                    bench_faest_sig_bytes(),
                )
            },
            Self::FaestEm128sLibfaest => unsafe {
                (
                    bench_libfaest_pk_bytes(),
                    bench_libfaest_sk_bytes(),
                    bench_libfaest_sig_bytes(),
                )
            },
            Self::UovIs => (UOV_IS.public_key_len(), UOV_IS.secret_key_len(), UOV_IS.signature_len()),
            Self::UovIp => (UOV_IP.public_key_len(), UOV_IP.secret_key_len(), UOV_IP.signature_len()),
            Self::SlhDsaSha2_128s => unsafe {
                (
                    bench_slhdsa_pk_bytes(),
                    bench_slhdsa_sk_bytes(),
                    bench_slhdsa_sig_bytes(),
                )
            },
            Self::SlhDsaSha2_128f => unsafe {
                (
                    bench_slhdsa128f_pk_bytes(),
                    bench_slhdsa128f_sk_bytes(),
                    bench_slhdsa128f_sig_bytes(),
                )
            },
        }
    }
}

fn make_bonsai_seeds(i: usize) -> ([u8; 40], [u8; 20]) {
    let s0 = make_seed(i);
    let s1 = make_seed(i + 200);
    let s2 = make_seed(i + 400);
    let mut secret = [0u8; 40];
    let mut pk_seed = [0u8; 20];
    secret[..20].copy_from_slice(&s0[..20]);
    secret[20..].copy_from_slice(&s1[..20]);
    pk_seed.copy_from_slice(&s2[..20]);
    (secret, pk_seed)
}

fn make_seed64(i: usize) -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    for (k, b) in s.iter_mut().enumerate() {
        *b = ((i as u32).wrapping_mul(37).wrapping_add((k as u32).wrapping_mul(17)).wrapping_add(11)) as u8;
    }
    s
}

fn make_seed(i: usize) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (k, b) in s.iter_mut().enumerate() {
        *b = ((i as u32).wrapping_mul(37).wrapping_add((k as u32).wrapping_mul(17)).wrapping_add(11)) as u8;
    }
    s
}

/// ethereum/lean-sphincs signs a 36-byte message. A caller with an arbitrary-length message signs
/// its 36-byte SHAKE256 digest; the hash is included inside every timed sign and verify.
fn lean_message(msg: &[u8]) -> [u8; LEAN_MSG_BYTES] {
    use tiny_keccak::Hasher;
    let mut h = tiny_keccak::Shake::v256();
    h.update(msg);
    let mut out = [0u8; LEAN_MSG_BYTES];
    h.finalize(&mut out);
    out
}

/// A fresh RSA-2048 key with e = 65537 from OpenSSL.
fn rsa_keygen() -> openssl::pkey::PKey<openssl::pkey::Private> {
    openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap()
}

/// libsecp256k1 signs a 32-byte digest; the harness takes SHA-256 of the message (ring's, with the
/// CPU's SHA instructions where it has them) inside every timed sign and verify.
fn sha256(msg: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, msg).as_ref().try_into().unwrap()
}

/// One pre-quantum scheme behind three closures over a pool of keys.
struct Pooled<'a> {
    kpool: usize,
    keygen: Option<&'a dyn Fn(usize)>,
    sign: &'a dyn Fn(usize, &[u8]) -> Vec<u8>,
    verify: &'a dyn Fn(usize, &[u8], &[u8]) -> bool,
}

fn run_pooled(key: &str, s: &Pooled, batches: usize, batch_ns: u64, idle_batches: usize, sizes: &[(&str, usize)], sk_bytes: usize) {
    {
        let sig = (s.sign)(0, b"warmup");
        assert!((s.verify)(0, b"warmup", &sig));
    }
    if let Some(keygen) = s.keygen {
        let mut ki = 0usize;
        let b = clocks::measure(batches, batch_ns, || {
            keygen(ki % POOL_SIZE);
            ki += 1;
        });
        emit_batches(key, "keygen", "seed", sk_bytes, &b);
    }
    for &(label, len) in sizes {
        let msg = make_msg(len);
        let sigs: Vec<Vec<u8>> = (0..s.kpool).map(|i| (s.sign)(i, &msg)).collect();
        for (i, sig) in sigs.iter().enumerate() {
            assert!((s.verify)(i, &msg, sig));
        }
        let mut si = 0usize;
        let sb = clocks::measure(batches, batch_ns, || {
            black_box((s.sign)(si % s.kpool, black_box(&msg)));
            si += 1;
        });
        emit_batches(key, "sign", label, len, &sb);

        let mut vi = 0usize;
        let vb = clocks::measure(batches, batch_ns, || {
            let idx = vi % s.kpool;
            vi += 1;
            assert!(black_box((s.verify)(idx, black_box(&msg), black_box(&sigs[idx]))));
        });
        emit_batches(key, "verify", label, len, &vb);

        if len == 64 && idle_batches > 0 {
            let mut isi = 0usize;
            let mut idx_slot = 0usize;
            let isb: Vec<clocks::PreparedBatch> = (0..idle_batches.min(4))
                .map(|_| {
                    clocks::measure_after_gaps_prepared(
                        1,
                        clocks::Gap::Idle,
                        5_000_000,
                        &mut idx_slot,
                        |slot| {
                            *slot = isi % s.kpool;
                            isi += 1;
                        },
                        |idx| {
                            black_box((s.sign)(*idx, black_box(&msg)));
                        },
                    )
                })
                .collect();
            emit_prepared(key, "sign_idle", label, len, &isb);

            let mut ivi = 0usize;
            let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                .map(|_| {
                    clocks::measure_after_gaps_prepared(
                        1,
                        clocks::Gap::Idle,
                        5_000_000,
                        &mut idx_slot,
                        |slot| {
                            *slot = ivi % s.kpool;
                            ivi += 1;
                        },
                        |idx| {
                            assert!(black_box((s.verify)(*idx, black_box(&msg), black_box(&sigs[*idx]))));
                        },
                    )
                })
                .collect();
            emit_prepared(key, "verify_idle", label, len, &ivb);
        }
    }
}

/// Builds the pool for one pre-quantum contender and hands its three closures to `f`.
fn with_pooled(c: Contender, f: &mut dyn FnMut(&Pooled)) {
    use ring::signature as rs;
    let seeds: Vec<[u8; 32]> = (0..POOL_SIZE).map(make_seed).collect();
    let rng = ring::rand::SystemRandom::new();
    let kpool = 4usize;
    match c {
        Contender::Ed25519 => {
            let kps: Vec<rs::Ed25519KeyPair> = seeds[..kpool].iter().map(|s| rs::Ed25519KeyPair::from_seed_unchecked(s).unwrap()).collect();
            let pks: Vec<Vec<u8>> = kps.iter().map(|k| k.public_key().as_ref().to_vec()).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|i| {
                    black_box(rs::Ed25519KeyPair::from_seed_unchecked(black_box(&seeds[i])).unwrap());
                }),
                sign: &|i, m| kps[i].sign(m).as_ref().to_vec(),
                verify: &|i, m, sig| rs::UnparsedPublicKey::new(&rs::ED25519, &pks[i]).verify(m, sig).is_ok(),
            });
        }
        Contender::EcdsaP256 => {
            let alg = &rs::ECDSA_P256_SHA256_FIXED_SIGNING;
            let kps: Vec<rs::EcdsaKeyPair> = (0..kpool)
                .map(|_| rs::EcdsaKeyPair::from_pkcs8(alg, rs::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap().as_ref(), &rng).unwrap())
                .collect();
            let pks: Vec<Vec<u8>> = kps.iter().map(|k| k.public_key().as_ref().to_vec()).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|_| {
                    black_box(rs::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap());
                }),
                sign: &|i, m| kps[i].sign(&rng, m).unwrap().as_ref().to_vec(),
                verify: &|i, m, sig| rs::UnparsedPublicKey::new(&rs::ECDSA_P256_SHA256_FIXED, &pks[i]).verify(m, sig).is_ok(),
            });
        }
        Contender::EcdsaSecp256k1 => {
            let sks: Vec<secp256k1::SecretKey> = seeds[..kpool].iter().map(|s| secp256k1::SecretKey::from_secret_bytes(*s).unwrap()).collect();
            let pks: Vec<[u8; 33]> = sks.iter().map(|sk| secp256k1::PublicKey::from_secret_key(sk).serialize()).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|i| {
                    let sk = secp256k1::SecretKey::from_secret_bytes(black_box(seeds[i])).unwrap();
                    black_box(secp256k1::PublicKey::from_secret_key(&sk).serialize());
                }),
                sign: &|i, m| secp256k1::ecdsa::sign(secp256k1::Message::from_digest(sha256(m)), &sks[i]).serialize_compact().to_vec(),
                verify: &|i, m, sig| {
                    let pk = secp256k1::PublicKey::from_byte_array_compressed(pks[i]).unwrap();
                    let sig = secp256k1::ecdsa::Signature::from_compact(sig).unwrap();
                    secp256k1::ecdsa::verify(&sig, secp256k1::Message::from_digest(sha256(m)), &pk).is_ok()
                },
            });
        }
        Contender::Rsa2048 => {
            use openssl::{hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::{Signer, Verifier}};
            let kpool = 2usize;
            let keys: Vec<PKey<openssl::pkey::Private>> = (0..kpool).map(|_| rsa_keygen()).collect();
            let pks: Vec<Vec<u8>> = keys.iter().map(|k| k.rsa().unwrap().public_key_to_der_pkcs1().unwrap()).collect();
            assert!(pks.iter().all(|pk| pk.len() == 270));
            // The verifier starts from the public key's bytes, as the other schemes' verifiers do.
            f(&Pooled {
                kpool,
                keygen: Some(&|_| {
                    black_box(rsa_keygen());
                }),
                sign: &|i, m| {
                    let mut signer = Signer::new(MessageDigest::sha256(), &keys[i]).unwrap();
                    signer.sign_oneshot_to_vec(m).unwrap()
                },
                verify: &|i, m, sig| {
                    let pk = PKey::from_rsa(Rsa::public_key_from_der_pkcs1(&pks[i]).unwrap()).unwrap();
                    let mut v = Verifier::new(MessageDigest::sha256(), &pk).unwrap();
                    v.verify_oneshot(sig, m).unwrap_or(false)
                },
            });
        }
        Contender::Ed25519Vg => {
            use verified_garbage::ed25519::{SigningKey, VerifyingKey};
            let sks: Vec<SigningKey> = seeds[..kpool].iter().map(SigningKey::from_seed).collect();
            let pks: Vec<[u8; 32]> = sks.iter().map(|k| *k.verifying_key().as_bytes()).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|i| {
                    black_box(SigningKey::from_seed(black_box(&seeds[i])));
                }),
                sign: &|i, m| sks[i].sign(m).to_vec(),
                verify: &|i, m, sig| VerifyingKey::from_bytes(&pks[i]).verify(m, sig).is_ok(),
            });
        }
        Contender::EcdsaP256Vg => {
            use verified_garbage::ec::{P256, PrivateKey, PublicKey};
            use verified_garbage::hashes::sha256::Sha256;
            let sks: Vec<PrivateKey<P256>> = seeds[..kpool].iter().map(PrivateKey::<P256>::from_bytes).collect();
            let pks: Vec<[u8; 65]> = sks.iter().map(|k| *k.public_key().unwrap().as_bytes()).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|i| {
                    black_box(PrivateKey::<P256>::from_bytes(black_box(&seeds[i])).public_key().unwrap());
                }),
                sign: &|i, m| sks[i].sign::<Sha256>(m).unwrap().to_vec(),
                verify: &|i, m, sig| match <&[u8; 64]>::try_from(sig) {
                    Ok(sig) => PublicKey::<P256>::from_bytes(&pks[i]).verify::<Sha256>(m, sig).is_ok(),
                    Err(_) => false,
                },
            });
        }
        Contender::EcdsaSecp256k1Vg => {
            use verified_garbage::ec::{PrivateKey, PublicKey, Secp256k1};
            use verified_garbage::hashes::sha256::Sha256;
            let sks: Vec<PrivateKey<Secp256k1>> = seeds[..kpool].iter().map(PrivateKey::<Secp256k1>::from_bytes).collect();
            // The compressed point, 33 bytes, as the libsecp256k1 contender carries it.
            let pks: Vec<[u8; 33]> = sks.iter().map(|k| Secp256k1::compress_public_key(k.public_key().unwrap().as_bytes()).unwrap()).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|i| {
                    let pk = PrivateKey::<Secp256k1>::from_bytes(black_box(&seeds[i])).public_key().unwrap();
                    black_box(Secp256k1::compress_public_key(pk.as_bytes()).unwrap());
                }),
                sign: &|i, m| sks[i].sign::<Sha256>(m).unwrap().to_vec(),
                verify: &|i, m, sig| match (<&[u8; 64]>::try_from(sig), Secp256k1::decompress_public_key(&pks[i])) {
                    (Ok(sig), Some(q)) => PublicKey::<Secp256k1>::from_bytes(&q).verify::<Sha256>(m, sig).is_ok(),
                    _ => false,
                },
            });
        }
        Contender::Rsa2048Vg => {
            use verified_garbage::hashes::sha256::Sha256;
            use verified_garbage::rsa::{BigUint, PrivateKey, PublicKey, keygen, pkcs1_sig::Hash};
            let e = [1u8, 0, 1];
            let kpool = 2usize;
            let keys: Vec<PrivateKey> = (0..kpool).map(|_| keygen::generate(2048, BigUint::from_be_bytes(&e)).unwrap()).collect();
            // The verifier starts from the modulus and exponent bytes, as the OpenSSL contender starts from DER.
            let pks: Vec<(Vec<u8>, Vec<u8>)> = keys.iter().map(|k| { let c = k.components(); (c[0].as_be_bytes().to_vec(), c[1].as_be_bytes().to_vec()) }).collect();
            f(&Pooled {
                kpool,
                keygen: Some(&|_| {
                    black_box(keygen::generate(2048, BigUint::from_be_bytes(&e)).unwrap());
                }),
                sign: &|i, m| keys[i].sign_pkcs1v15(&Sha256::digest(m), Hash::Sha256).unwrap(),
                verify: &|i, m, sig| match PublicKey::new(BigUint::from_be_bytes(&pks[i].0), BigUint::from_be_bytes(&pks[i].1)) {
                    Ok(pk) => pk.verify_pkcs1v15(sig, &Sha256::digest(m), Hash::Sha256).is_ok(),
                    Err(_) => false,
                },
            });
        }
        _ => unreachable!("with_pooled is for the pre-quantum contenders"),
    }
}

/// (version, source commit, BLAKE3 of `git archive` at that commit) of the OpenSSL this binary builds.
const OPENSSL_PROVENANCE: (&str, &str, &str) = ("OpenSSL 3.6.3, built from openssl-src 300.6.1+3.6.3 (crates.io .crate SHA-256 46eb8fb9fb3b61ce1c0f8a026c4c1a0714d3a9e138e7fbde78753ce2babc3846) through openssl 0.10.82", "aae016bfd52fcad2bc9657c2c782cfdf73b1ed5f", "747634333050a661f01efeb4b4bad4758e75886aeb6357cd7fe74f230fdb253a");

fn make_msg(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31).wrapping_add(7) & 0xff) as u8).collect()
}

fn emit_batches(contender: &str, workload: &str, point: &str, bytes: usize, batches: &[clocks::Batch]) {
    for b in batches {
        let (cyc, ins, cm, mhz, e_pct) = if let Some(c) = b.counts {
            let total_time = c.p.time_ns + c.e.time_ns;
            (
                c.p.cycles + c.e.cycles,
                c.p.instructions + c.e.instructions,
                c.p.cache_misses + c.e.cache_misses,
                if total_time > 0 { c.mhz() } else { 0 },
                if total_time > 0 { c.e_percent() } else { 0 },
            )
        } else {
            (0, 0, 0, 0, 0)
        };
        println!(
            "{contender}\t{workload}\t{point}\t{bytes}\t{}\t{}\t{cyc}\t{ins}\t{cm}\t{mhz}\t{e_pct}",
            b.calls, b.wall_ns
        );
    }
}

fn emit_prepared(contender: &str, workload: &str, point: &str, bytes: usize, batches: &[clocks::PreparedBatch]) {
    let calls: Vec<clocks::Batch> = batches.iter().map(|b| b.calls).collect();
    emit_batches(contender, workload, point, bytes, &calls);
}

fn read_cpu_model() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/cpuinfo") {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("model name") {
                if let Some((_, val)) = rest.split_once(':') {
                    return val.trim().to_owned();
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "unknown".to_owned()
}

fn read_governor() -> String {
    fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned())
}

fn self_test_all() {
    let dir = env::temp_dir().join(format!("bench-sigs-selftest-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state = dir.join("blincs.salt");
    Randomness::create(&state).unwrap();
    let rng = Randomness::initialize(&state).unwrap();

    let msg = make_msg(128);
    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 1;
    let seed = make_seed(0);
    let rnd = make_seed(99);

    // 1. BLINCS-128 (SLINCS-128[BLAKE3], rev 2026-12-10-r2)
    {
        let (pk_b, sk_b, sig_b) = Contender::Blincs128.sizes();
        let seed64 = make_seed64(0);
        let sk = Signet::from_seed(&seed64);
        let vk = VerifySignetId::from_bytes(sk.id().as_bytes());
        let sig = sk.imprint(&rng, &msg);
        vk.verify(&msg, sig.as_bytes()).expect("blincs_128 verify ok");
        assert!(vk.verify(&bad_msg, sig.as_bytes()).is_err(), "blincs_128 bad msg rejected");
        let mut bad_bytes = *sig.as_bytes();
        bad_bytes[0] ^= 1;
        assert!(vk.verify(&msg, &bad_bytes).is_err(), "blincs_128 bad sig rejected");
        eprintln!("SELF-TEST PASS: blincs_128 (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)", pk_b + sig_b);
    }

    // 2. ML-DSA-44
    {
        let (pk_b, sk_b, sig_b) = Contender::Mldsa44.sizes();
        let mut pk = vec![0u8; pk_b];
        let mut sk = vec![0u8; sk_b];
        let mut sig = vec![0u8; sig_b];
        unsafe {
            assert_eq!(bench_mldsa44_keygen(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()), 0);
            assert_eq!(
                bench_mldsa44_sign(
                    sig.as_mut_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    BENCH_CTX_BYTES.as_ptr(),
                    BENCH_CTX_BYTES.len(),
                    rnd.as_ptr(),
                    sk.as_ptr(),
                ),
                0
            );
            assert_eq!(
                bench_mldsa44_verify(
                    sig.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    BENCH_CTX_BYTES.as_ptr(),
                    BENCH_CTX_BYTES.len(),
                    pk.as_ptr(),
                ),
                0
            );
            assert_ne!(
                bench_mldsa44_verify(
                    sig.as_ptr(),
                    bad_msg.as_ptr(),
                    bad_msg.len(),
                    BENCH_CTX_BYTES.as_ptr(),
                    BENCH_CTX_BYTES.len(),
                    pk.as_ptr(),
                ),
                0
            );
            sig[0] ^= 1;
            assert_ne!(
                bench_mldsa44_verify(
                    sig.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    BENCH_CTX_BYTES.as_ptr(),
                    BENCH_CTX_BYTES.len(),
                    pk.as_ptr(),
                ),
                0
            );
        }
        eprintln!("SELF-TEST PASS: mldsa44 (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)", pk_b + sig_b);
    }

    // 3. FAEST-EM-128s
    {
        let (pk_b, sk_b, sig_b) = Contender::FaestEm128s.sizes();
        let mut pk = vec![0u8; pk_b];
        let mut sk = vec![0u8; sk_b];
        let mut sig = vec![0u8; sig_b];
        unsafe {
            assert_eq!(bench_faest_keygen(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()), 0);
            assert_eq!(
                bench_faest_sign(sig.as_mut_ptr(), msg.as_ptr(), msg.len(), sk.as_ptr(), rnd.as_ptr(), 16),
                0
            );
            assert_eq!(bench_faest_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
            assert_ne!(bench_faest_verify(sig.as_ptr(), bad_msg.as_ptr(), bad_msg.len(), pk.as_ptr()), 0);
            sig[0] ^= 1;
            assert_ne!(bench_faest_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
        }
        eprintln!(
            "SELF-TEST PASS: faest_em_128s (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            pk_b + sig_b
        );
    }

    // 3b. FAEST-EM-128s (jedisct1/libfaest) + bidirectional cross-verify against faest-arch-opt!
    {
        let impl_name = unsafe { std::ffi::CStr::from_ptr(bench_libfaest_init_and_name()).to_string_lossy().into_owned() };
        let (pk_b, sk_b, sig_b) = Contender::FaestEm128sLibfaest.sizes();
        let mut pk = vec![0u8; pk_b];
        let mut sk = vec![0u8; sk_b];
        let mut sig = vec![0u8; sig_b];
        let mut pk_ref = vec![0u8; pk_b];
        let mut sk_ref = vec![0u8; sk_b];
        let mut sig_ref = vec![0u8; sig_b];
        unsafe {
            assert_eq!(bench_libfaest_keygen(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()), 0);
            assert_eq!(bench_libfaest_sign(sig.as_mut_ptr(), msg.as_ptr(), msg.len(), sk.as_ptr(), rnd.as_ptr()), 0);
            assert_eq!(bench_libfaest_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
            assert_ne!(bench_libfaest_verify(sig.as_ptr(), bad_msg.as_ptr(), bad_msg.len(), pk.as_ptr()), 0);
            // Cross-verify libfaest signature with faest-arch-opt, and faest-arch-opt signature with libfaest!
            assert_eq!(bench_faest_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
            assert_eq!(bench_faest_keygen(pk_ref.as_mut_ptr(), sk_ref.as_mut_ptr(), seed.as_ptr()), 0);
            assert_eq!(bench_faest_sign(sig_ref.as_mut_ptr(), msg.as_ptr(), msg.len(), sk_ref.as_ptr(), rnd.as_ptr(), 16), 0);
            assert_eq!(bench_libfaest_verify(sig_ref.as_ptr(), msg.as_ptr(), msg.len(), pk_ref.as_ptr()), 0);
            sig[0] ^= 1;
            assert_ne!(bench_libfaest_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
        }
        eprintln!(
            "SELF-TEST PASS: faest_em_128s_libfaest (impl={impl_name}, pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B; bidirectional cross-verify with faest-arch-opt OK)",
            pk_b + sig_b
        );
    }

    // 3c. UOV-Is & UOV-Ip (jedisct1/rust-uov, uov-signatures 0.9.7)
    for (c, params) in [(Contender::UovIs, &UOV_IS), (Contender::UovIp, &UOV_IP)] {
        let (pk_b, sk_b, sig_b) = c.sizes();
        let (pk, sk) = params.keypair_from_seed(&seed);
        assert_eq!(pk.as_bytes().len(), pk_b);
        assert_eq!(sk.as_bytes().len(), sk_b);
        let pk = UovPk::from_bytes(params, pk.as_bytes()).expect("uov pk roundtrip");
        let sk = UovSk::from_bytes(params, sk.as_bytes()).expect("uov sk roundtrip");
        let mut rng = BenchDetRng(0x554f_5630_3930_0001);
        let mut sig = sk.sign(&msg, &mut rng).expect("uov sign");
        assert_eq!(sig.len(), sig_b);
        pk.verify(&msg, &sig).expect("uov verify ok");
        assert!(pk.verify(&bad_msg, &sig).is_err(), "uov bad msg rejected");
        sig[0] ^= 1;
        assert!(pk.verify(&msg, &sig).is_err(), "uov bad sig rejected");
        eprintln!(
            "SELF-TEST PASS: {} ({}, pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            c.key(),
            params.name,
            pk_b + sig_b
        );
    }

    // 4. SLH-DSA-SHA2-128s
    {
        let (pk_b, sk_b, sig_b) = Contender::SlhDsaSha2_128s.sizes();
        let seed_b = unsafe { bench_slhdsa_seed_bytes() };
        let mut seed48 = vec![0u8; seed_b];
        seed48[..32].copy_from_slice(&seed);
        let mut pk = vec![0u8; pk_b];
        let mut sk = vec![0u8; sk_b];
        let mut sig = vec![0u8; sig_b];
        unsafe {
            assert_eq!(bench_slhdsa_keygen(pk.as_mut_ptr(), sk.as_mut_ptr(), seed48.as_ptr()), 0);
            assert_eq!(bench_slhdsa_sign(sig.as_mut_ptr(), msg.as_ptr(), msg.len(), sk.as_ptr()), 0);
            assert_eq!(bench_slhdsa_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
            assert_ne!(bench_slhdsa_verify(sig.as_ptr(), bad_msg.as_ptr(), bad_msg.len(), pk.as_ptr()), 0);
            sig[0] ^= 1;
            assert_ne!(bench_slhdsa_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
        }
        eprintln!(
            "SELF-TEST PASS: slh_dsa_sha2_128s (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            pk_b + sig_b
        );
    }

    // 5. ML-DSA-44 (verified-garbage) + cross-verify against mldsa-native!
    {
        let (pk_b, sk_b, sig_b) = Contender::Mldsa44Vg.sizes();
        let sk = VgSk44::from_seed(&seed).expect("vg keygen");
        let vk = VgVk44::from_bytes(sk.verifying_key().as_bytes());
        let mut sig = sk.sign_deterministic(&msg, BENCH_CTX_BYTES).expect("vg sign");
        vk.verify(&msg, BENCH_CTX_BYTES, &sig).expect("vg verify ok");
        assert!(vk.verify(&bad_msg, BENCH_CTX_BYTES, &sig).is_err(), "vg bad msg rejected");
        // Cross-verify VG signature with mldsa-native!
        unsafe {
            assert_eq!(
                bench_mldsa44_verify(
                    sig.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    BENCH_CTX_BYTES.as_ptr(),
                    BENCH_CTX_BYTES.len(),
                    vk.as_bytes().as_ptr(),
                ),
                0,
                "mldsa-native must verify verified-garbage ML-DSA-44 signature"
            );
        }
        sig[0] ^= 1;
        assert!(vk.verify(&msg, BENCH_CTX_BYTES, &sig).is_err(), "vg bad sig rejected");
        eprintln!(
            "SELF-TEST PASS: mldsa44_vg (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B; cross-verified with mldsa-native)",
            pk_b + sig_b
        );
    }

    // 6. Bonsai (ZPQ-B2SB-160 0.4.0-rc.2 Regular)
    {
        let (pk_b, sk_b, sig_b) = Contender::BonsaiRegular.sizes();
        let (secret, pk_seed) = make_bonsai_seeds(0);
        let sk = BonsaiSk::from_seed(BonsaiMode::Regular, secret, pk_seed);
        let pk = sk.public_key();
        let mut sig = sk.sign(&msg, BENCH_CTX_BYTES).expect("bonsai_regular sign ok");
        assert!(bonsai_verify(&pk, &msg, BENCH_CTX_BYTES, &sig), "bonsai_regular verify ok");
        assert!(!bonsai_verify(&pk, &bad_msg, BENCH_CTX_BYTES, &sig), "bonsai_regular bad msg rejected");
        sig[0] ^= 1;
        assert!(!bonsai_verify(&pk, &msg, BENCH_CTX_BYTES, &sig), "bonsai_regular bad sig rejected");
        eprintln!(
            "SELF-TEST PASS: bonsai_regular (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            pk_b + sig_b
        );
    }

    // leanSPHINCS (ethereum/lean-sphincs via symbolicsoft/leansphincs-rs 0.1.0, Profile::Standard)
    {
        let (pk_b, sk_b, sig_b) = Contender::LeanSphincs.sizes();
        let sk = LeanSigner::from_seed(&seed, LeanProfile::Standard);
        let pk = sk.verifying_key().to_bytes();
        let mut sig = sk.sign(&lean_message(&msg)).unwrap();
        assert_eq!(sig.len(), sig_b);
        assert!(LeanVk::from_bytes(&pk).verify(&lean_message(&msg), &sig).is_ok(), "leansphincs verify ok");
        assert!(LeanVk::from_bytes(&pk).verify(&lean_message(&bad_msg), &sig).is_err(), "leansphincs bad msg rejected");
        sig[0] ^= 1;
        assert!(LeanVk::from_bytes(&pk).verify(&lean_message(&msg), &sig).is_err(), "leansphincs bad sig rejected");
        eprintln!(
            "SELF-TEST PASS: leansphincs (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            pk_b + sig_b
        );
    }

    // Pre-quantum baselines
    for c in [
        Contender::Ed25519,
        Contender::EcdsaP256,
        Contender::EcdsaSecp256k1,
        Contender::Rsa2048,
        Contender::Ed25519Vg,
        Contender::EcdsaP256Vg,
        Contender::EcdsaSecp256k1Vg,
        Contender::Rsa2048Vg,
    ] {
        let (pk_b, sk_b, sig_b) = c.sizes();
        with_pooled(c, &mut |s| {
            let mut sig = (s.sign)(0, &msg);
            assert_eq!(sig.len(), sig_b, "{} signature size", c.key());
            assert!((s.verify)(0, &msg, &sig), "{} verify ok", c.key());
            assert!(!(s.verify)(0, &bad_msg, &sig), "{} bad msg rejected", c.key());
            sig[5] ^= 1;
            assert!(!(s.verify)(0, &msg, &sig), "{} bad sig rejected", c.key());
        });
        eprintln!("SELF-TEST PASS: {} (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)", c.key(), pk_b + sig_b);
    }

    // Verified Garbage's pre-quantum signatures are accepted by the other library for the same scheme.
    {
        use ring::signature as rs;
        use verified_garbage::hashes::sha256::Sha256;
        let ed = verified_garbage::ed25519::SigningKey::from_seed(&seed);
        assert_eq!(ed.verifying_key().as_bytes(), rs::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap().public_key().as_ref());
        assert!(rs::UnparsedPublicKey::new(&rs::ED25519, ed.verifying_key().as_bytes()).verify(&msg, &ed.sign(&msg)).is_ok());

        let p = verified_garbage::ec::PrivateKey::<verified_garbage::ec::P256>::from_bytes(&seed);
        let sig = p.sign::<Sha256>(&msg).unwrap();
        assert!(rs::UnparsedPublicKey::new(&rs::ECDSA_P256_SHA256_FIXED, p.public_key().unwrap().as_bytes()).verify(&msg, &sig).is_ok());

        let k = verified_garbage::ec::PrivateKey::<verified_garbage::ec::Secp256k1>::from_bytes(&seed);
        let q = verified_garbage::ec::Secp256k1::compress_public_key(k.public_key().unwrap().as_bytes()).unwrap();
        assert_eq!(q, secp256k1::PublicKey::from_secret_key(&secp256k1::SecretKey::from_secret_bytes(seed).unwrap()).serialize());
        let mut sig = secp256k1::ecdsa::Signature::from_compact(&k.sign::<Sha256>(&msg).unwrap()).unwrap();
        sig.normalize_s();
        let pk = secp256k1::PublicKey::from_byte_array_compressed(q).unwrap();
        assert!(secp256k1::ecdsa::verify(&sig, secp256k1::Message::from_digest(sha256(&msg)), &pk).is_ok());

        use verified_garbage::rsa::{BigUint, keygen, pkcs1_sig::Hash};
        let r = keygen::generate(2048, BigUint::from_be_bytes(&[1, 0, 1])).unwrap();
        let sig = r.sign_pkcs1v15(&Sha256::digest(&msg), Hash::Sha256).unwrap();
        let c = r.components();
        let n = openssl::bn::BigNum::from_slice(c[0].as_be_bytes()).unwrap();
        let e = openssl::bn::BigNum::from_slice(c[1].as_be_bytes()).unwrap();
        let pk = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::from_public_components(n, e).unwrap()).unwrap();
        let mut v = openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &pk).unwrap();
        assert!(v.verify_oneshot(&sig, &msg).unwrap());
        eprintln!("SELF-TEST PASS: Verified Garbage Ed25519, ECDSA P-256, ECDSA secp256k1 and RSA-2048 signatures verify under ring, libsecp256k1 and OpenSSL");
    }

    // 7. SLH-DSA-SHA2-128f
    {
        let (pk_b, sk_b, sig_b) = Contender::SlhDsaSha2_128f.sizes();
        let seed_b = unsafe { bench_slhdsa128f_seed_bytes() };
        let mut seed48 = vec![0u8; seed_b];
        seed48[..32].copy_from_slice(&seed);
        let mut pk = vec![0u8; pk_b];
        let mut sk = vec![0u8; sk_b];
        let mut sig = vec![0u8; sig_b];
        unsafe {
            assert_eq!(bench_slhdsa128f_keygen(pk.as_mut_ptr(), sk.as_mut_ptr(), seed48.as_ptr()), 0);
            assert_eq!(bench_slhdsa128f_sign(sig.as_mut_ptr(), msg.as_ptr(), msg.len(), sk.as_ptr()), 0);
            assert_eq!(bench_slhdsa128f_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
            assert_ne!(bench_slhdsa128f_verify(sig.as_ptr(), bad_msg.as_ptr(), bad_msg.len(), pk.as_ptr()), 0);
            sig[0] ^= 1;
            assert_ne!(bench_slhdsa128f_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
        }
        eprintln!(
            "SELF-TEST PASS: slh_dsa_sha2_128f (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            pk_b + sig_b
        );
    }

    // 8. FN-DSA-512 (Falcon-512 padded)
    {
        let (pk_b, sk_b, sig_b) = Contender::FnDsa512.sizes();
        let mut pk = vec![0u8; pk_b];
        let mut sk = vec![0u8; sk_b];
        let mut sig = vec![0u8; sig_b];
        unsafe {
            bench_fndsa512_seed(0x4245_4e43_485f_3531);
            assert_eq!(bench_fndsa512_keygen(pk.as_mut_ptr(), sk.as_mut_ptr()), 0);
            assert_eq!(bench_fndsa512_sign(sig.as_mut_ptr(), msg.as_ptr(), msg.len(), sk.as_ptr()), 0);
            assert_eq!(bench_fndsa512_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
            assert_ne!(bench_fndsa512_verify(sig.as_ptr(), bad_msg.as_ptr(), bad_msg.len(), pk.as_ptr()), 0);
            sig[0] ^= 1;
            assert_ne!(bench_fndsa512_verify(sig.as_ptr(), msg.as_ptr(), msg.len(), pk.as_ptr()), 0);
        }
        eprintln!(
            "SELF-TEST PASS: fndsa512 (pk={pk_b} B, sk={sk_b} B, sig={sig_b} B, pk+sig={} B)",
            pk_b + sig_b
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[inline(never)]
fn run_contender(c: Contender, batches: usize, batch_ms: u64, idle_batches: usize, layout_pad: usize) {
    // Shift stack frame slightly across layout runs to reduce alignment bias.
    let mut stack_pad = [0u8; 4096];
    let pad_idx = layout_pad % stack_pad.len();
    black_box(&mut stack_pad[pad_idx]);

    let (pk_b, sk_b, sig_b) = c.sizes();
    let (src_url, src_ver, src_commit, src_b3_tar) = c.provenance();
    println!("#meta\tcontender\t{}", c.key());
    println!("#meta\tsource_url\t{src_url}");
    println!("#meta\tsource_version\t{src_ver}");
    println!("#meta\tsource_commit\t{src_commit}");
    println!("#meta\tsource_b3_tar\t{src_b3_tar}");
    println!("#meta\tpk_bytes\t{pk_b}");
    println!("#meta\tsk_bytes\t{sk_b}");
    println!("#meta\tsig_bytes\t{sig_b}");
    println!("#meta\twire_total_bytes\t{}", pk_b + sig_b);
    if matches!(c, Contender::FaestEm128sLibfaest) {
        let impl_name = unsafe { std::ffi::CStr::from_ptr(bench_libfaest_init_and_name()).to_string_lossy().into_owned() };
        println!("#meta\tlibfaest_impl\t{impl_name}");
    }
    println!("#meta\tcpu\t{}", read_cpu_model());
    println!("#meta\tgovernor\t{}", read_governor());
    println!("#meta\twall_clock\t{}", clocks::WALL_CLOCK);
    println!("#meta\tcounter_overhead\t{}", clocks::read_overhead());
    println!("contender\tworkload\tpoint\tbytes\tcalls\twall_ns\tcycles\tinsns\tcache_misses\tmhz\te_pct");

    let batch_ns = batch_ms * 1_000_000;
    let seeds: Vec<[u8; 32]> = (0..POOL_SIZE).map(make_seed).collect();
    let rnds: Vec<[u8; 32]> = (0..POOL_SIZE).map(|i| make_seed(1000 + i)).collect();
    let sizes: &[(&str, usize)] = &[
        ("64 B", 64),
        ("1 KiB", 1024),
        ("64 KiB", 65_536),
        ("1 MiB", 1_048_576),
        ("16 MiB", 16 * 1_048_576),
    ];

    match c {
        Contender::Blincs128 => {
            let dir = env::temp_dir().join(format!("bench-sigs-blincs0x67-{}", process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let state = dir.join("blincs.salt");
            Randomness::create(&state).unwrap();
            let rng = Randomness::initialize(&state).unwrap();

            let seeds64: Vec<[u8; SEED_LEN]> = (0..POOL_SIZE).map(make_seed64).collect();
            let sks: Vec<Signet> = seeds64.iter().map(Signet::from_seed).collect();
            // Every timed verify starts from the verifying key's bytes, as every contender's does.
            let vks: Vec<[u8; SIGNET_ID_LEN]> = sks.iter().map(|s| *s.id().as_bytes()).collect();

            // Warmup
            for i in 0..4 {
                let s = sks[i].imprint(&rng, b"warmup");
                VerifySignetId::from_bytes(&vks[i]).verify(b"warmup", s.as_bytes()).unwrap();
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds64[ki % POOL_SIZE];
                ki += 1;
                black_box(Signet::from_seed(black_box(s)));
            });
            emit_batches(c.key(), "keygen", "seed", SEED_LEN, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let sigs: Vec<Imprint> = sks.iter().map(|sk| sk.imprint(&rng, &msg)).collect();
                for (vk, sig) in vks.iter().zip(sigs.iter()) {
                    VerifySignetId::from_bytes(vk).verify(&msg, sig.as_bytes()).unwrap();
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let sk = &sks[si % POOL_SIZE];
                    si += 1;
                    black_box(sk.imprint(&rng, black_box(&msg)));
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    assert!(black_box(VerifySignetId::from_bytes(black_box(&vks[idx])).verify(black_box(&msg), black_box(sigs[idx].as_bytes()))).is_ok());
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| {
                                    black_box(sks[*idx].imprint(&rng, black_box(&msg)));
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| {
                                    assert!(black_box(VerifySignetId::from_bytes(black_box(&vks[*idx])).verify(black_box(&msg), black_box(sigs[*idx].as_bytes()))).is_ok());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
            let _ = fs::remove_dir_all(&dir);
        }
        Contender::Mldsa44 => {
            let mut pks = vec![vec![0u8; pk_b]; POOL_SIZE];
            let mut sks = vec![vec![0u8; sk_b]; POOL_SIZE];
            for i in 0..POOL_SIZE {
                unsafe {
                    assert_eq!(bench_mldsa44_keygen(pks[i].as_mut_ptr(), sks[i].as_mut_ptr(), seeds[i].as_ptr()), 0);
                }
            }
            let mut sig_buf = vec![0u8; sig_b];
            let mut pk_buf = vec![0u8; pk_b];
            let mut sk_buf = vec![0u8; sk_b];

            // Warmup
            for i in 0..8 {
                unsafe {
                    assert_eq!(
                        bench_mldsa44_sign(
                            sig_buf.as_mut_ptr(),
                            b"warmup".as_ptr(),
                            6,
                            BENCH_CTX_BYTES.as_ptr(),
                            BENCH_CTX_BYTES.len(),
                            rnds[i % POOL_SIZE].as_ptr(),
                            sks[i % POOL_SIZE].as_ptr(),
                        ),
                        0
                    );
                    assert_eq!(
                        bench_mldsa44_verify(
                            sig_buf.as_ptr(),
                            b"warmup".as_ptr(),
                            6,
                            BENCH_CTX_BYTES.as_ptr(),
                            BENCH_CTX_BYTES.len(),
                            pks[i % POOL_SIZE].as_ptr(),
                        ),
                        0
                    );
                }
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds[ki % POOL_SIZE];
                ki += 1;
                unsafe {
                    assert_eq!(
                        bench_mldsa44_keygen(
                            black_box(pk_buf.as_mut_ptr()),
                            black_box(sk_buf.as_mut_ptr()),
                            black_box(s.as_ptr()),
                        ),
                        0
                    );
                }
            });
            emit_batches(c.key(), "keygen", "seed", 32, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let mut sigs = vec![vec![0u8; sig_b]; POOL_SIZE];
                for i in 0..POOL_SIZE {
                    unsafe {
                        assert_eq!(
                            bench_mldsa44_sign(
                                sigs[i].as_mut_ptr(),
                                msg.as_ptr(),
                                msg.len(),
                                BENCH_CTX_BYTES.as_ptr(),
                                BENCH_CTX_BYTES.len(),
                                rnds[i].as_ptr(),
                                sks[i].as_ptr(),
                            ),
                            0
                        );
                        assert_eq!(
                            bench_mldsa44_verify(
                                sigs[i].as_ptr(),
                                msg.as_ptr(),
                                msg.len(),
                                BENCH_CTX_BYTES.as_ptr(),
                                BENCH_CTX_BYTES.len(),
                                pks[i].as_ptr(),
                            ),
                            0
                        );
                    }
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    unsafe {
                        assert_eq!(
                            bench_mldsa44_sign(
                                black_box(sig_buf.as_mut_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                BENCH_CTX_BYTES.as_ptr(),
                                BENCH_CTX_BYTES.len(),
                                rnds[idx].as_ptr(),
                                sks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    unsafe {
                        assert_eq!(
                            bench_mldsa44_verify(
                                black_box(sigs[idx].as_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                BENCH_CTX_BYTES.as_ptr(),
                                BENCH_CTX_BYTES.len(),
                                pks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_mldsa44_sign(
                                            black_box(sig_buf.as_mut_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            BENCH_CTX_BYTES.as_ptr(),
                                            BENCH_CTX_BYTES.len(),
                                            rnds[*idx].as_ptr(),
                                            sks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_mldsa44_verify(
                                            black_box(sigs[*idx].as_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            BENCH_CTX_BYTES.as_ptr(),
                                            BENCH_CTX_BYTES.len(),
                                            pks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::Mldsa44Vg => {
            let sks: Vec<VgSk44> = seeds.iter().map(|s| VgSk44::from_seed(s).unwrap()).collect();
            // Every timed verify starts from the verifying key's bytes, as every contender's does.
            let vks: Vec<[u8; 1312]> = sks.iter().map(|s| *s.verifying_key().as_bytes()).collect();

            // Warmup
            for i in 0..8 {
                let s = sks[i].sign_deterministic(b"warmup", BENCH_CTX_BYTES).unwrap();
                VgVk44::from_bytes(&vks[i]).verify(b"warmup", BENCH_CTX_BYTES, &s).unwrap();
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds[ki % POOL_SIZE];
                ki += 1;
                black_box(VgSk44::from_seed(black_box(s)).unwrap());
            });
            emit_batches(c.key(), "keygen", "seed", 32, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let sigs: Vec<[u8; 2420]> = sks
                    .iter()
                    .map(|sk| sk.sign_deterministic(&msg, BENCH_CTX_BYTES).unwrap())
                    .collect();
                for (vk, sig) in vks.iter().zip(sigs.iter()) {
                    VgVk44::from_bytes(vk).verify(&msg, BENCH_CTX_BYTES, sig).unwrap();
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    black_box(sks[idx].sign_deterministic(black_box(&msg), BENCH_CTX_BYTES).unwrap());
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    assert!(black_box(VgVk44::from_bytes(&vks[idx]).verify(black_box(&msg), BENCH_CTX_BYTES, black_box(&sigs[idx]))).is_ok());
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| {
                                    black_box(sks[*idx].sign_deterministic(black_box(&msg), BENCH_CTX_BYTES).unwrap());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| {
                                    assert!(black_box(VgVk44::from_bytes(&vks[*idx]).verify(black_box(&msg), BENCH_CTX_BYTES, black_box(&sigs[*idx]))).is_ok());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::FaestEm128s => {
            let mut pks = vec![vec![0u8; pk_b]; POOL_SIZE];
            let mut sks = vec![vec![0u8; sk_b]; POOL_SIZE];
            for i in 0..POOL_SIZE {
                unsafe {
                    assert_eq!(bench_faest_keygen(pks[i].as_mut_ptr(), sks[i].as_mut_ptr(), seeds[i].as_ptr()), 0);
                }
            }
            let mut sig_buf = vec![0u8; sig_b];
            let mut pk_buf = vec![0u8; pk_b];
            let mut sk_buf = vec![0u8; sk_b];

            // Warmup
            for i in 0..4 {
                unsafe {
                    assert_eq!(
                        bench_faest_sign(sig_buf.as_mut_ptr(), b"warmup".as_ptr(), 6, sks[i].as_ptr(), rnds[i].as_ptr(), 16),
                        0
                    );
                    assert_eq!(bench_faest_verify(sig_buf.as_ptr(), b"warmup".as_ptr(), 6, pks[i].as_ptr()), 0);
                }
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds[ki % POOL_SIZE];
                ki += 1;
                unsafe {
                    assert_eq!(
                        bench_faest_keygen(
                            black_box(pk_buf.as_mut_ptr()),
                            black_box(sk_buf.as_mut_ptr()),
                            black_box(s.as_ptr()),
                        ),
                        0
                    );
                }
            });
            emit_batches(c.key(), "keygen", "seed", 32, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let mut sigs = vec![vec![0u8; sig_b]; POOL_SIZE];
                for i in 0..POOL_SIZE {
                    unsafe {
                        assert_eq!(
                            bench_faest_sign(sigs[i].as_mut_ptr(), msg.as_ptr(), msg.len(), sks[i].as_ptr(), rnds[i].as_ptr(), 16),
                            0
                        );
                        assert_eq!(bench_faest_verify(sigs[i].as_ptr(), msg.as_ptr(), msg.len(), pks[i].as_ptr()), 0);
                    }
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    unsafe {
                        assert_eq!(
                            bench_faest_sign(
                                black_box(sig_buf.as_mut_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                sks[idx].as_ptr(),
                                rnds[idx].as_ptr(),
                                16,
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    unsafe {
                        assert_eq!(
                            bench_faest_verify(black_box(sigs[idx].as_ptr()), black_box(msg.as_ptr()), msg.len(), pks[idx].as_ptr()),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_faest_sign(
                                            black_box(sig_buf.as_mut_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            sks[*idx].as_ptr(),
                                            rnds[*idx].as_ptr(),
                                            16,
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_faest_verify(
                                            black_box(sigs[*idx].as_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            pks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::FaestEm128sLibfaest => {
            let _ = unsafe { bench_libfaest_init_and_name() };
            let mut pks = vec![vec![0u8; pk_b]; POOL_SIZE];
            let mut sks = vec![vec![0u8; sk_b]; POOL_SIZE];
            for i in 0..POOL_SIZE {
                unsafe {
                    assert_eq!(bench_libfaest_keygen(pks[i].as_mut_ptr(), sks[i].as_mut_ptr(), seeds[i].as_ptr()), 0);
                }
            }
            let mut sig_buf = vec![0u8; sig_b];
            let mut pk_buf = vec![0u8; pk_b];
            let mut sk_buf = vec![0u8; sk_b];

            // Warmup
            for i in 0..4 {
                unsafe {
                    assert_eq!(
                        bench_libfaest_sign(sig_buf.as_mut_ptr(), b"warmup".as_ptr(), 6, sks[i].as_ptr(), rnds[i].as_ptr()),
                        0
                    );
                    assert_eq!(bench_libfaest_verify(sig_buf.as_ptr(), b"warmup".as_ptr(), 6, pks[i].as_ptr()), 0);
                }
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds[ki % POOL_SIZE];
                ki += 1;
                unsafe {
                    assert_eq!(
                        bench_libfaest_keygen(
                            black_box(pk_buf.as_mut_ptr()),
                            black_box(sk_buf.as_mut_ptr()),
                            black_box(s.as_ptr()),
                        ),
                        0
                    );
                }
            });
            emit_batches(c.key(), "keygen", "seed", 32, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let mut sigs = vec![vec![0u8; sig_b]; POOL_SIZE];
                for i in 0..POOL_SIZE {
                    unsafe {
                        assert_eq!(
                            bench_libfaest_sign(sigs[i].as_mut_ptr(), msg.as_ptr(), msg.len(), sks[i].as_ptr(), rnds[i].as_ptr()),
                            0
                        );
                        assert_eq!(bench_libfaest_verify(sigs[i].as_ptr(), msg.as_ptr(), msg.len(), pks[i].as_ptr()), 0);
                    }
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    unsafe {
                        assert_eq!(
                            bench_libfaest_sign(
                                black_box(sig_buf.as_mut_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                sks[idx].as_ptr(),
                                rnds[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    unsafe {
                        assert_eq!(
                            bench_libfaest_verify(black_box(sigs[idx].as_ptr()), black_box(msg.as_ptr()), msg.len(), pks[idx].as_ptr()),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_libfaest_sign(
                                            black_box(sig_buf.as_mut_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            sks[*idx].as_ptr(),
                                            rnds[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_libfaest_verify(
                                            black_box(sigs[*idx].as_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            pks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::UovIs | Contender::UovIp => {
            let params: &'static UovParams = if matches!(c, Contender::UovIs) { &UOV_IS } else { &UOV_IP };
            let pairs: Vec<(UovPk, UovSk)> = seeds.iter().map(|s| params.keypair_from_seed(s)).collect();
            let pks: Vec<UovPk> = pairs.iter().map(|(pk, _)| pk.clone()).collect();
            let sks: Vec<UovSk> = pairs.iter().map(|(_, sk)| sk.clone()).collect();
            let mut rng = BenchDetRng(0x554f_565f_4245_4e43);

            // Warmup
            for i in 0..4 {
                let s = sks[i].sign(b"warmup", &mut rng).unwrap();
                pks[i].verify(b"warmup", &s).unwrap();
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds[ki % POOL_SIZE];
                ki += 1;
                black_box(params.keypair_from_seed(black_box(s)));
            });
            emit_batches(c.key(), "keygen", "seed", 32, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let sigs: Vec<Vec<u8>> = sks.iter().map(|sk| sk.sign(&msg, &mut rng).unwrap()).collect();
                for (pk, sig) in pks.iter().zip(sigs.iter()) {
                    pk.verify(&msg, sig).unwrap();
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    black_box(sks[idx].sign(black_box(&msg), &mut rng).unwrap());
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    assert!(black_box(pks[idx].verify(black_box(&msg), black_box(&sigs[idx]))).is_ok());
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| {
                                    black_box(sks[*idx].sign(black_box(&msg), &mut rng).unwrap());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| {
                                    assert!(black_box(pks[*idx].verify(black_box(&msg), black_box(&sigs[*idx]))).is_ok());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::SlhDsaSha2_128s => {
            let seed_b = unsafe { bench_slhdsa_seed_bytes() };
            let seeds48: Vec<Vec<u8>> = (0..POOL_SIZE)
                .map(|i| {
                    let s32 = make_seed(i);
                    let mut v = vec![0u8; seed_b];
                    v[..32].copy_from_slice(&s32);
                    v[32..].copy_from_slice(&s32[..seed_b - 32]);
                    v
                })
                .collect();
            let mut pks = vec![vec![0u8; pk_b]; POOL_SIZE];
            let mut sks = vec![vec![0u8; sk_b]; POOL_SIZE];
            for i in 0..POOL_SIZE {
                unsafe {
                    assert_eq!(bench_slhdsa_keygen(pks[i].as_mut_ptr(), sks[i].as_mut_ptr(), seeds48[i].as_ptr()), 0);
                }
            }
            let mut sig_buf = vec![0u8; sig_b];
            let mut pk_buf = vec![0u8; pk_b];
            let mut sk_buf = vec![0u8; sk_b];

            // Warmup (2 calls since SLH-DSA-128s sign is ~50-100ms)
            for i in 0..2 {
                unsafe {
                    assert_eq!(bench_slhdsa_sign(sig_buf.as_mut_ptr(), b"warmup".as_ptr(), 6, sks[i].as_ptr()), 0);
                    assert_eq!(bench_slhdsa_verify(sig_buf.as_ptr(), b"warmup".as_ptr(), 6, pks[i].as_ptr()), 0);
                }
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds48[ki % POOL_SIZE];
                ki += 1;
                unsafe {
                    assert_eq!(
                        bench_slhdsa_keygen(
                            black_box(pk_buf.as_mut_ptr()),
                            black_box(sk_buf.as_mut_ptr()),
                            black_box(s.as_ptr()),
                        ),
                        0
                    );
                }
            });
            emit_batches(c.key(), "keygen", "seed", seed_b, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                // Generate 4 distinct valid sigs for verify pool (fast, ~0.2s)
                let vpool = 4usize;
                let mut sigs = vec![vec![0u8; sig_b]; vpool];
                for i in 0..vpool {
                    unsafe {
                        assert_eq!(bench_slhdsa_sign(sigs[i].as_mut_ptr(), msg.as_ptr(), msg.len(), sks[i].as_ptr()), 0);
                        assert_eq!(bench_slhdsa_verify(sigs[i].as_ptr(), msg.as_ptr(), msg.len(), pks[i].as_ptr()), 0);
                    }
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    unsafe {
                        assert_eq!(
                            bench_slhdsa_sign(
                                black_box(sig_buf.as_mut_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                sks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % vpool;
                    vi += 1;
                    unsafe {
                        assert_eq!(
                            bench_slhdsa_verify(
                                black_box(sigs[idx].as_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                pks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    // Cap sign_idle to 4 batches for SLH-DSA (~400ms total) so round stays fast
                    let s_idle_n = idle_batches.min(4);
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..s_idle_n)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_slhdsa_sign(
                                            black_box(sig_buf.as_mut_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            sks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % vpool;
                                    ivi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_slhdsa_verify(
                                            black_box(sigs[*idx].as_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            pks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::BonsaiRegular | Contender::BonsaiCustody => {
            let mode = if c == Contender::BonsaiCustody {
                BonsaiMode::Custody
            } else {
                BonsaiMode::Regular
            };
            let kpool = if mode == BonsaiMode::Custody { 2usize } else { 4usize };
            let bseeds: Vec<([u8; 40], [u8; 20])> = (0..POOL_SIZE).map(make_bonsai_seeds).collect();
            let sks: Vec<BonsaiSk> = bseeds[..kpool]
                .iter()
                .map(|&(secret, pk_seed)| BonsaiSk::from_seed(mode, secret, pk_seed))
                .collect();
            let pks: Vec<[u8; BONSAI_PK_BYTES]> = sks.iter().map(BonsaiSk::public_key).collect();

            // Warmup
            {
                let s = sks[0].sign(b"warmup", BENCH_CTX_BYTES).unwrap();
                assert!(bonsai_verify(&pks[0], b"warmup", BENCH_CTX_BYTES, &s));
            }

            let kg_batches = if mode == BonsaiMode::Custody { batches.min(3) } else { batches };
            let mut ki = 0usize;
            let b = clocks::measure(kg_batches, batch_ns, || {
                let (secret, pk_seed) = bseeds[ki % POOL_SIZE];
                ki += 1;
                black_box(BonsaiSk::from_seed(mode, black_box(secret), black_box(pk_seed)));
            });
            emit_batches(c.key(), "keygen", "seed", 60, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let vpool = if mode == BonsaiMode::Regular && len >= 16 * 1_048_576 {
                    1usize
                } else if mode == BonsaiMode::Regular && len >= 1_048_576 {
                    2usize
                } else {
                    kpool
                };
                let sigs: Vec<[u8; BONSAI_SIG_BYTES]> = sks[..vpool].iter().map(|sk| sk.sign(&msg, BENCH_CTX_BYTES).unwrap()).collect();
                for (pk, sig) in pks[..vpool].iter().zip(sigs.iter()) {
                    assert!(bonsai_verify(pk, &msg, BENCH_CTX_BYTES, sig));
                }

                let sign_batches = if mode == BonsaiMode::Regular && len >= 16 * 1_048_576 {
                    batches.min(2)
                } else if mode == BonsaiMode::Custody || (mode == BonsaiMode::Regular && len >= 1_048_576) {
                    batches.min(4)
                } else {
                    batches
                };
                let mut si = 0usize;
                let sb = clocks::measure(sign_batches, batch_ns, || {
                    let sk = &sks[si % kpool];
                    si += 1;
                    black_box(sk.sign(black_box(&msg), BENCH_CTX_BYTES).unwrap());
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % vpool;
                    vi += 1;
                    assert!(black_box(bonsai_verify(black_box(&pks[idx]), black_box(&msg), BENCH_CTX_BYTES, black_box(&sigs[idx]))));
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let s_idle_n = idle_batches.min(4);
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..s_idle_n)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % kpool;
                                    isi += 1;
                                },
                                |idx| {
                                    black_box(sks[*idx].sign(black_box(&msg), BENCH_CTX_BYTES).unwrap());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % vpool;
                                    ivi += 1;
                                },
                                |idx| {
                                    assert!(black_box(bonsai_verify(
                                        black_box(&pks[*idx]),
                                        black_box(&msg),
                                        BENCH_CTX_BYTES,
                                        black_box(&sigs[*idx]),
                                    )));
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::Ed25519
        | Contender::EcdsaP256
        | Contender::EcdsaSecp256k1
        | Contender::Rsa2048
        | Contender::Ed25519Vg
        | Contender::EcdsaP256Vg
        | Contender::EcdsaSecp256k1Vg
        | Contender::Rsa2048Vg => {
            with_pooled(c, &mut |s| run_pooled(c.key(), s, batches, batch_ns, idle_batches, sizes, sk_b));
        }
        Contender::LeanSphincs => {
            let kpool = 4usize;
            let sks: Vec<LeanSigner> = seeds[..kpool].iter().map(|s| LeanSigner::from_seed(s, LeanProfile::Standard)).collect();
            let pks: Vec<[u8; LEAN_PK_BYTES]> = sks.iter().map(|sk| sk.verifying_key().to_bytes()).collect();

            // Warmup
            {
                let m = lean_message(b"warmup");
                let s = sks[0].sign(&m).unwrap();
                LeanVk::from_bytes(&pks[0]).verify(&m, &s).unwrap();
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds[ki % POOL_SIZE];
                ki += 1;
                black_box(LeanSigner::from_seed(black_box(s), LeanProfile::Standard));
            });
            emit_batches(c.key(), "keygen", "seed", LEAN_SEED_BYTES, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let sigs: Vec<[u8; LEAN_SIG_BYTES]> = sks.iter().map(|sk| sk.sign(&lean_message(&msg)).unwrap()).collect();
                for (pk, sig) in pks.iter().zip(sigs.iter()) {
                    LeanVk::from_bytes(pk).verify(&lean_message(&msg), sig).unwrap();
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let sk = &sks[si % kpool];
                    si += 1;
                    black_box(sk.sign(&lean_message(black_box(&msg))).unwrap());
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % kpool;
                    vi += 1;
                    assert!(
                        black_box(LeanVk::from_bytes(black_box(&pks[idx])).verify(&lean_message(black_box(&msg)), black_box(&sigs[idx]))).is_ok()
                    );
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let s_idle_n = idle_batches.min(4);
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..s_idle_n)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % kpool;
                                    isi += 1;
                                },
                                |idx| {
                                    black_box(sks[*idx].sign(&lean_message(black_box(&msg))).unwrap());
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % kpool;
                                    ivi += 1;
                                },
                                |idx| {
                                    assert!(
                                        black_box(LeanVk::from_bytes(black_box(&pks[*idx])).verify(
                                            &lean_message(black_box(&msg)),
                                            black_box(&sigs[*idx]),
                                        ))
                                        .is_ok()
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::SlhDsaSha2_128f => {
            let seed_b = unsafe { bench_slhdsa128f_seed_bytes() };
            let seeds48: Vec<Vec<u8>> = (0..POOL_SIZE)
                .map(|i| {
                    let s32 = make_seed(i);
                    let mut v = vec![0u8; seed_b];
                    v[..32].copy_from_slice(&s32);
                    v[32..].copy_from_slice(&s32[..seed_b - 32]);
                    v
                })
                .collect();
            let mut pks = vec![vec![0u8; pk_b]; POOL_SIZE];
            let mut sks = vec![vec![0u8; sk_b]; POOL_SIZE];
            for i in 0..POOL_SIZE {
                unsafe {
                    assert_eq!(bench_slhdsa128f_keygen(pks[i].as_mut_ptr(), sks[i].as_mut_ptr(), seeds48[i].as_ptr()), 0);
                }
            }
            let mut sig_buf = vec![0u8; sig_b];
            let mut pk_buf = vec![0u8; pk_b];
            let mut sk_buf = vec![0u8; sk_b];

            for i in 0..4 {
                unsafe {
                    assert_eq!(bench_slhdsa128f_sign(sig_buf.as_mut_ptr(), b"warmup".as_ptr(), 6, sks[i].as_ptr()), 0);
                    assert_eq!(bench_slhdsa128f_verify(sig_buf.as_ptr(), b"warmup".as_ptr(), 6, pks[i].as_ptr()), 0);
                }
            }

            let mut ki = 0usize;
            let b = clocks::measure(batches, batch_ns, || {
                let s = &seeds48[ki % POOL_SIZE];
                ki += 1;
                unsafe {
                    assert_eq!(
                        bench_slhdsa128f_keygen(
                            black_box(pk_buf.as_mut_ptr()),
                            black_box(sk_buf.as_mut_ptr()),
                            black_box(s.as_ptr()),
                        ),
                        0
                    );
                }
            });
            emit_batches(c.key(), "keygen", "seed", seed_b, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let vpool = 8usize;
                let mut sigs = vec![vec![0u8; sig_b]; vpool];
                for i in 0..vpool {
                    unsafe {
                        assert_eq!(bench_slhdsa128f_sign(sigs[i].as_mut_ptr(), msg.as_ptr(), msg.len(), sks[i].as_ptr()), 0);
                        assert_eq!(bench_slhdsa128f_verify(sigs[i].as_ptr(), msg.as_ptr(), msg.len(), pks[i].as_ptr()), 0);
                    }
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    unsafe {
                        assert_eq!(
                            bench_slhdsa128f_sign(
                                black_box(sig_buf.as_mut_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                sks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % vpool;
                    vi += 1;
                    unsafe {
                        assert_eq!(
                            bench_slhdsa128f_verify(
                                black_box(sigs[idx].as_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                pks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_slhdsa128f_sign(
                                            black_box(sig_buf.as_mut_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            sks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % vpool;
                                    ivi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_slhdsa128f_verify(
                                            black_box(sigs[*idx].as_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            pks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
        Contender::FnDsa512 => {
            let mut pks = vec![vec![0u8; pk_b]; POOL_SIZE];
            let mut sks = vec![vec![0u8; sk_b]; POOL_SIZE];
            unsafe {
                bench_fndsa512_seed(0x464e_4453_4135_3132);
            }
            for i in 0..POOL_SIZE {
                unsafe {
                    assert_eq!(bench_fndsa512_keygen(pks[i].as_mut_ptr(), sks[i].as_mut_ptr()), 0);
                }
            }
            let mut sig_buf = vec![0u8; sig_b];
            let mut pk_buf = vec![0u8; pk_b];
            let mut sk_buf = vec![0u8; sk_b];

            for i in 0..8 {
                unsafe {
                    assert_eq!(bench_fndsa512_sign(sig_buf.as_mut_ptr(), b"warmup".as_ptr(), 6, sks[i].as_ptr()), 0);
                    assert_eq!(bench_fndsa512_verify(sig_buf.as_ptr(), b"warmup".as_ptr(), 6, pks[i].as_ptr()), 0);
                }
            }

            let b = clocks::measure(batches, batch_ns, || unsafe {
                assert_eq!(
                    bench_fndsa512_keygen(black_box(pk_buf.as_mut_ptr()), black_box(sk_buf.as_mut_ptr())),
                    0
                );
            });
            emit_batches(c.key(), "keygen", "seed", 48, &b);

            for &(label, len) in sizes {
                let msg = make_msg(len);
                let mut sigs = vec![vec![0u8; sig_b]; POOL_SIZE];
                for i in 0..POOL_SIZE {
                    unsafe {
                        assert_eq!(bench_fndsa512_sign(sigs[i].as_mut_ptr(), msg.as_ptr(), msg.len(), sks[i].as_ptr()), 0);
                        assert_eq!(bench_fndsa512_verify(sigs[i].as_ptr(), msg.as_ptr(), msg.len(), pks[i].as_ptr()), 0);
                    }
                }

                let mut si = 0usize;
                let sb = clocks::measure(batches, batch_ns, || {
                    let idx = si % POOL_SIZE;
                    si += 1;
                    unsafe {
                        assert_eq!(
                            bench_fndsa512_sign(
                                black_box(sig_buf.as_mut_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                sks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "sign", label, len, &sb);

                let mut vi = 0usize;
                let vb = clocks::measure(batches, batch_ns, || {
                    let idx = vi % POOL_SIZE;
                    vi += 1;
                    unsafe {
                        assert_eq!(
                            bench_fndsa512_verify(
                                black_box(sigs[idx].as_ptr()),
                                black_box(msg.as_ptr()),
                                msg.len(),
                                pks[idx].as_ptr(),
                            ),
                            0
                        );
                    }
                });
                emit_batches(c.key(), "verify", label, len, &vb);

                if len == 64 && idle_batches > 0 {
                    let mut isi = 0usize;
                    let mut idx_slot = 0usize;
                    let isb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = isi % POOL_SIZE;
                                    isi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_fndsa512_sign(
                                            black_box(sig_buf.as_mut_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            sks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "sign_idle", label, len, &isb);

                    let mut ivi = 0usize;
                    let ivb: Vec<clocks::PreparedBatch> = (0..idle_batches)
                        .map(|_| {
                            clocks::measure_after_gaps_prepared(
                                1,
                                clocks::Gap::Idle,
                                5_000_000,
                                &mut idx_slot,
                                |slot| {
                                    *slot = ivi % POOL_SIZE;
                                    ivi += 1;
                                },
                                |idx| unsafe {
                                    assert_eq!(
                                        bench_fndsa512_verify(
                                            black_box(sigs[*idx].as_ptr()),
                                            black_box(msg.as_ptr()),
                                            msg.len(),
                                            pks[*idx].as_ptr(),
                                        ),
                                        0
                                    );
                                },
                            )
                        })
                        .collect();
                    emit_prepared(c.key(), "verify_idle", label, len, &ivb);
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut contender: Option<Contender> = None;
    let mut self_test = false;
    let mut when_quiet = false;
    let mut batches = 8usize;
    let mut batch_ms = 120u64;
    let mut idle_batches = 12usize;
    let mut layout_pad = 0usize;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => self_test = true,
            "--when-quiet" => when_quiet = true,
            "--contender" => {
                i += 1;
                contender = Some(Contender::from_str(&args[i]));
            }
            "--batches" => {
                i += 1;
                batches = args[i].parse().unwrap();
            }
            "--batch-ms" => {
                i += 1;
                batch_ms = args[i].parse().unwrap();
            }
            "--idle-batches" => {
                i += 1;
                idle_batches = args[i].parse().unwrap();
            }
            "--layout-pad" => {
                i += 1;
                layout_pad = args[i].parse().unwrap();
            }
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }

    if self_test {
        self_test_all();
        return;
    }

    let c = contender.expect(
        "pass --contender blincs_128|bonsai_regular|bonsai_custody|leansphincs|ed25519|ecdsa_p256|ecdsa_secp256k1|rsa2048|ed25519_vg|ecdsa_p256_vg|ecdsa_secp256k1_vg|rsa2048_vg|mldsa44|mldsa44_vg|fndsa512|faest_em_128s|faest_em_128s_libfaest|uov_is|uov_ip|slh_dsa_sha2_128s|slh_dsa_sha2_128f or --self-test",
    );
    if when_quiet {
        clocks::load::wait_until_quiet().expect("machine did not become quiet");
    }
    run_contender(c, batches, batch_ms, idle_batches, layout_pad);
}
