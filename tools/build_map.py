#!/usr/bin/env python3
"""Parse sig-bench-v1 fleet stdout.txt files and generate a detailed, explorable
HTML benchmark map (sig-bench.map.html) styled in bench-hashes' visual language."""

import json
import math
import os
import statistics
import sys
from pathlib import Path

HOST_META = {
    "apple-m6": {
        "short": "Apple M6",
        "arch": "ARM64 · SME2 + NEON + SHA3",
        "kind": "Desktop",
    },
    "apple-m4": {
        "short": "Apple M4",
        "arch": "ARM64 · SME + NEON + SHA3",
        "kind": "Desktop",
    },
    "x86-9700x": {
        "short": "Ryzen 7 9700X",
        "arch": "Zen 5 · AVX-512 + VAES",
        "kind": "Desktop",
    },
    "x86-epyc-9255": {
        "short": "EPYC 9255",
        "arch": "Zen 5 · AVX-512 + VAES",
        "kind": "Server",
    },
    "x86-icelake": {
        "short": "Xeon Ice Lake",
        "arch": "Ice Lake · AVX-512 + VAES",
        "kind": "Server",
    },
    "x86-avx2": {
        "short": "2x EPYC 7443",
        "arch": "Zen 3 · AVX2 + AES-NI",
        "kind": "Server",
    },
    "arm-vm": {
        "short": "AmpereOne (VM)",
        "arch": "ARM64 · NEON + Crypto (Linux VM)",
        "kind": "VM",
    },
}

CONTENDER_INFO = {
    "blincs_128": {
        "name": "BLINCS",
        "short": "BLINCS",
        "color": "#6d28d9",
        "param": "BLINCS = SLINCS-128[BLAKE3] (rev 2026-12-10-r2, [8,8,14], FORS 16×2¹¹, WOTS-MT w = 5 L = 64 S = 89, 128-bit PQ)",
        "impl": "servil-software-factory/blincs (rev 2026-12-10-r2, 99b5a194) + official crates.io blake3-servil-core 0.18.0+249db98d (Z3-proved SME2 sep-hybrids h18/h19 + sme2_packed_tweak64_h19, fused trunc16 Merkle walkers, AVX2 packed_tweak_p9)",
        "version": "0.1.0 (BLINCS rev 2026-12-10-r2, 99b5a194 + blake3-servil-core 0.18.0)",
        "repo_url": "https://github.com/servil-software-factory/blincs",
        "commit": "99b5a194039ebf5abdb48a085d5bd97db8f2b6a5",
        "b3_tar": "2d77ae0bfb985487b53231d40dede78ae329348e0a48b1ead21744f3f38a34bf",
        "assumption": "Hash-only (standard BLAKE3 keyed compression t < 2⁵⁸, 32 B folded Dual PRF, N = 16 B, ≥128-bit QROM @ U = 2⁵⁰, q ≤ 2³⁰, zero grinding)",
        "pk_bytes": 48,
        "sk_bytes": 64,
        "sig_bytes": 6656,
        "wire_bytes": 6704,
    },
    "bonsai_regular": {
        "name": "Bonsai (Regular)",
        "short": "Bonsai (Reg)",
        "color": "#16a34a",
        "param": "ZPQ-B2SB-160 Regular (0.4.0-rc.2, BLAKE2s/2b + WOTS+C, 512 top leaves, q ≤ 2²¹)",
        "impl": "valargroup/bonsai zpq-blake2-160 0.4.0-rc.2 (BLAKE2s FORS/XMSS parents + personalized context + zeroize, RustCrypto blake2 0.10.6, features=[\"sign\"], 1 core)",
        "version": "zpq-blake2-160 0.4.0-rc.2 (main 8b4c6d70; default-features=false, features=[\"sign\"])",
        "repo_url": "https://github.com/valargroup/bonsai",
        "commit": "8b4c6d7087b2683f7feca6bfa0b8f242496d946d",
        "b3_tar": "de91ebf2c1d3727862f3a40dbe1085afc71d825f9f8d91db1999268dd6552207",
        "assumption": "Hash-only (BLAKE2s-256 + BLAKE2b-512, N = 20 B, q ≤ 2²¹)",
        "pk_bytes": 40,
        "sk_bytes": 60,
        "sig_bytes": 7812,
        "wire_bytes": 7852,
    },
    "bonsai_custody": {
        "name": "Bonsai (Custody)",
        "short": "Bonsai (Cust)",
        "color": "#15803d",
        "param": "ZPQ-B2SB-160 Custody (0.4.0-rc.2, BLAKE2s/2b + WOTS+C, 65,536 top leaves, q ≤ 2²⁸)",
        "impl": "valargroup/bonsai zpq-blake2-160 0.4.0-rc.2 (BLAKE2s FORS/XMSS parents + personalized context + zeroize, RustCrypto blake2 0.10.6, features=[\"sign\"], 1 core)",
        "version": "zpq-blake2-160 0.4.0-rc.2 (main 8b4c6d70; default-features=false, features=[\"sign\"])",
        "repo_url": "https://github.com/valargroup/bonsai",
        "commit": "8b4c6d7087b2683f7feca6bfa0b8f242496d946d",
        "b3_tar": "de91ebf2c1d3727862f3a40dbe1085afc71d825f9f8d91db1999268dd6552207",
        "assumption": "Hash-only (BLAKE2s-256 + BLAKE2b-512, N = 20 B, q ≤ 2²⁸)",
        "pk_bytes": 40,
        "sk_bytes": 60,
        "sig_bytes": 7812,
        "wire_bytes": 7852,
    },
    "leansphincs": {
        "name": "leanSPHINCS",
        "short": "leanSPHINCS",
        "color": "#b45309",
        "param": "ethereum/lean-sphincs (Keccak-256 + SHAKE256, [5,5,18] HT, FORS 16×2¹⁰, WOTS+C 36×16 S=340, Profile::Standard b=10 q ≤ 340,000; Automated b=18 q ≤ 32.6M)",
        "impl": "symbolicsoft/leansphincs-rs 0.1.0 (#![forbid(unsafe_code)], Profile::Standard b=10, default-features=false features=[\"signing\"], 1 core). Signs a 36-byte message, so this harness hashes arbitrary messages with SHAKE256->36 B inside timed sign and verify.",
        "version": "leansphincs 0.1.0 (symbolicsoft/leansphincs-rs @ 46689453; Profile::Standard, single-core)",
        "repo_url": "https://github.com/symbolicsoft/leansphincs-rs",
        "commit": "466894536bf9032231f72fb170184fa564bf1796",
        "b3_tar": "90afb50b8a5c41abeef1f460f46961412d3c0ddf5a5fc9496539d0f838244ecb",
        "assumption": "Hash-only (Keccak-256 + SHAKE256, N = 18 B, 143-bit RPM, q ≤ 340,000 Standard / 32.6M Automated)",
        "caveat": "Built single-core (default-features=false, features=[\"signing\"]). Profile::Standard uses b=10 (565k Keccak KeyGen, q ≤ 340,000); Profile::Automated uses b=18 (144.7M Keccak KeyGen, q ≤ 32.6M) with identical Sign & Verify. Messages are hashed to 36 B via SHAKE256 inside timed sign and verify.",
        "pk_bytes": 36,
        "sk_bytes": 32,
        "sig_bytes": 5646,
        "wire_bytes": 5682,
    },
    "slh_dsa_sha2_128s": {
        "name": "SLH-DSA-SHA2-128s",
        "short": "SLH-DSA-128s",
        "color": "#0d9488",
        "param": "FIPS 205 SHA2-128s (Cat. 1, small)",
        "impl": "sphincs/sphincsplus (sha2-avx2 on x86-64, ref on ARM64; thash_sha2_simple)",
        "version": "sphincsplus master (7ec789a)",
        "repo_url": "https://github.com/sphincs/sphincsplus",
        "commit": "7ec789ace6874d875f4bb84cb61b81155398167e",
        "b3_tar": "752d4a6809ac304e53a3a34dc8629c1fe08d178e453c445487d23aafa77c03ec",
        "assumption": "Hash-only (SHA-256, q ≤ 2⁶⁴)",
        "pk_bytes": 32,
        "sk_bytes": 64,
        "sig_bytes": 7856,
        "wire_bytes": 7888,
    },
    "slh_dsa_sha2_128f": {
        "name": "SLH-DSA-SHA2-128f",
        "short": "SLH-DSA-128f",
        "color": "#0891b2",
        "param": "FIPS 205 SHA2-128f (Cat. 1, fast)",
        "impl": "sphincs/sphincsplus (sha2-avx2 on x86-64, ref on ARM64; thash_sha2_simple)",
        "version": "sphincsplus master (7ec789a)",
        "repo_url": "https://github.com/sphincs/sphincsplus",
        "commit": "7ec789ace6874d875f4bb84cb61b81155398167e",
        "b3_tar": "752d4a6809ac304e53a3a34dc8629c1fe08d178e453c445487d23aafa77c03ec",
        "assumption": "Hash-only (SHA-256, q ≤ 2⁶⁴)",
        "pk_bytes": 32,
        "sk_bytes": 64,
        "sig_bytes": 17088,
        "wire_bytes": 17120,
    },
    "fndsa512": {
        "name": "FN-DSA-512 (Falcon-512)",
        "short": "FN-DSA-512",
        "color": "#ea580c",
        "param": "Falcon-padded-512 (Cat. 1, fixed 666 B)",
        "impl": "PQClean/PQClean (falcon-padded-512: avx2 on x86-64, aarch64 NEON on ARM64)",
        "version": "PQClean master (0586a82)",
        "repo_url": "https://github.com/PQClean/PQClean",
        "commit": "0586a824fc0d49df0b6b6e9179d8d15d06d0974f",
        "b3_tar": "963e93b5b270a26d310a51315b9004498a1c820ed756b00392672f437a6d45ba",
        "assumption": "NTRU lattices (floating-point FFT sampler)",
        "pk_bytes": 897,
        "sk_bytes": 1281,
        "sig_bytes": 666,
        "wire_bytes": 1563,
    },
    "mldsa44": {
        "name": "ML-DSA-44 (mldsa-native)",
        "short": "ML-DSA-44",
        "color": "#0284c7",
        "param": "FIPS 204 ML-DSA-44 (Cat. 2)",
        "impl": "pq-code-package/mldsa-native v2.1.0 (native AVX2/AVX-512/NEON C90 + asm)",
        "version": "v2.1.0",
        "repo_url": "https://github.com/pq-code-package/mldsa-native",
        "commit": "c9999d77599a9f0f0281ad745ad59a83f177b22c",
        "b3_tar": "1ecc48438eab906b00f808196fb90400ff9a4435d251b5a417f14f9f4bd09985",
        "assumption": "Module-LWE / Module-SIS lattices",
        "pk_bytes": 1312,
        "sk_bytes": 2560,
        "sig_bytes": 2420,
        "wire_bytes": 3732,
    },
    "mldsa44_vg": {
        "name": "ML-DSA-44 (VG)",
        "short": "ML-DSA-44 (VG)",
        "color": "#db2777",
        "param": "FIPS 204 ML-DSA-44 (Cat. 2), Verified Garbage",
        "impl": "pyca/verified-garbage, an experimental library whose assembly is proved correct in Lean; 1 core",
        "version": "verified-garbage 0.1.0, main (ca960e35)",
        "repo_url": "https://github.com/pyca/verified-garbage",
        "commit": "ca960e35dc7d360654daab8d593d1396a9f6dfcb",
        "b3_tar": "cd52d03c1224202715f474134a83d8654595293bca78dbaf3f2356bee06b9412",
        "assumption": "Module-LWE / Module-SIS lattices",
        "pk_bytes": 1312,
        "sk_bytes": 2560,
        "sig_bytes": 2420,
        "wire_bytes": 3732,
    },
    "faest_em_128s_libfaest": {
        "name": "FAEST-EM-128s (libfaest)",
        "short": "FAEST (libfaest)",
        "color": "#ca8a04",
        "param": "FAEST v3.0.0 EM-128s (Cat. 1), libfaest",
        "impl": "jedisct1/libfaest pure C99 with runtime ISA dispatch (avx512 / vaes_avx2 / neon_sha3 / neon_aes / soft), 1 core; cross-verified bidirectionally against faest-arch-opt",
        "version": "main (15018b7)",
        "repo_url": "https://github.com/jedisct1/libfaest",
        "commit": "15018b708fcc28f9698b6b8c86ed7306798b7d51",
        "b3_tar": "ad49030f2ec0fe70b792676abac6af34b11597a8b8934a2ddd1f42789e9a4a48",
        "assumption": "AES-128 (Even-Mansour) + VOLE-in-the-head",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 3466,
        "wire_bytes": 3498,
    },
    "faest_em_128s": {
        "name": "FAEST-EM-128s (faest-arch-opt)",
        "short": "FAEST (arch-opt)",
        "color": "#a16207",
        "param": "FAEST v3.0.0 EM-128s (Cat. 1)",
        "impl": "faest-sign/faest-arch-opt v3.0.0 (AVX2/VAES/ARMv8-crypto) + XKCP eb5244d6",
        "version": "v3.0.0 (1d83309)",
        "repo_url": "https://github.com/faest-sign/faest-arch-opt",
        "commit": "1d8330979cb467c54edac43ffe695da249fa3417",
        "b3_tar": "ef2e8417736ffa62c2d6652e82a495d8ffe69c46a206572c59169939e53311e5",
        "assumption": "AES-128 (Even-Mansour) + VOLE-in-the-head",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 3466,
        "wire_bytes": 3498,
    },
    "uov_is": {
        "name": "UOV-Is",
        "short": "UOV-Is",
        "color": "#d97706",
        "param": "OV(16,160,64)-classic (NIST Cat. 1, GF(16))",
        "impl": "jedisct1/rust-uov (uov-signatures 0.9.7, pure Rust with runtime AVX2+GFNI / AVX2 / NEON dispatch, 1 core)",
        "version": "uov-signatures 0.9.7 (.crate SHA-256 f9fe41f88b62f252269b59346f996b57f86ae3609a4e0e6d8ee74539f5da8db2)",
        "repo_url": "https://github.com/jedisct1/rust-uov",
        "commit": "6ac149a6c2fe619b8b3a0fc7845dda4ea78a5888",
        "b3_tar": "f5f39c2c8637afeb8896570d27ff9931ab695c5b4cedd7528da4939e9b01479b",
        "assumption": "Multivariate quadratic equations (MQ / UOV over GF(16))",
        "caveat": "Tiny 96 B signatures, but classic verifying keys are 412,160 B (~402.5 KiB); toggle 'Verifying key + Signature' to compare full wire size.",
        "pk_bytes": 412160,
        "sk_bytes": 348704,
        "sig_bytes": 96,
        "wire_bytes": 412256,
    },
    "uov_ip": {
        "name": "UOV-Ip",
        "short": "UOV-Ip",
        "color": "#b45309",
        "param": "OV(256,119,45)-classic (NIST Cat. 1, GF(256))",
        "impl": "jedisct1/rust-uov (uov-signatures 0.9.7, pure Rust with runtime AVX2+GFNI / AVX2 / NEON dispatch, 1 core)",
        "version": "uov-signatures 0.9.7 (.crate SHA-256 f9fe41f88b62f252269b59346f996b57f86ae3609a4e0e6d8ee74539f5da8db2)",
        "repo_url": "https://github.com/jedisct1/rust-uov",
        "commit": "6ac149a6c2fe619b8b3a0fc7845dda4ea78a5888",
        "b3_tar": "f5f39c2c8637afeb8896570d27ff9931ab695c5b4cedd7528da4939e9b01479b",
        "assumption": "Multivariate quadratic equations (MQ / UOV over GF(256))",
        "caveat": "135 B signatures and faster GF(256) ops than UOV-Is, with 321,300 B (~313.8 KiB) classic verifying keys.",
        "pk_bytes": 321300,
        "sk_bytes": 278087,
        "sig_bytes": 135,
        "wire_bytes": 321435,
    },
    "ed25519_vg": {
        "name": "Ed25519",
        "short": "Ed25519",
        "color": "#475569",
        "param": "EdDSA over Curve25519 (RFC 8032), Verified Garbage, pre-quantum",
        "impl": "pyca/verified-garbage, an experimental library whose assembly is proved correct in Lean; 1 core",
        "version": "verified-garbage 0.1.0, main (ca960e35)",
        "repo_url": "https://github.com/pyca/verified-garbage",
        "commit": "ca960e35dc7d360654daab8d593d1396a9f6dfcb",
        "b3_tar": "cd52d03c1224202715f474134a83d8654595293bca78dbaf3f2356bee06b9412",
        "assumption": "Elliptic-curve discrete log (~128-bit classical)",
        "caveat": "Pre-quantum: a large quantum computer breaks it.",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "wire_bytes": 96,
    },
    "ecdsa_p256_vg": {
        "name": "ECDSA P-256",
        "short": "ECDSA P-256",
        "color": "#64748b",
        "param": "ECDSA over NIST P-256 with SHA-256 (FIPS 186-5), Verified Garbage, pre-quantum",
        "impl": "pyca/verified-garbage, an experimental library whose assembly is proved correct in Lean; 1 core; uncompressed public key, fixed-width signature, deterministic nonce (RFC 6979)",
        "version": "verified-garbage 0.1.0, main (ca960e35)",
        "repo_url": "https://github.com/pyca/verified-garbage",
        "commit": "ca960e35dc7d360654daab8d593d1396a9f6dfcb",
        "b3_tar": "cd52d03c1224202715f474134a83d8654595293bca78dbaf3f2356bee06b9412",
        "assumption": "Elliptic-curve discrete log (~128-bit classical)",
        "caveat": "Pre-quantum: a large quantum computer breaks it.",
        "pk_bytes": 65,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "wire_bytes": 129,
    },
    "ecdsa_secp256k1": {
        "name": "ECDSA secp256k1",
        "short": "secp256k1",
        "color": "#78716c",
        "param": "ECDSA over secp256k1 (Bitcoin, Ethereum), pre-quantum",
        "impl": "Bitcoin Core's libsecp256k1 through the secp256k1 crate, 1 core; compressed public key, compact signature. It signs a 32-byte digest, so this harness hashes each message with SHA-256 inside the timed sign and verify.",
        "version": "secp256k1 0.33.1 from crates.io (.crate SHA-256 d7f404a8dab7a7a5a631e741d8699aa9c8e1d689fc26ccf897c7187565490b69; libsecp256k1 6e2c8bc4ecdc via secp256k1-sys 0.14.1)",
        "repo_url": "https://github.com/rust-bitcoin/rust-secp256k1",
        "commit": "8820a6e310be639d27ded9e3cc9bf3895fde545a",
        "b3_tar": "f41c99abc14a746965d8909596ec7152fb53439819a5f656d913d441e6ab4f59",
        "assumption": "Elliptic-curve discrete log (~128-bit classical)",
        "caveat": "Pre-quantum: a large quantum computer breaks it. Messages are hashed with SHA-256 by this harness, inside the timings.",
        "pk_bytes": 33,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "wire_bytes": 97,
    },
    "rsa2048_vg": {
        "name": "RSA-2048",
        "short": "RSA-2048",
        "color": "#a8a29e",
        "param": "RSA-2048, PKCS#1 v1.5 with SHA-256, e = 65537, Verified Garbage, pre-quantum",
        "impl": "pyca/verified-garbage, an experimental library whose assembly is proved correct in Lean; 1 core; a fresh key per key generation",
        "version": "verified-garbage 0.1.0, main (ca960e35)",
        "repo_url": "https://github.com/pyca/verified-garbage",
        "commit": "ca960e35dc7d360654daab8d593d1396a9f6dfcb",
        "b3_tar": "cd52d03c1224202715f474134a83d8654595293bca78dbaf3f2356bee06b9412",
        "assumption": "Integer factoring (~112-bit classical)",
        "caveat": "Pre-quantum: a large quantum computer breaks it.",
        "pk_bytes": 270,
        "sk_bytes": 1218,
        "sig_bytes": 256,
        "wire_bytes": 526,
    },
}

# What each scheme's security rests on. The family sets its geometric symbol (shared with
# blincs.shieldedlabs.net: solid circle, open diamond, open square, open triangle) and color range.
FAMILIES = {
    "hash": {"label": "Hash-based (PQ)", "symbol": "solid circle", "tone": "violet, greens and teals"},
    "lattice": {"label": "Lattice-based (PQ)", "symbol": "open diamond", "tone": "reds and oranges"},
    "other": {"label": "Symmetric / Multivariate (PQ)", "symbol": "open square", "tone": "golds and ambers"},
    "prequantum": {"label": "Pre-quantum (ECC & RSA)", "symbol": "open triangle", "tone": "greys"},
}
GROUPS = {
    "pq-hash": {"label": "pq-hash", "desc": "Post-quantum hash-based signatures"},
    "pq-other": {"label": "pq-other", "desc": "Post-quantum lattice, symmetric & multivariate signatures"},
    "prequantum": {"label": "prequantum", "desc": "Pre-quantum baselines (ECC & RSA)"},
}
# (family, group, color, default_on)
# Default subset: hide implementations overshadowed by a faster implementation of the same
# algorithm (mldsa44 is overshadowed by mldsa44_vg, and faest_em_128s by faest_em_128s_libfaest,
# across all 7 hosts) and hide ECDSA P-256.
FAMILY_OF = {
    "blincs_128": ("hash", "pq-hash", "#6d28d9", True),
    "bonsai_regular": ("hash", "pq-hash", "#16a34a", True),
    "bonsai_custody": ("hash", "pq-hash", "#15803d", True),
    "leansphincs": ("hash", "pq-hash", "#65a30d", True),
    "slh_dsa_sha2_128s": ("hash", "pq-hash", "#0d9488", True),
    "slh_dsa_sha2_128f": ("hash", "pq-hash", "#0891b2", True),
    "fndsa512": ("lattice", "pq-other", "#ea580c", True),
    "mldsa44_vg": ("lattice", "pq-other", "#db2777", True),
    "mldsa44": ("lattice", "pq-other", "#dc2626", False),
    "faest_em_128s_libfaest": ("other", "pq-other", "#ca8a04", True),
    "faest_em_128s": ("other", "pq-other", "#a16207", False),
    "uov_is": ("other", "pq-other", "#d97706", True),
    "uov_ip": ("other", "pq-other", "#b45309", True),
    "ed25519_vg": ("prequantum", "prequantum", "#334155", True),
    "ecdsa_secp256k1": ("prequantum", "prequantum", "#78716c", True),
    "rsa2048_vg": ("prequantum", "prequantum", "#a8a29e", True),
    "ecdsa_p256_vg": ("prequantum", "prequantum", "#64748b", False),
}
assert set(FAMILY_OF) == set(CONTENDER_INFO)
for _key, (_family, _group, _color, _default_on) in FAMILY_OF.items():
    CONTENDER_INFO[_key]["family"] = _family
    CONTENDER_INFO[_key]["group"] = _group
    CONTENDER_INFO[_key]["color"] = _color
    CONTENDER_INFO[_key]["default_on"] = _default_on

# Supporting libraries & reference benchmark artifacts for full investigator reproducibility.
SUPPORT_PROVENANCE = [
    {
        "name": "blake3-servil-core 0.18.0 (official crates.io release: Z3-proved SME2 h18/h19 + packed_tweak64_h19, fused trunc16 Merkle walkers, AVX2 packed_tweak_p9)",
        "version": "0.18.0+249db98d (v0.18.0+blake3-ca68a7a6...)",
        "repo_url": "https://github.com/servil-software-factory/BLAKE3",
        "commit": "87f277fb4aa357a263b2a4fd08109572ef8312f2",
        "b3_tar": "c693c5af1ada07be310ff78ef935e8a82272f3625271d5094433606f2d4eff89",
        "note": "Official crates.io blake3-servil-core 0.18.0: Z3-proved general-purpose 64-bit counter-tweak + zero-input range0 + fused trunc16 Merkle path climbs (AVX-512 x32/x16, AVX2 p9/p8, SME2 sep-hybrids h18/h19 & packed_tweak64_h19, NEON p11) + Zen 5 scalar <=32 B compress_in_place (585/585 Z3 packed proofs, 20/20 CI, Apple M6 all-cells no regression, dual-family high-reasoning audit 0 defects).",
    },
    {
        "name": "blake3-servil-core (Z3-proved standard t = 0 Packed<8/24/40> & chain24_addr8 API)",
        "version": "feat/opt4-packed-8-24-40 (9866417c)",
        "repo_url": "https://github.com/devonjonte/BLAKE3",
        "commit": "9866417c98e30b9b3e1a2bee172722242201a8dc",
        "b3_tar": "0f72ae356933dc2be3c7f247c5297a66ea12cf66aff9fcffa45ea7334263f971",
        "note": "General-purpose standard t = 0 BLAKE3 SIMD kernels: Packed<8/24/40> (hash_many & hash_many_trunc16) and fused chain24_addr8 (compress_chains_24_addr8_trunc16) across AVX-512 x32/x16, AVX2 x8, pure 16-lane SME2, and NEON 8+3 p11 (115/115 new symbolic Z3 proofs against BLAKE3's Lean spec) plus zero-new-asm Cortex-M55 Helium MVE & Cortex-M33 Thumb-2.",
    },
    {
        "name": "blake3-servil-core (Cortex-M barrel-shifter + chain opt)",
        "version": "PR #620 (opt/thumbv8m-ldr-and-w36)",
        "repo_url": "https://github.com/devonjonte/BLAKE3",
        "commit": "b53f6d86408742574de5a9b20179c43c2caac32e",
        "b3_tar": "7d541f0259be253a6923763e500fe43ad86df4df52c42ceec99600178796dbd4",
        "note": "Z3-proved & QEMU Cortex-M33/M55 verified Thumb-2: compress16a (874 insns), compress8_w36a (732 insns), unpack16 (129 insns), chain32_trunc16 (684 insns/step, 0 ror.w), chain36_trunc20 (702 insns/step).",
    },
    {
        "name": "XKCP (Keccak for FAEST-EM-128s)",
        "version": "pinned by faest-arch-opt",
        "repo_url": "https://github.com/XKCP/XKCP",
        "commit": "eb5244d6b95fb1c434b211bac293093e18aa8fd1",
        "b3_tar": "430c85df9b5eb1527193a467d6ff5724e36b771e481c699fdb5a672b016689e5",
        "note": "AVX2 4x Keccak on x86-64, opt64 on ARM64.",
    },
    {
        "name": "bench-hashes clocks crate",
        "version": "next (523e5c96)",
        "repo_url": "https://github.com/servil-software-factory/bench-hashes",
        "commit": "523e5c96126cf9cc2767e50095bf9e2abbf27abf",
        "b3_tar": "42d059ccfc582d5372f642e692cb0d322135703d1012dc3f03f373015f9ceeca",
        "note": "Shared wall-clock, PMU cycle/instruction/cache-miss, and quiet-load gating library.",
    },
    {
        "name": "mupq/pqm4 Cortex-M4 hardware benchmarks",
        "version": "master benchmarks.csv (fetched 2026-12-04)",
        "repo_url": "https://github.com/mupq/pqm4",
        "commit": "benchmarks.csv",
        "b3_tar": "f8be8dbe43e42b1d6e9e53647db61ac1f69b8645a366ca78ed014f71359186c6",
        "note": "Direct STM32F407VG Cortex-M4F cycle, stack, and Flash measurements (BLAKE3 of benchmarks.csv).",
    },
    {
        "name": "valargroup/bonsai Ledger BLAKE2s streaming signer (PR #40)",
        "version": "zpq-blake2-160 0.4.0 (unreleased main, Thumb-2 BLAKE2s + BLAKE2s parents)",
        "repo_url": "https://github.com/valargroup/bonsai",
        "commit": "55798ebb147b4293c4d7708e15b458645a407941",
        "b3_tar": "bcd833a420127b3be6b21a0c178b431898b4bef707934918aea84c5960a333ea",
        "note": "Physical Ledger Nano S Plus (Dec 6, 2026: 9.56 s median setup / 8.38 s median / 9.46 s p90 sign, down from 11.10 s / 11.85 s under historical SHA-2 PR #16).",
    },
    {
        "name": "valargroup/bonsai historical SHA-2 Keystone 3 Cortex-M4 (PR #15)",
        "version": "0.1.0 (historical SHA-2 baseline, adam/keystone-sha512-asm)",
        "repo_url": "https://github.com/valargroup/bonsai",
        "commit": "db950b52933c726dc52ad6c4ae324eba922e8c7d",
        "b3_tar": "94b4d0075f7757a353bd46c43ce3d9aead3b65dbb76b1b3ab55fc3ba9facc52a",
        "note": "ValarGroup's published Keystone 3 Cortex-M4 (@ 204 MHz, QSPI flash) hardware ground truth (3.24 s setup / 3.49 s sign / 19.8 ms verify) precedes the BLAKE2 switch; shown in Section 6 until ValarGroup publishes Keystone 3 BLAKE2 hardware data.",
    },
]

# Cortex-M embedded comparison dataset:
# - m4_kind: "hw" = real STM32F407VG hardware cycles/stack/code from mupq/pqm4 benchmarks.csv;
#            "model" = calibrated cycle model from exact compression counts + Thumb-2 asm kernels
#            (cross-compiled thumbv7em-none-eabihf / thumbv8m.main-none-eabihf ELF Flash & stack).
# - m55: Cortex-M55 Helium MVE (400 MHz, dual-beat 64-bit MVE) calibrated model.
CORTEX_M_DATA = {
    "clocks_mhz": {"m4": 168, "m55": 400},
    "schemes": {
        "blincs_128": {
            "m4_kind": "model",
            "m4_label": "model (Thumb-2 standard BLAKE3)",
            "m55_label": "model (4-lane MVE)",
            "m4_cyc": {"keygen": 3845340427, "sign": 212278726, "verify": 439276},
            "m55_cyc": {"keygen": 3301375350, "sign": 182249600, "verify": 378000},
            "flash_bytes": 38794,
            "flash_src": "thumbv8m.main M33 full verify-slice ELF (0 B tables, 0 B data, 4 B bss; incl. BLAKE3 asm & self-test)",
            "verify_stack": 4400,
            "note": "BLINCS (SLINCS-128[BLAKE3], rev 2026-12-10-r2: 6,656 B sig, 48 B VK = pk_seed || root, 64 B seed, q ≤ 2³⁰ @ U = 2⁵⁰, d = 3 [8,8,14], zero-grinding WOTS-MT w = 5 L = 64 S = 89, FORS 16×2¹¹, 4-ary QuadFold, 32 B folded Dual PRF; exact zero-variance 5,079,039 KeyGen / 240,832 cached Sign (280,384 w/ 4 KiB MCU Flash cache) / 560 Verify compressions). Linked bare-metal thumbv8m.main-none-eabihf M33 ELF (opt-level=s, LTO, 0 B ROM tables, 0 B data, 4 B bss): 38,794 B Flash.",
        },
        "bonsai_regular": {
            "m4_kind": "hw",
            "m4_label": "Keystone 3 M4 hw (SHA-2 PR #15)",
            "m55_label": "model (MVE SHA-256 + scalar SHA-512)",
            "m4_cyc": {"keygen": 660960000, "sign": 711960000, "verify": 4039200},
            "m55_cyc": {"keygen": 289864000, "sign": 300480650, "verify": 1451250},
            "flash_bytes": 18450,
            "flash_src": "thumbv7em ELF",
            "verify_stack": 3652,
            "note": "M4 cycles directly measured by ValarGroup on their historical SHA-2 build (Dec 4, 2026, PR #15 db950b52 w/ lib25519 M4 SHA-512 asm) on physical Keystone 3 (Cortex-M4 @ 204 MHz, QSPI flash + 32 KiB cache): 3.24 s setup (661.0M cyc), 3.49 s sign (712.0M cyc), 19.8 ms verify (4.04M cyc); measured 46 µs = 9,384 cyc per SHA-512 block (~2,822 cyc/SHA-256 block). ValarGroup's Dec 6 BLAKE2s streaming signer (55798ebb) improved physical Ledger Nano S Plus to 9.56 s setup / 8.38 s median (9.46 s p90) sign (from 11.10 s / 11.85 s under SHA-2); Keystone 3 BLAKE2 hardware data is not yet published.",
        },
        "bonsai_custody": {
            "m4_kind": "model",
            "m4_label": "model (Keystone 3 SHA-2 PR #15 rates)",
            "m55_label": "model (MVE SHA-256 + scalar SHA-512)",
            "m4_cyc": {"keygen": 84562000000, "sign": 1044800000, "verify": 4039200},
            "m55_cyc": {"keygen": 37093372400, "sign": 434317450, "verify": 1451250},
            "flash_bytes": 18450,
            "flash_src": "thumbv7em ELF",
            "verify_stack": 3652,
            "note": "Full 65,536-leaf top tree (27.79M SHA-256 + 655k SHA-512 KG; 258k SHA-256 + 33.7k SHA-512 Sign) scaled directly from ValarGroup's measured Keystone 3 M4 per-block rates (2,822 cyc SHA-256, 9,384 cyc SHA-512; matches measured Regular Sign to 0.5%); identical verifier to Bonsai (Regular) at 4.04M cycles.",
        },
        "slh_dsa_sha2_128s": {
            "m4_kind": "hw",
            "m4_label": "pqm4 STM32F407 hw (clean)",
            "m55_label": "model (4-lane MVE SHA-256)",
            "m4_cyc": {"keygen": 1007731522, "sign": 7657558168, "verify": 7471794},
            "m55_cyc": {"keygen": 365120117, "sign": 2774477597, "verify": 3113248},
            "flash_bytes": 5264,
            "flash_src": "pqm4 STM32F407",
            "verify_stack": 1968,
            "note": "M4 cycles, code size (5,264 B), and stack (1,968 B Verify / 3,084 B KG / 2,556 B Sign) are hardware-measured in mupq/pqm4 (clean C sha2.c at 3,453 cyc/blk; Thumb-2 asm SHA-256 cuts M4 cycles ~1.9× to ~3.9M Verify; M55 MVE adds ~1.44× on 4-way SHA-256).",
        },
        "slh_dsa_sha2_128f": {
            "m4_kind": "hw",
            "m4_label": "pqm4 STM32F407 hw (clean)",
            "m55_label": "model (4-lane MVE SHA-256)",
            "m4_cyc": {"keygen": 15742990, "sign": 368575228, "verify": 21923628},
            "m55_cyc": {"keygen": 5703982, "sign": 133541749, "verify": 9134845},
            "flash_bytes": 4956,
            "flash_src": "pqm4 STM32F407",
            "verify_stack": 2664,
            "note": "M4 cycles, code size (4,956 B), and stack (2,664 B Verify / 2,856 B KG / 2,468 B Sign) are hardware-measured in mupq/pqm4 (clean C sha2.c at 3,453 cyc/blk).",
        },
        "fndsa512": {
            "m4_kind": "hw",
            "m4_label": "pqm4 STM32F407 hw (m4f)",
            "m55_label": "model (M55 FP64 + MVE NTT)",
            "m4_cyc": {"keygen": 67693338, "sign": 22469685, "verify": 396949},
            "m55_cyc": {"keygen": 18000000, "sign": 6500000, "verify": 240000},
            "flash_bytes": 103789,
            "flash_src": "pqm4 STM32F407",
            "verify_stack": 2976,
            "note": "M4 cycles, code size (103,789 B), and stack (2,976 B Verify / 41,952 B Sign) are hardware-measured in mupq/pqm4 (fndsa_provisional-512 m4f, software FP64 on M4F; M55 adds native FPv5-D16 double-precision FPU).",
        },
        "mldsa44": {
            "m4_kind": "hw",
            "m4_label": "pqm4 STM32F407 hw (m4f)",
            "m55_label": "model (MVE NTT + Keccak)",
            "m4_cyc": {"keygen": 1426025, "sign": 3943121, "verify": 1421623},
            "m55_cyc": {"keygen": 750000, "sign": 2100000, "verify": 750000},
            "flash_bytes": 19592,
            "flash_src": "pqm4 STM32F407",
            "verify_stack": 8912,
            "note": "M4 cycles, code size (19,592 B), and stack (8,912 B Verify / 44,816 B Sign) are hardware-measured in mupq/pqm4 (ml-dsa-44 m4f; m4fstack shrinks Verify stack to 2,712 B at 3.24M cycles). M55 Helium NTT speedup (~1.9×) per Becker et al. TCHES 2022.",
        },
        "faest_em_128s_libfaest": {
            "m4_kind": "model",
            "m4_label": "model (ref + pqm4 aimer128s)",
            "m55_label": "model (MVE AES/GF128/Keccak)",
            "m4_cyc": {"keygen": 20000, "sign": 230000000, "verify": 205000000},
            "m55_cyc": {"keygen": 12000, "sign": 135000000, "verify": 120000000},
            "flash_bytes": None,
            "flash_src": "est.",
            "verify_stack": None,
            "note": "Estimated from FAEST v2.0 scalar reference (144.2M Sign / 127.4M Verify on 64-bit x86-64 without AES-NI) cross-checked against pqm4 hardware-measured sister VOLE-in-the-head scheme aimer128s (277.4M Sign / 225.1M Verify, 34.6 KiB Verify stack).",
        },
    },
}


def parse_host_stdout(host_key: str, path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    meta = {
        "host": host_key,
        **HOST_META.get(host_key, {"short": host_key, "arch": "", "kind": "Host"}),
        "cpu": "",
        "governor": "",
        "wall_clock": "",
        "counter_overhead": "",
    }
    # cells[(contender, workload, point)] -> list of sample dicts
    cells = {}
    cur_round = -1
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("=== BEGIN_RUN "):
            for tok in line.split():
                if tok.startswith("round="):
                    cur_round = int(tok.split("=", 1)[1])
            continue
        if line.startswith("#meta\t"):
            parts = line.split("\t", 2)
            if len(parts) == 3:
                k, v = parts[1], parts[2]
                if k in ("cpu", "governor", "wall_clock", "counter_overhead") and not meta[k]:
                    meta[k] = v
            continue
        if not line or line.startswith("===") or line.startswith("contender\t") or line.startswith("SELF-TEST"):
            continue
        parts = line.split("\t")
        if len(parts) != 11:
            continue
        contender, workload, point = parts[0], parts[1], parts[2]
        if contender not in CONTENDER_INFO:
            continue
        try:
            nbytes = int(parts[3])
            calls = int(parts[4])
            wall_ns = int(parts[5])
            cycles = int(parts[6])
            insns = int(parts[7])
            cm = int(parts[8])
            mhz = int(parts[9])
            e_pct = int(parts[10])
        except ValueError:
            continue
        if calls <= 0:
            continue
        key = (contender, workload, point)
        cells.setdefault(key, []).append(
            {
                "round": cur_round,
                "bytes": nbytes,
                "calls": calls,
                "ns": wall_ns / calls,
                "cyc": cycles / calls if cycles > 0 else 0.0,
                "ins": insns / calls if insns > 0 else 0.0,
                "cm": cm / calls if cm > 0 else 0.0,
                "mhz": mhz,
                "e_pct": e_pct,
            }
        )

    summary = {}
    for (contender, workload, point), samples in cells.items():
        ns_vals = sorted(s["ns"] for s in samples)
        cyc_vals = [s["cyc"] for s in samples if s["cyc"] > 0]
        ins_vals = [s["ins"] for s in samples if s["ins"] > 0]
        cm_vals = [s["cm"] for s in samples if s["cm"] > 0]
        mhz_vals = [s["mhz"] for s in samples if s["mhz"] > 0]
        med_ns = statistics.median(ns_vals)
        q1_ns = ns_vals[len(ns_vals) // 4]
        q3_ns = ns_vals[(3 * len(ns_vals)) // 4]
        med_cyc = statistics.median(cyc_vals) if cyc_vals else 0.0
        med_ins = statistics.median(ins_vals) if ins_vals else 0.0
        med_cm = statistics.median(cm_vals) if cm_vals else 0.0
        med_mhz = statistics.median(mhz_vals) if mhz_vals else 0.0
        ipc = (med_ins / med_cyc) if med_cyc > 0 else 0.0
        nbytes = samples[0]["bytes"]
        summary.setdefault(workload, {}).setdefault(point, {})[contender] = {
            "bytes": nbytes,
            "n_batches": len(samples),
            "total_calls": sum(s["calls"] for s in samples),
            "median_ns": round(med_ns, 2),
            "q1_ns": round(q1_ns, 2),
            "q3_ns": round(q3_ns, 2),
            "min_ns": round(ns_vals[0], 2),
            "max_ns": round(ns_vals[-1], 2),
            "cycles": round(med_cyc, 1),
            "insns": round(med_ins, 1),
            "cache_misses": round(med_cm, 1),
            "ipc": round(ipc, 2),
            "mhz": round(med_mhz),
            "samples": [
                {"r": s["round"], "ns": round(s["ns"], 2), "cyc": round(s["cyc"], 1)}
                for s in samples
            ],
        }
    return {"meta": meta, "data": summary}


HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Post-Quantum Signatures: BLINCS vs Bonsai, leanSPHINCS, SLH-DSA, FN-DSA-512, ML-DSA-44, FAEST, UOV &amp; pre-quantum baselines — Benchmark Map</title>
<style>
:root {
  --bg: #fdfdfc;
  --card: #ffffff;
  --ink: #111827;
  --ink2: #374151;
  --muted: #6b7280;
  --line: #e5e7eb;
  --accent: #4c1d95;
  --accent-bright: #6d28d9;
  --accent-bg: #f5f3ff;
  --accent-border: #c4b5fd;
}
* { box-sizing: border-box; }
body {
  font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  color: var(--ink);
  background: var(--bg);
  margin: 0;
  padding: 24px 28px 64px;
  max-width: 1240px;
}
h1 { font-size: 21px; margin: 0 0 6px; letter-spacing: -0.01em; }
h2 { font-size: 16px; margin: 30px 0 8px; color: var(--ink); }
h3 { font-size: 13px; margin: 0 0 8px; color: var(--ink2); font-weight: 600; }
.sub { color: var(--muted); margin: 0 0 12px; max-width: 960px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; }
.run { color: var(--ink2); font-size: 13px; margin: 0 0 14px; }
.run summary { cursor: pointer; width: fit-content; color: var(--muted); font-size: 12px; }
.run dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 16px; margin: 8px 0 10px 12px; max-width: 980px; font-size: 12px; }
.run dt { color: #4b5563; font-weight: 500; }
.run dd { margin: 0; overflow-wrap: anywhere; }

/* Sticky control bar matching bench-hashes */
.bar {
  position: sticky; top: 0; z-index: 20;
  background: rgba(253, 253, 252, 0.96);
  backdrop-filter: blur(6px);
  border-bottom: 1px solid var(--line);
  padding: 6px 0 8px;
  margin: 0 0 14px;
  display: flex; flex-wrap: wrap; gap: 5px 12px; align-items: center;
}
.bar-group { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }
.bar-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-right: 2px; }
.pill {
  font: 12px inherit; border: 1px solid #d1d5db; background: #fff; color: var(--ink2);
  border-radius: 14px; padding: 3px 10px; cursor: pointer; transition: all .12s;
  display: inline-flex; align-items: center; gap: 5px;
}
.pill:hover { border-color: var(--accent-border); background: var(--accent-bg); }
.pill.active { border-color: var(--accent-border); background: var(--accent-bg); color: var(--accent); font-weight: 600; }
.pill.partial { border-color: var(--accent-border); background: #faf8ff; color: var(--accent); font-weight: 500; border-style: dashed; }
.pill.off { opacity: 0.42; color: var(--muted); background: #f9fafb; }
.pill.off:hover { opacity: 0.78; }
.pill .cnt { font-size: 10px; font-weight: 600; opacity: 0.78; }
.bar-row-ctrl { display: flex; flex-wrap: wrap; gap: 6px 12px; align-items: center; width: 100%; }
.bar-algos { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; width: 100%; padding-top: 2px; }
.pill-algo { font-size: 11.5px; padding: 3px 9px; gap: 5px; }
.pill-preset { font-size: 11px; padding: 3px 9px; color: var(--muted); }
.sw { display: inline-block; width: 11px; height: 11px; flex-shrink: 0; vertical-align: -1px; }
.symbol-legend {
  display: flex; flex-wrap: wrap; gap: 8px 18px; align-items: center;
  padding: 9px 13px; margin: 0 0 14px;
  background: var(--card); border: 1px solid var(--line); border-radius: 8px;
  font-size: 12.5px; color: var(--ink2);
}
.symbol-legend .leg-title {
  font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em;
  color: var(--muted); margin-right: 4px;
}
.symbol-legend .leg-item { display: inline-flex; align-items: center; gap: 6px; }
.symbol-legend .leg-sym { color: var(--muted); font-size: 11.5px; }
.symbol-legend.compact { padding: 7px 11px; margin: 0 0 10px; font-size: 12px; background: #fafaf9; }

/* Cards & layout grids */
.two-col { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 16px; }
@media (max-width: 860px) { .two-col { grid-template-columns: 1fr; } body { padding: 14px; } }
.panel {
  background: var(--card); border: 1px solid var(--line); border-radius: 10px;
  padding: 14px 16px;
}
.panel-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; margin-bottom: 10px; }
.panel-note { font-size: 11px; color: var(--muted); }

/* Horizontal metric bars */
.bar-row { display: grid; grid-template-columns: 150px minmax(0, 1fr) 122px; gap: 8px; align-items: center; margin: 7px 0; }
.bar-name { font-size: 12px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: flex; align-items: center; gap: 6px; }
.bar-track { height: 18px; background: #f3f4f6; border-radius: 4px; overflow: hidden; position: relative; }
.bar-fill { height: 100%; border-radius: 4px 0 0 4px; transition: width .2s ease; }
.bar-fill.solo { border-radius: 4px; }
.bar-fill.split-pk {
  position: absolute; top: 0; border-radius: 0 4px 4px 0;
  border-left: 1.5px solid #fff;
  background-image: repeating-linear-gradient(135deg, rgba(255,255,255,0.45) 0 3px, transparent 3px 6px);
  opacity: 0.72;
}
.wire-legend { display: flex; gap: 14px; font-size: 11px; color: var(--muted); margin: -2px 0 8px; }
.wire-legend span { display: inline-flex; align-items: center; gap: 5px; }
.wire-legend i { display: inline-block; width: 12px; height: 9px; border-radius: 2px; background: #4b5563; }
.wire-legend i.pk { opacity: 0.65; background-image: repeating-linear-gradient(135deg, rgba(255,255,255,0.55) 0 2px, transparent 2px 4px); }
.bar-val { font-size: 12px; text-align: right; color: var(--ink); white-space: nowrap; }
.bar-sub { font-size: 11px; color: var(--muted); margin-top: -2px; margin-bottom: 8px; padding-left: 158px; }

/* Contender profile strip (clickable on/off toggles) */
.profiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(218px, 1fr)); gap: 9px; margin-bottom: 18px; }
.badge {
  display: inline-block; font-size: 10px; font-weight: 600; padding: 1px 6px;
  border-radius: 9px; white-space: nowrap;
}
.badge-hw { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; }
.badge-model { background: #f5f3ff; color: #5b21b6; border: 1px solid #ddd6fe; }
.fastest-cell { background: #f5f3ff; font-weight: 700; }
.prof {
  background: var(--card); border: 1px solid var(--line); border-top: 3px solid var(--c);
  border-radius: 8px; padding: 10px 12px; cursor: pointer; user-select: none;
  transition: opacity .15s, border-color .15s, box-shadow .15s, filter .15s;
}
.prof:hover { border-color: var(--c); box-shadow: 0 3px 12px rgba(17,24,39,.08); }
.prof:focus-visible { outline: 2px solid var(--c); outline-offset: 2px; }
.prof.off { opacity: 0.36; filter: grayscale(0.6); }
.prof.off:hover { opacity: 0.6; }
.prof-title { font-weight: 700; font-size: 14px; display: flex; justify-content: space-between; align-items: baseline; gap: 6px; }
.prof-state { font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; padding: 1px 6px; border-radius: 9px; background: #f3f4f6; color: var(--ink2); flex-shrink: 0; }
.prof.off .prof-state { text-decoration: line-through; color: var(--muted); }
.prof-param { font-size: 11px; color: var(--muted); font-weight: 500; margin-top: 2px; }
.prof-meta { font-size: 12px; color: var(--ink2); margin-top: 4px; }
.prof-sizes {
  display: flex; flex-wrap: wrap; gap: 8px 12px; margin-top: 7px; padding-top: 7px;
  border-top: 1px solid #f3f4f6; font-size: 12px;
}
.prof-sizes b { color: var(--ink); }

/* Detail cards grid */
.cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 10px; }
.mcard {
  background: var(--card); border: 1px solid var(--line); border-radius: 8px;
  padding: 10px 12px; cursor: zoom-in; transition: border-color .12s, box-shadow .12s;
}
.mcard:hover { border-color: var(--accent-border); box-shadow: 0 3px 12px rgba(76,29,149,.07); }
.mcard.open { border-color: var(--accent-bright); background: var(--accent-bg); }
.mcard-title { font-size: 12px; font-weight: 600; color: var(--ink2); margin-bottom: 6px; display: flex; justify-content: space-between; }
.mcard-row { display: flex; justify-content: space-between; align-items: baseline; font-size: 12px; margin: 3px 0; }
.mcard-row .left { display: flex; align-items: center; gap: 5px; }

/* Expanded detail drawer */
#drawer {
  display: none; margin-top: 12px; background: var(--card);
  border: 1px solid var(--accent-border); border-radius: 10px;
  box-shadow: 0 8px 28px rgba(0,0,0,.09); padding: 14px 16px;
}
#drawer.show { display: block; }
.drawer-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
.drawer-close {
  font: 12px inherit; border: 1px solid var(--line); background: #f3f4f6;
  color: var(--ink2); border-radius: 12px; padding: 3px 10px; cursor: pointer;
}
table.tbl { width: 100%; border-collapse: collapse; font-size: 12px; }
table.tbl th, table.tbl td { padding: 6px 8px; border-bottom: 1px solid var(--line); text-align: right; }
table.tbl th:first-child, table.tbl td:first-child { text-align: left; }
table.tbl th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.03em; }
table.tbl tr.clickable { cursor: pointer; }
table.tbl tr.clickable:hover { background: var(--accent-bg); }
table.tbl tr.active-host { background: var(--accent-bg); font-weight: 600; }

/* Floating tooltip matching bench-hashes */
#tip {
  position: fixed; pointer-events: none; background: #111827; color: #fff;
  font-size: 12px; padding: 7px 9px; border-radius: 6px; display: none; z-index: 40;
  max-width: min(34em, calc(100vw - 12px)); line-height: 1.45;
  box-shadow: 0 6px 20px rgba(0,0,0,.22);
}
#tip .row { display: flex; align-items: center; gap: 6px; }
svg text { user-select: none; }
footer.appendix {
  margin-top: 36px; padding-top: 14px; border-top: 1px solid var(--line);
  font-size: 12px; color: var(--muted);
}
footer.appendix summary { cursor: pointer; font-weight: 600; color: var(--ink2); width: fit-content; }
footer.appendix table { margin-top: 10px; font-size: 11px; }
footer.appendix code { font-size: 10.5px; word-break: break-all; }
.hw-note-box {
  margin-top: 10px; padding: 10px 12px; border: 1px solid var(--line);
  border-radius: 8px; background: #fafaf9; font-size: 12px; color: var(--ink2);
}
@media print {
  .bar, #cm-pills, #matrix-wl-pills, .drawer-close { display: none !important; }
  body { max-width: none; padding: 10px 14px; font-size: 11px; }
  .panel, .prof, .mcard { break-inside: avoid; }
  footer.appendix details { display: block; }
  footer.appendix { break-before: page; }
  footer.appendix table { font-size: 9px; }
  footer.appendix code { font-size: 8px; }
}
</style>
</head>
<body>
<h1>Post-quantum signatures: BLINCS, Bonsai, leanSPHINCS, SLH-DSA, FN-DSA-512, ML-DSA-44, FAEST-EM-128s &amp; UOV, with pre-quantum Ed25519, ECDSA and RSA for scale</h1>
<p class="sub">
  Single-core, bare-metal comparison of post-quantum signature schemes across 7 CPUs (Apple M6/M4, Zen 5, Ice Lake, Zen 3, AmpereOne) plus <b>ARM Cortex-M (M4/M33 &amp; M55 Helium MVE)</b> —
  weighting <b>signature &amp; verifying-key wire size</b> alongside verification latency, signing latency, key generation, and large-message scaling.
  Toggle groups (<b>pq-hash</b>, <b>pq-other</b>, <b>prequantum</b>) or individual algorithms in the bar below; overshadowed implementations of the same algorithm (<code>ML-DSA-44 (mldsa-native)</code> and <code>FAEST-EM-128s (faest-arch-opt)</code>) and <code>ECDSA P-256</code> start off by default to keep the charts uncluttered.
</p>

<details class="run">
  <summary>About this run — methodology &amp; printable PDF report</summary>
  <dl id="prov-dl"></dl>
</details>

<div class="bar">
  <div class="bar-row-ctrl">
    <div class="bar-group" id="host-pills"><span class="bar-label">Machine</span></div>
    <div class="bar-group" id="wire-pills">
      <span class="bar-label">Wire Size</span>
      <button class="pill active" data-wire="sig">Signature only</button>
      <button class="pill" data-wire="total">Verifying key + Signature</button>
    </div>
  </div>
  <div class="bar-row-ctrl">
    <div class="bar-group" id="group-pills"><span class="bar-label">Groups</span></div>
    <div class="bar-group" id="preset-pills">
      <button class="pill pill-preset" data-preset="default" title="Default curated subset (best implementation per algorithm, ECDSA P-256 off)">Default</button>
      <button class="pill pill-preset" data-preset="all" title="Show every algorithm">All</button>
      <button class="pill pill-preset" data-preset="pq" title="Show only post-quantum schemes (pq-hash + pq-other)">PQ only</button>
    </div>
  </div>
  <div class="bar-algos" id="algo-pills"></div>
</div>

<div class="symbol-legend" id="families" role="region" aria-label="Geometric symbol legend"></div>
<div class="profiles" id="profiles"></div>

<h2>1. Wire footprint &amp; core 64 B latency</h2>
<div class="two-col">
  <div class="panel">
    <div class="panel-head">
      <h3 id="wire-panel-title">Fixed Wire Footprint (bytes — lower is better)</h3>
      <span class="panel-note">Exact protocol constants</span>
    </div>
    <div id="wire-bars"></div>
  </div>
  <div class="panel">
    <div class="panel-head">
      <h3 id="speed-panel-title">Core Latency — 64 B message (1 core, median)</h3>
      <span class="panel-note" id="host-badge"></span>
    </div>
    <div id="speed-bars"></div>
  </div>
</div>

<h2>2. Size × Speed trade-off explorer (Pareto frontier)</h2>
<p class="sub" style="margin-bottom:8px">
  Bottom-left is smaller and faster. Toggle <b>Signature only</b> vs <b>Verifying key + Signature</b> in the sticky bar to see how ML-DSA-44's 1,312 B public key shifts the total wire comparison. Hover any point for cycles, IPC, and assumptions.
  &nbsp;<a href="./pareto-3way.html" style="font-weight:600;color:#4f46e5;text-decoration:underline">Open interactive 3-way Pareto frontier (Sign × Verify × Sig Size) →</a>
</p>
<div class="symbol-legend compact" id="pareto-legend" aria-hidden="true"></div>
<div class="two-col">
  <div class="panel">
    <div class="panel-head">
      <h3>Wire size vs. Verify time (64 B, both axes logarithmic)</h3>
      <span class="panel-note">Lower &amp; left = better</span>
    </div>
    <div id="pareto-verify"></div>
  </div>
  <div class="panel">
    <div class="panel-head">
      <h3>Wire size vs. Sign time (64 B, both axes logarithmic)</h3>
      <span class="panel-note">Lower &amp; left = better</span>
    </div>
    <div id="pareto-sign"></div>
  </div>
</div>

<h2>3. Message-size scaling (64 B → 16 MiB)</h2>
<p class="sub" style="margin-bottom:10px">
  How verify and sign latency scale from small 64 B hashes/headers up to 16 MiB release artifacts across BLAKE3, SHA-256, SHAKE256, and AES-based post-quantum signatures. Hover any column to read exact latency and throughput.
</p>
<div class="two-col">
  <div class="panel">
    <div class="panel-head">
      <h3>Verify latency by message size (log-log)</h3>
      <span class="panel-note">16 distinct keys &amp; valid signatures</span>
    </div>
    <div id="scale-verify"></div>
  </div>
  <div class="panel">
    <div class="panel-head">
      <h3>Sign latency by message size (log-log)</h3>
      <span class="panel-note">16 distinct keys, fresh randomness</span>
    </div>
    <div id="scale-sign"></div>
  </div>
</div>

<h2>4. Explorable workload cards — click any card for raw layout samples &amp; hardware counters</h2>
<div class="cards" id="detail-cards"></div>
<div id="drawer"></div>

<h2>5. All bare-metal machines side by side</h2>
<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px">
  <span class="sub" style="margin:0">Click any machine row to switch all charts above to that CPU. Shaded cell marks fastest active scheme on that CPU.</span>
  <div class="bar-group" id="matrix-wl-pills"></div>
</div>
<div class="panel" style="overflow-x:auto">
  <table class="tbl" id="host-table"></table>
</div>

<h2>6. ARM Cortex-M embedded comparison (M4F / M33 scalar vs M55 Helium MVE)</h2>
<p class="sub" style="margin-bottom:10px">
  Comparing hardware-measured <b>STM32F407VG Cortex-M4F</b> cycles/code/stack from <a href="https://github.com/mupq/pqm4" target="_blank" rel="noopener">mupq/pqm4</a>
  alongside exact-compression-calibrated Thumb-2 / Helium MVE models and real cross-compiled <code>thumbv7em-none-eabihf</code> verifier Flash &amp; call-graph peak stack footprints.
  Each row explicitly labels <span class="badge badge-hw">pqm4 hw</span> vs <span class="badge badge-model">calibrated model</span>.
</p>
<div class="bar-group" id="cm-pills" style="margin-bottom:12px">
  <span class="bar-label">Target MCU</span>
  <button class="pill active" data-cm="m4">Cortex-M4F / M33 (168 MHz, scalar Thumb-2)</button>
  <button class="pill" data-cm="m55">Cortex-M55 (400 MHz, 4-lane Helium MVE)</button>
</div>
<div class="two-col" style="margin-bottom:14px">
  <div class="panel">
    <div class="panel-head">
      <h3 id="cm-ver-title">Cortex-M Verify (64 B) — lower is better</h3>
      <span class="panel-note" id="cm-clock-note">168 MHz</span>
    </div>
    <div id="cm-ver-bars"></div>
  </div>
  <div class="panel">
    <div class="panel-head">
      <h3 id="cm-sign-title">Cortex-M Sign (64 B) — lower is better</h3>
      <span class="panel-note">log-scaled bar width</span>
    </div>
    <div id="cm-sign-bars"></div>
  </div>
</div>
<div class="panel" style="overflow-x:auto">
  <table class="tbl" id="cm-table"></table>
</div>
<div class="hw-note-box">
  <b>Measured physical hardware wallets &amp; Cortex-M4 devices (ValarGroup, Dec 4–6, 2026):</b>
  <b>Ledger Nano S Plus (BLAKE2s parents, Dec 6 <code>55798ebb</code>):</b> <b>9.56 s</b> median setup, <b>8.38 s</b> median / <b>9.46 s</b> p90 signing (down from historical SHA-2 PR #16: 11.10 s / 11.85 s / 13.08 s; Ledger Flex SHA-2: 11.38 s / 12.12 s / 13.36 s).
  <b>Keystone 3 (historical SHA-2 PR #15 <code>db950b52</code> w/ <code>lib25519</code> SHA-512 asm, Cortex-M4 @ 204 MHz, QSPI flash):</b> <b>3.24 s</b> key setup, <b>3.49 s</b> signing, <b>19.8 ms</b> verify (used in the Cortex-M4 table above pending ValarGroup Keystone 3 BLAKE2 hardware measurements).
</div>
<details class="run" style="margin-top:10px">
  <summary>Cortex-M calibration, cross-compilation &amp; Helium MVE methodology</summary>
  <dl>
    <dt>Hardware ground truth</dt>
    <dd><code>ML-DSA-44</code> (m4f), <code>FN-DSA-512</code> (<code>fndsa_provisional-512</code> m4f), <code>SLH-DSA-128s</code> (clean), and <code>SLH-DSA-128f</code> (clean) use direct STM32F407VG cycle, stack, and Flash measurements from <code>mupq/pqm4</code> (<code>benchmarks.csv</code>). <code>Bonsai (Regular)</code> uses ValarGroup's direct physical <b>Keystone 3</b> Cortex-M4 (@ 204 MHz, QSPI flash + 32 KiB cache, PR #15 w/ <code>lib25519</code> SHA-512 asm) measurements: 661.0M KG / 712.0M Sign / 4.04M Verify cycles (3.24 s / 3.49 s / 19.8 ms at 204 MHz; Custody scales directly from those measured per-block rates). <code>FAEST-EM-128s</code> is cross-checked against <code>pqm4</code>'s sister VOLE-in-the-head scheme <code>aimer128s</code> (277.4M Sign / 225.1M Verify cycles).</dd>
    <dt>Cross-compiled Flash &amp; stack</dt>
    <dd>Bare-metal <code>thumbv8m.main-none-eabihf</code> linked ELFs (<code>opt-level="s"</code>, LTO, zero heap, zero ROM tables, <code>0 B</code> data, <code>4 B</code> bss, using Z3-proved <code>blake3-servil-core</code> exclusively): <b>BLINCS (rev 2026-12-10-r2)</b> <code>blincs-verify::verify</code> full linked M33 ELF is <b>37.9 KiB</b> (<code>38,794 B</code>, incl. BLAKE3 asm &amp; self-test, <code>0 B</code> ROM lookup tables).</dd>
    <dt>Primitive cycle calibration</dt>
    <dd><b>BLAKE3</b>: Z3-proved &amp; QEMU Cortex-M33/M55 verified <code>blake3-servil-core</code> Thumb-2 kernels (pure integer — leaves <code>CONTROL.FPCA = 0</code> untouched on RTOSes) using deferred-rotation barrel-shifter fusion (-220 <code>ror.w</code>) and <code>r12</code> column↔diagonal handoff (-26 <code>ldr/str</code>): ~757.1 cyc/block on M33/M4F and ~650 cyc/block on 4-lane Helium M55 (<code>c/blake3_mve_thumbv8m.S</code>). <b>SHA-256 / SHA-512</b>: hardware measures ~2,822 cyc/SHA-256 and 9,384 cyc/SHA-512 (46 µs @ 204 MHz with <code>lib25519</code> asm); zero-wait-state M55 models 4-lane MVE SHA-256 (~1,250 cyc/block) + scalar SHA-512 (~3,600 cyc/block — Helium MVE has no 64-bit integer SIMD).</dd>
    <dt>Key takeaways</dt>
    <dd>On Cortex-M4F / M33 (@ 168 MHz), <b>BLINCS (rev 2026-12-10-r2)</b> verifies in exactly <b>560 single-block standard BLAKE3 compressions</b> (<b>439k cyc = 2.61 ms</b> — <b>3.24× (faster)</b> than <code>pqm4</code> ML-DSA-44 and <b>17× (faster)</b> than <code>pqm4</code> SLH-DSA-128s, zero variance), signs in <b>1.26 s</b> (<b>0.46 s</b> on M55 Helium MVE @ 400 MHz, <code>4 KiB</code> Flash cache, zero grinding), with <b>6,656 B</b> signatures, <b>48 B</b> verifying keys, <code>≥128-bit</code> QROM security at <code>U = 2⁵⁰, q ≤ 2³⁰</code>, and zero ROM lookup tables.</dd>
  </dl>
</details>

<footer class="appendix" id="provenance-appendix">
  <details id="appendix-details">
    <summary>Appendix: Reproducibility &amp; Source Provenance (URLs, versions, Git commits, BLAKE3 source hashes &amp; printable PDF)</summary>
    <div id="appendix-body"></div>
  </details>
</footer>

<div id="tip"></div>

<script>
const REPORT = @REPORT_JSON@;
const ORDER = [
  "blincs_128", "bonsai_regular", "bonsai_custody", "leansphincs",
  "slh_dsa_sha2_128s", "slh_dsa_sha2_128f", "fndsa512",
  "mldsa44_vg", "mldsa44", "faest_em_128s_libfaest", "faest_em_128s", "uov_is", "uov_ip",
  "ed25519_vg", "ecdsa_secp256k1", "rsa2048_vg", "ecdsa_p256_vg"
].filter(k => REPORT.contenders[k]);
const GROUP_ORDER = ["pq-hash", "pq-other", "prequantum"];
const MSG_POINTS = ["64 B", "1 KiB", "64 KiB", "1 MiB", "16 MiB"];
const MSG_BYTES = { "64 B": 64, "1 KiB": 1024, "64 KiB": 65536, "1 MiB": 1048576, "16 MiB": 16777216 };

function defaultEnabled() {
  return Object.fromEntries(ORDER.map(k => [k, REPORT.contenders[k].default_on !== false]));
}

let state = {
  host: REPORT.host_order[0],
  wire: "sig", // "sig" (signature only, default) or "total" (pk + sig stacked)
  enabled: defaultEnabled(),
  openCard: null,
  matrixWl: "verify|64 B",
  cmTarget: "m4",
};

function fmtTime(ns) {
  if (!ns || !isFinite(ns)) return "—";
  if (ns >= 1e9) return (ns / 1e9).toFixed(2) + " s";
  if (ns >= 1e6) return (ns / 1e6).toFixed(2) + " ms";
  if (ns >= 1e3) return (ns / 1e3).toFixed(1) + " µs";
  return Math.round(ns) + " ns";
}
function fmtInt(n) { return Math.round(n).toLocaleString("en-US"); }
// A family's symbol centred on (cx, cy) with "radius" r, in SVG: solid circle (hash-based),
// open diamond (lattice), open square (other post-quantum), open triangle (pre-quantum).
function shape(family, cx, cy, r, color, opts) {
  const o = opts || {};
  const sw = o.strokeWidth || Math.max(1.2, r * 0.36);
  const op = o.opacity ? ` opacity="${o.opacity}"` : "";
  if (family === "lattice") {
    const d = r * 1.18;
    return `<path d="M ${cx} ${cy - d} L ${cx + d} ${cy} L ${cx} ${cy + d} L ${cx - d} ${cy} Z" fill="#fff" stroke="${color}" stroke-width="${sw}"${op}/>`;
  }
  if (family === "other") {
    const h = r * 0.9;
    return `<rect x="${cx - h}" y="${cy - h}" width="${2 * h}" height="${2 * h}" fill="#fff" stroke="${color}" stroke-width="${sw}"${op}/>`;
  }
  if (family === "prequantum") {
    const t = r * 1.15;
    return `<path d="M ${cx} ${cy - t} L ${cx + t} ${cy + t * 0.8} L ${cx - t} ${cy + t * 0.8} Z" fill="#fff" stroke="${color}" stroke-width="${sw}" stroke-linejoin="round"${op}/>`;
  }
  return `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${color}"${o.halo ? ` stroke="#fff" stroke-width="${o.halo}"` : ""}${op}/>`;
}
function sw(info, marginRight) {
  const m = marginRight ? ` style="margin-right:${marginRight}px"` : "";
  return `<svg class="sw" viewBox="0 0 12 12"${m} aria-hidden="true">${shape(info.family, 6, 6, 4.2, info.color, { strokeWidth: 1.8 })}</svg>`;
}
function renderFamilies() {
  const sample = { hash: "#6d28d9", lattice: "#db2777", other: "#ca8a04", prequantum: "#475569" };
  const items = Object.entries(REPORT.families)
    .filter(([f]) => ORDER.some(k => REPORT.contenders[k].family === f))
    .map(([f, d]) =>
      `<span class="leg-item">${sw({ family: f, color: sample[f] })}<b>${d.label}</b> <span class="leg-sym">(${d.symbol})</span></span>`
    ).join("");
  const html = `<span class="leg-title">Symbols</span>${items}`;
  const el = document.getElementById("families");
  if (el) el.innerHTML = html;
  const pl = document.getElementById("pareto-legend");
  if (pl) pl.innerHTML = html;
}
function fmtBytes(b) { return fmtInt(b) + " B"; }
function wireVal(cKey) {
  const info = REPORT.contenders[cKey];
  return state.wire === "sig" ? info.sig_bytes : info.wire_bytes;
}
function wireLabel() {
  return state.wire === "sig" ? "Signature size" : "Verifying key + Signature";
}
function activeContenders() {
  return ORDER.filter(k => state.enabled[k]);
}
function cell(hostKey, workload, point, cKey) {
  const h = REPORT.hosts[hostKey];
  return h && h.data[workload] && h.data[workload][point] && h.data[workload][point][cKey];
}

const tip = document.getElementById("tip");
function showTip(ev, html) {
  tip.innerHTML = html;
  tip.style.display = "block";
  const r = tip.getBoundingClientRect();
  let x = ev.clientX + 14, y = ev.clientY + 14;
  if (x + r.width > window.innerWidth - 8) x = Math.max(8, ev.clientX - r.width - 14);
  if (y + r.height > window.innerHeight - 8) y = Math.max(8, ev.clientY - r.height - 14);
  tip.style.left = x + "px";
  tip.style.top = y + "px";
}
function hideTip() { tip.style.display = "none"; }

function renderProvenance() {
  const h = REPORT.hosts[state.host];
  const dl = document.getElementById("prov-dl");
  const repoBase = "https://github.com/servil-software-factory/bench-sigs";
  const resRel = REPORT.results_dir ? `results/${REPORT.results_dir}` : "results";
  const rows = [
    ["Harness & raw data", `<a href="${repoBase}" target="_blank" rel="noopener">servil-software-factory/bench-sigs</a> · <a href="${repoBase}/tree/main/${resRel}" target="_blank" rel="noopener">raw TSVs, SHA256SUMS &amp; BLAKE3SUMS</a> · <a href="${repoBase}/blob/main/build.rs" target="_blank" rel="noopener">build.rs</a> · <a href="./metrics.json" target="_blank" rel="noopener">canonical metrics.json</a> · <a href="./bench-sigs-report.pdf" target="_blank" rel="noopener">PDF report (with full provenance appendix)</a>`],
    ["Selected host", `${h.meta.short} (${h.meta.cpu || h.meta.host}) · governor: ${h.meta.governor || "unknown"} · ${h.meta.arch}`],
    ["Methodology", "4 alternating fresh-process rounds per host (2 rounds for Bonsai Custody; stack-offset layout variation, --when-quiet load gating via bench-hashes clocks crate, self-verification before timing, every verify starting from the verifying key's bytes, 5 ms idle-gap cells)."],
    ["Clock & counters", `${h.meta.wall_clock || "CLOCK_MONOTONIC_RAW"} · ${h.meta.counter_overhead || ""}`],
    ["Full provenance", `See the <a href="#provenance-appendix" onclick="document.getElementById('appendix-details').open=true">Appendix: Reproducibility &amp; Source Provenance</a> at the bottom of this page for every upstream URL, version, Git commit, and BLAKE3 source archive hash.`],
    ["Generated", REPORT.generated_utc],
  ];
  dl.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");

  // Unobtrusive Appendix table at the bottom of the page (auto-expanded when printing to PDF)
  const byRepoCommit = new Map();
  const provRows = [];
  for (const k of ORDER) {
    const c = REPORT.contenders[k];
    const dedup = `${c.repo_url}|${c.commit}`;
    if (byRepoCommit.has(dedup)) {
      const existing = byRepoCommit.get(dedup);
      if (!existing.name.includes(c.name)) existing.name += ` / ${c.name}`;
      continue;
    }
    const row = {
      name: c.name,
      version: c.version || c.param,
      repo_url: c.repo_url,
      commit: c.commit,
      b3_tar: c.b3_tar || "—",
    };
    byRepoCommit.set(dedup, row);
    provRows.push(row);
  }
  for (const s of (REPORT.support_provenance || [])) {
    provRows.push(s);
  }
  const appEl = document.getElementById("appendix-body");
  if (appEl) {
    appEl.innerHTML = `
      <p style="margin:8px 0">
        Every benchmarked codebase is pinned below by upstream URL, version/branch, Git commit hash, and canonical <b>BLAKE3</b> source hash
        (<code>git archive --format=tar &lt;commit&gt; | b3sum</code>). Raw 7-host measurements and their <code>SHA256SUMS</code> / <code>BLAKE3SUMS</code>
        live in <a href="${repoBase}/tree/main/${resRel}" target="_blank" rel="noopener">servil-software-factory/bench-sigs/${resRel}</a>
        (<a href="./metrics.json" target="_blank" rel="noopener">canonical metrics.json</a> · <a href="./bench-sigs-report.pdf" target="_blank" rel="noopener">printable PDF report</a>).
      </p>
      <p style="margin:6px 0">
        <b>Reproduce:</b> <code>git clone ${repoBase}.git &amp;&amp; cd bench-sigs &amp;&amp; sh tools/fetch_deps.sh &amp;&amp; BENCH_SIGS_DEPS="$PWD/deps" cargo build --release --locked &amp;&amp; ./target/release/bench-sigs --self-test</code>
      </p>
      <div style="overflow-x:auto">
        <table class="tbl">
          <thead><tr>
            <th>Codebase / Artifact</th>
            <th style="text-align:left">Version / Branch</th>
            <th style="text-align:left">Source URL &amp; Git Commit</th>
            <th style="text-align:left">BLAKE3 Source Hash (<code>git archive | b3sum</code>)</th>
          </tr></thead>
          <tbody>
            ${provRows.map(r => {
              const isSha = /^[0-9a-f]{40}$/i.test(r.commit || "");
              const commitHtml = isSha
                ? `<a href="${r.repo_url}/commit/${r.commit}" target="_blank" rel="noopener"><code>${r.commit}</code></a>`
                : `<code>${r.commit}</code>`;
              return `<tr>
              <td><b>${r.name}</b></td>
              <td style="text-align:left">${r.version || ""}</td>
              <td style="text-align:left"><a href="${r.repo_url}" target="_blank" rel="noopener">${r.repo_url.replace("https://", "")}</a><br>${commitHtml}</td>
              <td style="text-align:left"><code>${r.b3_tar}</code></td>
            </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>
    `;
  }
}

function groupMembers(gKey) {
  return ORDER.filter(k => REPORT.contenders[k].group === gKey);
}

function toggleGroup(gKey) {
  const members = groupMembers(gKey);
  const onCount = members.filter(k => state.enabled[k]).length;
  if (onCount > 0) {
    // Turning this group off: only allow if at least one algorithm outside this group stays on.
    const otherOn = ORDER.filter(k => REPORT.contenders[k].group !== gKey && state.enabled[k]).length;
    if (otherOn === 0) return;
    members.forEach(k => { state.enabled[k] = false; });
  } else {
    members.forEach(k => { state.enabled[k] = true; });
  }
  renderAll();
}

function applyPreset(preset) {
  if (preset === "default") {
    state.enabled = defaultEnabled();
  } else if (preset === "all") {
    ORDER.forEach(k => { state.enabled[k] = true; });
  } else if (preset === "pq") {
    ORDER.forEach(k => {
      const c = REPORT.contenders[k];
      state.enabled[k] = c.group !== "prequantum" && c.default_on !== false;
    });
  }
  renderAll();
}

function renderBar() {
  const hp = document.getElementById("host-pills");
  hp.innerHTML = `<span class="bar-label">Machine</span>` + REPORT.host_order.map(hk => {
    const m = REPORT.hosts[hk].meta;
    return `<button class="pill ${state.host === hk ? "active" : ""}" data-host="${hk}">${m.short}</button>`;
  }).join("");
  hp.querySelectorAll("button").forEach(btn => {
    btn.onclick = () => { state.host = btn.dataset.host; renderAll(); };
  });

  document.querySelectorAll("#wire-pills button").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.wire === state.wire);
    btn.onclick = () => { state.wire = btn.dataset.wire; renderAll(); };
  });

  const gp = document.getElementById("group-pills");
  gp.innerHTML = `<span class="bar-label">Groups</span>` + GROUP_ORDER.map(gk => {
    const g = REPORT.groups[gk];
    const members = groupMembers(gk);
    const onCount = members.filter(k => state.enabled[k]).length;
    const cls = onCount === members.length ? "active" : (onCount > 0 ? "partial" : "off");
    return `<button class="pill ${cls}" data-group="${gk}" title="${g.desc} — click to toggle group (${onCount}/${members.length} active)">${g.label} <span class="cnt mono">${onCount}/${members.length}</span></button>`;
  }).join("");
  gp.querySelectorAll("button").forEach(btn => {
    btn.onclick = () => toggleGroup(btn.dataset.group);
  });

  document.querySelectorAll("#preset-pills button").forEach(btn => {
    btn.onclick = () => applyPreset(btn.dataset.preset);
  });

  const ap = document.getElementById("algo-pills");
  ap.innerHTML = `<span class="bar-label">Algorithms</span>` + ORDER.map(ck => {
    const info = REPORT.contenders[ck];
    const on = state.enabled[ck];
    return `<button class="pill pill-algo ${on ? "active" : "off"}" data-algo="${ck}" aria-pressed="${on}" title="${info.name} (${info.group}) — click to ${on ? "hide" : "show"}">${sw(info)}${info.short}</button>`;
  }).join("");
  ap.querySelectorAll("button").forEach(btn => {
    btn.onclick = () => toggleContender(btn.dataset.algo);
  });
}

function toggleContender(ck) {
  if (state.enabled[ck] && activeContenders().length === 1) return;
  state.enabled[ck] = !state.enabled[ck];
  renderAll();
}

function renderProfiles() {
  const el = document.getElementById("profiles");
  el.innerHTML = ORDER.map(ck => {
    const info = REPORT.contenders[ck];
    const on = state.enabled[ck];
    return `<div class="prof ${on ? "" : "off"}" role="button" tabindex="0" aria-pressed="${on}" data-c="${ck}" style="--c:${info.color}" title="Click to ${on ? "hide" : "show"} ${info.short}">
      <div class="prof-title"><span>${sw(info, 6)}${info.name}</span><span class="prof-state">${on ? "on" : "off"}</span></div>
      <div class="prof-param">${info.param}</div>
      <div class="prof-meta">${info.assumption}</div>
      ${info.caveat ? `<div class="prof-meta" style="font-style:italic">${info.caveat}</div>` : ""}
      <div class="prof-sizes mono">
        <span>Sig <b>${fmtBytes(info.sig_bytes)}</b></span>
        <span>PK <b>${fmtBytes(info.pk_bytes)}</b></span>
        <span>PK+Sig <b>${fmtBytes(info.wire_bytes)}</b></span>
        <span>SK/Seed <b>${fmtBytes(info.sk_bytes)}</b></span>
      </div>
    </div>`;
  }).join("");
  el.querySelectorAll(".prof").forEach(card => {
    const ck = card.dataset.c;
    card.onclick = () => toggleContender(ck);
    card.onkeydown = ev => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        toggleContender(ck);
      }
    };
  });
}

function renderHeroBars() {
  const cs = activeContenders();
  // 1. Wire footprint panel
  const maxWire = Math.max(...cs.map(ck => REPORT.contenders[ck].wire_bytes), 1);
  const wTitle = state.wire === "sig"
    ? "Signature Size (bytes — smaller is better)"
    : "Wire Footprint = Signature + Verifying Key (bytes — smaller is better)";
  document.getElementById("wire-panel-title").textContent = wTitle;

  const legendHtml = state.wire === "total"
    ? `<div class="wire-legend"><span><i></i>Signature</span><span><i class="pk"></i>Verifying key (stacked)</span></div>`
    : "";

  const wireHtml = legendHtml + cs.map(ck => {
    const info = REPORT.contenders[ck];
    const sigPct = (info.sig_bytes / maxWire) * 100;
    const pkPct = Math.max((info.pk_bytes / maxWire) * 100, 1.0); // keep 32 B visibly present
    const val = state.wire === "sig" ? info.sig_bytes : info.wire_bytes;
    const extra = state.wire === "sig"
      ? `VK ${fmtBytes(info.pk_bytes)} · VK+Sig ${fmtBytes(info.wire_bytes)} · Base64 ${fmtBytes(Math.ceil(info.sig_bytes / 3) * 4)}`
      : `${fmtBytes(info.sig_bytes)} sig + ${fmtBytes(info.pk_bytes)} verifying key = ${fmtBytes(info.wire_bytes)}`;
    const barInner = state.wire === "sig"
      ? `<div class="bar-fill solo" style="width:${(info.sig_bytes / Math.max(...cs.map(x => REPORT.contenders[x].sig_bytes))) * 100}%;background:${info.color}"></div>`
      : `<div class="bar-fill" style="width:${sigPct}%;background:${info.color}"></div><div class="bar-fill split-pk" style="left:${sigPct}%;width:${pkPct}%;background-color:${info.color}"></div>`;
    return `<div class="bar-row">
      <div class="bar-name">${sw(info)}${info.short}</div>
      <div class="bar-track">${barInner}</div>
      <div class="bar-val mono"><b>${fmtBytes(val)}</b></div>
    </div>
    <div class="bar-sub mono">${extra}</div>`;
  }).join("");
  document.getElementById("wire-bars").innerHTML = wireHtml;

  // 2. Speed summary panel
  const h = REPORT.hosts[state.host];
  document.getElementById("host-badge").textContent = `${h.meta.short} · ${h.meta.arch}`;
  const ops = [
    ["verify", "64 B", "Verify (64 B)"],
    ["sign", "64 B", "Sign (64 B)"],
    ["keygen", "seed", "Keygen / Load"],
  ];
  let speedHtml = "";
  for (const [wl, pt, label] of ops) {
    const vals = cs.map(ck => cell(state.host, wl, pt, ck)?.median_ns || 0);
    const maxV = Math.max(...vals, 1);
    const minV = Math.min(...vals.filter(v => v > 0));
    speedHtml += `<div style="font-size:11px;font-weight:600;color:#4b5563;margin:8px 0 3px;text-transform:uppercase;letter-spacing:.03em">${label}</div>`;
    for (const ck of cs) {
      const info = REPORT.contenders[ck];
      const d = cell(state.host, wl, pt, ck);
      if (!d) continue;
      // Log-scaled width so 30 us and 10 ms are both legible
      const lo = Math.log10(Math.max(minV * 0.5, 100));
      const hi = Math.log10(Math.max(maxV * 1.15, minV * 2));
      const pct = Math.max(8, Math.min(100, ((Math.log10(Math.max(d.median_ns, 1)) - lo) / (hi - lo)) * 100));
      const ratio = d.median_ns / minV;
      const ratioStr = ratio < 1.03 ? "fastest"
        : ratio >= 1e6 ? (ratio / 1e6).toFixed(1) + "M×"
        : ratio >= 1e3 ? (ratio / 1e3).toFixed(1) + "k×"
        : ratio.toFixed(1) + "×";
      speedHtml += `<div class="bar-row" style="margin:4px 0">
        <div class="bar-name">${sw(info)}${info.short}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${info.color}"></div></div>
        <div class="bar-val mono"><b>${fmtTime(d.median_ns)}</b> <span style="color:#6b7280;font-size:10px">${ratioStr}</span></div>
      </div>`;
    }
  }
  document.getElementById("speed-bars").innerHTML = speedHtml;
}

function renderPareto(containerId, workload) {
  const cs = activeContenders();
  const W = 540, H = 410, ml = 58, mr = 24, mt = 18, mb = 40;
  const pw = W - ml - mr, ph = H - mt - mb;
  const pts = cs.map(ck => {
    const d = cell(state.host, workload, "64 B", ck);
    return d ? { ck, info: REPORT.contenders[ck], x: wireVal(ck), y: d.median_ns, d } : null;
  }).filter(Boolean);
  if (!pts.length) { document.getElementById(containerId).innerHTML = "<p class='panel-note'>No data</p>"; return; }

  const minX = Math.min(...pts.map(p => p.x));
  const maxX = Math.max(...pts.map(p => p.x));
  const minY = Math.min(...pts.map(p => p.y));
  const maxY = Math.max(...pts.map(p => p.y));
  // Generous log margins so edge labels stay cleanly inside the frame beside their dots.
  const logMinX = Math.log10(minX) - 0.22;
  const logMaxX = Math.log10(maxX) + 0.34;
  const logMinY = Math.floor(Math.log10(minY * 0.55));
  const logMaxY = Math.ceil(Math.log10(maxY * 1.65));
  const sx = x => ml + ((Math.log10(Math.max(x, 1)) - logMinX) / Math.max(logMaxX - logMinX, 0.01)) * pw;
  const sy = y => mt + ph - ((Math.log10(Math.max(y, 1)) - logMinY) / Math.max(logMaxY - logMinY, 1)) * ph;

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="display:block">`;
  svg += `<rect x="${ml}" y="${mt}" width="${pw}" height="${ph}" fill="#fafaf9" stroke="#e5e7eb" rx="4"/>`;
  svg += `<text x="${ml + pw - 8}" y="${mt + 14}" text-anchor="end" font-size="10" fill="#9ca3af">↙ smaller &amp; faster</text>`;

  // Clean powers-of-10 Y grid
  for (let e = logMinY; e <= logMaxY; e++) {
    const y = sy(Math.pow(10, e));
    svg += `<line x1="${ml}" y1="${y}" x2="${ml + pw}" y2="${y}" stroke="#e5e7eb" stroke-dasharray="2,3"/>`;
    svg += `<text x="${ml - 7}" y="${y + 3}" text-anchor="end" font-size="10" fill="#6b7280" class="mono">${fmtTime(Math.pow(10, e))}</text>`;
  }

  // Clean non-colliding log-spaced X ticks (powers of 4: 64 B, 256 B, 1 KiB, 4 KiB, 16 KiB)
  const xTicks = [
    [64, "64 B"], [256, "256 B"], [1024, "1 KiB"], [4096, "4 KiB"], [16384, "16 KiB"],
    [65536, "64 KiB"], [262144, "256 KiB"], [524288, "512 KiB"],
    [512, "512 B"], [2048, "2 KiB"], [8192, "8 KiB"], [32768, "32 KiB"], [131072, "128 KiB"],
  ];
  const shownTickX = [];
  for (const [xv, lbl] of xTicks) {
    const lx = Math.log10(xv);
    if (lx < logMinX + 0.02 || lx > logMaxX - 0.02) continue;
    const x = sx(xv);
    if (shownTickX.some(px => Math.abs(px - x) < 52)) continue;
    shownTickX.push(x);
    svg += `<line x1="${x}" y1="${mt}" x2="${x}" y2="${mt + ph}" stroke="#efefec"/>`;
    svg += `<text x="${x}" y="${mt + ph + 16}" text-anchor="middle" font-size="10" fill="#6b7280" class="mono">${lbl}</text>`;
  }
  svg += `<text x="${ml + pw / 2}" y="${H - 6}" text-anchor="middle" font-size="11" fill="#4b5563">${wireLabel()} (log scale)</text>`;

  // Concise single-line label placement: joint multi-pass coordinate descent over compact
  // rings around each point. Minimizes overlap, leader crossings, and squared distance so
  // labels sit tightly beside their symbols with short (or zero) leader lines.
  const placed = pts.map(p => {
    const cx = sx(p.x), cy = sy(p.y);
    const lbl = p.info.short;
    const lw = lbl.length * 6.5 + 8;
    const lh = 14;
    return { ...p, cx, cy, lbl, lw, lh };
  });

  const rectOverlap = (a, b) => {
    const dx = Math.min(a.x1, b.x1) - Math.max(a.x0, b.x0);
    if (dx <= 0) return 0;
    const dy = Math.min(a.y1, b.y1) - Math.max(a.y0, b.y0);
    return dy <= 0 ? 0 : dx * dy;
  };
  const segCross = (ax, ay, bx, by, cx, cy, dx, dy) => {
    const ccw = (px, py, qx, qy, rx, ry) => (ry - py) * (qx - px) > (qy - py) * (rx - px);
    return (ccw(ax, ay, cx, cy, dx, dy) !== ccw(bx, by, cx, cy, dx, dy)) &&
           (ccw(ax, ay, bx, by, cx, cy) !== ccw(ax, ay, bx, by, dx, dy));
  };

  // Candidate offsets relative to (cx, cy): [anchor, dx, dy] ordered from tightest (zero leader) outward
  const cands = [
    ["start",  10,   0], ["end", -10,   0],
    ["middle",  0, -14], ["middle", 0,  16],
    ["start",  10, -12], ["end", -10, -12],
    ["start",  10,  13], ["end", -10,  13],
    ["start",  16, -22], ["end", -16, -22],
    ["start",  16,  23], ["end", -16,  23],
    ["middle",  0, -26], ["middle", 0,  28],
    ["start",  24,   0], ["end", -24,   0],
    ["start",  22, -32], ["end", -22, -32],
    ["start",  22,  34], ["end", -22,  34],
    ["start",  32, -16], ["end", -32, -16],
    ["start",  32,  18], ["end", -32,  18],
    ["start",  14, -44], ["end", -14, -44],
    ["start",  14,  46], ["end", -14,  46],
    ["start",  40, -34], ["end", -40, -34],
    ["start",  40,  36], ["end", -40,  36],
  ];

  function makeBox(p, anchor, dx, dy) {
    const tx = p.cx + dx;
    const ty = p.cy + dy;
    let x0;
    if (anchor === "start") x0 = tx - 2;
    else if (anchor === "end") x0 = tx - p.lw + 2;
    else x0 = tx - p.lw / 2;
    const x1 = x0 + p.lw;
    const y0 = ty - p.lh / 2 - 1;
    const y1 = ty + p.lh / 2 + 1;
    // Closest point on label edge to dot for clean short leader line
    const lx = Math.max(x0, Math.min(p.cx, x1));
    const ly = Math.max(y0, Math.min(p.cy, y1));
    const dist = Math.hypot(lx - p.cx, ly - p.cy);
    return { anchor, tx, ty, x0, x1, y0, y1, lx, ly, dist };
  }

  const ptBoxes = placed.map(p => ({ x0: p.cx - 9, x1: p.cx + 9, y0: p.cy - 9, y1: p.cy + 9 }));
  const chosen = placed.map(p => makeBox(p, cands[0][0], cands[0][1], cands[0][2]));

  function scoreBox(i, b) {
    const p = placed[i];
    const pad = 4;
    const out =
      Math.max(0, (ml + pad) - b.x0) +
      Math.max(0, b.x1 - (ml + pw - pad)) +
      Math.max(0, (mt + pad) - b.y0) +
      Math.max(0, b.y1 - (mt + ph - pad));
    let cost = out * 1200 + b.dist * b.dist * 1.4;
    for (let j = 0; j < placed.length; j++) {
      cost += rectOverlap(b, ptBoxes[j]) * 260;
      if (j === i) continue;
      cost += rectOverlap(b, chosen[j]) * 180;
      if (b.dist > 11 && chosen[j].dist > 11) {
        if (segCross(p.cx, p.cy, b.lx, b.ly, placed[j].cx, placed[j].cy, chosen[j].lx, chosen[j].ly)) {
          cost += 900;
        }
      }
    }
    return cost;
  }

  // Initialize greedily (most crowded points first), then run 6 rounds of joint coordinate descent.
  const density = placed.map((p, i) => ({
    i,
    d: placed.reduce((acc, q, j) => j === i ? acc : acc + 1 / (Math.hypot(p.cx - q.cx, p.cy - q.cy) + 8), 0),
  })).sort((a, b) => b.d - a.d).map(x => x.i);

  for (let pass = 0; pass < 6; pass++) {
    let changed = false;
    for (const i of density) {
      const p = placed[i];
      let best = chosen[i], bestCost = scoreBox(i, best);
      for (const [anchor, dx, dy] of cands) {
        const b = makeBox(p, anchor, dx, dy);
        const c = scoreBox(i, b);
        if (c + 1e-6 < bestCost) { bestCost = c; best = b; changed = true; }
      }
      chosen[i] = best;
    }
    if (!changed && pass > 0) break;
  }

  // Draw subtle short leaders first, then points, then crisp haloed single-line labels on top.
  placed.forEach((p, i) => {
    const b = chosen[i];
    if (b.dist > 12) {
      svg += `<line x1="${p.cx.toFixed(1)}" y1="${p.cy.toFixed(1)}" x2="${b.lx.toFixed(1)}" y2="${b.ly.toFixed(1)}" stroke="${p.info.color}" stroke-width="0.9" opacity="0.45"/>`;
    }
  });
  placed.forEach((p, i) => {
    const b = chosen[i];
    svg += `<g class="pt" data-ck="${p.ck}" style="cursor:pointer">`;
    svg += shape(p.info.family, p.cx, p.cy, 6, p.info.color, { halo: 1.8, strokeWidth: 2.1 });
    svg += `<text x="${b.tx.toFixed(1)}" y="${(b.ty + 3.8).toFixed(1)}" text-anchor="${b.anchor}" font-size="11" font-weight="600" fill="${p.info.color}" style="paint-order:stroke;stroke:#fafaf9;stroke-width:3.5px;stroke-linejoin:round">${p.lbl}</text>`;
    svg += `</g>`;
  });

  svg += `</svg>`;
  const el = document.getElementById(containerId);
  el.innerHTML = svg;
  el.querySelectorAll(".pt").forEach(g => {
    const ck = g.dataset.ck;
    const p = pts.find(z => z.ck === ck);
    const opLabel = workload === "verify" ? "Verify" : "Sign";
    g.onmousemove = ev => showTip(ev, `
      <div><b>${p.info.short}</b></div>
      <div class="mono">Sig: ${fmtBytes(p.info.sig_bytes)} · PK: ${fmtBytes(p.info.pk_bytes)}</div>
      <div class="mono">${opLabel}: <b>${fmtTime(p.d.median_ns)}</b></div>
    `);
    g.onmouseleave = hideTip;
  });
}

function renderScaling(containerId, workload) {
  const cs = activeContenders();
  const W = 520, H = 240, ml = 62, mr = 20, mt = 18, mb = 36;
  const pw = W - ml - mr, ph = H - mt - mb;
  const allVals = [];
  for (const ck of cs) for (const pt of MSG_POINTS) {
    const d = cell(state.host, workload, pt, ck);
    if (d) allVals.push(d.median_ns);
  }
  if (!allVals.length) { document.getElementById(containerId).innerHTML = "<p class='panel-note'>No data</p>"; return; }
  const logMinY = Math.floor(Math.log10(Math.min(...allVals) * 0.7));
  const logMaxY = Math.ceil(Math.log10(Math.max(...allVals) * 1.4));
  const sx = i => ml + (i / (MSG_POINTS.length - 1)) * pw;
  const sy = y => mt + ph - ((Math.log10(Math.max(y, 1)) - logMinY) / Math.max(logMaxY - logMinY, 1)) * ph;

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="display:block">`;
  svg += `<rect x="${ml}" y="${mt}" width="${pw}" height="${ph}" fill="#fafaf9" stroke="#e5e7eb"/>`;
  for (let e = logMinY; e <= logMaxY; e++) {
    const y = sy(Math.pow(10, e));
    svg += `<line x1="${ml}" y1="${y}" x2="${ml + pw}" y2="${y}" stroke="#e5e7eb" stroke-dasharray="2,3"/>`;
    svg += `<text x="${ml - 6}" y="${y + 3}" text-anchor="end" font-size="10" fill="#6b7280" class="mono">${fmtTime(Math.pow(10, e))}</text>`;
  }
  MSG_POINTS.forEach((pt, i) => {
    const x = sx(i);
    svg += `<line x1="${x}" y1="${mt}" x2="${x}" y2="${mt + ph}" stroke="#f1f1ef"/>`;
    svg += `<text x="${x}" y="${mt + ph + 16}" text-anchor="middle" font-size="10" fill="#6b7280" class="mono">${pt}</text>`;
  });

  for (const ck of cs) {
    const info = REPORT.contenders[ck];
    const coords = [];
    MSG_POINTS.forEach((pt, i) => {
      const d = cell(state.host, workload, pt, ck);
      if (d) coords.push([sx(i), sy(d.median_ns)]);
    });
    if (coords.length > 1) {
      svg += `<polyline fill="none" stroke="${info.color}" stroke-width="2.4" points="${coords.map(c => c.join(",")).join(" ")}"/>`;
    }
    for (const [cx, cy] of coords) {
      svg += shape(info.family, cx, cy, 3.6, info.color, { halo: 1.2, strokeWidth: 1.5 });
    }
  }

  // Hover bands per message size
  const bandW = pw / (MSG_POINTS.length - 1);
  MSG_POINTS.forEach((pt, i) => {
    const x0 = Math.max(ml, sx(i) - bandW / 2);
    const x1 = Math.min(ml + pw, sx(i) + bandW / 2);
    svg += `<rect class="band" data-pt="${pt}" x="${x0}" y="${mt}" width="${x1 - x0}" height="${ph}" fill="transparent" style="cursor:crosshair"/>`;
  });
  svg += `</svg>`;

  const el = document.getElementById(containerId);
  el.innerHTML = svg;
  el.querySelectorAll(".band").forEach(r => {
    const pt = r.dataset.pt;
    const nb = MSG_BYTES[pt];
    r.onmousemove = ev => {
      const rows = cs.map(ck => {
        const info = REPORT.contenders[ck];
        const d = cell(state.host, workload, pt, ck);
        if (!d) return "";
        const mbs = nb >= 65536 ? ` · ${((nb / 1e6) / (d.median_ns / 1e9)).toFixed(0)} MB/s` : "";
        return `<div class="row mono">${sw(info)}${info.short}: <b>${fmtTime(d.median_ns)}</b>${mbs} (${d.ipc} IPC)</div>`;
      }).join("");
      showTip(ev, `<div style="margin-bottom:3px"><b>${workload} — ${pt}</b></div>${rows}`);
    };
    r.onmouseleave = hideTip;
  });
}

const CARD_SPECS = [
  ["keygen", "seed", "Keygen / Load (seed)"],
  ["verify", "64 B", "Verify · 64 B (warm)"],
  ["verify_idle", "64 B", "Verify · 64 B (5 ms idle)"],
  ["sign", "64 B", "Sign · 64 B (warm)"],
  ["sign_idle", "64 B", "Sign · 64 B (5 ms idle)"],
  ["verify", "1 MiB", "Verify · 1 MiB"],
  ["sign", "1 MiB", "Sign · 1 MiB"],
  ["verify", "16 MiB", "Verify · 16 MiB"],
  ["sign", "16 MiB", "Sign · 16 MiB"],
];

function renderCards() {
  const cs = activeContenders();
  const el = document.getElementById("detail-cards");
  el.innerHTML = CARD_SPECS.map(([wl, pt, title], idx) => {
    const key = `${wl}|${pt}`;
    const isOpen = state.openCard === key;
    const rows = cs.map(ck => {
      const info = REPORT.contenders[ck];
      const d = cell(state.host, wl, pt, ck);
      return `<div class="mcard-row">
        <span class="left">${sw(info)}${info.short}</span>
        <span class="mono"><b>${d ? fmtTime(d.median_ns) : "—"}</b></span>
      </div>`;
    }).join("");
    return `<div class="mcard ${isOpen ? "open" : ""}" data-key="${key}">
      <div class="mcard-title"><span>${title}</span><span style="color:#9ca3af;font-weight:400">${isOpen ? "open" : "inspect ▾"}</span></div>
      ${rows}
    </div>`;
  }).join("");

  el.querySelectorAll(".mcard").forEach(card => {
    card.onclick = () => {
      state.openCard = state.openCard === card.dataset.key ? null : card.dataset.key;
      renderCards();
      renderDrawer();
    };
  });
}

function renderDrawer() {
  const drawer = document.getElementById("drawer");
  if (!state.openCard) { drawer.className = ""; drawer.innerHTML = ""; return; }
  const [wl, pt] = state.openCard.split("|");
  const spec = CARD_SPECS.find(s => s[0] === wl && s[1] === pt);
  const cs = activeContenders();

  // Build SVG strip plot of all raw per-layout batch samples
  const allNs = [];
  for (const ck of cs) {
    const d = cell(state.host, wl, pt, ck);
    if (d) d.samples.forEach(s => allNs.push(s.ns));
  }
  const minNs = allNs.length ? Math.min(...allNs) : 1;
  const maxNs = allNs.length ? Math.max(...allNs, minNs * 1.1) : 10;
  const logLo = Math.log10(minNs * 0.85);
  const logHi = Math.log10(maxNs * 1.18);
  const W = 720, rowH = 34, ml = 120, mr = 24, mt = 14, mb = 24;
  const H = mt + cs.length * rowH + mb;
  const sx = ns => ml + ((Math.log10(Math.max(ns, 1)) - logLo) / Math.max(logHi - logLo, 0.01)) * (W - ml - mr);

  let stripSvg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="display:block;max-width:860px;margin-bottom:10px">`;
  cs.forEach((ck, i) => {
    const info = REPORT.contenders[ck];
    const d = cell(state.host, wl, pt, ck);
    const cy = mt + i * rowH + rowH / 2;
    stripSvg += `<text x="${ml - 10}" y="${cy + 4}" text-anchor="end" font-size="12" font-weight="600" fill="${info.color}">${info.short}</text>`;
    stripSvg += `<line x1="${ml}" y1="${cy}" x2="${W - mr}" y2="${cy}" stroke="#f3f4f6" stroke-width="6" stroke-linecap="round"/>`;
    if (d) {
      for (const s of d.samples) {
        const x = sx(s.ns);
        const jitter = ((s.r - 1.5) * 3.0);
        stripSvg += shape(info.family, x, cy + jitter, 3, info.color, { opacity: 0.55, strokeWidth: 1.2 });
      }
      const mx = sx(d.median_ns);
      stripSvg += `<line x1="${mx}" y1="${cy - 9}" x2="${mx}" y2="${cy + 9}" stroke="#111827" stroke-width="2"/>`;
    }
  });
  stripSvg += `<text x="${ml}" y="${H - 5}" font-size="10" fill="#6b7280" class="mono">${fmtTime(minNs)}</text>`;
  stripSvg += `<text x="${W - mr}" y="${H - 5}" text-anchor="end" font-size="10" fill="#6b7280" class="mono">${fmtTime(maxNs)} (log scale · vertical tick = median across 4 layouts)</text>`;
  stripSvg += `</svg>`;

  const tblRows = cs.map(ck => {
    const info = REPORT.contenders[ck];
    const d = cell(state.host, wl, pt, ck);
    if (!d) return "";
    return `<tr>
      <td>${sw(info, 6)}<b>${info.name}</b></td>
      <td class="mono"><b>${fmtTime(d.median_ns)}</b></td>
      <td class="mono">${fmtTime(d.q1_ns)} – ${fmtTime(d.q3_ns)}</td>
      <td class="mono">${fmtTime(d.min_ns)} – ${fmtTime(d.max_ns)}</td>
      <td class="mono">${fmtInt(d.cycles)}</td>
      <td class="mono">${fmtInt(d.insns)}</td>
      <td class="mono">${d.ipc}</td>
      <td class="mono">${fmtInt(d.cache_misses)}</td>
      <td class="mono">${d.mhz} MHz</td>
      <td class="mono">${d.n_batches} (${fmtInt(d.total_calls)})</td>
    </tr>`;
  }).join("");

  drawer.className = "show";
  drawer.innerHTML = `
    <div class="drawer-head">
      <h3 style="margin:0">${spec ? spec[2] : state.openCard} — ${REPORT.hosts[state.host].meta.short}</h3>
      <button class="drawer-close" id="close-drawer">Close ✕</button>
    </div>
    ${stripSvg}
    <div style="overflow-x:auto">
      <table class="tbl">
        <thead><tr>
          <th>Scheme</th><th>Median</th><th>IQR (Q1–Q3)</th><th>Min–Max</th>
          <th>Cycles</th><th>Insns</th><th>IPC</th><th>Cache Misses</th><th>Clock</th><th>Batches (Calls)</th>
        </tr></thead>
        <tbody>${tblRows}</tbody>
      </table>
    </div>
  `;
  document.getElementById("close-drawer").onclick = () => { state.openCard = null; renderCards(); renderDrawer(); };
}

const MATRIX_WLS = [
  ["verify|64 B", "Verify 64 B"],
  ["sign|64 B", "Sign 64 B"],
  ["keygen|seed", "KeyGen"],
  ["verify|1 MiB", "Verify 1 MiB"],
  ["sign|16 MiB", "Sign 16 MiB"],
];

function renderHostTable() {
  const pills = document.getElementById("matrix-wl-pills");
  pills.innerHTML = MATRIX_WLS.map(([k, lbl]) =>
    `<button class="pill ${state.matrixWl === k ? "active" : ""}" data-mwl="${k}">${lbl}</button>`
  ).join("");
  pills.querySelectorAll("button").forEach(btn => {
    btn.onclick = () => { state.matrixWl = btn.dataset.mwl; renderHostTable(); };
  });

  const [wl, pt] = state.matrixWl.split("|");
  const cs = activeContenders();
  const el = document.getElementById("host-table");
  const head = `<thead><tr>
    <th>Bare-metal Machine</th>
    ${cs.map(ck => `<th>${sw(REPORT.contenders[ck], 4)}${REPORT.contenders[ck].short}</th>`).join("")}
  </tr></thead>`;
  const rows = REPORT.host_order.map(hk => {
    const m = REPORT.hosts[hk].meta;
    const vals = cs.map(ck => cell(hk, wl, pt, ck)?.median_ns || Infinity);
    const best = Math.min(...vals);
    const tds = cs.map((ck, idx) => {
      const d = cell(hk, wl, pt, ck);
      const isFast = d && vals[idx] <= best * 1.015;
      return `<td class="mono ${isFast ? "fastest-cell" : ""}" style="${isFast ? `color:${REPORT.contenders[ck].color}` : ""}">${d ? fmtTime(d.median_ns) : "—"}</td>`;
    }).join("");
    return `<tr class="clickable ${state.host === hk ? "active-host" : ""}" data-host="${hk}">
      <td><b>${m.short}</b><div style="font-size:11px;color:#6b7280;font-weight:400">${m.arch}</div></td>
      ${tds}
    </tr>`;
  }).join("");
  el.innerHTML = head + `<tbody>${rows}</tbody>`;
  el.querySelectorAll("tr.clickable").forEach(tr => {
    tr.onclick = () => { state.host = tr.dataset.host; renderAll(); };
  });
}

function fmtCyc(c) {
  if (!c || !isFinite(c)) return "—";
  if (c >= 1e9) return (c / 1e9).toFixed(2) + " G";
  if (c >= 1e6) return (c / 1e6).toFixed(2) + " M";
  if (c >= 1e3) return (c / 1e3).toFixed(1) + " k";
  return Math.round(c).toString();
}

function renderCortexM() {
  const cm = REPORT.cortex_m;
  if (!cm) return;
  document.querySelectorAll("#cm-pills button").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.cm === state.cmTarget);
    btn.onclick = () => { state.cmTarget = btn.dataset.cm; renderCortexM(); };
  });

  const isM55 = state.cmTarget === "m55";
  const mhz = isM55 ? cm.clocks_mhz.m55 : cm.clocks_mhz.m4;
  const cycKey = isM55 ? "m55_cyc" : "m4_cyc";
  const targetName = isM55 ? "Cortex-M55 Helium MVE (400 MHz)" : "Cortex-M4F / M33 (168 MHz)";
  document.getElementById("cm-ver-title").textContent = `${targetName} — Verify (64 B)`;
  document.getElementById("cm-sign-title").textContent = `${targetName} — Sign (64 B)`;
  document.getElementById("cm-clock-note").textContent = `${mhz} MHz · wall time = cycles / ${mhz}M`;

  const cs = activeContenders().filter(ck => cm.schemes[ck]);

  function drawCmBars(elId, op) {
    const nsVals = cs.map(ck => (cm.schemes[ck][cycKey][op] / (mhz * 1e6)) * 1e9);
    const minV = Math.min(...nsVals.filter(v => v > 0));
    const maxV = Math.max(...nsVals, 1);
    const lo = Math.log10(Math.max(minV * 0.5, 1000));
    const hi = Math.log10(Math.max(maxV * 1.15, minV * 2));
    document.getElementById(elId).innerHTML = cs.map((ck, idx) => {
      const info = REPORT.contenders[ck];
      const sc = cm.schemes[ck];
      const cyc = sc[cycKey][op];
      const ns = nsVals[idx];
      const pct = Math.max(8, Math.min(100, ((Math.log10(Math.max(ns, 1)) - lo) / (hi - lo)) * 100));
      const ratio = ns / minV;
      const rStr = ratio < 1.03 ? "fastest" : ratio >= 1e3 ? (ratio / 1e3).toFixed(1) + "k×" : ratio.toFixed(1) + "×";
      return `<div class="bar-row" style="margin:5px 0">
        <div class="bar-name">${sw(info)}${info.short}</div>
        <div class="bar-track"><div class="bar-fill solo" style="width:${pct}%;background:${info.color}"></div></div>
        <div class="bar-val mono"><b>${fmtTime(ns)}</b> <span style="color:#6b7280;font-size:10px">${rStr}</span></div>
      </div>`;
    }).join("");
  }
  drawCmBars("cm-ver-bars", "verify");
  drawCmBars("cm-sign-bars", "sign");

  const verNsAll = cs.map(ck => (cm.schemes[ck][cycKey].verify / (mhz * 1e6)) * 1e9);
  const bestVer = Math.min(...verNsAll);

  const head = `<thead><tr>
    <th>Scheme</th>
    <th>Provenance</th>
    <th>KeyGen (${mhz} MHz)</th>
    <th>Sign 64 B (${mhz} MHz)</th>
    <th>Verify 64 B (${mhz} MHz)</th>
    <th>M4→M55 Ver (cyc)</th>
    <th>Verify Flash</th>
    <th>Verify Stack</th>
  </tr></thead>`;

  const body = cs.map(ck => {
    const info = REPORT.contenders[ck];
    const sc = cm.schemes[ck];
    const c = sc[cycKey];
    const toNs = x => (x / (mhz * 1e6)) * 1e9;
    const isHw = !isM55 && sc.m4_kind === "hw";
    const badge = isHw
      ? `<span class="badge badge-hw">${sc.m4_label}</span>`
      : `<span class="badge badge-model">${isM55 ? sc.m55_label : sc.m4_label}</span>`;
    const gain = sc.m4_cyc.verify / sc.m55_cyc.verify;
    const fl = sc.flash_bytes ? `${(sc.flash_bytes / 1024).toFixed(1)} KiB` : "est.";
    const st = sc.verify_stack ? `${(sc.verify_stack / 1024).toFixed(1)} KiB` : "est.";
    const vFast = toNs(c.verify) <= bestVer * 1.02;
    return `<tr title="${sc.note.replace(/"/g, "&quot;")}">
      <td>${sw(info, 6)}<b>${info.short}</b></td>
      <td style="text-align:left">${badge}</td>
      <td class="mono">${fmtTime(toNs(c.keygen))}<div style="font-size:10px;color:#6b7280">${fmtCyc(c.keygen)} cyc</div></td>
      <td class="mono">${fmtTime(toNs(c.sign))}<div style="font-size:10px;color:#6b7280">${fmtCyc(c.sign)} cyc</div></td>
      <td class="mono ${vFast ? "fastest-cell" : ""}"><b>${fmtTime(toNs(c.verify))}</b><div style="font-size:10px;color:#6b7280">${fmtCyc(c.verify)} cyc</div></td>
      <td class="mono">${gain.toFixed(2)}×</td>
      <td class="mono">${fl}<div style="font-size:10px;color:#6b7280">${sc.flash_src}</div></td>
      <td class="mono">${st}</td>
    </tr>`;
  }).join("");
  document.getElementById("cm-table").innerHTML = head + `<tbody>${body}</tbody>`;
}

function renderAll() {
  renderBar();
  renderFamilies();
  renderProvenance();
  renderProfiles();
  renderHeroBars();
  renderPareto("pareto-verify", "verify");
  renderPareto("pareto-sign", "sign");
  renderScaling("scale-verify", "verify");
  renderScaling("scale-sign", "sign");
  renderCards();
  renderDrawer();
  renderHostTable();
  renderCortexM();
}

renderAll();
window.addEventListener("beforeprint", () => {
  const ad = document.getElementById("appendix-details");
  if (ad) ad.open = true;
});
if (new URLSearchParams(window.location.search).get("print") === "1") {
  const ad = document.getElementById("appendix-details");
  if (ad) ad.open = true;
}
</script>
</body>
</html>
"""


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: build_map.py <out_html> <host:stdout_path> [...]")
    out_html = Path(sys.argv[1])
    hosts = {}
    host_order = []
    results_dir = ""
    for spec in sys.argv[2:]:
        host_key, path_str = spec.split(":", 1)
        p = Path(path_str)
        if not p.exists():
            sys.exit(f"missing stdout file: {p}")
        if not results_dir:
            parts = p.resolve().parts
            if "results" in parts:
                idx = parts.index("results")
                if idx + 1 < len(parts):
                    results_dir = parts[idx + 1]
        hosts[host_key] = parse_host_stdout(host_key, p)
        host_order.append(host_key)

    from datetime import datetime, timezone
    report = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "results_dir": results_dir,
        "contenders": CONTENDER_INFO,
        "families": FAMILIES,
        "groups": GROUPS,
        "support_provenance": SUPPORT_PROVENANCE,
        "host_order": host_order,
        "hosts": hosts,
        "cortex_m": CORTEX_M_DATA,
    }
    html = HTML_TEMPLATE.replace("@REPORT_JSON@", json.dumps(report, separators=(",", ":")))
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(html, encoding="utf-8")
    print(f"Wrote {out_html} ({len(html):,} bytes) covering {len(host_order)} hosts: {', '.join(host_order)}")


if __name__ == "__main__":
    main()
