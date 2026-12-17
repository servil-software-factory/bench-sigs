# bench-sigs

Single-core benchmark suite, interactive trade-off map, and printable PDF report comparing modern post-quantum signature schemes across **7 desktop, server, and ARM64 hosts** plus **ARM Cortex-M4F / M33 and Cortex-M55 (Helium MVE)** microcontrollers — giving **signature and verifying-key wire size** equal first-class weight alongside speed.

- **Live interactive map:** **[https://servil-software-factory.github.io/bench-sigs/](https://servil-software-factory.github.io/bench-sigs/)**
- **Printable PDF report (with full BLAKE3 provenance appendix):** **[https://servil-software-factory.github.io/bench-sigs/bench-sigs-report.pdf](https://servil-software-factory.github.io/bench-sigs/bench-sigs-report.pdf)**
- Built on [`servil-software-factory/bench-hashes`](https://github.com/servil-software-factory/bench-hashes)'s `clocks` crate (raw monotonic wall clock, core cycles, instructions, cache misses, clock speed, and quiet-host load gating).

## Contenders (10 modern schemes)

| Scheme | Parameterization | Sig | VK | **VK + Sig** | SK / Seed | Assumptions |
|---|---|---:|---:|---:|---:|---|
| **BLINCS** | `SLINCS-128[BLAKE3]` (`PID = 0x67`, `[7,7,8,12]`, `FORS 15×2^{10}`, `w = 4`, `129.24 b @ U = 10^{15}`, `99.28 b @ 100×`) | 7,632 B | 64 B | 7,696 B | 64 B | Hash-only (literal standard BLAKE3 `keyed_hash`, `t = 0`, `CR`-free & `SM-DSPR`-free, $N = 16$ B, $q \le 10^{9}$) |
| **Bonsai (Regular)** | `ZPQ-B2SB-160` Regular (BLAKE2s/2b + WOTS+C, 512 top leaves, `zpq-blake2-160 0.4.0` unreleased) | 7,812 B | 40 B | 7,852 B | 60 B | Hash-only (BLAKE2s-256 + BLAKE2b-512, $q \le 2^{21}$) |
| **Bonsai (Custody)** | `ZPQ-B2SB-160` Custody (BLAKE2s/2b + WOTS+C, 65,536 top leaves, `zpq-blake2-160 0.4.0` unreleased) | 7,812 B | 40 B | 7,852 B | 60 B | Hash-only (BLAKE2s-256 + BLAKE2b-512, $q \le 2^{28}$) |
| **leanSPHINCS** | leanSPHINCS as EthLib specifies it (Keccak-256, hypertree 10+8+8, FORS 24×10, WOTS+C; reference Rust port) | 7,740 B | **32 B** | 7,772 B | **32 B** | Hash-only (Keccak-256, $N = 16$ B, $q \le 2^{30}$) |
| **SLH-DSA-128s** | FIPS 205 SHA2-128s (Cat. 1, small) | 7,856 B | **32 B** | 7,888 B | 64 B | Hash-only (SHA-256, $q \le 2^{64}$) |
| **SLH-DSA-128f** | FIPS 205 SHA2-128f (Cat. 1, fast) | 17,088 B | **32 B** | 17,120 B | 64 B | Hash-only (SHA-256, $q \le 2^{64}$) |
| **FN-DSA-512** | Falcon-padded-512 (Cat. 1, fixed 666 B) | **666 B** | 897 B | **1,563 B** | 1,281 B | NTRU lattices (floating-point FFT sampler) |
| **ML-DSA-44** | FIPS 204 ML-DSA-44 (`mldsa-native` v2.1.0, Cat. 2) | 2,420 B | 1,312 B | 3,732 B | 2,560 B | Module-LWE / Module-SIS lattices |
| **ML-DSA-44 (VG)** | FIPS 204 ML-DSA-44 (`pyca/verified-garbage`, Cat. 2) | 2,420 B | 1,312 B | 3,732 B | 2,560 B | Module-LWE / Module-SIS lattices |
| **FAEST-EM-128s (libfaest)** | FAEST v3.0.0 EM-128s (`jedisct1/libfaest`, Cat. 1; default on) | 3,466 B | **32 B** | 3,498 B | **32 B** | AES-128 (Even–Mansour) + VOLE-in-the-head |
| **FAEST-EM-128s (faest-arch-opt)** | FAEST v3.0.0 EM-128s (`faest-sign/faest-arch-opt`, Cat. 1; off by default) | 3,466 B | **32 B** | 3,498 B | **32 B** | AES-128 (Even–Mansour) + VOLE-in-the-head |
| **UOV-Is** | `OV(16,160,64)-classic` (`uov-signatures 0.9.0`, Cat. 1, GF(16)) | **96 B** | 412,160 B | 412,256 B | 348,704 B | Multivariate quadratic equations (MQ / UOV) |
| **UOV-Ip** | `OV(256,119,45)-classic` (`uov-signatures 0.9.0`, Cat. 1, GF(256)) | 135 B | 321,300 B | 321,435 B | 278,087 B | Multivariate quadratic equations (MQ / UOV) |

### Pre-quantum baselines (for scale)

These four are what most signatures on the internet use today. A large quantum computer breaks all of them; they are here to show what the post-quantum schemes cost beside them.

On the page each scheme carries the symbol and colour range of its family: a solid circle for hash-based (violet, greens and teals), an open diamond for lattice-based (reds and oranges), an open square for other post-quantum (gold), and an open triangle for pre-quantum (greys). The first three symbols match [blincs.shieldedlabs.net](https://blincs.shieldedlabs.net/).

| Scheme | Parameterization | Sig | VK | **VK + Sig** | SK / Seed | Assumptions |
|---|---|---:|---:|---:|---:|---|
| **Ed25519** | EdDSA over Curve25519 (RFC 8032), `pyca/verified-garbage` | 64 B | 32 B | 96 B | 32 B | Elliptic-curve discrete log (pre-quantum) |
| **ECDSA P-256** | NIST P-256 with SHA-256, `pyca/verified-garbage` (uncompressed key, fixed-width signature) | 64 B | 65 B | 129 B | 32 B | Elliptic-curve discrete log (pre-quantum) |
| **ECDSA secp256k1** | Bitcoin Core's libsecp256k1 via `secp256k1` 0.33.1 (compressed key, compact signature) | 64 B | 33 B | 97 B | 32 B | Elliptic-curve discrete log (pre-quantum) |
| **RSA-2048** | PKCS#1 v1.5 with SHA-256, $e = 65537$, `pyca/verified-garbage` | 256 B | 270 B | 526 B | ≈1,218 B | Integer factoring (pre-quantum) |

For each pre-quantum scheme we benchmarked both the standard library implementation (`ring` 0.17.14, `secp256k1` 0.33.1, OpenSSL 3.6.3) and [`pyca/verified-garbage`](https://github.com/pyca/verified-garbage) (`ca960e35`, formally verified assembly) and display Verified Garbage where it is faster:

| Scheme | Shown | VG speedup vs library across 7 hosts (KeyGen / Sign 64 B / Verify 64 B) |
|---|---|---|
| **Ed25519** | Verified Garbage | **1.75×–5.36×** / **1.72×–4.91×** / **1.00×–2.56×** (faster everywhere; M4 verify tie) |
| **ECDSA P-256** | Verified Garbage | **1.22×–1.65×** / **1.41×–1.76×** / **1.29×–1.92×** (faster everywhere) |
| **ECDSA secp256k1** | `libsecp256k1` | 0.26×–0.41× / 0.30×–0.47× / 0.26×–0.42× (VG 2.1×–3.9× slower; kept `libsecp256k1`) |
| **RSA-2048** | Verified Garbage | 0.55×–0.81× / 0.96×–1.20× / **1.70×–3.12×** (verify 41–68% faster on all 7, sign faster on 6; keygen 24–83% slower) |

## Headline 7-Host Results (2026-12-16, Single Core)

Measured across **6 quiet bare-metal hosts** (2 Apple Silicon Macs on AC power with `lowpowermode 0` + 4 Linux x86-64 hosts on `performance` governor) plus **1 Linux ARM64 cloud VM** (`AmpereOne (VM)`, shown separately for VM scope; 4 alternating fresh-process layouts per host, multi-key pools, self-verified before timing). Every timed verify starts from the verifying key's raw bytes across all 17 contenders.

### Hash-only signatures head-to-head (64 B & 1 MiB)

<!-- BEGIN:CANONICAL_7HOST_TABLE source=2026-12-16-uov -->
*(Auto-generated by `python3 tools/sync_perf_views.py` from `docs/metrics.json` — do not hand-edit.)*

| Machine | Scheme | KeyGen | Sign 64 B | Verify 64 B | Sign 1 MiB | Verify 1 MiB |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal)* | **BLINCS** | **31.49 ms** | **1.63 ms** | **9.07 µs** | **1.90 ms** | **147.71 µs** |
|      | Bonsai (Regular) | 13.52 ms | 11.02 ms | 43.39 µs | 264.96 ms | 625.68 µs |
|      | Bonsai (Custody) | 1.73 s | 18.21 ms | 43.40 µs | 18.90 ms | 625.55 µs |
|      | leanSPHINCS | 32.91 ms | 4.67 ms | 107.99 µs | 5.69 ms | 1.16 ms |
|      | SLH-DSA-128f | 506.97 µs | 11.87 ms | 713.48 µs | 15.02 ms | 2.29 ms |
|      | SLH-DSA-128s | 32.48 ms | 246.35 ms | 246.81 µs | 249.53 ms | 1.81 ms |
| **Apple M4** *(bare metal)* | **BLINCS** | **36.20 ms** | **1.92 ms** | **10.36 µs** | **2.23 ms** | **167.14 µs** |
|      | Bonsai (Regular) | 15.15 ms | 12.25 ms | 48.91 µs | 299.17 ms | 709.72 µs |
|      | Bonsai (Custody) | 1.94 s | 20.21 ms | 48.66 µs | 21.00 ms | 708.54 µs |
|      | leanSPHINCS | 40.09 ms | 5.62 ms | 118.04 µs | 6.76 ms | 1.29 ms |
|      | SLH-DSA-128f | 590.01 µs | 13.82 ms | 826.45 µs | 17.30 ms | 2.53 ms |
|      | SLH-DSA-128s | 37.10 ms | 282.50 ms | 280.94 µs | 287.62 ms | 1.97 ms |
| **Ryzen 7 9700X** *(Zen 5 AVX-512)* | **BLINCS** | **13.75 ms** | **674.28 µs** | **4.91 µs** | **795.54 µs** | **65.00 µs** |
|      | Bonsai (Regular) | 12.79 ms | 10.75 ms | 43.72 µs | 240.26 ms | 568.95 µs |
|      | Bonsai (Custody) | 1.64 s | 17.64 ms | 43.83 µs | 18.20 ms | 569.17 µs |
|      | leanSPHINCS | 82.37 ms | 11.31 ms | 160.82 µs | 12.77 ms | 1.68 ms |
|      | SLH-DSA-128f | 159.69 µs | 3.76 ms | 316.00 µs | 6.99 ms | 1.92 ms |
|      | SLH-DSA-128s | 10.13 ms | 77.13 ms | 118.45 µs | 80.39 ms | 1.72 ms |
| **EPYC 9255** *(Zen 5 AVX-512)* | **BLINCS** | **17.21 ms** | **842.40 µs** | **6.44 µs** | **992.72 µs** | **81.31 µs** |
|      | Bonsai (Regular) | 16.18 ms | 13.61 ms | 55.31 µs | 302.33 ms | 717.34 µs |
|      | Bonsai (Custody) | 2.07 s | 22.24 ms | 55.27 µs | 22.96 ms | 719.65 µs |
|      | leanSPHINCS | 103.53 ms | 14.25 ms | 202.88 µs | 16.05 ms | 2.13 ms |
|      | SLH-DSA-128f | 200.32 µs | 4.72 ms | 396.19 µs | 8.77 ms | 2.43 ms |
|      | SLH-DSA-128s | 12.83 ms | 97.55 ms | 150.48 µs | 101.50 ms | 2.18 ms |
| **Xeon Gold 6330** *(Ice Lake AVX-512)* | **BLINCS** | **57.37 ms** | **2.80 ms** | **15.40 µs** | **3.33 ms** | **273.37 µs** |
|      | Bonsai (Regular) | 49.17 ms | 40.82 ms | 162.36 µs | 969.48 ms | 2.29 ms |
|      | Bonsai (Custody) | 6.29 s | 67.01 ms | 162.29 µs | 69.49 ms | 2.29 ms |
|      | leanSPHINCS | 243.17 ms | 34.11 ms | 567.33 µs | 39.08 ms | 5.74 ms |
|      | SLH-DSA-128f | 454.31 µs | 10.68 ms | 952.39 µs | 22.60 ms | 6.91 ms |
|      | SLH-DSA-128s | 28.83 ms | 219.05 ms | 372.76 µs | 231.10 ms | 6.32 ms |
| **2× EPYC 7443** *(Zen 3 AVX2)* | **BLINCS** | **55.25 ms** | **2.69 ms** | **11.27 µs** | **3.11 ms** | **218.89 µs** |
|      | Bonsai (Regular) | 21.68 ms | 18.42 ms | 73.78 µs | 401.58 ms | 948.23 µs |
|      | Bonsai (Custody) | 2.77 s | 29.96 ms | 73.76 µs | 30.79 ms | 953.78 µs |
|      | leanSPHINCS | 121.46 ms | 16.85 ms | 260.28 µs | 19.10 ms | 2.70 ms |
|      | SLH-DSA-128f | 283.08 µs | 6.68 ms | 551.52 µs | 11.93 ms | 3.17 ms |
|      | SLH-DSA-128s | 18.03 ms | 136.69 ms | 207.65 µs | 142.24 ms | 2.82 ms |
| **AmpereOne (VM)** *(ARM64 VM)* | **BLINCS** | **155.08 ms** | **7.54 ms** | **26.49 µs** | **9.02 ms** | **686.63 µs** |
|      | Bonsai (Regular) | 25.64 ms | 21.57 ms | 89.69 µs | 500.94 ms | 1.17 ms |
|      | Bonsai (Custody) | 3.28 s | 35.63 ms | 89.88 µs | 36.51 ms | 1.16 ms |
|      | leanSPHINCS | 206.86 ms | 27.77 ms | 280.23 µs | 30.76 ms | 3.05 ms |
|      | SLH-DSA-128f | 1.21 ms | 28.47 ms | 1.70 ms | 35.14 ms | 5.00 ms |
|      | SLH-DSA-128s | 77.57 ms | 590.09 ms | 585.99 µs | 596.95 ms | 3.86 ms |
<!-- END:CANONICAL_7HOST_TABLE -->

### Lattice, AES/VOLE & Multivariate (UOV) baselines (64 B & 1 MiB, same 7 hosts)

| Machine | Scheme | KeyGen | Sign 64 B | Verify 64 B | Sign 1 MiB | Verify 1 MiB |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** | FN-DSA-512 / ML-DSA-44 / ML-DSA-44 (VG) / FAEST-EM-128s (`libfaest`) | 2.59 ms / 12.4 µs / 8.5 µs / 0.2 µs | 81.0 µs / 38.2 µs / 25.4 µs / 1.03 ms | 11.8 µs / 12.7 µs / 8.7 µs / 706.5 µs | 2.25 ms / 1.28 ms / 862.2 µs / 1.80 ms | 2.19 ms / 1.26 ms / 844.9 µs / 1.52 ms |
|              | **UOV-Is** (96 B sig, 402 KiB pk) / **UOV-Ip** (135 B sig, 314 KiB pk) | 425.2 µs / 216.9 µs | 11.5 µs / 7.4 µs | **7.6 µs** / **4.6 µs** | 862.6 µs / 862.3 µs | 857.6 µs / 859.6 µs |
| **Ryzen 7 9700X** | FN-DSA-512 / ML-DSA-44 / ML-DSA-44 (VG) / FAEST-EM-128s (`libfaest`) | 3.48 ms / 9.9 µs / 6.5 µs / 0.2 µs | 100.8 µs / 37.0 µs / 21.9 µs / 362.4 µs | 20.4 µs / 11.4 µs / 7.0 µs / 260.4 µs | 1.86 ms / 1.49 ms / 1.37 ms / 1.37 ms | 1.78 ms / 1.48 ms / 1.36 ms / 1.29 ms |
|                   | **UOV-Is** (96 B sig, 402 KiB pk) / **UOV-Ip** (135 B sig, 314 KiB pk) | 265.9 µs / 190.0 µs | 9.5 µs / 5.8 µs | **5.2 µs** / **4.4 µs** | 1.35 ms / 1.34 ms | 1.34 ms / 1.34 ms |
| **EPYC 9255** | FN-DSA-512 / ML-DSA-44 / ML-DSA-44 (VG) / FAEST-EM-128s (`libfaest`) | 4.45 ms / 12.5 µs / 8.1 µs / 0.3 µs | 127.3 µs / 46.7 µs / 27.6 µs / 450.7 µs | 25.7 µs / 14.4 µs / 8.8 µs / 323.6 µs | 2.34 ms / 1.89 ms / 1.73 ms / 1.72 ms | 2.24 ms / 1.86 ms / 1.71 ms / 1.62 ms |
|               | **UOV-Is** (96 B sig, 402 KiB pk) / **UOV-Ip** (135 B sig, 314 KiB pk) | 338.9 µs / 240.1 µs | 12.0 µs / 7.4 µs | **6.3 µs** / **5.5 µs** | 1.70 ms / 1.69 ms | 1.69 ms / 1.69 ms |

### Pre-quantum baselines beside BLINCS (64 B & 1 MiB, same 7 hosts)

| Machine | Scheme | KeyGen | Sign 64 B | Verify 64 B | Sign 1 MiB | Verify 1 MiB |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** | **BLINCS** | 10.42 ms | 1.72 ms | **11.72 µs** | 2.14 ms | **149.22 µs** |
|    | Ed25519 (VG) | 3.23 µs | 3.44 µs | 15.89 µs | 855.17 µs | 441.89 µs |
|    | ECDSA P-256 (VG) | 3.65 µs | 5.18 µs | 17.45 µs | 289.36 µs | 301.65 µs |
|    | ECDSA secp256k1 | 16.76 µs | 20.42 µs | 12.24 µs | 304.68 µs | 296.63 µs |
|    | RSA-2048 (VG) | 32.20 ms | 235.82 µs | 6.58 µs | 520.57 µs | 291.06 µs |
| **Apple M4** | **BLINCS** | 12.17 ms | 1.99 ms | **13.06 µs** | 2.48 ms | **169.70 µs** |
|    | Ed25519 (VG) | 3.55 µs | 3.82 µs | 18.77 µs | 969.05 µs | 501.30 µs |
|    | ECDSA P-256 (VG) | 4.31 µs | 6.08 µs | 19.55 µs | 314.03 µs | 327.34 µs |
|    | ECDSA secp256k1 | 19.03 µs | 23.06 µs | 13.66 µs | 330.82 µs | 321.58 µs |
|    | RSA-2048 (VG) | 34.89 ms | 271.29 µs | 7.52 µs | 560.66 µs | 315.63 µs |
| **Ryzen 7 9700X** | **BLINCS** | 3.88 ms | 626.80 µs | **5.49 µs** | 816.87 µs | **66.33 µs** |
|    | Ed25519 (VG) | 2.28 µs | 2.58 µs | 11.54 µs | 1.38 ms | 701.07 µs |
|    | ECDSA P-256 (VG) | 4.19 µs | 5.64 µs | 18.58 µs | 395.05 µs | 407.69 µs |
|    | ECDSA secp256k1 | 20.33 µs | 23.59 µs | 19.26 µs | 412.55 µs | 408.66 µs |
|    | RSA-2048 (VG) | 34.54 ms | 138.12 µs | 5.00 µs | 526.55 µs | 394.02 µs |
| **EPYC 9255** | **BLINCS** | 4.87 ms | 786.82 µs | **6.87 µs** | 1.02 ms | **82.00 µs** |
|    | Ed25519 (VG) | 2.87 µs | 3.24 µs | 14.48 µs | 1.75 ms | 886.59 µs |
|    | ECDSA P-256 (VG) | 5.28 µs | 7.13 µs | 24.07 µs | 500.04 µs | 516.92 µs |
|    | ECDSA secp256k1 | 25.73 µs | 29.81 µs | 24.13 µs | 522.71 µs | 517.50 µs |
|    | RSA-2048 (VG) | 40.89 ms | 172.89 µs | 6.32 µs | 666.54 µs | 499.45 µs |
| **Xeon Gold 6330** | **BLINCS** | 16.31 ms | 2.61 ms | **19.50 µs** | 3.40 ms | **278.18 µs** |
|    | Ed25519 (VG) | 9.18 µs | 10.35 µs | 37.20 µs | 5.89 ms | 2.91 ms |
|    | ECDSA P-256 (VG) | 17.92 µs | 23.60 µs | 53.03 µs | 1.41 ms | 1.48 ms |
|    | ECDSA secp256k1 | 81.89 µs | 98.40 µs | 63.67 µs | 1.47 ms | 1.44 ms |
|    | RSA-2048 (VG) | 118.66 ms | 441.89 µs | 16.54 µs | 1.82 ms | 1.39 ms |
| **2× EPYC 7443** | **BLINCS** | 16.18 ms | 2.57 ms | **15.17 µs** | 3.20 ms | **226.58 µs** |
|    | Ed25519 (VG) | 7.02 µs | 7.52 µs | 27.86 µs | 2.46 ms | 1.25 ms |
|    | ECDSA P-256 (VG) | 8.91 µs | 10.93 µs | 39.10 µs | 558.95 µs | 586.74 µs |
|    | ECDSA secp256k1 | 39.74 µs | 46.21 µs | 33.36 µs | 593.81 µs | 581.64 µs |
|    | RSA-2048 (VG) | 56.54 ms | 572.00 µs | 14.59 µs | 1.12 ms | 562.82 µs |
| **AmpereOne (VM)** | **BLINCS** | 41.64 ms | 6.64 ms | **36.00 µs** | 8.68 ms | **710.27 µs** |
|    | Ed25519 (VG) | 9.82 µs | 10.26 µs | 49.56 µs | 1.73 ms | 908.93 µs |
|    | ECDSA P-256 (VG) | 9.95 µs | 13.69 µs | 47.82 µs | 447.21 µs | 479.92 µs |
|    | ECDSA secp256k1 | 47.68 µs | 56.03 µs | 37.53 µs | 505.87 µs | 486.83 µs |
|    | RSA-2048 (VG) | 86.41 ms | 837.88 µs | 23.09 µs | 1.27 ms | 453.44 µs |

`ECDSA secp256k1` signs a 32-byte digest, so the harness takes SHA-256 of the message (with the CPU's SHA instructions where present) inside its timed sign and verify. `RSA-2048` key generation searches for primes, so single runs vary widely; the table gives the median.

### Key takeaways
- **Why BLINCS (`PID = 0x67`):** Conservative, strictly `CR`-free and `SM-DSPR`-free hash-only security built purely on literal unmodified standard BLAKE3 `keyed_hash` (`t = 0`, `129.24 b` exact multi-user FORS security at `U = 10^{15}`, `99.28 b` at `100×` overuse), 64-byte verifying keys (`P || root32`), 7,632 B signatures (`-2.9%` smaller than `SLH-DSA-128s`), zero grinding loops (`p99 ≈ mean`), zero ROM lookup tables, fast KeyGen (`3.88 ms` Zen 5 / `10.42 ms` Apple M6, `64 KiB` cache), and sub-millisecond signing on Zen 5 (`627 µs` 9700X).
- **vs pre-quantum baselines:** On 64 B verify, `BLINCS` beats `Ed25519 (VG)`, `ECDSA P-256 (VG)`, and `ECDSA secp256k1` on **all seven machines** (`1.36×–2.11× (faster)` than `Ed25519 (VG)`), and beats `RSA-2048 (VG)` on 1 MiB verify across all six bare-metal hosts (`1.95×–6.09× (faster)`). Pre-quantum schemes remain far smaller and sign faster.
- **vs lattices:** `BLINCS` beats `ML-DSA-44 (VG)` on 64 B verify on Zen 5 (`1.27×–1.28× (faster)`), beats or matches `FN-DSA-512` across 6/7 hosts (`1.01×–3.75× (faster)`), and verifies **1 MiB** `4.43×–27.29× (faster)` than every lattice scheme across all seven hosts; lattice schemes sign and generate keys much faster and carry smaller signatures.
- **vs NIST SLH-DSA & leanSPHINCS:** `BLINCS` is smaller on the wire (`7,632 B` vs `7,856 B` `SLH-DSA-128s` and `17,088 B` `SLH-DSA-128f`), signs **`53.2×–143.6× (faster)`** than `SLH-DSA-128s` and **`2.60×–6.94× (faster)`** than `SLH-DSA-128f`, and verifies 64 B **`13.7×–21.9× (faster)`** than `SLH-DSA-128s` and **`36.4×–63.3× (faster)`** than `SLH-DSA-128f` across all seven machines.

## ARM Cortex-M Comparison (Pre-Helium M4F/M33 & Cortex-M55 Helium MVE)

Full interactive comparison in Section 6 of the [live map](https://servil-software-factory.github.io/bench-sigs/) and [PDF report](https://servil-software-factory.github.io/bench-sigs/bench-sigs-report.pdf):
- **Direct hardware ground truth (`mupq/pqm4` STM32F407VG @ 168 MHz):** `ML-DSA-44`, `FN-DSA-512`, `SLH-DSA-128s`, `SLH-DSA-128f`.
- **Z3-proved & QEMU-verified Thumb-2 scalar kernels (`blake3-servil-core`):** `BLINCS` (`PID = 0x67`, `893.9` mean single-block compressions for Verify, `195,377` Sign, `1,253,376` KeyGen) brings pre-Helium Cortex-M4/M33 Verify to **`731k` cycles (`4.35 ms` @ 168 MHz — `1.95× (faster)` than `pqm4` `ML-DSA-44`, `45× (faster)` than `pqm4` `SLH-DSA-128s`)**, Sign to **`153.2M` cycles (`0.91 s` @ 168 MHz / `1.53 s` @ 100 MHz)**, and full KeyGen to **`970.7M` cycles (`5.78 s` @ 168 MHz / `9.71 s` @ 100 MHz — over `11× (faster)` than `0x63`)**.
- **Bare-metal `thumbv8m.main-none-eabihf` linked ELFs (`-C opt-level=s`, LTO, zero heap, zero ROM tables, `0 B` data, `4 B` bss):** `BLINCS` `blincs-verify::verify` full linked ELF is **35.9 KiB M33 / 70.3 KiB M55** (incl. `blake3-servil-core` asm & self-test, `5.9 KiB` M55 peak stack), `verify_streaming` is **39.1 KiB M33 / 73.4 KiB M55** (interleaved forward pass), `#![no_std]` `CompactSignet` KeyGen ELF is **34.6 KiB M33 / 68.9 KiB M55** (`4 KiB` Flash cache), and Sign ELF is **52.9 KiB M33 / 87.2 KiB M55**.
- **Helium MVE (Cortex-M55 @ 400 MHz):** 4-lane 32-bit MVE (`blake3_mve_thumbv8m.S`) lifts `BLINCS` to **1.55 ms Verify** (`618k` cyc), **0.33 s Sign** (`131.9M` cyc), and **2.11 s KeyGen** (`843.9M` cyc).

## Reproducing

```sh
git clone https://github.com/servil-software-factory/bench-sigs.git && cd bench-sigs
sh tools/fetch_deps.sh
BENCH_SIGS_DEPS="$PWD/deps" cargo build --release --locked
./target/release/bench-sigs --self-test
for c in blincs_128 bonsai_regular bonsai_custody leansphincs slh_dsa_sha2_128s slh_dsa_sha2_128f fndsa512 mldsa44 mldsa44_vg faest_em_128s_libfaest faest_em_128s uov_is uov_ip ed25519_vg ecdsa_p256_vg ecdsa_secp256k1 rsa2048_vg; do
  ./target/release/bench-sigs --contender "$c" --when-quiet
done
```

Raw 7-host TSVs, `SHA256SUMS`, and `BLAKE3SUMS` live in [`results/2026-12-16-uov/`](results/2026-12-16-uov/).

---

## Appendix: Reproducibility & Source Provenance

Every benchmarked codebase and supporting artifact is pinned below by upstream URL, version/branch, 40-hex Git commit, and canonical **BLAKE3** source archive hash (`git archive --format=tar <commit> | b3sum`).

| Codebase / Artifact | Version / Branch | Upstream URL & Git Commit | BLAKE3 Source Hash (`git archive \| b3sum`) |
|---|---|---|---|
| **BLINCS (`PID = 0x67`)** | `0.1.0` (`feat/blincs-0x67`) | [`github.com/devonjonte/signet`](https://github.com/devonjonte/signet/tree/1fe5e78086a08e4c74cd3c0517689865bf3a4196) · `1fe5e78086a08e4c74cd3c0517689865bf3a4196` | `6eafcf539b73c407810c8667ef1975245009e290671c3b406252a3518ae74f9c` |
| **blake3-servil-core (Z3-proved standard `t = 0` `Packed<8/24/40>` + `chain24_addr8`)** | `feat/opt4-packed-8-24-40` (`115/115` new Z3 proofs green) | [`github.com/devonjonte/BLAKE3`](https://github.com/devonjonte/BLAKE3/tree/9866417c98e30b9b3e1a2bee172722242201a8dc) · `9866417c98e30b9b3e1a2bee172722242201a8dc` | `0f72ae356933dc2be3c7f247c5297a66ea12cf66aff9fcffa45ea7334263f971` |
| **blake3-servil-core (Cortex-M barrel-shifter + chain)** | `PR #620` (`opt/thumbv8m-ldr-and-w36`) | [`github.com/devonjonte/BLAKE3`](https://github.com/devonjonte/BLAKE3/tree/b53f6d86408742574de5a9b20179c43c2caac32e) · `b53f6d86408742574de5a9b20179c43c2caac32e` | `7d541f0259be253a6923763e500fe43ad86df4df52c42ceec99600178796dbd4` |
| **Bonsai (Regular & Custody)** | `zpq-blake2-160 0.4.0` (unreleased `main`, PR #40; `default-features=false, features=["sign"]`) | [`github.com/valargroup/bonsai`](https://github.com/valargroup/bonsai/commit/55798ebb147b4293c4d7708e15b458645a407941) · `55798ebb147b4293c4d7708e15b458645a407941` | `bcd833a420127b3be6b21a0c178b431898b4bef707934918aea84c5960a333ea` |
| **Bonsai (historical SHA-2 Keystone 3 M4)** | `0.1.0` (`PR #15`, `adam/keystone-sha512-asm`) | [`github.com/valargroup/bonsai`](https://github.com/valargroup/bonsai/commit/db950b52933c726dc52ad6c4ae324eba922e8c7d) · `db950b52933c726dc52ad6c4ae324eba922e8c7d` | `94b4d0075f7757a353bd46c43ce3d9aead3b65dbb76b1b3ab55fc3ba9facc52a` |
| **leanSPHINCS** | `leansphincs-layered 0.1.0` (`main`; EthLib PR #152 parameters; `default-features=false`) | [`github.com/partylikeits1983/leanSPHINCS`](https://github.com/partylikeits1983/leanSPHINCS/commit/8c06e0dd19b6025b3a98ad159099a4dd7d089905) · `8c06e0dd19b6025b3a98ad159099a4dd7d089905` | `4c65a79ae9126046e2475fa6e60090420293e392783207684f39b5576311df0b` |
| **SLH-DSA-128s & 128f** | `sphincsplus` master | [`github.com/sphincs/sphincsplus`](https://github.com/sphincs/sphincsplus/tree/7ec789ace6874d875f4bb84cb61b81155398167e) · `7ec789ace6874d875f4bb84cb61b81155398167e` | `752d4a6809ac304e53a3a34dc8629c1fe08d178e453c445487d23aafa77c03ec` |
| **FN-DSA-512 (Falcon-512)** | `PQClean` master | [`github.com/PQClean/PQClean`](https://github.com/PQClean/PQClean/tree/0586a824fc0d49df0b6b6e9179d8d15d06d0974f) · `0586a824fc0d49df0b6b6e9179d8d15d06d0974f` | `963e93b5b270a26d310a51315b9004498a1c820ed756b00392672f437a6d45ba` |
| **ML-DSA-44 (`mldsa-native`)** | `v2.1.0` | [`github.com/pq-code-package/mldsa-native`](https://github.com/pq-code-package/mldsa-native/tree/c9999d77599a9f0f0281ad745ad59a83f177b22c) · `c9999d77599a9f0f0281ad745ad59a83f177b22c` | `1ecc48438eab906b00f808196fb90400ff9a4435d251b5a417f14f9f4bd09985` |
| **ML-DSA-44, Ed25519, ECDSA P-256, RSA-2048 (`verified-garbage`)** | `main` | [`github.com/pyca/verified-garbage`](https://github.com/pyca/verified-garbage/tree/ca960e35dc7d360654daab8d593d1396a9f6dfcb) · `ca960e35dc7d360654daab8d593d1396a9f6dfcb` | `cd52d03c1224202715f474134a83d8654595293bca78dbaf3f2356bee06b9412` |
| **FAEST-EM-128s (`libfaest`)** | `main` (`15018b7`) | [`github.com/jedisct1/libfaest`](https://github.com/jedisct1/libfaest/tree/15018b708fcc28f9698b6b8c86ed7306798b7d51) · `15018b708fcc28f9698b6b8c86ed7306798b7d51` | `ad49030f2ec0fe70b792676abac6af34b11597a8b8934a2ddd1f42789e9a4a48` |
| **FAEST-EM-128s (`faest-arch-opt`)** | `v3.0.0` | [`github.com/faest-sign/faest-arch-opt`](https://github.com/faest-sign/faest-arch-opt/tree/1d8330979cb467c54edac43ffe695da249fa3417) · `1d8330979cb467c54edac43ffe695da249fa3417` | `ef2e8417736ffa62c2d6652e82a495d8ffe69c46a206572c59169939e53311e5` |
| **UOV-Is & UOV-Ip (`uov-signatures`)** | `uov-signatures 0.9.0` from crates.io (`.crate` SHA-256 `b02207d444a731ab59635c3717b2b6e4a7f3acd67ee0301d913d901aef5f422f`) | [`github.com/jedisct1/rust-uov`](https://github.com/jedisct1/rust-uov/tree/77f4b6a73f6b0468a52ccb29d0a4712dc82a7126) · `77f4b6a73f6b0468a52ccb29d0a4712dc82a7126` | `94acb7c2981c7d7c8f82cba38edb990d615c0a0d6aba82812382117999fed9bf` |
| **Ed25519, ECDSA P-256 (`ring`)** | `ring 0.17.14` from crates.io (`.crate` SHA-256 `a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7`) | [`github.com/briansmith/ring`](https://github.com/briansmith/ring/commit/2723abbca9e83347d82b056d5b239c6604f786df) · `2723abbca9e83347d82b056d5b239c6604f786df` | `32243fdb313430f742b18c45e0c69ff0601865bc6389d5d2340fb132599f4d5f` |
| **RSA-2048 (OpenSSL)** | `OpenSSL 3.6.3`, built from openssl-src 300.6.1+3.6.3 (crates.io .crate SHA-256 46eb8fb9fb3b61ce1c0f8a026c4c1a0714d3a9e138e7fbde78753ce2babc3846) through openssl 0.10.82 | [`github.com/openssl/openssl`](https://github.com/openssl/openssl/commit/aae016bfd52fcad2bc9657c2c782cfdf73b1ed5f) · `aae016bfd52fcad2bc9657c2c782cfdf73b1ed5f` | `747634333050a661f01efeb4b4bad4758e75886aeb6357cd7fe74f230fdb253a` |
| **ECDSA secp256k1 (`secp256k1`)** | `secp256k1 0.33.1` from crates.io (`.crate` SHA-256 `d7f404a8dab7a7a5a631e741d8699aa9c8e1d689fc26ccf897c7187565490b69`; libsecp256k1 `6e2c8bc4ecdc` via `secp256k1-sys 0.14.1`) | [`github.com/rust-bitcoin/rust-secp256k1`](https://github.com/rust-bitcoin/rust-secp256k1/commit/8820a6e310be639d27ded9e3cc9bf3895fde545a) · `8820a6e310be639d27ded9e3cc9bf3895fde545a` | `f41c99abc14a746965d8909596ec7152fb53439819a5f656d913d441e6ab4f59` |
| **XKCP (Keccak)** | pinned by `faest-arch-opt` | [`github.com/XKCP/XKCP`](https://github.com/XKCP/XKCP/tree/eb5244d6b95fb1c434b211bac293093e18aa8fd1) · `eb5244d6b95fb1c434b211bac293093e18aa8fd1` | `430c85df9b5eb1527193a467d6ff5724e36b771e481c699fdb5a672b016689e5` |
| **`bench-hashes` `clocks` crate** | `next` | [`github.com/servil-software-factory/bench-hashes`](https://github.com/servil-software-factory/bench-hashes/tree/523e5c96126cf9cc2767e50095bf9e2abbf27abf) · `523e5c96126cf9cc2767e50095bf9e2abbf27abf` | `42d059ccfc582d5372f642e692cb0d322135703d1012dc3f03f373015f9ceeca` |
| **`mupq/pqm4` `benchmarks.csv`** | master (fetched 2026-12-04) | [`github.com/mupq/pqm4`](https://github.com/mupq/pqm4) · `benchmarks.csv` | `f8be8dbe43e42b1d6e9e53647db61ac1f69b8645a366ca78ed014f71359186c6` |

## License

Dual-licensed at your option under **MIT**, **Apache-2.0**, or **TGPPL-1.0**, with **BOSL-1.0** for documentation.
