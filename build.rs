use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let deps_dir = env::var("BENCH_SIGS_DEPS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/home/agent/bench-sigs-deps"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();

    println!("cargo:rerun-if-env-changed=BENCH_SIGS_DEPS");
    println!("cargo:rerun-if-changed=csrc/mldsa44_wrap.c");
    println!("cargo:rerun-if-changed=csrc/faest_em_128s_wrap.cpp");
    println!("cargo:rerun-if-changed=csrc/slhdsa_sha2_128s_wrap.c");
    println!("cargo:rerun-if-changed=csrc/slhdsa_sha2_128f_wrap.c");
    println!("cargo:rerun-if-changed=csrc/fndsa512_wrap.c");

    build_mldsa44(&deps_dir, &arch);
    build_faest_em_128s(&deps_dir, &out_dir, &arch);
    build_slhdsa_sha2_128s(&deps_dir, &arch);
    build_slhdsa_sha2_128f(&deps_dir, &out_dir, &arch);
    build_fndsa512(&deps_dir, &arch);
}

fn new_cc(cpp: bool) -> cc::Build {
    let mut b = cc::Build::new();
    if cpp {
        b.cpp(true);
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let env_key = if cpp { "CXX" } else { "CC" };
        if env::var_os(env_key).is_none() {
            let name = if cpp { "clang++.exe" } else { "clang.exe" };
            let llvm = PathBuf::from(r"C:\Program Files\LLVM\bin").join(name);
            if llvm.exists() {
                b.compiler(llvm);
            } else {
                b.compiler(if cpp { "clang++" } else { "clang" });
            }
        }
    }
    b
}

fn find_python() -> Option<&'static str> {
    for cand in ["python3", "python"] {
        if Command::new(cand).arg("--version").output().is_ok_and(|o| o.status.success()) {
            return Some(cand);
        }
    }
    None
}

fn build_mldsa44(deps_dir: &Path, arch: &str) {
    let mono = deps_dir.join("mldsa-native/examples/monolithic_build_native");
    let mld_dir = mono.join("mldsa_native");

    let mut b = new_cc(false);
    b.opt_level(3)
        .flag("-std=c99")
        .flag("-fomit-frame-pointer")
        .define("MLD_CONFIG_PARAMETER_SET", "44")
        .include(&mld_dir)
        .include(&mono)
        .file(mld_dir.join("mldsa_native.c"))
        .file(mld_dir.join("mldsa_native_asm.S"))
        .file("csrc/mldsa44_wrap.c");

    if arch == "x86_64" {
        b.flag("-march=native");
    } else if arch == "aarch64" {
        b.flag("-march=armv8-a");
    }
    b.compile("mldsa44_native");
}

fn build_faest_em_128s(deps_dir: &Path, out_dir: &Path, arch: &str) {
    let faest = deps_dir.join("faest-arch-opt");
    let xkcp = deps_dir.join("xkcp");
    let crt_dir = out_dir.join("faest_crt");
    fs::create_dir_all(&crt_dir).unwrap();

    // Generate only the 128s CRT table (~1s) needed by faest::v3::faest_em_128_s.
    let json_path = crt_dir.join("crt_constants_128s.json");
    let cpp_path = crt_dir.join("crt_constants_128s.cpp");
    let hpp_path = crt_dir.join("crt_constants_128s.hpp");
    let gen_hdr = crt_dir.join("generated_crt_constants.hpp");
    if !cpp_path.exists() || !hpp_path.exists() {
        let pregen_cpp = deps_dir.join("faest_crt/crt_constants_128s.cpp");
        let pregen_hpp = deps_dir.join("faest_crt/crt_constants_128s.hpp");
        if pregen_cpp.exists() && pregen_hpp.exists() {
            fs::copy(&pregen_cpp, &cpp_path).unwrap();
            fs::copy(&pregen_hpp, &hpp_path).unwrap();
        } else {
            let py = find_python().expect("python3/python (or pre-generated BENCH_SIGS_DEPS/faest_crt) required");
            let st = Command::new(py)
                .arg(faest.join("tools/vole_mult_tables.py"))
                .args(["--preset", "128s", "--out"])
                .arg(&json_path)
                .status()
                .expect("python vole_mult_tables.py");
            assert!(st.success(), "vole_mult_tables.py failed");

            let cpp_out = Command::new(py)
                .arg(faest.join("tools/gen_crt_tables.py"))
                .arg(&json_path)
                .output()
                .expect("gen_crt_tables.py cpp");
            assert!(cpp_out.status.success(), "gen_crt_tables.py cpp failed");
            fs::write(&cpp_path, cpp_out.stdout).unwrap();

            let hpp_out = Command::new(py)
                .arg(faest.join("tools/gen_crt_tables.py"))
                .arg("--header")
                .arg(&json_path)
                .output()
                .expect("gen_crt_tables.py header");
            assert!(hpp_out.status.success(), "gen_crt_tables.py header failed");
            fs::write(&hpp_path, hpp_out.stdout).unwrap();
        }
    }
    fs::write(&gen_hdr, "#include \"crt_constants_128s.hpp\"\n").unwrap();

    let mut xkcp_incs = Vec::new();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") && arch == "x86_64" {
        // XKCP's KeccakP-1600-AVX2.s uses SysV x86-64 ABI and guards FORCE_SYSV
        // behind `#ifdef __MINGW32__`; enable it for Windows Clang too so the
        // AVX2 assembly links cleanly under MSVC target with Clang.
        let win_inc = out_dir.join("xkcp_win_inc");
        fs::create_dir_all(&win_inc).unwrap();
        let hdr_src = fs::read_to_string(xkcp.join("lib/low/KeccakP-1600/AVX2/KeccakP-1600-AVX2.h")).unwrap();
        let hdr_patched = hdr_src.replace(
            "#ifdef __MINGW32__",
            "#if defined(__MINGW32__) || (defined(_WIN32) && defined(__clang__))",
        );
        fs::write(win_inc.join("KeccakP-1600-AVX2.h"), hdr_patched).unwrap();
        xkcp_incs.push(win_inc);
    }
    xkcp_incs.extend([
        xkcp.clone(),
        xkcp.join("lib/common"),
        xkcp.join("lib/high/Keccak"),
        xkcp.join("lib/high/Keccak/FIPS202"),
        xkcp.join("lib/low/common"),
        xkcp.join("lib/low/KeccakP-1600/common"),
    ]);
    let mut xkcp_srcs = vec![
        xkcp.join("lib/high/Keccak/FIPS202/KeccakHash.c"),
        xkcp.join("lib/high/Keccak/KeccakSponge.c"),
        faest.join("sha3/KeccakHash-times4.c"),
        faest.join("sha3/KeccakSponge-times4.c"),
    ];
    if arch == "x86_64" {
        xkcp_incs.extend([
            xkcp.join("lib/low/KeccakP-1600/AVX2"),
            xkcp.join("lib/low/KeccakP-1600/AVX2/SnP"),
            xkcp.join("lib/low/KeccakP-1600-times4/AVX2"),
            xkcp.join("lib/low/KeccakP-1600-times4/AVX2/SnP"),
        ]);
        let asm_src = if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            let win_asm = out_dir.join("xkcp_win_inc/KeccakP-1600-AVX2.s");
            let orig = fs::read_to_string(xkcp.join("lib/low/KeccakP-1600/AVX2/KeccakP-1600-AVX2.s")).unwrap();
            fs::write(&win_asm, format!(".set old_gas_syntax, 1\n{orig}")).unwrap();
            win_asm
        } else {
            xkcp.join("lib/low/KeccakP-1600/AVX2/KeccakP-1600-AVX2.s")
        };
        xkcp_srcs.extend([
            asm_src,
            xkcp.join("lib/low/KeccakP-1600-times4/AVX2/KeccakP-1600-times4-AVX2.c"),
        ]);
    } else {
        xkcp_incs.extend([
            xkcp.join("lib/low/KeccakP-1600/plain-64bits"),
            xkcp.join("lib/low/KeccakP-1600/plain-64bits/SnP"),
            xkcp.join("lib/low/KeccakP-1600-times4/fallback-on1"),
        ]);
        xkcp_srcs.extend([
            xkcp.join("lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c"),
            xkcp.join("lib/low/KeccakP-1600-times4/fallback-on1/KeccakP-1600-times4-on1.c"),
        ]);
    }

    let mut cppb = new_cc(true);
    cppb.opt_level(3)
        .flag("-std=c++23")
        .flag("-Wno-psabi")
        .define("NDEBUG", None)
        .include(&faest)
        .include(&crt_dir);
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        cppb.file(faest.join("aes.cpp"));
    }
    cppb.file(faest.join("polynomials_constants.cpp"))
        .file(&cpp_path)
        .file("csrc/faest_em_128s_wrap.cpp");
    for inc in &xkcp_incs {
        cppb.include(inc);
    }
    if arch == "x86_64" {
        cppb.flag("-march=native");
    } else if arch == "aarch64" {
        cppb.flag("-march=armv8.2-a+crypto");
    }
    cppb.compile("faest_em_128s");

    let mut cb = new_cc(false);
    cb.opt_level(3).define("NDEBUG", None).include(&faest);
    for inc in &xkcp_incs {
        cb.include(inc);
    }
    for src in &xkcp_srcs {
        cb.file(src);
    }
    if arch == "x86_64" {
        cb.flag("-march=native");
    } else if arch == "aarch64" {
        cb.flag("-march=armv8.2-a+crypto");
    }
    cb.compile("xkcp_faest");
}

fn build_slhdsa_sha2_128s(deps_dir: &Path, arch: &str) {
    let spx = deps_dir.join("sphincsplus");
    let mut b = new_cc(false);
    b.opt_level(3)
        .flag("-std=c99")
        .flag("-fomit-frame-pointer")
        .define("PARAMS", "sphincs-sha2-128s");

    if arch == "x86_64" {
        let dir = spx.join("sha2-avx2");
        b.flag("-march=native").include(&dir);
        for f in [
            "hash_sha2.c",
            "hash_sha2x8.c",
            "thash_sha2_simple.c",
            "thash_sha2_simplex8.c",
            "sha2.c",
            "sha256x8.c",
            "sha512x4.c",
            "sha256avx.c",
            "address.c",
            "merkle.c",
            "wots.c",
            "utils.c",
            "utilsx8.c",
            "fors.c",
            "sign.c",
        ] {
            b.file(dir.join(f));
        }
    } else {
        let dir = spx.join("ref");
        b.include(&dir);
        for f in [
            "hash_sha2.c",
            "thash_sha2_simple.c",
            "sha2.c",
            "address.c",
            "merkle.c",
            "wots.c",
            "wotsx1.c",
            "utils.c",
            "utilsx1.c",
            "fors.c",
            "sign.c",
        ] {
            b.file(dir.join(f));
        }
    }
    b.file("csrc/slhdsa_sha2_128s_wrap.c");
    b.compile("slhdsa_sha2_128s");
}

fn build_slhdsa_sha2_128f(deps_dir: &Path, out_dir: &Path, arch: &str) {
    let spx = deps_dir.join("sphincsplus");
    let src_dir = if arch == "x86_64" {
        spx.join("sha2-avx2")
    } else {
        spx.join("ref")
    };
    let inc_root = out_dir.join("spx128f_inc");
    let params_dir = inc_root.join("params");
    fs::create_dir_all(&params_dir).unwrap();

    let orig_params = fs::read_to_string(src_dir.join("params/params-sphincs-sha2-128f.h")).unwrap();
    let patched_params = orig_params
        .replace("#define SPX_NAMESPACE(s) SPX_##s", "#define SPX_NAMESPACE(s) SPX128F_##s")
        .replace("#include \"../sha2_offsets.h\"", "#include \"sha2_offsets.h\"");

    let ns_hdr = inc_root.join("spx128f_ns.h");
    fs::write(
        &ns_hdr,
        format!(
            r#"{patched_params}
#define crypto_sign spx128f_crypto_sign
#define crypto_sign_bytes spx128f_crypto_sign_bytes
#define crypto_sign_keypair spx128f_crypto_sign_keypair
#define crypto_sign_open spx128f_crypto_sign_open
#define crypto_sign_publickeybytes spx128f_crypto_sign_publickeybytes
#define crypto_sign_secretkeybytes spx128f_crypto_sign_secretkeybytes
#define crypto_sign_seedbytes spx128f_crypto_sign_seedbytes
#define crypto_sign_seed_keypair spx128f_crypto_sign_seed_keypair
#define crypto_sign_signature spx128f_crypto_sign_signature
#define crypto_sign_verify spx128f_crypto_sign_verify
#define sha256 spx128f_sha256
#define sha256_final8x spx128f_sha256_final8x
#define sha256_inc_blocks spx128f_sha256_inc_blocks
#define sha256_inc_finalize spx128f_sha256_inc_finalize
#define sha256_inc_init spx128f_sha256_inc_init
#define sha256_init8x spx128f_sha256_init8x
#define sha256_transform8x spx128f_sha256_transform8x
#define sha512 spx128f_sha512
#define sha512_inc_blocks spx128f_sha512_inc_blocks
#define sha512_inc_finalize spx128f_sha512_inc_finalize
#define sha512_inc_init spx128f_sha512_inc_init
#define transpose spx128f_transpose
"#
        ),
    )
    .unwrap();

    let mut b = new_cc(false);
    b.opt_level(3)
        .flag("-std=c99")
        .flag("-fomit-frame-pointer")
        .flag("-include")
        .flag(ns_hdr.to_str().unwrap())
        .define("PARAMS", "sphincs-sha2-128f")
        .include(&inc_root)
        .include(&src_dir);

    if arch == "x86_64" {
        b.flag("-march=native");
        for f in [
            "hash_sha2.c",
            "hash_sha2x8.c",
            "thash_sha2_simple.c",
            "thash_sha2_simplex8.c",
            "sha2.c",
            "sha256x8.c",
            "sha512x4.c",
            "sha256avx.c",
            "address.c",
            "merkle.c",
            "wots.c",
            "utils.c",
            "utilsx8.c",
            "fors.c",
            "sign.c",
        ] {
            b.file(src_dir.join(f));
        }
    } else {
        for f in [
            "hash_sha2.c",
            "thash_sha2_simple.c",
            "sha2.c",
            "address.c",
            "merkle.c",
            "wots.c",
            "wotsx1.c",
            "utils.c",
            "utilsx1.c",
            "fors.c",
            "sign.c",
        ] {
            b.file(src_dir.join(f));
        }
    }
    b.file("csrc/slhdsa_sha2_128f_wrap.c");
    b.compile("slhdsa_sha2_128f");
}

fn build_fndsa512(deps_dir: &Path, arch: &str) {
    let pqc = deps_dir.join("pqclean-falcon512");
    let common = pqc.join("common");
    let impl_dir = if arch == "x86_64" {
        pqc.join("crypto_sign/falcon-padded-512/avx2")
    } else if arch == "aarch64" {
        pqc.join("crypto_sign/falcon-padded-512/aarch64")
    } else {
        pqc.join("crypto_sign/falcon-padded-512/clean")
    };

    let mut b = new_cc(false);
    b.opt_level(3)
        .flag("-std=c99")
        .flag("-fomit-frame-pointer")
        .include(&common)
        .include(&impl_dir)
        .file(common.join("fips202.c"))
        .file("csrc/fndsa512_wrap.c");

    if arch == "x86_64" {
        b.flag("-march=native");
        for f in [
            "codec.c",
            "common.c",
            "fft.c",
            "fpr.c",
            "keygen.c",
            "pqclean.c",
            "rng.c",
            "sign.c",
            "vrfy.c",
        ] {
            b.file(impl_dir.join(f));
        }
    } else if arch == "aarch64" {
        for f in [
            "codec.c",
            "common.c",
            "fft.c",
            "fft_tree.c",
            "fpr.c",
            "keygen.c",
            "ntt.c",
            "ntt_consts.c",
            "poly_float.c",
            "poly_int.c",
            "pqclean.c",
            "rng.c",
            "sampler.c",
            "sign.c",
            "util.c",
            "vrfy.c",
        ] {
            b.file(impl_dir.join(f));
        }
    } else {
        for f in [
            "codec.c",
            "common.c",
            "fft.c",
            "fpr.c",
            "keygen.c",
            "pqclean.c",
            "rng.c",
            "sign.c",
            "vrfy.c",
        ] {
            b.file(impl_dir.join(f));
        }
    }
    b.compile("fndsa512_pqclean");
}
