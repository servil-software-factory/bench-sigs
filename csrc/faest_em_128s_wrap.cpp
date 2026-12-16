#ifdef _WIN32
#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <memory>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>
using ssize_t = ptrdiff_t;
static inline void* bench_win_aligned_alloc(size_t alignment, size_t size) {
    return _aligned_malloc(size, alignment);
}
namespace std {
using ::_aligned_free;
}
#define aligned_alloc bench_win_aligned_alloc
#define free _aligned_free
#endif

#include "faest.hpp"
#include "faest.inc"
#include "faest_keys.inc"
#include "owf_proof_key_sched.inc"
#include "owf_proof.inc"
#include "owf_proof_enc_v3.inc"
#include "small_vole.inc"
#include "vector_com.inc"
#include "vole_commit.inc"
#include "crt_vole_helpers.inc"
#include <cstddef>
#include <cstdint>
#include <cstring>

#ifdef _WIN32
#include "aes.cpp"
#endif

using P = faest::v3::faest_em_128_s;

extern "C" {
size_t bench_faest_pk_bytes(void) { return faest::FAEST_PUBLIC_KEY_BYTES<P>; }
size_t bench_faest_sk_bytes(void) { return faest::FAEST_SECRET_KEY_BYTES<P>; }
size_t bench_faest_sig_bytes(void) { return faest::FAEST_SIGNATURE_BYTES<P>; }

int bench_faest_keygen(uint8_t* pk, uint8_t* sk, const uint8_t* seed32) {
    std::memcpy(sk, seed32, faest::FAEST_SECRET_KEY_BYTES<P>);
    if ((sk[faest::FAEST_IV_BYTES<P>] & 0x3) == 0x3) {
        sk[faest::FAEST_IV_BYTES<P>] &= ~0x1;
    }
    return faest::faest_pubkey<P>(pk, sk) ? 0 : -1;
}

int bench_faest_sign(uint8_t* sig, const uint8_t* msg, size_t msg_len,
                     const uint8_t* sk, const uint8_t* rho, size_t rho_len) {
    return faest::faest_sign<P>(sig, msg, msg_len, sk, rho, rho_len) ? 0 : -1;
}

int bench_faest_verify(const uint8_t* sig, const uint8_t* msg, size_t msg_len, const uint8_t* pk) {
    return faest::faest_verify<P>(sig, msg, msg_len, pk) ? 0 : -1;
}
}
