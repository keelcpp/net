#include "x509.h"

#include "keel/bigint.h"
#include "keel/crypto/ct.h"
#include "keel/crypto/curve25519.h"
#include "keel/crypto/digest.h"
#include "keel/crypto/p256.h"
#include "keel/net/addr.h"
#include "keel/os_random.h"
#include "keel/time.h"

namespace keel::net::detail {

NativePrivateKey::~NativePrivateKey() noexcept {
    crypto::secure_zero(scalar.as_mut_ref());
}

namespace {

// ============================================================================
// ASN.1 DER Cursor (strict length bounds checking)
// ============================================================================
struct DerTlv {
    u8 tag = 0u;
    ByteRef value{};
    ByteRef full{};
};

struct DerCursor {
    const u8* ptr = nullptr;
    usize rem = 0u;

    explicit constexpr DerCursor(ByteRef b) noexcept : ptr(b.data()), rem(b.size()) {}

    [[nodiscard]] constexpr bool empty() const noexcept { return rem == 0u; }

    [[nodiscard]] bool next(DerTlv& out) noexcept {
        if (rem < 2u) return false;
        const u8* start = ptr;
        const u8 tag = ptr[0];
        const u8 len_b = ptr[1];
        usize hdr = 2u;
        usize val_len = 0u;
        if ((len_b & 0x80u) == 0u) {
            val_len = as<usize>(len_b);
        } else {
            const usize num_octs = as<usize>(len_b & 0x7Fu);
            if (num_octs == 0u || num_octs > 4u || rem < 2u + num_octs) return false;
            // Reject non-minimal DER length encoding.
            if (ptr[2] == 0u) return false;
            for (usize i = 0u; i < num_octs; ++i) {
                val_len = (val_len << 8u) | as<usize>(ptr[2u + i]);
            }
            if (val_len < 128u) return false;
            hdr = 2u + num_octs;
        }
        if (hdr > rem || val_len > rem - hdr) return false;
        out.tag = tag;
        out.value = ByteRef(ptr + hdr, val_len);
        out.full = ByteRef(start, hdr + val_len);
        ptr += hdr + val_len;
        rem -= hdr + val_len;
        return true;
    }

    [[nodiscard]] bool expect(u8 expected_tag, DerTlv& out) noexcept {
        if (!next(out)) return false;
        return out.tag == expected_tag;
    }
};

[[nodiscard]] bool bytes_eq(ByteRef a, ByteRef b) noexcept {
    if (a.size() != b.size()) return false;
    return a.empty() || mem_cmp(a.data(), b.data(), a.size()) == 0;
}

template <usize N>
[[nodiscard]] bool oid_eq(ByteRef oid, const u8 (&lit)[N]) noexcept {
    return oid.size() == N && mem_cmp(oid.data(), lit, N) == 0;
}

[[nodiscard]] char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? as<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] bool ascii_eq_icase(StringRef a, StringRef b) noexcept {
    if (a.size() != b.size()) return false;
    for (usize i = 0u; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    }
    return true;
}

[[nodiscard]] bool parse_dec_pair(const u8* p, usize& out) noexcept {
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return false;
    out = as<usize>(p[0] - '0') * 10u + as<usize>(p[1] - '0');
    return true;
}

// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
[[nodiscard]] i64 days_from_civil(i64 y, u32 m, u32 d) noexcept {
    y -= (m <= 2u) ? 1 : 0;
    const i64 era = (y >= 0 ? y : y - 399) / 400;
    const u64 yoe = as<u64>(y - era * 400);
    const u64 doy = (153ULL * (m > 2u ? m - 3u : m + 9u) + 2ULL) / 5ULL + d - 1ULL;
    const u64 doe = yoe * 365ULL + yoe / 4ULL - yoe / 100ULL + doy;
    return era * 146097LL + as<i64>(doe) - 719468LL;
}

[[nodiscard]] bool parse_asn1_time(const DerTlv& tlv, i64& out_unix_s) noexcept {
    const u8* p = tlv.value.data();
    const usize n = tlv.value.size();
    usize year = 0u, mon = 0u, day = 0u, hour = 0u, min = 0u, sec = 0u;
    if (tlv.tag == 0x17u) { // UTCTime: YYMMDDHHMMSSZ
        if (n != 13u || p[12] != 'Z') return false;
        usize yy = 0u;
        if (!parse_dec_pair(p + 0u, yy) || !parse_dec_pair(p + 2u, mon) ||
            !parse_dec_pair(p + 4u, day) || !parse_dec_pair(p + 6u, hour) ||
            !parse_dec_pair(p + 8u, min) || !parse_dec_pair(p + 10u, sec)) {
            return false;
        }
        year = (yy >= 50u) ? (1900u + yy) : (2000u + yy);
    } else if (tlv.tag == 0x18u) { // GeneralizedTime: YYYYMMDDHHMMSSZ
        if (n != 15u || p[14] != 'Z') return false;
        usize yh = 0u, yl = 0u;
        if (!parse_dec_pair(p + 0u, yh) || !parse_dec_pair(p + 2u, yl) ||
            !parse_dec_pair(p + 4u, mon) || !parse_dec_pair(p + 6u, day) ||
            !parse_dec_pair(p + 8u, hour) || !parse_dec_pair(p + 10u, min) ||
            !parse_dec_pair(p + 12u, sec)) {
            return false;
        }
        year = yh * 100u + yl;
    } else {
        return false;
    }
    if (mon < 1u || mon > 12u || day < 1u || day > 31u || hour > 23u || min > 59u || sec > 60u) {
        return false;
    }
    const i64 days = days_from_civil(as<i64>(year), as<u32>(mon), as<u32>(day));
    out_unix_s = days * 86400LL + as<i64>(hour) * 3600LL + as<i64>(min) * 60LL + as<i64>(sec);
    return true;
}

[[nodiscard]] ByteRef strip_leading_zero(ByteRef b) noexcept {
    while (b.size() > 1u && b[0] == 0u) {
        b = b.slice(1u);
    }
    return b;
}

// Well-known OID encodings (contents only, no tag/length).
constexpr u8 kOidEcPublicKey[]      = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u};
constexpr u8 kOidPrime256v1[]       = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u};
constexpr u8 kOidEd25519[]          = {0x2Bu, 0x65u, 0x70u};
constexpr u8 kOidRsaEncryption[]    = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x01u};
constexpr u8 kOidRsaPkcs1Sha256[]   = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu};
constexpr u8 kOidRsaPkcs1Sha384[]   = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Cu};
constexpr u8 kOidRsaPkcs1Sha512[]   = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Du};
constexpr u8 kOidRsaPss[]           = {0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Au};
constexpr u8 kOidEcdsaSha256[]      = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u};
constexpr u8 kOidEcdsaSha384[]      = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x03u};
constexpr u8 kOidEcdsaSha512[]      = {0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x04u};
constexpr u8 kOidSha256[]           = {0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u};
constexpr u8 kOidSha384[]           = {0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u};
constexpr u8 kOidSha512[]           = {0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x03u};
constexpr u8 kOidCommonName[]       = {0x55u, 0x04u, 0x03u};
constexpr u8 kOidSan[]              = {0x55u, 0x1Du, 0x11u};
constexpr u8 kOidBasicConstraints[] = {0x55u, 0x1Du, 0x13u};
constexpr u8 kOidKeyUsage[]         = {0x55u, 0x1Du, 0x0Fu};
constexpr u8 kOidExtKeyUsage[]      = {0x55u, 0x1Du, 0x25u};
constexpr u8 kOidEkuServerAuth[]    = {0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x01u};
constexpr u8 kOidEkuAny[]           = {0x55u, 0x1Du, 0x25u, 0x00u};

constexpr u8 kDigestInfoSha256[] = {
    0x30u, 0x31u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
    0x65u, 0x03u, 0x04u, 0x02u, 0x01u, 0x05u, 0x00u, 0x04u, 0x20u
};
constexpr u8 kDigestInfoSha384[] = {
    0x30u, 0x41u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
    0x65u, 0x03u, 0x04u, 0x02u, 0x02u, 0x05u, 0x00u, 0x04u, 0x30u
};
constexpr u8 kDigestInfoSha512[] = {
    0x30u, 0x51u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
    0x65u, 0x03u, 0x04u, 0x02u, 0x03u, 0x05u, 0x00u, 0x04u, 0x40u
};

// ============================================================================
// DER Encoder helpers (for self-signed certificate & ECDSA signature encoding)
// ============================================================================
void der_append_len(Array<u8>& out, usize len) {
    if (len < 128u) {
        out.push_back(as<u8>(len));
    } else if (len < 256u) {
        out.push_back(0x81u);
        out.push_back(as<u8>(len));
    } else if (len < 65536u) {
        out.push_back(0x82u);
        out.push_back(as<u8>((len >> 8u) & 0xFFu));
        out.push_back(as<u8>(len & 0xFFu));
    } else {
        out.push_back(0x83u);
        out.push_back(as<u8>((len >> 16u) & 0xFFu));
        out.push_back(as<u8>((len >> 8u) & 0xFFu));
        out.push_back(as<u8>(len & 0xFFu));
    }
}

void der_wrap(Array<u8>& out, u8 tag, ByteRef value) {
    out.push_back(tag);
    der_append_len(out, value.size());
    for (usize i = 0u; i < value.size(); ++i) out.push_back(value[i]);
}

void der_append_int_uint(Array<u8>& out, ByteRef be_unsigned) {
    ByteRef s = strip_leading_zero(be_unsigned);
    const bool need_pad = !s.empty() && (s[0] & 0x80u) != 0u;
    out.push_back(0x02u);
    der_append_len(out, s.size() + (need_pad ? 1u : 0u));
    if (need_pad) out.push_back(0x00u);
    for (usize i = 0u; i < s.size(); ++i) out.push_back(s[i]);
}

void der_append_bitstring(Array<u8>& out, ByteRef bytes) {
    out.push_back(0x03u);
    der_append_len(out, bytes.size() + 1u);
    out.push_back(0x00u); // 0 unused bits
    for (usize i = 0u; i < bytes.size(); ++i) out.push_back(bytes[i]);
}

[[nodiscard]] bool parse_alg_id(ByteRef seq_val, X509SigKind& out_sig, u32& out_pss_salt_len) noexcept {
    out_sig = X509SigKind::Unknown;
    out_pss_salt_len = 0u;
    DerCursor c(seq_val);
    DerTlv oid{};
    if (!c.expect(0x06u, oid)) return false;
    if (oid_eq(oid.value, kOidEcdsaSha256)) { out_sig = X509SigKind::EcdsaSha256; return true; }
    if (oid_eq(oid.value, kOidEcdsaSha384)) { out_sig = X509SigKind::EcdsaSha384; return true; }
    if (oid_eq(oid.value, kOidEcdsaSha512)) { out_sig = X509SigKind::EcdsaSha512; return true; }
    if (oid_eq(oid.value, kOidEd25519))     { out_sig = X509SigKind::Ed25519; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha256)) { out_sig = X509SigKind::RsaPkcs1Sha256; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha384)) { out_sig = X509SigKind::RsaPkcs1Sha384; return true; }
    if (oid_eq(oid.value, kOidRsaPkcs1Sha512)) { out_sig = X509SigKind::RsaPkcs1Sha512; return true; }
    if (oid_eq(oid.value, kOidRsaPss)) {
        out_sig = X509SigKind::RsaPssSha256;
        out_pss_salt_len = 20u; // RFC 4055 default
        DerTlv params{};
        if (c.expect(0x30u, params)) {
            DerCursor pc(params.value);
            DerTlv field{};
            while (!pc.empty() && pc.next(field)) {
                if (field.tag == 0xA0u) { // [0] hashAlgorithm
                    DerCursor hc(field.value);
                    DerTlv hseq{};
                    if (hc.expect(0x30u, hseq)) {
                        DerCursor hsc(hseq.value);
                        DerTlv hoid{};
                        if (hsc.expect(0x06u, hoid)) {
                            if (oid_eq(hoid.value, kOidSha256)) out_sig = X509SigKind::RsaPssSha256;
                            else if (oid_eq(hoid.value, kOidSha384)) out_sig = X509SigKind::RsaPssSha384;
                            else if (oid_eq(hoid.value, kOidSha512)) out_sig = X509SigKind::RsaPssSha512;
                            else return false;
                        }
                    }
                } else if (field.tag == 0xA2u) { // [2] saltLength
                    DerCursor sc(field.value);
                    DerTlv sint{};
                    if (sc.expect(0x02u, sint) && !sint.value.empty() && sint.value.size() <= 4u) {
                        u32 sl = 0u;
                        for (usize i = 0u; i < sint.value.size(); ++i) {
                            sl = (sl << 8u) | as<u32>(sint.value[i]);
                        }
                        out_pss_salt_len = sl;
                    }
                }
            }
        }
        return true;
    }
    return true; // Unknown sig alg allowed during parse; rejected if actually needed for verify.
}

// ============================================================================
// RSA PKCS#1 v1.5 & RSA-PSS verification using keel::bignum
// ============================================================================
void mgf1_xor(crypto::DigestAlgorithm alg, ByteRef seed, MutByteRef buf) noexcept {
    const usize hlen = crypto::digest_output_size(alg);
    u8 counter_be[4] = {};
    u8 digest[crypto::kMaxDigestSize] = {};
    u32 ctr = 0u;
    usize off = 0u;
    while (off < buf.size()) {
        counter_be[0] = as<u8>((ctr >> 24u) & 0xFFu);
        counter_be[1] = as<u8>((ctr >> 16u) & 0xFFu);
        counter_be[2] = as<u8>((ctr >> 8u) & 0xFFu);
        counter_be[3] = as<u8>(ctr & 0xFFu);
        crypto::Digest d(alg);
        d.update(seed);
        d.update(ByteRef(counter_be, 4u));
        keel::discard(d.finalize_into(MutByteRef(digest, hlen)));
        const usize take = (buf.size() - off < hlen) ? (buf.size() - off) : hlen;
        for (usize i = 0u; i < take; ++i) buf[off + i] = as<u8>(buf[off + i] ^ digest[i]);
        off += take;
        ++ctr;
    }
}

[[nodiscard]] Result<Array<u8>> rsa_raw_verify_recover(const X509Cert& issuer,
                                                       ByteRef sig,
                                                       Allocator* alloc) {
    if (issuer.key_kind != X509KeyKind::Rsa || issuer.rsa_n_raw.empty() || issuer.rsa_e_raw.empty()) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    const usize k = issuer.rsa_n_raw.size();
    if (k < 128u || sig.size() != k) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    const bignum::BigInt n = bignum::BigInt::from_bytes_be(issuer.rsa_n_raw, alloc);
    const bignum::BigInt e = bignum::BigInt::from_bytes_be(issuer.rsa_e_raw, alloc);
    const bignum::BigInt s = bignum::BigInt::from_bytes_be(sig, alloc);
    if (s >= n || n.is_zero() || e.is_zero()) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    auto em_res = bignum::BigInt::pow_mod(s, e, n, alloc);
    if (em_res.is_err()) return Error{ErrorCode::VerificationFailed, 0};
    return em_res.value().to_bytes_be(k, alloc);
}

[[nodiscard]] Error verify_rsa_pkcs1(const X509Cert& issuer,
                                     crypto::DigestAlgorithm alg,
                                     ByteRef message,
                                     ByteRef sig,
                                     Allocator* alloc) {
    auto em_r = rsa_raw_verify_recover(issuer, sig, alloc);
    if (em_r.is_err()) return em_r.error();
    const Array<u8>& em = em_r.value();
    const usize k = em.size();

    ByteRef di{};
    if (alg == crypto::DigestAlgorithm::Sha256) di = ByteRef(kDigestInfoSha256, sizeof(kDigestInfoSha256));
    else if (alg == crypto::DigestAlgorithm::Sha384) di = ByteRef(kDigestInfoSha384, sizeof(kDigestInfoSha384));
    else if (alg == crypto::DigestAlgorithm::Sha512) di = ByteRef(kDigestInfoSha512, sizeof(kDigestInfoSha512));
    else return Error{ErrorCode::NotSupported, 0};

    const usize hlen = crypto::digest_output_size(alg);
    if (k < 11u + di.size() + hlen) return Error{ErrorCode::VerificationFailed, 0};
    if (em[0] != 0x00u || em[1] != 0x01u) return Error{ErrorCode::VerificationFailed, 0};
    const usize t_start = k - (di.size() + hlen);
    for (usize i = 2u; i < t_start - 1u; ++i) {
        if (em[i] != 0xFFu) return Error{ErrorCode::VerificationFailed, 0};
    }
    if (em[t_start - 1u] != 0x00u) return Error{ErrorCode::VerificationFailed, 0};
    if (!bytes_eq(ByteRef(em.data() + t_start, di.size()), di)) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    u8 hash[crypto::kMaxDigestSize] = {};
    crypto::Digest d(alg);
    d.update(message);
    keel::discard(d.finalize_into(MutByteRef(hash, hlen)));
    return crypto::ct_equal(ByteRef(em.data() + t_start + di.size(), hlen), ByteRef(hash, hlen))
               ? Error::ok()
               : Error{ErrorCode::VerificationFailed, 0};
}

[[nodiscard]] Error verify_rsa_pss(const X509Cert& issuer,
                                   crypto::DigestAlgorithm alg,
                                   u32 salt_len,
                                   ByteRef message,
                                   ByteRef sig,
                                   Allocator* alloc) {
    auto em_r = rsa_raw_verify_recover(issuer, sig, alloc);
    if (em_r.is_err()) return em_r.error();
    Array<u8>& em = em_r.value();
    const usize em_len = em.size();
    const usize hlen = crypto::digest_output_size(alg);
    if (em_len < hlen + as<usize>(salt_len) + 2u) return Error{ErrorCode::VerificationFailed, 0};
    if (em[em_len - 1u] != 0xBCu) return Error{ErrorCode::VerificationFailed, 0};

    const usize mod_bits = bignum::BigInt::from_bytes_be(issuer.rsa_n_raw, alloc).bit_length();
    if (mod_bits < 2u) return Error{ErrorCode::VerificationFailed, 0};
    const usize em_bits = mod_bits - 1u;
    const usize top_unused = (em_len * 8u) - em_bits;
    const u8 top_mask = as<u8>(0xFFu >> top_unused);
    if ((em[0] & as<u8>(~top_mask)) != 0u) return Error{ErrorCode::VerificationFailed, 0};

    const usize db_len = em_len - hlen - 1u;
    const ByteRef h(em.data() + db_len, hlen);
    MutByteRef db(em.data(), db_len);
    mgf1_xor(alg, h, db);
    db[0] = as<u8>(db[0] & top_mask);

    const usize ps_end = db_len - as<usize>(salt_len) - 1u;
    for (usize i = 0u; i < ps_end; ++i) {
        if (db[i] != 0x00u) return Error{ErrorCode::VerificationFailed, 0};
    }
    if (db[ps_end] != 0x01u) return Error{ErrorCode::VerificationFailed, 0};
    const ByteRef salt(db.data() + ps_end + 1u, as<usize>(salt_len));

    u8 mhash[crypto::kMaxDigestSize] = {};
    crypto::Digest d1(alg);
    d1.update(message);
    keel::discard(d1.finalize_into(MutByteRef(mhash, hlen)));

    const u8 zeros[8] = {};
    u8 h2[crypto::kMaxDigestSize] = {};
    crypto::Digest d2(alg);
    d2.update(ByteRef(zeros, 8u));
    d2.update(ByteRef(mhash, hlen));
    d2.update(salt);
    keel::discard(d2.finalize_into(MutByteRef(h2, hlen)));

    return crypto::ct_equal(h, ByteRef(h2, hlen)) ? Error::ok() : Error{ErrorCode::VerificationFailed, 0};
}

[[nodiscard]] Error verify_cert_sig(const X509Cert& child, const X509Cert& issuer, Allocator* alloc) {
    switch (child.sig_kind) {
    case X509SigKind::EcdsaSha256:
    case X509SigKind::EcdsaSha384:
    case X509SigKind::EcdsaSha512: {
        if (issuer.key_kind != X509KeyKind::EcP256) return Error{ErrorCode::NotSupported, 0};
        StaticArray<u8, 64> raw_sig{};
        if (!ecdsa_der_to_raw(child.sig_raw, raw_sig)) return Error{ErrorCode::VerificationFailed, 0};
        const crypto::DigestAlgorithm alg =
            (child.sig_kind == X509SigKind::EcdsaSha256) ? crypto::DigestAlgorithm::Sha256
            : (child.sig_kind == X509SigKind::EcdsaSha384) ? crypto::DigestAlgorithm::Sha384
                                                            : crypto::DigestAlgorithm::Sha512;
        const usize hlen = crypto::digest_output_size(alg);
        u8 hash[crypto::kMaxDigestSize] = {};
        crypto::Digest d(alg);
        d.update(child.tbs_raw);
        keel::discard(d.finalize_into(MutByteRef(hash, hlen)));
        return crypto::p256_ecdsa_verify(issuer.ec_pub_raw, ByteRef(hash, hlen), raw_sig);
    }
    case X509SigKind::Ed25519: {
        if (issuer.key_kind != X509KeyKind::Ed25519 || issuer.ed25519_pub_raw.size() != 32u ||
            child.sig_raw.size() != 64u) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        StaticArray<u8, 32> pub{};
        StaticArray<u8, 64> sig{};
        mem_copy(pub.data(), issuer.ed25519_pub_raw.data(), 32u);
        mem_copy(sig.data(), child.sig_raw.data(), 64u);
        return crypto::ed25519_verify(pub, child.tbs_raw, sig);
    }
    case X509SigKind::RsaPkcs1Sha256:
        return verify_rsa_pkcs1(issuer, crypto::DigestAlgorithm::Sha256, child.tbs_raw, child.sig_raw, alloc);
    case X509SigKind::RsaPkcs1Sha384:
        return verify_rsa_pkcs1(issuer, crypto::DigestAlgorithm::Sha384, child.tbs_raw, child.sig_raw, alloc);
    case X509SigKind::RsaPkcs1Sha512:
        return verify_rsa_pkcs1(issuer, crypto::DigestAlgorithm::Sha512, child.tbs_raw, child.sig_raw, alloc);
    case X509SigKind::RsaPssSha256:
        return verify_rsa_pss(issuer, crypto::DigestAlgorithm::Sha256, child.rsa_pss_salt_len, child.tbs_raw, child.sig_raw, alloc);
    case X509SigKind::RsaPssSha384:
        return verify_rsa_pss(issuer, crypto::DigestAlgorithm::Sha384, child.rsa_pss_salt_len, child.tbs_raw, child.sig_raw, alloc);
    case X509SigKind::RsaPssSha512:
        return verify_rsa_pss(issuer, crypto::DigestAlgorithm::Sha512, child.rsa_pss_salt_len, child.tbs_raw, child.sig_raw, alloc);
    default:
        return Error{ErrorCode::NotSupported, 0};
    }
}

[[nodiscard]] bool match_dns_pattern(StringRef pattern, StringRef host) noexcept {
    if (pattern.empty() || host.empty()) return false;
    if (pattern.starts_with("*.")) {
        const StringRef suffix = pattern.substr(1u); // ".example.com"
        if (suffix.size() < 4u || suffix.find('.', 1u) == kInvalidIndex) return false;
        if (host.size() <= suffix.size()) return false;
        const usize label_len = host.size() - suffix.size();
        const StringRef label = host.substr(0u, label_len);
        if (label.empty() || label.find('.') != kInvalidIndex) return false;
        return ascii_eq_icase(host.substr(label_len), suffix);
    }
    return ascii_eq_icase(pattern, host);
}

[[nodiscard]] bool verify_hostname(const X509Cert& leaf, StringRef server_name) noexcept {
    if (server_name.empty()) return true;
    StringRef clean = server_name;
    if (clean.size() >= 2u && clean.front() == '[' && clean.back() == ']') {
        clean = clean.substr(1u, clean.size() - 2u);
    }
    const auto ip_res = IpAddr::parse(clean);
    if (ip_res.is_ok()) {
        const IpAddr ip = ip_res.value();
        for (usize i = 0u; i < leaf.san_ips.size(); ++i) {
            const ByteRef sip = leaf.san_ips[i];
            if (ip.is_v4() && sip.size() == 4u && mem_cmp(sip.data(), ip.as_v4().octets, 4u) == 0) {
                return true;
            }
            if (ip.is_v6() && sip.size() == 16u && mem_cmp(sip.data(), ip.as_v6().octets, 16u) == 0) {
                return true;
            }
        }
        return false;
    }
    if (leaf.has_san) {
        for (usize i = 0u; i < leaf.san_dns.size(); ++i) {
            if (match_dns_pattern(leaf.san_dns[i], clean)) return true;
        }
        return false;
    }
    return !leaf.common_name.empty() && match_dns_pattern(leaf.common_name, clean);
}

void append_asn1_time(Array<u8>& out, i64 unix_s) {
    constexpr i64 kSecPerDay = 86400LL;
    i64 days = unix_s / kSecPerDay;
    i64 sod = unix_s % kSecPerDay;
    if (sod < 0) { sod += kSecPerDay; --days; }
    // Hinnant's civil_from_days
    const i64 z = days + 719468LL;
    const i64 era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    const u64 doe = as<u64>(z - era * 146097LL);
    const u64 yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    const i64 y = as<i64>(yoe) + era * 400LL;
    const u64 doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    const u64 mp = (5ULL * doy + 2ULL) / 153ULL;
    const u64 d = doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL;
    const u64 m = mp + (mp < 10ULL ? 3ULL : 0ULL) - (mp >= 10ULL ? 9ULL : 0ULL);
    const i64 year = y + (m <= 2ULL ? 1LL : 0LL);
    const u32 hh = as<u32>(sod / 3600LL);
    const u32 mi = as<u32>((sod % 3600LL) / 60LL);
    const u32 ss = as<u32>(sod % 60LL);
    auto put2 = [](u8* p, u32 v) noexcept {
        p[0] = as<u8>('0' + (v / 10u));
        p[1] = as<u8>('0' + (v % 10u));
    };
    if (year >= 1950LL && year < 2050LL) {
        u8 buf[13]{};
        put2(buf + 0u, as<u32>(year % 100LL));
        put2(buf + 2u, as<u32>(m));
        put2(buf + 4u, as<u32>(d));
        put2(buf + 6u, hh);
        put2(buf + 8u, mi);
        put2(buf + 10u, ss);
        buf[12] = as<u8>('Z');
        der_wrap(out, 0x17u, ByteRef(buf, 13u));
    } else {
        u8 buf[15]{};
        put2(buf + 0u, as<u32>(year / 100LL));
        put2(buf + 2u, as<u32>(year % 100LL));
        put2(buf + 4u, as<u32>(m));
        put2(buf + 6u, as<u32>(d));
        put2(buf + 8u, hh);
        put2(buf + 10u, mi);
        put2(buf + 12u, ss);
        buf[14] = as<u8>('Z');
        der_wrap(out, 0x18u, ByteRef(buf, 15u));
    }
}

[[nodiscard]] i32 b64_val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return as<i32>(c - 'A');
    if (c >= 'a' && c <= 'z') return as<i32>(c - 'a' + 26);
    if (c >= '0' && c <= '9') return as<i32>(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

} // namespace

// ============================================================================
// Base64 & PEM
// ============================================================================
Result<Array<u8>> base64_decode(StringRef text, Allocator* alloc) {
    Array<u8> out(alloc);
    u32 accum = 0u;
    u32 bits = 0u;
    u32 pad_count = 0u;
    bool ended = false;
    for (usize i = 0u; i < text.size(); ++i) {
        const char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            ended = true;
            ++pad_count;
            if (pad_count > 2u) return Error{ErrorCode::InvalidData, 0};
            continue;
        }
        if (ended) return Error{ErrorCode::InvalidData, 0};
        const i32 v = b64_val(c);
        if (v < 0) return Error{ErrorCode::InvalidData, 0};
        accum = (accum << 6u) | as<u32>(v);
        bits += 6u;
        if (bits >= 8u) {
            bits -= 8u;
            out.push_back(as<u8>((accum >> bits) & 0xFFu));
        }
    }
    if (bits == 6u) return Error{ErrorCode::InvalidData, 0};
    if (bits > 0u && (accum & ((1u << bits) - 1u)) != 0u) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (pad_count > 0u && ((pad_count == 1u && bits != 2u) || (pad_count == 2u && bits != 4u))) {
        return Error{ErrorCode::InvalidData, 0};
    }
    return out;
}

String base64_encode_pem(StringRef label, ByteRef der, Allocator* alloc) {
    static constexpr char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    String out(alloc);
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");

    usize col = 0u;
    auto push_c = [&](char c) {
        out.push_back(c);
        if (++col == 64u) {
            out.push_back('\n');
            col = 0u;
        }
    };
    usize i = 0u;
    while (i + 3u <= der.size()) {
        const u32 v = (as<u32>(der[i]) << 16u) | (as<u32>(der[i + 1u]) << 8u) | as<u32>(der[i + 2u]);
        push_c(kAlpha[(v >> 18u) & 0x3Fu]);
        push_c(kAlpha[(v >> 12u) & 0x3Fu]);
        push_c(kAlpha[(v >> 6u) & 0x3Fu]);
        push_c(kAlpha[v & 0x3Fu]);
        i += 3u;
    }
    if (i < der.size()) {
        const u32 v0 = as<u32>(der[i]) << 16u;
        const u32 v1 = (i + 1u < der.size()) ? (as<u32>(der[i + 1u]) << 8u) : 0u;
        const u32 v = v0 | v1;
        push_c(kAlpha[(v >> 18u) & 0x3Fu]);
        push_c(kAlpha[(v >> 12u) & 0x3Fu]);
        push_c((i + 1u < der.size()) ? kAlpha[(v >> 6u) & 0x3Fu] : '=');
        push_c('=');
    }
    if (col != 0u) out.push_back('\n');
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
    return out;
}

Result<Array<Array<u8>>> pem_decode_blocks(StringRef pem, StringRef label, Allocator* alloc) {
    String begin_hdr(alloc);
    begin_hdr.append("-----BEGIN ");
    begin_hdr.append(label);
    begin_hdr.append("-----");
    String end_hdr(alloc);
    end_hdr.append("-----END ");
    end_hdr.append(label);
    end_hdr.append("-----");

    Array<Array<u8>> blocks(alloc);
    usize pos = 0u;
    while (pos < pem.size()) {
        const usize s = pem.find(begin_hdr.as_ref(), pos);
        if (s == kInvalidIndex) break;
        const usize body_start = s + begin_hdr.size();
        const usize e = pem.find(end_hdr.as_ref(), body_start);
        if (e == kInvalidIndex) return Error{ErrorCode::InvalidData, 0};
        auto dec = base64_decode(pem.substr(body_start, e - body_start), alloc);
        if (dec.is_err()) return dec.error();
        blocks.push_back(keel::move(dec.value()));
        pos = e + end_hdr.size();
    }
    return blocks;
}

Result<NativePrivateKey> pem_parse_private_key(StringRef pem, Allocator* alloc) {
    NativePrivateKey out{};

    auto extract_ec_sec1 = [&](ByteRef sec1) noexcept -> bool {
        DerCursor c(sec1);
        DerTlv seq{}, ver{}, priv{};
        if (!c.expect(0x30u, seq)) return false;
        DerCursor sc(seq.value);
        if (!sc.expect(0x02u, ver) || !sc.expect(0x04u, priv)) return false;
        if (priv.value.size() > 32u || priv.value.empty()) return false;
        out.kind = X509KeyKind::EcP256;
        out.scalar.fill(0u);
        mem_copy(out.scalar.data() + (32u - priv.value.size()), priv.value.data(), priv.value.size());
        return crypto::p256_public_key(out.scalar, out.ec_pub).is_ok();
    };

    auto wipe_blocks = [](Array<Array<u8>>& blocks) noexcept {
        for (usize i = 0u; i < blocks.size(); ++i) {
            crypto::secure_zero(blocks[i].as_mut_ref());
        }
    };

    // 1. Try PKCS#8 "PRIVATE KEY"
    auto pk8 = pem_decode_blocks(pem, "PRIVATE KEY", alloc);
    if (pk8.is_ok() && !pk8.value().empty()) {
        const ByteRef der = pk8.value()[0].as_ref();
        DerCursor c(der);
        DerTlv seq{}, ver{}, alg{}, priv_oct{};
        if (!c.expect(0x30u, seq)) {
            wipe_blocks(pk8.value());
            return Error{ErrorCode::InvalidData, 0};
        }
        DerCursor sc(seq.value);
        if (!sc.expect(0x02u, ver) || !sc.expect(0x30u, alg) || !sc.expect(0x04u, priv_oct)) {
            wipe_blocks(pk8.value());
            return Error{ErrorCode::InvalidData, 0};
        }
        DerCursor ac(alg.value);
        DerTlv aoid{};
        if (!ac.expect(0x06u, aoid)) {
            wipe_blocks(pk8.value());
            return Error{ErrorCode::InvalidData, 0};
        }
        if (oid_eq(aoid.value, kOidEcPublicKey)) {
            DerTlv curve_oid{};
            if (!ac.expect(0x06u, curve_oid) || !oid_eq(curve_oid.value, kOidPrime256v1)) {
                wipe_blocks(pk8.value());
                return Error{ErrorCode::NotSupported, 0};
            }
            const bool ok = extract_ec_sec1(priv_oct.value);
            wipe_blocks(pk8.value());
            if (!ok) return Error{ErrorCode::InvalidData, 0};
            return out;
        }
        if (oid_eq(aoid.value, kOidEd25519)) {
            DerCursor kc(priv_oct.value);
            DerTlv seed_oct{};
            if (!kc.expect(0x04u, seed_oct) || seed_oct.value.size() != 32u) {
                wipe_blocks(pk8.value());
                return Error{ErrorCode::InvalidData, 0};
            }
            out.kind = X509KeyKind::Ed25519;
            mem_copy(out.scalar.data(), seed_oct.value.data(), 32u);
            wipe_blocks(pk8.value());
            crypto::ed25519_public_key(out.scalar, out.ed_pub);
            return out;
        }
        wipe_blocks(pk8.value());
        return Error{ErrorCode::NotSupported, 0};
    }

    // 2. Try SEC1 "EC PRIVATE KEY"
    auto ec_blocks = pem_decode_blocks(pem, "EC PRIVATE KEY", alloc);
    if (ec_blocks.is_ok() && !ec_blocks.value().empty()) {
        const bool ok = extract_ec_sec1(ec_blocks.value()[0].as_ref());
        wipe_blocks(ec_blocks.value());
        if (ok) {
            return out;
        }
        return Error{ErrorCode::InvalidData, 0};
    }
    return Error{ErrorCode::NotFound, 0};
}

// ============================================================================
// X.509v3 DER Parser & Verifier
// ============================================================================
Result<X509Cert> parse_x509_der(ByteRef der, Allocator* alloc) {
    X509Cert cert(alloc);
    cert.der_raw = der;

    DerCursor top(der);
    DerTlv cert_seq{};
    if (!top.expect(0x30u, cert_seq) || !top.empty()) return Error{ErrorCode::InvalidData, 0};

    DerCursor cc(cert_seq.value);
    DerTlv tbs{}, sig_alg{}, sig_bits{};
    if (!cc.expect(0x30u, tbs) || !cc.expect(0x30u, sig_alg) || !cc.expect(0x03u, sig_bits)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.tbs_raw = tbs.full;
    if (!parse_alg_id(sig_alg.value, cert.sig_kind, cert.rsa_pss_salt_len)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (sig_bits.value.empty() || sig_bits.value[0] != 0u) return Error{ErrorCode::InvalidData, 0};
    cert.sig_raw = sig_bits.value.slice(1u);

    DerCursor tc(tbs.value);
    DerTlv fld{};
    if (!tc.next(fld)) return Error{ErrorCode::InvalidData, 0};
    // Optional [0] version
    if (fld.tag == 0xA0u) {
        if (!tc.next(fld)) return Error{ErrorCode::InvalidData, 0};
    }
    // serialNumber (INTEGER)
    if (fld.tag != 0x02u) return Error{ErrorCode::InvalidData, 0};
    // signature AlgorithmIdentifier (skip)
    DerTlv tbs_sig{}, issuer{}, validity{}, subject{}, spki{};
    if (!tc.expect(0x30u, tbs_sig) || !tc.expect(0x30u, issuer) ||
        !tc.expect(0x30u, validity) || !tc.expect(0x30u, subject) ||
        !tc.expect(0x30u, spki)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    cert.issuer_dn_raw = issuer.full;
    cert.subject_dn_raw = subject.full;

    // Extract CommonName from subject DN.
    DerCursor sdn(subject.value);
    DerTlv rdn_set{};
    while (!sdn.empty() && sdn.expect(0x31u, rdn_set)) {
        DerCursor rc(rdn_set.value);
        DerTlv attr{};
        while (!rc.empty() && rc.expect(0x30u, attr)) {
            DerCursor ac(attr.value);
            DerTlv oid{}, val{};
            if (ac.expect(0x06u, oid) && ac.next(val) && oid_eq(oid.value, kOidCommonName)) {
                cert.common_name = StringRef(reinterpret_cast<const char*>(val.value.data()), val.value.size());
            }
        }
    }

    // Validity
    DerCursor vc(validity.value);
    DerTlv nb{}, na{};
    if (!vc.next(nb) || !vc.next(na)) return Error{ErrorCode::InvalidData, 0};
    if (!parse_asn1_time(nb, cert.not_before_unix_s) || !parse_asn1_time(na, cert.not_after_unix_s)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    // SubjectPublicKeyInfo
    DerCursor sc(spki.value);
    DerTlv spki_alg{}, spki_bits{};
    if (!sc.expect(0x30u, spki_alg) || !sc.expect(0x03u, spki_bits)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (spki_bits.value.empty() || spki_bits.value[0] != 0u) return Error{ErrorCode::InvalidData, 0};
    const ByteRef pk_bytes = spki_bits.value.slice(1u);

    DerCursor ac(spki_alg.value);
    DerTlv pk_oid{};
    if (!ac.expect(0x06u, pk_oid)) return Error{ErrorCode::InvalidData, 0};
    if (oid_eq(pk_oid.value, kOidEcPublicKey)) {
        DerTlv curve_oid{};
        if (ac.expect(0x06u, curve_oid) && oid_eq(curve_oid.value, kOidPrime256v1) && pk_bytes.size() == 65u) {
            cert.key_kind = X509KeyKind::EcP256;
            cert.ec_pub_raw = pk_bytes;
        }
    } else if (oid_eq(pk_oid.value, kOidEd25519) && pk_bytes.size() == 32u) {
        cert.key_kind = X509KeyKind::Ed25519;
        cert.ed25519_pub_raw = pk_bytes;
    } else if (oid_eq(pk_oid.value, kOidRsaEncryption)) {
        DerCursor rc(pk_bytes);
        DerTlv rseq{}, n_int{}, e_int{};
        if (rc.expect(0x30u, rseq)) {
            DerCursor rsc(rseq.value);
            if (rsc.expect(0x02u, n_int) && rsc.expect(0x02u, e_int)) {
                cert.key_kind = X509KeyKind::Rsa;
                cert.rsa_n_raw = strip_leading_zero(n_int.value);
                cert.rsa_e_raw = strip_leading_zero(e_int.value);
            }
        }
    }

    // Optional extensions [3]
    DerTlv opt{};
    while (!tc.empty() && tc.next(opt)) {
        if (opt.tag != 0xA3u) continue;
        DerCursor ec(opt.value);
        DerTlv ext_seq{};
        if (!ec.expect(0x30u, ext_seq)) break;
        DerCursor el(ext_seq.value);
        DerTlv ext{};
        while (!el.empty() && el.expect(0x30u, ext)) {
            DerCursor xc(ext.value);
            DerTlv eoid{}, next_t{}, eval{};
            if (!xc.expect(0x06u, eoid) || !xc.next(next_t)) continue;
            bool is_critical = false;
            if (next_t.tag == 0x01u) { // critical BOOL
                if (next_t.value.size() != 1u) return Error{ErrorCode::InvalidData, 0};
                is_critical = (next_t.value[0] != 0u);
                if (!xc.next(eval)) return Error{ErrorCode::InvalidData, 0};
            } else {
                eval = next_t;
            }
            if (eval.tag != 0x04u) return Error{ErrorCode::InvalidData, 0};

            if (oid_eq(eoid.value, kOidBasicConstraints)) {
                cert.has_basic_constraints = true;
                DerCursor bc(eval.value);
                DerTlv bseq{};
                if (bc.expect(0x30u, bseq)) {
                    DerCursor bsc(bseq.value);
                    DerTlv bval{};
                    if (bsc.next(bval) && bval.tag == 0x01u && !bval.value.empty()) {
                        cert.is_ca = (bval.value[0] != 0u);
                        if (bsc.next(bval) && bval.tag == 0x02u && !bval.value.empty() &&
                            bval.value.size() <= 4u && (bval.value[0] & 0x80u) == 0u) {
                            cert.has_path_len = true;
                            u32 pl = 0u;
                            for (usize i = 0u; i < bval.value.size(); ++i) pl = (pl << 8u) | as<u32>(bval.value[i]);
                            cert.path_len = pl;
                        }
                    }
                }
            } else if (oid_eq(eoid.value, kOidSan)) {
                cert.has_san = true;
                DerCursor sanc(eval.value);
                DerTlv sseq{};
                if (sanc.expect(0x30u, sseq)) {
                    DerCursor sl(sseq.value);
                    DerTlv gname{};
                    while (!sl.empty() && sl.next(gname)) {
                        if (gname.tag == 0x82u) { // dNSName
                            cert.san_dns.push_back(StringRef(reinterpret_cast<const char*>(gname.value.data()), gname.value.size()));
                        } else if (gname.tag == 0x87u && (gname.value.size() == 4u || gname.value.size() == 16u)) { // iPAddress
                            cert.san_ips.push_back(gname.value);
                        }
                    }
                }
            } else if (oid_eq(eoid.value, kOidKeyUsage)) {
                DerCursor kc(eval.value);
                DerTlv bs{};
                if (!kc.expect(0x03u, bs) || bs.value.empty()) return Error{ErrorCode::InvalidData, 0};
                const u8 unused = bs.value[0];
                if (unused > 7u) return Error{ErrorCode::InvalidData, 0};
                cert.has_key_usage = true;
                if (bs.value.size() >= 2u) {
                    const u8 mask = (bs.value.size() == 2u) ? as<u8>(0xFFu << unused) : 0xFFu;
                    cert.key_usage_byte0 = as<u8>(bs.value[1] & mask);
                }
            } else if (oid_eq(eoid.value, kOidExtKeyUsage)) {
                DerCursor ec_ku(eval.value);
                DerTlv eseq{};
                if (!ec_ku.expect(0x30u, eseq)) return Error{ErrorCode::InvalidData, 0};
                cert.has_eku = true;
                DerCursor ek(eseq.value);
                DerTlv ku_oid{};
                while (!ek.empty() && ek.expect(0x06u, ku_oid)) {
                    if (oid_eq(ku_oid.value, kOidEkuServerAuth) || oid_eq(ku_oid.value, kOidEkuAny)) {
                        cert.eku_server_auth = true;
                    }
                }
            } else if (is_critical) {
                // RFC 5280 §4.2: reject unrecognized critical extensions.
                return Error{ErrorCode::VerificationFailed, 0};
            }
        }
    }

    return cert;
}

Error verify_x509_chain(ArrayRef<ByteRef> peer_chain_der,
                        ArrayRef<ByteRef> trust_anchors_der,
                        StringRef server_name,
                        Optional<i64> now_unix_s,
                        Allocator* alloc) {
    if (peer_chain_der.empty() || trust_anchors_der.empty()) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    Array<X509Cert> chain(alloc);
    for (usize i = 0u; i < peer_chain_der.size(); ++i) {
        auto cr = parse_x509_der(peer_chain_der[i], alloc);
        if (cr.is_err()) return cr.error();
        chain.push_back(keel::move(cr.value()));
    }
    Array<X509Cert> anchors(alloc);
    for (usize i = 0u; i < trust_anchors_der.size(); ++i) {
        auto ar = parse_x509_der(trust_anchors_der[i], alloc);
        if (ar.is_ok()) anchors.push_back(keel::move(ar.value()));
    }
    if (anchors.empty()) return Error{ErrorCode::VerificationFailed, 0};

    // Hostname / IP SAN check on leaf.
    if (!verify_hostname(chain[0], server_name)) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    // Validity time check (when explicitly supplied or system clock is past 2020-01-01).
    i64 check_time = 0;
    bool enforce_time = false;
    if (now_unix_s.has_value()) {
        check_time = now_unix_s.value();
        enforce_time = true;
    } else {
        const i64 sys_s = wall_clock_ns() / 1000000000LL;
        if (sys_s >= 1577836800LL) {
            check_time = sys_s;
            enforce_time = true;
        }
    }
    for (usize i = 0u; i < chain.size(); ++i) {
        if (chain[i].not_before_unix_s > chain[i].not_after_unix_s) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        if (enforce_time && (check_time < chain[i].not_before_unix_s || check_time > chain[i].not_after_unix_s)) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
    }

    // Leaf KeyUsage / ExtendedKeyUsage checks (RFC 5280 §4.2.1.3 & §4.2.1.12).
    if (chain[0].has_key_usage && (chain[0].key_usage_byte0 & 0x80u) == 0u) {
        return Error{ErrorCode::VerificationFailed, 0};
    }
    if (!server_name.empty() && chain[0].has_eku && !chain[0].eku_server_auth) {
        return Error{ErrorCode::VerificationFailed, 0};
    }

    auto anchor_time_ok = [&](const X509Cert& anc) noexcept -> bool {
        if (anc.not_before_unix_s > anc.not_after_unix_s) return false;
        if (enforce_time && (check_time < anc.not_before_unix_s || check_time > anc.not_after_unix_s)) {
            return false;
        }
        return true;
    };

    auto count_non_self_issued_intermediates = [&](usize child_idx) noexcept -> usize {
        usize cnt = 0u;
        for (usize k = 1u; k <= child_idx; ++k) {
            if (!bytes_eq(chain[k].subject_dn_raw, chain[k].issuer_dn_raw)) ++cnt;
        }
        return cnt;
    };

    // Direct pinned self-signed / leaf trust anchor match.
    for (usize a = 0u; a < anchors.size(); ++a) {
        if (bytes_eq(chain[0].der_raw, anchors[a].der_raw)) {
            if (!anchor_time_ok(anchors[a])) continue;
            if (bytes_eq(chain[0].issuer_dn_raw, chain[0].subject_dn_raw)) {
                return verify_cert_sig(chain[0], anchors[a], alloc);
            }
            return Error::ok();
        }
    }

    // Walk issuer chain from leaf upward until a trust anchor signs the current certificate.
    for (usize i = 0u; i < chain.size(); ++i) {
        if (i > 0u) {
            if (!chain[i].is_ca) return Error{ErrorCode::VerificationFailed, 0};
            if (chain[i].has_key_usage && (chain[i].key_usage_byte0 & 0x04u) == 0u) {
                return Error{ErrorCode::VerificationFailed, 0};
            }
        }
        // First check if a trusted anchor directly signs chain[i].
        for (usize a = 0u; a < anchors.size(); ++a) {
            if (!anchor_time_ok(anchors[a])) continue;
            if (!bytes_eq(chain[i].issuer_dn_raw, anchors[a].subject_dn_raw)) continue;
            const bool direct_self_signed_leaf =
                (i == 0u && bytes_eq(chain[0].subject_dn_raw, chain[0].issuer_dn_raw) &&
                 bytes_eq(chain[0].subject_dn_raw, anchors[a].subject_dn_raw));
            if (!direct_self_signed_leaf) {
                if (!anchors[a].is_ca) continue;
                if (anchors[a].has_key_usage && (anchors[a].key_usage_byte0 & 0x04u) == 0u) continue;
                if (anchors[a].has_path_len &&
                    count_non_self_issued_intermediates(i) > as<usize>(anchors[a].path_len)) {
                    continue;
                }
            }
            if (verify_cert_sig(chain[i], anchors[a], alloc).is_ok()) {
                return Error::ok();
            }
        }
        if (i + 1u < chain.size()) {
            const X509Cert& issuer = chain[i + 1u];
            if (!bytes_eq(chain[i].issuer_dn_raw, issuer.subject_dn_raw) || !issuer.is_ca) {
                return Error{ErrorCode::VerificationFailed, 0};
            }
            if (issuer.has_key_usage && (issuer.key_usage_byte0 & 0x04u) == 0u) {
                return Error{ErrorCode::VerificationFailed, 0};
            }
            if (issuer.has_path_len &&
                count_non_self_issued_intermediates(i) > as<usize>(issuer.path_len)) {
                return Error{ErrorCode::VerificationFailed, 0};
            }
            const Error se = verify_cert_sig(chain[i], issuer, alloc);
            if (se.is_err()) return se;
        }
    }
    return Error{ErrorCode::VerificationFailed, 0};
}

Array<u8> ecdsa_raw_to_der(const StaticArray<u8, 64>& raw, Allocator* alloc) {
    Array<u8> body(alloc);
    der_append_int_uint(body, ByteRef(raw.data(), 32u));
    der_append_int_uint(body, ByteRef(raw.data() + 32u, 32u));
    Array<u8> out(alloc);
    der_wrap(out, 0x30u, body.as_ref());
    return out;
}

bool ecdsa_der_to_raw(ByteRef der, StaticArray<u8, 64>& raw_out) noexcept {
    DerCursor c(der);
    DerTlv seq{}, r{}, s{};
    if (!c.expect(0x30u, seq) || !c.empty()) return false;
    DerCursor sc(seq.value);
    if (!sc.expect(0x02u, r) || !sc.expect(0x02u, s) || !sc.empty()) return false;
    const ByteRef rs = strip_leading_zero(r.value);
    const ByteRef ss = strip_leading_zero(s.value);
    if (rs.empty() || rs.size() > 32u || ss.empty() || ss.size() > 32u) return false;
    raw_out.fill(0u);
    mem_copy(raw_out.data() + (32u - rs.size()), rs.data(), rs.size());
    mem_copy(raw_out.data() + 32u + (32u - ss.size()), ss.data(), ss.size());
    return true;
}

Error verify_tls_signature(const X509Cert& leaf,
                           u16 scheme,
                           ByteRef signed_content,
                           ByteRef signature,
                           Allocator* alloc) {
    switch (scheme) {
    case 0x0403u: { // ecdsa_secp256r1_sha256
        if (leaf.key_kind != X509KeyKind::EcP256) return Error{ErrorCode::VerificationFailed, 0};
        StaticArray<u8, 64> raw{};
        if (!ecdsa_der_to_raw(signature, raw)) return Error{ErrorCode::VerificationFailed, 0};
        const auto h = crypto::sha256(signed_content);
        return crypto::p256_ecdsa_verify(leaf.ec_pub_raw, h.as_ref(), raw);
    }
    case 0x0807u: { // ed25519
        if (leaf.key_kind != X509KeyKind::Ed25519 || leaf.ed25519_pub_raw.size() != 32u || signature.size() != 64u) {
            return Error{ErrorCode::VerificationFailed, 0};
        }
        StaticArray<u8, 32> pub{};
        StaticArray<u8, 64> sig{};
        mem_copy(pub.data(), leaf.ed25519_pub_raw.data(), 32u);
        mem_copy(sig.data(), signature.data(), 64u);
        return crypto::ed25519_verify(pub, signed_content, sig);
    }
    case 0x0804u: // rsa_pss_rsae_sha256
        return verify_rsa_pss(leaf, crypto::DigestAlgorithm::Sha256, 32u, signed_content, signature, alloc);
    case 0x0805u: // rsa_pss_rsae_sha384
        return verify_rsa_pss(leaf, crypto::DigestAlgorithm::Sha384, 48u, signed_content, signature, alloc);
    case 0x0806u: // rsa_pss_rsae_sha512
        return verify_rsa_pss(leaf, crypto::DigestAlgorithm::Sha512, 64u, signed_content, signature, alloc);
    default:
        return Error{ErrorCode::NotSupported, 0};
    }
}

Result<Array<u8>> sign_tls_signature(const NativePrivateKey& key,
                                     u16 scheme,
                                     ByteRef signed_content,
                                     Allocator* alloc) {
    if (key.kind == X509KeyKind::EcP256 && scheme == 0x0403u) {
        const auto h = crypto::sha256(signed_content);
        StaticArray<u8, 64> raw{};
        KEEL_TRY(crypto::p256_ecdsa_sign(key.scalar, h.as_ref(), raw));
        return ecdsa_raw_to_der(raw, alloc);
    }
    if (key.kind == X509KeyKind::Ed25519 && scheme == 0x0807u) {
        const auto sig = crypto::ed25519_sign(key.scalar, signed_content);
        Array<u8> out(alloc);
        out.resize(64u);
        mem_copy(out.data(), sig.data(), 64u);
        return out;
    }
    return Error{ErrorCode::NotSupported, 0};
}

// ============================================================================
// Self-signed X.509v3 P-256 certificate generator
// ============================================================================
Result<SelfSignedCert> native_generate_self_signed(StringRef common_name, Allocator* alloc) {
    const StringRef cn = common_name.empty() ? StringRef("localhost") : common_name;
    auto kp_r = crypto::generate_p256_keypair();
    if (kp_r.is_err()) return kp_r.error();
    const auto& kp = kp_r.value();

    // 1. Build X.500 Name: SEQUENCE { SET { SEQUENCE { OID CN, UTF8String cn } } }
    Array<u8> cn_attr(alloc);
    der_wrap(cn_attr, 0x06u, ByteRef(kOidCommonName, sizeof(kOidCommonName)));
    der_wrap(cn_attr, 0x0Cu, ByteRef(reinterpret_cast<const u8*>(cn.data()), cn.size()));
    Array<u8> cn_seq(alloc);
    der_wrap(cn_seq, 0x30u, cn_attr.as_ref());
    Array<u8> cn_set(alloc);
    der_wrap(cn_set, 0x31u, cn_seq.as_ref());
    Array<u8> name_der(alloc);
    der_wrap(name_der, 0x30u, cn_set.as_ref());

    // 2. Signature AlgorithmIdentifier: ecdsa-with-SHA256
    Array<u8> sig_alg_body(alloc);
    der_wrap(sig_alg_body, 0x06u, ByteRef(kOidEcdsaSha256, sizeof(kOidEcdsaSha256)));
    Array<u8> sig_alg_der(alloc);
    der_wrap(sig_alg_der, 0x30u, sig_alg_body.as_ref());

    // 3. Validity (UTCTime for 1950..2049, GeneralizedTime otherwise per RFC 5280 §4.1.2.5)
    const i64 sys_s = wall_clock_ns() / 1000000000LL;
    const i64 nb_s = (sys_s >= 1735689600LL) ? (sys_s - 86400LL) : 1735689600LL;
    const i64 na_s = nb_s + 10LL * 365LL * 86400LL;
    Array<u8> val_body(alloc);
    append_asn1_time(val_body, nb_s);
    append_asn1_time(val_body, na_s);
    Array<u8> validity_der(alloc);
    der_wrap(validity_der, 0x30u, val_body.as_ref());

    // 4. SubjectPublicKeyInfo (id-ecPublicKey, prime256v1)
    Array<u8> spki_alg_body(alloc);
    der_wrap(spki_alg_body, 0x06u, ByteRef(kOidEcPublicKey, sizeof(kOidEcPublicKey)));
    der_wrap(spki_alg_body, 0x06u, ByteRef(kOidPrime256v1, sizeof(kOidPrime256v1)));
    Array<u8> spki_body(alloc);
    der_wrap(spki_body, 0x30u, spki_alg_body.as_ref());
    der_append_bitstring(spki_body, kp.public_key.as_ref());
    Array<u8> spki_der(alloc);
    der_wrap(spki_der, 0x30u, spki_body.as_ref());

    // 5. Extensions: BasicConstraints(CA:FALSE), KeyUsage(digitalSignature), SubjectAltName
    Array<u8> exts_body(alloc);
    {
        // BasicConstraints (critical, empty SEQUENCE = CA:FALSE)
        Array<u8> ext_b(alloc);
        der_wrap(ext_b, 0x06u, ByteRef(kOidBasicConstraints, sizeof(kOidBasicConstraints)));
        const u8 btrue = 0xFFu;
        der_wrap(ext_b, 0x01u, ByteRef(&btrue, 1u));
        const u8 empty_seq[2] = {0x30u, 0x00u};
        der_wrap(ext_b, 0x04u, ByteRef(empty_seq, 2u));
        der_wrap(exts_body, 0x30u, ext_b.as_ref());
    }
    {
        // KeyUsage (critical, digitalSignature = bit 0 -> 0x80, 7 unused bits)
        Array<u8> ext_b(alloc);
        der_wrap(ext_b, 0x06u, ByteRef(kOidKeyUsage, sizeof(kOidKeyUsage)));
        const u8 btrue = 0xFFu;
        der_wrap(ext_b, 0x01u, ByteRef(&btrue, 1u));
        const u8 ku_val[4] = {0x03u, 0x02u, 0x07u, 0x80u};
        der_wrap(ext_b, 0x04u, ByteRef(ku_val, 4u));
        der_wrap(exts_body, 0x30u, ext_b.as_ref());
    }
    {
        // SubjectAltName
        Array<u8> san_list(alloc);
        auto add_dns = [&](StringRef dns) {
            der_wrap(san_list, 0x82u, ByteRef(reinterpret_cast<const u8*>(dns.data()), dns.size()));
        };
        const auto cn_ip = IpAddr::parse(cn);
        if (cn_ip.is_ok()) {
            const IpAddr ip = cn_ip.value();
            if (ip.is_v4()) der_wrap(san_list, 0x87u, ByteRef(ip.as_v4().octets, 4u));
            else der_wrap(san_list, 0x87u, ByteRef(ip.as_v6().octets, 16u));
        } else {
            add_dns(cn);
        }
        if (!ascii_eq_icase(cn, "localhost")) add_dns("localhost");
        const u8 lo4[4] = {127u, 0u, 0u, 1u};
        const u8 lo6[16] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
        der_wrap(san_list, 0x87u, ByteRef(lo4, 4u));
        der_wrap(san_list, 0x87u, ByteRef(lo6, 16u));

        Array<u8> san_seq(alloc);
        der_wrap(san_seq, 0x30u, san_list.as_ref());
        Array<u8> ext_b(alloc);
        der_wrap(ext_b, 0x06u, ByteRef(kOidSan, sizeof(kOidSan)));
        der_wrap(ext_b, 0x04u, san_seq.as_ref());
        der_wrap(exts_body, 0x30u, ext_b.as_ref());
    }
    Array<u8> exts_seq(alloc);
    der_wrap(exts_seq, 0x30u, exts_body.as_ref());

    // 6. TBSCertificate
    u8 serial[16] = {};
    KEEL_TRY(os_random_bytes(MutByteRef(serial, sizeof(serial))));
    serial[0] = as<u8>((serial[0] & 0x7Fu) | 0x01u);

    Array<u8> tbs_body(alloc);
    const u8 ver_v3[3] = {0x02u, 0x01u, 0x02u};
    der_wrap(tbs_body, 0xA0u, ByteRef(ver_v3, sizeof(ver_v3)));
    der_append_int_uint(tbs_body, ByteRef(serial, sizeof(serial)));
    for (usize i = 0u; i < sig_alg_der.size(); ++i) tbs_body.push_back(sig_alg_der[i]);
    for (usize i = 0u; i < name_der.size(); ++i) tbs_body.push_back(name_der[i]);
    for (usize i = 0u; i < validity_der.size(); ++i) tbs_body.push_back(validity_der[i]);
    for (usize i = 0u; i < name_der.size(); ++i) tbs_body.push_back(name_der[i]);
    for (usize i = 0u; i < spki_der.size(); ++i) tbs_body.push_back(spki_der[i]);
    der_wrap(tbs_body, 0xA3u, exts_seq.as_ref());

    Array<u8> tbs_der(alloc);
    der_wrap(tbs_der, 0x30u, tbs_body.as_ref());

    // 7. Sign TBSCertificate with ECDSA P-256 / SHA-256
    const auto tbs_hash = crypto::sha256(tbs_der.as_ref());
    StaticArray<u8, 64> raw_sig{};
    KEEL_TRY(crypto::p256_ecdsa_sign(kp.secret_key, tbs_hash.as_ref(), raw_sig));
    const Array<u8> sig_der = ecdsa_raw_to_der(raw_sig, alloc);

    Array<u8> cert_body(alloc);
    for (usize i = 0u; i < tbs_der.size(); ++i) cert_body.push_back(tbs_der[i]);
    for (usize i = 0u; i < sig_alg_der.size(); ++i) cert_body.push_back(sig_alg_der[i]);
    der_append_bitstring(cert_body, sig_der.as_ref());
    Array<u8> cert_der(alloc);
    der_wrap(cert_der, 0x30u, cert_body.as_ref());

    // 8. Build PKCS#8 private key DER wrapping SEC1 ECPrivateKey
    Array<u8> sec1_body(alloc);
    const u8 one[1] = {1u};
    der_append_int_uint(sec1_body, ByteRef(one, 1u));
    der_wrap(sec1_body, 0x04u, kp.secret_key.as_ref());
    Array<u8> curve_tlv(alloc);
    der_wrap(curve_tlv, 0x06u, ByteRef(kOidPrime256v1, sizeof(kOidPrime256v1)));
    der_wrap(sec1_body, 0xA0u, curve_tlv.as_ref());
    Array<u8> pub_bs(alloc);
    der_append_bitstring(pub_bs, kp.public_key.as_ref());
    der_wrap(sec1_body, 0xA1u, pub_bs.as_ref());
    Array<u8> sec1_der(alloc);
    der_wrap(sec1_der, 0x30u, sec1_body.as_ref());

    Array<u8> pk8_body(alloc);
    const u8 zero[1] = {0u};
    der_append_int_uint(pk8_body, ByteRef(zero, 1u));
    der_wrap(pk8_body, 0x30u, spki_alg_body.as_ref());
    der_wrap(pk8_body, 0x04u, sec1_der.as_ref());
    Array<u8> pk8_der(alloc);
    der_wrap(pk8_der, 0x30u, pk8_body.as_ref());

    SelfSignedCert out(alloc);
    out.cert_pem = base64_encode_pem("CERTIFICATE", cert_der.as_ref(), alloc);
    out.private_key_pem = base64_encode_pem("PRIVATE KEY", pk8_der.as_ref(), alloc);
    crypto::secure_zero(sec1_body.as_mut_ref());
    crypto::secure_zero(sec1_der.as_mut_ref());
    crypto::secure_zero(pk8_body.as_mut_ref());
    crypto::secure_zero(pk8_der.as_mut_ref());
    return out;
}

} // namespace keel::net::detail
