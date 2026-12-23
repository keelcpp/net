#include "keel/net/tls.h"

#include "keel/array.h"
#include "keel/crypto/aes.h"
#include "keel/crypto/chacha20.h"
#include "keel/crypto/ct.h"
#include "keel/crypto/curve25519.h"
#include "keel/crypto/digest.h"
#include "keel/crypto/hmac.h"
#include "keel/crypto/p256.h"
#include "keel/crypto/random.h"
#if !defined(KEEL_FREESTANDING)
#include "keel/fs.h"
#endif
#include "keel/memory.h"
#include "keel/net/addr.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/small_array.h"
#include "keel/static_array.h"
#include "keel/string.h"
#include "keel/time.h"
#include "net_internal.h"
#include "x509.h"

namespace keel::net::detail {

namespace {

// ---------------------------------------------------------------------------
// RFC 8446 constants
// ---------------------------------------------------------------------------
inline constexpr u16 kTlsLegacyVersion = 0x0303u;
inline constexpr u16 kTlsVersion13 = 0x0304u;

inline constexpr u8 kCtChangeCipherSpec = 20u;
inline constexpr u8 kCtAlert = 21u;
inline constexpr u8 kCtHandshake = 22u;
inline constexpr u8 kCtApplicationData = 23u;

inline constexpr u8 kAlertLevelWarning = 1u;
inline constexpr u8 kAlertLevelFatal = 2u;
inline constexpr u8 kAlertCloseNotify = 0u;
inline constexpr u8 kAlertUnexpectedMessage = 10u;
inline constexpr u8 kAlertBadRecordMac = 20u;
inline constexpr u8 kAlertRecordOverflow = 22u;
inline constexpr u8 kAlertHandshakeFailure = 40u;
inline constexpr u8 kAlertBadCertificate = 42u;
inline constexpr u8 kAlertIllegalParameter = 47u;
inline constexpr u8 kAlertDecodeError = 50u;
inline constexpr u8 kAlertDecryptError = 51u;
inline constexpr u8 kAlertProtocolVersion = 70u;
inline constexpr u8 kAlertMissingExtension = 109u;
inline constexpr u8 kAlertNoApplicationProtocol = 120u;

inline constexpr u8 kHsClientHello = 1u;
inline constexpr u8 kHsServerHello = 2u;
inline constexpr u8 kHsNewSessionTicket = 4u;
inline constexpr u8 kHsEncryptedExtensions = 8u;
inline constexpr u8 kHsCertificate = 11u;
inline constexpr u8 kHsCertificateVerify = 15u;
inline constexpr u8 kHsFinished = 20u;
inline constexpr u8 kHsKeyUpdate = 24u;
inline constexpr u8 kHsMessageHash = 254u;

inline constexpr u16 kCsAes128GcmSha256 = 0x1301u;
inline constexpr u16 kCsAes256GcmSha384 = 0x1302u;
inline constexpr u16 kCsChacha20Poly1305Sha256 = 0x1303u;

inline constexpr u16 kGroupSecp256r1 = 0x0017u;
inline constexpr u16 kGroupX25519 = 0x001Du;

inline constexpr u16 kSigEcdsaSecp256r1Sha256 = 0x0403u;
inline constexpr u16 kSigRsaPssRsaeSha256 = 0x0804u;
inline constexpr u16 kSigRsaPssRsaeSha384 = 0x0805u;
inline constexpr u16 kSigRsaPssRsaeSha512 = 0x0806u;
inline constexpr u16 kSigEd25519 = 0x0807u;

inline constexpr u16 kExtServerName = 0x0000u;
inline constexpr u16 kExtSupportedGroups = 0x000Au;
inline constexpr u16 kExtSignatureAlgorithms = 0x000Du;
inline constexpr u16 kExtAlpn = 0x0010u;
inline constexpr u16 kExtPreSharedKey = 0x0029u;
inline constexpr u16 kExtSupportedVersions = 0x002Bu;
inline constexpr u16 kExtPskKeyExchangeModes = 0x002Du;
inline constexpr u16 kExtKeyShare = 0x0033u;

inline constexpr usize kMaxPlaintext = 16384u;
inline constexpr usize kMaxCiphertext = kMaxPlaintext + 256u; // 16640
inline constexpr usize kMaxRecordWire = 5u + kMaxCiphertext;   // 16645
inline constexpr usize kMaxTxWire = 5u + kMaxPlaintext + 1u + 16u; // 16406
inline constexpr usize kMaxHandshakeMsg = 256u * 1024u;
inline constexpr usize kMaxAlpnLen = 64u;
inline constexpr usize kMaxTicketLen = 512u;
inline constexpr usize kMaxPeerLeafDer = 2048u;
inline constexpr usize kMaxHashLen = 48u;
inline constexpr usize kMaxEmptyOrCtrlRecords = 32u;
inline constexpr usize kAeadTagLen = 16u;
inline constexpr usize kIvLen = 12u;

inline constexpr u8 kHrrRandom[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

inline constexpr u8 kTicketMagic[4] = {'K', 'T', 'S', '1'};
inline constexpr u8 kSessionMagic[4] = {'K', 'L', 'S', '2'};
inline constexpr u32 kDefaultTicketLifetimeS = 86400u;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------
inline u16 read_u16_be(const u8* p) noexcept {
    return as<u16>((as<u16>(p[0]) << 8u) | as<u16>(p[1]));
}

inline u32 read_u24_be(const u8* p) noexcept {
    return (as<u32>(p[0]) << 16u) | (as<u32>(p[1]) << 8u) | as<u32>(p[2]);
}

inline u32 read_u32_be(const u8* p) noexcept {
    return (as<u32>(p[0]) << 24u) | (as<u32>(p[1]) << 16u) |
           (as<u32>(p[2]) << 8u) | as<u32>(p[3]);
}

inline u64 read_u64_be(const u8* p) noexcept {
    return (as<u64>(read_u32_be(p)) << 32u) | as<u64>(read_u32_be(p + 4));
}

inline void append_u8(Array<u8>& out, u8 v) { out.push_back(v); }

inline void append_u16_be(Array<u8>& out, u16 v) {
    out.push_back(as<u8>((v >> 8u) & 0xFFu));
    out.push_back(as<u8>(v & 0xFFu));
}

inline void append_u24_be(Array<u8>& out, u32 v) {
    out.push_back(as<u8>((v >> 16u) & 0xFFu));
    out.push_back(as<u8>((v >> 8u) & 0xFFu));
    out.push_back(as<u8>(v & 0xFFu));
}

inline void append_u32_be(Array<u8>& out, u32 v) {
    out.push_back(as<u8>((v >> 24u) & 0xFFu));
    out.push_back(as<u8>((v >> 16u) & 0xFFu));
    out.push_back(as<u8>((v >> 8u) & 0xFFu));
    out.push_back(as<u8>(v & 0xFFu));
}

inline void append_u64_be(Array<u8>& out, u64 v) {
    append_u32_be(out, as<u32>((v >> 32u) & 0xFFFFFFFFu));
    append_u32_be(out, as<u32>(v & 0xFFFFFFFFu));
}

inline void append_bytes(Array<u8>& out, const u8* data, usize len) {
    if (len == 0u) return;
    const usize old = out.size();
    out.resize(old + len);
    mem_copy(out.data() + old, data, len);
}

inline void append_bytes(Array<u8>& out, ByteRef b) {
    append_bytes(out, b.data(), b.size());
}

inline void write_u16_be(u8* p, u16 v) noexcept {
    p[0] = as<u8>((v >> 8u) & 0xFFu);
    p[1] = as<u8>(v & 0xFFu);
}

inline void write_u24_be(u8* p, u32 v) noexcept {
    p[0] = as<u8>((v >> 16u) & 0xFFu);
    p[1] = as<u8>((v >> 8u) & 0xFFu);
    p[2] = as<u8>(v & 0xFFu);
}

inline void patch_u16_be(Array<u8>& out, usize offset, u16 v) noexcept {
    write_u16_be(out.data() + offset, v);
}

inline void patch_u24_be(Array<u8>& out, usize offset, u32 v) noexcept {
    write_u24_be(out.data() + offset, v);
}

struct BufReader {
    const u8* p = nullptr;
    const u8* end = nullptr;

    BufReader() noexcept = default;
    explicit BufReader(ByteRef b) noexcept : p(b.data()), end(b.data() + b.size()) {}
    BufReader(const u8* data, usize len) noexcept : p(data), end(data + len) {}

    [[nodiscard]] usize remaining() const noexcept { return as<usize>(end - p); }
    [[nodiscard]] bool empty() const noexcept { return p >= end; }

    [[nodiscard]] bool read_u8(u8& v) noexcept {
        if (remaining() < 1u) return false;
        v = *p++;
        return true;
    }

    [[nodiscard]] bool read_u16(u16& v) noexcept {
        if (remaining() < 2u) return false;
        v = read_u16_be(p);
        p += 2;
        return true;
    }

    [[nodiscard]] bool read_u24(u32& v) noexcept {
        if (remaining() < 3u) return false;
        v = read_u24_be(p);
        p += 3;
        return true;
    }

    [[nodiscard]] bool read_u32(u32& v) noexcept {
        if (remaining() < 4u) return false;
        v = read_u32_be(p);
        p += 4;
        return true;
    }

    [[nodiscard]] bool read_u64(u64& v) noexcept {
        if (remaining() < 8u) return false;
        v = read_u64_be(p);
        p += 8;
        return true;
    }

    [[nodiscard]] bool read_bytes(usize n, ByteRef& out) noexcept {
        if (remaining() < n) return false;
        out = ByteRef(p, n);
        p += n;
        return true;
    }

    [[nodiscard]] bool read_vec8(ByteRef& out) noexcept {
        u8 len = 0u;
        if (!read_u8(len)) return false;
        return read_bytes(len, out);
    }

    [[nodiscard]] bool read_vec16(ByteRef& out) noexcept {
        u16 len = 0u;
        if (!read_u16(len)) return false;
        return read_bytes(len, out);
    }

    [[nodiscard]] bool read_vec24(ByteRef& out) noexcept {
        u32 len = 0u;
        if (!read_u24(len)) return false;
        return read_bytes(len, out);
    }
};

struct CipherSuiteInfo {
    u16 id = kCsAes128GcmSha256;
    crypto::DigestAlgorithm hash = crypto::DigestAlgorithm::Sha256;
    usize hash_len = 32u;
    usize key_len = 16u;
    bool is_chacha = false;
};

[[nodiscard]] bool cipher_suite_info(u16 id, CipherSuiteInfo& out) noexcept {
    switch (id) {
    case kCsAes128GcmSha256:
        out = {id, crypto::DigestAlgorithm::Sha256, 32u, 16u, false};
        return true;
    case kCsAes256GcmSha384:
        out = {id, crypto::DigestAlgorithm::Sha384, 48u, 32u, false};
        return true;
    case kCsChacha20Poly1305Sha256:
        out = {id, crypto::DigestAlgorithm::Sha256, 32u, 32u, true};
        return true;
    default:
        return false;
    }
}

[[nodiscard]] bool is_ip_literal(StringRef host) noexcept {
    return Ipv4Addr::parse(host).is_ok() || Ipv6Addr::parse(host).is_ok();
}

[[nodiscard]] bool host_eq_icase(StringRef a, StringRef b) noexcept {
    if (a.size() != b.size()) return false;
    for (usize i = 0u; i < a.size(); ++i) {
        const char ca = (a[i] >= 'A' && a[i] <= 'Z') ? as<char>(a[i] + ('a' - 'A')) : a[i];
        const char cb = (b[i] >= 'A' && b[i] <= 'Z') ? as<char>(b[i] + ('a' - 'A')) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

[[nodiscard]] bool scheme_matches_key(u16 scheme, X509KeyKind kind) noexcept {
    if (kind == X509KeyKind::EcP256) return scheme == kSigEcdsaSecp256r1Sha256;
    if (kind == X509KeyKind::Ed25519) return scheme == kSigEd25519;
    return false;
}

// ---------------------------------------------------------------------------
// Zero-allocation TLS 1.3 HKDF & Key Schedule primitives
// ---------------------------------------------------------------------------
void tls_hmac_into(crypto::DigestAlgorithm alg, ByteRef key, ByteRef data, u8* out) noexcept {
    crypto::Hmac h(alg, key);
    h.update(data);
    keel::discard(h.finalize_into(MutByteRef(out, crypto::digest_output_size(alg))));
}

void hkdf_extract_into(crypto::DigestAlgorithm alg, ByteRef salt, ByteRef ikm, u8* out) noexcept {
    const usize hlen = crypto::digest_output_size(alg);
    u8 zeros[kMaxHashLen]{};
    const ByteRef eff_salt = salt.empty() ? ByteRef(zeros, hlen) : salt;
    const ByteRef eff_ikm = ikm.empty() ? ByteRef(zeros, hlen) : ikm;
    tls_hmac_into(alg, eff_salt, eff_ikm, out);
}

void hkdf_expand_label_into(crypto::DigestAlgorithm alg,
                            ByteRef secret,
                            StringRef label,
                            ByteRef context,
                            u8* out,
                            usize out_len) noexcept {
    // HkdfLabel = length(2) || (6 + label.size())(1) || "tls13 " || label || context.size()(1) || context
    u8 info[2u + 1u + 6u + 32u + 1u + kMaxHashLen]{};
    usize pos = 0u;
    info[pos++] = as<u8>((out_len >> 8u) & 0xFFu);
    info[pos++] = as<u8>(out_len & 0xFFu);
    const usize full_label_len = 6u + label.size();
    info[pos++] = as<u8>(full_label_len);
    mem_copy(info + pos, "tls13 ", 6u);
    pos += 6u;
    if (!label.empty()) {
        mem_copy(info + pos, label.data(), label.size());
        pos += label.size();
    }
    info[pos++] = as<u8>(context.size());
    if (!context.empty()) {
        mem_copy(info + pos, context.data(), context.size());
        pos += context.size();
    }

    const usize hlen = crypto::digest_output_size(alg);
    u8 prev[kMaxHashLen]{};
    usize prev_len = 0u;
    usize written = 0u;
    u8 counter = 1u;
    while (written < out_len) {
        crypto::Hmac h(alg, secret);
        if (prev_len > 0u) h.update(ByteRef(prev, prev_len));
        h.update(ByteRef(info, pos));
        h.update(ByteRef(&counter, 1u));
        keel::discard(h.finalize_into(MutByteRef(prev, hlen)));
        prev_len = hlen;
        const usize take = keel::min(hlen, out_len - written);
        mem_copy(out + written, prev, take);
        written += take;
        ++counter;
    }
    crypto::secure_zero(MutByteRef(prev, sizeof(prev)));
}

void empty_transcript_hash(crypto::DigestAlgorithm alg, u8* out) noexcept {
    crypto::Digest d(alg);
    keel::discard(d.finalize_into(MutByteRef(out, crypto::digest_output_size(alg))));
}

void derive_secret_into(crypto::DigestAlgorithm alg,
                        ByteRef secret,
                        StringRef label,
                        ByteRef transcript_hash,
                        u8* out) noexcept {
    const usize hlen = crypto::digest_output_size(alg);
    hkdf_expand_label_into(alg, secret, label, transcript_hash, out, hlen);
}

void compute_finished_verify(crypto::DigestAlgorithm alg,
                             ByteRef traffic_secret,
                             ByteRef transcript_hash,
                             u8* out) noexcept {
    const usize hlen = crypto::digest_output_size(alg);
    u8 finished_key[kMaxHashLen]{};
    hkdf_expand_label_into(alg, traffic_secret, "finished", {}, finished_key, hlen);
    tls_hmac_into(alg, ByteRef(finished_key, hlen), transcript_hash, out);
    crypto::secure_zero(MutByteRef(finished_key, sizeof(finished_key)));
}

// ---------------------------------------------------------------------------
// Running Transcript Hash (supports HRR message_hash replacement per §4.4.1)
// ---------------------------------------------------------------------------
struct Transcript {
    crypto::Digest digest{crypto::DigestAlgorithm::Sha256};
    usize hash_len = 32u;

    void reset(crypto::DigestAlgorithm alg) noexcept {
        digest = crypto::Digest(alg);
        hash_len = crypto::digest_output_size(alg);
    }

    void update(ByteRef msg) noexcept {
        if (!msg.empty()) digest.update(msg);
    }

    void hash_into(u8* out) const noexcept {
        crypto::Digest copy = digest;
        keel::discard(copy.finalize_into(MutByteRef(out, hash_len)));
    }

    void replace_with_message_hash(const u8 ch1_hash[kMaxHashLen]) noexcept {
        crypto::DigestAlgorithm alg = digest.algorithm();
        digest = crypto::Digest(alg);
        u8 hdr[4] = {kHsMessageHash, 0u, 0u, as<u8>(hash_len)};
        digest.update(ByteRef(hdr, 4u));
        digest.update(ByteRef(ch1_hash, hash_len));
    }
};

// ---------------------------------------------------------------------------
// Reusable AEAD Cipher State (zero allocations per record)
// ---------------------------------------------------------------------------
struct CipherState {
    bool active = false;
    bool is_chacha = false;
    usize key_len = 16u;
    usize hash_len = 32u;
    crypto::DigestAlgorithm hash_alg = crypto::DigestAlgorithm::Sha256;

    u8 secret[kMaxHashLen]{};
    StaticArray<u8, 32> chacha_key{};
    crypto::AesGcm aes_gcm{};
    u8 iv[kIvLen]{};
    u64 seq = 0u;

    CipherState() noexcept = default;
    ~CipherState() noexcept { wipe(); }

    void wipe() noexcept {
        active = false;
        seq = 0u;
        crypto::secure_zero(MutByteRef(secret, sizeof(secret)));
        crypto::secure_zero(MutByteRef(chacha_key.data(), chacha_key.size()));
        crypto::secure_zero(MutByteRef(iv, sizeof(iv)));
        aes_gcm = crypto::AesGcm{};
    }

    [[nodiscard]] Error init(const CipherSuiteInfo& cs, const u8* traffic_secret) noexcept {
        wipe();
        is_chacha = cs.is_chacha;
        key_len = cs.key_len;
        hash_len = cs.hash_len;
        hash_alg = cs.hash;
        mem_copy(secret, traffic_secret, hash_len);

        u8 key[32]{};
        hkdf_expand_label_into(hash_alg, ByteRef(secret, hash_len), "key", {}, key, key_len);
        hkdf_expand_label_into(hash_alg, ByteRef(secret, hash_len), "iv", {}, iv, kIvLen);

        Error err = Error::ok();
        if (is_chacha) {
            mem_copy(chacha_key.data(), key, 32u);
        } else {
            err = aes_gcm.init(ByteRef(key, key_len));
        }
        crypto::secure_zero(MutByteRef(key, sizeof(key)));
        if (err.is_err()) {
            wipe();
            return err;
        }
        seq = 0u;
        active = true;
        return Error::ok();
    }

    [[nodiscard]] Error key_update() noexcept {
        if (!active) return Error{ErrorCode::InvalidArgument, 0};
        CipherSuiteInfo cs{0u, hash_alg, hash_len, key_len, is_chacha};
        u8 next_secret[kMaxHashLen]{};
        hkdf_expand_label_into(hash_alg, ByteRef(secret, hash_len), "traffic upd", {}, next_secret, hash_len);
        const Error err = init(cs, next_secret);
        crypto::secure_zero(MutByteRef(next_secret, sizeof(next_secret)));
        return err;
    }

    void make_nonce(u8 out[kIvLen]) const noexcept {
        mem_copy(out, iv, kIvLen);
        u64 s = seq;
        for (usize i = 0u; i < 8u; ++i) {
            out[kIvLen - 1u - i] ^= as<u8>(s & 0xFFu);
            s >>= 8u;
        }
    }

    [[nodiscard]] Error seal(u8* inner_and_tag, usize inner_len, const u8 aad[5]) noexcept {
        if (!active) return Error{ErrorCode::InvalidArgument, 0};
        if (seq == keel::Limits<u64>::kMax) return Error{ErrorCode::Overflow, 0};
        u8 nonce[kIvLen]{};
        make_nonce(nonce);
        StaticArray<u8, kAeadTagLen> tag{};
        Error err = Error::ok();
        if (is_chacha) {
            StaticArray<u8, 12> n{};
            mem_copy(n.data(), nonce, kIvLen);
            err = crypto::chacha20_poly1305_encrypt(
                chacha_key, n, ByteRef(aad, 5u),
                ByteRef(inner_and_tag, inner_len),
                MutByteRef(inner_and_tag, inner_len), tag);
        } else {
            err = aes_gcm.encrypt(
                ByteRef(nonce, kIvLen), ByteRef(aad, 5u),
                ByteRef(inner_and_tag, inner_len),
                MutByteRef(inner_and_tag, inner_len), tag);
        }
        crypto::secure_zero(MutByteRef(nonce, sizeof(nonce)));
        if (err.is_err()) return err;
        mem_copy(inner_and_tag + inner_len, tag.data(), kAeadTagLen);
        ++seq;
        return Error::ok();
    }

    [[nodiscard]] Error open(u8* ct_and_tag, usize ct_len, const u8 aad[5], usize& out_plain_len) noexcept {
        if (!active || ct_len < kAeadTagLen) return Error{ErrorCode::VerificationFailed, 0};
        if (seq == keel::Limits<u64>::kMax) return Error{ErrorCode::Overflow, 0};
        const usize plain_len = ct_len - kAeadTagLen;
        u8 nonce[kIvLen]{};
        make_nonce(nonce);
        StaticArray<u8, kAeadTagLen> tag{};
        mem_copy(tag.data(), ct_and_tag + plain_len, kAeadTagLen);
        Error err = Error::ok();
        if (is_chacha) {
            StaticArray<u8, 12> n{};
            mem_copy(n.data(), nonce, kIvLen);
            err = crypto::chacha20_poly1305_decrypt(
                chacha_key, n, ByteRef(aad, 5u),
                ByteRef(ct_and_tag, plain_len), tag,
                MutByteRef(ct_and_tag, plain_len));
        } else {
            err = aes_gcm.decrypt(
                ByteRef(nonce, kIvLen), ByteRef(aad, 5u),
                ByteRef(ct_and_tag, plain_len), tag,
                MutByteRef(ct_and_tag, plain_len));
        }
        crypto::secure_zero(MutByteRef(nonce, sizeof(nonce)));
        if (err.is_err()) return err;
        ++seq;
        out_plain_len = plain_len;
        return Error::ok();
    }
};

// ---------------------------------------------------------------------------
// Saved ticket / session data (fixed-size buffers for zero-alloc post-handshake)
// ---------------------------------------------------------------------------
struct StoredTicket {
    bool valid = false;
    u16 cipher_suite = 0u;
    u8 psk_len = 0u;
    u8 psk[kMaxHashLen]{};
    u32 ticket_age_add = 0u;
    u64 issued_ms = 0u;
    u16 ticket_len = 0u;
    u8 ticket[kMaxTicketLen]{};
    u16 sni_len = 0u;
    char sni[256]{};
    u8 alpn_len = 0u;
    char alpn[kMaxAlpnLen]{};
    u16 leaf_der_len = 0u;
    u8 leaf_der[kMaxPeerLeafDer]{};

    ~StoredTicket() noexcept { wipe(); }

    void wipe() noexcept {
        valid = false;
        psk_len = 0u;
        ticket_len = 0u;
        leaf_der_len = 0u;
        crypto::secure_zero(MutByteRef(psk, sizeof(psk)));
    }
};

// ---------------------------------------------------------------------------
// Parsed TLS messages & extensions
// ---------------------------------------------------------------------------
struct KeyShareEntry {
    u16 group = 0u;
    ByteRef key_exchange{};
};

struct ParsedClientHello {
    ByteRef legacy_session_id{};
    SmallArray<u16, 8> cipher_suites{};
    bool has_tls13 = false;
    bool has_psk_dhe_ke = false;
    StringRef server_name{};
    SmallArray<u16, 4> groups{};
    SmallArray<u16, 8> sig_algs{};
    SmallArray<StringRef, 8> alpn{};
    SmallArray<KeyShareEntry, 4> key_shares{};
    bool has_psk = false;
    ByteRef psk_identity{};
    ByteRef psk_binder{};
    usize binders_offset = 0u; // byte offset inside raw ClientHello handshake message

    explicit ParsedClientHello(Allocator* alloc) noexcept
        : cipher_suites(alloc), groups(alloc), sig_algs(alloc), alpn(alloc), key_shares(alloc) {}
};

struct ParsedServerHello {
    bool is_hrr = false;
    u16 cipher_suite = 0u;
    ByteRef legacy_session_id{};
    bool has_tls13 = false;
    u16 hrr_group = 0u;
    KeyShareEntry key_share{};
    bool has_selected_psk = false;
    u16 selected_psk_identity = 0u;
};

[[nodiscard]] bool parse_client_hello(ByteRef hs_msg, ParsedClientHello& out) {
    if (hs_msg.size() < 4u || hs_msg[0] != kHsClientHello) return false;
    BufReader r(hs_msg.slice(4u));
    u16 legacy_ver = 0u;
    ByteRef random_bytes{};
    if (!r.read_u16(legacy_ver) || legacy_ver != kTlsLegacyVersion) return false;
    if (!r.read_bytes(32u, random_bytes)) return false;
    if (!r.read_vec8(out.legacy_session_id) || out.legacy_session_id.size() > 32u) return false;

    ByteRef cs_bytes{};
    if (!r.read_vec16(cs_bytes) || cs_bytes.empty() || (cs_bytes.size() % 2u) != 0u) return false;
    for (usize i = 0u; i < cs_bytes.size(); i += 2u) {
        out.cipher_suites.push_back(read_u16_be(cs_bytes.data() + i));
    }

    ByteRef comp{};
    if (!r.read_vec8(comp) || comp.empty()) return false;

    ByteRef exts_bytes{};
    if (!r.read_vec16(exts_bytes) || !r.empty()) return false;

    BufReader er(exts_bytes);
    while (!er.empty()) {
        u16 etype = 0u;
        ByteRef edata{};
        if (!er.read_u16(etype) || !er.read_vec16(edata)) return false;

        if (etype == kExtPreSharedKey) {
            // RFC 8446 §4.2.11: pre_shared_key MUST be the last extension.
            if (!er.empty()) return false;
            BufReader pr(edata);
            ByteRef ids{};
            if (!pr.read_vec16(ids) || ids.empty()) return false;
            const usize binders_len_pos = as<usize>(pr.p - hs_msg.data());
            ByteRef binders{};
            if (!pr.read_vec16(binders) || binders.empty() || !pr.empty()) return false;

            BufReader ir(ids);
            ByteRef id0{};
            u32 age0 = 0u;
            if (!ir.read_vec16(id0) || !ir.read_u32(age0)) return false;
            BufReader br(binders);
            ByteRef b0{};
            if (!br.read_vec8(b0)) return false;
            out.has_psk = true;
            out.psk_identity = id0;
            out.psk_binder = b0;
            out.binders_offset = binders_len_pos;
            continue;
        }

        BufReader dr(edata);
        switch (etype) {
        case kExtSupportedVersions: {
            ByteRef vers{};
            if (!dr.read_vec8(vers) || (vers.size() % 2u) != 0u) return false;
            for (usize i = 0u; i < vers.size(); i += 2u) {
                if (read_u16_be(vers.data() + i) == kTlsVersion13) out.has_tls13 = true;
            }
            break;
        }
        case kExtServerName: {
            ByteRef list{};
            if (!dr.read_vec16(list)) return false;
            BufReader lr(list);
            while (!lr.empty()) {
                u8 nt = 0u;
                ByteRef nv{};
                if (!lr.read_u8(nt) || !lr.read_vec16(nv)) return false;
                if (nt == 0u && !nv.empty()) {
                    out.server_name = StringRef(reinterpret_cast<const char*>(nv.data()), nv.size());
                }
            }
            break;
        }
        case kExtSupportedGroups: {
            ByteRef gl{};
            if (!dr.read_vec16(gl) || (gl.size() % 2u) != 0u) return false;
            for (usize i = 0u; i < gl.size(); i += 2u) {
                out.groups.push_back(read_u16_be(gl.data() + i));
            }
            break;
        }
        case kExtSignatureAlgorithms: {
            ByteRef sl{};
            if (!dr.read_vec16(sl) || (sl.size() % 2u) != 0u) return false;
            for (usize i = 0u; i < sl.size(); i += 2u) {
                out.sig_algs.push_back(read_u16_be(sl.data() + i));
            }
            break;
        }
        case kExtAlpn: {
            ByteRef al{};
            if (!dr.read_vec16(al)) return false;
            BufReader ar(al);
            while (!ar.empty()) {
                ByteRef proto{};
                if (!ar.read_vec8(proto) || proto.empty()) return false;
                out.alpn.push_back(StringRef(reinterpret_cast<const char*>(proto.data()), proto.size()));
            }
            break;
        }
        case kExtKeyShare: {
            ByteRef kl{};
            if (!dr.read_vec16(kl)) return false;
            BufReader kr(kl);
            while (!kr.empty()) {
                KeyShareEntry e{};
                if (!kr.read_u16(e.group) || !kr.read_vec16(e.key_exchange)) return false;
                out.key_shares.push_back(e);
            }
            break;
        }
        case kExtPskKeyExchangeModes: {
            ByteRef modes{};
            if (!dr.read_vec8(modes)) return false;
            for (usize i = 0u; i < modes.size(); ++i) {
                if (modes[i] == 1u) out.has_psk_dhe_ke = true;
            }
            break;
        }
        default:
            break;
        }
    }
    return true;
}

[[nodiscard]] bool parse_server_hello(ByteRef body, ParsedServerHello& out) noexcept {
    BufReader r(body);
    u16 legacy_ver = 0u;
    ByteRef rnd{};
    if (!r.read_u16(legacy_ver) || legacy_ver != kTlsLegacyVersion) return false;
    if (!r.read_bytes(32u, rnd)) return false;
    out.is_hrr = (mem_cmp(rnd.data(), kHrrRandom, 32u) == 0);
    if (!r.read_vec8(out.legacy_session_id)) return false;
    if (!r.read_u16(out.cipher_suite)) return false;
    u8 comp = 0u;
    if (!r.read_u8(comp) || comp != 0u) return false;
    ByteRef exts{};
    if (!r.read_vec16(exts) || !r.empty()) return false;

    BufReader er(exts);
    while (!er.empty()) {
        u16 etype = 0u;
        ByteRef edata{};
        if (!er.read_u16(etype) || !er.read_vec16(edata)) return false;
        BufReader dr(edata);
        switch (etype) {
        case kExtSupportedVersions: {
            u16 ver = 0u;
            if (!dr.read_u16(ver) || !dr.empty()) return false;
            out.has_tls13 = (ver == kTlsVersion13);
            break;
        }
        case kExtKeyShare: {
            if (out.is_hrr) {
                if (!dr.read_u16(out.hrr_group) || !dr.empty()) return false;
            } else {
                if (!dr.read_u16(out.key_share.group) || !dr.read_vec16(out.key_share.key_exchange) || !dr.empty()) {
                    return false;
                }
            }
            break;
        }
        case kExtPreSharedKey: {
            if (!dr.read_u16(out.selected_psk_identity) || !dr.empty()) return false;
            out.has_selected_psk = true;
            break;
        }
        default:
            break;
        }
    }
    return true;
}

[[nodiscard]] bool serialize_session(const StoredTicket& t, Array<u8>& out) {
    if (!t.valid) return false;
    out.clear();
    append_bytes(out, kSessionMagic, 4u);
    append_u16_be(out, t.cipher_suite);
    append_u8(out, t.psk_len);
    append_bytes(out, t.psk, t.psk_len);
    append_u32_be(out, t.ticket_age_add);
    append_u64_be(out, t.issued_ms);
    append_u16_be(out, t.ticket_len);
    append_bytes(out, t.ticket, t.ticket_len);
    append_u16_be(out, t.sni_len);
    append_bytes(out, reinterpret_cast<const u8*>(t.sni), t.sni_len);
    append_u8(out, t.alpn_len);
    append_bytes(out, reinterpret_cast<const u8*>(t.alpn), t.alpn_len);
    append_u16_be(out, t.leaf_der_len);
    if (t.leaf_der_len > 0u) append_bytes(out, t.leaf_der, t.leaf_der_len);
    return true;
}

[[nodiscard]] bool deserialize_session(ByteRef bytes, StoredTicket& out) noexcept {
    out.wipe();
    BufReader r(bytes);
    ByteRef magic{};
    if (!r.read_bytes(4u, magic) || mem_cmp(magic.data(), kSessionMagic, 4u) != 0) return false;
    if (!r.read_u16(out.cipher_suite)) return false;
    if (!r.read_u8(out.psk_len) || (out.psk_len != 32u && out.psk_len != 48u)) return false;
    ByteRef psk{};
    if (!r.read_bytes(out.psk_len, psk)) return false;
    mem_copy(out.psk, psk.data(), out.psk_len);
    if (!r.read_u32(out.ticket_age_add) || !r.read_u64(out.issued_ms)) return false;
    if (!r.read_u16(out.ticket_len) || out.ticket_len == 0u || out.ticket_len > kMaxTicketLen) return false;
    ByteRef tkt{};
    if (!r.read_bytes(out.ticket_len, tkt)) return false;
    mem_copy(out.ticket, tkt.data(), out.ticket_len);
    if (!r.read_u16(out.sni_len) || out.sni_len >= sizeof(out.sni)) return false;
    ByteRef sni{};
    if (!r.read_bytes(out.sni_len, sni)) return false;
    if (out.sni_len > 0u) mem_copy(out.sni, sni.data(), out.sni_len);
    if (!r.read_u8(out.alpn_len) || out.alpn_len >= sizeof(out.alpn)) return false;
    ByteRef alpn{};
    if (!r.read_bytes(out.alpn_len, alpn)) return false;
    if (out.alpn_len > 0u) mem_copy(out.alpn, alpn.data(), out.alpn_len);
    if (!r.read_u16(out.leaf_der_len) || out.leaf_der_len > kMaxPeerLeafDer) return false;
    ByteRef leaf_b{};
    if (!r.read_bytes(out.leaf_der_len, leaf_b)) return false;
    if (out.leaf_der_len > 0u) mem_copy(out.leaf_der, leaf_b.data(), out.leaf_der_len);
    if (!r.empty()) return false;
    out.valid = true;
    return true;
}

// ---------------------------------------------------------------------------
// Load PEM helper (supports both inline PEM and host file paths)
// ---------------------------------------------------------------------------
[[nodiscard]] Result<String> load_pem_source(StringRef pem, StringRef path, Allocator* alloc) {
    if (!pem.empty()) {
        return String(pem, alloc);
    }
    if (!path.empty()) {
#if defined(KEEL_FREESTANDING)
        return Error{ErrorCode::NotSupported, 0};
#else
        return fs_read_text(path, alloc);
#endif
    }
    return String(alloc);
}

// ---------------------------------------------------------------------------
// CertificateVerify signing content builder (RFC 8446 §4.4.3)
// ---------------------------------------------------------------------------
void build_cert_verify_content(bool is_server, const u8* transcript_hash, usize hash_len, u8 out[64 + 34 + kMaxHashLen], usize& out_len) noexcept {
    mem_set(out, 0x20u, 64u);
    const StringRef ctx = is_server
        ? StringRef("TLS 1.3, server CertificateVerify")
        : StringRef("TLS 1.3, client CertificateVerify");
    mem_copy(out + 64u, ctx.data(), ctx.size());
    out[64u + ctx.size()] = 0u;
    mem_copy(out + 64u + ctx.size() + 1u, transcript_hash, hash_len);
    out_len = 64u + ctx.size() + 1u + hash_len;
}

[[nodiscard]] i64 current_unix_s() noexcept {
    return wall_clock_ns() / 1000000000LL;
}

} // namespace

// ---------------------------------------------------------------------------
// Backend Context & Stream types
// ---------------------------------------------------------------------------
struct TlsClientCtxImpl {
    TlsVerifyMode verify_mode = TlsVerifyMode::Peer;
    Array<Array<u8>> trust_anchors_der;
    Array<String> alpn_protocols;

    explicit TlsClientCtxImpl(Allocator* alloc) noexcept
        : trust_anchors_der(alloc), alpn_protocols(alloc) {}
};

struct TlsServerCtxImpl {
    Array<Array<u8>> cert_chain_der;
    NativePrivateKey priv_key{};
    Array<String> alpn_protocols;
    crypto::AesGcm stek{}; // AES-256-GCM stateless session ticket encryption key

    explicit TlsServerCtxImpl(Allocator* alloc) noexcept
        : cert_chain_der(alloc), alpn_protocols(alloc) {}
};

struct TlsStreamImpl {
    TcpStream tcp{};
    Allocator* alloc = nullptr;
    TlsClientCtxImpl* owned_client_ctx = nullptr;
    bool open = false;
    bool session_reused = false;
    bool received_close_notify = false;
    bool require_close_notify = false;
    bool sent_close_notify = false;
    bool is_server = false;
    u8 ccs_count = 0u;
    u32 empty_or_ctrl_records = 0u;

    CipherSuiteInfo cs{};
    CipherState tx{};
    CipherState rx{};
    u8 resumption_master[kMaxHashLen]{};
    bool has_resumption_master = false;

    char alpn[kMaxAlpnLen]{};
    usize alpn_len = 0u;
    char sni[256]{};
    usize sni_len = 0u;
    u16 peer_leaf_len = 0u;
    u8 peer_leaf_der[kMaxPeerLeafDer]{};

    StoredTicket latest_ticket{};

    // Pre-allocated steady-state I/O buffers (0 heap allocations during read/write)
    u8 rx_wire[kMaxRecordWire]{};
    u8 rx_plain[kMaxCiphertext]{};
    usize rx_plain_pos = 0u;
    usize rx_plain_len = 0u;
    u8 tx_wire[kMaxTxWire]{};

    // Handshake-only staging buffer (cleared immediately after handshake)
    Array<u8> hs_buf;
    usize hs_pos = 0u;
    Array<u8> post_hs_buf;

    explicit TlsStreamImpl(TcpStream&& t, Allocator* a) noexcept
        : tcp(keel::move(t)), alloc(a), hs_buf(a), post_hs_buf(a) {}

    ~TlsStreamImpl() noexcept {
        tx.wipe();
        rx.wipe();
        latest_ticket.wipe();
        crypto::secure_zero(MutByteRef(resumption_master, sizeof(resumption_master)));
        if (owned_client_ctx) {
            alloc->destroy(owned_client_ctx);
            owned_client_ctx = nullptr;
        }
    }

    void set_alpn(StringRef p) noexcept {
        const usize n = keel::min(p.size(), kMaxAlpnLen - 1u);
        if (n > 0u) mem_copy(alpn, p.data(), n);
        alpn[n] = '\0';
        alpn_len = n;
    }

    void set_sni(StringRef s) noexcept {
        const usize n = keel::min(s.size(), sizeof(sni) - 1u);
        if (n > 0u) mem_copy(sni, s.data(), n);
        sni[n] = '\0';
        sni_len = n;
    }

    // -----------------------------------------------------------------------
    // Low-level record framing
    // -----------------------------------------------------------------------
    [[nodiscard]] Error send_raw_record(u8 content_type, ByteRef payload) noexcept {
        if (payload.size() > kMaxPlaintext) return Error{ErrorCode::Overflow, 0};
        tx_wire[0] = content_type;
        tx_wire[1] = 0x03u;
        tx_wire[2] = 0x03u;
        write_u16_be(tx_wire + 3, as<u16>(payload.size()));
        if (!payload.empty()) mem_copy(tx_wire + 5, payload.data(), payload.size());
        return tcp.write_all(ByteRef(tx_wire, 5u + payload.size()));
    }

    [[nodiscard]] Error send_encrypted_record(u8 inner_type, ByteRef payload) noexcept {
        if (payload.size() > kMaxPlaintext) return Error{ErrorCode::Overflow, 0};
        const usize inner_len = payload.size() + 1u;
        const usize outer_len = inner_len + kAeadTagLen;
        tx_wire[0] = kCtApplicationData;
        tx_wire[1] = 0x03u;
        tx_wire[2] = 0x03u;
        write_u16_be(tx_wire + 3, as<u16>(outer_len));
        if (!payload.empty()) mem_copy(tx_wire + 5, payload.data(), payload.size());
        tx_wire[5u + payload.size()] = inner_type;
        const Error err = tx.seal(tx_wire + 5, inner_len, tx_wire);
        if (err.is_err()) return err;
        return tcp.write_all(ByteRef(tx_wire, 5u + outer_len));
    }

    [[nodiscard]] Error send_alert(u8 level, u8 desc) noexcept {
        const u8 alert[2] = {level, desc};
        if (tx.active) {
            return send_encrypted_record(kCtAlert, ByteRef(alert, 2u));
        }
        return send_raw_record(kCtAlert, ByteRef(alert, 2u));
    }

    [[nodiscard]] Error send_record_two(u8 content_type, ByteRef prefix, ByteRef payload) noexcept {
        const usize total = prefix.size() + payload.size();
        if (total > kMaxPlaintext) return Error{ErrorCode::Overflow, 0};
        if (tx.active) {
            const usize inner_len = total + 1u;
            const usize outer_len = inner_len + kAeadTagLen;
            tx_wire[0] = kCtApplicationData;
            tx_wire[1] = 0x03u;
            tx_wire[2] = 0x03u;
            write_u16_be(tx_wire + 3, as<u16>(outer_len));
            if (!prefix.empty()) mem_copy(tx_wire + 5u, prefix.data(), prefix.size());
            if (!payload.empty()) mem_copy(tx_wire + 5u + prefix.size(), payload.data(), payload.size());
            tx_wire[5u + total] = content_type;
            const Error err = tx.seal(tx_wire + 5u, inner_len, tx_wire);
            if (err.is_err()) return err;
            return tcp.write_all(ByteRef(tx_wire, 5u + outer_len));
        }
        tx_wire[0] = content_type;
        tx_wire[1] = 0x03u;
        tx_wire[2] = 0x03u;
        write_u16_be(tx_wire + 3, as<u16>(total));
        if (!prefix.empty()) mem_copy(tx_wire + 5u, prefix.data(), prefix.size());
        if (!payload.empty()) mem_copy(tx_wire + 5u + prefix.size(), payload.data(), payload.size());
        return tcp.write_all(ByteRef(tx_wire, 5u + total));
    }

    [[nodiscard]] Error send_handshake_msg(u8 hs_type, ByteRef body) noexcept {
        if (body.size() > kMaxHandshakeMsg) return Error{ErrorCode::Overflow, 0};
        u8 hdr[4] = {hs_type, 0u, 0u, 0u};
        write_u24_be(hdr + 1, as<u32>(body.size()));
        usize sent = 0u;
        bool first = true;
        while (first || sent < body.size()) {
            const ByteRef pfx = first ? ByteRef(hdr, 4u) : ByteRef{};
            first = false;
            const usize take = keel::min(kMaxPlaintext - pfx.size(), body.size() - sent);
            const ByteRef part = (take > 0u) ? body.slice(sent, take) : ByteRef{};
            sent += take;
            const Error err = send_record_two(kCtHandshake, pfx, part);
            if (err.is_err()) return err;
        }
        return Error::ok();
    }

    // Receives and decrypts (if rx.active) a single TLS record into `rx_plain`.
    // Returns inner content type in `out_type` and payload length in `out_len`.
    // Returns ErrorCode::EndOfFile on clean underlying TCP EOF (before any bytes).
    [[nodiscard]] Error recv_record(u8& out_type, usize& out_len) noexcept {
        for (;;) {
            const Error herr = tcp.read_exact(MutByteRef(rx_wire, 5u));
            if (herr.is_err()) return herr;

            const u8 outer_type = rx_wire[0];
            const u16 legacy_ver = read_u16_be(rx_wire + 1);
            const u16 rec_len = read_u16_be(rx_wire + 3);
            if (legacy_ver < 0x0301u || legacy_ver > 0x0303u) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertProtocolVersion));
                return Error{ErrorCode::InvalidData, 0};
            }
            const usize max_len = rx.active ? kMaxCiphertext : kMaxPlaintext;
            if (rec_len > max_len) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertRecordOverflow));
                return Error{ErrorCode::Overflow, 0};
            }
            if (rec_len > 0u) {
                const Error berr = tcp.read_exact(MutByteRef(rx_wire + 5u, rec_len));
                if (berr.is_err()) return berr;
            }

            // Middlebox compatibility mode (RFC 8446 §5): allow at most 2 CCS records during handshake only.
            if (outer_type == kCtChangeCipherSpec) {
                if (open || ccs_count >= 2u || rec_len != 1u || rx_wire[5] != 1u) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                    return Error{ErrorCode::InvalidData, 0};
                }
                ++ccs_count;
                continue;
            }

            if (rx.active) {
                if (outer_type != kCtApplicationData) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                    return Error{ErrorCode::InvalidData, 0};
                }
                usize plain_len = 0u;
                const Error derr = rx.open(rx_wire + 5u, rec_len, rx_wire, plain_len);
                if (derr.is_err()) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertBadRecordMac));
                    return Error{ErrorCode::VerificationFailed, 0};
                }
                // Strip trailing zero padding (RFC 8446 §5.4).
                while (plain_len > 0u && rx_wire[5u + plain_len - 1u] == 0u) {
                    --plain_len;
                }
                if (plain_len == 0u) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                    return Error{ErrorCode::InvalidData, 0};
                }
                out_type = rx_wire[5u + plain_len - 1u];
                out_len = plain_len - 1u;
                if (out_len > 0u) {
                    mem_copy(rx_plain, rx_wire + 5u, out_len);
                }
                return Error::ok();
            }

            out_type = outer_type;
            out_len = rec_len;
            if (out_len > 0u) {
                mem_copy(rx_plain, rx_wire + 5u, out_len);
            }
            return Error::ok();
        }
    }

    // Receives next complete TLS handshake message into `out_msg`.
    [[nodiscard]] Error recv_handshake_msg(Array<u8>& out_msg) {
        out_msg.clear();
        for (;;) {
            const usize avail = hs_buf.size() - hs_pos;
            if (avail >= 4u) {
                const u32 body_len = read_u24_be(hs_buf.data() + hs_pos + 1u);
                if (body_len > kMaxHandshakeMsg) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertDecodeError));
                    return Error{ErrorCode::Overflow, 0};
                }
                const usize full_len = 4u + body_len;
                if (avail >= full_len) {
                    append_bytes(out_msg, hs_buf.data() + hs_pos, full_len);
                    hs_pos += full_len;
                    if (hs_pos == hs_buf.size()) {
                        hs_buf.clear();
                        hs_pos = 0u;
                    }
                    return Error::ok();
                }
            }
            u8 rt = 0u;
            usize rl = 0u;
            const Error rerr = recv_record(rt, rl);
            if (rerr.is_err()) return rerr;
            if (rt == kCtAlert) {
                if (rl >= 2u && rx_plain[1] == kAlertCloseNotify) {
                    received_close_notify = true;
                    return Error{ErrorCode::EndOfFile, 0};
                }
                return Error{ErrorCode::VerificationFailed, rl >= 2u ? as<i32>(rx_plain[1]) : 0};
            }
            if (rt != kCtHandshake) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                return Error{ErrorCode::InvalidData, 0};
            }
            if (hs_buf.size() - hs_pos + rl > kMaxHandshakeMsg * 2u) {
                return Error{ErrorCode::Overflow, 0};
            }
            append_bytes(hs_buf, rx_plain, rl);
        }
    }

    // -----------------------------------------------------------------------
    // Post-handshake control messages (NewSessionTicket & KeyUpdate)
    // -----------------------------------------------------------------------
    [[nodiscard]] Error process_post_handshake(const u8* data, usize len) noexcept {
        // Fast path: if no partial buffered message and whole message fits cleanly.
        if (post_hs_buf.empty() && len >= 4u) {
            usize off = 0u;
            while (off + 4u <= len) {
                const u32 body_len = read_u24_be(data + off + 1u);
                if (off + 4u + body_len > len) break;
                const Error err = handle_one_post_hs(data[off], ByteRef(data + off + 4u, body_len));
                if (err.is_err()) return err;
                off += 4u + body_len;
            }
            if (off == len) return Error::ok();
            data += off;
            len -= off;
        }
        if (post_hs_buf.size() + len > 16384u) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertDecodeError));
            return Error{ErrorCode::Overflow, 0};
        }
        append_bytes(post_hs_buf, data, len);
        usize off = 0u;
        while (off + 4u <= post_hs_buf.size()) {
            const u32 body_len = read_u24_be(post_hs_buf.data() + off + 1u);
            if (off + 4u + body_len > post_hs_buf.size()) break;
            const Error err = handle_one_post_hs(post_hs_buf[off], ByteRef(post_hs_buf.data() + off + 4u, body_len));
            if (err.is_err()) return err;
            off += 4u + body_len;
        }
        if (off == post_hs_buf.size()) {
            post_hs_buf.clear();
        } else if (off > 0u) {
            const usize rem = post_hs_buf.size() - off;
            mem_move(post_hs_buf.data(), post_hs_buf.data() + off, rem);
            post_hs_buf.resize(rem);
        }
        return Error::ok();
    }

    [[nodiscard]] Error handle_one_post_hs(u8 hs_type, ByteRef body) noexcept {
        if (++empty_or_ctrl_records > kMaxEmptyOrCtrlRecords) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
            return Error{ErrorCode::InvalidData, 0};
        }
        if (hs_type == kHsNewSessionTicket) {
            if (is_server || !has_resumption_master) return Error::ok();
            BufReader r(body);
            u32 lifetime = 0u;
            u32 age_add = 0u;
            ByteRef nonce{};
            ByteRef ticket{};
            ByteRef exts{};
            if (!r.read_u32(lifetime) || !r.read_u32(age_add) || !r.read_vec8(nonce) ||
                !r.read_vec16(ticket) || !r.read_vec16(exts)) {
                return Error{ErrorCode::InvalidData, 0};
            }
            if (lifetime == 0u || ticket.empty() || ticket.size() > kMaxTicketLen) return Error::ok();
            latest_ticket.wipe();
            latest_ticket.cipher_suite = cs.id;
            latest_ticket.psk_len = as<u8>(cs.hash_len);
            hkdf_expand_label_into(cs.hash, ByteRef(resumption_master, cs.hash_len),
                                   "resumption", nonce, latest_ticket.psk, cs.hash_len);
            latest_ticket.ticket_age_add = age_add;
            latest_ticket.issued_ms = monotonic_ms();
            latest_ticket.ticket_len = as<u16>(ticket.size());
            mem_copy(latest_ticket.ticket, ticket.data(), ticket.size());
            latest_ticket.sni_len = as<u16>(sni_len);
            if (sni_len > 0u) mem_copy(latest_ticket.sni, sni, sni_len);
            latest_ticket.alpn_len = as<u8>(alpn_len);
            if (alpn_len > 0u) mem_copy(latest_ticket.alpn, alpn, alpn_len);
            latest_ticket.leaf_der_len = peer_leaf_len;
            if (peer_leaf_len > 0u) mem_copy(latest_ticket.leaf_der, peer_leaf_der, peer_leaf_len);
            latest_ticket.valid = true;
            return Error::ok();
        }
        if (hs_type == kHsKeyUpdate) {
            if (body.size() != 1u || body[0] > 1u) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::InvalidData, 0};
            }
            const Error rerr = rx.key_update();
            if (rerr.is_err()) return rerr;
            if (body[0] == 1u) {
                const u8 resp[1] = {0u};
                const Error serr = send_handshake_msg(kHsKeyUpdate, ByteRef(resp, 1u));
                if (serr.is_err()) return serr;
                return tx.key_update();
            }
            return Error::ok();
        }
        keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
        return Error{ErrorCode::InvalidData, 0};
    }

    // -----------------------------------------------------------------------
    // Application data Read / Write (zero heap allocations in steady state)
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<usize> read_app(MutByteRef buf) noexcept {
        if (!open) return Error{ErrorCode::InvalidArgument, 0};
        if (buf.empty()) return usize{0};
        if (rx_plain_pos < rx_plain_len) {
            const usize avail = rx_plain_len - rx_plain_pos;
            const usize n = keel::min(avail, buf.size());
            mem_copy(buf.data(), rx_plain + rx_plain_pos, n);
            rx_plain_pos += n;
            if (rx_plain_pos == rx_plain_len) {
                rx_plain_pos = 0u;
                rx_plain_len = 0u;
            }
            return n;
        }
        for (;;) {
            u8 rt = 0u;
            usize rl = 0u;
            const Error rerr = recv_record(rt, rl);
            if (rerr.is_err()) {
                if (rerr.code == ErrorCode::EndOfFile) {
                    if (received_close_notify || !require_close_notify) {
                        return usize{0};
                    }
                    return Error{ErrorCode::EndOfFile, 0};
                }
                return rerr;
            }
            if (rt == kCtApplicationData) {
                if (rl == 0u) {
                    if (++empty_or_ctrl_records > kMaxEmptyOrCtrlRecords) {
                        keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                        return Error{ErrorCode::InvalidData, 0};
                    }
                    continue;
                }
                empty_or_ctrl_records = 0u;
                const usize n = keel::min(rl, buf.size());
                mem_copy(buf.data(), rx_plain, n);
                if (n < rl) {
                    rx_plain_pos = n;
                    rx_plain_len = rl;
                }
                return n;
            }
            if (rt == kCtHandshake) {
                const Error perr = process_post_handshake(rx_plain, rl);
                if (perr.is_err()) return perr;
                continue;
            }
            if (rt == kCtAlert) {
                if (rl >= 2u && rx_plain[1] == kAlertCloseNotify) {
                    received_close_notify = true;
                    return usize{0};
                }
                return Error{ErrorCode::IoError, rl >= 2u ? as<i32>(rx_plain[1]) : 0};
            }
            keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
            return Error{ErrorCode::InvalidData, 0};
        }
    }

    [[nodiscard]] Result<usize> write_app(ByteRef data) noexcept {
        if (!open) return Error{ErrorCode::InvalidArgument, 0};
        if (data.empty()) return usize{0};
        const usize n = keel::min(data.size(), kMaxPlaintext);
        const Error err = send_encrypted_record(kCtApplicationData, data.slice(0u, n));
        if (err.is_err()) return err;
        return n;
    }

    // -----------------------------------------------------------------------
    // Server helper: issue stateless encrypted NewSessionTicket
    // -----------------------------------------------------------------------
    [[nodiscard]] Error send_new_session_ticket(const TlsServerCtxImpl& sctx) {
        u8 nonce_b[1] = {0u};
        u8 psk[kMaxHashLen]{};
        hkdf_expand_label_into(cs.hash, ByteRef(resumption_master, cs.hash_len),
                               "resumption", ByteRef(nonce_b, 1u), psk, cs.hash_len);

        u32 age_add = 0u;
        u8 rnd_iv[kIvLen]{};
        if (crypto::random_bytes(MutByteRef(reinterpret_cast<u8*>(&age_add), 4u)).is_err() ||
            crypto::random_bytes(MutByteRef(rnd_iv, kIvLen)).is_err()) {
            crypto::secure_zero(MutByteRef(psk, sizeof(psk)));
            return Error{ErrorCode::IoError, 0};
        }

        Array<u8> plain(alloc);
        append_bytes(plain, kTicketMagic, 4u);
        append_u16_be(plain, cs.id);
        append_u64_be(plain, as<u64>(current_unix_s()));
        append_u32_be(plain, kDefaultTicketLifetimeS);
        append_u8(plain, as<u8>(cs.hash_len));
        append_bytes(plain, psk, cs.hash_len);
        append_u8(plain, as<u8>(alpn_len));
        append_bytes(plain, reinterpret_cast<const u8*>(alpn), alpn_len);
        crypto::secure_zero(MutByteRef(psk, sizeof(psk)));

        Array<u8> ticket(alloc);
        ticket.resize(kIvLen + plain.size() + kAeadTagLen);
        mem_copy(ticket.data(), rnd_iv, kIvLen);
        StaticArray<u8, kAeadTagLen> tag{};
        const Error aerr = sctx.stek.encrypt(
            ByteRef(rnd_iv, kIvLen), {}, plain.as_ref(),
            MutByteRef(ticket.data() + kIvLen, plain.size()), tag);
        crypto::secure_zero(MutByteRef(plain.data(), plain.size()));
        if (aerr.is_err()) return aerr;
        mem_copy(ticket.data() + kIvLen + plain.size(), tag.data(), kAeadTagLen);

        Array<u8> msg(alloc);
        append_u32_be(msg, kDefaultTicketLifetimeS);
        append_u32_be(msg, age_add);
        append_u8(msg, 1u);
        append_u8(msg, 0u);
        append_u16_be(msg, as<u16>(ticket.size()));
        append_bytes(msg, ticket.as_ref());
        append_u16_be(msg, 0u); // extensions
        return send_handshake_msg(kHsNewSessionTicket, msg.as_ref());
    }

    // -----------------------------------------------------------------------
    // Client Handshake (TLS 1.3 full 1-RTT + HRR + PSK resumption)
    // -----------------------------------------------------------------------
    [[nodiscard]] Error run_client_handshake(const TlsClientCtxImpl& cctx,
                                             StringRef server_name,
                                             const TlsSession* resume) {
        is_server = false;
        set_sni(server_name);

        u8 client_random[32]{};
        u8 session_id[32]{};
        if (crypto::random_bytes(MutByteRef(client_random, 32u)).is_err() ||
            crypto::random_bytes(MutByteRef(session_id, 32u)).is_err()) {
            return Error{ErrorCode::IoError, 0};
        }

        // Generate both X25519 and P-256 ephemeral keypairs so 1-RTT succeeds
        // against servers preferring either group (OpenSSL, BoringSSL, Schannel).
        auto xkp_res = crypto::generate_x25519_keypair();
        if (xkp_res.is_err()) return xkp_res.error();
        auto xkp = keel::move(xkp_res.value());

        auto pkp_res = crypto::generate_p256_keypair();
        if (pkp_res.is_err()) return pkp_res.error();
        auto pkp = keel::move(pkp_res.value());

        // Optional PSK resumption ticket
        StoredTicket res_tkt{};
        CipherSuiteInfo res_cs{};
        bool offer_psk = false;
        u8 early_secret[kMaxHashLen]{};
        u8 binder_key[kMaxHashLen]{};
        if (resume && !resume->empty() && deserialize_session(resume->bytes(), res_tkt)) {
            if (cipher_suite_info(res_tkt.cipher_suite, res_cs) && res_tkt.psk_len == res_cs.hash_len) {
                if (cctx.verify_mode == TlsVerifyMode::None) {
                    offer_psk = true;
                } else {
                    const StringRef tkt_sni(res_tkt.sni, res_tkt.sni_len);
                    bool identity_ok = (!tkt_sni.empty() && !server_name.empty() &&
                                        host_eq_icase(tkt_sni, server_name));
                    if (!identity_ok && res_tkt.leaf_der_len > 0u && !server_name.empty()) {
                        // Allow resuming across host/IP aliases only if the saved peer leaf covers `server_name`.
                        Array<ByteRef> leaf_chain(alloc);
                        leaf_chain.push_back(ByteRef(res_tkt.leaf_der, res_tkt.leaf_der_len));
                        Array<ByteRef> anchors(alloc);
                        for (usize i = 0u; i < cctx.trust_anchors_der.size(); ++i) {
                            anchors.push_back(cctx.trust_anchors_der[i].as_ref());
                        }
                        identity_ok = verify_x509_chain(leaf_chain.as_ref(), anchors.as_ref(),
                                                        server_name, kNullOpt, alloc).is_ok();
                    }
                    offer_psk = identity_ok;
                }
            }
        }

        if (offer_psk) {
            hkdf_extract_into(res_cs.hash, {}, ByteRef(res_tkt.psk, res_tkt.psk_len), early_secret);
            u8 empty_h[kMaxHashLen]{};
            empty_transcript_hash(res_cs.hash, empty_h);
            derive_secret_into(res_cs.hash, ByteRef(early_secret, res_cs.hash_len), "res binder",
                               ByteRef(empty_h, res_cs.hash_len), binder_key);
        }

        auto build_client_hello = [&](u16 hrr_only_group, bool include_psk, Transcript* psk_tr) -> Array<u8> {
            Array<u8> body(alloc);
            append_u16_be(body, kTlsLegacyVersion);
            append_bytes(body, client_random, 32u);
            append_u8(body, 32u);
            append_bytes(body, session_id, 32u);

            // Cipher suites
            append_u16_be(body, 6u);
            append_u16_be(body, kCsAes128GcmSha256);
            append_u16_be(body, kCsAes256GcmSha384);
            append_u16_be(body, kCsChacha20Poly1305Sha256);

            // Legacy compression methods
            append_u8(body, 1u);
            append_u8(body, 0u);

            const usize exts_len_pos = body.size();
            append_u16_be(body, 0u);
            const usize exts_start = body.size();

            // supported_versions (TLS 1.3 only)
            append_u16_be(body, kExtSupportedVersions);
            append_u16_be(body, 3u);
            append_u8(body, 2u);
            append_u16_be(body, kTlsVersion13);

            // server_name (omit for IP literals per RFC 6066 §3)
            if (!server_name.empty() && !is_ip_literal(server_name)) {
                const usize snl = server_name.size();
                append_u16_be(body, kExtServerName);
                append_u16_be(body, as<u16>(snl + 5u));
                append_u16_be(body, as<u16>(snl + 3u));
                append_u8(body, 0u);
                append_u16_be(body, as<u16>(snl));
                append_bytes(body, reinterpret_cast<const u8*>(server_name.data()), snl);
            }

            // supported_groups
            append_u16_be(body, kExtSupportedGroups);
            append_u16_be(body, 6u);
            append_u16_be(body, 4u);
            append_u16_be(body, kGroupX25519);
            append_u16_be(body, kGroupSecp256r1);

            // signature_algorithms
            append_u16_be(body, kExtSignatureAlgorithms);
            append_u16_be(body, 12u);
            append_u16_be(body, 10u);
            append_u16_be(body, kSigEcdsaSecp256r1Sha256);
            append_u16_be(body, kSigEd25519);
            append_u16_be(body, kSigRsaPssRsaeSha256);
            append_u16_be(body, kSigRsaPssRsaeSha384);
            append_u16_be(body, kSigRsaPssRsaeSha512);

            // ALPN
            if (!cctx.alpn_protocols.empty()) {
                usize list_len = 0u;
                for (usize i = 0u; i < cctx.alpn_protocols.size(); ++i) {
                    list_len += 1u + cctx.alpn_protocols[i].size();
                }
                append_u16_be(body, kExtAlpn);
                append_u16_be(body, as<u16>(list_len + 2u));
                append_u16_be(body, as<u16>(list_len));
                for (usize i = 0u; i < cctx.alpn_protocols.size(); ++i) {
                    const StringRef p = cctx.alpn_protocols[i].as_ref();
                    append_u8(body, as<u8>(p.size()));
                    append_bytes(body, reinterpret_cast<const u8*>(p.data()), p.size());
                }
            }

            // key_share
            Array<u8> ks(alloc);
            if (hrr_only_group == 0u || hrr_only_group == kGroupX25519) {
                append_u16_be(ks, kGroupX25519);
                append_u16_be(ks, 32u);
                append_bytes(ks, xkp.public_key.data(), 32u);
            }
            if (hrr_only_group == 0u || hrr_only_group == kGroupSecp256r1) {
                append_u16_be(ks, kGroupSecp256r1);
                append_u16_be(ks, 65u);
                append_bytes(ks, pkp.public_key.data(), 65u);
            }
            append_u16_be(body, kExtKeyShare);
            append_u16_be(body, as<u16>(ks.size() + 2u));
            append_u16_be(body, as<u16>(ks.size()));
            append_bytes(body, ks.as_ref());

            // psk_key_exchange_modes (psk_dhe_ke = 1)
            if (include_psk) {
                append_u16_be(body, kExtPskKeyExchangeModes);
                append_u16_be(body, 2u);
                append_u8(body, 1u);
                append_u8(body, 1u);

                // pre_shared_key MUST be the last extension!
                const u64 elapsed = monotonic_ms() >= res_tkt.issued_ms ? (monotonic_ms() - res_tkt.issued_ms) : 0u;
                const u32 obf_age = as<u32>((elapsed & 0xFFFFFFFFu) + res_tkt.ticket_age_add);
                const usize ids_len = 2u + res_tkt.ticket_len + 4u;
                const usize binders_len = 1u + res_cs.hash_len;
                const usize ext_len = 2u + ids_len + 2u + binders_len;

                append_u16_be(body, kExtPreSharedKey);
                append_u16_be(body, as<u16>(ext_len));
                append_u16_be(body, as<u16>(ids_len));
                append_u16_be(body, res_tkt.ticket_len);
                append_bytes(body, res_tkt.ticket, res_tkt.ticket_len);
                append_u32_be(body, obf_age);

                // Patch total extensions length before computing binder prefix.
                patch_u16_be(body, exts_len_pos, as<u16>(body.size() - exts_start + 2u + binders_len));

                // Hash ClientHello up to (not including) binders length field.
                u8 ch_hdr[4] = {kHsClientHello, 0u, 0u, 0u};
                const u32 full_body_len = as<u32>(body.size() + 2u + binders_len);
                write_u24_be(ch_hdr + 1, full_body_len);

                Transcript tmp_tr;
                if (psk_tr) {
                    tmp_tr = *psk_tr;
                } else {
                    tmp_tr.reset(res_cs.hash);
                }
                tmp_tr.update(ByteRef(ch_hdr, 4u));
                tmp_tr.update(body.as_ref());

                u8 trunc_hash[kMaxHashLen]{};
                tmp_tr.hash_into(trunc_hash);
                u8 binder[kMaxHashLen]{};
                compute_finished_verify(res_cs.hash, ByteRef(binder_key, res_cs.hash_len),
                                        ByteRef(trunc_hash, res_cs.hash_len), binder);

                append_u16_be(body, as<u16>(binders_len));
                append_u8(body, as<u8>(res_cs.hash_len));
                append_bytes(body, binder, res_cs.hash_len);
            } else {
                patch_u16_be(body, exts_len_pos, as<u16>(body.size() - exts_start));
            }
            return body;
        };

        auto make_full_hs = [&](u8 type, ByteRef body) -> Array<u8> {
            Array<u8> m(alloc);
            append_u8(m, type);
            append_u24_be(m, as<u32>(body.size()));
            append_bytes(m, body);
            return m;
        };

        Array<u8> ch1_body = build_client_hello(0u, offer_psk, nullptr);
        Array<u8> ch1_full = make_full_hs(kHsClientHello, ch1_body.as_ref());
        if (const Error err = send_handshake_msg(kHsClientHello, ch1_body.as_ref()); err.is_err()) {
            return err;
        }

        // Receive ServerHello (or HelloRetryRequest)
        Array<u8> sh_msg(alloc);
        if (const Error err = recv_handshake_msg(sh_msg); err.is_err()) return err;
        if (sh_msg.size() < 4u || sh_msg[0] != kHsServerHello) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
            return Error{ErrorCode::InvalidData, 0};
        }
        ParsedServerHello sh{};
        if (!parse_server_hello(sh_msg.as_ref().slice(4u), sh) || !sh.has_tls13) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertProtocolVersion));
            return Error{ErrorCode::InvalidData, 0};
        }
        if (!cipher_suite_info(sh.cipher_suite, cs)) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertHandshakeFailure));
            return Error{ErrorCode::NotSupported, 0};
        }

        Transcript tr;
        tr.reset(cs.hash);
        tr.update(ch1_full.as_ref());

        if (sh.is_hrr) {
            if (sh.hrr_group != kGroupX25519 && sh.hrr_group != kGroupSecp256r1) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::NotSupported, 0};
            }
            u8 ch1_hash[kMaxHashLen]{};
            tr.hash_into(ch1_hash);
            tr.replace_with_message_hash(ch1_hash);
            tr.update(sh_msg.as_ref());

            const bool retry_psk = offer_psk && (sh.cipher_suite == res_cs.id);
            if (!retry_psk) offer_psk = false;
            Array<u8> ch2_body = build_client_hello(sh.hrr_group, retry_psk, retry_psk ? &tr : nullptr);
            Array<u8> ch2_full = make_full_hs(kHsClientHello, ch2_body.as_ref());
            if (const Error err = send_handshake_msg(kHsClientHello, ch2_body.as_ref()); err.is_err()) {
                return err;
            }
            tr.update(ch2_full.as_ref());

            sh = ParsedServerHello{};
            if (const Error err = recv_handshake_msg(sh_msg); err.is_err()) return err;
            if (sh_msg.size() < 4u || sh_msg[0] != kHsServerHello ||
                !parse_server_hello(sh_msg.as_ref().slice(4u), sh) || sh.is_hrr || !sh.has_tls13 ||
                sh.cipher_suite != cs.id) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::InvalidData, 0};
            }
        }
        tr.update(sh_msg.as_ref());

        // Compute ECDHE shared secret
        StaticArray<u8, 32> shared{};
        if (sh.key_share.group == kGroupX25519 && sh.key_share.key_exchange.size() == 32u) {
            StaticArray<u8, 32> peer_pub{};
            mem_copy(peer_pub.data(), sh.key_share.key_exchange.data(), 32u);
            if (crypto::x25519(xkp.secret_key, peer_pub, shared).is_err()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::VerificationFailed, 0};
            }
        } else if (sh.key_share.group == kGroupSecp256r1 && sh.key_share.key_exchange.size() == 65u) {
            if (crypto::p256_ecdh(pkp.secret_key, sh.key_share.key_exchange, shared).is_err()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::VerificationFailed, 0};
            }
        } else {
            keel::discard(send_alert(kAlertLevelFatal, kAlertMissingExtension));
            return Error{ErrorCode::InvalidData, 0};
        }

        // Key schedule: Early -> Handshake Secret
        const bool psk_accepted = offer_psk && sh.has_selected_psk && sh.selected_psk_identity == 0u &&
                                  (sh.cipher_suite == res_cs.id);
        session_reused = psk_accepted;
        if (psk_accepted && res_tkt.leaf_der_len > 0u && res_tkt.leaf_der_len <= kMaxPeerLeafDer) {
            mem_copy(peer_leaf_der, res_tkt.leaf_der, res_tkt.leaf_der_len);
            peer_leaf_len = res_tkt.leaf_der_len;
        }

        u8 early[kMaxHashLen]{};
        if (psk_accepted) {
            mem_copy(early, early_secret, cs.hash_len);
        } else {
            hkdf_extract_into(cs.hash, {}, {}, early);
        }
        u8 empty_h[kMaxHashLen]{};
        empty_transcript_hash(cs.hash, empty_h);
        u8 derived_early[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(early, cs.hash_len), "derived",
                           ByteRef(empty_h, cs.hash_len), derived_early);

        u8 hs_secret[kMaxHashLen]{};
        hkdf_extract_into(cs.hash, ByteRef(derived_early, cs.hash_len),
                          ByteRef(shared.data(), 32u), hs_secret);
        crypto::secure_zero(MutByteRef(shared.data(), shared.size()));

        u8 ch_sh_hash[kMaxHashLen]{};
        tr.hash_into(ch_sh_hash);

        u8 c_hs_traffic[kMaxHashLen]{};
        u8 s_hs_traffic[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(hs_secret, cs.hash_len), "c hs traffic",
                           ByteRef(ch_sh_hash, cs.hash_len), c_hs_traffic);
        derive_secret_into(cs.hash, ByteRef(hs_secret, cs.hash_len), "s hs traffic",
                           ByteRef(ch_sh_hash, cs.hash_len), s_hs_traffic);

        // Activate handshake encryption (switch rx first to decrypt server flight)
        if (const Error err = rx.init(cs, s_hs_traffic); err.is_err()) return err;
        if (const Error err = tx.init(cs, c_hs_traffic); err.is_err()) return err;

        // EncryptedExtensions
        Array<u8> ee_msg(alloc);
        if (const Error err = recv_handshake_msg(ee_msg); err.is_err()) return err;
        if (ee_msg.size() < 4u || ee_msg[0] != kHsEncryptedExtensions) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
            return Error{ErrorCode::InvalidData, 0};
        }
        {
            BufReader r(ee_msg.as_ref().slice(4u));
            ByteRef exts{};
            if (!r.read_vec16(exts) || !r.empty()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertDecodeError));
                return Error{ErrorCode::InvalidData, 0};
            }
            BufReader er(exts);
            while (!er.empty()) {
                u16 etype = 0u;
                ByteRef edata{};
                if (!er.read_u16(etype) || !er.read_vec16(edata)) return Error{ErrorCode::InvalidData, 0};
                if (etype == kExtAlpn) {
                    BufReader ar(edata);
                    ByteRef list{};
                    ByteRef proto{};
                    if (!ar.read_vec16(list) || !ar.empty()) return Error{ErrorCode::InvalidData, 0};
                    BufReader lr(list);
                    if (!lr.read_vec8(proto) || !lr.empty()) return Error{ErrorCode::InvalidData, 0};
                    const StringRef sel(reinterpret_cast<const char*>(proto.data()), proto.size());
                    bool allowed = false;
                    for (usize i = 0u; i < cctx.alpn_protocols.size(); ++i) {
                        if (cctx.alpn_protocols[i].as_ref() == sel) allowed = true;
                    }
                    if (!allowed) {
                        keel::discard(send_alert(kAlertLevelFatal, kAlertNoApplicationProtocol));
                        return Error{ErrorCode::VerificationFailed, 0};
                    }
                    set_alpn(sel);
                }
            }
        }
        tr.update(ee_msg.as_ref());

        // Certificate & CertificateVerify (omitted on PSK resumption)
        if (!psk_accepted) {
            Array<u8> cert_msg(alloc);
            if (const Error err = recv_handshake_msg(cert_msg); err.is_err()) return err;
            if (cert_msg.size() < 4u || cert_msg[0] != kHsCertificate) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                return Error{ErrorCode::InvalidData, 0};
            }
            BufReader cr(cert_msg.as_ref().slice(4u));
            ByteRef req_ctx{};
            ByteRef cert_list{};
            if (!cr.read_vec8(req_ctx) || !cr.read_vec24(cert_list) || !cr.empty() || cert_list.empty()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertDecodeError));
                return Error{ErrorCode::InvalidData, 0};
            }
            Array<ByteRef> chain(alloc);
            BufReader lr(cert_list);
            while (!lr.empty()) {
                ByteRef entry_der{};
                ByteRef entry_ext{};
                if (!lr.read_vec24(entry_der) || !lr.read_vec16(entry_ext) || entry_der.empty()) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertDecodeError));
                    return Error{ErrorCode::InvalidData, 0};
                }
                chain.push_back(entry_der);
            }
            if (chain.empty()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertBadCertificate));
                return Error{ErrorCode::VerificationFailed, 0};
            }

            auto leaf_res = parse_x509_der(chain[0], alloc);
            if (leaf_res.is_err()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertBadCertificate));
                return Error{ErrorCode::VerificationFailed, 0};
            }
            X509Cert leaf = keel::move(leaf_res.value());

            if (cctx.verify_mode == TlsVerifyMode::Peer) {
                Array<ByteRef> anchors(alloc);
                for (usize i = 0u; i < cctx.trust_anchors_der.size(); ++i) {
                    anchors.push_back(cctx.trust_anchors_der[i].as_ref());
                }
                const Error verr = verify_x509_chain(chain.as_ref(), anchors.as_ref(),
                                                     server_name, kNullOpt, alloc);
                if (verr.is_err()) {
                    keel::discard(send_alert(kAlertLevelFatal, kAlertBadCertificate));
                    return verr;
                }
            }
            if (chain[0].size() <= kMaxPeerLeafDer) {
                mem_copy(peer_leaf_der, chain[0].data(), chain[0].size());
                peer_leaf_len = as<u16>(chain[0].size());
            }
            tr.update(cert_msg.as_ref());

            // CertificateVerify
            Array<u8> cv_msg(alloc);
            if (const Error err = recv_handshake_msg(cv_msg); err.is_err()) return err;
            if (cv_msg.size() < 4u || cv_msg[0] != kHsCertificateVerify) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
                return Error{ErrorCode::InvalidData, 0};
            }
            BufReader cvr(cv_msg.as_ref().slice(4u));
            u16 scheme = 0u;
            ByteRef sig{};
            if (!cvr.read_u16(scheme) || !cvr.read_vec16(sig) || !cvr.empty()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertDecodeError));
                return Error{ErrorCode::InvalidData, 0};
            }
            u8 pre_cv_hash[kMaxHashLen]{};
            tr.hash_into(pre_cv_hash);
            u8 signed_content[64 + 34 + kMaxHashLen]{};
            usize signed_len = 0u;
            build_cert_verify_content(true, pre_cv_hash, cs.hash_len, signed_content, signed_len);
            const Error serr = verify_tls_signature(leaf, scheme, ByteRef(signed_content, signed_len), sig, alloc);
            if (serr.is_err()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertDecryptError));
                return Error{ErrorCode::VerificationFailed, 0};
            }
            tr.update(cv_msg.as_ref());
        }

        // Server Finished
        Array<u8> sf_msg(alloc);
        if (const Error err = recv_handshake_msg(sf_msg); err.is_err()) return err;
        if (sf_msg.size() < 4u || sf_msg[0] != kHsFinished) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
            return Error{ErrorCode::InvalidData, 0};
        }
        const ByteRef sf_data = sf_msg.as_ref().slice(4u);
        if (sf_data.size() != cs.hash_len) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertDecryptError));
            return Error{ErrorCode::VerificationFailed, 0};
        }
        u8 pre_sf_hash[kMaxHashLen]{};
        tr.hash_into(pre_sf_hash);
        u8 exp_sf[kMaxHashLen]{};
        compute_finished_verify(cs.hash, ByteRef(s_hs_traffic, cs.hash_len),
                                ByteRef(pre_sf_hash, cs.hash_len), exp_sf);
        if (!crypto::ct_equal(sf_data, ByteRef(exp_sf, cs.hash_len))) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertDecryptError));
            return Error{ErrorCode::VerificationFailed, 0};
        }
        tr.update(sf_msg.as_ref());

        // Derive Master Secret & Application Traffic Secrets
        u8 derived_hs[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(hs_secret, cs.hash_len), "derived",
                           ByteRef(empty_h, cs.hash_len), derived_hs);
        u8 master[kMaxHashLen]{};
        hkdf_extract_into(cs.hash, ByteRef(derived_hs, cs.hash_len), {}, master);

        u8 ch_sf_hash[kMaxHashLen]{};
        tr.hash_into(ch_sf_hash);
        u8 c_app_traffic[kMaxHashLen]{};
        u8 s_app_traffic[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(master, cs.hash_len), "c ap traffic",
                           ByteRef(ch_sf_hash, cs.hash_len), c_app_traffic);
        derive_secret_into(cs.hash, ByteRef(master, cs.hash_len), "s ap traffic",
                           ByteRef(ch_sf_hash, cs.hash_len), s_app_traffic);

        // Send Client Finished (still encrypted under c_hs_traffic)
        u8 cf_verify[kMaxHashLen]{};
        compute_finished_verify(cs.hash, ByteRef(c_hs_traffic, cs.hash_len),
                                ByteRef(ch_sf_hash, cs.hash_len), cf_verify);
        if (const Error err = send_handshake_msg(kHsFinished, ByteRef(cf_verify, cs.hash_len)); err.is_err()) {
            return err;
        }
        u8 cf_hdr[4] = {kHsFinished, 0u, 0u, as<u8>(cs.hash_len)};
        tr.update(ByteRef(cf_hdr, 4u));
        tr.update(ByteRef(cf_verify, cs.hash_len));

        u8 ch_cf_hash[kMaxHashLen]{};
        tr.hash_into(ch_cf_hash);
        derive_secret_into(cs.hash, ByteRef(master, cs.hash_len), "res master",
                           ByteRef(ch_cf_hash, cs.hash_len), resumption_master);
        has_resumption_master = true;

        // Switch both directions to application traffic keys
        if (const Error err = tx.init(cs, c_app_traffic); err.is_err()) return err;
        if (const Error err = rx.init(cs, s_app_traffic); err.is_err()) return err;

        // Wipe ephemeral secrets & free handshake buffer
        crypto::secure_zero(MutByteRef(early_secret, sizeof(early_secret)));
        crypto::secure_zero(MutByteRef(binder_key, sizeof(binder_key)));
        crypto::secure_zero(MutByteRef(early, sizeof(early)));
        crypto::secure_zero(MutByteRef(hs_secret, sizeof(hs_secret)));
        crypto::secure_zero(MutByteRef(master, sizeof(master)));
        crypto::secure_zero(MutByteRef(c_hs_traffic, sizeof(c_hs_traffic)));
        crypto::secure_zero(MutByteRef(s_hs_traffic, sizeof(s_hs_traffic)));
        crypto::secure_zero(MutByteRef(c_app_traffic, sizeof(c_app_traffic)));
        crypto::secure_zero(MutByteRef(s_app_traffic, sizeof(s_app_traffic)));
        hs_buf.clear();
        hs_buf.shrink_to_fit();
        hs_pos = 0u;
        open = true;
        return Error::ok();
    }

    // -----------------------------------------------------------------------
    // Server Handshake (TLS 1.3 full 1-RTT + HRR + stateless PSK resumption)
    // -----------------------------------------------------------------------
    [[nodiscard]] Error run_server_handshake(const TlsServerCtxImpl& sctx) {
        is_server = true;

        Array<u8> ch_msg(alloc);
        if (const Error err = recv_handshake_msg(ch_msg); err.is_err()) return err;
        ParsedClientHello ch(alloc);
        if (!parse_client_hello(ch_msg.as_ref(), ch) || !ch.has_tls13) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertProtocolVersion));
            return Error{ErrorCode::InvalidData, 0};
        }
        set_sni(ch.server_name);

        // Select cipher suite (prefer AES-128-GCM, then AES-256-GCM, then ChaCha20)
        bool found_cs = false;
        const u16 pref_cs[3] = {kCsAes128GcmSha256, kCsAes256GcmSha384, kCsChacha20Poly1305Sha256};
        for (usize p = 0u; p < 3u && !found_cs; ++p) {
            for (usize i = 0u; i < ch.cipher_suites.size(); ++i) {
                if (ch.cipher_suites[i] == pref_cs[p] && cipher_suite_info(pref_cs[p], cs)) {
                    found_cs = true;
                    break;
                }
            }
        }
        if (!found_cs) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertHandshakeFailure));
            return Error{ErrorCode::NotSupported, 0};
        }

        // Negotiate ALPN (server preference order)
        if (!sctx.alpn_protocols.empty() && !ch.alpn.empty()) {
            bool matched = false;
            for (usize s = 0u; s < sctx.alpn_protocols.size() && !matched; ++s) {
                for (usize c = 0u; c < ch.alpn.size(); ++c) {
                    if (sctx.alpn_protocols[s].as_ref() == ch.alpn[c]) {
                        set_alpn(sctx.alpn_protocols[s].as_ref());
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertNoApplicationProtocol));
                return Error{ErrorCode::VerificationFailed, 0};
            }
        }

        // Select key share group (prefer X25519, fallback to P-256; HRR if absent)
        auto find_share = [](const ParsedClientHello& pch, u16 grp) -> const KeyShareEntry* {
            for (usize i = 0u; i < pch.key_shares.size(); ++i) {
                if (pch.key_shares[i].group == grp) return &pch.key_shares[i];
            }
            return nullptr;
        };
        auto client_supports_group = [](const ParsedClientHello& pch, u16 grp) -> bool {
            for (usize i = 0u; i < pch.groups.size(); ++i) {
                if (pch.groups[i] == grp) return true;
            }
            return false;
        };

        Transcript tr;
        tr.reset(cs.hash);
        const KeyShareEntry* chosen_ks = find_share(ch, kGroupX25519);
        if (!chosen_ks) chosen_ks = find_share(ch, kGroupSecp256r1);

        if (!chosen_ks) {
            u16 req_group = 0u;
            if (client_supports_group(ch, kGroupX25519)) req_group = kGroupX25519;
            else if (client_supports_group(ch, kGroupSecp256r1)) req_group = kGroupSecp256r1;
            else {
                keel::discard(send_alert(kAlertLevelFatal, kAlertHandshakeFailure));
                return Error{ErrorCode::NotSupported, 0};
            }
            tr.update(ch_msg.as_ref());
            u8 ch1_hash[kMaxHashLen]{};
            tr.hash_into(ch1_hash);
            tr.replace_with_message_hash(ch1_hash);

            Array<u8> hrr(alloc);
            append_u16_be(hrr, kTlsLegacyVersion);
            append_bytes(hrr, kHrrRandom, 32u);
            append_u8(hrr, as<u8>(ch.legacy_session_id.size()));
            append_bytes(hrr, ch.legacy_session_id);
            append_u16_be(hrr, cs.id);
            append_u8(hrr, 0u);
            append_u16_be(hrr, 12u); // exts len
            append_u16_be(hrr, kExtSupportedVersions);
            append_u16_be(hrr, 2u);
            append_u16_be(hrr, kTlsVersion13);
            append_u16_be(hrr, kExtKeyShare);
            append_u16_be(hrr, 2u);
            append_u16_be(hrr, req_group);

            if (const Error err = send_handshake_msg(kHsServerHello, hrr.as_ref()); err.is_err()) return err;
            u8 hrr_hdr[4] = {kHsServerHello, 0u, 0u, 0u};
            write_u24_be(hrr_hdr + 1, as<u32>(hrr.size()));
            tr.update(ByteRef(hrr_hdr, 4u));
            tr.update(hrr.as_ref());

            if (const Error err = recv_handshake_msg(ch_msg); err.is_err()) return err;
            ParsedClientHello ch2(alloc);
            if (!parse_client_hello(ch_msg.as_ref(), ch2) || !ch2.has_tls13) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::InvalidData, 0};
            }
            ch = keel::move(ch2);
            chosen_ks = find_share(ch, req_group);
            if (!chosen_ks) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::InvalidData, 0};
            }
        }

        // Validate optional PSK ticket (stateless AES-256-GCM decryption + binder check)
        u8 early[kMaxHashLen]{};
        bool psk_accepted = false;
        if (ch.has_psk && ch.has_psk_dhe_ke && ch.psk_identity.size() > kIvLen + kAeadTagLen &&
            ch.psk_binder.size() == cs.hash_len && ch.binders_offset > 0u) {
            const usize plain_len = ch.psk_identity.size() - kIvLen - kAeadTagLen;
            Array<u8> pt(alloc);
            pt.resize(plain_len);
            StaticArray<u8, kAeadTagLen> tag{};
            mem_copy(tag.data(), ch.psk_identity.data() + kIvLen + plain_len, kAeadTagLen);
            if (sctx.stek.decrypt(ch.psk_identity.slice(0u, kIvLen), {},
                                  ch.psk_identity.slice(kIvLen, plain_len), tag, pt.as_mut_ref()).is_ok()) {
                BufReader pr(pt.as_ref());
                ByteRef magic{};
                u16 t_cs = 0u;
                u64 t_issued = 0u;
                u32 t_life = 0u;
                u8 t_psk_len = 0u;
                ByteRef t_psk{};
                if (pr.read_bytes(4u, magic) && mem_cmp(magic.data(), kTicketMagic, 4u) == 0 &&
                    pr.read_u16(t_cs) && t_cs == cs.id &&
                    pr.read_u64(t_issued) && pr.read_u32(t_life) &&
                    pr.read_u8(t_psk_len) && t_psk_len == cs.hash_len &&
                    pr.read_bytes(t_psk_len, t_psk)) {
                    const i64 now_s = current_unix_s();
                    const bool not_expired = (now_s < 1577836800LL) || (as<i64>(t_issued) + as<i64>(t_life) >= now_s);
                    if (not_expired) {
                        u8 cand_early[kMaxHashLen]{};
                        hkdf_extract_into(cs.hash, {}, t_psk, cand_early);
                        u8 empty_h[kMaxHashLen]{};
                        empty_transcript_hash(cs.hash, empty_h);
                        u8 bkey[kMaxHashLen]{};
                        derive_secret_into(cs.hash, ByteRef(cand_early, cs.hash_len), "res binder",
                                           ByteRef(empty_h, cs.hash_len), bkey);
                        Transcript tmp_tr = tr;
                        tmp_tr.update(ch_msg.as_ref().slice(0u, ch.binders_offset));
                        u8 trunc_h[kMaxHashLen]{};
                        tmp_tr.hash_into(trunc_h);
                        u8 exp_binder[kMaxHashLen]{};
                        compute_finished_verify(cs.hash, ByteRef(bkey, cs.hash_len),
                                                ByteRef(trunc_h, cs.hash_len), exp_binder);
                        if (crypto::ct_equal(ch.psk_binder, ByteRef(exp_binder, cs.hash_len))) {
                            mem_copy(early, cand_early, cs.hash_len);
                            psk_accepted = true;
                        }
                        crypto::secure_zero(MutByteRef(cand_early, sizeof(cand_early)));
                        crypto::secure_zero(MutByteRef(bkey, sizeof(bkey)));
                    }
                }
            }
            crypto::secure_zero(MutByteRef(pt.data(), pt.size()));
        }
        session_reused = psk_accepted;
        tr.update(ch_msg.as_ref());

        // Pick signature scheme matching our private key & client's signature_algorithms
        u16 chosen_scheme = 0u;
        if (!psk_accepted) {
            for (usize i = 0u; i < ch.sig_algs.size(); ++i) {
                if (scheme_matches_key(ch.sig_algs[i], sctx.priv_key.kind)) {
                    chosen_scheme = ch.sig_algs[i];
                    break;
                }
            }
            if (chosen_scheme == 0u) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertHandshakeFailure));
                return Error{ErrorCode::NotSupported, 0};
            }
        }

        // Compute server ephemeral key share & shared secret
        StaticArray<u8, 32> shared{};
        Array<u8> srv_pub(alloc);
        if (chosen_ks->group == kGroupX25519 && chosen_ks->key_exchange.size() == 32u) {
            auto skp_res = crypto::generate_x25519_keypair();
            if (skp_res.is_err()) return skp_res.error();
            StaticArray<u8, 32> peer_pub{};
            mem_copy(peer_pub.data(), chosen_ks->key_exchange.data(), 32u);
            if (crypto::x25519(skp_res.value().secret_key, peer_pub, shared).is_err()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::VerificationFailed, 0};
            }
            append_bytes(srv_pub, skp_res.value().public_key.data(), 32u);
        } else if (chosen_ks->group == kGroupSecp256r1 && chosen_ks->key_exchange.size() == 65u) {
            auto skp_res = crypto::generate_p256_keypair();
            if (skp_res.is_err()) return skp_res.error();
            if (crypto::p256_ecdh(skp_res.value().secret_key, chosen_ks->key_exchange, shared).is_err()) {
                keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
                return Error{ErrorCode::VerificationFailed, 0};
            }
            append_bytes(srv_pub, skp_res.value().public_key.data(), 65u);
        } else {
            keel::discard(send_alert(kAlertLevelFatal, kAlertIllegalParameter));
            return Error{ErrorCode::InvalidData, 0};
        }

        // Build and send ServerHello
        u8 srv_random[32]{};
        if (crypto::random_bytes(MutByteRef(srv_random, 32u)).is_err()) return Error{ErrorCode::IoError, 0};

        Array<u8> sh(alloc);
        append_u16_be(sh, kTlsLegacyVersion);
        append_bytes(sh, srv_random, 32u);
        append_u8(sh, as<u8>(ch.legacy_session_id.size()));
        append_bytes(sh, ch.legacy_session_id);
        append_u16_be(sh, cs.id);
        append_u8(sh, 0u);
        const usize sh_exts_len_pos = sh.size();
        append_u16_be(sh, 0u);
        const usize sh_exts_start = sh.size();
        append_u16_be(sh, kExtSupportedVersions);
        append_u16_be(sh, 2u);
        append_u16_be(sh, kTlsVersion13);
        append_u16_be(sh, kExtKeyShare);
        append_u16_be(sh, as<u16>(4u + srv_pub.size()));
        append_u16_be(sh, chosen_ks->group);
        append_u16_be(sh, as<u16>(srv_pub.size()));
        append_bytes(sh, srv_pub.as_ref());
        if (psk_accepted) {
            append_u16_be(sh, kExtPreSharedKey);
            append_u16_be(sh, 2u);
            append_u16_be(sh, 0u);
        }
        patch_u16_be(sh, sh_exts_len_pos, as<u16>(sh.size() - sh_exts_start));

        if (const Error err = send_handshake_msg(kHsServerHello, sh.as_ref()); err.is_err()) return err;
        u8 sh_hdr[4] = {kHsServerHello, 0u, 0u, 0u};
        write_u24_be(sh_hdr + 1, as<u32>(sh.size()));
        tr.update(ByteRef(sh_hdr, 4u));
        tr.update(sh.as_ref());

        // Middlebox compatibility ChangeCipherSpec for interoperability
        const u8 ccs_byte = 1u;
        keel::discard(send_raw_record(kCtChangeCipherSpec, ByteRef(&ccs_byte, 1u)));

        // Derive handshake traffic secrets
        if (!psk_accepted) {
            hkdf_extract_into(cs.hash, {}, {}, early);
        }
        u8 empty_h[kMaxHashLen]{};
        empty_transcript_hash(cs.hash, empty_h);
        u8 derived_early[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(early, cs.hash_len), "derived",
                           ByteRef(empty_h, cs.hash_len), derived_early);
        u8 hs_secret[kMaxHashLen]{};
        hkdf_extract_into(cs.hash, ByteRef(derived_early, cs.hash_len),
                          ByteRef(shared.data(), 32u), hs_secret);
        crypto::secure_zero(MutByteRef(shared.data(), shared.size()));

        u8 ch_sh_hash[kMaxHashLen]{};
        tr.hash_into(ch_sh_hash);
        u8 c_hs_traffic[kMaxHashLen]{};
        u8 s_hs_traffic[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(hs_secret, cs.hash_len), "c hs traffic",
                           ByteRef(ch_sh_hash, cs.hash_len), c_hs_traffic);
        derive_secret_into(cs.hash, ByteRef(hs_secret, cs.hash_len), "s hs traffic",
                           ByteRef(ch_sh_hash, cs.hash_len), s_hs_traffic);

        if (const Error err = tx.init(cs, s_hs_traffic); err.is_err()) return err;
        if (const Error err = rx.init(cs, c_hs_traffic); err.is_err()) return err;

        // EncryptedExtensions
        Array<u8> ee(alloc);
        const usize ee_len_pos = ee.size();
        append_u16_be(ee, 0u);
        const usize ee_start = ee.size();
        if (alpn_len > 0u) {
            append_u16_be(ee, kExtAlpn);
            append_u16_be(ee, as<u16>(alpn_len + 3u));
            append_u16_be(ee, as<u16>(alpn_len + 1u));
            append_u8(ee, as<u8>(alpn_len));
            append_bytes(ee, reinterpret_cast<const u8*>(alpn), alpn_len);
        }
        patch_u16_be(ee, ee_len_pos, as<u16>(ee.size() - ee_start));
        if (const Error err = send_handshake_msg(kHsEncryptedExtensions, ee.as_ref()); err.is_err()) return err;
        u8 ee_hdr[4] = {kHsEncryptedExtensions, 0u, 0u, 0u};
        write_u24_be(ee_hdr + 1, as<u32>(ee.size()));
        tr.update(ByteRef(ee_hdr, 4u));
        tr.update(ee.as_ref());

        // Certificate & CertificateVerify (omitted on PSK resumption)
        if (!psk_accepted) {
            Array<u8> cert_body(alloc);
            append_u8(cert_body, 0u); // empty context
            const usize cl_pos = cert_body.size();
            append_u24_be(cert_body, 0u);
            const usize cl_start = cert_body.size();
            for (usize i = 0u; i < sctx.cert_chain_der.size(); ++i) {
                append_u24_be(cert_body, as<u32>(sctx.cert_chain_der[i].size()));
                append_bytes(cert_body, sctx.cert_chain_der[i].as_ref());
                append_u16_be(cert_body, 0u); // empty extensions
            }
            patch_u24_be(cert_body, cl_pos, as<u32>(cert_body.size() - cl_start));
            if (const Error err = send_handshake_msg(kHsCertificate, cert_body.as_ref()); err.is_err()) return err;
            u8 cert_hdr[4] = {kHsCertificate, 0u, 0u, 0u};
            write_u24_be(cert_hdr + 1, as<u32>(cert_body.size()));
            tr.update(ByteRef(cert_hdr, 4u));
            tr.update(cert_body.as_ref());

            // CertificateVerify
            u8 pre_cv_hash[kMaxHashLen]{};
            tr.hash_into(pre_cv_hash);
            u8 signed_content[64 + 34 + kMaxHashLen]{};
            usize signed_len = 0u;
            build_cert_verify_content(true, pre_cv_hash, cs.hash_len, signed_content, signed_len);
            auto sig_res = sign_tls_signature(sctx.priv_key, chosen_scheme,
                                              ByteRef(signed_content, signed_len), alloc);
            if (sig_res.is_err()) return sig_res.error();
            Array<u8> cv_body(alloc);
            append_u16_be(cv_body, chosen_scheme);
            append_u16_be(cv_body, as<u16>(sig_res.value().size()));
            append_bytes(cv_body, sig_res.value().as_ref());
            if (const Error err = send_handshake_msg(kHsCertificateVerify, cv_body.as_ref()); err.is_err()) return err;
            u8 cv_hdr[4] = {kHsCertificateVerify, 0u, 0u, 0u};
            write_u24_be(cv_hdr + 1, as<u32>(cv_body.size()));
            tr.update(ByteRef(cv_hdr, 4u));
            tr.update(cv_body.as_ref());
        }

        // Server Finished
        u8 pre_sf_hash[kMaxHashLen]{};
        tr.hash_into(pre_sf_hash);
        u8 sf_verify[kMaxHashLen]{};
        compute_finished_verify(cs.hash, ByteRef(s_hs_traffic, cs.hash_len),
                                ByteRef(pre_sf_hash, cs.hash_len), sf_verify);
        if (const Error err = send_handshake_msg(kHsFinished, ByteRef(sf_verify, cs.hash_len)); err.is_err()) return err;
        u8 sf_hdr[4] = {kHsFinished, 0u, 0u, as<u8>(cs.hash_len)};
        tr.update(ByteRef(sf_hdr, 4u));
        tr.update(ByteRef(sf_verify, cs.hash_len));

        // Derive Master Secret & Application Traffic Secrets
        u8 derived_hs[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(hs_secret, cs.hash_len), "derived",
                           ByteRef(empty_h, cs.hash_len), derived_hs);
        u8 master[kMaxHashLen]{};
        hkdf_extract_into(cs.hash, ByteRef(derived_hs, cs.hash_len), {}, master);

        u8 ch_sf_hash[kMaxHashLen]{};
        tr.hash_into(ch_sf_hash);
        u8 c_app_traffic[kMaxHashLen]{};
        u8 s_app_traffic[kMaxHashLen]{};
        derive_secret_into(cs.hash, ByteRef(master, cs.hash_len), "c ap traffic",
                           ByteRef(ch_sf_hash, cs.hash_len), c_app_traffic);
        derive_secret_into(cs.hash, ByteRef(master, cs.hash_len), "s ap traffic",
                           ByteRef(ch_sf_hash, cs.hash_len), s_app_traffic);

        // Receive & verify Client Finished
        Array<u8> cf_msg(alloc);
        if (const Error err = recv_handshake_msg(cf_msg); err.is_err()) return err;
        if (cf_msg.size() < 4u || cf_msg[0] != kHsFinished) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertUnexpectedMessage));
            return Error{ErrorCode::InvalidData, 0};
        }
        const ByteRef cf_data = cf_msg.as_ref().slice(4u);
        if (cf_data.size() != cs.hash_len) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertDecryptError));
            return Error{ErrorCode::VerificationFailed, 0};
        }
        u8 exp_cf[kMaxHashLen]{};
        compute_finished_verify(cs.hash, ByteRef(c_hs_traffic, cs.hash_len),
                                ByteRef(ch_sf_hash, cs.hash_len), exp_cf);
        if (!crypto::ct_equal(cf_data, ByteRef(exp_cf, cs.hash_len))) {
            keel::discard(send_alert(kAlertLevelFatal, kAlertDecryptError));
            return Error{ErrorCode::VerificationFailed, 0};
        }
        tr.update(cf_msg.as_ref());

        u8 ch_cf_hash[kMaxHashLen]{};
        tr.hash_into(ch_cf_hash);
        derive_secret_into(cs.hash, ByteRef(master, cs.hash_len), "res master",
                           ByteRef(ch_cf_hash, cs.hash_len), resumption_master);
        has_resumption_master = true;

        // Switch both directions to application traffic keys
        if (const Error err = tx.init(cs, s_app_traffic); err.is_err()) return err;
        if (const Error err = rx.init(cs, c_app_traffic); err.is_err()) return err;

        // Issue a stateless NewSessionTicket for FTPS / fast resumption
        keel::discard(send_new_session_ticket(sctx));

        crypto::secure_zero(MutByteRef(early, sizeof(early)));
        crypto::secure_zero(MutByteRef(hs_secret, sizeof(hs_secret)));
        crypto::secure_zero(MutByteRef(master, sizeof(master)));
        crypto::secure_zero(MutByteRef(c_hs_traffic, sizeof(c_hs_traffic)));
        crypto::secure_zero(MutByteRef(s_hs_traffic, sizeof(s_hs_traffic)));
        crypto::secure_zero(MutByteRef(c_app_traffic, sizeof(c_app_traffic)));
        crypto::secure_zero(MutByteRef(s_app_traffic, sizeof(s_app_traffic)));
        hs_buf.clear();
        hs_buf.shrink_to_fit();
        hs_pos = 0u;
        open = true;
        return Error::ok();
    }
};

// ---------------------------------------------------------------------------
// Vtable functions
// ---------------------------------------------------------------------------
Result<TlsClientCtxImpl*> native_create_client_ctx(const TlsClientConfig& cfg, Allocator* alloc) {
    auto* ctx = alloc->create<TlsClientCtxImpl>(alloc);
    ctx->verify_mode = cfg.verify_mode;

    auto ca_res = load_pem_source(cfg.ca_cert_pem, cfg.ca_cert_file, alloc);
    if (ca_res.is_err()) {
        alloc->destroy(ctx);
        return ca_res.error();
    }
    if (!ca_res.value().empty()) {
        auto blocks = pem_decode_blocks(ca_res.value().as_ref(), "CERTIFICATE", alloc);
        if (blocks.is_err()) {
            alloc->destroy(ctx);
            return blocks.error();
        }
        ctx->trust_anchors_der = keel::move(blocks.value());
    }
    for (usize i = 0u; i < cfg.alpn_protocols.size(); ++i) {
        ctx->alpn_protocols.push_back(String(cfg.alpn_protocols[i], alloc));
    }
    return ctx;
}

void native_destroy_client_ctx(TlsClientCtxImpl* ctx, Allocator* alloc) noexcept {
    if (ctx) alloc->destroy(ctx);
}

Result<TlsServerCtxImpl*> native_create_server_ctx(const TlsServerConfig& cfg, Allocator* alloc) {
    auto cert_res = load_pem_source(cfg.cert_chain_pem, cfg.cert_chain_file, alloc);
    if (cert_res.is_err()) return cert_res.error();
    auto key_res = load_pem_source(cfg.private_key_pem, cfg.private_key_file, alloc);
    if (key_res.is_err()) return key_res.error();
    if (cert_res.value().empty() || key_res.value().empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    auto blocks = pem_decode_blocks(cert_res.value().as_ref(), "CERTIFICATE", alloc);
    if (blocks.is_err()) return blocks.error();
    if (blocks.value().empty()) return Error{ErrorCode::InvalidData, 0};

    auto pk_res = pem_parse_private_key(key_res.value().as_ref(), alloc);
    if (pk_res.is_err()) return pk_res.error();

    // Verify private key public component matches leaf certificate SPKI.
    auto leaf_res = parse_x509_der(blocks.value()[0].as_ref(), alloc);
    if (leaf_res.is_err()) return Error{ErrorCode::InvalidArgument, 0};
    const X509Cert& leaf = leaf_res.value();
    const NativePrivateKey& pk = pk_res.value();
    bool key_matches = false;
    if (pk.kind == X509KeyKind::EcP256 && leaf.key_kind == X509KeyKind::EcP256) {
        key_matches = (leaf.ec_pub_raw.size() == pk.ec_pub.size() &&
                       mem_cmp(leaf.ec_pub_raw.data(), pk.ec_pub.data(), pk.ec_pub.size()) == 0);
    } else if (pk.kind == X509KeyKind::Ed25519 && leaf.key_kind == X509KeyKind::Ed25519) {
        key_matches = (leaf.ed25519_pub_raw.size() == pk.ed_pub.size() &&
                       mem_cmp(leaf.ed25519_pub_raw.data(), pk.ed_pub.data(), pk.ed_pub.size()) == 0);
    }
    if (!key_matches) return Error{ErrorCode::InvalidArgument, 0};

    u8 stek_key[32]{};
    if (crypto::random_bytes(MutByteRef(stek_key, 32u)).is_err()) {
        return Error{ErrorCode::IoError, 0};
    }

    auto* ctx = alloc->create<TlsServerCtxImpl>(alloc);
    ctx->cert_chain_der = keel::move(blocks.value());
    ctx->priv_key = keel::move(pk_res.value());
    const Error kerr = ctx->stek.init(ByteRef(stek_key, 32u));
    crypto::secure_zero(MutByteRef(stek_key, sizeof(stek_key)));
    if (kerr.is_err()) {
        alloc->destroy(ctx);
        return kerr;
    }
    for (usize i = 0u; i < cfg.alpn_protocols.size(); ++i) {
        ctx->alpn_protocols.push_back(String(cfg.alpn_protocols[i], alloc));
    }
    return ctx;
}

void native_destroy_server_ctx(TlsServerCtxImpl* ctx, Allocator* alloc) noexcept {
    if (ctx) alloc->destroy(ctx);
}

Result<TlsStreamImpl*> native_upgrade_client(
    TcpStream&& tcp,
    const TlsClientCtxImpl* ctx,
    TlsClientCtxImpl* owned_ctx,
    StringRef server_name,
    const TlsSession* resume,
    Allocator* alloc
) {
    auto* s = alloc->create<TlsStreamImpl>(keel::move(tcp), alloc);
    s->owned_client_ctx = owned_ctx;
    const Error err = s->run_client_handshake(*ctx, server_name, resume);
    if (err.is_err()) {
        s->owned_client_ctx = nullptr; // caller destroys owned_ctx on error
        alloc->destroy(s);
        return err;
    }
    return s;
}

Result<TlsStreamImpl*> native_upgrade_server(
    TcpStream&& tcp,
    const TlsServerCtxImpl* ctx,
    Allocator* alloc
) {
    auto* s = alloc->create<TlsStreamImpl>(keel::move(tcp), alloc);
    const Error err = s->run_server_handshake(*ctx);
    if (err.is_err()) {
        alloc->destroy(s);
        return err;
    }
    return s;
}

void native_destroy_stream(TlsStreamImpl* stream, Allocator* alloc) noexcept {
    if (stream) alloc->destroy(stream);
}

bool native_stream_is_open(const TlsStreamImpl* stream) noexcept {
    return stream && stream->open && stream->tcp.is_open();
}

Result<usize> native_stream_read(TlsStreamImpl* stream, MutByteRef buf) noexcept {
    return stream->read_app(buf);
}

Result<usize> native_stream_write(TlsStreamImpl* stream, ByteRef data) noexcept {
    return stream->write_app(data);
}

Error native_stream_close_notify(TlsStreamImpl* stream) noexcept {
    if (!stream || !stream->open || stream->sent_close_notify) return Error::ok();
    stream->sent_close_notify = true;
    return stream->send_alert(kAlertLevelWarning, kAlertCloseNotify);
}

TcpStream native_stream_downgrade(TlsStreamImpl* stream) noexcept {
    if (!stream) return TcpStream{};
    keel::discard(native_stream_close_notify(stream));
    stream->open = false;
    return keel::move(stream->tcp);
}

Error native_stream_close(TlsStreamImpl* stream) noexcept {
    if (!stream) return Error::ok();
    if (stream->open) {
        keel::discard(native_stream_close_notify(stream));
        stream->open = false;
    }
    return stream->tcp.close();
}

bool native_stream_session_reused(const TlsStreamImpl* stream) noexcept {
    return stream && stream->session_reused;
}

bool native_stream_received_close_notify(const TlsStreamImpl* stream) noexcept {
    return stream && stream->received_close_notify;
}

void native_stream_set_require_close_notify(TlsStreamImpl* stream, bool required) noexcept {
    if (stream) stream->require_close_notify = required;
}

Optional<TlsSession> native_stream_export_session(const TlsStreamImpl* stream, Allocator* alloc) {
    if (!stream || !stream->latest_ticket.valid) return kNullOpt;
    Array<u8> raw(alloc);
    if (!serialize_session(stream->latest_ticket, raw)) return kNullOpt;
    return TlsSession(keel::move(raw));
}

StringRef native_stream_alpn(const TlsStreamImpl* stream) noexcept {
    if (!stream || stream->alpn_len == 0u) return {};
    return StringRef(stream->alpn, stream->alpn_len);
}

TcpStream& native_stream_tcp(TlsStreamImpl* stream) noexcept {
    return stream->tcp;
}

const TcpStream& native_stream_tcp_const(const TlsStreamImpl* stream) noexcept {
    return stream->tcp;
}

const TlsBackendVtable kNativeTlsVtable = {
    TlsBackendKind::Native,
    &native_generate_self_signed,
    &native_create_client_ctx,
    &native_destroy_client_ctx,
    &native_create_server_ctx,
    &native_destroy_server_ctx,
    &native_upgrade_client,
    &native_upgrade_server,
    &native_destroy_stream,
    &native_stream_is_open,
    &native_stream_read,
    &native_stream_write,
    &native_stream_close_notify,
    &native_stream_downgrade,
    &native_stream_close,
    &native_stream_session_reused,
    &native_stream_received_close_notify,
    &native_stream_set_require_close_notify,
    &native_stream_export_session,
    &native_stream_alpn,
    &native_stream_tcp,
    &native_stream_tcp_const,
};

const TlsBackendVtable* native_tls_backend() noexcept {
    return &kNativeTlsVtable;
}

} // namespace keel::net::detail
