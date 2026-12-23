#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/crypto/digest.h"
#include "keel/error.h"
#include "keel/net/tls.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/small_array.h"
#include "keel/static_array.h"
#include "keel/string.h"

namespace keel::net::detail {

enum class X509KeyKind : u8 {
    Unknown = 0,
    EcP256 = 1,
    Ed25519 = 2,
    Rsa = 3,
};

enum class X509SigKind : u8 {
    Unknown = 0,
    EcdsaSha256 = 1,
    EcdsaSha384 = 2,
    EcdsaSha512 = 3,
    Ed25519 = 4,
    RsaPkcs1Sha256 = 5,
    RsaPkcs1Sha384 = 6,
    RsaPkcs1Sha512 = 7,
    RsaPssSha256 = 8,
    RsaPssSha384 = 9,
    RsaPssSha512 = 10,
};

struct X509Cert {
    ByteRef der_raw{};
    ByteRef tbs_raw{};
    ByteRef issuer_dn_raw{};
    ByteRef subject_dn_raw{};
    StringRef common_name{};
    i64 not_before_unix_s = 0;
    i64 not_after_unix_s = 0;

    X509KeyKind key_kind = X509KeyKind::Unknown;
    ByteRef ec_pub_raw{};      // 65-byte uncompressed 0x04||X||Y
    ByteRef ed25519_pub_raw{}; // 32-byte raw public key
    ByteRef rsa_n_raw{};       // unsigned big-endian modulus
    ByteRef rsa_e_raw{};       // unsigned big-endian exponent

    X509SigKind sig_kind = X509SigKind::Unknown;
    u32 rsa_pss_salt_len = 0u;
    ByteRef sig_raw{};

    bool has_basic_constraints = false;
    bool is_ca = false;
    bool has_path_len = false;
    u32 path_len = 0u;

    bool has_key_usage = false;
    u8 key_usage_byte0 = 0u; // RFC 5280 bit 0 digitalSignature=0x80, bit 5 keyCertSign=0x04

    bool has_eku = false;
    bool eku_server_auth = false;

    bool has_san = false;
    SmallArray<StringRef, 8> san_dns{};
    SmallArray<ByteRef, 8> san_ips{}; // 4-byte IPv4 or 16-byte IPv6

    X509Cert() noexcept = default;
    explicit X509Cert(Allocator* alloc) noexcept : san_dns(alloc), san_ips(alloc) {}
};

struct NativePrivateKey {
    X509KeyKind kind = X509KeyKind::Unknown;
    StaticArray<u8, 32> scalar{}; // P-256 secret scalar d or Ed25519 seed
    StaticArray<u8, 65> ec_pub{}; // Derived P-256 uncompressed public key (when available)
    StaticArray<u8, 32> ed_pub{}; // Derived Ed25519 public key (when available)

    ~NativePrivateKey() noexcept;
};

// Base64 helpers (standard RFC 4648 alphabet, ignores ASCII whitespace on decode).
[[nodiscard]] Result<Array<u8>> base64_decode(StringRef text, Allocator* alloc);
[[nodiscard]] String base64_encode_pem(StringRef label, ByteRef der, Allocator* alloc);

// Extracts all PEM blocks matching `label` (e.g. "CERTIFICATE").
[[nodiscard]] Result<Array<Array<u8>>> pem_decode_blocks(StringRef pem, StringRef label, Allocator* alloc);

// Parses a PEM private key (PKCS#8 "PRIVATE KEY" or SEC1 "EC PRIVATE KEY") into a P-256 or Ed25519 key.
[[nodiscard]] Result<NativePrivateKey> pem_parse_private_key(StringRef pem, Allocator* alloc);

// Parses a single DER-encoded X.509v3 certificate into zero-copy views referencing `der`.
[[nodiscard]] Result<X509Cert> parse_x509_der(ByteRef der, Allocator* alloc);

// Verifies an X.509 certificate chain against `trust_anchors_der` and optional `server_name` (DNS/wildcard/IP).
[[nodiscard]] Error verify_x509_chain(ArrayRef<ByteRef> peer_chain_der,
                                      ArrayRef<ByteRef> trust_anchors_der,
                                      StringRef server_name,
                                      Optional<i64> now_unix_s,
                                      Allocator* alloc);

// Verifies a TLS 1.3 CertificateVerify signature (signature_scheme per RFC 8446 §4.2.3).
[[nodiscard]] Error verify_tls_signature(const X509Cert& leaf,
                                         u16 scheme,
                                         ByteRef signed_content,
                                         ByteRef signature,
                                         Allocator* alloc);

// Signs a TLS 1.3 CertificateVerify transcript message using P-256 (DER ECDSA) or Ed25519.
[[nodiscard]] Result<Array<u8>> sign_tls_signature(const NativePrivateKey& key,
                                                   u16 scheme,
                                                   ByteRef signed_content,
                                                   Allocator* alloc);

// Encodes/decodes raw 64-byte IEEE P1363 (R||S) <-> ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }.
[[nodiscard]] Array<u8> ecdsa_raw_to_der(const StaticArray<u8, 64>& raw, Allocator* alloc);
[[nodiscard]] bool ecdsa_der_to_raw(ByteRef der, StaticArray<u8, 64>& raw_out) noexcept;

// Generates an ephemeral self-signed X.509v3 P-256 certificate & PKCS#8 private key in PEM format.
[[nodiscard]] Result<SelfSignedCert> native_generate_self_signed(StringRef common_name, Allocator* alloc);

} // namespace keel::net::detail
