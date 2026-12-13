#include "net_internal.h"

#include "keel/arena.h"
#include "keel/dynlib.h"
#include "keel/format.h"
#include "keel/fs.h"
#include "keel/os_random.h"
#include "keel/sync.h"

namespace keel::net::detail {

#if defined(__EMSCRIPTEN__)

const TlsBackendVtable* openssl_tls_backend() noexcept { return nullptr; }

#else

namespace {

// Opaque OpenSSL C ABI structures (loaded dynamically from system `libssl` & `libcrypto` via `keel::DynLib`).
struct SSL_METHOD;
struct SSL_CTX;
struct SSL;
struct SSL_SESSION;
struct BIO_METHOD;
struct BIO;
struct X509;
struct X509_STORE;
struct X509_NAME;
struct X509_EXTENSION;
struct X509_VERIFY_PARAM;
struct ASN1_INTEGER;
struct ASN1_TIME;
struct EVP_PKEY;
struct EVP_PKEY_CTX;
struct EVP_MD;
struct PKCS12;
struct STACK_OF_X509;

struct X509V3_CTX_Raw {
    i32 flags = 0;
    void* issuer_cert = nullptr;
    void* subject_cert = nullptr;
    void* subject_req = nullptr;
    void* crl = nullptr;
    void* db_meth = nullptr;
    void* db = nullptr;
    void* issuer_pkey = nullptr;
    u8 pad[64]{};
};

static constexpr long kSslCtrlChainCert = 89;             // keel-lint: ignore
static constexpr long kSslCtrlSetSessCacheMode = 44;      // keel-lint: ignore
static constexpr long kSslCtrlSetTlsextHostname = 55;     // keel-lint: ignore
static constexpr long kSslCtrlSetMinProtoVersion = 123;   // keel-lint: ignore

static constexpr long kTls1_2Version = 0x0303;            // keel-lint: ignore
static constexpr long kTls1_3Version = 0x0304;            // keel-lint: ignore
static constexpr long kSessCacheClient = 0x0001;          // keel-lint: ignore
static constexpr long kSessCacheServer = 0x0002;          // keel-lint: ignore
static constexpr u64 kSslOpNoCompression = 0x00020000ULL;

static constexpr i32 kSslVerifyNone = 0x00;
static constexpr i32 kSslVerifyPeer = 0x01;

static constexpr i32 kSslErrorWantRead = 2;
static constexpr i32 kSslErrorWantWrite = 3;
static constexpr i32 kSslErrorZeroReturn = 6;

static constexpr i32 kEvpPkeyRsa = 6;
static constexpr i32 kMbstringAsc = 0x1001;
static constexpr i32 kNidBasicConstraints = 87;
static constexpr i32 kNidSubjectAltName = 85;
static constexpr i32 kOpenSslNpnNegotiated = 1;

using AlpnSelectCb = int (*)(SSL*, const unsigned char**, unsigned char*, const unsigned char*, unsigned int, void*); // keel-lint: ignore
using NewSessionCb = int (*)(SSL*, SSL_SESSION*); // keel-lint: ignore

struct OpenSslApi {
    DynLib crypto_lib;
    DynLib ssl_lib;

    // libssl
    const SSL_METHOD* (*TLS_client_method)() = nullptr;
    const SSL_METHOD* (*TLS_server_method)() = nullptr;
    SSL_CTX* (*SSL_CTX_new)(const SSL_METHOD*) = nullptr;
    void (*SSL_CTX_free)(SSL_CTX*) = nullptr;
    long (*SSL_CTX_ctrl)(SSL_CTX*, int, long, void*) = nullptr;                        // keel-lint: ignore
    unsigned long (*SSL_CTX_set_options)(SSL_CTX*, unsigned long) = nullptr;           // keel-lint: ignore
    void (*SSL_CTX_set_verify)(SSL_CTX*, int, void*) = nullptr;                        // keel-lint: ignore
    int (*SSL_CTX_set_default_verify_paths)(SSL_CTX*) = nullptr;                       // keel-lint: ignore
    X509_STORE* (*SSL_CTX_get_cert_store)(const SSL_CTX*) = nullptr;
    int (*SSL_CTX_use_certificate)(SSL_CTX*, X509*) = nullptr;                         // keel-lint: ignore
    int (*SSL_CTX_use_certificate_chain_file)(SSL_CTX*, const char*) = nullptr;        // keel-lint: ignore
    int (*SSL_CTX_use_PrivateKey)(SSL_CTX*, EVP_PKEY*) = nullptr;                      // keel-lint: ignore
    int (*SSL_CTX_use_PrivateKey_file)(SSL_CTX*, const char*, int) = nullptr;          // keel-lint: ignore
    int (*SSL_CTX_set_session_id_context)(SSL_CTX*, const unsigned char*, unsigned int) = nullptr; // keel-lint: ignore
    void (*SSL_CTX_sess_set_new_cb)(SSL_CTX*, NewSessionCb) = nullptr;
    void (*SSL_CTX_set_alpn_select_cb)(SSL_CTX*, AlpnSelectCb, void*) = nullptr;

    SSL* (*SSL_new)(SSL_CTX*) = nullptr;
    void (*SSL_free)(SSL*) = nullptr;
    void (*SSL_set_bio)(SSL*, BIO*, BIO*) = nullptr;
    void (*SSL_set_connect_state)(SSL*) = nullptr;
    void (*SSL_set_accept_state)(SSL*) = nullptr;
    long (*SSL_ctrl)(SSL*, int, long, void*) = nullptr;                                // keel-lint: ignore
    int (*SSL_set1_host)(SSL*, const char*) = nullptr;                                 // keel-lint: ignore
    X509_VERIFY_PARAM* (*SSL_get0_param)(SSL*) = nullptr;
    int (*SSL_set_alpn_protos)(SSL*, const unsigned char*, unsigned int) = nullptr;    // keel-lint: ignore
    void (*SSL_get0_alpn_selected)(const SSL*, const unsigned char**, unsigned int*) = nullptr; // keel-lint: ignore
    int (*SSL_select_next_proto)(unsigned char**, unsigned char*, const unsigned char*, unsigned int, const unsigned char*, unsigned int) = nullptr; // keel-lint: ignore
    int (*SSL_do_handshake)(SSL*) = nullptr;                                           // keel-lint: ignore
    int (*SSL_read)(SSL*, void*, int) = nullptr;                                       // keel-lint: ignore
    int (*SSL_write)(SSL*, const void*, int) = nullptr;                                // keel-lint: ignore
    int (*SSL_shutdown)(SSL*) = nullptr;                                               // keel-lint: ignore
    int (*SSL_get_error)(const SSL*, int) = nullptr;                                   // keel-lint: ignore
    long (*SSL_get_verify_result)(const SSL*) = nullptr;                               // keel-lint: ignore
    int (*SSL_session_reused)(const SSL*) = nullptr;                                   // keel-lint: ignore
    SSL_SESSION* (*SSL_get1_session)(SSL*) = nullptr;
    int (*SSL_set_session)(SSL*, SSL_SESSION*) = nullptr;                              // keel-lint: ignore
    void (*SSL_SESSION_free)(SSL_SESSION*) = nullptr;
    int (*i2d_SSL_SESSION)(SSL_SESSION*, unsigned char**) = nullptr;                   // keel-lint: ignore
    SSL_SESSION* (*d2i_SSL_SESSION)(SSL_SESSION**, const unsigned char**, long) = nullptr; // keel-lint: ignore
    int (*SSL_set_ex_data)(SSL*, int, void*) = nullptr;                                // keel-lint: ignore
    void* (*SSL_get_ex_data)(const SSL*, int) = nullptr;                               // keel-lint: ignore

    // libcrypto
    const BIO_METHOD* (*BIO_s_mem)() = nullptr;
    BIO* (*BIO_new)(const BIO_METHOD*) = nullptr;
    BIO* (*BIO_new_mem_buf)(const void*, int) = nullptr;                               // keel-lint: ignore
    int (*BIO_free)(BIO*) = nullptr;                                                   // keel-lint: ignore
    int (*BIO_read)(BIO*, void*, int) = nullptr;                                       // keel-lint: ignore
    int (*BIO_write)(BIO*, const void*, int) = nullptr;                                // keel-lint: ignore
    usize (*BIO_ctrl_pending)(BIO*) = nullptr;

    X509* (*PEM_read_bio_X509)(BIO*, X509**, void*, void*) = nullptr;
    EVP_PKEY* (*PEM_read_bio_PrivateKey)(BIO*, EVP_PKEY**, void*, void*) = nullptr;
    int (*PEM_write_bio_X509)(BIO*, X509*) = nullptr;                                  // keel-lint: ignore
    int (*PEM_write_bio_PrivateKey)(BIO*, EVP_PKEY*, const void*, const unsigned char*, int, void*, void*) = nullptr; // keel-lint: ignore
    int (*X509_STORE_add_cert)(X509_STORE*, X509*) = nullptr;                          // keel-lint: ignore
    int (*X509_VERIFY_PARAM_set1_ip_asc)(X509_VERIFY_PARAM*, const char*) = nullptr;   // keel-lint: ignore

    void (*X509_free)(X509*) = nullptr;
    void (*EVP_PKEY_free)(EVP_PKEY*) = nullptr;
    void (*ERR_clear_error)() = nullptr;
    unsigned long (*ERR_get_error)() = nullptr;                                        // keel-lint: ignore

    // Certificate generation & PKCS#12
    EVP_PKEY_CTX* (*EVP_PKEY_CTX_new_id)(int, void*) = nullptr;                        // keel-lint: ignore
    void (*EVP_PKEY_CTX_free)(EVP_PKEY_CTX*) = nullptr;
    int (*EVP_PKEY_keygen_init)(EVP_PKEY_CTX*) = nullptr;                              // keel-lint: ignore
    int (*EVP_PKEY_CTX_set_rsa_keygen_bits)(EVP_PKEY_CTX*, int) = nullptr;             // keel-lint: ignore
    int (*EVP_PKEY_keygen)(EVP_PKEY_CTX*, EVP_PKEY**) = nullptr;                       // keel-lint: ignore
    X509* (*X509_new)() = nullptr;
    int (*X509_set_version)(X509*, long) = nullptr;                                    // keel-lint: ignore
    ASN1_INTEGER* (*X509_get_serialNumber)(X509*) = nullptr;
    int (*ASN1_INTEGER_set)(ASN1_INTEGER*, long) = nullptr;                            // keel-lint: ignore
    ASN1_TIME* (*X509_getm_notBefore)(const X509*) = nullptr;
    ASN1_TIME* (*X509_getm_notAfter)(const X509*) = nullptr;
    ASN1_TIME* (*X509_gmtime_adj)(ASN1_TIME*, long) = nullptr;                         // keel-lint: ignore
    int (*X509_set_pubkey)(X509*, EVP_PKEY*) = nullptr;                                // keel-lint: ignore
    X509_NAME* (*X509_get_subject_name)(const X509*) = nullptr;
    int (*X509_set_issuer_name)(X509*, const X509_NAME*) = nullptr;                    // keel-lint: ignore
    int (*X509_NAME_add_entry_by_txt)(X509_NAME*, const char*, int, const unsigned char*, int, int, int) = nullptr; // keel-lint: ignore
    void (*X509V3_set_ctx)(X509V3_CTX_Raw*, X509*, X509*, void*, void*, int) = nullptr; // keel-lint: ignore
    X509_EXTENSION* (*X509V3_EXT_conf_nid)(void*, X509V3_CTX_Raw*, int, const char*) = nullptr; // keel-lint: ignore
    int (*X509_add_ext)(X509*, X509_EXTENSION*, int) = nullptr;                        // keel-lint: ignore
    void (*X509_EXTENSION_free)(X509_EXTENSION*) = nullptr;
    const EVP_MD* (*EVP_sha256)() = nullptr;
    int (*X509_sign)(X509*, EVP_PKEY*, const EVP_MD*) = nullptr;                       // keel-lint: ignore

    PKCS12* (*d2i_PKCS12)(PKCS12**, const unsigned char**, long) = nullptr;            // keel-lint: ignore
    int (*PKCS12_parse)(PKCS12*, const char*, EVP_PKEY**, X509**, STACK_OF_X509**) = nullptr; // keel-lint: ignore
    PKCS12* (*PKCS12_create)(const char*, const char*, EVP_PKEY*, X509*, STACK_OF_X509*, int, int, int, int, int) = nullptr; // keel-lint: ignore
    int (*i2d_PKCS12)(PKCS12*, unsigned char**) = nullptr;                             // keel-lint: ignore
    void (*PKCS12_free)(PKCS12*) = nullptr;

    [[nodiscard]] bool try_open_pair() noexcept {
#if defined(_WIN32)
        static constexpr StringRef kCryptoNames[] = {"libcrypto-3-x64.dll", "libcrypto-3.dll", "libcrypto-1_1-x64.dll"};
        static constexpr StringRef kSslNames[] = {"libssl-3-x64.dll", "libssl-3.dll", "libssl-1_1-x64.dll"};
#elif defined(__APPLE__)
        static constexpr StringRef kCryptoNames[] = {
            "libcrypto.3.dylib",
            "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
            "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
            "libcrypto.1.1.dylib"
        };
        static constexpr StringRef kSslNames[] = {
            "libssl.3.dylib",
            "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
            "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
            "libssl.1.1.dylib"
        };
#else
        static constexpr StringRef kCryptoNames[] = {"libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so"};
        static constexpr StringRef kSslNames[] = {"libssl.so.3", "libssl.so.1.1", "libssl.so"};
#endif
        for (usize i = 0; i < sizeof(kCryptoNames) / sizeof(kCryptoNames[0]); ++i) {
            auto cr = DynLib::open(kCryptoNames[i], DynLibFlags::Global);
            if (cr.is_ok()) {
                auto sr = DynLib::open(kSslNames[i], DynLibFlags::Local);
                if (sr.is_ok()) {
                    crypto_lib = move(cr.value());
                    ssl_lib = move(sr.value());
                    return true;
                }
            }
        }
        return false;
    }

    [[nodiscard]] bool load() noexcept {
        if (!try_open_pair()) return false;

#define LOAD_SSL(fn)                                                                                                   \
    fn = ssl_lib.symbol<decltype(fn)>(#fn);                                                                            \
    if (!fn) return false
#define LOAD_CRYPTO(fn)                                                                                                \
    fn = crypto_lib.symbol<decltype(fn)>(#fn);                                                                         \
    if (!fn) return false

        LOAD_SSL(TLS_client_method);
        LOAD_SSL(TLS_server_method);
        LOAD_SSL(SSL_CTX_new);
        LOAD_SSL(SSL_CTX_free);
        LOAD_SSL(SSL_CTX_ctrl);
        LOAD_SSL(SSL_CTX_set_options);
        LOAD_SSL(SSL_CTX_set_verify);
        LOAD_SSL(SSL_CTX_set_default_verify_paths);
        LOAD_SSL(SSL_CTX_get_cert_store);
        LOAD_SSL(SSL_CTX_use_certificate);
        LOAD_SSL(SSL_CTX_use_certificate_chain_file);
        LOAD_SSL(SSL_CTX_use_PrivateKey);
        LOAD_SSL(SSL_CTX_use_PrivateKey_file);
        LOAD_SSL(SSL_CTX_set_session_id_context);
        LOAD_SSL(SSL_CTX_sess_set_new_cb);
        LOAD_SSL(SSL_CTX_set_alpn_select_cb);

        LOAD_SSL(SSL_new);
        LOAD_SSL(SSL_free);
        LOAD_SSL(SSL_set_bio);
        LOAD_SSL(SSL_set_connect_state);
        LOAD_SSL(SSL_set_accept_state);
        LOAD_SSL(SSL_ctrl);
        LOAD_SSL(SSL_set1_host);
        LOAD_SSL(SSL_get0_param);
        LOAD_SSL(SSL_set_alpn_protos);
        LOAD_SSL(SSL_get0_alpn_selected);
        LOAD_SSL(SSL_select_next_proto);
        LOAD_SSL(SSL_do_handshake);
        LOAD_SSL(SSL_read);
        LOAD_SSL(SSL_write);
        LOAD_SSL(SSL_shutdown);
        LOAD_SSL(SSL_get_error);
        LOAD_SSL(SSL_get_verify_result);
        LOAD_SSL(SSL_session_reused);
        LOAD_SSL(SSL_get1_session);
        LOAD_SSL(SSL_set_session);
        LOAD_SSL(SSL_SESSION_free);
        LOAD_SSL(i2d_SSL_SESSION);
        LOAD_SSL(d2i_SSL_SESSION);
        LOAD_SSL(SSL_set_ex_data);
        LOAD_SSL(SSL_get_ex_data);

        LOAD_CRYPTO(BIO_s_mem);
        LOAD_CRYPTO(BIO_new);
        LOAD_CRYPTO(BIO_new_mem_buf);
        LOAD_CRYPTO(BIO_free);
        LOAD_CRYPTO(BIO_read);
        LOAD_CRYPTO(BIO_write);
        LOAD_CRYPTO(BIO_ctrl_pending);

        LOAD_CRYPTO(PEM_read_bio_X509);
        LOAD_CRYPTO(PEM_read_bio_PrivateKey);
        LOAD_CRYPTO(PEM_write_bio_X509);
        LOAD_CRYPTO(PEM_write_bio_PrivateKey);
        LOAD_CRYPTO(X509_STORE_add_cert);
        LOAD_CRYPTO(X509_VERIFY_PARAM_set1_ip_asc);
        LOAD_CRYPTO(X509_free);
        LOAD_CRYPTO(EVP_PKEY_free);
        LOAD_CRYPTO(ERR_clear_error);
        LOAD_CRYPTO(ERR_get_error);

        LOAD_CRYPTO(EVP_PKEY_CTX_new_id);
        LOAD_CRYPTO(EVP_PKEY_CTX_free);
        LOAD_CRYPTO(EVP_PKEY_keygen_init);
        LOAD_CRYPTO(EVP_PKEY_keygen);
        LOAD_CRYPTO(X509_new);
        LOAD_CRYPTO(X509_set_version);
        LOAD_CRYPTO(X509_get_serialNumber);
        LOAD_CRYPTO(ASN1_INTEGER_set);
        LOAD_CRYPTO(X509_getm_notBefore);
        LOAD_CRYPTO(X509_getm_notAfter);
        LOAD_CRYPTO(X509_gmtime_adj);
        LOAD_CRYPTO(X509_set_pubkey);
        LOAD_CRYPTO(X509_get_subject_name);
        LOAD_CRYPTO(X509_set_issuer_name);
        LOAD_CRYPTO(X509_NAME_add_entry_by_txt);
        LOAD_CRYPTO(X509V3_set_ctx);
        LOAD_CRYPTO(X509V3_EXT_conf_nid);
        LOAD_CRYPTO(X509_add_ext);
        LOAD_CRYPTO(X509_EXTENSION_free);
        LOAD_CRYPTO(EVP_sha256);
        LOAD_CRYPTO(X509_sign);

        // Optional in OpenSSL 1.1 (macro in 1.1, exported function in 3.0+)
        EVP_PKEY_CTX_set_rsa_keygen_bits =
            crypto_lib.symbol<decltype(EVP_PKEY_CTX_set_rsa_keygen_bits)>("EVP_PKEY_CTX_set_rsa_keygen_bits");
        d2i_PKCS12 = crypto_lib.symbol<decltype(d2i_PKCS12)>("d2i_PKCS12");
        PKCS12_parse = crypto_lib.symbol<decltype(PKCS12_parse)>("PKCS12_parse");
        PKCS12_create = crypto_lib.symbol<decltype(PKCS12_create)>("PKCS12_create");
        i2d_PKCS12 = crypto_lib.symbol<decltype(i2d_PKCS12)>("i2d_PKCS12");
        PKCS12_free = crypto_lib.symbol<decltype(PKCS12_free)>("PKCS12_free");

#undef LOAD_SSL
#undef LOAD_CRYPTO

        // Pin both dynamic libraries for process lifetime so internal OpenSSL atexit hooks remain valid.
        keel::discard(ssl_lib.release());
        keel::discard(crypto_lib.release());
        return true;
    }
};

static Atomic<u32> g_ossl_state{0u};
static OpenSslApi* g_ossl = nullptr;

[[nodiscard]] const OpenSslApi* get_ossl() noexcept {
    u32 st = g_ossl_state.load(MemoryOrder::Acquire);
    if (st == 2u) return g_ossl;
    if (st == 3u) return nullptr;

    u32 expected = 0u;
    if (g_ossl_state.compare_exchange_strong(expected, 1u, MemoryOrder::AcqRel, MemoryOrder::Acquire)) {
        void* mem = default_allocator()->alloc_bytes(sizeof(OpenSslApi), alignof(OpenSslApi));
        OpenSslApi* api = ::new (mem) OpenSslApi();
        if (api->load()) {
            g_ossl = api;
            g_ossl_state.store(2u, MemoryOrder::Release);
            return g_ossl;
        }
        api->~OpenSslApi();
        default_allocator()->free_bytes(mem, sizeof(OpenSslApi), alignof(OpenSslApi));
        g_ossl_state.store(3u, MemoryOrder::Release);
        return nullptr;
    }

    while (g_ossl_state.load(MemoryOrder::Acquire) == 1u) {
        cpu_pause();
    }
    return (g_ossl_state.load(MemoryOrder::Acquire) == 2u) ? g_ossl : nullptr;
}

[[nodiscard]] Array<u8> encode_alpn_wire(ArrayRef<StringRef> protos, Allocator* alloc) {
    Array<u8> wire(alloc);
    for (usize i = 0; i < protos.size(); ++i) {
        const StringRef p = protos[i];
        if (p.empty() || p.size() > 255) continue;
        wire.push_back(as<u8>(p.size()));
        for (usize k = 0; k < p.size(); ++k) {
            wire.push_back(as<u8>(p[k]));
        }
    }
    return wire;
}

[[nodiscard]] Array<u8> serialize_session(const OpenSslApi* api, SSL_SESSION* sess, Allocator* alloc) {
    Array<u8> out(alloc);
    if (!sess) return out;
    const int len = api->i2d_SSL_SESSION(sess, nullptr); // keel-lint: ignore
    if (len <= 0) return out;
    out.resize(as<usize>(len));
    u8* ptr = out.data();
    const int written = api->i2d_SSL_SESSION(sess, &ptr); // keel-lint: ignore
    if (written <= 0) {
        out.clear();
    }
    return out;
}

} // namespace

struct TlsClientCtxImpl {
    SSL_CTX* ctx = nullptr;
    Array<u8> alpn_wire;
    TlsVerifyMode verify_mode = TlsVerifyMode::Peer;

    explicit TlsClientCtxImpl(Allocator* alloc) noexcept : alpn_wire(alloc) {}
};

struct TlsServerCtxImpl {
    SSL_CTX* ctx = nullptr;
    Array<u8> alpn_wire;

    explicit TlsServerCtxImpl(Allocator* alloc) noexcept : alpn_wire(alloc) {}
};

struct TlsStreamImpl {
    TcpStream tcp;
    SSL* ssl = nullptr;
    BIO* rbio = nullptr;
    BIO* wbio = nullptr;
    TlsClientCtxImpl* owned_client_ctx = nullptr;
    Allocator* alloc = nullptr;
    Array<u8> latest_session_der;
    SmallString<64> alpn_selected;
    bool open = false;
    bool sent_close_notify = false;
    bool got_close_notify = false;
    bool require_close_notify = false;
    bool session_reused = false;

    TlsStreamImpl(TcpStream&& s, Allocator* a) noexcept
        : tcp(move(s)), alloc(a), latest_session_der(a), alpn_selected(a) {}
};

namespace {

int on_new_client_session(SSL* ssl, SSL_SESSION* sess) { // keel-lint: ignore
    const OpenSslApi* api = get_ossl();
    if (!api || !ssl || !sess) return 0;
    auto* stream = static_cast<TlsStreamImpl*>(api->SSL_get_ex_data(ssl, 0));
    if (stream) {
        stream->latest_session_der = serialize_session(api, sess, stream->alloc);
    }
    return 0;
}

int on_alpn_select( // keel-lint: ignore
    SSL*,
    const unsigned char** out, // keel-lint: ignore
    unsigned char* outlen,     // keel-lint: ignore
    const unsigned char* in,   // keel-lint: ignore
    unsigned int inlen,        // keel-lint: ignore
    void* arg
) {
    const OpenSslApi* api = get_ossl();
    auto* sctx = static_cast<TlsServerCtxImpl*>(arg);
    if (!api || !sctx || sctx->alpn_wire.empty()) {
        return 3; // SSL_TLSEXT_ERR_NOACK
    }
    unsigned char* selected = nullptr; // keel-lint: ignore
    unsigned char selected_len = 0;    // keel-lint: ignore
    const int rc = api->SSL_select_next_proto( // keel-lint: ignore
        &selected,
        &selected_len,
        sctx->alpn_wire.data(),
        as<u32>(sctx->alpn_wire.size()),
        in,
        inlen
    );
    if (rc == kOpenSslNpnNegotiated && selected && selected_len > 0) {
        *out = selected;
        *outlen = selected_len;
        return 0; // SSL_TLSEXT_ERR_OK
    }
    return 2; // SSL_TLSEXT_ERR_ALERT_FATAL
}

[[nodiscard]] Error load_cert_chain_from_pem(const OpenSslApi* api, SSL_CTX* ctx, StringRef pem) noexcept {
    BIO* bio = api->BIO_new_mem_buf(pem.data(), as<i32>(pem.size()));
    if (!bio) return Error{ErrorCode::IoError, 0};

    X509* leaf = api->PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    if (!leaf) {
        api->BIO_free(bio);
        api->ERR_clear_error();
        return Error{ErrorCode::InvalidData, 0};
    }
    if (api->SSL_CTX_use_certificate(ctx, leaf) != 1) {
        api->X509_free(leaf);
        api->BIO_free(bio);
        api->ERR_clear_error();
        return Error{ErrorCode::InvalidData, 0};
    }
    api->X509_free(leaf);

    for (;;) {
        X509* ca = api->PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        if (!ca) break;
        if (api->SSL_CTX_ctrl(ctx, as<i32>(kSslCtrlChainCert), 0, ca) != 1) {
            api->X509_free(ca);
            api->BIO_free(bio);
            api->ERR_clear_error();
            return Error{ErrorCode::InvalidData, 0};
        }
        // `SSL_CTRL_CHAIN_CERT` (`SSL_CTX_add0_chain_cert`) takes ownership of `ca` on success.
    }
    api->ERR_clear_error();
    api->BIO_free(bio);
    return Error::ok();
}

[[nodiscard]] Error load_private_key_from_pem(const OpenSslApi* api, SSL_CTX* ctx, StringRef pem) noexcept {
    BIO* bio = api->BIO_new_mem_buf(pem.data(), as<i32>(pem.size()));
    if (!bio) return Error{ErrorCode::IoError, 0};
    EVP_PKEY* pkey = api->PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    api->BIO_free(bio);
    if (!pkey) {
        api->ERR_clear_error();
        return Error{ErrorCode::InvalidData, 0};
    }
    const i32 ok = api->SSL_CTX_use_PrivateKey(ctx, pkey);
    api->EVP_PKEY_free(pkey);
    if (ok != 1) {
        api->ERR_clear_error();
        return Error{ErrorCode::InvalidData, 0};
    }
    return Error::ok();
}

[[nodiscard]] Error load_ca_pem_into_store(const OpenSslApi* api, SSL_CTX* ctx, StringRef pem) noexcept {
    X509_STORE* store = api->SSL_CTX_get_cert_store(ctx);
    if (!store) return Error{ErrorCode::IoError, 0};
    BIO* bio = api->BIO_new_mem_buf(pem.data(), as<i32>(pem.size()));
    if (!bio) return Error{ErrorCode::IoError, 0};

    u32 count = 0;
    for (;;) {
        X509* cert = api->PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        if (!cert) break;
        keel::discard(api->X509_STORE_add_cert(store, cert));
        api->X509_free(cert);
        ++count;
    }
    api->ERR_clear_error();
    api->BIO_free(bio);
    return (count > 0u) ? Error::ok() : Error{ErrorCode::InvalidData, 0};
}

[[nodiscard]] Error flush_wbio(const OpenSslApi* api, TlsStreamImpl* s) noexcept {
    u8 buf[16384]{};
    while (api->BIO_ctrl_pending(s->wbio) > 0) {
        const i32 n = api->BIO_read(s->wbio, buf, sizeof(buf));
        if (n <= 0) break;
        KEEL_TRY(s->tcp.write_all(ByteRef(buf, as<usize>(n))));
    }
    return Error::ok();
}

[[nodiscard]] Result<usize> feed_rbio(const OpenSslApi* api, TlsStreamImpl* s) noexcept {
    u8 buf[16384]{};
    auto r = s->tcp.read(MutByteRef(buf, sizeof(buf)));
    if (r.is_err()) return r.error();
    if (r.value() == 0u) return usize{0};
    const i32 w = api->BIO_write(s->rbio, buf, as<i32>(r.value()));
    if (w <= 0) return Error{ErrorCode::IoError, 0};
    return r.value();
}

[[nodiscard]] Error drive_handshake(const OpenSslApi* api, TlsStreamImpl* s, bool verify_peer) noexcept {
    for (;;) {
        api->ERR_clear_error();
        const i32 rc = api->SSL_do_handshake(s->ssl);
        KEEL_TRY(flush_wbio(api, s));

        if (rc == 1) {
            s->session_reused = (api->SSL_session_reused(s->ssl) == 1);
            const unsigned char* alpn_ptr = nullptr; // keel-lint: ignore
            unsigned int alpn_len = 0;               // keel-lint: ignore
            api->SSL_get0_alpn_selected(s->ssl, &alpn_ptr, &alpn_len);
            if (alpn_ptr && alpn_len > 0) {
                s->alpn_selected.assign(StringRef(reinterpret_cast<const char*>(alpn_ptr), as<usize>(alpn_len)));
            }
            if (s->latest_session_der.empty()) {
                SSL_SESSION* sess = api->SSL_get1_session(s->ssl);
                if (sess) {
                    s->latest_session_der = serialize_session(api, sess, s->alloc);
                    api->SSL_SESSION_free(sess);
                }
            }
            s->open = true;
            return Error::ok();
        }

        const i32 err = api->SSL_get_error(s->ssl, rc);
        if (err == kSslErrorWantWrite) {
            continue;
        }
        if (err == kSslErrorWantRead) {
            auto n_res = feed_rbio(api, s);
            if (n_res.is_err()) return n_res.error();
            if (n_res.value() == 0u) {
                if (verify_peer && api->SSL_get_verify_result(s->ssl) != 0) {
                    return Error{ErrorCode::VerificationFailed, 0};
                }
                return Error{ErrorCode::EndOfFile, 0};
            }
            continue;
        }

        const long vres = api->SSL_get_verify_result(s->ssl); // keel-lint: ignore
        api->ERR_clear_error();
        if (verify_peer && vres != 0) {
            return Error{ErrorCode::VerificationFailed, as<i32>(vres)};
        }
        return Error{ErrorCode::PermissionDenied, err};
    }
}

Result<SelfSignedCert> ossl_generate_self_signed(StringRef common_name, Allocator* alloc) {
    const OpenSslApi* api = get_ossl();
    if (!api || !api->EVP_PKEY_CTX_set_rsa_keygen_bits) {
        return Error{ErrorCode::NotSupported, 0};
    }

    EVP_PKEY_CTX* pctx = api->EVP_PKEY_CTX_new_id(kEvpPkeyRsa, nullptr);
    if (!pctx) return Error{ErrorCode::IoError, 0};

    EVP_PKEY* pkey = nullptr;
    if (api->EVP_PKEY_keygen_init(pctx) <= 0 ||
        api->EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) <= 0 ||
        api->EVP_PKEY_keygen(pctx, &pkey) <= 0 || !pkey) {
        api->EVP_PKEY_CTX_free(pctx);
        api->ERR_clear_error();
        return Error{ErrorCode::IoError, 0};
    }
    api->EVP_PKEY_CTX_free(pctx);

    X509* x509 = api->X509_new();
    if (!x509) {
        api->EVP_PKEY_free(pkey);
        return Error{ErrorCode::IoError, 0};
    }

    keel::discard(api->X509_set_version(x509, 2)); // X.509v3
    u64 rand_serial = 1;
    keel::discard(os_random_bytes(MutByteRef(reinterpret_cast<u8*>(&rand_serial), sizeof(rand_serial))));
    const long serial_val = as<i32>((rand_serial & 0x7FFFFFFEu) + 1u); // keel-lint: ignore
    keel::discard(api->ASN1_INTEGER_set(api->X509_get_serialNumber(x509), serial_val));
    keel::discard(api->X509_gmtime_adj(api->X509_getm_notBefore(x509), -3600));
    keel::discard(api->X509_gmtime_adj(api->X509_getm_notAfter(x509), 31536000L)); // 365 days
    keel::discard(api->X509_set_pubkey(x509, pkey));

    ArenaTemp scratch = get_scratch(alloc);
    SmallString<128> cn_cstr(scratch.allocator());
    cn_cstr.assign(common_name);

    X509_NAME* name = api->X509_get_subject_name(x509);
    keel::discard(api->X509_NAME_add_entry_by_txt(
        name,
        "CN",
        kMbstringAsc,
        reinterpret_cast<const u8*>(cn_cstr.c_str()),
        as<i32>(cn_cstr.size()),
        -1,
        0
    ));
    keel::discard(api->X509_set_issuer_name(x509, name));

    X509V3_CTX_Raw v3ctx{};
    api->X509V3_set_ctx(&v3ctx, x509, x509, nullptr, nullptr, 0);

    if (X509_EXTENSION* bc = api->X509V3_EXT_conf_nid(nullptr, &v3ctx, kNidBasicConstraints, "CA:TRUE")) {
        keel::discard(api->X509_add_ext(x509, bc, -1));
        api->X509_EXTENSION_free(bc);
    }

    SmallString<256> san(scratch.allocator());
    if (IpAddr::parse(common_name).is_ok()) {
        format_into(san, "DNS:localhost,IP:{},IP:127.0.0.1,IP:::1", common_name);
    } else if (common_name == "localhost") {
        san.assign("DNS:localhost,IP:127.0.0.1,IP:::1");
    } else {
        format_into(san, "DNS:{},DNS:localhost,IP:127.0.0.1,IP:::1", common_name);
    }

    if (X509_EXTENSION* ext_san = api->X509V3_EXT_conf_nid(nullptr, &v3ctx, kNidSubjectAltName, san.c_str())) {
        keel::discard(api->X509_add_ext(x509, ext_san, -1));
        api->X509_EXTENSION_free(ext_san);
    }

    if (api->X509_sign(x509, pkey, api->EVP_sha256()) <= 0) {
        api->X509_free(x509);
        api->EVP_PKEY_free(pkey);
        api->ERR_clear_error();
        return Error{ErrorCode::IoError, 0};
    }

    SelfSignedCert out(alloc);

    BIO* cert_bio = api->BIO_new(api->BIO_s_mem());
    BIO* key_bio = api->BIO_new(api->BIO_s_mem());
    if (!cert_bio || !key_bio || api->PEM_write_bio_X509(cert_bio, x509) != 1 ||
        api->PEM_write_bio_PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        if (cert_bio) api->BIO_free(cert_bio);
        if (key_bio) api->BIO_free(key_bio);
        api->X509_free(x509);
        api->EVP_PKEY_free(pkey);
        api->ERR_clear_error();
        return Error{ErrorCode::IoError, 0};
    }

    const usize cert_len = api->BIO_ctrl_pending(cert_bio);
    out.cert_pem.resize(cert_len);
    keel::discard(api->BIO_read(cert_bio, out.cert_pem.data(), as<i32>(cert_len)));

    const usize key_len = api->BIO_ctrl_pending(key_bio);
    out.private_key_pem.resize(key_len);
    keel::discard(api->BIO_read(key_bio, out.private_key_pem.data(), as<i32>(key_len)));

    if (api->PKCS12_create && api->i2d_PKCS12 && api->PKCS12_free) {
        PKCS12* p12 = api->PKCS12_create("", "keel", pkey, x509, nullptr, 0, 0, 0, 0, 0);
        if (p12) {
            const i32 p12_len = api->i2d_PKCS12(p12, nullptr);
            if (p12_len > 0) {
                out.pkcs12_der.resize(as<usize>(p12_len));
                u8* p = out.pkcs12_der.data();
                keel::discard(api->i2d_PKCS12(p12, &p));
            }
            api->PKCS12_free(p12);
        }
    }

    api->BIO_free(cert_bio);
    api->BIO_free(key_bio);
    api->X509_free(x509);
    api->EVP_PKEY_free(pkey);
    api->ERR_clear_error();
    return out;
}

void ossl_destroy_client_ctx(TlsClientCtxImpl* impl, Allocator* alloc) noexcept {
    if (!impl) return;
    if (impl->ctx) {
        if (const OpenSslApi* api = get_ossl()) {
            api->SSL_CTX_free(impl->ctx);
        }
    }
    impl->~TlsClientCtxImpl();
    alloc->free_bytes(impl, sizeof(TlsClientCtxImpl), alignof(TlsClientCtxImpl));
}

Result<TlsClientCtxImpl*> ossl_create_client_ctx(const TlsClientConfig& cfg, Allocator* alloc) {
    const OpenSslApi* api = get_ossl();
    if (!api) return Error{ErrorCode::NotSupported, 0};

    SSL_CTX* ctx = api->SSL_CTX_new(api->TLS_client_method());
    if (!ctx) return Error{ErrorCode::IoError, 0};

    keel::discard(api->SSL_CTX_set_options(ctx, kSslOpNoCompression));
    const long min_ver = (cfg.min_version == TlsVersion::Tls1_3) ? kTls1_3Version : kTls1_2Version; // keel-lint: ignore
    keel::discard(api->SSL_CTX_ctrl(ctx, as<i32>(kSslCtrlSetMinProtoVersion), min_ver, nullptr));
    keel::discard(api->SSL_CTX_ctrl(ctx, as<i32>(kSslCtrlSetSessCacheMode), kSessCacheClient, nullptr));
    api->SSL_CTX_sess_set_new_cb(ctx, on_new_client_session);

    if (cfg.verify_mode == TlsVerifyMode::Peer) {
        api->SSL_CTX_set_verify(ctx, kSslVerifyPeer, nullptr);
        if (!cfg.ca_cert_pem.empty()) {
            const Error err = load_ca_pem_into_store(api, ctx, cfg.ca_cert_pem);
            if (err.is_err()) {
                api->SSL_CTX_free(ctx);
                return err;
            }
        } else if (!cfg.ca_cert_file.empty()) {
            auto text_res = fs_read_text(cfg.ca_cert_file);
            if (text_res.is_err()) {
                api->SSL_CTX_free(ctx);
                return text_res.error();
            }
            const Error err = load_ca_pem_into_store(api, ctx, text_res.value().as_ref());
            if (err.is_err()) {
                api->SSL_CTX_free(ctx);
                return err;
            }
        } else {
            keel::discard(api->SSL_CTX_set_default_verify_paths(ctx));
        }
    } else {
        api->SSL_CTX_set_verify(ctx, kSslVerifyNone, nullptr);
    }

    if (!cfg.client_cert_pem.empty()) {
        const Error err = load_cert_chain_from_pem(api, ctx, cfg.client_cert_pem);
        if (err.is_err()) {
            api->SSL_CTX_free(ctx);
            return err;
        }
    }
    if (!cfg.client_key_pem.empty()) {
        const Error err = load_private_key_from_pem(api, ctx, cfg.client_key_pem);
        if (err.is_err()) {
            api->SSL_CTX_free(ctx);
            return err;
        }
    }

    void* mem = alloc->alloc_bytes(sizeof(TlsClientCtxImpl), alignof(TlsClientCtxImpl));
    auto* impl = ::new (mem) TlsClientCtxImpl(alloc);
    impl->ctx = ctx;
    impl->verify_mode = cfg.verify_mode;
    impl->alpn_wire = encode_alpn_wire(cfg.alpn_protocols, alloc);
    return impl;
}

void ossl_destroy_server_ctx(TlsServerCtxImpl* impl, Allocator* alloc) noexcept {
    if (!impl) return;
    if (impl->ctx) {
        if (const OpenSslApi* api = get_ossl()) {
            api->SSL_CTX_free(impl->ctx);
        }
    }
    impl->~TlsServerCtxImpl();
    alloc->free_bytes(impl, sizeof(TlsServerCtxImpl), alignof(TlsServerCtxImpl));
}

Result<TlsServerCtxImpl*> ossl_create_server_ctx(const TlsServerConfig& cfg, Allocator* alloc) {
    const OpenSslApi* api = get_ossl();
    if (!api) return Error{ErrorCode::NotSupported, 0};

    SSL_CTX* ctx = api->SSL_CTX_new(api->TLS_server_method());
    if (!ctx) return Error{ErrorCode::IoError, 0};

    keel::discard(api->SSL_CTX_set_options(ctx, kSslOpNoCompression));
    const long min_ver = (cfg.min_version == TlsVersion::Tls1_3) ? kTls1_3Version : kTls1_2Version; // keel-lint: ignore
    keel::discard(api->SSL_CTX_ctrl(ctx, as<i32>(kSslCtrlSetMinProtoVersion), min_ver, nullptr));
    keel::discard(api->SSL_CTX_ctrl(ctx, as<i32>(kSslCtrlSetSessCacheMode), kSessCacheServer, nullptr));

    u8 sess_ctx_id[16]{};
    keel::discard(os_random_bytes(MutByteRef(sess_ctx_id, sizeof(sess_ctx_id))));
    keel::discard(api->SSL_CTX_set_session_id_context(ctx, sess_ctx_id, sizeof(sess_ctx_id)));

    bool loaded_creds = false;
    if (!cfg.cert_chain_pem.empty() && !cfg.private_key_pem.empty()) {
        Error err = load_cert_chain_from_pem(api, ctx, cfg.cert_chain_pem);
        if (err.is_ok()) err = load_private_key_from_pem(api, ctx, cfg.private_key_pem);
        if (err.is_err()) {
            api->SSL_CTX_free(ctx);
            return err;
        }
        loaded_creds = true;
    } else if (!cfg.cert_chain_file.empty() && !cfg.private_key_file.empty()) {
        ArenaTemp scratch = get_scratch();
        SmallString<256> cfile(scratch.allocator());
        SmallString<256> kfile(scratch.allocator());
        cfile.assign(cfg.cert_chain_file);
        kfile.assign(cfg.private_key_file);
        if (api->SSL_CTX_use_certificate_chain_file(ctx, cfile.c_str()) != 1 ||
            api->SSL_CTX_use_PrivateKey_file(ctx, kfile.c_str(), 1) != 1) {
            api->ERR_clear_error();
            api->SSL_CTX_free(ctx);
            return Error{ErrorCode::InvalidData, 0};
        }
        loaded_creds = true;
    } else if (!cfg.pkcs12_der.empty() && api->d2i_PKCS12 && api->PKCS12_parse && api->PKCS12_free) {
        const u8* p = cfg.pkcs12_der.data();
        PKCS12* p12 = api->d2i_PKCS12(nullptr, &p, as<i32>(cfg.pkcs12_der.size()));
        if (!p12) {
            api->ERR_clear_error();
            api->SSL_CTX_free(ctx);
            return Error{ErrorCode::InvalidData, 0};
        }
        ArenaTemp scratch = get_scratch();
        SmallString<128> pwd(scratch.allocator());
        pwd.assign(cfg.pkcs12_password);
        EVP_PKEY* pkey = nullptr;
        X509* cert = nullptr;
        const i32 pok = api->PKCS12_parse(p12, pwd.c_str(), &pkey, &cert, nullptr);
        api->PKCS12_free(p12);
        if (pok != 1 || !pkey || !cert || api->SSL_CTX_use_certificate(ctx, cert) != 1 ||
            api->SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
            if (cert) api->X509_free(cert);
            if (pkey) api->EVP_PKEY_free(pkey);
            api->ERR_clear_error();
            api->SSL_CTX_free(ctx);
            return Error{ErrorCode::InvalidData, 0};
        }
        api->X509_free(cert);
        api->EVP_PKEY_free(pkey);
        loaded_creds = true;
    }

    if (!loaded_creds) {
        api->SSL_CTX_free(ctx);
        return Error{ErrorCode::InvalidArgument, 0};
    }

    void* mem = alloc->alloc_bytes(sizeof(TlsServerCtxImpl), alignof(TlsServerCtxImpl));
    auto* impl = ::new (mem) TlsServerCtxImpl(alloc);
    impl->ctx = ctx;
    impl->alpn_wire = encode_alpn_wire(cfg.alpn_protocols, alloc);
    if (!impl->alpn_wire.empty()) {
        api->SSL_CTX_set_alpn_select_cb(ctx, on_alpn_select, impl);
    }
    return impl;
}

void ossl_destroy_stream(TlsStreamImpl* s, Allocator* alloc) noexcept {
    if (!s) return;
    if (s->ssl) {
        if (const OpenSslApi* api = get_ossl()) {
            api->SSL_free(s->ssl);
        }
        s->ssl = nullptr;
    }
    if (s->owned_client_ctx) {
        ossl_destroy_client_ctx(s->owned_client_ctx, alloc);
        s->owned_client_ctx = nullptr;
    }
    s->~TlsStreamImpl();
    alloc->free_bytes(s, sizeof(TlsStreamImpl), alignof(TlsStreamImpl));
}

Result<TlsStreamImpl*> ossl_upgrade_client(
    TcpStream&& tcp,
    const TlsClientCtxImpl* ctx,
    TlsClientCtxImpl* owned_ctx,
    StringRef server_name,
    const TlsSession* resume,
    Allocator* alloc
) {
    const OpenSslApi* api = get_ossl();
    if (!api || !ctx || !ctx->ctx) return Error{ErrorCode::InvalidArgument, 0};

    SSL* ssl = api->SSL_new(ctx->ctx);
    if (!ssl) return Error{ErrorCode::IoError, 0};

    BIO* rbio = api->BIO_new(api->BIO_s_mem());
    BIO* wbio = api->BIO_new(api->BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) api->BIO_free(rbio);
        if (wbio) api->BIO_free(wbio);
        api->SSL_free(ssl);
        return Error{ErrorCode::IoError, 0};
    }
    api->SSL_set_bio(ssl, rbio, wbio);
    api->SSL_set_connect_state(ssl);

    StringRef clean_host = server_name;
    if (clean_host.size() >= 2 && clean_host.front() == '[' && clean_host.back() == ']') {
        clean_host = clean_host.substr(1, clean_host.size() - 2);
    }

    if (!clean_host.empty()) {
        ArenaTemp scratch = get_scratch();
        SmallString<256> host_cstr(scratch.allocator());
        host_cstr.assign(clean_host);
        const bool is_ip = IpAddr::parse(clean_host).is_ok();
        if (!is_ip) {
            // RFC 6066: SNI carries DNS hostnames only, never literal IPv4/IPv6 addresses.
            keel::discard(api->SSL_ctrl(ssl, as<i32>(kSslCtrlSetTlsextHostname), 0, host_cstr.data()));
        }
        if (ctx->verify_mode == TlsVerifyMode::Peer) {
            if (is_ip) {
                keel::discard(api->X509_VERIFY_PARAM_set1_ip_asc(api->SSL_get0_param(ssl), host_cstr.c_str()));
            } else {
                keel::discard(api->SSL_set1_host(ssl, host_cstr.c_str()));
            }
        }
    }

    if (!ctx->alpn_wire.empty()) {
        keel::discard(api->SSL_set_alpn_protos(ssl, ctx->alpn_wire.data(), as<u32>(ctx->alpn_wire.size())));
    }

    if (resume && !resume->empty()) {
        const u8* p = resume->bytes().data();
        SSL_SESSION* sess = api->d2i_SSL_SESSION(nullptr, &p, as<i32>(resume->bytes().size()));
        if (sess) {
            keel::discard(api->SSL_set_session(ssl, sess));
            api->SSL_SESSION_free(sess);
        }
        api->ERR_clear_error();
    }

    void* mem = alloc->alloc_bytes(sizeof(TlsStreamImpl), alignof(TlsStreamImpl));
    auto* stream = ::new (mem) TlsStreamImpl(move(tcp), alloc);
    stream->ssl = ssl;
    stream->rbio = rbio;
    stream->wbio = wbio;
    stream->owned_client_ctx = owned_ctx;
    keel::discard(api->SSL_set_ex_data(ssl, 0, stream));

    const Error hs_err = drive_handshake(api, stream, ctx->verify_mode == TlsVerifyMode::Peer);
    if (hs_err.is_err()) {
        stream->owned_client_ctx = nullptr; // Caller frees `owned_ctx` on error!
        ossl_destroy_stream(stream, alloc);
        return hs_err;
    }
    return stream;
}

Result<TlsStreamImpl*> ossl_upgrade_server(
    TcpStream&& tcp,
    const TlsServerCtxImpl* ctx,
    Allocator* alloc
) {
    const OpenSslApi* api = get_ossl();
    if (!api || !ctx || !ctx->ctx) return Error{ErrorCode::InvalidArgument, 0};

    SSL* ssl = api->SSL_new(ctx->ctx);
    if (!ssl) return Error{ErrorCode::IoError, 0};

    BIO* rbio = api->BIO_new(api->BIO_s_mem());
    BIO* wbio = api->BIO_new(api->BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) api->BIO_free(rbio);
        if (wbio) api->BIO_free(wbio);
        api->SSL_free(ssl);
        return Error{ErrorCode::IoError, 0};
    }
    api->SSL_set_bio(ssl, rbio, wbio);
    api->SSL_set_accept_state(ssl);

    void* mem = alloc->alloc_bytes(sizeof(TlsStreamImpl), alignof(TlsStreamImpl));
    auto* stream = ::new (mem) TlsStreamImpl(move(tcp), alloc);
    stream->ssl = ssl;
    stream->rbio = rbio;
    stream->wbio = wbio;

    const Error hs_err = drive_handshake(api, stream, false);
    if (hs_err.is_err()) {
        ossl_destroy_stream(stream, alloc);
        return hs_err;
    }
    return stream;
}

bool ossl_stream_is_open(const TlsStreamImpl* s) noexcept {
    return s && s->open && s->tcp.is_open();
}

Result<usize> ossl_stream_read(TlsStreamImpl* s, MutByteRef buf) noexcept {
    if (!ossl_stream_is_open(s)) return Error{ErrorCode::InvalidArgument, 0};
    if (buf.empty()) return usize{0};
    const OpenSslApi* api = get_ossl();

    for (;;) {
        api->ERR_clear_error();
        const usize chunk = keel::min<usize>(buf.size(), 0x7FFFFFFFu);
        const i32 n = api->SSL_read(s->ssl, buf.data(), as<i32>(chunk));
        KEEL_TRY(flush_wbio(api, s));

        if (n > 0) {
            return as<usize>(n);
        }

        const i32 err = api->SSL_get_error(s->ssl, n);
        if (err == kSslErrorZeroReturn) {
            s->got_close_notify = true;
            return usize{0};
        }
        if (err == kSslErrorWantWrite) {
            continue;
        }
        if (err == kSslErrorWantRead) {
            auto r = feed_rbio(api, s);
            if (r.is_err()) return r.error();
            if (r.value() == 0u) {
                if (s->require_close_notify && !s->got_close_notify) {
                    return Error{ErrorCode::EndOfFile, 0};
                }
                return usize{0};
            }
            continue;
        }

        api->ERR_clear_error();
        return Error{ErrorCode::IoError, err};
    }
}

Result<usize> ossl_stream_write(TlsStreamImpl* s, ByteRef data) noexcept {
    if (!ossl_stream_is_open(s)) return Error{ErrorCode::InvalidArgument, 0};
    if (data.empty()) return usize{0};
    const OpenSslApi* api = get_ossl();

    for (;;) {
        api->ERR_clear_error();
        const usize chunk = keel::min<usize>(data.size(), 0x7FFFFFFFu);
        const i32 n = api->SSL_write(s->ssl, data.data(), as<i32>(chunk));
        KEEL_TRY(flush_wbio(api, s));

        if (n > 0) {
            return as<usize>(n);
        }

        const i32 err = api->SSL_get_error(s->ssl, n);
        if (err == kSslErrorWantWrite) {
            continue;
        }
        if (err == kSslErrorWantRead) {
            auto r = feed_rbio(api, s);
            if (r.is_err()) return r.error();
            if (r.value() == 0u) return Error{ErrorCode::EndOfFile, 0};
            continue;
        }

        api->ERR_clear_error();
        return Error{ErrorCode::IoError, err};
    }
}

Error ossl_stream_close_notify(TlsStreamImpl* s) noexcept {
    if (!s || !s->ssl || !s->open || s->sent_close_notify || !s->tcp.is_open()) {
        return Error::ok();
    }
    const OpenSslApi* api = get_ossl();
    api->ERR_clear_error();
    keel::discard(api->SSL_shutdown(s->ssl));
    s->sent_close_notify = true;
    return flush_wbio(api, s);
}

TcpStream ossl_stream_downgrade(TlsStreamImpl* s) noexcept {
    if (!s) return TcpStream{};
    keel::discard(ossl_stream_close_notify(s));
    s->open = false;
    return move(s->tcp);
}

Error ossl_stream_close(TlsStreamImpl* s) noexcept {
    if (!s) return Error::ok();
    keel::discard(ossl_stream_close_notify(s));
    s->open = false;
    return s->tcp.close();
}

bool ossl_stream_session_reused(const TlsStreamImpl* s) noexcept {
    return s ? s->session_reused : false;
}

bool ossl_stream_received_close_notify(const TlsStreamImpl* s) noexcept {
    return s ? s->got_close_notify : false;
}

void ossl_stream_set_require_close_notify(TlsStreamImpl* s, bool required) noexcept {
    if (s) s->require_close_notify = required;
}

Optional<TlsSession> ossl_stream_export_session(const TlsStreamImpl* s, Allocator* alloc) {
    if (!s || !s->ssl) return kNullOpt;
    if (!s->latest_session_der.empty()) {
        return TlsSession::from_bytes(s->latest_session_der.as_ref(), alloc);
    }
    const OpenSslApi* api = get_ossl();
    SSL_SESSION* sess = api->SSL_get1_session(s->ssl);
    if (!sess) return kNullOpt;
    Array<u8> der = serialize_session(api, sess, alloc);
    api->SSL_SESSION_free(sess);
    if (der.empty()) return kNullOpt;
    return TlsSession(move(der));
}

StringRef ossl_stream_alpn(const TlsStreamImpl* s) noexcept {
    return s ? s->alpn_selected.as_ref() : StringRef{};
}

TcpStream& ossl_stream_tcp(TlsStreamImpl* s) noexcept { return s->tcp; }
const TcpStream& ossl_stream_tcp_const(const TlsStreamImpl* s) noexcept { return s->tcp; }

static constexpr TlsBackendVtable kOpenSslVtable{
    TlsBackendKind::OpenSsl,
    ossl_generate_self_signed,
    ossl_create_client_ctx,
    ossl_destroy_client_ctx,
    ossl_create_server_ctx,
    ossl_destroy_server_ctx,
    ossl_upgrade_client,
    ossl_upgrade_server,
    ossl_destroy_stream,
    ossl_stream_is_open,
    ossl_stream_read,
    ossl_stream_write,
    ossl_stream_close_notify,
    ossl_stream_downgrade,
    ossl_stream_close,
    ossl_stream_session_reused,
    ossl_stream_received_close_notify,
    ossl_stream_set_require_close_notify,
    ossl_stream_export_session,
    ossl_stream_alpn,
    ossl_stream_tcp,
    ossl_stream_tcp_const,
};

} // namespace

const TlsBackendVtable* openssl_tls_backend() noexcept {
    return (get_ossl() != nullptr) ? &kOpenSslVtable : nullptr;
}

#endif

} // namespace keel::net::detail
