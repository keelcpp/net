#include "net_internal.h"

#if !defined(_WIN32)

namespace keel::net::detail {
const TlsBackendVtable* schannel_tls_backend() noexcept { return nullptr; }
} // namespace keel::net::detail

#else

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS 1
#endif

#include <windows.h>
#include <subauth.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <ncrypt.h>

#include "keel/arena.h"
#include "keel/fs.h"
#include "keel/os_random.h"
#include "keel/utf8.h"

namespace keel::net::detail {

namespace {

struct SchannelClientCtx {
    CredHandle cred{};
    HCERTSTORE custom_ca_store = nullptr;
    PCCERT_CONTEXT client_cert = nullptr;
    TlsVerifyMode verify_mode = TlsVerifyMode::Peer;
    DWORD enabled_protocols = 0;
    Array<u8> alpn_buf;
    bool has_cred = false;

    explicit SchannelClientCtx(Allocator* alloc) noexcept : alpn_buf(alloc) {}
};

struct SchannelServerCtx {
    CredHandle cred{};
    HCERTSTORE cert_store = nullptr;
    PCCERT_CONTEXT server_cert = nullptr;
    Array<u8> alpn_buf;
    bool has_cred = false;

    explicit SchannelServerCtx(Allocator* alloc) noexcept : alpn_buf(alloc) {}
};

struct SchannelStream {
    TcpStream tcp;
    CredHandle cred{}; // non-owning copy of ctx->cred
    CtxtHandle ctxt{};
    SecPkgContext_StreamSizes sizes{};
    SchannelClientCtx* owned_client_ctx = nullptr;
    Allocator* alloc = nullptr;
    Array<u8> enc_buf;
    usize enc_len = 0;
    Array<u8> dec_buf;
    usize dec_pos = 0;
    usize dec_len = 0;
    SmallString<64> alpn_selected;
    bool has_ctxt = false;
    bool open = false;
    bool is_server = false;
    bool sent_close_notify = false;
    bool got_close_notify = false;
    bool require_close_notify = false;
    bool peer_eof = false;

    SchannelStream(TcpStream&& s, Allocator* a) noexcept
        : tcp(move(s)), alloc(a), enc_buf(a), dec_buf(a), alpn_selected(a) {}
};

static void query_schannel_alpn(SchannelStream* s) noexcept {
#if defined(SECPKG_ATTR_APPLICATION_PROTOCOL)
    SecPkgContext_ApplicationProtocol ap{};
    mem_zero(&ap, sizeof(ap));
    if (::QueryContextAttributesW(&s->ctxt, SECPKG_ATTR_APPLICATION_PROTOCOL, &ap) == SEC_E_OK &&
        ap.ProtoNegoStatus == SecApplicationProtocolNegotiationStatus_Success &&
        ap.ProtocolIdSize > 0u) {
        s->alpn_selected.assign(StringRef(reinterpret_cast<const char*>(ap.ProtocolId), as<usize>(ap.ProtocolIdSize)));
    }
#else
    keel::discard(s);
#endif
}

[[nodiscard]] Error verify_schannel_custom_ca(
    SchannelStream* s,
    const SchannelClientCtx* ctx,
    wchar_t* whost
) noexcept {
    PCCERT_CONTEXT remote_cert = nullptr;
    const SECURITY_STATUS qst = ::QueryContextAttributesW(&s->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote_cert);
    if (qst != SEC_E_OK || !remote_cert) {
        return Error{ErrorCode::VerificationFailed, as<i32>(qst)};
    }

    CERT_CHAIN_ENGINE_CONFIG eng_cfg{};
    mem_zero(&eng_cfg, sizeof(eng_cfg));
    eng_cfg.cbSize = sizeof(eng_cfg);
    eng_cfg.hExclusiveRoot = ctx->custom_ca_store;

    HCERTCHAINENGINE engine = nullptr;
    if (!::CertCreateCertificateChainEngine(&eng_cfg, &engine) || !engine) {
        ::CertFreeCertificateContext(remote_cert);
        return Error{ErrorCode::VerificationFailed, as<i32>(::GetLastError())};
    }

    CERT_CHAIN_PARA chain_para{};
    mem_zero(&chain_para, sizeof(chain_para));
    chain_para.cbSize = sizeof(chain_para);

    PCCERT_CHAIN_CONTEXT chain_ctx = nullptr;
    const BOOL got_chain = ::CertGetCertificateChain(
        engine,
        remote_cert,
        nullptr,
        remote_cert->hCertStore,
        &chain_para,
        0,
        nullptr,
        &chain_ctx
    );
    if (!got_chain || !chain_ctx) {
        const i32 err = as<i32>(::GetLastError());
        ::CertFreeCertificateChainEngine(engine);
        ::CertFreeCertificateContext(remote_cert);
        return Error{ErrorCode::VerificationFailed, err};
    }

    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_extra{};
    mem_zero(&ssl_extra, sizeof(ssl_extra));
    ssl_extra.cbSize = sizeof(ssl_extra);
    ssl_extra.dwAuthType = AUTHTYPE_SERVER;
    ssl_extra.fdwChecks = 0;
    ssl_extra.pwszServerName = whost;

    CERT_CHAIN_POLICY_PARA policy_para{};
    mem_zero(&policy_para, sizeof(policy_para));
    policy_para.cbSize = sizeof(policy_para);
    policy_para.pvExtraPolicyPara = &ssl_extra;

    CERT_CHAIN_POLICY_STATUS policy_status{};
    mem_zero(&policy_status, sizeof(policy_status));
    policy_status.cbSize = sizeof(policy_status);

    const BOOL pol_ok = ::CertVerifyCertificateChainPolicy(
        CERT_CHAIN_POLICY_SSL,
        chain_ctx,
        &policy_para,
        &policy_status
    );

    ::CertFreeCertificateChain(chain_ctx);
    ::CertFreeCertificateChainEngine(engine);
    ::CertFreeCertificateContext(remote_cert);

    if (!pol_ok || policy_status.dwError != 0u) {
        return Error{ErrorCode::VerificationFailed, as<i32>(policy_status.dwError)};
    }
    return Error::ok();
}

[[nodiscard]] SmallArray<wchar_t, 128> utf8_to_wide(StringRef s, Allocator* alloc) {
    SmallArray<wchar_t, 128> out(alloc);
    if (s.empty()) {
        out.push_back(L'\0');
        return out;
    }
    const i32 needed = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), as<i32>(s.size()), nullptr, 0);
    if (needed <= 0) {
        out.push_back(L'\0');
        return out;
    }
    out.resize(as<usize>(needed) + 1u);
    keel::discard(::MultiByteToWideChar(CP_UTF8, 0, s.data(), as<i32>(s.size()), out.data(), needed));
    out[as<usize>(needed)] = L'\0';
    return out;
}

[[nodiscard]] Array<u8> build_sspi_alpn_buffer(ArrayRef<StringRef> protos, Allocator* alloc) {
    Array<u8> wire(alloc);
    if (protos.empty()) return wire;
    usize wire_list_len = 0;
    for (usize i = 0; i < protos.size(); ++i) {
        if (!protos[i].empty() && protos[i].size() <= 255) {
            wire_list_len += 1 + protos[i].size();
        }
    }
    if (wire_list_len == 0) return wire;

    const u32 ext_data_len = as<u32>(4 + 2 + wire_list_len);
    const u32 total_len = 4 + ext_data_len;
    wire.resize(total_len);
    const u32 proto_id = 2u; // SecApplicationProtocolNegotiationExt_ALPN
    const u16 list_u16 = as<u16>(wire_list_len);

    mem_copy(wire.data(), &ext_data_len, 4);
    mem_copy(wire.data() + 4, &proto_id, 4);
    mem_copy(wire.data() + 8, &list_u16, 2);
    usize off = 10;
    for (usize i = 0; i < protos.size(); ++i) {
        const StringRef p = protos[i];
        if (p.empty() || p.size() > 255) continue;
        wire[off++] = as<u8>(p.size());
        mem_copy(wire.data() + off, p.data(), p.size());
        off += p.size();
    }
    return wire;
}

Result<SelfSignedCert> sch_generate_self_signed(StringRef common_name, Allocator* alloc) {
    ArenaTemp scratch = get_scratch();
    const StringRef cn = common_name.empty() ? StringRef("localhost") : common_name;
    String x500(scratch.allocator());
    x500.append("CN=");
    x500.append(cn);
    auto wx500 = utf8_to_wide(x500.as_ref(), scratch.allocator());

    BYTE name_blob_buf[512]{};
    DWORD name_blob_len = sizeof(name_blob_buf);
    if (!::CertStrToNameW(X509_ASN_ENCODING, wx500.data(), CERT_X500_NAME_STR, nullptr, name_blob_buf, &name_blob_len, nullptr)) {
        return Error{ErrorCode::IoError, as<i32>(::GetLastError())};
    }
    CERT_NAME_BLOB subject_blob{name_blob_len, name_blob_buf};

    // Create a unique ephemeral 2048-bit exportable RSA key container.
    u64 rnd_id = 0u;
    if (const auto rr = os_random_u64(); rr.is_ok()) {
        rnd_id = rr.value();
    }
    wchar_t container_name[48]{};
    static constexpr wchar_t kPrefix[] = L"keel_ephem_";
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    usize cpos = 0u;
    while (kPrefix[cpos] != L'\0') {
        container_name[cpos] = kPrefix[cpos];
        ++cpos;
    }
    for (usize i = 0u; i < 16u; ++i) {
        container_name[cpos++] = kHex[(rnd_id >> ((15u - i) * 4u)) & 0xFu];
    }
    container_name[cpos] = L'\0';

    HCRYPTPROV hprov = 0;
    if (!::CryptAcquireContextW(&hprov, container_name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        return Error{ErrorCode::IoError, as<i32>(::GetLastError())};
    }
    HCRYPTKEY hkey = 0;
    if (!::CryptGenKey(hprov, AT_KEYEXCHANGE, (2048u << 16u) | CRYPT_EXPORTABLE, &hkey)) {
        const i32 err = as<i32>(::GetLastError());
        ::CryptReleaseContext(hprov, 0);
        HCRYPTPROV del_prov = 0;
        keel::discard(::CryptAcquireContextW(&del_prov, container_name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT));
        return Error{ErrorCode::IoError, err};
    }

    // Build X.509v3 Subject Alternative Name extension (DNS:cn, DNS:localhost, IP:127.0.0.1, IP:::1).
    auto wcn = utf8_to_wide(cn, scratch.allocator());
    wchar_t wlocal[] = L"localhost";
    const u8 lo4[4] = {127u, 0u, 0u, 1u};
    const u8 lo6[16] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
    CERT_ALT_NAME_ENTRY san_entries[4]{};
    DWORD san_count = 0u;
    const auto cn_ip = IpAddr::parse(cn);
    if (cn_ip.is_err()) {
        san_entries[san_count].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        san_entries[san_count].pwszDNSName = wcn.data();
        ++san_count;
    } else {
        const IpAddr ip = cn_ip.value();
        san_entries[san_count].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
        if (ip.is_v4()) {
            san_entries[san_count].IPAddress = {4u, const_cast<BYTE*>(ip.as_v4().octets)};
        } else {
            san_entries[san_count].IPAddress = {16u, const_cast<BYTE*>(ip.as_v6().octets)};
        }
        ++san_count;
    }
    if (cn != "localhost") {
        san_entries[san_count].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        san_entries[san_count].pwszDNSName = wlocal;
        ++san_count;
    }
    san_entries[san_count].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
    san_entries[san_count].IPAddress = {4u, const_cast<BYTE*>(lo4)};
    ++san_count;
    san_entries[san_count].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
    san_entries[san_count].IPAddress = {16u, const_cast<BYTE*>(lo6)};
    ++san_count;

    CERT_ALT_NAME_INFO alt_info{san_count, san_entries};
    BYTE san_buf[512]{};
    DWORD san_len = sizeof(san_buf);
    CERT_EXTENSION san_ext{};
    CERT_EXTENSIONS exts{};
    char san_oid[] = szOID_SUBJECT_ALT_NAME2;
    if (::CryptEncodeObjectEx(X509_ASN_ENCODING, szOID_SUBJECT_ALT_NAME2, &alt_info, 0, nullptr, san_buf, &san_len)) {
        san_ext.pszObjId = san_oid;
        san_ext.fCritical = FALSE;
        san_ext.Value = {san_len, san_buf};
        exts.cExtension = 1u;
        exts.rgExtension = &san_ext;
    }

    CRYPT_KEY_PROV_INFO kp{};
    mem_zero(&kp, sizeof(kp));
    wchar_t prov_name[] = MS_ENH_RSA_AES_PROV_W;
    kp.pwszContainerName = container_name;
    kp.pwszProvName = prov_name;
    kp.dwProvType = PROV_RSA_AES;
    kp.dwFlags = 0;
    kp.dwKeySpec = AT_KEYEXCHANGE;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg{};
    mem_zero(&sig_alg, sizeof(sig_alg));
    char sha256_oid[] = szOID_RSA_SHA256RSA;
    sig_alg.pszObjId = sha256_oid;

    PCCERT_CONTEXT cert = ::CertCreateSelfSignCertificate(
        hprov, &subject_blob, 0, &kp, &sig_alg, nullptr, nullptr, exts.cExtension > 0u ? &exts : nullptr);
    if (!cert) {
        const i32 err = as<i32>(::GetLastError());
        ::CryptDestroyKey(hkey);
        ::CryptReleaseContext(hprov, 0);
        HCRYPTPROV del_prov = 0;
        keel::discard(::CryptAcquireContextW(&del_prov, container_name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT));
        return Error{ErrorCode::IoError, err};
    }

    HCERTSTORE mem_store = ::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    if (!mem_store) {
        ::CertFreeCertificateContext(cert);
        ::CryptDestroyKey(hkey);
        ::CryptReleaseContext(hprov, 0);
        HCRYPTPROV del_prov = 0;
        keel::discard(::CryptAcquireContextW(&del_prov, container_name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT));
        return Error{ErrorCode::IoError, 0};
    }
    keel::discard(::CertAddCertificateContextToStore(mem_store, cert, CERT_STORE_ADD_ALWAYS, nullptr));

    SelfSignedCert out(alloc);

    DWORD pem_len = 0;
    if (::CryptBinaryToStringA(cert->pbCertEncoded, cert->cbCertEncoded, CRYPT_STRING_BASE64HEADER, nullptr, &pem_len) && pem_len > 1) {
        out.cert_pem.resize(as<usize>(pem_len - 1));
        keel::discard(::CryptBinaryToStringA(cert->pbCertEncoded, cert->cbCertEncoded, CRYPT_STRING_BASE64HEADER, out.cert_pem.data(), &pem_len));
    }

    CRYPT_DATA_BLOB pfx_blob{0, nullptr};
    if (::PFXExportCertStoreEx(mem_store, &pfx_blob, L"", nullptr, EXPORT_PRIVATE_KEYS) && pfx_blob.cbData > 0) {
        out.pkcs12_der.resize(as<usize>(pfx_blob.cbData));
        pfx_blob.pbData = out.pkcs12_der.data();
        keel::discard(::PFXExportCertStoreEx(mem_store, &pfx_blob, L"", nullptr, EXPORT_PRIVATE_KEYS));
    }

    ::CertCloseStore(mem_store, 0);
    ::CertFreeCertificateContext(cert);
    ::CryptDestroyKey(hkey);
    ::CryptReleaseContext(hprov, 0);
    HCRYPTPROV del_prov = 0;
    keel::discard(::CryptAcquireContextW(&del_prov, container_name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT));
    return out;
}

void sch_destroy_client_ctx(TlsClientCtxImpl* raw, Allocator* alloc) noexcept {
    if (!raw) return;
    auto* c = reinterpret_cast<SchannelClientCtx*>(raw);
    if (c->has_cred) ::FreeCredentialsHandle(&c->cred);
    if (c->client_cert) ::CertFreeCertificateContext(c->client_cert);
    if (c->custom_ca_store) ::CertCloseStore(c->custom_ca_store, 0);
    c->~SchannelClientCtx();
    alloc->free_bytes(c, sizeof(SchannelClientCtx), alignof(SchannelClientCtx));
}

Result<TlsClientCtxImpl*> sch_create_client_ctx(const TlsClientConfig& cfg, Allocator* alloc) {
    void* mem = alloc->alloc_bytes(sizeof(SchannelClientCtx), alignof(SchannelClientCtx));
    auto* c = ::new (mem) SchannelClientCtx(alloc);
    c->verify_mode = cfg.verify_mode;
    c->alpn_buf = build_sspi_alpn_buffer(cfg.alpn_protocols, alloc);

    DWORD protos = SP_PROT_TLS1_2_CLIENT;
#if defined(SP_PROT_TLS1_3_CLIENT)
    protos |= SP_PROT_TLS1_3_CLIENT;
    if (cfg.min_version == TlsVersion::Tls1_3) {
        protos = SP_PROT_TLS1_3_CLIENT;
    }
#endif
    c->enabled_protocols = protos;

    ArenaTemp scratch = get_scratch();
    String ca_pem_owned(scratch.allocator());
    StringRef ca_pem = cfg.ca_cert_pem;
    if (ca_pem.empty() && !cfg.ca_cert_file.empty()) {
        auto r = fs_read_text(cfg.ca_cert_file, scratch.allocator());
        if (r.is_err()) {
            sch_destroy_client_ctx(reinterpret_cast<TlsClientCtxImpl*>(c), alloc);
            return r.error();
        }
        ca_pem_owned = keel::move(r.value());
        ca_pem = ca_pem_owned.as_ref();
    }

    if (!ca_pem.empty()) {
        DWORD der_len = 0;
        if (!::CryptStringToBinaryA(ca_pem.data(), as<DWORD>(ca_pem.size()), CRYPT_STRING_BASE64HEADER, nullptr, &der_len, nullptr, nullptr)) {
            sch_destroy_client_ctx(reinterpret_cast<TlsClientCtxImpl*>(c), alloc);
            return Error{ErrorCode::InvalidData, 0};
        }
        Array<u8> der(scratch.allocator());
        der.resize(as<usize>(der_len));
        keel::discard(::CryptStringToBinaryA(ca_pem.data(), as<DWORD>(ca_pem.size()), CRYPT_STRING_BASE64HEADER, der.data(), &der_len, nullptr, nullptr));
        c->custom_ca_store = ::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
        if (!c->custom_ca_store || !::CertAddEncodedCertificateToStore(c->custom_ca_store, X509_ASN_ENCODING, der.data(), der_len, CERT_STORE_ADD_ALWAYS, nullptr)) {
            sch_destroy_client_ctx(reinterpret_cast<TlsClientCtxImpl*>(c), alloc);
            return Error{ErrorCode::InvalidData, 0};
        }
    }

    const DWORD val_flag = (cfg.verify_mode == TlsVerifyMode::None || c->custom_ca_store != nullptr)
                               ? SCH_CRED_MANUAL_CRED_VALIDATION
                               : SCH_CRED_AUTO_CRED_VALIDATION;
    TimeStamp expiry{};
    wchar_t pkg_name[] = UNISP_NAME_W;
    SECURITY_STATUS st = SEC_E_INTERNAL_ERROR;

#if defined(SCH_CREDENTIALS_VERSION)
    TLS_PARAMETERS tls_param{};
    mem_zero(&tls_param, sizeof(tls_param));
    tls_param.grbitDisabledProtocols = SP_PROT_SSL2_CLIENT | SP_PROT_SSL3_CLIENT | SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT;
    if (cfg.min_version == TlsVersion::Tls1_3) {
        tls_param.grbitDisabledProtocols |= SP_PROT_TLS1_2_CLIENT;
    }
    SCH_CREDENTIALS sc5{};
    mem_zero(&sc5, sizeof(sc5));
    sc5.dwVersion = SCH_CREDENTIALS_VERSION;
    sc5.dwFlags = SCH_USE_STRONG_CRYPTO | val_flag;
    sc5.cTlsParameters = 1u;
    sc5.pTlsParameters = &tls_param;
    st = ::AcquireCredentialsHandleW(nullptr, pkg_name, SECPKG_CRED_OUTBOUND, nullptr, &sc5, nullptr, nullptr, &c->cred, &expiry);
    if (st == SEC_E_OK) {
        c->enabled_protocols = 0u;
        c->has_cred = true;
        return reinterpret_cast<TlsClientCtxImpl*>(c);
    }
#endif

    if (cfg.min_version != TlsVersion::Tls1_3) {
        SCHANNEL_CRED sc{};
        mem_zero(&sc, sizeof(sc));
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        sc.dwFlags = SCH_USE_STRONG_CRYPTO | val_flag;
        st = ::AcquireCredentialsHandleW(nullptr, pkg_name, SECPKG_CRED_OUTBOUND, nullptr, &sc, nullptr, nullptr, &c->cred, &expiry);
    }
    if (st != SEC_E_OK) {
        sch_destroy_client_ctx(reinterpret_cast<TlsClientCtxImpl*>(c), alloc);
        return Error{ErrorCode::IoError, as<i32>(st)};
    }
    c->has_cred = true;
    return reinterpret_cast<TlsClientCtxImpl*>(c);
}

void sch_destroy_server_ctx(TlsServerCtxImpl* raw, Allocator* alloc) noexcept {
    if (!raw) return;
    auto* s = reinterpret_cast<SchannelServerCtx*>(raw);
    if (s->has_cred) ::FreeCredentialsHandle(&s->cred);
    if (s->server_cert) ::CertFreeCertificateContext(s->server_cert);
    if (s->cert_store) ::CertCloseStore(s->cert_store, 0);
    s->~SchannelServerCtx();
    alloc->free_bytes(s, sizeof(SchannelServerCtx), alignof(SchannelServerCtx));
}

Result<TlsServerCtxImpl*> sch_create_server_ctx(const TlsServerConfig& cfg, Allocator* alloc) {
    if (cfg.pkcs12_der.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    void* mem = alloc->alloc_bytes(sizeof(SchannelServerCtx), alignof(SchannelServerCtx));
    auto* s = ::new (mem) SchannelServerCtx(alloc);
    s->alpn_buf = build_sspi_alpn_buffer(cfg.alpn_protocols, alloc);

    ArenaTemp scratch = get_scratch();
    auto wpwd = utf8_to_wide(cfg.pkcs12_password, scratch.allocator());
    CRYPT_DATA_BLOB pfx{as<DWORD>(cfg.pkcs12_der.size()), const_cast<BYTE*>(cfg.pkcs12_der.data())};
    s->cert_store = ::PFXImportCertStore(&pfx, wpwd.data(), 0);
    if (!s->cert_store) {
        sch_destroy_server_ctx(reinterpret_cast<TlsServerCtxImpl*>(s), alloc);
        return Error{ErrorCode::InvalidData, as<i32>(::GetLastError())};
    }

    s->server_cert = ::CertFindCertificateInStore(s->cert_store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_ANY, nullptr, nullptr);
    if (!s->server_cert) {
        sch_destroy_server_ctx(reinterpret_cast<TlsServerCtxImpl*>(s), alloc);
        return Error{ErrorCode::InvalidData, 0};
    }

    TimeStamp expiry{};
    wchar_t pkg_name[] = UNISP_NAME_W;
    SECURITY_STATUS st = SEC_E_INTERNAL_ERROR;

#if defined(SCH_CREDENTIALS_VERSION)
    TLS_PARAMETERS tls_param{};
    mem_zero(&tls_param, sizeof(tls_param));
    tls_param.grbitDisabledProtocols = SP_PROT_SSL2_SERVER | SP_PROT_SSL3_SERVER | SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER;
    if (cfg.min_version == TlsVersion::Tls1_3) {
        tls_param.grbitDisabledProtocols |= SP_PROT_TLS1_2_SERVER;
    }
    SCH_CREDENTIALS sc5{};
    mem_zero(&sc5, sizeof(sc5));
    sc5.dwVersion = SCH_CREDENTIALS_VERSION;
    sc5.cCreds = 1u;
    sc5.paCred = &s->server_cert;
    sc5.dwFlags = SCH_USE_STRONG_CRYPTO;
    sc5.cTlsParameters = 1u;
    sc5.pTlsParameters = &tls_param;
    st = ::AcquireCredentialsHandleW(nullptr, pkg_name, SECPKG_CRED_INBOUND, nullptr, &sc5, nullptr, nullptr, &s->cred, &expiry);
    if (st == SEC_E_OK) {
        s->has_cred = true;
        return reinterpret_cast<TlsServerCtxImpl*>(s);
    }
#endif

    if (cfg.min_version != TlsVersion::Tls1_3) {
        SCHANNEL_CRED sc{};
        mem_zero(&sc, sizeof(sc));
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1;
        sc.paCred = &s->server_cert;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        sc.dwFlags = SCH_USE_STRONG_CRYPTO;
        st = ::AcquireCredentialsHandleW(nullptr, pkg_name, SECPKG_CRED_INBOUND, nullptr, &sc, nullptr, nullptr, &s->cred, &expiry);
    }
    if (st != SEC_E_OK) {
        sch_destroy_server_ctx(reinterpret_cast<TlsServerCtxImpl*>(s), alloc);
        return Error{ErrorCode::IoError, as<i32>(st)};
    }
    s->has_cred = true;
    return reinterpret_cast<TlsServerCtxImpl*>(s);
}

void sch_destroy_stream(TlsStreamImpl* raw, Allocator* alloc) noexcept {
    if (!raw) return;
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (s->has_ctxt) {
        ::DeleteSecurityContext(&s->ctxt);
        s->has_ctxt = false;
    }
    if (s->owned_client_ctx) {
        sch_destroy_client_ctx(reinterpret_cast<TlsClientCtxImpl*>(s->owned_client_ctx), alloc);
        s->owned_client_ctx = nullptr;
    }
    s->~SchannelStream();
    alloc->free_bytes(s, sizeof(SchannelStream), alignof(SchannelStream));
}

Result<TlsStreamImpl*> sch_upgrade_client(
    TcpStream&& tcp,
    const TlsClientCtxImpl* raw_ctx,
    TlsClientCtxImpl* owned_ctx,
    StringRef server_name,
    const TlsSession*,
    Allocator* alloc
) {
    auto* ctx = reinterpret_cast<const SchannelClientCtx*>(raw_ctx);
    void* mem = alloc->alloc_bytes(sizeof(SchannelStream), alignof(SchannelStream));
    auto* s = ::new (mem) SchannelStream(move(tcp), alloc);
    s->cred = ctx->cred;
    s->owned_client_ctx = reinterpret_cast<SchannelClientCtx*>(owned_ctx);
    s->enc_buf.resize(32768);

    ArenaTemp scratch = get_scratch();
    auto whost = utf8_to_wide(server_name, scratch.allocator());

    DWORD req_flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                      ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    if (ctx->verify_mode == TlsVerifyMode::None || ctx->custom_ca_store != nullptr) {
        req_flags |= ISC_REQ_MANUAL_CRED_VALIDATION;
    }

    bool first = true;
    for (;;) {
        SecBuffer in_bufs[2]{};
        SecBufferDesc in_desc{SECBUFFER_VERSION, 0, in_bufs};
        if (first && !ctx->alpn_buf.empty()) {
            in_bufs[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
            in_bufs[0].cbBuffer = as<DWORD>(ctx->alpn_buf.size());
            in_bufs[0].pvBuffer = const_cast<u8*>(ctx->alpn_buf.data());
            in_desc.cBuffers = 1;
        } else if (!first) {
            in_bufs[0].BufferType = SECBUFFER_TOKEN;
            in_bufs[0].cbBuffer = as<DWORD>(s->enc_len);
            in_bufs[0].pvBuffer = s->enc_buf.data();
            in_bufs[1].BufferType = SECBUFFER_EMPTY;
            in_desc.cBuffers = 2;
        }

        SecBuffer out_buf{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out_buf};
        DWORD out_attrs = 0;
        TimeStamp exp{};

        const SECURITY_STATUS st = ::InitializeSecurityContextW(
            const_cast<CredHandle*>(&ctx->cred),
            first ? nullptr : &s->ctxt,
            whost.data(),
            req_flags,
            0,
            0,
            (in_desc.cBuffers > 0) ? &in_desc : nullptr,
            0,
            first ? &s->ctxt : nullptr,
            &out_desc,
            &out_attrs,
            &exp
        );
        if (first && (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE)) {
            if (st != SEC_E_INCOMPLETE_MESSAGE) {
                s->has_ctxt = true;
                first = false;
            }
        }

        if (!first && in_desc.cBuffers == 2 && in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0) {
            const usize extra = as<usize>(in_bufs[1].cbBuffer);
            mem_move(s->enc_buf.data(), s->enc_buf.data() + (s->enc_len - extra), extra);
            s->enc_len = extra;
        } else if (st != SEC_E_INCOMPLETE_MESSAGE) {
            s->enc_len = 0;
        }

        if (out_buf.pvBuffer && out_buf.cbBuffer > 0) {
            const Error werr = s->tcp.write_all(ByteRef(static_cast<const u8*>(out_buf.pvBuffer), as<usize>(out_buf.cbBuffer)));
            ::FreeContextBuffer(out_buf.pvBuffer);
            if (werr.is_err()) {
                s->owned_client_ctx = nullptr;
                sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
                return werr;
            }
        }

        if (st == SEC_E_OK) {
            if (ctx->verify_mode == TlsVerifyMode::Peer && ctx->custom_ca_store != nullptr) {
                const Error verr = verify_schannel_custom_ca(s, ctx, whost.data());
                if (verr.is_err()) {
                    s->owned_client_ctx = nullptr;
                    sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
                    return verr;
                }
            }
            keel::discard(::QueryContextAttributesW(&s->ctxt, SECPKG_ATTR_STREAM_SIZES, &s->sizes));
            query_schannel_alpn(s);
            s->open = true;
            return reinterpret_cast<TlsStreamImpl*>(s);
        }

        if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (s->enc_len == s->enc_buf.size()) {
                s->enc_buf.resize(s->enc_buf.size() * 2);
            }
            auto r = s->tcp.read(MutByteRef(s->enc_buf.data() + s->enc_len, s->enc_buf.size() - s->enc_len));
            if (r.is_err() || r.value() == 0u) {
                s->owned_client_ctx = nullptr;
                sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
                return r.is_err() ? r.error() : Error{ErrorCode::EndOfFile, 0};
            }
            s->enc_len += r.value();
            continue;
        }

        s->owned_client_ctx = nullptr;
        sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
        return Error{ErrorCode::VerificationFailed, as<i32>(st)};
    }
}

Result<TlsStreamImpl*> sch_upgrade_server(TcpStream&& tcp, const TlsServerCtxImpl* raw_ctx, Allocator* alloc) {
    auto* ctx = reinterpret_cast<const SchannelServerCtx*>(raw_ctx);
    void* mem = alloc->alloc_bytes(sizeof(SchannelStream), alignof(SchannelStream));
    auto* s = ::new (mem) SchannelStream(move(tcp), alloc);
    s->cred = ctx->cred;
    s->is_server = true;
    s->enc_buf.resize(32768);

    const DWORD req_flags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                            ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;
    bool first = true;

    for (;;) {
        if (s->enc_len == 0) {
            auto r = s->tcp.read(MutByteRef(s->enc_buf.data(), s->enc_buf.size()));
            if (r.is_err() || r.value() == 0u) {
                sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
                return r.is_err() ? r.error() : Error{ErrorCode::EndOfFile, 0};
            }
            s->enc_len = r.value();
        }

        SecBuffer in_bufs[3]{};
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[0].cbBuffer = as<DWORD>(s->enc_len);
        in_bufs[0].pvBuffer = s->enc_buf.data();
        in_bufs[1].BufferType = SECBUFFER_EMPTY;
        DWORD in_count = 2;
        if (first && !ctx->alpn_buf.empty()) {
            in_bufs[2].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
            in_bufs[2].cbBuffer = as<DWORD>(ctx->alpn_buf.size());
            in_bufs[2].pvBuffer = const_cast<u8*>(ctx->alpn_buf.data());
            in_count = 3;
        }
        SecBufferDesc in_desc{SECBUFFER_VERSION, in_count, in_bufs};

        SecBuffer out_buf{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out_buf};
        DWORD out_attrs = 0;
        TimeStamp exp{};

        const SECURITY_STATUS st = ::AcceptSecurityContext(
            const_cast<CredHandle*>(&ctx->cred),
            first ? nullptr : &s->ctxt,
            &in_desc,
            req_flags,
            0,
            first ? &s->ctxt : nullptr,
            &out_desc,
            &out_attrs,
            &exp
        );

        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            if (s->enc_len == s->enc_buf.size()) s->enc_buf.resize(s->enc_buf.size() * 2);
            auto r = s->tcp.read(MutByteRef(s->enc_buf.data() + s->enc_len, s->enc_buf.size() - s->enc_len));
            if (r.is_err() || r.value() == 0u) {
                sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
                return r.is_err() ? r.error() : Error{ErrorCode::EndOfFile, 0};
            }
            s->enc_len += r.value();
            continue;
        }

        if (first && (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED)) {
            s->has_ctxt = true;
            first = false;
        }

        if (in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0) {
            const usize extra = as<usize>(in_bufs[1].cbBuffer);
            mem_move(s->enc_buf.data(), s->enc_buf.data() + (s->enc_len - extra), extra);
            s->enc_len = extra;
        } else {
            s->enc_len = 0;
        }

        if (out_buf.pvBuffer && out_buf.cbBuffer > 0) {
            const Error werr = s->tcp.write_all(ByteRef(static_cast<const u8*>(out_buf.pvBuffer), as<usize>(out_buf.cbBuffer)));
            ::FreeContextBuffer(out_buf.pvBuffer);
            if (werr.is_err()) {
                sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
                return werr;
            }
        }

        if (st == SEC_E_OK) {
            keel::discard(::QueryContextAttributesW(&s->ctxt, SECPKG_ATTR_STREAM_SIZES, &s->sizes));
            query_schannel_alpn(s);
            s->open = true;
            return reinterpret_cast<TlsStreamImpl*>(s);
        }
        if (st != SEC_I_CONTINUE_NEEDED) {
            sch_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
            return Error{ErrorCode::PermissionDenied, as<i32>(st)};
        }
    }
}

bool sch_stream_is_open(const TlsStreamImpl* raw) noexcept {
    const auto* s = reinterpret_cast<const SchannelStream*>(raw);
    return s && s->open && s->tcp.is_open();
}

Result<usize> sch_stream_read(TlsStreamImpl* raw, MutByteRef buf) noexcept {
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (!sch_stream_is_open(raw)) return Error{ErrorCode::InvalidArgument, 0};
    if (buf.empty()) return usize{0};

    for (;;) {
        if (s->dec_pos < s->dec_len) {
            const usize n = keel::min(s->dec_len - s->dec_pos, buf.size());
            mem_copy(buf.data(), s->dec_buf.data() + s->dec_pos, n);
            s->dec_pos += n;
            if (s->dec_pos == s->dec_len) {
                s->dec_pos = 0;
                s->dec_len = 0;
            }
            return n;
        }
        if (s->peer_eof) return usize{0};

        if (s->enc_len > 0) {
            SecBuffer bufs[4]{};
            bufs[0].BufferType = SECBUFFER_DATA;
            bufs[0].cbBuffer = as<DWORD>(s->enc_len);
            bufs[0].pvBuffer = s->enc_buf.data();
            bufs[1].BufferType = SECBUFFER_EMPTY;
            bufs[2].BufferType = SECBUFFER_EMPTY;
            bufs[3].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

            const SECURITY_STATUS st = ::DecryptMessage(&s->ctxt, &desc, 0, nullptr);
            if (st == SEC_E_OK || st == SEC_I_CONTEXT_EXPIRED) {
                if (st == SEC_I_CONTEXT_EXPIRED) {
                    s->enc_len = 0;
                    s->got_close_notify = true;
                    s->peer_eof = true;
                    return usize{0};
                }
                usize extra = 0;
                for (usize i = 0; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer > 0) {
                        const usize dlen = as<usize>(bufs[i].cbBuffer);
                        s->dec_buf.resize(dlen);
                        mem_copy(s->dec_buf.data(), bufs[i].pvBuffer, dlen);
                        s->dec_pos = 0;
                        s->dec_len = dlen;
                    } else if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer > 0) {
                        extra = as<usize>(bufs[i].cbBuffer);
                    }
                }
                if (extra > 0 && extra <= s->enc_len) {
                    mem_move(s->enc_buf.data(), s->enc_buf.data() + (s->enc_len - extra), extra);
                    s->enc_len = extra;
                } else {
                    s->enc_len = 0;
                }
                continue;
            }
            if (st == SEC_I_RENEGOTIATE) {
                usize extra = 0u;
                for (usize i = 0u; i < 4u; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer > 0u) {
                        extra = as<usize>(bufs[i].cbBuffer);
                    }
                }
                if (extra > 0u && extra <= s->enc_len) {
                    mem_move(s->enc_buf.data(), s->enc_buf.data() + (s->enc_len - extra), extra);
                    s->enc_len = extra;
                } else {
                    s->enc_len = 0u;
                }
                const DWORD flags = (s->is_server
                                         ? (ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                                            ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM)
                                         : (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                            ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM));
                for (;;) {
                    SecBuffer in_b[2]{};
                    in_b[0].BufferType = SECBUFFER_TOKEN;
                    in_b[0].cbBuffer = as<DWORD>(s->enc_len);
                    in_b[0].pvBuffer = (s->enc_len > 0u) ? s->enc_buf.data() : nullptr;
                    in_b[1].BufferType = SECBUFFER_EMPTY;
                    SecBufferDesc in_d{SECBUFFER_VERSION, 2u, in_b};
                    SecBuffer out_b{0u, SECBUFFER_TOKEN, nullptr};
                    SecBufferDesc out_d{SECBUFFER_VERSION, 1u, &out_b};
                    DWORD out_a = 0u;
                    TimeStamp exp{};
                    const SECURITY_STATUS rst = s->is_server
                        ? ::AcceptSecurityContext(&s->cred, &s->ctxt, &in_d, flags, 0u, nullptr, &out_d, &out_a, &exp)
                        : ::InitializeSecurityContextW(&s->cred, &s->ctxt, nullptr, flags, 0u, 0u, &in_d, 0u, nullptr, &out_d, &out_a, &exp);
                    if (in_b[1].BufferType == SECBUFFER_EXTRA && in_b[1].cbBuffer > 0u) {
                        const usize ex = as<usize>(in_b[1].cbBuffer);
                        mem_move(s->enc_buf.data(), s->enc_buf.data() + (s->enc_len - ex), ex);
                        s->enc_len = ex;
                    } else if (rst != SEC_E_INCOMPLETE_MESSAGE) {
                        s->enc_len = 0u;
                    }
                    if (out_b.pvBuffer && out_b.cbBuffer > 0u) {
                        const Error werr = s->tcp.write_all(ByteRef(static_cast<const u8*>(out_b.pvBuffer), as<usize>(out_b.cbBuffer)));
                        ::FreeContextBuffer(out_b.pvBuffer);
                        if (werr.is_err()) return werr;
                    }
                    if (rst == SEC_E_OK) {
                        keel::discard(::QueryContextAttributesW(&s->ctxt, SECPKG_ATTR_STREAM_SIZES, &s->sizes));
                        break;
                    }
                    if (rst == SEC_I_CONTINUE_NEEDED || rst == SEC_E_INCOMPLETE_MESSAGE) {
                        if (s->enc_len == s->enc_buf.size()) s->enc_buf.resize(s->enc_buf.size() * 2u);
                        auto rr = s->tcp.read(MutByteRef(s->enc_buf.data() + s->enc_len, s->enc_buf.size() - s->enc_len));
                        if (rr.is_err() || rr.value() == 0u) return rr.is_err() ? rr.error() : Error{ErrorCode::EndOfFile, 0};
                        s->enc_len += rr.value();
                        continue;
                    }
                    return Error{ErrorCode::IoError, as<i32>(rst)};
                }
                continue;
            }
            if (st != SEC_E_INCOMPLETE_MESSAGE) {
                return Error{ErrorCode::IoError, as<i32>(st)};
            }
        }

        if (s->enc_len == s->enc_buf.size()) s->enc_buf.resize(s->enc_buf.size() * 2);
        auto r = s->tcp.read(MutByteRef(s->enc_buf.data() + s->enc_len, s->enc_buf.size() - s->enc_len));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) {
            if (s->require_close_notify && !s->got_close_notify) {
                return Error{ErrorCode::EndOfFile, 0};
            }
            return usize{0};
        }
        s->enc_len += r.value();
    }
}

Result<usize> sch_stream_write(TlsStreamImpl* raw, ByteRef data) noexcept {
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (!sch_stream_is_open(raw)) return Error{ErrorCode::InvalidArgument, 0};
    if (data.empty()) return usize{0};

    const usize max_msg = (s->sizes.cbMaximumMessage > 0) ? as<usize>(s->sizes.cbMaximumMessage) : 16384u;
    const usize chunk = keel::min(data.size(), max_msg);
    const usize pkt_cap = as<usize>(s->sizes.cbHeader) + chunk + as<usize>(s->sizes.cbTrailer);

    ArenaTemp scratch = get_scratch();
    Array<u8> pkt(scratch.allocator());
    pkt.resize(pkt_cap);
    mem_copy(pkt.data() + s->sizes.cbHeader, data.data(), chunk);

    SecBuffer bufs[4]{};
    bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
    bufs[0].cbBuffer = s->sizes.cbHeader;
    bufs[0].pvBuffer = pkt.data();
    bufs[1].BufferType = SECBUFFER_DATA;
    bufs[1].cbBuffer = as<DWORD>(chunk);
    bufs[1].pvBuffer = pkt.data() + s->sizes.cbHeader;
    bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
    bufs[2].cbBuffer = s->sizes.cbTrailer;
    bufs[2].pvBuffer = pkt.data() + s->sizes.cbHeader + chunk;
    bufs[3].BufferType = SECBUFFER_EMPTY;
    SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

    const SECURITY_STATUS st = ::EncryptMessage(&s->ctxt, 0, &desc, 0);
    if (st != SEC_E_OK) return Error{ErrorCode::IoError, as<i32>(st)};

    const usize total_wire = as<usize>(bufs[0].cbBuffer) + as<usize>(bufs[1].cbBuffer) + as<usize>(bufs[2].cbBuffer);
    KEEL_TRY(s->tcp.write_all(ByteRef(pkt.data(), total_wire)));
    return chunk;
}

Error sch_stream_close_notify(TlsStreamImpl* raw) noexcept {
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (!s || !s->open || s->sent_close_notify || !s->tcp.is_open()) return Error::ok();
    s->sent_close_notify = true;

    DWORD shutdown_type = SCHANNEL_SHUTDOWN;
    SecBuffer ctrl_buf{sizeof(shutdown_type), SECBUFFER_TOKEN, &shutdown_type};
    SecBufferDesc ctrl_desc{SECBUFFER_VERSION, 1, &ctrl_buf};
    if (::ApplyControlToken(&s->ctxt, &ctrl_desc) == SEC_E_OK) {
        SecBuffer out_buf{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out_buf};
        DWORD attrs = 0;
        TimeStamp exp{};
        const DWORD flags = s->is_server
                                ? (ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                                   ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM)
                                : (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                   ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM);
        const SECURITY_STATUS sst = s->is_server
            ? ::AcceptSecurityContext(&s->cred, &s->ctxt, nullptr, flags, 0, nullptr, &out_desc, &attrs, &exp)
            : ::InitializeSecurityContextW(&s->cred, &s->ctxt, nullptr, flags, 0, 0, nullptr, 0, nullptr, &out_desc, &attrs, &exp);
        keel::discard(sst);
        if (out_buf.pvBuffer && out_buf.cbBuffer > 0) {
            const Error err = s->tcp.write_all(ByteRef(static_cast<const u8*>(out_buf.pvBuffer), as<usize>(out_buf.cbBuffer)));
            ::FreeContextBuffer(out_buf.pvBuffer);
            return err;
        }
    }
    return Error::ok();
}

TcpStream sch_stream_downgrade(TlsStreamImpl* raw) noexcept {
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (!s) return TcpStream{};
    keel::discard(sch_stream_close_notify(raw));
    s->open = false;
    return move(s->tcp);
}

Error sch_stream_close(TlsStreamImpl* raw) noexcept {
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (!s) return Error::ok();
    keel::discard(sch_stream_close_notify(raw));
    s->open = false;
    return s->tcp.close();
}

bool sch_stream_session_reused(const TlsStreamImpl*) noexcept { return false; }
bool sch_stream_received_close_notify(const TlsStreamImpl* raw) noexcept {
    const auto* s = reinterpret_cast<const SchannelStream*>(raw);
    return s ? s->got_close_notify : false;
}
void sch_stream_set_require_close_notify(TlsStreamImpl* raw, bool required) noexcept {
    auto* s = reinterpret_cast<SchannelStream*>(raw);
    if (s) s->require_close_notify = required;
}
Optional<TlsSession> sch_stream_export_session(const TlsStreamImpl*, Allocator*) { return kNullOpt; }
StringRef sch_stream_alpn(const TlsStreamImpl* raw) noexcept {
    const auto* s = reinterpret_cast<const SchannelStream*>(raw);
    return s ? s->alpn_selected.as_ref() : StringRef{};
}
TcpStream& sch_stream_tcp(TlsStreamImpl* raw) noexcept { return reinterpret_cast<SchannelStream*>(raw)->tcp; }
const TcpStream& sch_stream_tcp_const(const TlsStreamImpl* raw) noexcept {
    return reinterpret_cast<const SchannelStream*>(raw)->tcp;
}

static constexpr TlsBackendVtable kSchannelVtable{
    TlsBackendKind::Schannel,
    sch_generate_self_signed,
    sch_create_client_ctx,
    sch_destroy_client_ctx,
    sch_create_server_ctx,
    sch_destroy_server_ctx,
    sch_upgrade_client,
    sch_upgrade_server,
    sch_destroy_stream,
    sch_stream_is_open,
    sch_stream_read,
    sch_stream_write,
    sch_stream_close_notify,
    sch_stream_downgrade,
    sch_stream_close,
    sch_stream_session_reused,
    sch_stream_received_close_notify,
    sch_stream_set_require_close_notify,
    sch_stream_export_session,
    sch_stream_alpn,
    sch_stream_tcp,
    sch_stream_tcp_const,
};

} // namespace

const TlsBackendVtable* schannel_tls_backend() noexcept { return &kSchannelVtable; }

} // namespace keel::net::detail

#endif
