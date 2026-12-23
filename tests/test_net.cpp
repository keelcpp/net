#include "keel/net.h"

#include "keel/format.h"
#include "keel/fs.h"
#include "keel/io.h"
#include "keel/memory_diag.h"
#include "keel/thread.h"
#include "keel/time.h"

namespace {

using namespace keel;
using namespace keel::net;

static u32 g_tests_run = 0;
static u32 g_tests_failed = 0;

#define CHECK(cond)                                                                                    \
    do {                                                                                               \
        ++g_tests_run;                                                                                 \
        if (!(cond)) {                                                                                 \
            ++g_tests_failed;                                                                          \
            keel::eprintln("FAIL [{}:{}]: {}", __FILE__, as<u32>(__LINE__), #cond);                    \
        }                                                                                              \
    } while (0)

static void test_addresses_and_dns() {
    auto v4 = Ipv4Addr::parse("192.168.10.42");
    CHECK(v4.is_ok());
    CHECK(v4.value().is_private());
    CHECK(!v4.value().is_loopback());
    CHECK(v4.value().to_string() == "192.168.10.42");

    CHECK(Ipv4Addr::parse("256.0.0.1").is_err());
    CHECK(Ipv4Addr::parse("192.168.01.1").is_err());
    CHECK(Ipv4Addr::parse("1.2.3").is_err());

    auto v6_loop = Ipv6Addr::parse("::1");
    CHECK(v6_loop.is_ok());
    CHECK(v6_loop.value().is_loopback());
    CHECK(v6_loop.value().to_string() == "::1");

    auto v6_any = Ipv6Addr::parse("::");
    CHECK(v6_any.is_ok());
    CHECK(v6_any.value().is_unspecified());
    CHECK(v6_any.value().to_string() == "::");

    auto v6_doc = Ipv6Addr::parse("2001:0db8:0000:0000:0000:ff00:0042:8329");
    CHECK(v6_doc.is_ok());
    CHECK(v6_doc.value().to_string() == "2001:db8::ff00:42:8329");

    auto v6_map = Ipv6Addr::parse("::ffff:127.0.0.1");
    CHECK(v6_map.is_ok());
    CHECK(v6_map.value().is_ipv4_mapped());
    CHECK(v6_map.value().to_string() == "::ffff:127.0.0.1");
    CHECK(IpAddr(v6_map.value()).is_loopback());

    CHECK(Ipv6Addr::parse("2001::db8::1").is_err());

    auto sa4 = SocketAddr::parse("127.0.0.1:2121");
    CHECK(sa4.is_ok());
    CHECK(sa4.value().port == 2121u);
    CHECK(sa4.value().to_string() == "127.0.0.1:2121");

    auto sa6 = SocketAddr::parse("[::1]:990");
    CHECK(sa6.is_ok());
    CHECK(sa6.value().ip.is_v6());
    CHECK(sa6.value().port == 990u);
    CHECK(sa6.value().to_string() == "[::1]:990");

    auto res_lit = resolve_host("127.0.0.1", 8080, ResolveFamily::Ipv4Only);
    CHECK(res_lit.is_ok());
    CHECK(res_lit.value().size() == 1u);
    CHECK(res_lit.value()[0] == SocketAddr(Ipv4Addr::loopback(), 8080));

    auto res_lh = resolve_host("localhost", 2121);
    CHECK(res_lh.is_ok());
    CHECK(!res_lh.value().empty());
}

static void test_uri_parser() {
    auto u1 = parse_uri("ftp://alice:s3cr3t@ftp.example.com:2121/pub/archive.tar.gz?type=i#sec");
    CHECK(u1.is_ok());
    CHECK(u1.value().scheme == "ftp");
    CHECK(u1.value().has_userinfo);
    CHECK(u1.value().username == "alice");
    CHECK(u1.value().has_password);
    CHECK(u1.value().password == "s3cr3t");
    CHECK(u1.value().host == "ftp.example.com");
    CHECK(u1.value().effective_port() == 2121u);
    CHECK(u1.value().path == "/pub/archive.tar.gz");
    CHECK(u1.value().query == "type=i");
    CHECK(u1.value().fragment == "sec");

    auto u2 = parse_uri("ftps://[2001:db8::1]/dir/file.txt");
    CHECK(u2.is_ok());
    CHECK(u2.value().is_ipv6_literal);
    CHECK(u2.value().host == "2001:db8::1");
    CHECK(u2.value().effective_port() == 990u);
    CHECK(u2.value().path == "/dir/file.txt");

    auto u3 = parse_uri("wss://example.org/chat");
    CHECK(u3.is_ok());
    CHECK(u3.value().effective_port() == 443u);

    String enc = percent_encode("/привет мир/a+b.txt", false);
    auto dec = percent_decode(enc.as_ref());
    CHECK(dec.is_ok());
    CHECK(dec.value().as_ref() == "/привет мир/a+b.txt");
}

static void test_tcp_poll_wake_and_cancel() {
    auto lres = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
    CHECK(lres.is_ok());
    TcpListener listener = move(lres.value());
    const SocketAddr bind_addr = listener.local_addr().value();
    CHECK(bind_addr.port != 0u);

    constexpr usize kPayloadBytes = 256 * 1024;
    auto srv_thread = Thread::spawn([&listener]() {
        auto ares = listener.accept(5000);
        if (ares.is_err()) return;
        TcpStream conn = move(ares.value());
        Array<u8> rx;
        rx.resize(kPayloadBytes);
        if (conn.read_exact(rx.as_mut_ref()).is_ok()) {
            keel::discard(conn.write_all(rx.as_ref()));
        }
    });
    CHECK(srv_thread.is_ok());

    auto cres = TcpStream::connect(bind_addr);
    CHECK(cres.is_ok());
    TcpStream client = move(cres.value());

    Array<u8> tx;
    tx.resize(kPayloadBytes);
    for (usize i = 0; i < kPayloadBytes; ++i) {
        tx[i] = as<u8>((i * 131u + 17u) & 0xFFu);
    }
    CHECK(client.write_all(tx.as_ref()).is_ok());

    Array<u8> echoed;
    echoed.resize(kPayloadBytes);
    CHECK(client.read_exact(echoed.as_mut_ref()).is_ok());
    CHECK(mem_cmp(tx.data(), echoed.data(), kPayloadBytes) == 0);
    keel::discard(client.close());
    srv_thread.value().join();

    // Test WakePipe interrupting blocking accept() immediately.
    auto wres = WakePipe::create();
    CHECK(wres.is_ok());
    WakePipe wake = move(wres.value());

    auto waker = Thread::spawn([&wake]() {
        sleep_ms(30);
        keel::discard(wake.notify());
    });
    CHECK(waker.is_ok());
    const u64 t0 = monotonic_ms();
    auto interrupted = listener.accept(10000, &wake);
    const u64 dt = monotonic_ms() - t0;
    CHECK(interrupted.is_err());
    CHECK(interrupted.error().code == ErrorCode::Cancelled);
    CHECK(dt < 2000u);
    wake.drain();
    waker.value().join();

    // Test read timeout and cooperative Atomic<bool> cancellation.
    Atomic<bool> cancel_flag{false};
    auto srv2 = Thread::spawn([&listener]() {
        auto ares = listener.accept(5000);
        if (ares.is_err()) return;
        TcpStream c = move(ares.value());
        sleep_ms(200);
        keel::discard(c.close());
    });
    CHECK(srv2.is_ok());

    auto c2_res = TcpStream::connect(bind_addr);
    CHECK(c2_res.is_ok());
    TcpStream c2 = move(c2_res.value());
    c2.set_io_timeout_ms(40);
    u8 one_byte = 0;
    auto timeout_res = c2.read(MutByteRef(&one_byte, 1));
    CHECK(timeout_res.is_err());
    CHECK(timeout_res.error().code == ErrorCode::TimedOut);

    c2.set_io_timeout_ms(5000);
    c2.set_cancel_flag(&cancel_flag);
    auto canceller = Thread::spawn([&cancel_flag]() {
        sleep_ms(30);
        cancel_flag.store(true, MemoryOrder::Release);
    });
    CHECK(canceller.is_ok());
    auto cancel_res = c2.read(MutByteRef(&one_byte, 1));
    CHECK(cancel_res.is_err());
    CHECK(cancel_res.error().code == ErrorCode::Cancelled);
    canceller.value().join();
    srv2.value().join();
}

static void test_tls_starttls_alpn_and_session_resumption() {
    if (!tls_is_available()) {
        keel::println("TLS backend unavailable, skipping live TLS test");
        return;
    }

    auto cert_res = generate_self_signed_cert("localhost");
    CHECK(cert_res.is_ok());
    const SelfSignedCert& cert = cert_res.value();
    CHECK(!cert.cert_pem.empty());

    StringRef protos[] = {"ftp-data", "h2", "http/1.1"};

    TlsServerConfig scfg{};
    scfg.cert_chain_pem = cert.cert_pem.as_ref();
    scfg.private_key_pem = cert.private_key_pem.as_ref();
    scfg.pkcs12_der = cert.pkcs12_der.as_ref();
    scfg.alpn_protocols = ArrayRef<StringRef>(protos + 1, 2); // server supports h2, http/1.1

    auto sctx_res = TlsServerContext::create(scfg);
    CHECK(sctx_res.is_ok());
    TlsServerContext sctx = move(sctx_res.value());

    TlsClientConfig ccfg{};
    ccfg.verify_mode = TlsVerifyMode::Peer;
    ccfg.ca_cert_pem = cert.cert_pem.as_ref();
    ccfg.alpn_protocols = ArrayRef<StringRef>(protos, 3);

    auto cctx_res = TlsClientContext::create(ccfg);
    CHECK(cctx_res.is_ok());
    TlsClientContext cctx = move(cctx_res.value());

    auto lres = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
    CHECK(lres.is_ok());
    TcpListener listener = move(lres.value());
    const u16 port = listener.local_addr().value().port;

    Atomic<bool> server_data_reused{false};

    // Server accepts:
    // 1) Control connection: plain greeting -> AUTH TLS -> STARTTLS upgrade -> exchange -> close
    // 2) Data connection: immediate TLS with session resumption -> 300 KB encrypted transfer
    // 3) Bad-hostname client connection (expects handshake failure)
    auto srv = Thread::spawn([&listener, &sctx, &server_data_reused]() {
        // 1. STARTTLS control connection
        auto a1 = listener.accept(5000);
        if (a1.is_err()) return;
        NetStream ctrl(move(a1.value()));
        LineReader reader;
        keel::discard(ctrl.write_str("220 keel-test ready\r\n"));
        String cmd;
        if (reader.read_line(ctrl, cmd).value_or(false) && cmd == "AUTH TLS") {
            keel::discard(ctrl.write_str("234 Proceed with TLS\r\n"));
            reader.clear();
            if (ctrl.upgrade_server(sctx).is_ok()) {
                if (reader.read_line(ctrl, cmd).value_or(false) && cmd == "PBSZ 0") {
                    keel::discard(ctrl.write_str("200 PBSZ=0\r\n"));
                }
                if (reader.read_line(ctrl, cmd).value_or(false) && cmd == "PROT P") {
                    keel::discard(ctrl.write_str("200 PROT P ok\r\n"));
                }
            }
        }

        // 2. Resumed TLS data connection (while `ctrl` is still open, matching FTPS!)
        auto a2 = listener.accept(5000);
        if (a2.is_ok()) {
            NetStream data(move(a2.value()));
            if (data.upgrade_server(sctx).is_ok()) {
                server_data_reused.store(data.is_session_reused(), MemoryOrder::Release);
                Array<u8> payload;
                payload.resize(300 * 1024);
                for (usize i = 0; i < payload.size(); ++i) {
                    payload[i] = as<u8>((i * 73u + 9u) & 0xFFu);
                }
                keel::discard(data.write_all(payload.as_ref()));
                keel::discard(data.close());
            }
        }
        keel::discard(ctrl.close());

        // 3. Hostname mismatch client attempt
        auto a3 = listener.accept(5000);
        if (a3.is_ok()) {
            NetStream bad(move(a3.value()));
            keel::discard(bad.upgrade_server(sctx));
        }
    });
    CHECK(srv.is_ok());

    // 1. Client connects plain, upgrades via STARTTLS (`127.0.0.1` IP SAN verification!)
    auto c1_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), port));
    CHECK(c1_tcp.is_ok());
    NetStream ctrl_client(move(c1_tcp.value()));
    LineReader creader;
    String line;
    CHECK(creader.read_line(ctrl_client, line).value_or(false));
    CHECK(line == "220 keel-test ready");

    CHECK(ctrl_client.write_str("AUTH TLS\r\n").is_ok());
    CHECK(creader.read_line(ctrl_client, line).value_or(false));
    CHECK(line == "234 Proceed with TLS");
    creader.clear();

    CHECK(ctrl_client.upgrade_client_ctx(cctx, "127.0.0.1").is_ok());
    CHECK(ctrl_client.is_tls());
    CHECK(ctrl_client.negotiated_alpn() == "h2");

    CHECK(ctrl_client.write_str("PBSZ 0\r\n").is_ok());
    CHECK(creader.read_line(ctrl_client, line).value_or(false));
    CHECK(line == "200 PBSZ=0");

    CHECK(ctrl_client.write_str("PROT P\r\n").is_ok());
    CHECK(creader.read_line(ctrl_client, line).value_or(false));
    CHECK(line == "200 PROT P ok");

    // Export session (including post-handshake TLS 1.3 NewSessionTicket received during PBSZ/PROT reads!)
    auto sess_opt = ctrl_client.export_tls_session();
    if (tls_active_backend() == TlsBackendKind::OpenSsl) {
        CHECK(sess_opt.has_value());
    }

    // 2. Open data channel reusing TLS session
    auto c2_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), port));
    CHECK(c2_tcp.is_ok());
    NetStream data_client(move(c2_tcp.value()));
    const TlsSession* resume_ptr = sess_opt.has_value() ? &sess_opt.value() : nullptr;
    CHECK(data_client.upgrade_client_ctx(cctx, "localhost", resume_ptr).is_ok());
    if (tls_active_backend() == TlsBackendKind::OpenSsl) {
        CHECK(data_client.is_session_reused());
    }

    Array<u8> rx;
    rx.resize(300 * 1024);
    CHECK(data_client.read_exact(rx.as_mut_ref()).is_ok());
    u8 eof_probe = 0;
    auto eof_res = data_client.read(MutByteRef(&eof_probe, 1));
    CHECK(eof_res.is_ok() && eof_res.value() == 0u);
    bool data_match = true;
    for (usize i = 0; i < rx.size(); ++i) {
        if (rx[i] != as<u8>((i * 73u + 9u) & 0xFFu)) {
            data_match = false;
            break;
        }
    }
    CHECK(data_match);
    if (tls_active_backend() == TlsBackendKind::OpenSsl) {
        CHECK(server_data_reused.load(MemoryOrder::Acquire));
    }
    keel::discard(data_client.close());
    keel::discard(ctrl_client.close());

    // 3. Hostname mismatch must fail verification under `TlsVerifyMode::Peer`
    auto c3_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), port));
    CHECK(c3_tcp.is_ok());
    auto mismatch = TlsStream::upgrade_client_ctx(move(c3_tcp.value()), cctx, "wrong.host.invalid");
    CHECK(mismatch.is_err());
    CHECK(mismatch.error().code == ErrorCode::VerificationFailed);

    srv.value().join();

    // 4. Truncation attack detection (`set_require_close_notify(true)`) + `LineReader::consume_buffered`
    auto l2_res = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
    CHECK(l2_res.is_ok());
    TcpListener l2 = move(l2_res.value());
    const u16 p2 = l2.local_addr().value().port;

    Atomic<bool> client_saw_truncation{false};

    auto srv_trunc = Thread::spawn([&l2, &sctx, &client_saw_truncation]() {
        // Conn 1: clean close_notify + HTTP Upgrade + raw WS frame bytes
        auto a = l2.accept(5000);
        if (a.is_err()) return;
        auto ts_res = TlsStream::upgrade_server(move(a.value()), sctx);
        if (ts_res.is_err()) return;
        TlsStream ts = move(ts_res.value());
        const u8 hdr[] = "HTTP/1.1 101 Switching Protocols\r\n\r\nRAW_WS_FRAME";
        keel::discard(ts.write_all(ByteRef(hdr, sizeof(hdr) - 1)));
        keel::discard(ts.close());

        // Conn 2: abrupt TCP drop WITHOUT sending TLS `close_notify` (simulated truncation attack!)
        auto a_abrupt = l2.accept(5000);
        if (a_abrupt.is_err()) return;
        const NativeSocket raw_fd = a_abrupt.value().native_handle();
        auto ts2_res = TlsStream::upgrade_server(move(a_abrupt.value()), sctx);
        if (ts2_res.is_err()) return;
        TlsStream ts2 = move(ts2_res.value());
        const u8 part[] = "PARTIAL_DATA";
        keel::discard(ts2.write_all(ByteRef(part, sizeof(part) - 1)));

        TcpStream borrowed = TcpStream::from_native(raw_fd);
        keel::discard(borrowed.shutdown(ShutdownMode::Both));
        keel::discard(borrowed.release_handle());

        while (!client_saw_truncation.load(MemoryOrder::Acquire)) {
            sleep_ms(5);
        }
    });
    CHECK(srv_trunc.is_ok());

    // Conn 1: Verify `LineReader::buffered_bytes()` + `consume_buffered()` + clean `close_notify`
    {
        auto tc = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), p2));
        CHECK(tc.is_ok());
        NetStream ns(move(tc.value()));
        CHECK(ns.upgrade_client_ctx(cctx, "localhost").is_ok());
        ns.set_require_close_notify(true);

        LineReader lr(512);
        String hline;
        CHECK(lr.read_line(ns, hline).value_or(false) && hline == "HTTP/1.1 101 Switching Protocols");
        CHECK(lr.read_line(ns, hline).value_or(false) && hline.empty());
        CHECK(lr.has_buffered());
        const ByteRef rem = lr.buffered_bytes();
        CHECK(rem.size() == 12u && mem_cmp(rem.data(), "RAW_WS_FRAME", 12) == 0);
        lr.consume_buffered(4);
        CHECK(lr.buffered_bytes().size() == 8u && mem_cmp(lr.buffered_bytes().data(), "WS_FRAME", 8) == 0);
        lr.consume_buffered(8);
        CHECK(!lr.has_buffered());

        u8 eof_b = 0;
        auto clean_eof = ns.read(MutByteRef(&eof_b, 1));
        CHECK(clean_eof.is_ok() && clean_eof.value() == 0u);
        CHECK(ns.received_close_notify());
    }

    // Conn 2: Verify abrupt TCP EOF without `close_notify` returns `ErrorCode::EndOfFile`!
    {
        auto tc2 = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), p2));
        CHECK(tc2.is_ok());
        NetStream ns2(move(tc2.value()));
        CHECK(ns2.upgrade_client_ctx(cctx, "localhost").is_ok());
        ns2.set_require_close_notify(true);

        u8 got_part[12]{};
        CHECK(ns2.read_exact(MutByteRef(got_part, 12)).is_ok());
        CHECK(mem_cmp(got_part, "PARTIAL_DATA", 12) == 0);

        u8 next_b = 0;
        auto trunc_res = ns2.read(MutByteRef(&next_b, 1));
        CHECK(trunc_res.is_err());
        CHECK(trunc_res.error().code == ErrorCode::EndOfFile);
        CHECK(!ns2.received_close_notify());
        client_saw_truncation.store(true, MemoryOrder::Release);
    }

    srv_trunc.value().join();
}

static void test_native_tls13_and_cross_backend() {
    // 1. Native <-> Native TLS 1.3: ALPN, SNI, Peer verify, PSK resumption, 128 KiB streaming, NoAllocScope
    set_preferred_tls_backend(TlsBackendKind::Native);
    CHECK(tls_active_backend() == TlsBackendKind::Native);
    {
        auto cert_res = generate_self_signed_cert("localhost");
        CHECK(cert_res.is_ok());
        const SelfSignedCert& cert = cert_res.value();
        CHECK(!cert.cert_pem.empty());
        CHECK(!cert.private_key_pem.empty());

        StringRef protos[] = {"ftp-data", "http/1.1"};
        TlsServerConfig scfg{};
        scfg.cert_chain_pem = cert.cert_pem.as_ref();
        scfg.private_key_pem = cert.private_key_pem.as_ref();
        scfg.alpn_protocols = ArrayRef<StringRef>(protos, 2);
        auto sctx_res = TlsServerContext::create(scfg);
        CHECK(sctx_res.is_ok());
        TlsServerContext sctx = move(sctx_res.value());

        TlsClientConfig ccfg{};
        ccfg.verify_mode = TlsVerifyMode::Peer;
        ccfg.ca_cert_pem = cert.cert_pem.as_ref();
        ccfg.alpn_protocols = ArrayRef<StringRef>(protos, 2);
        auto cctx_res = TlsClientContext::create(ccfg);
        CHECK(cctx_res.is_ok());
        TlsClientContext cctx = move(cctx_res.value());

        auto lres = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
        CHECK(lres.is_ok());
        TcpListener listener = move(lres.value());
        const u16 port = listener.local_addr().value().port;

        constexpr usize kStreamBytes = 128u * 1024u;
        Atomic<bool> srv_reused{false};
        Atomic<bool> srv_no_alloc_ok{false};

        auto srv = Thread::spawn([&listener, &sctx, &srv_reused, &srv_no_alloc_ok]() {
            // Conn 1: full 1-RTT handshake, echo small ctrl msg (so client receives NewSessionTicket), then 128 KiB under NoAllocScope
            auto a1 = listener.accept(5000);
            if (a1.is_err()) return;
            auto ts1_res = TlsStream::upgrade_server(move(a1.value()), sctx);
            if (ts1_res.is_err()) return;
            TlsStream ts1 = move(ts1_res.value());
            u8 ping[4]{};
            if (ts1.read_exact(MutByteRef(ping, 4u)).is_ok()) {
                keel::discard(ts1.write_all(ByteRef(ping, 4u)));
            }
            Array<u8> buf;
            buf.resize(kStreamBytes);
            {
                NoAllocScope guard;
                const bool rx_ok = ts1.read_exact(buf.as_mut_ref()).is_ok();
                const bool tx_ok = rx_ok && ts1.write_all(buf.as_ref()).is_ok();
                srv_no_alloc_ok.store(tx_ok, MemoryOrder::Release);
            }
            keel::discard(ts1.close());

            // Conn 2: PSK resumed handshake
            auto a2 = listener.accept(5000);
            if (a2.is_ok()) {
                auto ts2_res = TlsStream::upgrade_server(move(a2.value()), sctx);
                if (ts2_res.is_ok()) {
                    TlsStream ts2 = move(ts2_res.value());
                    srv_reused.store(ts2.is_session_reused(), MemoryOrder::Release);
                    const u8 ok_msg[] = "RESUMED";
                    keel::discard(ts2.write_all(ByteRef(ok_msg, 7u)));
                    keel::discard(ts2.close());
                }
            }

            // Conn 3: wrong hostname (client rejects)
            auto a3 = listener.accept(5000);
            if (a3.is_ok()) {
                keel::discard(TlsStream::upgrade_server(move(a3.value()), sctx));
            }
        });
        CHECK(srv.is_ok());

        // Conn 1
        auto c1_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), port));
        CHECK(c1_tcp.is_ok());
        auto ts1_res = TlsStream::upgrade_client_ctx(move(c1_tcp.value()), cctx, "localhost");
        CHECK(ts1_res.is_ok());
        TlsStream ts1 = move(ts1_res.value());
        CHECK(ts1.negotiated_alpn() == "ftp-data");
        CHECK(!ts1.is_session_reused());
        ts1.set_require_close_notify(true);

        const u8 ping[4] = {'P', 'I', 'N', 'G'};
        CHECK(ts1.write_all(ByteRef(ping, 4u)).is_ok());
        u8 pong[4]{};
        CHECK(ts1.read_exact(MutByteRef(pong, 4u)).is_ok());
        CHECK(mem_cmp(ping, pong, 4u) == 0);

        Array<u8> tx;
        tx.resize(kStreamBytes);
        for (usize i = 0u; i < kStreamBytes; ++i) tx[i] = as<u8>((i * 41u + 7u) & 0xFFu);
        Array<u8> rx;
        rx.resize(kStreamBytes);
        {
            NoAllocScope guard;
            CHECK(ts1.write_all(tx.as_ref()).is_ok());
            CHECK(ts1.read_exact(rx.as_mut_ref()).is_ok());
        }
        CHECK(mem_cmp(tx.data(), rx.data(), kStreamBytes) == 0);
        u8 eof_b = 0u;
        auto eof_r = ts1.read(MutByteRef(&eof_b, 1u));
        CHECK(eof_r.is_ok() && eof_r.value() == 0u && ts1.received_close_notify());
        auto sess = ts1.export_session();
        CHECK(sess.has_value());
        keel::discard(ts1.close());
        CHECK(srv_no_alloc_ok.load(MemoryOrder::Acquire));

        // Conn 2: PSK resumption
        auto c2_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), port));
        CHECK(c2_tcp.is_ok());
        const TlsSession* resume_ptr = sess.has_value() ? &sess.value() : nullptr;
        auto ts2_res = TlsStream::upgrade_client_ctx(move(c2_tcp.value()), cctx, "localhost", resume_ptr);
        CHECK(ts2_res.is_ok());
        TlsStream ts2 = move(ts2_res.value());
        CHECK(ts2.is_session_reused());
        u8 rmsg[7]{};
        CHECK(ts2.read_exact(MutByteRef(rmsg, 7u)).is_ok());
        CHECK(mem_cmp(rmsg, "RESUMED", 7u) == 0);
        keel::discard(ts2.close());
        CHECK(srv_reused.load(MemoryOrder::Acquire));

        // Conn 3: hostname mismatch
        auto c3_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), port));
        CHECK(c3_tcp.is_ok());
        auto bad_host = TlsStream::upgrade_client_ctx(move(c3_tcp.value()), cctx, "evil.invalid");
        CHECK(bad_host.is_err());

        // Conn 4: PSK ticket bound to "localhost" MUST NOT be offered/resumed for "evil.invalid"
        {
            Atomic<bool> cross_host_reused{false};
            auto l3_res = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
            CHECK(l3_res.is_ok());
            TcpListener l3 = move(l3_res.value());
            const u16 p3 = l3.local_addr().value().port;
            auto srv3 = Thread::spawn([&l3, &sctx, &cross_host_reused]() {
                auto a = l3.accept(5000);
                if (a.is_err()) return;
                auto ts = TlsStream::upgrade_server(move(a.value()), sctx);
                if (ts.is_ok()) {
                    cross_host_reused.store(ts.value().is_session_reused(), MemoryOrder::Release);
                    keel::discard(ts.value().close());
                }
            });
            auto c_xh_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), p3));
            CHECK(c_xh_tcp.is_ok());
            auto bad_resume = TlsStream::upgrade_client_ctx(move(c_xh_tcp.value()), cctx, "evil.invalid", resume_ptr);
            CHECK(bad_resume.is_err());
            srv3.value().join();
            CHECK(!cross_host_reused.load(MemoryOrder::Acquire));
        }

        // Conn 5: TlsServerContext::create rejects mismatched cert + private key
        {
            auto other_cert = generate_self_signed_cert("other.local");
            CHECK(other_cert.is_ok());
            if (other_cert.is_ok()) {
                TlsServerConfig bad_scfg{};
                bad_scfg.cert_chain_pem = cert.cert_pem.as_ref();
                bad_scfg.private_key_pem = other_cert.value().private_key_pem.as_ref();
                auto bad_sctx = TlsServerContext::create(bad_scfg);
                CHECK(bad_sctx.is_err() && bad_sctx.error().code == ErrorCode::InvalidArgument);
            }
        }

        // Conn 6: untrusted CA rejected
        TlsClientConfig untrusted_cfg{};
        untrusted_cfg.verify_mode = TlsVerifyMode::Peer;
        auto l2_res = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
        CHECK(l2_res.is_ok());
        TcpListener l2 = move(l2_res.value());
        const u16 p2 = l2.local_addr().value().port;
        auto srv2 = Thread::spawn([&l2, &sctx]() {
            auto a = l2.accept(5000);
            if (a.is_ok()) keel::discard(TlsStream::upgrade_server(move(a.value()), sctx));
        });
        auto c4_tcp = TcpStream::connect(SocketAddr(Ipv4Addr::loopback(), p2));
        CHECK(c4_tcp.is_ok());
        auto bad_ca = TlsStream::upgrade_client(move(c4_tcp.value()), "localhost", untrusted_cfg);
        CHECK(bad_ca.is_err());
        srv2.value().join();
        srv.value().join();
    }

    // 2. Cross-backend interop on Windows: Schannel Client <-> Native PEM TLS 1.3 Server
#if defined(_WIN32)
    set_preferred_tls_backend(TlsBackendKind::Native);
    auto cert_res = generate_self_signed_cert("localhost");
    CHECK(cert_res.is_ok());
    const SelfSignedCert& cert = cert_res.value();

    StringRef protos[] = {"http/1.1"};
    TlsServerConfig scfg{};
    scfg.cert_chain_pem = cert.cert_pem.as_ref();
    scfg.private_key_pem = cert.private_key_pem.as_ref();
    scfg.alpn_protocols = ArrayRef<StringRef>(protos, 1);
    auto sctx_res = TlsServerContext::create(scfg);
    CHECK(sctx_res.is_ok());
    TlsServerContext sctx = move(sctx_res.value());

    set_preferred_tls_backend(TlsBackendKind::None);
    if (tls_active_backend() == TlsBackendKind::Schannel) {
        auto lres = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
        CHECK(lres.is_ok());
        TcpListener listener = move(lres.value());
        const u16 port = listener.local_addr().value().port;
        auto srv = Thread::spawn([&listener, &sctx]() {
            auto a = listener.accept(5000);
            if (a.is_err()) return;
            auto ts_res = TlsStream::upgrade_server(move(a.value()), sctx);
            if (ts_res.is_err()) return;
            TlsStream ts = move(ts_res.value());
            u8 buf[32]{};
            auto r = ts.read(MutByteRef(buf, sizeof(buf)));
            if (r.is_ok() && r.value() > 0u) {
                keel::discard(ts.write_all(ByteRef(buf, r.value())));
            }
            keel::discard(ts.close());
        });
        CHECK(srv.is_ok());

        TlsClientConfig ccfg{};
        ccfg.verify_mode = TlsVerifyMode::Peer;
        ccfg.ca_cert_pem = cert.cert_pem.as_ref();
        ccfg.min_version = TlsVersion::Tls1_3;
        ccfg.alpn_protocols = ArrayRef<StringRef>(protos, 1);
        auto c_res = TlsStream::connect("localhost", port, ccfg);
        CHECK(c_res.is_ok());
        if (c_res.is_ok()) {
            TlsStream c = move(c_res.value());
            const u8 msg[] = "SCHANNEL_TO_NATIVE_TLS13";
            CHECK(c.write_all(ByteRef(msg, sizeof(msg) - 1u)).is_ok());
            u8 echo[sizeof(msg) - 1u]{};
            CHECK(c.read_exact(MutByteRef(echo, sizeof(echo))).is_ok());
            CHECK(mem_cmp(msg, echo, sizeof(echo)) == 0);
            keel::discard(c.close());
        }
        srv.value().join();
    }
#endif
    set_preferred_tls_backend(TlsBackendKind::None);
}

static i32 run_cli_tls_serve(StringRef cert_out, StringRef port_file) {
    auto cert_res = generate_self_signed_cert("localhost");
    if (cert_res.is_err()) return 2;
    const SelfSignedCert& cert = cert_res.value();
    if (fs_write_text(cert_out, cert.cert_pem.as_ref()).is_err()) return 3;

    StringRef alpn[] = {"keel-rpc", "http/1.1"};
    TlsServerConfig scfg{};
    scfg.cert_chain_pem = cert.cert_pem.as_ref();
    scfg.private_key_pem = cert.private_key_pem.as_ref();
    scfg.pkcs12_der = cert.pkcs12_der.as_ref();
    scfg.alpn_protocols = ArrayRef<StringRef>(alpn, 2);

    auto sctx_res = TlsServerContext::create(scfg);
    if (sctx_res.is_err()) return 4;
    TlsServerContext sctx = move(sctx_res.value());

    auto lres = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
    if (lres.is_err()) return 5;
    TcpListener listener = move(lres.value());

    String ptxt;
    format_into(ptxt, "{}\n", as<u32>(listener.local_addr().value().port));
    if (fs_write_text_atomic(port_file, ptxt.as_ref()).is_err()) return 6;

    auto ares = listener.accept(10000);
    if (ares.is_err()) return 7;
    NetStream ns(move(ares.value()));
    if (ns.upgrade_server(sctx).is_err()) return 8;
    ns.set_require_close_notify(true);

    if (ns.negotiated_alpn() != "keel-rpc") return 9;

    u8 hdr[4]{};
    if (ns.read_exact(MutByteRef(hdr, 4)).is_err()) return 10;
    const usize msg_len = (as<usize>(hdr[0]) << 24u) | (as<usize>(hdr[1]) << 16u) |
                          (as<usize>(hdr[2]) << 8u) | as<usize>(hdr[3]);
    Array<u8> payload;
    payload.resize(msg_len);
    if (ns.read_exact(payload.as_mut_ref()).is_err()) return 11;
    if (ns.write_all(payload.as_ref()).is_err()) return 12;

    u8 eof_probe = 0;
    auto eof_res = ns.read(MutByteRef(&eof_probe, 1));
    if (eof_res.is_err() || eof_res.value() != 0u || !ns.received_close_notify()) return 13;
    keel::discard(ns.close());
    return 0;
}

static i32 run_cli_tls_client(StringRef host, u16 port, StringRef ca_file) {
    StringRef alpn[] = {"keel-rpc", "http/1.1"};
    TlsClientConfig ccfg{};
    ccfg.verify_mode = TlsVerifyMode::Peer;
    ccfg.ca_cert_file = ca_file;
    ccfg.alpn_protocols = ArrayRef<StringRef>(alpn, 2);

    auto ts_res = TlsStream::connect(host, port, ccfg);
    if (ts_res.is_err()) return 20;
    TlsStream ts = move(ts_res.value());
    ts.set_require_close_notify(true);
    if (ts.negotiated_alpn() != "keel-rpc") return 21;

    constexpr usize kLen = 200 * 1024;
    u8 hdr[4] = {
        as<u8>((kLen >> 24u) & 0xFFu),
        as<u8>((kLen >> 16u) & 0xFFu),
        as<u8>((kLen >> 8u) & 0xFFu),
        as<u8>(kLen & 0xFFu),
    };
    Array<u8> tx;
    tx.resize(kLen);
    for (usize i = 0; i < tx.size(); ++i) {
        tx[i] = as<u8>((i * 67u + 13u) & 0xFFu);
    }
    if (ts.write_all(ByteRef(hdr, 4)).is_err()) return 22;
    if (ts.write_all(tx.as_ref()).is_err()) return 23;

    Array<u8> rx;
    rx.resize(tx.size());
    if (ts.read_exact(rx.as_mut_ref()).is_err()) return 24;
    u8 probe = 0;
    auto eof_res = ts.read(MutByteRef(&probe, 1));
    if (eof_res.is_err() || eof_res.value() != 0u || !ts.received_close_notify()) return 25;
    if (mem_cmp(tx.data(), rx.data(), tx.size()) != 0) return 26;
    keel::discard(ts.close());
    return 0;
}

} // namespace

int main(int argc, char** argv) { // keel-lint: ignore
    if (argc == 4 && StringRef(argv[1]) == "--tls-serve") {
        return run_cli_tls_serve(StringRef(argv[2]), StringRef(argv[3]));
    }
    if (argc == 5 && StringRef(argv[1]) == "--tls-client") {
        u16 port = 0;
        const StringRef pstr(argv[3]);
        u32 pval = 0;
        for (usize i = 0; i < pstr.size(); ++i) pval = pval * 10u + as<u32>(pstr[i] - '0');
        port = as<u16>(pval);
        return run_cli_tls_client(StringRef(argv[2]), port, StringRef(argv[4]));
    }

    test_addresses_and_dns();
    test_uri_parser();
    test_tcp_poll_wake_and_cancel();
    test_tls_starttls_alpn_and_session_resumption();
    test_native_tls13_and_cross_backend();

    if (g_tests_failed == 0) {
        keel::println("ALL {} CHECKS PASSED!", g_tests_run);
        return 0;
    }
    keel::eprintln("{} / {} CHECKS FAILED!", g_tests_failed, g_tests_run);
    return 1;
}
