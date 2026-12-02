# keel_net Specification

`keel_net` (`keel::net`) is the zero-dependency cross-platform networking and TLS foundation library for the `keelcpp` ecosystem (powering `keel::ftp`, and designed directly for upcoming `keel::http` and `keel::ws`).

## Design Goals

1. **Featherweight Pure Headers**: Every public header (`include/keel/net/*.h`) is ~100–240 lines, includes zero STL or OS socket headers (`<sys/socket.h>`, `<winsock2.h>`, `<openssl/ssl.h>` never leak), and compiles cleanly under `-fno-exceptions -fno-rtti`.
2. **Zero Build-Time Third-Party Dependencies**:
   - **TCP & Multiplexing**: Native POSIX (`socket`, `poll`, `getaddrinfo`, `pipe`) on Linux/macOS/BSD and native Win32 (`Winsock2`, `WSAPoll`, lazy atomic `WSAStartup` with zero static constructors) on Windows.
   - **TLS 1.2 / 1.3 (Client & Server)**:
     - **Linux / BSD**: Dynamic loading of system `libssl.so.3` + `libcrypto.so.3` via `keel::DynLib` using memory `BIO` buffers (compiles with zero `-dev` headers installed and preserves `0BSD` licensing).
     - **Windows**: Native OS **SChannel / SSPI** (`secur32`, `crypt32`, `ncrypt`) over stream buffers.
     - **macOS**: Native **Security.framework** (`SecureTransport`) with OpenSSL `DynLib` fallback.
3. **Protocol-Grade TLS Capabilities**:
   - In-place `TcpStream` -> `TlsStream` upgrade (`upgrade_client` / `upgrade_server`) for Explicit FTPS (`AUTH TLS`) and HTTP `CONNECT` tunnels.
   - Clean `close_notify` framing and `downgrade_to_tcp` (`CCC`).
   - Client & server **TLS session resumption** (`TlsSession`, including TLS 1.3 post-handshake `NewSessionTicket` capture) required by modern FTPS `PROT P` servers.
   - **SNI** and **ALPN** negotiation ready for HTTPS / HTTP/2 / WebSockets.
   - Ephemeral X.509v3 self-signed certificate generation (`generate_self_signed_cert`) for embedded servers and hermetic testing.
4. **Deadlines & Cooperative Cancellation**:
   - Every blocking operation (`connect`, `accept`, `read`, `write`, TLS handshake) enforces monotonic timeouts and polls `const Atomic<bool>*` / `WakePipe` for instant non-hanging shutdown.
