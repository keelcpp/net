# net

**keel_net** (`keel::net`) is a lightweight, zero-build-dependency C++20 cross-platform networking and TLS 1.2/1.3 library for the `keelcpp` ecosystem, licensed under **0BSD**.

## Modules

| Header | Contents |
| :--- | :--- |
| `keel/net/addr.h` | `Ipv4Addr`, `Ipv6Addr` (RFC 5952), `IpAddr`, `SocketAddr`, DNS `resolve_host` |
| `keel/net/uri.h` | Zero-copy RFC 3986 `UriView` (`parse_uri`), `percent_encode`, `percent_decode` |
| `keel/net/poll.h` | `PollItem`, `poll_sockets`, cross-thread `WakePipe` |
| `keel/net/tcp.h` | `TcpStream`, `TcpListener` with monotonic deadlines and `Atomic<bool>` cancellation |
| `keel/net/tls.h` | Client & server `TlsStream`, STARTTLS upgrade, TLS 1.2/1.3 session resumption, SNI, ALPN, `generate_self_signed_cert` |
| `keel/net/stream.h` | Flat `NetStream` (`TcpStream` / `TlsStream`) and bounded `LineReader` |

## Building & Running Tests

```bash
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

Zero-Clause BSD ([0BSD](LICENSE)).
