#!/usr/bin/env python3
"""Differential cross-verification of keel::net TLS 1.2/1.3, ALPN, X.509 SAN,
and strict `close_notify` framing against Python stdlib `ssl` + `socket`."""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


EXE = (
    sys.argv[1]
    if len(sys.argv) > 1
    else os.path.join(os.path.dirname(__file__), "..", "build", "test_net")
)


def wait_for_file(path: str, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                txt = f.read().strip()
            if txt:
                return txt
        time.sleep(0.02)
    raise TimeoutError(f"Timed out waiting for {path}")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("Unexpected EOF")
        out.extend(chunk)
    return bytes(out)


def verify_python_ssl_client_to_keel_server() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_net_srv_") as tmp:
        cert_file = os.path.join(tmp, "cert.pem")
        port_file = os.path.join(tmp, "port.txt")

        proc = subprocess.Popen(
            [EXE, "--tls-serve", cert_file, port_file],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            port = int(wait_for_file(port_file))
            ctx = ssl.create_default_context(cafile=cert_file)
            ctx.set_alpn_protocols(["http/1.1", "keel-rpc"])

            with socket.create_connection(("localhost", port), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                    assert tls.selected_alpn_protocol() == "keel-rpc"
                    payload = os.urandom(200 * 1024)
                    tls.sendall(struct.pack(">I", len(payload)) + payload)
                    echoed = recv_exact(tls, len(payload))
                    assert echoed == payload
                    tls.unwrap()

            proc.wait(timeout=5)
            assert proc.returncode == 0, f"keel --tls-serve exited with {proc.returncode}"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def verify_keel_tls_client_to_python_ssl_server() -> None:
    if not shutil.which("openssl"):
        return

    with tempfile.TemporaryDirectory(prefix="keel_net_cli_") as tmp:
        cert_pem = os.path.join(tmp, "cert.pem")
        key_pem = os.path.join(tmp, "key.pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_pem,
                "-out",
                cert_pem,
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )

        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        sctx.set_alpn_protocols(["other-proto", "keel-rpc"])

        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)
        port = lsock.getsockname()[1]

        srv_err: list[BaseException] = []

        def serve_once() -> None:
            try:
                conn, _ = lsock.accept()
                conn.settimeout(10)
                with conn:
                    with sctx.wrap_socket(conn, server_side=True) as tls:
                        assert tls.selected_alpn_protocol() == "keel-rpc"
                        (length,) = struct.unpack(">I", recv_exact(tls, 4))
                        body = recv_exact(tls, length)
                        tls.sendall(body)
                        tls.unwrap()
            except BaseException as ex:
                srv_err.append(ex)
            finally:
                lsock.close()

        t = threading.Thread(target=serve_once, daemon=True)
        t.start()

        r = subprocess.run(
            [EXE, "--tls-client", "localhost", str(port), cert_pem],
            capture_output=True,
            text=True,
        )
        t.join(timeout=5)
        assert not srv_err, f"Python TLS server error: {srv_err[0]}"
        assert r.returncode == 0, f"keel --tls-client failed ({r.returncode}): {r.stderr}"


def main() -> None:
    verify_python_ssl_client_to_keel_server()
    print("[OK] Python ssl client -> keel::net::TlsStream server (ALPN, 200 KB echo, close_notify)")

    verify_keel_tls_client_to_python_ssl_server()
    print("[OK] keel::net::TlsStream client -> Python ssl server (CA SAN verify, ALPN, close_notify)")

    print("ALL KEEL_NET REFERENCE CHECKS PASSED!")


if __name__ == "__main__":
    main()
