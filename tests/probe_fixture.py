import concurrent.futures
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from pathlib import Path


def answer(query, flags=0x8180, address=True, wrong_id=False):
    assert query[12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"
    ident = int.from_bytes(query[:2], "big") ^ int(wrong_id)
    header = struct.pack("!6H", ident, flags, 1, int(address), 0, 0)
    record = bytes.fromhex("c00c000100010000003c0004c0000201") if address else b""
    return header + query[12:] + record


def receive_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError("connection closed before the DNS frame")
        data += chunk
    return data


def request(port, server="127.0.0.1", timeout=1400, ca=None, success=True):
    args = ["./build/tests", "--probe", server, str(port), str(timeout)]
    if ca:
        args.append(str(ca))
    result = subprocess.run(args, text=True, capture_output=True, timeout=5)
    if success:
        assert result.returncode == 0, (args, result)
    else:
        assert result.returncode == 1 and result.stdout.strip(), (args, result)
    return result.stdout.strip()


def loopback(kind, family=socket.AF_INET):
    sock = socket.socket(family, kind)
    sock.settimeout(3)
    sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    return sock


def datagram(callback, success, *, family=socket.AF_INET, timeout=1400):
    with loopback(socket.SOCK_DGRAM, family) as udp, concurrent.futures.ThreadPoolExecutor(1) as pool:
        def serve():
            query, peer = udp.recvfrom(1024)
            reply = callback(query)
            if reply:
                udp.sendto(reply, peer)

        future = pool.submit(serve)
        server = "::1" if family == socket.AF_INET6 else "127.0.0.1"
        result = request(udp.getsockname()[1], server, timeout, success=success)
        future.result()
        return result


def dns_frame(conn):
    size = int.from_bytes(receive_exact(conn, 2), "big")
    response = answer(receive_exact(conn, size))
    frame = struct.pack("!H", len(response)) + response
    conn.sendall(frame[:3])
    conn.sendall(frame[3:])


def truncation():
    with loopback(socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        port = tcp.getsockname()[1]
        udp.bind(("127.0.0.1", port))
        udp.settimeout(3)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            def serve():
                query, peer = udp.recvfrom(1024)
                udp.sendto(answer(query, flags=0x8380, address=False), peer)
                conn, _ = tcp.accept()
                with conn:
                    conn.settimeout(2)
                    dns_frame(conn)

            future = pool.submit(serve)
            request(port)
            future.result()


def tls():
    with tempfile.TemporaryDirectory() as temporary:
        cert, key = (Path(temporary) / name for name in ("cert.pem", "key.pem"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=dns.example", "-addext", "subjectAltName=DNS:dns.example",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        names = []
        context.sni_callback = lambda _conn, server_name, _ctx: names.append(server_name)

        for name, trusted, passed in (("dns.example", True, True), ("other.example", True, False),
                                      ("dns.example", False, False)):
            with loopback(socket.SOCK_STREAM) as tcp, concurrent.futures.ThreadPoolExecutor(1) as pool:
                def serve():
                    conn, _ = tcp.accept()
                    with conn:
                        conn.settimeout(2)
                        try:
                            with context.wrap_socket(conn, server_side=True) as secure:
                                dns_frame(secure)
                        except (ssl.SSLError, EOFError):
                            if passed:
                                raise

                future = pool.submit(serve)
                request(tcp.getsockname()[1], f"127.0.0.1#{name}", ca=cert if trusted else None, success=passed)
                future.result()
        assert names == ["dns.example", "other.example", "dns.example"], names


datagram(answer, True)
datagram(answer, True, family=socket.AF_INET6)
datagram(lambda query: answer(query, wrong_id=True), False)
datagram(lambda query: answer(query, flags=0x8183, address=False), False)
datagram(lambda query: answer(query, address=False), False)
datagram(lambda query: answer(query)[:-1], False)
datagram(lambda _query: time.sleep(0.25), False, timeout=100)
truncation()
tls()
print("PASS loopback UDP IPv4/IPv6, malformed data, timeout, TCP fallback and authenticated TLS/SNI")
