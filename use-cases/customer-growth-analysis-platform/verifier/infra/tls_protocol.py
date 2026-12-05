"""Wire probes used only by the standard runner's real TLS scenario."""
from __future__ import annotations

import http.client
import socket
import struct
from contextlib import contextmanager


def receive(connection, size):
    result = bytearray()
    while len(result) < size:
        chunk = connection.recv(size - len(result))
        if not chunk:
            raise AssertionError("peer closed before completing its protocol response")
        result.extend(chunk)
    return bytes(result)


@contextmanager
def tls_connection(port, hostname, context, *, postgres=False):
    with socket.create_connection(("127.0.0.1", port), timeout=8) as connection:
        if postgres:
            connection.sendall(struct.pack("!II", 8, 80877103))
            assert receive(connection, 1) == b"S", "PostgreSQL rejected SSL negotiation"
        with context.wrap_socket(connection, server_hostname=hostname) as secure:
            yield secure


def https_response(
    port, hostname, path, context, *, method="GET", body=None, host_header=None
):
    with tls_connection(port, hostname, context) as secure:
        certificate = secure.getpeercert(binary_form=True)
        client = http.client.HTTPConnection(hostname, port, timeout=8)
        client.sock = secure
        try:
            headers = {"Host": host_header or hostname}
            if body is not None:
                headers["Content-Type"] = "application/json"
            client.request(method, path, body=body, headers=headers)
            response = client.getresponse()
            payload = response.read(1_048_576)
            return response.status, dict(response.getheaders()), payload, certificate
        finally:
            client.close()


def plaintext_response(port, payload):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
            connection.sendall(payload)
            return connection.recv(4096)
    except (ConnectionError, TimeoutError, socket.timeout):
        return b""


def postgres_plaintext_rejection(port):
    fields = b"user\x00postgres\x00database\x00postgres\x00\x00"
    startup = struct.pack("!II", len(fields) + 8, 196608) + fields
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(startup)
        assert (
            receive(connection, 1) == b"E"
        ), "plaintext PostgreSQL reached authentication"
        size = struct.unpack("!I", receive(connection, 4))[0]
        assert 4 <= size <= 65_536
        response = receive(connection, size - 4)
        assert b"no encryption" in response or b"SSL off" in response, response.decode(
            errors="replace"
        )
