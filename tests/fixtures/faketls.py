"""TLS servers in memory: real certificates, real handshakes and real validation, without a socket.

`Servers(monkeypatch, folder)` answers every `socket.create_connection` of the test. Keys and certificates are made for the
test and thrown away with it. A host nobody added cannot be reached."""

import datetime as dt
import http.client
import io
import ipaddress
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class Authority:
    """A CA such as a vCenter's: it signs the certificates it is asked for."""

    def __init__(self, cn="VMCA"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cert = self._build(_name(cn), self.key.public_key(), _name(cn), ca=True)

    def _build(self, subject, public_key, issuer, *, ca, names=(), ended=False):
        now = dt.datetime.now(dt.UTC) - dt.timedelta(days=10 if ended else 0)
        usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                               "encipher_only", "decipher_only"), False)
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public_key)
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(hours=1))
             .not_valid_after(now + dt.timedelta(days=9))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, **usage), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False))
        if names:
            b = b.add_extension(x509.SubjectAlternativeName([_san(n) for n in names]), critical=False)
        return b.sign(self.key, hashes.SHA256())

    @property
    def pem(self):
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    def issue(self, *names, ended=False):
        key = ec.generate_private_key(ec.SECP256R1())
        return self._build(_name(names[0]), key.public_key(), self.cert.subject, ca=False, names=names, ended=ended), key


def _san(name):
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


class Servers:
    def __init__(self, monkeypatch, folder):
        self.folder, self.contexts, self.certs = folder, {}, {}
        self.answers = {}  # (host, port) -> HTTP response bytes, or a function of the request bytes
        self.requests = []  # (host, port, request bytes) that arrived over a finished handshake
        real = ssl.SSLContext.wrap_socket

        def wrap(ctx, sock, *args, server_hostname=None, **kwargs):
            if isinstance(sock, _Wire):
                return _Tls(self, sock, ctx, server_hostname)
            return real(ctx, sock, *args, server_hostname=server_hostname, **kwargs)

        def connect(conn):  # http.client's own two announce network use, and there is none
            conn.sock = conn._context.wrap_socket(self._connect((conn.host, conn.port)), server_hostname=conn.host)

        def send(conn, data):
            if conn.sock is None:
                conn.connect()
            conn.sock.sendall(data)

        monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
        monkeypatch.setattr(socket, "create_connection", lambda address, *a, **k: self._connect(address))
        monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
        monkeypatch.setattr(http.client.HTTPSConnection, "send", send)

    def present(self, host, issued, port=443):
        """From now on this server has this certificate, as Authority.issue gives it."""
        cert, key = issued
        path = self.folder / f"server-{cert.serial_number}.pem"
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(path)
        self.contexts[host, port], self.certs[host, port] = ctx, cert

    def _connect(self, address):
        if address not in self.contexts:
            raise OSError(f"no server at {address}")
        return _Wire(address)


class _Wire:
    def __init__(self, address):
        self.address = address

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def setsockopt(self, *a):
        pass

    def close(self):
        pass


class _Tls:
    def __init__(self, servers, wire, ctx, name):
        self.servers, self.address = servers, wire.address
        up, down = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = ctx.wrap_bio(down, up, server_hostname=name)
        self.server = servers.contexts[wire.address].wrap_bio(up, down, server_side=True)
        waiting = {self.client, self.server}
        for _round in range(10):
            for side in (self.client, self.server):  # the client first: its failed check is what a caller sees
                if side in waiting:
                    try:
                        side.do_handshake()
                        waiting.discard(side)
                    except ssl.SSLWantReadError:
                        pass
            if not waiting:
                break

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def getpeercert(self, binary_form=False):
        return self.client.getpeercert(binary_form)

    def sendall(self, data):
        self.client.write(data)
        got = b""
        while len(got) < len(data):
            got += self.server.read(2**16)
        last = self.servers.requests[-1] if self.servers.requests else None
        if last and last[2] is self:
            last[3].extend(got)
        else:
            self.servers.requests.append((*self.address, self, bytearray(got)))

    def makefile(self, *a, **k):
        said = self.servers.answers.get(self.address, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        return io.BytesIO(said(bytes(self.servers.requests[-1][3])) if callable(said) else said)

    def close(self):
        pass


def answer(body=b"", status="200 OK"):
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
