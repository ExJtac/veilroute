"""HTTP and optional verified TLS entirely inside an authenticated onion stream."""

import http.client
import io
import ssl


class Reader(io.RawIOBase):
    def __init__(self, stream):
        self.stream = stream
        self.pending = b""

    def readable(self):
        return True

    def readinto(self, out):
        if not self.pending:
            self.pending = self.stream.receive()
        n = min(len(out), len(self.pending))
        out[:n], self.pending = self.pending[:n], self.pending[n:]
        return n


class ResponseSocket:
    def __init__(self, stream):
        self.stream = stream

    def makefile(self, mode):
        return io.BufferedReader(Reader(self.stream))


def request(stream, message, limit):
    stream.sendall(message)
    try:
        with http.client.HTTPResponse(ResponseSocket(stream)) as response:
            response.begin()
            if not 200 <= response.status < 300:
                raise ConnectionError(f"Onion HTTP peer returned {response.status}")
            length = response.length
            if length is not None and length > limit:
                raise ValueError("Onion HTTP response exceeds the requested size limit")
            body = response.read(limit + 1)
            if len(body) > limit:
                raise ValueError("Onion HTTP response exceeds the requested size limit")
            if length is not None and len(body) != length:
                raise ConnectionError("Incomplete onion HTTP response")
            return body
    except http.client.HTTPException as error:
        raise ConnectionError("Invalid or incomplete onion HTTP response") from error


class ServiceTLS:
    def __init__(self, stream, hostname):
        self.stream = stream
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=hostname)
        try:
            self.drive(self.tls.do_handshake)
        except ssl.SSLCertVerificationError as error:
            raise ConnectionError("Onion HTTPS certificate verification failed") from error

    def flush(self):
        while self.outgoing.pending:
            self.stream.sendall(self.outgoing.read())

    def drive(self, operation, *args):
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantReadError:
                self.flush()
                data = self.stream.receive()
                if data:
                    self.incoming.write(data)
                elif not self.incoming.eof:
                    self.incoming.write_eof()
                else:
                    raise ConnectionError("Truncated onion TLS connection")
            except ssl.SSLWantWriteError:
                self.flush()
            else:
                self.flush()
                return result

    def sendall(self, data):
        while data:
            used = self.drive(self.tls.write, data)
            data = data[used:]

    def receive(self):
        return self.drive(self.tls.read, 16384)
