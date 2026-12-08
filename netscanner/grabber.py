"""Banner grabbing with passive listening, active probing, and SSL/TLS fallback."""

from __future__ import annotations

import socket
import ssl


class BannerGrabber:
    """Read service banners from an already-connected TCP socket."""

    def __init__(self, timeout: float = 1.5) -> None:
        self.timeout = timeout

    def grab(self, sock: socket.socket, target: str, port: int) -> str:
        """Attempt to grab a banner from an open socket.

        The socket is always closed before returning.

        Args:
            sock: Connected TCP socket.
            target: Original target hostname/IP (used for HTTP Host and SNI).
            port: Target port.

        Returns:
            Decoded banner text, or empty string if nothing could be read.
        """
        try:
            sock.settimeout(self.timeout)

            # Ports that commonly speak TLS first.
            if port in (443, 8443):
                banner = self._grab_tls_on_socket(sock, target)
                if banner:
                    return self._clean(banner)
                return ""

            # Stage 1: passive listening.
            banner = self._recv(sock)
            if banner:
                return self._clean(banner)

            # Stage 2: active probing.
            banner = self._active_probe(sock, target)
            if banner:
                # Stage 3: TLS fallback if response looks like a TLS handshake/error.
                if self._looks_like_tls_handshake(banner):
                    tls_banner = self._grab_tls_new_connection(target, port)
                    if tls_banner:
                        return self._clean(tls_banner)
                return self._clean(banner)

            # No response to plain probes: try TLS fallback as a last resort.
            tls_banner = self._grab_tls_new_connection(target, port)
            if tls_banner:
                return self._clean(tls_banner)
            return ""

        except (ssl.SSLError, OSError, socket.timeout):
            return ""
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _recv(self, sock: socket.socket, size: int = 4096) -> bytes:
        """Receive up to size bytes, returning b'' on timeout/empty/close."""
        try:
            data = sock.recv(size)
            return data or b""
        except (socket.timeout, TimeoutError, ssl.SSLError, OSError):
            return b""

    def _sendall_safe(self, sock: socket.socket, payload: bytes) -> bool:
        """Send payload, returning False on any socket error."""
        try:
            sock.sendall(payload)
            return True
        except (socket.timeout, TimeoutError, ssl.SSLError, OSError):
            return False

    def _http_head_payload(self, target: str) -> bytes:
        return (
            b"HEAD / HTTP/1.1\r\nHost: "
            + target.encode("utf-8", errors="ignore")
            + b"\r\nUser-Agent: netscanner/1.0\r\nConnection: close\r\n\r\n"
        )

    def _active_probe(self, sock: socket.socket, target: str) -> bytes:
        """Send HTTP HEAD then generic newline probe to elicit a banner."""
        # HTTP/HEAD probe
        if self._sendall_safe(sock, self._http_head_payload(target)):
            data = self._recv(sock)
            if data:
                return data

        # Generic trigger
        if self._sendall_safe(sock, b"\r\n\r\n"):
            data = self._recv(sock)
            if data:
                return data

        return b""

    def _grab_tls_on_socket(self, sock: socket.socket, target: str) -> bytes:
        """Wrap an existing connected socket with TLS and send an HTTP HEAD request."""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        try:
            tls_sock = context.wrap_socket(sock, server_hostname=target)
        except (ssl.SSLError, OSError, socket.timeout):
            return b""

        try:
            tls_sock.settimeout(self.timeout)
            if not self._sendall_safe(tls_sock, self._http_head_payload(target)):
                return self._recv(tls_sock)
            return self._recv(tls_sock)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass

    def _grab_tls_new_connection(self, target: str, port: int) -> bytes:
        """Open a new TLS connection for fallback probing."""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        try:
            sock = socket.create_connection((target, port), timeout=self.timeout)
            sock.settimeout(self.timeout)
            tls_sock = context.wrap_socket(sock, server_hostname=target)
            tls_sock.settimeout(self.timeout)
            if not self._sendall_safe(tls_sock, self._http_head_payload(target)):
                return self._recv(tls_sock)
            return self._recv(tls_sock)
        except (ssl.SSLError, OSError, socket.timeout):
            return b""
        finally:
            # tls_sock.close() also closes the underlying socket.
            try:
                if tls_sock is not None:
                    tls_sock.close()
                elif sock is not None:
                    sock.close()
            except OSError:
                pass

    @staticmethod
    def _looks_like_tls_handshake(data: bytes) -> bool:
        """Heuristic: TLS record starts with 0x15/0x16/0x17 and version bytes."""
        if len(data) < 3:
            return False
        return data[0] in (0x15, 0x16, 0x17) and data[1] == 0x03 and data[2] in (0x00, 0x01, 0x02, 0x03, 0x04)

    @staticmethod
    def _clean(data: bytes) -> str:
        """Decode bytes to a clean string."""
        return data.decode("utf-8", errors="ignore").strip()
