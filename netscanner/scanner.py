"""Multi-threaded TCP port scanner."""

from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

try:
    from analyzer import BannerAnalyzer
    from grabber import BannerGrabber
except ImportError:
    from .analyzer import BannerAnalyzer
    from .grabber import BannerGrabber


class PortScanner:
    """Scan TCP ports concurrently and grab service banners."""

    def __init__(
        self,
        timeout: float = 1.5,
        analyzer: BannerAnalyzer | None = None,
    ) -> None:
        self.timeout = timeout
        self.analyzer = analyzer or BannerAnalyzer()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()

    def stop(self) -> None:
        """Request a graceful stop of ongoing scan work."""
        self._stop_event.set()

    def scan(
        self,
        ip: str,
        ports: list[int],
        workers: int = 100,
        target: str | None = None,
        on_result: Callable[[dict[str, str | int]], None] | None = None,
    ) -> list[dict[str, str | int]]:
        """Scan ports on the given IP.

        Args:
            ip: Resolved IPv4 address to connect to.
            ports: List of port numbers to scan.
            workers: Maximum number of concurrent threads.
            target: Original target name (used for Host/SNI). Defaults to ip.
            on_result: Optional callback invoked for each open port result.

        Returns:
            List of result dictionaries for open ports.
        """
        if target is None:
            target = ip

        results: list[dict[str, str | int]] = []
        max_workers = max(1, min(workers, len(ports) if ports else 1))

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_port = {
                executor.submit(self._scan_port, ip, port, target): port
                for port in ports
            }

            try:
                for future in as_completed(future_to_port):
                    if self._stop_event.is_set():
                        break
                    try:
                        result = future.result()
                    except Exception:
                        # A single port failure must not crash the whole scan.
                        continue
                    if result is None:
                        continue

                    with self._lock:
                        results.append(result)
                        if on_result is not None:
                            on_result(result)
            except KeyboardInterrupt:
                self.stop()
                # Cancel pending futures; running ones will finish on their own.
                for future in future_to_port:
                    future.cancel()
                raise

        results.sort(key=lambda item: int(item["port"]))
        return results

    def _scan_port(self, ip: str, port: int, target: str) -> dict[str, str | int] | None:
        """Scan a single port. Returns result dict for open ports, else None."""
        if self._stop_event.is_set():
            return None

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            # connect_ex avoids raising on common connection failures.
            status = sock.connect_ex((ip, port))
            if status != 0:
                try:
                    sock.close()
                except OSError:
                    pass
                return None

            # Port is open: hand off the connected socket to the grabber.
            grabber = BannerGrabber(timeout=self.timeout)
            banner = grabber.grab(sock, target, port)
            # grabber is responsible for closing the socket.

            analysis = self.analyzer.analyze(banner)
            service = analysis.get("service", "Bilinmiyor")
            product = analysis.get("product", "Bilinmiyor")
            version = analysis.get("version", "-")

            display_version = self._format_version(product, version)

            return {
                "port": port,
                "state": "open",
                "service": service,
                "product": product,
                "version": version,
                "display_version": display_version,
                "banner": banner,
            }
        except (OSError, socket.timeout):
            try:
                sock.close()
            except OSError:
                pass
            return None

    @staticmethod
    def _format_version(product: str, version: str) -> str:
        """Format product/version for display."""
        if not version or version == "-":
            return product if product and product != "Bilinmiyor" else "-"
        if product and product != "Bilinmiyor":
            # Avoid duplicating product name if version already contains it.
            if product.lower() in version.lower():
                return version
            return f"{product} {version}"
        return version
