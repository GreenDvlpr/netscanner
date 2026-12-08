"""Utility helpers for target resolution and port parsing."""

from __future__ import annotations

import socket


def resolve_target(target: str) -> str:
    """Resolve a hostname or IP address to an IPv4 address.

    Args:
        target: Hostname or IPv4 address.

    Returns:
        Resolved IPv4 address as a string.

    Raises:
        ValueError: If the target is empty or cannot be resolved.
    """
    if not target or not target.strip():
        raise ValueError("Hedef boş olamaz.")

    target = target.strip()
    try:
        # getaddrinfo enforces DNS resolution and validates the address.
        infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Hedef çözümlenemedi: {target!r} ({exc})") from exc

    if not infos:
        raise ValueError(f"Hedef için IPv4 adresi bulunamadı: {target!r}")

    return infos[0][4][0]


def parse_ports(port_str: str) -> list[int]:
    """Parse a port specification into a sorted list of unique port numbers.

    Supported formats:
        "80"
        "1-1024"
        "22,80,443,8000-8080"

    Args:
        port_str: Port specification string.

    Returns:
        Sorted list of unique port numbers within 1-65535.

    Raises:
        ValueError: If the input is empty or no valid ports are found.
    """
    if not port_str or not str(port_str).strip():
        raise ValueError("Port belirtimi boş olamaz.")

    ports: set[int] = set()
    tokens = str(port_str).replace(" ", "").split(",")

    for token in tokens:
        if not token:
            continue
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(f"Geçersiz port aralığı: {token!r}")
            try:
                start = int(parts[0])
                end = int(parts[1])
            except ValueError as exc:
                raise ValueError(f"Geçersiz port aralığı: {token!r}") from exc
            if start > end:
                raise ValueError(f"Geçersiz port aralığı (başlangıç > bitiş): {token!r}")
            for port in range(start, end + 1):
                if 1 <= port <= 65535:
                    ports.add(port)
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise ValueError(f"Geçersiz port numarası: {token!r}") from exc
            if 1 <= port <= 65535:
                ports.add(port)

    if not ports:
        raise ValueError("Geçerli port bulunamadı (1-65535 aralığında olmalı).")

    return sorted(ports)
