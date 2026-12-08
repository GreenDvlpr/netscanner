"""CLI entry point for the multi-threaded port scanner and banner grabber."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

try:
    from analyzer import BannerAnalyzer
    from scanner import PortScanner
    from utils import parse_ports, resolve_target
except ImportError:
    from .analyzer import BannerAnalyzer
    from .scanner import PortScanner
    from .utils import parse_ports, resolve_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscanner",
        description="Multi-threaded TCP port scanner and banner grabber.",
    )
    parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="Hedef IP adresi veya alan adı (örn. scanme.nmap.org).",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help='Taranacak portlar (örn. "80", "1-1024", "22,80,443,8000-8080"). Varsayılan: 1-1024.',
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Eşzamanlı thread sayısı. Varsayılan: 100.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.5,
        help="Soket zaman aşımı süresi (saniye). Varsayılan: 1.5.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Sonuçların kaydedileceği JSON dosya yolu (örn. results.json).",
    )
    return parser


def validate_args(args: argparse.Namespace) -> None:
    if args.workers < 1:
        raise ValueError("Thread sayısı (--workers) en az 1 olmalıdır.")
    if args.workers > 1000:
        raise ValueError("Thread sayısı (--workers) çok yüksek (maksimum 1000).")
    if args.timeout <= 0:
        raise ValueError("Zaman aşımı (--timeout) 0'dan büyük olmalıdır.")


def format_table(rows: list[dict[str, object]]) -> str:
    headers = ["PORT", "STATE", "SERVICE", "VERSION", "BANNER"]
    str_rows: list[list[str]] = []
    for row in rows:
        banner = str(row.get("banner", "")).replace("\r", " ").replace("\n", " ").strip()
        if len(banner) > 80:
            banner = banner[:77] + "..."
        str_rows.append(
            [
                str(row.get("port", "")),
                str(row.get("state", "")),
                str(row.get("service", "")),
                str(row.get("display_version", row.get("version", "-"))),
                banner,
            ]
        )

    widths = [len(h) for h in headers]
    for row in str_rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def render(parts: list[str]) -> str:
        return "  ".join(parts[i].ljust(widths[i]) for i in range(len(parts))).rstrip()

    lines = [render(headers), render(["-" * w for w in widths])]
    for row in str_rows:
        lines.append(render(row))
    return "\n".join(lines)


def print_result_row(result: dict[str, object]) -> None:
    banner = str(result.get("banner", "")).replace("\r", " ").replace("\n", " ").strip()
    if len(banner) > 60:
        banner = banner[:57] + "..."
    version = str(result.get("display_version", result.get("version", "-")))
    service = str(result.get("service", "Bilinmiyor"))
    port = str(result.get("port", ""))
    state = str(result.get("state", "open"))
    print(f"[+] {port}/tcp\t{state}\t{service}\t{version}\t{banner}")


def save_json_report(
    output_path: str,
    target: str,
    ip: str,
    ports: list[int],
    results: list[dict[str, object]],
    elapsed: float,
) -> None:
    payload = {
        "target": target,
        "ip": ip,
        "scanned_ports": ports,
        "elapsed_seconds": round(elapsed, 3),
        "open_port_count": len(results),
        "results": [
            {
                "port": r.get("port"),
                "state": r.get("state"),
                "service": r.get("service"),
                "product": r.get("product"),
                "version": r.get("version"),
                "banner": r.get("banner"),
            }
            for r in results
        ],
    }

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        validate_args(args)
        ports = parse_ports(args.ports)
        ip = resolve_target(args.target)
    except ValueError as exc:
        print(f"[!] Hata: {exc}", file=sys.stderr)
        return 2

    print("=" * 72)
    print("netscanner - Multi-Threaded Port Tarayıcı ve Banner Grabber")
    print("=" * 72)
    print(f"Hedef      : {args.target}")
    print(f"IP         : {ip}")
    print(f"Port sayısı: {len(ports)}")
    print(f"Thread     : {args.workers}")
    print(f"Timeout    : {args.timeout} sn")
    print("-" * 72)
    print("Tarama başlıyor... (Ctrl+C ile güvenli şekilde durdurabilirsiniz)")
    print()

    try:
        analyzer = BannerAnalyzer()
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"[!] İmza dosyası yüklenemedi: {exc}", file=sys.stderr)
        return 2

    scanner = PortScanner(timeout=args.timeout, analyzer=analyzer)

    started = time.perf_counter()
    results: list[dict[str, object]] = []
    interrupted = False

    try:
        results = scanner.scan(
            ip=ip,
            ports=ports,
            workers=args.workers,
            target=args.target,
            on_result=print_result_row,
        )
    except KeyboardInterrupt:
        interrupted = True
        scanner.stop()
        print("\n[!] Tarama kullanıcı tarafından durduruldu (Ctrl+C).")

    elapsed = time.perf_counter() - started

    print()
    print("-" * 72)
    if results:
        print(format_table(results))
    else:
        print("Açık port bulunamadı.")

    print("-" * 72)
    print(f"Açık port sayısı : {len(results)}")
    print(f"Toplam süre      : {elapsed:.2f} saniye")
    if interrupted:
        print("Durum            : Kısmen tamamlandı (kullanıcı iptal etti)")
    else:
        print("Durum            : Tamamlandı")

    if args.output:
        try:
            # Sort before saving for stable output.
            sorted_results = sorted(results, key=lambda r: int(r.get("port", 0)))
            save_json_report(
                output_path=args.output,
                target=args.target,
                ip=ip,
                ports=ports,
                results=sorted_results,
                elapsed=elapsed,
            )
            print(f"JSON rapor       : {args.output}")
        except OSError as exc:
            print(f"[!] JSON raporu kaydedilemedi: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
