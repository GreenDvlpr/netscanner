"""Banner analysis using regex signatures loaded from JSON."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


class BannerAnalyzer:
    """Analyze raw service banners and identify service/product/version."""

    def __init__(self, signatures_path: str | Path | None = None) -> None:
        if signatures_path is None:
            signatures_path = Path(__file__).with_name("signatures.json")
        self.signatures_path = Path(signatures_path)
        self.signatures: list[dict[str, Any]] = []
        self._load_signatures()

    def _load_signatures(self) -> None:
        """Load and compile regex signatures from the JSON file."""
        try:
            raw = self.signatures_path.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"İmza dosyası bulunamadı: {self.signatures_path}"
            ) from exc
        except OSError as exc:
            raise OSError(f"İmza dosyası okunamadı: {self.signatures_path} ({exc})") from exc

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"İmza dosyası geçersiz JSON formatında: {self.signatures_path} ({exc})"
            ) from exc

        if not isinstance(data, list):
            raise ValueError("İmza dosyası bir liste (array) içermelidir.")

        compiled: list[dict[str, Any]] = []
        for index, entry in enumerate(data):
            if not isinstance(entry, dict):
                continue
            pattern = entry.get("pattern")
            service = entry.get("service")
            product = entry.get("product")
            if not isinstance(pattern, str) or not isinstance(service, str):
                continue
            if not isinstance(product, str):
                product = service
            try:
                regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
            except re.error:
                # Skip invalid patterns instead of crashing the whole scanner.
                continue
            compiled.append(
                {
                    "service": service,
                    "product": product,
                    "pattern": pattern,
                    "regex": regex,
                }
            )

        self.signatures = compiled

    def analyze(self, banner: str) -> dict[str, str]:
        """Match a raw banner against known signatures.

        Args:
            banner: Raw banner text.

        Returns:
            Dict with keys: service, product, version.
            Unknown services return ("Bilinmiyor", "Bilinmiyor", "-").
        """
        if not banner:
            return {"service": "Bilinmiyor", "product": "Bilinmiyor", "version": "-"}

        text = banner.strip()
        if not text:
            return {"service": "Bilinmiyor", "product": "Bilinmiyor", "version": "-"}

        for sig in self.signatures:
            match = sig["regex"].search(text)
            if not match:
                continue

            version = "-"
            # Prefer the first non-empty named/numbered capturing group as version.
            if match.lastindex:
                for group in match.groups():
                    if group:
                        version = str(group).strip()
                        break

            return {
                "service": sig["service"],
                "product": sig["product"],
                "version": version,
            }

        return {"service": "Bilinmiyor", "product": "Bilinmiyor", "version": "-"}
