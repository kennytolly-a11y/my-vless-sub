#!/usr/bin/env python3
"""Collect proxy URI candidates from public text feeds.

This script deliberately does NOT label nodes as working. GitHub Actions runs
outside the user's network, so it cannot validate reachability from the user's
Mac or ISP. Local validation is performed by mac_tester.py.
"""
from __future__ import annotations

import base64
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

VLESS_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/ru-sni/vless_ru.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/clean/vless.txt",
    "https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/1.txt",
]

OTHER_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
]

ALLOWED_SCHEMES = (
    "vless://", "vmess://", "trojan://", "ss://", "ssr://",
    "hysteria://", "hysteria2://", "hy2://", "tuic://",
    "socks://", "http://", "https://", "wireguard://", "wg://",
)
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_CANDIDATES = 5000
OUTPUT = Path("candidates.txt")
REPORT = Path("collection-report.json")


def fetch_text(url: str) -> str:
    request = Request(url, headers={"User-Agent": "TolikWine-Proxy-Candidate-Collector/1.0"})
    with urlopen(request, timeout=25) as response:
        data = response.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError("source exceeds 8 MiB limit")
    return data.decode("utf-8-sig", errors="replace")


def maybe_decode_base64(text: str) -> str:
    if any(scheme in text.lower() for scheme in ALLOWED_SCHEMES):
        return text
    compact = re.sub(r"\s+", "", text)
    if not compact or len(compact) < 16:
        return text
    try:
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=False)
        candidate = decoded.decode("utf-8-sig", errors="replace")
        if any(scheme in candidate.lower() for scheme in ALLOWED_SCHEMES):
            return candidate
    except Exception:
        pass
    return text


def extract_candidates(text: str) -> list[str]:
    text = maybe_decode_base64(text)
    result: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff").strip().strip('"').strip("'")
        if not line or line.startswith(("#", "//", ";")):
            continue
        low = line.lower()
        if not any(low.startswith(scheme) for scheme in ALLOWED_SCHEMES):
            continue
        if any(ch.isspace() for ch in line) or len(line) > 8192:
            continue
        result.append(line)
    return result


def main() -> int:
    collected: list[str] = []
    seen: set[str] = set()
    source_report: list[dict[str, object]] = []

    for url in VLESS_SOURCES + OTHER_SOURCES:
        try:
            text = fetch_text(url)
            links = extract_candidates(text)
            before = len(collected)
            for link in links:
                # Ignore display-name fragments for deduplication only.
                identity = link.split("#", 1)[0]
                if identity not in seen:
                    seen.add(identity)
                    collected.append(link)
                if len(collected) >= MAX_CANDIDATES:
                    break
            source_report.append({
                "source": url,
                "status": "ok",
                "found": len(links),
                "added": len(collected) - before,
            })
            print(f"OK: {url} — найдено {len(links)}, добавлено {len(collected) - before}")
        except (URLError, TimeoutError, ValueError, OSError) as exc:
            source_report.append({"source": url, "status": "error", "error": str(exc)[:300]})
            print(f"ERROR: {url}: {exc}", file=sys.stderr)

        if len(collected) >= MAX_CANDIDATES:
            break

    if not collected:
        print("Не найдено ни одной конфигурации. Старый candidates.txt не изменён.", file=sys.stderr)
        return 2

    OUTPUT.write_text("\n".join(collected) + "\n", encoding="utf-8")
    scheme_counts = Counter(link.split("://", 1)[0].lower() for link in collected)
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "classification": "candidates_only_not_connectivity_tested",
        "candidate_count": len(collected),
        "schemes": dict(sorted(scheme_counts.items())),
        "sources": source_report,
        "note": "GitHub Actions cannot validate reachability from the user's ISP. Use mac_tester.py locally.",
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Итого кандидатов: {len(collected)}")
    print("Это НЕ список рабочих узлов. Для локальной проверки запусти mac_tester.py на Mac.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
