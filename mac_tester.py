#!/usr/bin/env python3
"""Test supported VLESS candidates from the Mac's current network.

Requirements:
  brew install xray
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install 'requests[socks]'

This first version tests VLESS over RAW/TCP, gRPC, WebSocket and HTTPUpgrade.
XHTTP and non-VLESS schemes remain candidates for manual testing in Karing.
It does not claim to verify Google account eligibility or video playback.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

try:
    import requests
except ImportError:
    raise SystemExit("Missing requests/PySocks. Run: python -m pip install 'requests[socks]'")

REPO_CANDIDATES_URL = (
    "https://raw.githubusercontent.com/kennytolly-a11y/my-vless-sub/main/candidates.txt"
)
LOCAL_CANDIDATES = Path("candidates.txt")
OUTPUT = Path("local-verified.txt")
REPORT = Path("local-test-report.json")
MAX_TESTS = 250
WORKERS = 3
BASE_SOCKS_PORT = 13000
TIMEOUT = 9
USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"


def load_candidates() -> list[str]:
    if LOCAL_CANDIDATES.exists():
        text = LOCAL_CANDIDATES.read_text(encoding="utf-8", errors="replace")
    else:
        response = requests.get(REPO_CANDIDATES_URL, timeout=25)
        response.raise_for_status()
        text = response.text
    return [line.strip() for line in text.splitlines() if line.strip().lower().startswith("vless://")][:MAX_TESTS]


def parse_link(link: str) -> tuple[dict, str] | tuple[None, str]:
    try:
        parsed = urlsplit(link)
        if parsed.scheme.lower() != "vless" or not parsed.hostname or not parsed.port or not parsed.username:
            return None, "invalid_vless_uri"
        query = {key: values[-1] for key, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        transport = query.get("type", "tcp").lower()
        method_map = {
            "tcp": "raw", "raw": "raw", "grpc": "grpc",
            "ws": "websocket", "websocket": "websocket",
            "httpupgrade": "httpupgrade",
        }
        if transport not in method_map:
            return None, f"unsupported_transport:{transport}"
        method = method_map[transport]
        security = query.get("security", "none").lower()
        if security not in ("reality", "tls"):
            return None, f"unsupported_security:{security}"
        if security == "reality" and method not in ("raw", "grpc"):
            return None, "reality_transport_not_supported_by_this_test_profile"
        if method != "raw" and query.get("flow"):
            return None, "flow_control_not_enabled_for_non_raw_transport"

        sni = query.get("sni", parsed.hostname)
        fingerprint = query.get("fp") or "chrome"
        # Current Xray documentation guarantees these REALITY fingerprints.
        if fingerprint not in {"chrome", "firefox", "safari"}:
            fingerprint = "chrome"
        stream: dict = {"method": method, "security": security}
        if security == "reality":
            public_key = query.get("pbk") or query.get("password") or query.get("publicKey")
            if not public_key or not sni:
                return None, "reality_missing_public_key_or_sni"
            stream["realitySettings"] = {
                "serverName": sni,
                "fingerprint": fingerprint,
                # Current Xray client schema names this field password.
                "password": public_key,
                "shortId": query.get("sid", ""),
                "spiderX": unquote(query.get("spx", "")),
            }
        else:
            tls: dict = {
                "serverName": sni,
                "fingerprint": fingerprint,
                "allowInsecure": False,
            }
            alpn = query.get("alpn", "")
            if alpn:
                tls["alpn"] = [item for item in alpn.split(",") if item]
            stream["tlsSettings"] = tls

        if method == "grpc":
            grpc_settings = {"serviceName": unquote(query.get("serviceName", ""))}
            if query.get("mode", "").lower() == "multi":
                grpc_settings["multiMode"] = True
            stream["grpcSettings"] = grpc_settings
        elif method == "websocket":
            headers = {}
            host = query.get("host", "")
            if host:
                headers["Host"] = host
            stream["wsSettings"] = {"path": unquote(query.get("path", "/")), "headers": headers}
        elif method == "httpupgrade":
            stream["httpupgradeSettings"] = {
                "path": unquote(query.get("path", "/")),
                "host": query.get("host", ""),
            }

        outbound_settings = {
            "address": parsed.hostname,
            "port": parsed.port,
            "id": unquote(parsed.username),
            "encryption": query.get("encryption") or "none",
        }
        if query.get("flow"):
            outbound_settings["flow"] = query["flow"]

        config = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": 0,  # replaced by the worker with its unique local port
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": outbound_settings,
                "streamSettings": stream,
            }],
        }
        return config, "ok"
    except Exception as exc:
        return None, f"parse_error:{type(exc).__name__}"


def wait_for_listener(port: int, process: subprocess.Popen) -> bool:
    deadline = time.time() + 4
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def test_one(link: str, index: int, xray_bin: str) -> dict:
    port = BASE_SOCKS_PORT + index
    config, status = parse_link(link)
    if config is None:
        return {"index": index, "status": status, "scheme": "vless"}
    config["inbounds"][0]["port"] = port
    proxy = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
    fd, config_path = tempfile.mkstemp(prefix="tolik-xray-", suffix=".json")
    os.close(fd)
    log_path = config_path + ".log"
    process = None
    result = {"index": index, "status": "failed", "scheme": "vless"}
    try:
        Path(config_path).write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        with open(log_path, "w", encoding="utf-8") as log_file:
            process = subprocess.Popen(
                [xray_bin, "run", "-c", config_path],
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            if not wait_for_listener(port, process):
                result["status"] = "xray_start_failed"
                result["log_tail"] = Path(log_path).read_text(errors="replace")[-500:]
                return result

            headers = {"User-Agent": USER_AGENT}
            session = requests.Session()
            session.trust_env = False
            session.proxies.update(proxy)

            # First prove that data actually exits through this node.
            ip_response = session.get("https://api.ipify.org?format=json", timeout=TIMEOUT)
            ip_response.raise_for_status()
            exit_ip = ip_response.json().get("ip", "")
            if not exit_ip:
                result["status"] = "no_exit_ip"
                return result

            started = time.perf_counter()
            yt = session.get(
                "https://www.youtube.com/generate_204",
                headers=headers,
                timeout=TIMEOUT,
                allow_redirects=False,
            )
            latency_ms = round((time.perf_counter() - started) * 1000)
            yt_ok = yt.status_code == 204

            gem = session.get(
                "https://gemini.google.com/app",
                headers=headers,
                timeout=TIMEOUT,
                allow_redirects=True,
            )
            final_host = (urlsplit(gem.url).hostname or "").lower()
            gemini_endpoint_ok = (
                gem.status_code == 200
                and (final_host == "google.com" or final_host.endswith(".google.com"))
            )
            blocked_markers = (
                "not available in your country",
                "not available in your region",
                "isn't available in your country",
            )
            body_lower = gem.text[:500000].lower()
            region_block_marker = any(marker in body_lower for marker in blocked_markers)

            result.update({
                "status": "passed" if yt_ok and gemini_endpoint_ok and not region_block_marker else "failed_web_checks",
                "exit_ip": exit_ip,
                "youtube_generate_204": yt.status_code,
                "youtube_ok": yt_ok,
                "gemini_http_status": gem.status_code,
                "gemini_final_host": final_host,
                "gemini_endpoint_ok": gemini_endpoint_ok,
                "region_block_marker": region_block_marker,
                "latency_ms": latency_ms,
            })
            return result
    except requests.RequestException as exc:
        result["status"] = "request_failed"
        result["error"] = str(exc)[:300]
        return result
    except Exception as exc:
        result["status"] = "unexpected_error"
        result["error"] = f"{type(exc).__name__}: {str(exc)[:250]}"
        return result
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        for path in (config_path, log_path):
            try:
                os.remove(path)
            except OSError:
                pass


def main() -> int:
    xray_bin = os.environ.get("XRAY_BIN") or shutil.which("xray")
    if not xray_bin:
        raise SystemExit("Xray не найден. Установи: brew install xray")

    candidates = load_candidates()
    if not candidates:
        raise SystemExit("В candidates.txt не найдено VLESS-ссылок.")

    print(f"Получено VLESS-кандидатов: {len(candidates)}")
    print("Тест идёт через текущую сеть Mac. Для проверки домашнего провайдера отключи другой VPN на время запуска.")
    results: list[dict] = []
    passed: list[tuple[int, str]] = []

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        future_map = {
            pool.submit(test_one, link, idx, xray_bin): (idx, link)
            for idx, link in enumerate(candidates)
        }
        for future in as_completed(future_map):
            idx, link = future_map[future]
            try:
                item = future.result()
            except Exception as exc:
                item = {"index": idx, "status": "worker_error", "error": str(exc)[:300]}
            results.append(item)
            if item.get("status") == "passed":
                passed.append((int(item.get("latency_ms", 999999)), link))
                print(f"PASS #{idx + 1}: YouTube=204, Gemini endpoint=200, {item.get('latency_ms')} ms")
            else:
                print(f"SKIP/FAIL #{idx + 1}: {item.get('status')}")

    results.sort(key=lambda item: int(item.get("index", 0)))
    report = {
        "tested_at_utc": datetime.now(timezone.utc).isoformat(),
        "test_location": "this Mac's current network path; not a guarantee of long-term availability",
        "candidate_count": len(candidates),
        "passed_count": len(passed),
        "results": results,
        "limitations": [
            "Only VLESS over RAW/TCP, gRPC, WebSocket and HTTPUpgrade is tested by this script.",
            "XHTTP, Hysteria2, Trojan, Shadowsocks and other schemes remain for manual Karing testing.",
            "Gemini HTTP 200 proves endpoint reachability, not signed-in account eligibility or full app functionality.",
            "A passing test is a point-in-time result and may become stale.",
        ],
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if passed:
        passed.sort(key=lambda pair: pair[0])
        lines = []
        for rank, (latency, link) in enumerate(passed, start=1):
            base = link.split("#", 1)[0]
            lines.append(f"{base}#LOCAL_OK_{rank:02d}_{latency}ms")
        OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Готово: {len(passed)} локально проверенных VLESS-узлов → {OUTPUT}")
    else:
        print("Рабочих узлов не найдено. Старый local-verified.txt оставлен без изменений.")
        print("Подробности: local-test-report.json")

    print("Важно: тест подтверждает HTTP-доступность endpoint-ов, но не авторизацию Google и не реальное воспроизведение видео.")
    return 0 if passed else 3


if __name__ == "__main__":
    raise SystemExit(main())
