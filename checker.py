import base64
import json
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, unquote, urlparse

import requests

SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
]

BLOCKED_COUNTRIES = {"RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"}
MAX_WORKING = 25      # сколько живых узлов набираем в итог
WORKERS = 10          # сколько узлов проверяем параллельно
TIMEOUT = 8           # таймаут запроса в секундах


def fetch_links():
    links = []
    seen = set()
    for url in SOURCES:
        try:
            r = requests.get(url, timeout=15)
            text = r.text.strip()
            if "vless://" not in text:
                try:
                    text = base64.b64decode(text + "===").decode("utf-8", errors="ignore")
                except Exception:
                    pass
            for line in text.splitlines():
                line = line.strip()
                if not line.startswith("vless://"):
                    continue
                parsed = urlparse(line)
                key = (parsed.username, parsed.hostname, parsed.port)
                if key not in seen and parsed.hostname and parsed.port:
                    seen.add(key)
                    links.append(line)
        except Exception as e:
            print(f"Ошибка загрузки {url}: {e}")
    return links


def build_xray_config(vless_url, socks_port):
    p = urlparse(vless_url)
    qs = {k: v[0] for k, v in parse_qs(p.query).items()}

    net = qs.get("type", "tcp")
    if net not in ("tcp", "ws", "grpc", "xhttp", "splithttp"):
        return None

    security = qs.get("security", "none")
    stream = {"network": net, "security": security}

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": qs.get("sni", p.hostname),
            "fingerprint": qs.get("fp", "chrome"),
            "allowInsecure": qs.get("allowInsecure", "0") in ("1", "true"),
        }
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": qs.get("sni", ""),
            "fingerprint": qs.get("fp", "chrome"),
            "publicKey": qs.get("pbk", ""),
            "shortId": qs.get("sid", ""),
            "spiderX": unquote(qs.get("spx", "")),
        }

    if net == "ws":
        stream["wsSettings"] = {
            "path": unquote(qs.get("path", "/")),
            "headers": {"Host": qs.get("host", p.hostname)},
        }
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": unquote(qs.get("serviceName", ""))}
    elif net in ("xhttp", "splithttp"):
        stream["xhttpSettings"] = {
            "path": unquote(qs.get("path", "/")),
            "host": qs.get("host", ""),
        }

    user = {"id": p.username, "encryption": qs.get("encryption", "none")}
    if qs.get("flow"):
        user["flow"] = qs["flow"]

    return {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "port": socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [{"address": p.hostname, "port": p.port, "users": [user]}]
                },
                "streamSettings": stream,
            }
        ],
    }


def check_node(vless_url, worker_id):
    port = 11000 + worker_id
    cfg = build_xray_config(vless_url, port)
    if not cfg:
        return None

    fd, cfg_path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    proc = None
    try:
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)

        proc = subprocess.Popen(
            ["./xray", "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.9)
        if proc.poll() is not None:
            return None

        proxies = {
            "http": f"socks5h://127.0.0.1:{port}",
            "https": f"socks5h://127.0.0.1:{port}",
        }
        headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"}

        # 1. Проверяем YouTube
        yt = requests.get(
            "https://www.youtube.com/generate_204",
            proxies=proxies,
            headers=headers,
            timeout=TIMEOUT,
        )
        if yt.status_code != 204:
            return None

        # 2. Проверяем страну IP (отсекаем РФ, Гонконг и т.д.)
        geo = requests.get("https://api.country.is/", proxies=proxies, timeout=TIMEOUT)
        country = geo.json().get("country", "")
        if not country or country in BLOCKED_COUNTRIES:
            return None

        # 3. Проверяем реальный доступ к Gemini
        gem = requests.get(
            "https://gemini.google.com/app",
            proxies=proxies,
            headers=headers,
            timeout=TIMEOUT,
            allow_redirects=True,
        )
        if gem.status_code != 200 or "unsupported" in gem.url.lower():
            return None

        print(f"OK [{country}]: {vless_url[:50]}...")
        return vless_url
    except Exception:
        return None
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if os.path.exists(cfg_path):
            os.remove(cfg_path)


def main():
    links = fetch_links()
    print(f"Всего найдено уникальных VLESS: {len(links)}")
    working = []

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {
            pool.submit(check_node, link, idx % WORKERS + (idx // WORKERS) * 0 + idx % 500): link
            for idx, link in enumerate(links)
        }
        for future in as_completed(futures):
            res = future.result()
            if res:
                working.append(res)
                if len(working) >= MAX_WORKING:
                    for f in futures:
                        f.cancel()
                    break

    print(f"Отобрано рабочих под YouTube + Gemini: {len(working)}")
    if working:
        with open("sub.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(working) + "\n")


if __name__ == "__main__":
    main()
