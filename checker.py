import base64
import json
import os
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, unquote, urlparse

import requests

# Свежие источники VLESS под РФ и обход белых списков
VLESS_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/ru-sni/vless_ru.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/clean/vless.txt",
    "https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/1.txt",
]

# Резервные прокси обхода (Hysteria2, Trojan, Shadowsocks)
BYPASS_PROXY_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
]

BLOCKED_COUNTRIES = {"RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"}
MAX_VLESS = 45
MAX_HY2 = 10
MAX_ALT_PROXIES = 10
WORKERS = 15
TIMEOUT = 7


def download_lines(url):
    try:
        r = requests.get(url, timeout=15)
        text = r.text.strip()
        if "://" not in text:
            try:
                text = base64.b64decode(text + "===").decode("utf-8", errors="ignore")
            except Exception:
                pass
        return [line.strip() for line in text.splitlines() if line.strip()]
    except Exception as e:
        print(f"Ошибка загрузки {url}: {e}")
        return []


def fetch_vless_links():
    links = []
    seen_hosts = set()
    for url in VLESS_SOURCES:
        for line in download_lines(url):
            if not line.startswith("vless://"):
                continue
            low = line.lower()
            # Берём только живучие протоколы обхода (Reality и XHTTP)
            if "security=reality" not in low and "type=xhttp" not in low:
                continue
            parsed = urlparse(line)
            if not parsed.hostname or not parsed.port:
                continue
            if parsed.hostname in seen_hosts:
                continue
            seen_hosts.add(parsed.hostname)
            links.append(line)
    return links


def tcp_ping(host, port, timeout=3):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def fetch_bypass_proxies():
    hy2_list = []
    alt_list = []
    seen_hosts = set()

    for url in BYPASS_PROXY_SOURCES:
        for line in download_lines(url):
            if line.startswith(("hy2://", "hysteria2://")):
                if len(hy2_list) >= MAX_HY2:
                    continue
                p = urlparse(line)
                if p.hostname and p.hostname not in seen_hosts:
                    seen_hosts.add(p.hostname)
                    base = line.split("#")[0]
                    hy2_list.append(f"{base}#HY2_BYPASS_{len(hy2_list)+1}")

            elif line.startswith(("trojan://", "ss://")):
                if len(alt_list) >= MAX_ALT_PROXIES:
                    continue
                p = urlparse(line)
                if p.hostname and p.port and p.hostname not in seen_hosts:
                    if tcp_ping(p.hostname, p.port):
                        seen_hosts.add(p.hostname)
                        proto = "TROJAN" if line.startswith("trojan://") else "SS"
                        base = line.split("#")[0]
                        alt_list.append(f"{base}#{proto}_PROXY_{len(alt_list)+1}")

    return hy2_list + alt_list


def build_xray_config(vless_url, socks_port):
    p = urlparse(vless_url)
    qs = {k: v[0] for k, v in parse_qs(p.query).items()}

    net = qs.get("type", "tcp")
    if net not in ("tcp", "grpc", "xhttp", "splithttp"):
        return None

    security = qs.get("security", "none")
    stream = {"network": net, "security": security}

    if security == "reality":
        pbk = qs.get("pbk", "")
        sni = qs.get("sni", "")
        if not pbk or not sni:
            return None
        stream["realitySettings"] = {
            "serverName": sni,
            "fingerprint": qs.get("fp", "chrome"),
            "publicKey": pbk,
            "shortId": qs.get("sid", ""),
            "spiderX": unquote(qs.get("spx", "")),
        }
    elif security == "tls":
        stream["tlsSettings"] = {
            "serverName": qs.get("sni", p.hostname),
            "fingerprint": qs.get("fp", "chrome"),
            "allowInsecure": qs.get("allowInsecure", "0") in ("1", "true"),
        }
    else:
        return None

    if net == "grpc":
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


def check_vless(vless_url, port):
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
        time.sleep(0.8)
        if proc.poll() is not None:
            return None

        proxies = {
            "http": f"socks5h://127.0.0.1:{port}",
            "https": f"socks5h://127.0.0.1:{port}",
        }
        headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"}

        # Проверка YouTube и замер задержки
        t0 = time.time()
        yt = requests.get(
            "https://www.youtube.com/generate_204",
            proxies=proxies,
            headers=headers,
            timeout=TIMEOUT,
        )
        if yt.status_code != 204:
            return None
        latency = int((time.time() - t0) * 1000)

        # Проверка страны (отсекаем РФ, Гонконг и заблокированные зоны)
        geo = requests.get("https://api.country.is/", proxies=proxies, timeout=TIMEOUT)
        country = geo.json().get("country", "")
        if not country or country in BLOCKED_COUNTRIES:
            return None

        # Проверка доступности Gemini
        gem = requests.get(
            "https://gemini.google.com/",
            proxies=proxies,
            headers=headers,
            timeout=TIMEOUT,
            allow_redirects=False,
        )
        if gem.status_code not in (200, 301, 302):
            return None

        base_link = vless_url.split("#")[0]
        tag = "REALITY" if "security=reality" in base_link.lower() else "XHTTP"
        return (latency, f"{base_link}#{country}_{tag}_{latency}ms")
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
    vless_links = fetch_vless_links()
    print(f"Найдено уникальных VLESS (Reality/XHTTP): {len(vless_links)}")
    working_vless = []

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {}
        for idx, link in enumerate(vless_links):
            port = 12000 + (idx % 2000)
            futures[pool.submit(check_vless, link, port)] = link

        for future in as_completed(futures):
            res = future.result()
            if res:
                working_vless.append(res)
                if len(working_vless) >= MAX_VLESS:
                    for f in futures:
                        f.cancel()
                    break

    # Сортируем от самых быстрых к медленным
    working_vless.sort(key=lambda x: x[0])
    final_nodes = [item[1] for item in working_vless]

    # Добавляем резервные прокси обхода (Hysteria2, Trojan, SS)
    bypass_proxies = fetch_bypass_proxies()
    final_nodes.extend(bypass_proxies)

    print(f"Итого: {len(working_vless)} VLESS + {len(bypass_proxies)} резервных прокси")
    if final_nodes:
        header = [
            "#profile-title: Auto_Bypass_RU_AI",
            "#profile-update-interval: 2",
        ]
        with open("sub.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(header + final_nodes) + "\n")


if __name__ == "__main__":
    main()
