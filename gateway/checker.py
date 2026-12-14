from __future__ import annotations

import asyncio
import concurrent.futures
import json
import logging
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import requests

from .vless import parse_country_from_remark, parse_host_port, parse_remark, parse_vless_link

log = logging.getLogger("gateway.checker")

KEYS_URL = "https://tiagorrg.github.io/vless-checker/keys.json"

RAW_BLACK_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
]
RAW_WHITE_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
]

MIRROR_PREFIXES = [
    "",
    "https://raw.githack.com/",
    "https://cdn.jsdelivr.net/",
]

RECOMMENDED_COUNTRIES = ["germany", "sweden", "netherlands", "finland", "baltics", "poland"]

COUNTRY_KEYWORDS = {
    "baltics": ["lithuania", "estonia", "latvia"],
    "finland": ["finland"],
    "germany": ["germany"],
    "sweden": ["sweden"],
    "netherlands": ["netherlands"],
    "poland": ["poland"],
}
ALL_KEYWORDS = [kw for kws in COUNTRY_KEYWORDS.values() for kw in kws]

PROBE_URL = "https://www.gstatic.com/generate_204"
IP_URLS = ["https://api.ipify.org", "https://ifconfig.me/ip", "https://api.ip.sb/ip"]


def _mirror_urls(url: str) -> list[str]:
    if "raw.githubusercontent.com/" not in url:
        return [url]
    suffix = url.split("raw.githubusercontent.com/", 1)[1]
    return [url] + [prefix + suffix for prefix in MIRROR_PREFIXES[1:]]


def _http_get(url: str, timeout: float = 15.0) -> requests.Response | None:
    for candidate in _mirror_urls(url):
        try:
            resp = requests.get(candidate, timeout=timeout)
            if resp.ok:
                return resp
        except Exception as exc:
            log.debug("Fetch failed %s: %s", candidate, exc)
    return None


def fetch_public_ip(timeout: float = 6.0) -> str | None:
    for url in IP_URLS:
        try:
            resp = requests.get(url, timeout=timeout)
            if resp.ok:
                return resp.text.strip()
        except Exception:
            continue
    return None


def _entry_from_raw(link: str) -> dict[str, Any]:
    host, port = parse_host_port(link)
    country, flag = parse_country_from_remark(link)
    return {
        "key": link,
        "name": parse_remark(link) or (f"{host}:{port}" if host else link[:40]),
        "country": country or "Other",
        "flag": flag,
        "host": host,
        "port": port,
        "github_latency": None,
    }


def _entries_from_block(block: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not block:
        return []
    items = block.get("top10") or block.get("top5") or []
    result = []
    for item in items:
        link = item.get("key")
        if not link:
            continue
        host, port = parse_host_port(link)
        country, flag = parse_country_from_remark(link)
        result.append(
            {
                "key": link,
                "name": parse_remark(link) or f"{host}:{port}",
                "country": country or "Other",
                "flag": flag,
                "host": host or item.get("host"),
                "port": port or item.get("port"),
                "github_latency": item.get("latency_ms"),
            }
        )
    return result


def _filter_raw_keys(links: list[str], mode: str, country: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for link in links:
        low = link.lower()
        if mode == "vpn":
            if country == "auto":
                ok = any(kw in low for kw in ALL_KEYWORDS)
            elif country in COUNTRY_KEYWORDS:
                ok = any(kw in low for kw in COUNTRY_KEYWORDS[country])
            elif country == "other":
                ok = not any(kw in low for kw in ALL_KEYWORDS) and "russia" not in low
            elif country.startswith("other:"):
                name = country.split(":", 1)[1].lower()
                ok = name in low
            else:
                ok = True
        else:
            if country == "auto":
                ok = True
            elif country == "russia":
                ok = "russia" in low
            elif country in COUNTRY_KEYWORDS:
                ok = any(kw in low for kw in COUNTRY_KEYWORDS[country])
            elif country == "other":
                ok = not any(kw in low for kw in ALL_KEYWORDS) and "russia" not in low
            else:
                ok = True
        if ok:
            out.append(_entry_from_raw(link))
    return out


def fetch_candidates(mode: str, country: str, max_candidates: int = 80) -> tuple[list[dict[str, Any]], str]:
    candidates: list[dict[str, Any]] = []
    source = "vless-checker"

    resp = _http_get(KEYS_URL, timeout=15.0)
    if resp is not None:
        try:
            data = resp.json()
            if mode == "vpn":
                if country == "auto":
                    for c in RECOMMENDED_COUNTRIES:
                        candidates.extend(_entries_from_block(data.get(c)))
                elif country == "other":
                    other = data.get("other_countries") or {}
                    sorted_other = sorted(
                        other.items(), key=lambda kv: kv[1].get("total_working", 0), reverse=True
                    )
                    for _, block in sorted_other:
                        candidates.extend(_entries_from_block(block))
                elif country.startswith("other:"):
                    name = country.split(":", 1)[1]
                    candidates.extend(_entries_from_block((data.get("other_countries") or {}).get(name)))
                else:
                    candidates.extend(_entries_from_block(data.get(country)))
            else:
                if country == "auto":
                    for c in RECOMMENDED_COUNTRIES + ["other"]:
                        candidates.extend(_entries_from_block(data.get(f"w_{c}")))
                elif country == "russia":
                    candidates.extend(_entries_from_block(data.get("russia")))
                else:
                    candidates.extend(_entries_from_block(data.get(f"w_{country}")))
        except Exception as exc:
            log.warning("Failed to parse keys.json: %s", exc)
            candidates = []

    if len(candidates) < 5:
        source = "igareck-raw" if resp is None else "vless-checker+raw"
        raw_links: list[str] = []
        sources = RAW_BLACK_SOURCES if mode == "vpn" else RAW_WHITE_SOURCES
        for src in sources:
            r = _http_get(src, timeout=15.0)
            if r is not None:
                raw_links.extend(
                    line.strip() for line in r.text.splitlines() if line.strip().startswith("vless://")
                )
        existing = {c["key"] for c in candidates}
        for entry in _filter_raw_keys(raw_links, mode, country):
            if entry["key"] not in existing:
                candidates.append(entry)
                existing.add(entry["key"])

    seen = set()
    unique = []
    for c in candidates:
        if c["key"] not in seen:
            seen.add(c["key"])
            unique.append(c)
        if len(unique) >= max_candidates:
            break
    return unique, source


async def _tcp_check_one(
    entry: dict[str, Any], bind_ip: str | None, timeout: float
) -> dict[str, Any] | None:
    host, port = entry.get("host"), entry.get("port")
    if not host or not port:
        host, port = parse_host_port(entry["key"])
    if not host or not port:
        return None
    start = time.perf_counter()
    try:
        kwargs: dict[str, Any] = {}
        if bind_ip:
            kwargs["local_addr"] = (bind_ip, 0)
        conn = asyncio.open_connection(host, port, **kwargs)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        elapsed = round((time.perf_counter() - start) * 1000, 1)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        item = dict(entry)
        item["host"] = host
        item["port"] = port
        item["tcp_ms"] = elapsed
        return item
    except Exception:
        return None


async def tcp_precheck(
    candidates: list[dict[str, Any]], bind_ip: str | None = None, timeout: float = 3.0
) -> list[dict[str, Any]]:
    sem = asyncio.Semaphore(50)

    async def guarded(entry: dict[str, Any]) -> dict[str, Any] | None:
        async with sem:
            return await _tcp_check_one(entry, bind_ip, timeout)

    results = await asyncio.gather(*(guarded(c) for c in candidates))
    alive = [r for r in results if r is not None]
    alive.sort(key=lambda x: x["tcp_ms"])
    return alive


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _probe_single(idx: int, port: int, timeout: float = 8.0) -> tuple[int, float | None, str | None]:
    proxy = f"http://127.0.0.1:{port}"
    proxies = {"http": proxy, "https": proxy}
    samples: list[float] = []
    for _ in range(2):
        start = time.perf_counter()
        try:
            r = requests.get(PROBE_URL, proxies=proxies, timeout=timeout)
            if r.status_code in (200, 204):
                samples.append((time.perf_counter() - start) * 1000)
        except Exception:
            pass
    if not samples:
        return idx, None, None
    exit_ip = None
    for url in IP_URLS:
        try:
            r = requests.get(url, proxies=proxies, timeout=5.0)
            if r.ok and r.text.strip():
                exit_ip = r.text.strip()
                break
        except Exception:
            continue
    return idx, round(min(samples), 1), exit_ip


def probe_with_xray(
    candidates: list[dict[str, Any]],
    xray_exe: Path,
    work_dir: Path,
    bind_ip: str | None = None,
    max_probe: int = 40,
    workers: int = 20,
) -> list[dict[str, Any]]:
    batch = candidates[:max_probe]
    if not batch:
        return []

    base_port = _find_free_port()
    while any(base_port + i > 65535 for i in range(len(batch))):
        base_port = _find_free_port()

    inbounds = []
    outbounds = []
    rules = []
    valid_batch = []
    for idx, entry in enumerate(batch):
        tag = f"node-{idx:03d}"
        try:
            ob = parse_vless_link(entry["key"], tag=tag, bind_interface=bind_ip)
        except Exception as exc:
            log.debug("Skip invalid key %s: %s", entry["key"][:60], exc)
            continue
        in_tag = f"probe-{idx}"
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": base_port + idx,
                "protocol": "http",
                "settings": {},
            }
        )
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": tag})
        valid_batch.append((idx, entry))

    if not valid_batch:
        return []

    outbounds.append({"protocol": "freedom", "tag": "direct"})
    cfg = {
        "log": {"loglevel": "error"},
        "dns": {"servers": ["localhost"], "queryStrategy": "UseIPv4"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }

    work_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = work_dir / f"probe_{os.getpid()}.json"
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        [str(xray_exe), "run", "-config", str(cfg_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )
    try:
        time.sleep(0.8)
        by_idx = dict(valid_batch)
        working: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(_probe_single, idx, base_port + idx) for idx, _ in valid_batch
            ]
            for fut in concurrent.futures.as_completed(futures):
                idx, latency, exit_ip = fut.result()
                if latency is not None:
                    item = dict(by_idx[idx])
                    item["latency_ms"] = latency
                    item["exit_ip"] = exit_ip
                    working.append(item)
        working.sort(key=lambda x: (x.get("exit_ip") is None, x["latency_ms"]))
        return working
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        try:
            cfg_path.unlink(missing_ok=True)
        except Exception:
            pass


async def run_check(
    mode: str,
    country: str,
    xray_exe: Path,
    work_dir: Path,
    bind_ip: str | None = None,
    top_n: int = 15,
) -> dict[str, Any]:
    started = time.time()
    candidates, source = await asyncio.to_thread(fetch_candidates, mode, country)
    alive = await tcp_precheck(candidates, bind_ip=bind_ip)
    working = await asyncio.to_thread(
        probe_with_xray, alive, xray_exe, work_dir, bind_ip, max(40, top_n * 3)
    )
    return {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "duration_sec": round(time.time() - started, 1),
        "source": source,
        "total_fetched": len(candidates),
        "total_tcp_alive": len(alive),
        "total_working": len(working),
        "servers": working[:top_n],
    }
