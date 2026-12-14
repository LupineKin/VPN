from __future__ import annotations

import asyncio
import base64
import ctypes
import ipaddress
import json
import logging
import os
import secrets
import socket
import subprocess
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

import requests

from .vless import parse_vless_link

log = logging.getLogger("gateway.xray")

ROOT = Path(__file__).resolve().parent.parent
XRAY_EXE = ROOT / "bin" / "xray" / "xray.exe"
XRAY_DIR = ROOT / "bin" / "xray"
CONFIG_DIR = ROOT / "config"
LOGS_DIR = ROOT / "logs"
SETTINGS_PATH = CONFIG_DIR / "settings.json"
STATE_PATH = CONFIG_DIR / "state.json"
XRAY_CONFIG_PATH = CONFIG_DIR / "xray_config.json"

LAN_BYPASS_IPS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "26.0.0.0/8",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
]


def _assign_kill_on_close_job(proc: subprocess.Popen) -> Any:
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = 0x2000
        ok = kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        if not ok:
            kernel32.CloseHandle(job)
            return None
        handle = kernel32.OpenProcess(0x001F0FFF, False, proc.pid)
        if not handle:
            kernel32.CloseHandle(job)
            return None
        ok = kernel32.AssignProcessToJobObject(job, handle)
        kernel32.CloseHandle(handle)
        if not ok:
            kernel32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def detect_lan_ip() -> str:
    for target in ("192.168.1.1", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 80))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
        except Exception:
            continue
    return "127.0.0.1"


def default_settings() -> dict[str, Any]:
    ss_key = base64.b64encode(secrets.token_bytes(16)).decode()
    return {
        "mode": "vpn",
        "country": "auto",
        "server_key": None,
        "ru_direct": True,
        "lan_ip": detect_lan_ip(),
        "bind_interface": None,
        "ports": {
            "socks": 10808,
            "http": 10809,
            "ss": 8388,
            "web": 8080,
            "api": 10085,
        },
        "proxy_user": "vpn",
        "proxy_pass": secrets.token_urlsafe(12),
        "ss_password": ss_key,
        "update_interval_min": 30,
        "top_n": 15,
        "autostart": False,
    }


def load_settings() -> dict[str, Any]:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if SETTINGS_PATH.exists():
        try:
            saved = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            merged = default_settings()
            merged.update(saved)
            merged["ports"] = {**default_settings()["ports"], **saved.get("ports", {})}
            return merged
        except Exception as exc:
            log.error("Failed to load settings: %s", exc)
    settings = default_settings()
    save_settings(settings)
    return settings


def save_settings(settings: dict[str, Any]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = SETTINGS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(SETTINGS_PATH)


def load_state() -> dict[str, Any]:
    if STATE_PATH.exists():
        try:
            return json.loads(STATE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"servers": [], "updated_at": None}


def save_state(state: dict[str, Any]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(STATE_PATH)


def build_xray_config(settings: dict[str, Any], servers: list[dict[str, Any]]) -> dict[str, Any]:
    ports = settings["ports"]
    bind_ip = settings.get("bind_interface") or None
    user = settings["proxy_user"]
    password = settings["proxy_pass"]
    auth_accounts = [{"user": user, "pass": password}]
    sniffing = {"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False}

    inbounds: list[dict[str, Any]] = [
        {
            "tag": "socks-in",
            "listen": "0.0.0.0",
            "port": ports["socks"],
            "protocol": "socks",
            "settings": {"auth": "password", "accounts": auth_accounts, "udp": True},
            "sniffing": sniffing,
        },
        {
            "tag": "http-in",
            "listen": "0.0.0.0",
            "port": ports["http"],
            "protocol": "http",
            "settings": {"auth": "password", "accounts": auth_accounts, "allowTransparent": False},
            "sniffing": sniffing,
        },
        {
            "tag": "ss-in",
            "listen": "0.0.0.0",
            "port": ports["ss"],
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "password": settings["ss_password"],
                "network": "tcp,udp",
            },
            "sniffing": sniffing,
        },
        {
            "tag": "api-in",
            "listen": "127.0.0.1",
            "port": ports["api"],
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        },
    ]

    outbounds: list[dict[str, Any]] = []
    key_to_tag: dict[str, str] = {}
    server_domains: list[str] = []
    for idx, srv in enumerate(servers):
        tag = f"node-{idx + 1:03d}"
        try:
            ob = parse_vless_link(srv["key"], tag=tag, bind_interface=bind_ip)
        except Exception as exc:
            log.warning("Skip server %s: %s", srv.get("host"), exc)
            continue
        ob["streamSettings"]["sockopt"]["domainStrategy"] = "UseIPv4"
        host = srv.get("host")
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                server_domains.append(f"full:{host}")
        outbounds.append(ob)
        key_to_tag[srv["key"]] = tag

    direct_sockopt: dict[str, Any] = {"domainStrategy": "UseIPv4"}
    if bind_ip:
        direct_sockopt["interface"] = bind_ip
    outbounds.extend(
        [
            {
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {"sockopt": direct_sockopt},
            },
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns-out", "protocol": "dns", "settings": {"network": "tcp,udp"}},
        ]
    )

    selected_tag = key_to_tag.get(settings.get("server_key") or "")
    if selected_tag:
        main_balancer = {
            "tag": "main",
            "selector": [selected_tag],
            "fallbackTag": "auto",
            "strategy": {"type": "random"},
        }
    else:
        main_balancer = {
            "tag": "main",
            "selector": ["node-"],
            "strategy": {"type": "leastPing"},
        }

    rules: list[dict[str, Any]] = [
        {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
        {"type": "field", "ip": LAN_BYPASS_IPS, "outboundTag": "direct"},
        {
            "type": "field",
            "domain": ["full:localhost", "domain:local", "domain:lan", "regexp:^[^.]+$"],
            "outboundTag": "direct",
        },
    ]

    is_vpn = settings.get("mode", "vpn") == "vpn"
    bootstrap_domains = list(dict.fromkeys(server_domains + ["full:dns.google", "full:cloudflare-dns.com"]))
    bootstrap_entry: dict[str, Any] = {
        "address": "localhost",
        "queryStrategy": "UseIPv4",
        "timeoutMs": 4000,
        "skipFallback": True,
    }
    if bootstrap_domains:
        bootstrap_entry["domains"] = bootstrap_domains

    if is_vpn:
        dns_cfg: dict[str, Any] = {
            "hosts": {
                "dns.google": ["8.8.8.8", "8.8.4.4"],
                "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
            },
            "servers": [
                bootstrap_entry,
                {"address": "https://dns.google/dns-query", "queryStrategy": "UseIPv4", "timeoutMs": 5000},
                {"address": "https://cloudflare-dns.com/dns-query", "queryStrategy": "UseIPv4", "timeoutMs": 5000},
                "localhost",
            ],
            "queryStrategy": "UseIPv4",
        }
        rules.append(
            {
                "type": "field",
                "domain": ["full:dns.google", "full:cloudflare-dns.com"],
                "balancerTag": "main",
            }
        )
        rules.append(
            {
                "type": "field",
                "ip": ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"],
                "port": "53",
                "balancerTag": "main",
            }
        )
        if settings.get("ru_direct", True):
            rules.append(
                {
                    "type": "field",
                    "domain": ["domain:ru", "domain:xn--p1ai", "geosite:category-ru"],
                    "outboundTag": "direct",
                }
            )
            rules.append({"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"})
    else:
        dns_cfg = {
            "servers": [bootstrap_entry, "77.88.8.8", "77.88.8.1", "localhost"],
            "queryStrategy": "UseIPv4",
        }
        rules.append({"type": "field", "ip": ["77.88.8.8", "77.88.8.1"], "outboundTag": "direct"})

    rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "main"})

    return {
        "log": {
            "loglevel": "warning",
            "error": str(LOGS_DIR / "xray_error.log"),
            "access": str(LOGS_DIR / "xray_access.log"),
        },
        "api": {
            "tag": "api",
            "services": ["HandlerService", "RoutingService", "StatsService", "LoggerService"],
        },
        "stats": {},
        "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "dns": dns_cfg,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "burstObservatory": {
            "subjectSelector": ["node-"],
            "pingConfig": {
                "destination": "https://www.gstatic.com/generate_204",
                "connectivity": "https://www.gstatic.com/generate_204",
                "interval": "2m",
                "sampling": 1,
                "timeout": "8s",
                "httpMethod": "GET",
            },
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "domainMatcher": "hybrid",
            "balancers": [
                {"tag": "auto", "selector": ["node-"], "strategy": {"type": "leastPing"}},
                main_balancer,
            ],
            "rules": rules,
        },
    }


class XrayManager:
    def __init__(self) -> None:
        self.settings = load_settings()
        self.state = load_state()
        self.proc: subprocess.Popen | None = None
        self._lock = asyncio.Lock()
        self._stopping = False
        self.started_at: float | None = None
        self.last_error: str | None = None
        self._monitor_task: asyncio.Task | None = None
        self._job_handle: Any = None

    def update_settings(self, **changes: Any) -> None:
        self.settings.update(changes)
        save_settings(self.settings)

    def test_config(self, config: dict[str, Any]) -> tuple[bool, str]:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        tmp_path = CONFIG_DIR / "xray_config.test.json"
        tmp_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            res = subprocess.run(
                [str(XRAY_EXE), "run", "-test", "-config", str(tmp_path)],
                cwd=str(XRAY_DIR),
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            output = (res.stdout + "\n" + res.stderr).strip()
            return res.returncode == 0, output
        except Exception as exc:
            return False, str(exc)
        finally:
            tmp_path.unlink(missing_ok=True)

    async def apply(self) -> tuple[bool, str]:
        async with self._lock:
            return await asyncio.to_thread(self._apply_sync)

    def _apply_sync(self) -> tuple[bool, str]:
        servers = self.state.get("servers") or []
        if not servers:
            self.last_error = "Нет проверенных серверов"
            return False, self.last_error
        config = build_xray_config(self.settings, servers)
        ok, output = self.test_config(config)
        if not ok:
            self.last_error = output[-1500:]
            log.error("Xray config test failed:\n%s", output)
            return False, self.last_error

        tmp_path = XRAY_CONFIG_PATH.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp_path.replace(XRAY_CONFIG_PATH)

        self._stop_proc()
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(
            [str(XRAY_EXE), "run", "-config", str(XRAY_CONFIG_PATH)],
            cwd=str(XRAY_DIR),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        self._job_handle = _assign_kill_on_close_job(self.proc)
        self.started_at = time.time()
        self.last_error = None
        log.info("Xray started (pid=%s) with %d servers", self.proc.pid, len(servers))
        return True, "OK"

    def _stop_proc(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=4)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        if self._job_handle and os.name == "nt":
            try:
                ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(self._job_handle)
            except Exception:
                pass
            self._job_handle = None

    async def start(self) -> None:
        self._stopping = False
        if not self.state.get("servers"):
            await self.refresh_keys()
        else:
            await self.apply()
        self._monitor_task = asyncio.create_task(self._monitor_loop())

    async def stop(self) -> None:
        self._stopping = True
        if self._monitor_task:
            self._monitor_task.cancel()
        self._stop_proc()

    async def _monitor_loop(self) -> None:
        while not self._stopping:
            await asyncio.sleep(5)
            if self.proc is not None and self.proc.poll() is not None and not self._stopping:
                code = self.proc.returncode
                log.warning("Xray exited with code %s, restarting in 3s...", code)
                await asyncio.sleep(3)
                if not self._stopping:
                    await self.apply()

    async def refresh_keys(self) -> dict[str, Any]:
        from .checker import run_check

        result = await run_check(
            mode=self.settings["mode"],
            country=self.settings["country"],
            xray_exe=XRAY_EXE,
            work_dir=LOGS_DIR,
            bind_ip=self.settings.get("bind_interface") or None,
            top_n=self.settings.get("top_n", 15),
        )
        previous_selected = self.settings.get("server_key")
        self.state = result
        save_state(result)
        if previous_selected and all(s["key"] != previous_selected for s in result["servers"]):
            self.update_settings(server_key=None)
        await self.apply()
        return result

    def local_proxy_url(self) -> str:
        port = self.settings["ports"]["http"]
        user = self.settings["proxy_user"]
        pwd = self.settings["proxy_pass"]
        return f"http://{user}:{pwd}@127.0.0.1:{port}"

    async def get_exit_ip(self) -> str | None:
        def _fetch() -> str | None:
            proxy = self.local_proxy_url()
            for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
                try:
                    r = requests.get(url, proxies={"http": proxy, "https": proxy}, timeout=8)
                    if r.ok:
                        return r.text.strip()
                except Exception:
                    continue
            return None

        return await asyncio.to_thread(_fetch)

    async def get_balancer_info(self) -> list[dict[str, Any]]:
        def _call() -> list[dict[str, Any]]:
            try:
                res = subprocess.run(
                    [
                        str(XRAY_EXE),
                        "api",
                        "bi",
                        f"--server=127.0.0.1:{self.settings['ports']['api']}",
                        "main",
                        "auto",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                text = (res.stdout + "\n" + res.stderr).strip()
                if not text:
                    return []
                try:
                    data = json.loads(text)
                    return data if isinstance(data, list) else [data]
                except json.JSONDecodeError:
                    return [{"raw": text}]
            except Exception as exc:
                return [{"error": str(exc)}]

        return await asyncio.to_thread(_call)

    async def get_stats(self) -> dict[str, Any]:
        def _call() -> dict[str, Any]:
            try:
                res = subprocess.run(
                    [
                        str(XRAY_EXE),
                        "api",
                        "statssys",
                        f"--server=127.0.0.1:{self.settings['ports']['api']}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                return json.loads(res.stdout or "{}")
            except Exception:
                return {}

        return await asyncio.to_thread(_call)
