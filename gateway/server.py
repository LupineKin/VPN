from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import qrcode
from aiohttp import web

from .checker import fetch_public_ip
from .xray_manager import ROOT, XrayManager

log = logging.getLogger("gateway.server")

STATIC_DIR = Path(__file__).resolve().parent / "static"
SS_METHOD = "2022-blake3-aes-128-gcm"

COUNTRIES_VPN = [
    {"id": "auto", "label": "🌍 Авто (рекомендуемые страны Европы)"},
    {"id": "germany", "label": "🇩🇪 Германия"},
    {"id": "sweden", "label": "🇸🇪 Швеция"},
    {"id": "netherlands", "label": "🇳🇱 Нидерланды"},
    {"id": "finland", "label": "🇫🇮 Финляндия"},
    {"id": "baltics", "label": "🇱🇹🇪🇪🇱🇻 Прибалтика"},
    {"id": "poland", "label": "🇵🇱 Польша"},
    {"id": "other", "label": "🌐 Остальные страны"},
]

COUNTRIES_WHITE = [
    {"id": "auto", "label": "🌍 Авто (все доступные)"},
    {"id": "finland", "label": "🇫🇮 Финляндия"},
    {"id": "germany", "label": "🇩🇪 Германия"},
    {"id": "sweden", "label": "🇸🇪 Швеция"},
    {"id": "netherlands", "label": "🇳🇱 Нидерланды"},
    {"id": "baltics", "label": "🇱🇹🇪🇪🇱🇻 Прибалтика"},
    {"id": "poland", "label": "🇵🇱 Польша"},
    {"id": "other", "label": "🌐 Остальные страны"},
    {"id": "russia", "label": "🇷🇺 Россия (Москва)"},
]


def build_ss_link(settings: dict[str, Any]) -> str:
    host = settings["lan_ip"]
    port = settings["ports"]["ss"]
    pwd = settings["ss_password"]
    raw = f"{SS_METHOD}:{pwd}".encode()
    b64 = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    name = quote(f"Home Gateway ({host})")
    return f"ss://{b64}@{host}:{port}#{name}"


def make_qr_data_url(text: str) -> str:
    img = qrcode.make(text, box_size=6, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def parse_selected_tag(balancer_info: list[dict[str, Any]]) -> str | None:
    for item in balancer_info:
        raw = item.get("raw", "")
        m = re.search(r"Selects:\s*\n\s*\d+\s+(node-\d+)", raw)
        if m:
            return m.group(1)
        selecting = item.get("selecting") or item.get("Selecting")
        if isinstance(selecting, list) and selecting:
            return str(selecting[0])
    return None


class GatewayApp:
    def __init__(self) -> None:
        self.mgr = XrayManager()
        self.checking = False
        self.check_message = ""
        self.last_refresh_monotonic = 0.0
        self.real_ip: str | None = None
        self.exit_ip: str | None = None
        self.active_tag: str | None = None
        self._fail_count = 0
        self._bg_task: asyncio.Task | None = None
        self._refresh_lock = asyncio.Lock()
        self._other_countries: list[str] = []

    async def start_background(self) -> None:
        self.real_ip = await asyncio.to_thread(fetch_public_ip)
        if self.mgr.state.get("servers"):
            await self.mgr.start()
        else:
            await self.mgr.start()
        self.last_refresh_monotonic = time.monotonic()
        self._bg_task = asyncio.create_task(self._background_loop())

    async def stop_background(self) -> None:
        if self._bg_task:
            self._bg_task.cancel()
        await self.mgr.stop()

    async def refresh_keys(self) -> dict[str, Any]:
        async with self._refresh_lock:
            if self.checking:
                return {"ok": False, "error": "Проверка уже выполняется"}
            self.checking = True
            self.check_message = "Загрузка и проверка ключей..."
            try:
                result = await self.mgr.refresh_keys()
                self.last_refresh_monotonic = time.monotonic()
                self._fail_count = 0
                await self.update_live_status(retries=4)
                if not self._other_countries:
                    self._other_countries = await asyncio.to_thread(self._load_other_countries)
                return {"ok": True, "total_working": result["total_working"]}
            except Exception as exc:
                log.exception("Key refresh failed")
                return {"ok": False, "error": str(exc)}
            finally:
                self.checking = False
                self.check_message = ""

    async def update_live_status(self, retries: int = 1) -> None:
        if self.mgr.proc is None or self.mgr.proc.poll() is not None:
            self.exit_ip = None
            self.active_tag = None
            return
        for attempt in range(retries):
            info, exit_ip = await asyncio.gather(
                self.mgr.get_balancer_info(), self.mgr.get_exit_ip()
            )
            self.active_tag = parse_selected_tag(info)
            self.exit_ip = exit_ip
            if exit_ip or attempt + 1 >= retries:
                break
            await asyncio.sleep(1.5)
        if exit_ip:
            self._fail_count = 0
        else:
            self._fail_count += 1

    async def _background_loop(self) -> None:
        tick = 0
        while True:
            await asyncio.sleep(15)
            tick += 1
            try:
                if not self.checking and self.mgr.proc is not None:
                    await self.update_live_status()
                    if self._fail_count >= 4 and (time.monotonic() - self.last_refresh_monotonic) > 120:
                        log.warning("No internet through gateway for 60s, re-checking keys...")
                        self._fail_count = 0
                        asyncio.create_task(self.refresh_keys())
                    elif (time.monotonic() - self.last_refresh_monotonic) > (
                        self.mgr.settings.get("update_interval_min", 30) * 60
                    ):
                        asyncio.create_task(self.refresh_keys())
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.debug("Background status error: %s", exc)

    def status_payload(self) -> dict[str, Any]:
        s = self.mgr.settings
        state = self.mgr.state
        active_server = None
        tag_to_idx = None
        if self.active_tag and self.active_tag.startswith("node-"):
            try:
                tag_to_idx = int(self.active_tag.split("-")[1]) - 1
                if 0 <= tag_to_idx < len(state.get("servers", [])):
                    active_server = state["servers"][tag_to_idx]
            except Exception:
                pass
        if active_server is None and s.get("server_key"):
            for srv in state.get("servers", []):
                if srv["key"] == s["server_key"]:
                    active_server = srv
                    break
        if active_server is None and state.get("servers") and not s.get("server_key"):
            active_server = state["servers"][0]

        lan_ip = s["lan_ip"]
        ss_url = build_ss_link(s)
        panel_url = f"http://{lan_ip}:{s['ports']['web']}"

        return {
            "running": self.mgr.proc is not None and self.mgr.proc.poll() is None,
            "uptime_sec": int(time.time() - self.mgr.started_at) if self.mgr.started_at else 0,
            "last_error": self.mgr.last_error,
            "checking": self.checking,
            "check_message": self.check_message,
            "next_check_in_sec": max(
                0,
                int(
                    s.get("update_interval_min", 30) * 60
                    - (time.monotonic() - self.last_refresh_monotonic)
                ),
            ),
            "settings": s,
            "countries": COUNTRIES_VPN if s["mode"] == "vpn" else COUNTRIES_WHITE,
            "other_countries": self._other_countries,
            "state": state,
            "active_tag": self.active_tag,
            "active_server": active_server,
            "exit_ip": self.exit_ip,
            "real_ip": self.real_ip,
            "conn": {
                "panel_url": panel_url,
                "http_proxy": f"{lan_ip}:{s['ports']['http']}",
                "socks_proxy": f"{lan_ip}:{s['ports']['socks']}",
                "ss_host": lan_ip,
                "ss_port": s["ports"]["ss"],
                "ss_method": SS_METHOD,
                "ss_url": ss_url,
                "ss_qr": make_qr_data_url(ss_url),
                "panel_qr": make_qr_data_url(panel_url),
            },
        }

    def _load_other_countries(self) -> list[str]:
        try:
            from .checker import KEYS_URL, _http_get

            resp = _http_get(KEYS_URL, timeout=8)
            if resp:
                data = resp.json()
                return sorted(
                    (data.get("other_countries") or {}).keys(),
                    key=lambda k: (data["other_countries"][k].get("total_working", 0)),
                    reverse=True,
                )
        except Exception:
            pass
        return []


app_state = GatewayApp()


async def handle_index(request: web.Request) -> web.Response:
    return web.FileResponse(STATIC_DIR / "index.html")


async def handle_status(request: web.Request) -> web.Response:
    return web.json_response(app_state.status_payload())


async def handle_refresh(request: web.Request) -> web.Response:
    if app_state.checking:
        return web.json_response({"ok": False, "error": "Проверка уже идёт"}, status=409)
    asyncio.create_task(app_state.refresh_keys())
    return web.json_response({"ok": True, "started": True})


async def handle_settings(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "Invalid JSON"}, status=400)

    allowed = {"mode", "country", "server_key", "ru_direct", "update_interval_min"}
    changes = {k: v for k, v in body.items() if k in allowed}
    if "mode" in changes and changes["mode"] not in {"vpn", "white"}:
        return web.json_response({"ok": False, "error": "Unknown mode"}, status=400)

    old_mode = app_state.mgr.settings["mode"]
    old_country = app_state.mgr.settings["country"]

    if "country" in changes and changes["country"].startswith("other:"):
        pass

    app_state.mgr.update_settings(**changes)
    need_recheck = ("mode" in changes and changes["mode"] != old_mode) or (
        "country" in changes and changes["country"] != old_country
    )

    if need_recheck:
        if not app_state.checking:
            asyncio.create_task(app_state.refresh_keys())
        return web.json_response({"ok": True, "rechecking": True})

    ok, msg = await app_state.mgr.apply()
    if not ok and not app_state.mgr.state.get("servers"):
        asyncio.create_task(app_state.refresh_keys())
        return web.json_response({"ok": True, "rechecking": True})
    if ok:
        await app_state.update_live_status(retries=4)
    return web.json_response({"ok": ok, "message": msg})


async def handle_qr(request: web.Request) -> web.Response:
    text = request.query.get("text", "")
    if not text or len(text) > 2048:
        return web.Response(status=400)
    return web.json_response({"qr": make_qr_data_url(text)})


async def handle_autostart(request: web.Request) -> web.Response:
    try:
        body = await request.json()
        enable = bool(body.get("enable"))
    except Exception:
        return web.json_response({"ok": False, "error": "Invalid JSON"}, status=400)
    ok, msg = set_autostart(enable)
    if ok:
        app_state.mgr.update_settings(autostart=enable)
    return web.json_response({"ok": ok, "message": msg})


def set_autostart(enable: bool) -> tuple[bool, str]:
    import subprocess

    task_name = "VPN-Gateway-Autostart"
    pythonw = Path(os.sys.executable).with_name("pythonw.exe")
    if not pythonw.exists():
        pythonw = Path(os.sys.executable)
    if enable:
        cmd = [
            "schtasks",
            "/Create",
            "/F",
            "/SC",
            "ONLOGON",
            "/RL",
            "LIMITED",
            "/TN",
            task_name,
            "/TR",
            f'"{pythonw}" -m gateway.server --no-browser',
        ]
    else:
        cmd = ["schtasks", "/Delete", "/F", "/TN", task_name]
    res = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if res.returncode == 0:
        return True, "Автозапуск обновлён"
    return False, (res.stdout + res.stderr).strip()


async def main_async(open_browser: bool = True) -> None:
    from .xray_manager import LOGS_DIR

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    file_handler = logging.FileHandler(LOGS_DIR / "gateway.log", encoding="utf-8")
    handlers.append(file_handler)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
    pid_path = LOGS_DIR / "gateway.pid"
    pid_path.write_text(str(os.getpid()), encoding="utf-8")
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/status", handle_status)
    app.router.add_post("/api/refresh", handle_refresh)
    app.router.add_post("/api/settings", handle_settings)
    app.router.add_post("/api/autostart", handle_autostart)
    app.router.add_get("/api/qr", handle_qr)
    app.router.add_static("/static/", STATIC_DIR)

    port = app_state.mgr.settings["ports"]["web"]
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)

    await app_state.start_background()
    await site.start()
    log.info("Веб-панель запущена: http://127.0.0.1:%d (LAN: %s)", port, app_state.status_payload()["conn"]["panel_url"])

    if open_browser:
        import webbrowser

        webbrowser.open(f"http://127.0.0.1:{port}")

    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    finally:
        await app_state.stop_background()
        await runner.cleanup()
        pid_path.unlink(missing_ok=True)


def main() -> None:
    import sys

    no_browser = "--no-browser" in sys.argv
    try:
        asyncio.run(main_async(open_browser=not no_browser))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
