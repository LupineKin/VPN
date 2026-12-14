from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

TCP_KEEPALIVE = {"tcpKeepAliveIdle": 300, "tcpKeepAliveInterval": 60}

NETWORK_ALIASES = {
    "tcp": "raw",
    "raw": "raw",
    "ws": "ws",
    "websocket": "ws",
    "httpupgrade": "httpupgrade",
    "xhttp": "xhttp",
    "splithttp": "xhttp",
    "grpc": "grpc",
    "h2": "http",
    "http": "http",
    "kcp": "kcp",
    "mkcp": "kcp",
    "quic": "quic",
    "domainSocket": "domainsocket",
    "domainsocket": "domainsocket",
}


def parse_host_port(link: str) -> tuple[str | None, int | None]:
    try:
        parsed = urlparse(link.strip())
        if parsed.scheme.lower() != "vless" or not parsed.hostname or not parsed.port:
            return None, None
        return parsed.hostname, parsed.port
    except Exception:
        return None, None


def parse_remark(link: str) -> str:
    frag = link.split("#", 1)[1] if "#" in link else ""
    return unquote(frag).strip()


def parse_country_from_remark(link: str) -> tuple[str | None, str]:
    remark = parse_remark(link)
    match = re.search(
        r"([A-Z][A-Za-zÀ-ž](?:[A-Za-zÀ-ž\s\-]*[A-Za-zÀ-ž])?)(?:\s*[,|])",
        remark,
    )
    if not match:
        return None, "🌍"
    country = match.group(1).strip()
    flag = remark[: match.start()].strip() or "🌍"
    return country, flag


def _first(params: dict[str, list[str]], key: str, default: str = "") -> str:
    values = params.get(key)
    if not values:
        return default
    return values[0]


def _as_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes"}


def _is_private_host(host: str) -> bool:
    if host.lower() in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return "." not in host


def _parse_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        m = re.match(r"^\s*(-?\d+)", value)
        if m:
            return int(m.group(1))
    return None


def sanitize_finalmask(raw_fm: str) -> dict[str, Any] | None:
    if not raw_fm:
        return None
    try:
        fm = json.loads(raw_fm)
    except Exception:
        return None
    if not isinstance(fm, dict):
        return None
    quic = fm.get("quicParams")
    if isinstance(quic, dict):
        clean_quic: dict[str, Any] = {}
        for key, value in quic.items():
            if key in {
                "maxIdleTimeout",
                "keepAlivePeriod",
                "maxIncomingStreams",
                "initialStreamReceiveWindow",
                "maxStreamReceiveWindow",
                "initialConnectionReceiveWindow",
                "maxConnectionReceiveWindow",
                "debugLog",
            }:
                parsed = _parse_int(value)
                if parsed is not None:
                    clean_quic[key] = parsed
            elif key == "congestion" and isinstance(value, str):
                clean_quic[key] = value
            elif key == "brutal" and isinstance(value, dict):
                up = _parse_int(value.get("upMbps") or value.get("up"))
                down = _parse_int(value.get("downMbps") or value.get("down"))
                brutal: dict[str, int] = {}
                if up is not None:
                    brutal["upMbps"] = up
                if down is not None:
                    brutal["downMbps"] = down
                if brutal:
                    clean_quic["brutal"] = brutal
        if clean_quic:
            fm["quicParams"] = clean_quic
        else:
            fm.pop("quicParams", None)
    return fm


def parse_vless_link(
    link: str,
    tag: str = "proxy",
    bind_interface: str | None = None,
    sockopt_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    link = link.strip()
    parsed = urlparse(link)
    if parsed.scheme.lower() != "vless":
        raise ValueError("Not a vless:// link")
    if not parsed.hostname or not parsed.port:
        raise ValueError("Missing host or port in VLESS link")
    uuid = unquote(parsed.username or "")
    if not uuid:
        raise ValueError("Missing UUID in VLESS link")

    params = parse_qs(parsed.query, keep_blank_values=True)

    user: dict[str, Any] = {
        "id": uuid,
        "encryption": _first(params, "encryption", "none") or "none",
    }
    flow = _first(params, "flow")
    if flow:
        user["flow"] = flow
    packet_encoding = _first(params, "packetEncoding") or _first(params, "packet-encoding")
    if packet_encoding and packet_encoding.lower() != "none":
        user["packetEncoding"] = packet_encoding

    outbound: dict[str, Any] = {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port,
                    "users": [user],
                }
            ]
        },
    }

    raw_type = (_first(params, "type", "tcp") or "tcp").strip()
    network = NETWORK_ALIASES.get(raw_type, NETWORK_ALIASES.get(raw_type.lower(), "raw"))

    sockopt: dict[str, Any] = dict(TCP_KEEPALIVE)
    if bind_interface:
        sockopt["interface"] = bind_interface
    if sockopt_override:
        sockopt.update(sockopt_override)

    stream: dict[str, Any] = {
        "network": network,
        "sockopt": sockopt,
    }

    path = _first(params, "path", "/") or "/"
    host = _first(params, "host")
    mode = _first(params, "mode")
    header_type = _first(params, "headerType", "none") or "none"

    if network == "raw":
        stream["rawSettings"] = {"header": {"type": header_type}}
        if host and header_type == "http":
            stream["rawSettings"]["header"]["request"] = {
                "headers": {"Host": [host]}
            }
    elif network == "ws":
        ws: dict[str, Any] = {"path": path}
        if host:
            ws["host"] = host
        stream["wsSettings"] = ws
    elif network == "httpupgrade":
        hu: dict[str, Any] = {"path": path}
        if host:
            hu["host"] = host
        stream["httpupgradeSettings"] = hu
    elif network == "xhttp":
        xh: dict[str, Any] = {"path": path, "mode": mode or "auto"}
        if host:
            xh["host"] = host
        stream["xhttpSettings"] = xh
    elif network == "grpc":
        grpc: dict[str, Any] = {
            "serviceName": _first(params, "serviceName", path.strip("/")),
            "multiMode": _as_bool(_first(params, "multiMode", "false")),
        }
        authority = _first(params, "authority") or host
        if authority:
            grpc["authority"] = authority
        stream["grpcSettings"] = grpc
    elif network == "http":
        h2: dict[str, Any] = {"path": path}
        if host:
            h2["host"] = [host]
        stream["httpSettings"] = h2
    elif network == "kcp":
        kcp: dict[str, Any] = {"header": {"type": header_type}}
        seed = _first(params, "seed")
        if seed:
            kcp["seed"] = seed
        stream["kcpSettings"] = kcp

    security = (_first(params, "security", "none") or "none").strip().lower()
    sni = _first(params, "sni") or host
    fingerprint = _first(params, "fp") or "chrome"
    alpn_raw = _first(params, "alpn")
    alpn = [a.strip() for a in alpn_raw.split(",") if a.strip()] if alpn_raw else []
    insecure = _as_bool(_first(params, "allowInsecure")) or _as_bool(_first(params, "insecure"))

    if security == "tls":
        tls: dict[str, Any] = {
            "serverName": sni or parsed.hostname,
            "fingerprint": fingerprint,
            "allowInsecure": insecure,
        }
        if alpn:
            tls["alpn"] = alpn
        cs = _first(params, "cs")
        if cs:
            tls["cipherSuites"] = cs
        ech = _first(params, "ech")
        if ech:
            tls["echConfigList"] = ech
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        reality: dict[str, Any] = {
            "serverName": sni or parsed.hostname,
            "fingerprint": fingerprint,
            "publicKey": _first(params, "pbk"),
            "shortId": _first(params, "sid"),
            "spiderX": _first(params, "spx", "/") or "/",
        }
        pqv = _first(params, "pqv")
        if pqv:
            reality["mldsa65Verify"] = pqv
        stream["security"] = "reality"
        stream["realitySettings"] = reality
    else:
        stream["security"] = "none"
        if user["encryption"] == "none" and not _is_private_host(parsed.hostname):
            raise ValueError(
                "Plaintext VLESS (security=none, encryption=none) to public address is prohibited in Xray v26"
            )

    fm = sanitize_finalmask(_first(params, "fm"))
    if fm:
        stream["finalmask"] = fm

    outbound["streamSettings"] = stream
    return outbound
