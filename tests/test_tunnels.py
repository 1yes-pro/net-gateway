"""Плагинные туннели во внутренние сети: конфигурация и сужение списков, динамическая загрузка плагинов,
RFC 6238 TOTP, жизненный цикл MFA (1Yes «Решения» + контрольный API /_tunnels/<name>/mfa), маршрутизация Egress,
повышение data_class на входе Front, TCP-проброс портов (ports:), OpenVPN management MFA и обратный relay."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["NETGW_CLIENT_SECRET"] = "test-secret"
os.environ["NETGW_API_TOKEN"] = "api-token"

from netgw.api import Api, Front  # noqa: E402
from netgw.audit import Audit  # noqa: E402
from netgw.config import ConfigError, check, client_token, load  # noqa: E402
from netgw.dlp import Scanner  # noqa: E402
from netgw.egress import Egress  # noqa: E402
from netgw.tunnel_plugins import (  # noqa: E402
    MfaHandler,
    MfaRequiredError,
    OpenVPNPlugin,
    RelayAgent,
    RelayPlugin,
    TunnelPlugin,
    TunnelState,
    generate_totp,
    register_plugin,
    unregister_plugin,
    verify_totp,
)
from netgw.tunnel_plugins.openvpn import parse_ovpn_profile  # noqa: E402
from netgw.tunnel_plugins.wireguard import parse_wireguard_profile  # noqa: E402
from netgw.tunnels import TunnelManager  # noqa: E402


def hello(sni: str) -> bytes:
    """Минимальный TLS ClientHello с расширением server_name."""
    name = sni.encode()
    ext_sni = (0).to_bytes(2, "big") + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big") + \
        b"\x00" + len(name).to_bytes(2, "big") + name
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + \
        len(ext_sni).to_bytes(2, "big") + ext_sni
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def auth_hdr(client: str) -> str:
    tok = client_token("test-secret", client)
    return "Proxy-Authorization: Basic " + base64.b64encode(f"{client}:{tok}".encode()).decode() + "\r\n"


async def start_echo_server() -> tuple[asyncio.AbstractServer, int, list[bytes]]:
    got: list[bytes] = []

    async def h(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            data = await r.read(65536)
            got.append(data)
            w.write(b"TUNNEL-ECHO:" + data[:16])
            await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    return srv, int(srv.sockets[0].getsockname()[1]), got


class MockTunnelPlugin(TunnelPlugin):
    """Тестовый in-process плагин: перенаправляет dial(host, port) на локальный тестовый эхо-сервер."""

    kind = "mock"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.dialed: list[tuple[str, int]] = []
        self.received_credentials: list[str | None] = []

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        opts = cfg.get("options") or {}
        if "backend_port" not in opts:
            raise ValueError("mock: нужен options.backend_port")

    async def start(self) -> None:
        self.started_at = 1.0
        if self.mfa is not None and self.mfa.needs_auth():
            self.state = TunnelState.NEEDS_MFA
            res = await self.request_mfa(reason="initial_connect")
            if res.get("status") == "authenticated":
                self.state = TunnelState.CONNECTED
            else:
                self.state = TunnelState.PENDING_MFA
        else:
            self.state = TunnelState.CONNECTED

    async def stop(self) -> None:
        self.state = TunnelState.STOPPED

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        self.received_credentials.append(credential)
        await super().on_mfa_authenticated(credential)

    async def dial(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.mfa is not None and not self.mfa.is_authenticated():
            raise MfaRequiredError(self.name, state=self.mfa.state)
        if self.state != TunnelState.CONNECTED:
            raise RuntimeError(f"не подключён: {self.state}")
        self.dialed.append((host, port))
        bport = int(self.cfg["options"]["backend_port"])
        return await asyncio.wait_for(asyncio.open_connection("127.0.0.1", bport), timeout)


# 1. RFC 6238 TOTP ----------------------------------------------------------------------------------------------------

def test_totp_rfc6238_vectors() -> None:
    # Точные тестовые векторы RFC 6238 Appendix B (8 цифр, шаг 30с)
    sha1_key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # Base32("12345678901234567890")
    sha1_vectors = [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ]
    for ts, expected in sha1_vectors:
        got = generate_totp(sha1_key, for_time=ts, period=30, digits=8, algorithm="sha1")
        assert got == expected, f"SHA1 t={ts}: {got} != {expected}"

    sha256_key = "raw:12345678901234567890123456789012"
    assert generate_totp(sha256_key, for_time=59, period=30, digits=8, algorithm="sha256") == "46119246"
    assert generate_totp(sha256_key, for_time=1234567890, period=30, digits=8, algorithm="sha256") == "91819424"

    sha512_key = "raw:1234567890123456789012345678901234567890123456789012345678901234"
    assert generate_totp(sha512_key, for_time=59, period=30, digits=8, algorithm="sha512") == "90693936"
    assert generate_totp(sha512_key, for_time=1234567890, period=30, digits=8, algorithm="sha512") == "93441116"

    # 6 цифр + verify_totp с пробелами и без padding
    code6 = generate_totp("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", for_time=1234567890, digits=6)
    assert len(code6) == 6 and code6 == "005924"
    assert verify_totp(sha1_key, code6, for_time=1234567895, digits=6)
    assert not verify_totp(sha1_key, "000000", for_time=1234567895, digits=6)


# 2. Конфигурация, парсеры профилей и динамическая загрузка плагинов --------------------------------------------------

def test_config_and_profiles() -> None:
    # Валидная конфигурация: WireGuard + OpenVPN(TOTP) + OpenVPN(Decision) + Relay + сужение vpn: в блоках
    cfg = check({
        "org": "acme",
        "mode": "enforce",
        "tunnels": {
            "office": {
                "kind": "wireguard",
                "mode": "userspace",
                "profile_env": "NETGW_TUNNEL_OFFICE",
                "allow": ["1c.corp.local:443", "*.svc.corp.local:443", "10.20.0.0/16:443", "sql.corp.local:1433"],
                "data_class": "internal",
                "ports": {15433: "sql.corp.local:1433"},
            },
            "bank": {
                "kind": "openvpn",
                "profile_env": "NETGW_TUNNEL_BANK",
                "credentials_env": "NETGW_TUNNEL_BANK_CREDS",
                "allow": ["api.bank.internal:443"],
                "data_class": "personal",
                "mfa": {
                    "kind": "totp",
                    "secret_env": "NETGW_TUNNEL_BANK_TOTP",
                    "digits": 6,
                    "period": 30,
                    "challenge_mode": "dynamic",
                },
            },
            "erp": {
                "kind": "openvpn",
                "profile_env": "NETGW_TUNNEL_ERP",
                "allow": ["erp.client.local:443"],
                "data_class": "commercial",
                "mfa": {
                    "kind": "decision",
                    "decision_url": "https://cloud.1yes.pro/api/v1/decisions",
                    "deciders": ["mikhail@acme.ru"],
                    "route": "any",
                    "due": "10m",
                    "session_ttl": "8h",
                    "reauth_before_s": "5m",
                },
            },
            "edge": {
                "kind": "relay",
                "token_env": "NETGW_RELAY_EDGE",
                "allow": ["10.99.0.5:8443"],
                "data_class": "internal",
                "options": {"listen": "127.0.0.1:0"},
            },
        },
        "egress": {
            "clients": {
                "blocks": {
                    "billing": {
                        "network": [
                            "api.telegram.org",
                            "vpn:office/1c.corp.local:443",
                            "vpn:office/pay.svc.corp.local:443",
                            "vpn:office/10.20.1.5:443",
                            "vpn:office/10.20.1.0/24:443",
                        ],
                    },
                },
            },
        },
    })
    blk = cfg["egress"]["clients"]["blocks"]["billing"]
    assert blk["allow"] == ["api.telegram.org"]
    assert len(blk["vpn"]) == 4

    # Негативные проверки: неизвестный туннель, расширение хоста/порта/wildcard/CIDR, неверный порт в ports:
    bad_cases = [
        # неизвестный туннель
        {"tunnels": {}, "egress": {"clients": {"blocks": {"b": {"network": ["vpn:ghost/a.local:443"]}}}}},
        # хост не в allow туннеля
        {"tunnels": {"off": {"kind": "wireguard", "profile_env": "X", "allow": ["1c.corp.local:443"]}},
         "egress": {"clients": {"blocks": {"b": {"network": ["vpn:off/other.corp.local:443"]}}}}},
        # другой порт
        {"tunnels": {"off": {"kind": "wireguard", "profile_env": "X", "allow": ["1c.corp.local:443"]}},
         "egress": {"clients": {"blocks": {"b": {"network": ["vpn:off/1c.corp.local:8443"]}}}}},
        # wildcard шире конкретного хоста
        {"tunnels": {"off": {"kind": "wireguard", "profile_env": "X", "allow": ["1c.corp.local:443"]}},
         "egress": {"clients": {"blocks": {"b": {"network": ["vpn:off/*.corp.local:443"]}}}}},
        # CIDR шире подсети туннеля
        {"tunnels": {"off": {"kind": "wireguard", "profile_env": "X", "allow": ["10.20.1.0/24:443"]}},
         "egress": {"clients": {"blocks": {"b": {"network": ["vpn:off/10.20.0.0/16:443"]}}}}},
        # ports: цель не входит в allow туннеля
        {"tunnels": {"off": {"kind": "wireguard", "profile_env": "X", "allow": ["1c.corp.local:443"],
                             "ports": {15433: "sql.corp.local:1433"}}}},
        # дублирующийся локальный порт в двух туннелях
        {"tunnels": {
            "a": {"kind": "wireguard", "profile_env": "X", "allow": ["db:5432"], "ports": {15432: "db:5432"}},
            "b": {"kind": "wireguard", "profile_env": "Y", "allow": ["db:5432"], "ports": {15432: "db:5432"}},
        }},
    ]
    for case in bad_cases:
        try:
            check(case)
            raise AssertionError(f"должен был отклонить: {case}")
        except ConfigError:
            pass

    # Парсер WireGuard INI: валидный и битый ключ, секреты не попадают в метаданные
    priv = base64.b64encode(b"A" * 32).decode()
    pub = base64.b64encode(b"B" * 32).decode()
    meta = parse_wireguard_profile(f"[Interface]\nPrivateKey = {priv}\nAddress = 10.20.0.2/24\n"
                                   f"[Peer]\nPublicKey = {pub}\nAllowedIPs = 10.20.0.0/16\nEndpoint = vpn.acme.ru:51820\n")
    assert meta["addresses"] == ["10.20.0.2/24"] and len(meta["peers"]) == 1
    assert priv not in json.dumps(meta)
    try:
        parse_wireguard_profile("[Interface]\nPrivateKey = not-a-key\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = x\nAllowedIPs = 10.0.0.0/8\n")
        raise AssertionError("битый PrivateKey должен падать")
    except Exception:
        pass

    # Парсер OpenVPN: валидный и запрет опасных директив
    ovpn_meta = parse_ovpn_profile("client\ndev tun\nproto udp\nremote vpn.acme.ru 1194\nauth-user-pass\n<ca>\nCERT\n</ca>\n")
    assert ovpn_meta["remotes"] == ["vpn.acme.ru 1194"] and ovpn_meta["auth_user_pass"] is True
    for dangerous in ("client\nremote x 1194\nup /bin/sh\n", "client\nremote x 1194\nscript-security 2\n"):
        try:
            parse_ovpn_profile(dangerous)
            raise AssertionError(f"должен был запретить опасную директиву: {dangerous}")
        except Exception:
            pass

    # Динамическая загрузка стороннего плагина через tunnel_plugins_dir и plugin: "file.py:Class"
    with tempfile.TemporaryDirectory() as td:
        pdir = Path(td) / "plugins"
        pdir.mkdir()
        (pdir / "acme_vpn.py").write_text(
            "from netgw.tunnel_plugins.base import TunnelPlugin, TunnelState\n"
            "class AcmeCorpVpn(TunnelPlugin):\n"
            "    kind = 'acme-vpn'\n"
            "    async def start(self): self.state = TunnelState.CONNECTED\n"
            "    async def stop(self): self.state = TunnelState.STOPPED\n"
            "    async def dial(self, host, port, timeout=15.0): raise NotImplementedError\n",
            encoding="utf-8",
        )
        cfg_file = Path(td) / "gateway.json"
        cfg_file.write_text(json.dumps({
            "org": "acme",
            "tunnel_plugins_dir": "plugins",
            "tunnels": {
                "by_kind": {"kind": "acme-vpn", "allow": ["int.acme.local:443"]},
                "by_spec": {"plugin": str(pdir / "acme_vpn.py") + ":AcmeCorpVpn", "allow": ["int2.acme.local:443"]},
            },
        }), encoding="utf-8")
        loaded = load(cfg_file)
        assert loaded["tunnels"]["by_kind"]["kind"] == "acme-vpn"
        assert loaded["tunnels"]["by_spec"]["kind"] == "acme-vpn"
        unregister_plugin("acme-vpn")


# 3. Egress + повышение data_class + запрет чужому блоку + TCP ports: ------------------------------------------------

async def _scenario_egress_and_ports() -> None:
    register_plugin("mock", MockTunnelPlugin)
    try:
        up_srv, up_port, up_got = await start_echo_server()
        cfg = check({
            "org": "acme",
            "mode": "enforce",
            "tunnels": {
                "office": {
                    "kind": "mock",
                    "allow": ["1c.corp.local:443", "sql.corp.local:1433"],
                    "data_class": "internal",
                    "ports": {0: {"target": "sql.corp.local:1433", "bind": "127.0.0.1"}},
                    "options": {"backend_port": up_port},
                },
            },
            "egress": {
                "allow": [],
                "clients": {
                    "blocks": {
                        "billing": {"network": ["vpn:office/1c.corp.local:443"]},
                        "other": {"network": ["api.allowed.test:443"]},
                    },
                },
            },
        })
        buf = io.StringIO()
        audit = Audit({}, "acme", stream=buf)
        tm = TunnelManager(cfg, audit)
        await tm.start(start_supervisor=False)

        eg = Egress(cfg, audit, Scanner(cfg["dlp"]), tunnels=tm)
        proxy_srv = await eg.serve("127.0.0.1", 0)
        pport = int(proxy_srv.sockets[0].getsockname()[1])

        async def do_connect(target: str, client: str, sni_host: str) -> tuple[str, bytes]:
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth_hdr(client)}\r\n".encode())
            await w.drain()
            head = (await r.readuntil(b"\r\n\r\n")).decode()
            st = head.split("\r\n")[0] + " "
            rest = b""
            if " 200 " in st:
                w.write(hello(sni_host))
                await w.drain()
                rest = await asyncio.wait_for(r.read(200), 3)
            else:
                rest = await r.read()
            w.close()
            return st, rest

        # Разрешённый блок billing -> 1c.corp.local:443 идёт через плагин туннеля
        st_ok, data_ok = await do_connect("1c.corp.local:443", "billing", "1c.corp.local")
        assert " 200 " in st_ok and data_ok.startswith(b"TUNNEL-ECHO:"), (st_ok, data_ok)
        # Явная адресация vpn:office/1c.corp.local:443 тоже работает для billing
        st_exp, data_exp = await do_connect("vpn:office/1c.corp.local:443", "billing", "1c.corp.local")
        assert " 200 " in st_exp and data_exp.startswith(b"TUNNEL-ECHO:"), (st_exp, data_exp)
        # Чужой блок other НЕ может попасть в туннель
        st_other, _ = await do_connect("1c.corp.local:443", "other", "1c.corp.local")
        assert " 403 " in st_other, st_other
        st_other_exp, _ = await do_connect("vpn:office/1c.corp.local:443", "other", "1c.corp.local")
        assert " 403 " in st_other_exp, st_other_exp
        # billing НЕ может попасть на sql.corp.local:1433 через CONNECT, т.к. блок сузил список до 1c.corp.local:443
        st_narrow, _ = await do_connect("sql.corp.local:1433", "billing", "sql.corp.local")
        assert " 403 " in st_narrow, st_narrow

        # Проверка повышения data_class сессии billing и проброса заголовков через Front к LiteLLM!
        sess = tm.client_session("acme/billing#42")
        assert sess is not None and sess["data_class"] == "internal" and "vpn:office:internal" in sess["sources"], sess

        seen_front_headers: list[str] = []

        async def fake_llm(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            head = (await r.readuntil(b"\r\n\r\n")).decode("latin-1")
            seen_front_headers.append(head)
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await w.drain()
            w.close()

        llm_srv = await asyncio.start_server(fake_llm, "127.0.0.1", 0)
        llm_port = int(llm_srv.sockets[0].getsockname()[1])
        front_srv = await Front(audit, ("127.0.0.1", llm_port), tunnels=tm).serve("127.0.0.1", 0)
        fport = int(front_srv.sockets[0].getsockname()[1])

        fr, fw = await asyncio.open_connection("127.0.0.1", fport)
        fw.write(b"POST /v1/messages HTTP/1.1\r\nHost: gw\r\nX-OAF-Agent: acme/billing#42\r\n"
                 b"X-Netgw-Data-Class: public\r\nContent-Length: 2\r\n\r\n{}")
        await fw.drain()
        await fr.read()
        fw.close()
        assert seen_front_headers and "X-Netgw-Data-Class: internal" in seen_front_headers[0], seen_front_headers
        assert "vpn:office:internal" in seen_front_headers[0], seen_front_headers

        # TCP-проброс ports: прямое подключение к открытому порту шлюза
        fwd_port = tm.bound_ports[("office", 0)]
        tr, tw = await asyncio.open_connection("127.0.0.1", fwd_port)
        tw.write(b"SELECT 1;")
        await tw.drain()
        reply = await asyncio.wait_for(tr.read(100), 3)
        tw.close()
        await tw.wait_closed()
        await asyncio.sleep(0.05)
        assert reply.startswith(b"TUNNEL-ECHO:SELECT 1;"), reply

        plugin = tm.get("office")
        assert isinstance(plugin, MockTunnelPlugin)
        assert ("1c.corp.local", 443) in plugin.dialed
        assert ("sql.corp.local", 1433) in plugin.dialed

        events = [json.loads(line) for line in buf.getvalue().splitlines()]
        t_close = [e for e in events if e["kind"] == "tunnel" and e.get("phase") == "close" and e.get("tunnel") == "office"]
        assert t_close and t_close[0]["data_class"] == "internal" and t_close[0]["plugin"] == "mock", t_close
        p_close = [e for e in events if e["kind"] == "tunnel_port" and e.get("phase") == "close"]
        assert p_close and p_close[0]["dest"] == "sql.corp.local:1433" and p_close[0]["bytes_up"] >= 9, p_close

        front_srv.close()
        llm_srv.close()
        proxy_srv.close()
        await tm.stop()
        up_srv.close()
    finally:
        unregister_plugin("mock")


def test_egress_and_ports() -> None:
    asyncio.run(_scenario_egress_and_ports())


# 4. Жизненный цикл MFA (Decision через «Решения» + TOTP + контрольный API /_tunnels/<name>/mfa) ---------------------

async def _scenario_mfa_lifecycle() -> None:
    register_plugin("mock", MockTunnelPlugin)
    try:
        up_srv, up_port, _ = await start_echo_server()
        now_box = [1000.0]
        sent_decisions: list[dict[str, Any]] = []

        async def fake_post(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
            sent_decisions.append({"url": url, "payload": payload, "headers": headers})
            return 200, {"decision_id": f"dec_{len(sent_decisions)}"}

        os.environ["NETGW_TEST_TOTP"] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        cfg = check({
            "org": "acme",
            "mode": "enforce",
            "tunnels": {
                "erp": {
                    "kind": "mock",
                    "allow": ["erp.corp.local:443"],
                    "data_class": "personal",
                    "options": {"backend_port": up_port},
                    "mfa": {
                        "kind": "decision",
                        "decision_url": "https://cloud.1yes.pro/api/v1/decisions",
                        "deciders": ["mikhail@acme.ru"],
                        "route": "any",
                        "due": "10m",
                        "session_ttl": 300,
                        "reauth_before_s": 60,
                    },
                },
                "auto": {
                    "kind": "mock",
                    "allow": ["auto.corp.local:443"],
                    "data_class": "commercial",
                    "options": {"backend_port": up_port},
                    "mfa": {
                        "kind": "totp",
                        "secret_env": "NETGW_TEST_TOTP",
                        "session_ttl": 300,
                    },
                },
            },
            "egress": {
                "clients": {
                    "blocks": {
                        "agent": {"network": ["vpn:erp/erp.corp.local:443", "vpn:auto/auto.corp.local:443"]},
                    },
                },
            },
        })

        buf = io.StringIO()
        audit = Audit({}, "acme", stream=buf)
        tm = TunnelManager(cfg, audit, mfa_http_post=fake_post, clock=lambda: now_box[0])
        await tm.start(start_supervisor=False)

        # TOTP-туннель сразу подключился автоматически
        auto_p = tm.get("auto")
        assert isinstance(auto_p, MockTunnelPlugin)
        assert auto_p.state == TunnelState.CONNECTED and await auto_p.health()

        # Decision-туннель в состоянии pending_mfa и отправил запрос в «Решения»
        erp_p = tm.get("erp")
        assert isinstance(erp_p, MockTunnelPlugin)
        assert erp_p.state == TunnelState.PENDING_MFA and not await erp_p.health()
        assert len(sent_decisions) == 1
        req1 = sent_decisions[0]["payload"]
        assert req1["tunnel"] == "erp" and req1["deciders"] == ["mikhail@acme.ru"]
        assert req1["callback_path"] == "/_tunnels/erp/mfa"
        cid1 = req1["challenge_id"]

        # Подключаем Egress и Api
        eg = Egress(cfg, audit, Scanner(cfg["dlp"]), tunnels=tm)
        proxy_srv = await eg.serve("127.0.0.1", 0)
        pport = int(proxy_srv.sockets[0].getsockname()[1])
        api_srv = await Api(cfg, audit, Scanner(cfg["dlp"]), tunnels=tm).serve("127.0.0.1", 0)
        aport = int(api_srv.sockets[0].getsockname()[1])

        async def call_api(method: str, path: str, body: dict | None = None, token: str = "api-token") -> tuple[int, dict]:
            r, w = await asyncio.open_connection("127.0.0.1", aport)
            raw = json.dumps(body).encode() if body is not None else b""
            w.write(f"{method} {path} HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {len(raw)}\r\n\r\n"
                    .encode() + raw)
            await w.drain()
            data = await r.read()
            w.close()
            head, _, b = data.partition(b"\r\n\r\n")
            return int(head.split()[1]), json.loads(b)

        async def dial_proxy(target: str, sni: str) -> tuple[str, bytes]:
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth_hdr('agent')}\r\n".encode())
            await w.drain()
            head = (await r.readuntil(b"\r\n\r\n")).decode()
            st = head.split("\r\n")[0] + " "
            rest = b""
            if " 200 " in st:
                w.write(hello(sni))
                await w.drain()
                rest = await asyncio.wait_for(r.read(200), 3)
            else:
                rest = await r.read()
            w.close()
            return st, rest

        # Пока MFA не пройден – прокси отвечает 503 mfa-required
        st_wait, body_wait = await dial_proxy("erp.corp.local:443", "erp.corp.local")
        assert " 503 " in st_wait and "MFA" in body_wait.decode(), (st_wait, body_wait)

        # Без токена контрольный API отдаёт 401
        code_unauth, _ = await call_api("POST", "/_tunnels/erp/mfa", {"code": "839201"}, token="wrong")
        assert code_unauth == 401

        # Передаём OTP через /_tunnels/erp/mfa
        code_ok, resp_ok = await call_api("POST", "/_tunnels/erp/mfa", {
            "challenge_id": cid1, "code": "839201", "decider": "mikhail@acme.ru", "decision": "approve",
        })
        assert code_ok == 200 and resp_ok["ok"] is True and resp_ok["status"]["state"] == "connected", resp_ok
        assert erp_p.received_credentials == ["839201"]

        # Теперь соединение через erp проходит!
        st_conn, data_conn = await dial_proxy("erp.corp.local:443", "erp.corp.local")
        assert " 200 " in st_conn and data_conn.startswith(b"TUNNEL-ECHO:"), (st_conn, data_conn)

        # Проверяем GET /_tunnels/erp и GET /v1/policy – секретов и OTP-кодов там нет!
        code_st, st_json = await call_api("GET", "/_tunnels/erp")
        assert code_st == 200 and st_json["healthy"] is True
        code_pol, pol_json = await call_api("GET", "/v1/policy")
        assert code_pol == 200 and "erp" in pol_json["tunnels"]

        # Сдвигаем часы в окно проактивного обновления (ttl=300, reauth_before_s=60 → t=1250)
        now_box[0] = 1250.0
        await tm.check_once()
        assert len(sent_decisions) == 2 and sent_decisions[1]["payload"]["reason"] == "session_expiring"
        # текущая сессия ещё действует до t=1300!
        assert erp_p.mfa.is_authenticated()

        # Сдвигаем часы за границу session_ttl (t=1310) → сессия истекла → туннель требует повторного MFA
        now_box[0] = 1310.0
        await tm.check_once()
        assert erp_p.state in (TunnelState.NEEDS_MFA, TunnelState.PENDING_MFA)
        st_exp, _ = await dial_proxy("erp.corp.local:443", "erp.corp.local")
        assert " 503 " in st_exp, st_exp

        # Проверяем, что ни TOTP-секрет, ни переданный код "839201" нигде не попали в журнал и API
        all_logs = buf.getvalue() + json.dumps(st_json) + json.dumps(pol_json) + json.dumps(resp_ok)
        assert "839201" not in all_logs and "GEZDGNBV" not in all_logs

        api_srv.close()
        proxy_srv.close()
        await tm.stop()
        up_srv.close()
    finally:
        unregister_plugin("mock")


def test_mfa_lifecycle() -> None:
    asyncio.run(_scenario_mfa_lifecycle())


# 5. Обратный relay-плагин (end-to-end loopback) ----------------------------------------------------------------------

async def _scenario_relay_loopback() -> None:
    os.environ["NETGW_RELAY_SECRET"] = "super-relay-secret-token"
    echo_srv, echo_port, _ = await start_echo_server()
    cfg = check({
        "org": "acme",
        "mode": "enforce",
        "tunnels": {
            "edge": {
                "kind": "relay",
                "token_env": "NETGW_RELAY_SECRET",
                "allow": [f"127.0.0.1:{echo_port}"],
                "data_class": "internal",
                "options": {"listen": "127.0.0.1:0"},
            },
        },
        "egress": {
            "clients": {
                "blocks": {
                    "worker": {"network": [f"vpn:edge/127.0.0.1:{echo_port}"]},
                },
            },
        },
    })
    buf = io.StringIO()
    audit = Audit({}, "acme", stream=buf)
    tm = TunnelManager(cfg, audit)
    await tm.start(start_supervisor=False)

    plugin = tm.get("edge")
    assert isinstance(plugin, RelayPlugin) and plugin.listen_addr is not None
    rhost, rport = plugin.listen_addr

    # Неверный токен отклоняется
    bad_agent = RelayAgent(rhost, rport, "edge", "wrong-token", agent_id="bad")
    try:
        await bad_agent.run_once()
        raise AssertionError("агент с неверным токеном должен был получить отказ")
    except Exception:
        pass
    assert not await plugin.health()

    # Подключаем валидный edge-коннектор
    agent = RelayAgent(rhost, rport, "edge", "super-relay-secret-token", agent_id="edge-client-1")
    agent_task = asyncio.create_task(agent.run_once())
    for _ in range(40):
        if await plugin.health():
            break
        await asyncio.sleep(0.05)
    assert await plugin.health() and plugin.status()["agent_id"] == "edge-client-1"

    # Устанавливаем соединение через relay dial()
    r, w = await tm.dial("edge", "127.0.0.1", echo_port, client="worker")
    w.write(b"HELLO-RELAY")
    await w.drain()
    got = await asyncio.wait_for(r.read(100), 3)
    w.close()
    tm.release_connection("edge")
    assert got == b"TUNNEL-ECHO:HELLO-RELAY", got

    # Проверка: секрет relay не утёк в логи и статус
    assert "super-relay-secret-token" not in (buf.getvalue() + json.dumps(plugin.status()))

    agent.stop()
    try:
        await asyncio.wait_for(agent_task, 2)
    except Exception:
        agent_task.cancel()
    await tm.stop()
    echo_srv.close()


def test_relay_loopback() -> None:
    asyncio.run(_scenario_relay_loopback())


# 6. OpenVPN management challenge-response MFA (TOTP + Decision) ------------------------------------------------------

async def _scenario_openvpn_mgmt_mfa() -> None:
    os.environ["NETGW_OVPN_CREDS"] = "alice\ns3cr3tpass"
    os.environ["NETGW_OVPN_TOTP"] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    received_cmds: list[str] = []

    async def fake_mgmt(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        # Имитируем динамический MFA challenge OpenVPN CRV1
        w.write(b">PASSWORD:Need 'Auth' username/password CRV1:R,E:sid42:YWxpY2U=:Enter OTP\r\n")
        await w.drain()
        for _ in range(2):
            line = await asyncio.wait_for(r.readline(), 3)
            if not line:
                break
            received_cmds.append(line.decode("utf-8").strip())
        w.write(b">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,1.2.3.4\r\n")
        await w.drain()
        await asyncio.sleep(0.1)
        w.close()

    srv = await asyncio.start_server(fake_mgmt, "127.0.0.1", 0)
    mport = int(srv.sockets[0].getsockname()[1])

    mfa = MfaHandler({"kind": "decision", "mode": "code", "session_ttl": 300}, org="acme")
    plugin = OpenVPNPlugin("corp", {
        "kind": "openvpn", "credentials_env": "NETGW_OVPN_CREDS", "allow": ["1c.local:443"],
        "mfa": {"kind": "decision", "challenge_mode": "dynamic"},
    }, mfa=mfa)
    plugin._mgmt_r, plugin._mgmt_w = await asyncio.open_connection("127.0.0.1", mport)
    task = asyncio.create_task(plugin._mgmt_loop())

    for _ in range(40):
        if plugin.state == TunnelState.PENDING_MFA:
            break
        await asyncio.sleep(0.02)
    assert plugin.state == TunnelState.PENDING_MFA

    # Пользователь передаёт код 654321 через submit_mfa → плагин шлёт CRV1-ответ в management-сокет!
    await plugin.submit_mfa({"code": "654321", "decider": "mikhail@acme.ru"})
    for _ in range(40):
        if plugin.state == TunnelState.CONNECTED:
            break
        await asyncio.sleep(0.02)
    assert plugin.state == TunnelState.CONNECTED, plugin.state
    expected_b64 = base64.b64encode(b"654321").decode("ascii")
    assert any(f"CRV1:::sid42::{expected_b64}" in c for c in received_cmds), received_cmds

    await task
    await plugin.stop()
    srv.close()


def test_openvpn_mgmt_mfa() -> None:
    asyncio.run(_scenario_openvpn_mgmt_mfa())


if __name__ == "__main__":
    test_totp_rfc6238_vectors()
    test_config_and_profiles()
    test_egress_and_ports()
    test_mfa_lifecycle()
    test_relay_loopback()
    test_openvpn_mgmt_mfa()
    print("tunnels: ок")
