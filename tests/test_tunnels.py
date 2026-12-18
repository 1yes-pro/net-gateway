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
from netgw.cedar import BASE as CEDAR_BASE, SCHEMA as CEDAR_SCHEMA, CedarDecision  # noqa: E402
from netgw.config import ConfigError, check, client_token, load  # noqa: E402
from netgw.dlp import Scanner  # noqa: E402
from netgw.egress import Egress  # noqa: E402
from netgw.tunnel_plugins import (  # noqa: E402
    CedarDeniedError,
    CheckPointPlugin,
    FortinetPlugin,
    MfaHandler,
    MfaRequiredError,
    OpenVPNPlugin,
    PushMfaProvider,
    RelayAgent,
    RelayPlugin,
    SshPlugin,
    TunnelPlugin,
    TunnelState,
    generate_totp,
    list_plugins,
    register_plugin,
    resolve_via_dns,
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


# 7. Push MFA (PushMfaProvider, kind: push — «Контур.Коннект» / out-of-band push_notify) ------------------------------

class _FakeProc:
    """Минимальный mock подпроцесса для тестирования fortinet / checkpoint / ssh без реальных бинарников."""

    def __init__(self, lines: list[bytes] | None = None, returncode: int | None = None,
                 ready_delay: float = 0.0, ready_ok: bool | None = None):
        self.returncode = returncode
        self.terminated = False
        self.killed = False
        self.stdout = asyncio.StreamReader()
        for ln in (lines or []):
            self.stdout.feed_data(ln)
        if returncode is not None:
            self.stdout.feed_eof()
        self._ready_delay = ready_delay
        self._ready_ok = ready_ok

    async def wait_connected(self, timeout: float) -> bool:
        _ = timeout
        if self._ready_delay:
            await asyncio.sleep(self._ready_delay)
        if self._ready_ok is not None:
            return self._ready_ok
        if self.returncode is not None:
            return False
        raw = await self.stdout.readline()
        return b"connected" in raw.lower() or b"established" in raw.lower()

    def terminate(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = 0

    def kill(self) -> None:
        self.killed = True
        if self.returncode is None:
            self.returncode = -9

    async def wait(self) -> int:
        return int(self.returncode or 0)


async def _start_mock_socks5(backend_port: int) -> tuple[asyncio.AbstractServer, int, list[tuple[str, int]]]:
    """Локальный минимальный SOCKS5-сервер (RFC 1928) для проверки dial_socks5 в тестах ssh / fortinet."""
    seen: list[tuple[str, int]] = []

    async def h(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        up_w: asyncio.StreamWriter | None = None
        try:
            ver, nmethods = await r.readexactly(2)
            assert ver == 5
            await r.readexactly(nmethods)
            w.write(b"\x05\x00")
            await w.drain()
            hdr = await r.readexactly(4)
            atyp = hdr[3]
            if atyp == 1:
                raw_ip = await r.readexactly(4)
                host = ".".join(str(b) for b in raw_ip)
            elif atyp == 3:
                ln = (await r.readexactly(1))[0]
                host = (await r.readexactly(ln)).decode("utf-8")
            else:
                await r.readexactly(16)
                host = "::1"
            port = int.from_bytes(await r.readexactly(2), "big")
            seen.append((host, port))
            up_r, up_w = await asyncio.open_connection("127.0.0.1", backend_port)
            w.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + backend_port.to_bytes(2, "big"))
            await w.drain()

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await src.read(65536)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    try:
                        dst.close()
                    except Exception:  # noqa: BLE001
                        pass

            await asyncio.gather(pump(r, up_w), pump(up_r, w))
        except Exception:  # noqa: BLE001
            pass
        finally:
            for sw in (up_w, w):
                if sw is not None:
                    try:
                        sw.close()
                    except Exception:  # noqa: BLE001
                        pass

    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    return srv, int(srv.sockets[0].getsockname()[1]), seen


async def _start_mock_udp_dns(records: dict[str, str]) -> tuple[Any, int, list[str]]:
    """Локальный UDP DNS-сервер (RFC 1035) на 127.0.0.1 для проверки per-tunnel dns: [...]."""
    import socket
    import struct

    queries: list[str] = []

    class _DnsProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: Any) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: Any) -> None:
            txid = data[:2]
            off = 12
            labels: list[str] = []
            while off < len(data) and data[off] != 0:
                ln = data[off]
                labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
                off += 1 + ln
            qend = off + 5  # null + qtype(2) + qclass(2)
            qname = ".".join(labels).lower()
            qtype = struct.unpack("!H", data[off + 1:off + 3])[0]
            queries.append(qname)
            ip = records.get(qname)
            if ip and qtype == 1:
                hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
                self.transport.sendto(hdr + data[12:qend] + ans, addr)
            else:
                hdr = txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                self.transport.sendto(hdr + data[12:qend], addr)

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(_DnsProto, local_addr=("127.0.0.1", 0))
    port = int(transport.get_extra_info("sockname")[1])
    return transport, port, queries


async def _scenario_push_mfa_and_fortinet() -> None:
    assert {"fortinet", "checkpoint", "ssh"}.issubset(set(list_plugins())), list_plugins()
    os.environ["NETGW_TEST_PUSH_TOK"] = "push-bearer-secret"
    os.environ["NETGW_FORTI_CREDS"] = "gj_user\ngj_super_secret_pass"
    os.environ["NETGW_FORTI_TOTP"] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    # 1) PushMfaProvider отдельно
    posted: list[dict[str, Any]] = []

    async def fake_post(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
        posted.append({"url": url, "payload": payload, "headers": headers})
        return 200, {"decision_id": f"push_{len(posted)}"}

    buf = io.StringIO()
    audit = Audit({}, "gj", stream=buf)
    push = PushMfaProvider(
        {
            "kind": "push",
            "decision_url": "https://cloud.1yes.pro/api/v1/decisions",
            "token_env": "NETGW_TEST_PUSH_TOK",
            "deciders": ["ivan@gloria-jeans.ru"],
            "prompt": "Подтвердите Контур.Коннект",
            "timeout_s": 180,
            "session_ttl": 3600,
        },
        org="gj",
        audit=audit,
        http_post=fake_post,
    )
    res = await push.notify("gj-vpn", reason="reconnect")
    assert res["status"] == "push_sent" and res["out_of_band"] is True and res["timeout_s"] == 180.0, res
    assert len(posted) == 1
    assert posted[0]["headers"]["Authorization"] == "Bearer push-bearer-secret"
    assert posted[0]["payload"]["mode"] == "push_notify"
    assert posted[0]["payload"]["deciders"] == ["ivan@gloria-jeans.ru"]
    assert posted[0]["payload"]["prompt"] == "Подтвердите Контур.Коннект"
    assert posted[0]["payload"]["timeout_s"] == 180
    assert push.state == "pending_mfa" and push.status()["out_of_band"] is True
    assert "push-bearer-secret" not in json.dumps(push.status())

    push.mark_approved("gj-vpn")
    assert push.is_authenticated() and push.state == "authenticated"

    # 2) FortinetPlugin: конфигурация, build_command, failover gateways и push MFA
    cfg = check({
        "org": "gj",
        "mode": "enforce",
        "tunnels": {
            "gj-vpn": {
                "kind": "fortinet",
                "mode": "userspace",
                "gateways": ["vpn1.gj.ru:443", "vpn2.gj.ru:8443"],
                "credentials_env": "NETGW_FORTI_CREDS",
                "dns": ["10.50.0.10"],
                "allow": ["erp.gj.internal:443"],
                "data_class": "personal",
                "options": {
                    "servercert": "pin-sha256:abc123",
                    "realm": "staff",
                    "skip_socks_probe": True,
                },
                "mfa": {
                    "kind": "push",
                    "mode": "push_notify",
                    "decision_url": "https://cloud.1yes.pro/api/v1/decisions",
                    "token_env": "NETGW_TEST_PUSH_TOK",
                    "deciders": ["ivan@gloria-jeans.ru"],
                    "prompt": "Нажмите Одобрить в Контур.Коннект",
                    "timeout_s": 180,
                },
            },
        },
    })
    spawned: list[dict[str, Any]] = []

    async def fake_forti_runner(cmd: list[str], stdin_data: bytes | None, env: dict[str, str] | None) -> _FakeProc:
        spawned.append({"cmd": list(cmd), "stdin": stdin_data})
        # первый шлюз vpn1.gj.ru:443 падает -> failover на vpn2.gj.ru:8443!
        if cmd[-1] == "vpn1.gj.ru:443":
            return _FakeProc(returncode=1)
        return _FakeProc(lines=[b"CSTP connected\n"], ready_delay=0.02)

    tcfg = cfg["tunnels"]["gj-vpn"]
    tcfg["options"]["runner"] = fake_forti_runner
    tm = TunnelManager(cfg, audit, mfa_http_post=fake_post)
    await tm.start(start_supervisor=False)

    fplug = tm.get("gj-vpn")
    assert isinstance(fplug, FortinetPlugin)
    assert fplug.state == TunnelState.CONNECTED
    assert fplug.active_gateway == "vpn2.gj.ru:8443"
    assert isinstance(fplug.mfa, PushMfaProvider) and fplug.mfa.is_authenticated()
    assert len(spawned) == 2
    assert "--protocol=fortinet" in spawned[1]["cmd"]
    assert "--script-tun" in spawned[1]["cmd"]
    assert "--servercert" in spawned[1]["cmd"] and "pin-sha256:abc123" in spawned[1]["cmd"]
    assert "--auth-timeout" in spawned[1]["cmd"] and "180" in spawned[1]["cmd"]
    assert "gj_super_secret_pass" not in " ".join(spawned[1]["cmd"])
    assert spawned[1]["stdin"] == b"gj_super_secret_pass\n"
    assert len(posted) == 2 and posted[1]["payload"]["tunnel"] == "gj-vpn"
    # Секреты не попали ни в статус, ни в журнал
    all_out = json.dumps(fplug.status()) + buf.getvalue()
    assert "gj_super_secret_pass" not in all_out and "push-bearer-secret" not in all_out
    assert fplug.status()["dns"] == ["10.50.0.10"]

    # Проверка tun-режима и TOTP stdin
    ft_tun = FortinetPlugin("ft-tun", {
        "kind": "fortinet", "mode": "tun", "gateway": "vpn.corp.ru", "allow": ["a:443"],
    })
    tun_cmd = ft_tun.build_command("vpn.corp.ru:443", user="bob")
    assert "--interface" in tun_cmd and "--script-tun" not in tun_cmd
    assert FortinetPlugin.build_stdin_payload("pw", "123456") == b"pw\n123456\n"

    # Негативные проверки конфигурации fortinet
    for bad in (
        {"tunnels": {"f": {"kind": "fortinet", "allow": ["a:443"]}}},
        {"tunnels": {"f": {"kind": "fortinet", "mode": "bogus", "gateway": "v:443", "allow": ["a:443"]}}},
    ):
        try:
            check(bad)
            raise AssertionError(f"должен был отклонить: {bad}")
        except ConfigError:
            pass

    await tm.stop()


def test_push_mfa_and_fortinet() -> None:
    asyncio.run(_scenario_push_mfa_and_fortinet())


# 8. Check Point SNX + per-tunnel custom DNS (реальный локальный UDP DNS) ---------------------------------------------

async def _scenario_checkpoint_and_dns() -> None:
    os.environ["NETGW_MFG_CREDS"] = "mfg_user\nmfg_secret_pw"
    echo_srv, echo_port, echo_got = await start_echo_server()
    dns_transport, dns_port, dns_queries = await _start_mock_udp_dns({
        "haproxy-internal.mfg.local": "127.0.0.1",
        "api.mfg.internal": "127.0.0.1",
    })

    try:
        # Проверка чистого stdlib RFC 1035 резолвера напрямую
        ips = await resolve_via_dns("haproxy-internal.mfg.local", [f"127.0.0.1:{dns_port}"])
        assert ips == ["127.0.0.1"], ips

        # Проверка сборки команд для snx-rs / snx / custom
        cp_rs = CheckPointPlugin("cp1", {
            "kind": "checkpoint", "gateway": "mfgvpn.melonfashion.ru", "backend": "snx-rs",
            "dns": ["10.10.10.10"], "allow": ["api.mfg.internal:443"],
        })
        cmd_rs = cp_rs.build_command(user="mfg_user")
        assert cmd_rs[:5] == ["snx-rs", "--server", "mfgvpn.melonfashion.ru", "--username", "mfg_user"], cmd_rs
        assert "mfg_secret_pw" not in " ".join(cmd_rs)

        cp_snx = CheckPointPlugin("cp2", {
            "kind": "checkpoint", "gateway": "mfgvpn.melonfashion.ru:4443", "backend": "snx",
            "allow": ["api.mfg.internal:443"],
        })
        cmd_snx = cp_snx.build_command(user="mfg_user")
        assert cmd_snx == ["snx", "-s", "mfgvpn.melonfashion.ru", "-u", "mfg_user", "-p", "4443"], cmd_snx

        cp_cust = CheckPointPlugin("cp3", {
            "kind": "checkpoint", "gateway": "mfgvpn.melonfashion.ru", "backend": "custom",
            "dns": ["10.10.10.10"], "allow": ["api.mfg.internal:443"],
            "options": {"command": "/opt/snx-wrap --gw {host}:{port} --u {user} --dns {dns}"},
        })
        cmd_cust = cp_cust.build_command(user="mfg_user")
        assert cmd_cust == ["/opt/snx-wrap", "--gw", "mfgvpn.melonfashion.ru:443", "--u", "mfg_user", "--dns", "10.10.10.10"], cmd_cust

        # Полный цикл CheckPointPlugin с mock runner + per-tunnel custom DNS -> dial() к реальному echo-серверу
        spawned: list[dict[str, Any]] = []

        async def fake_cp_runner(cmd: list[str], stdin_data: bytes | None, env: dict[str, str] | None) -> _FakeProc:
            spawned.append({"cmd": list(cmd), "stdin": stdin_data})
            return _FakeProc(lines=[b"SNX - Connected\n"])

        cfg = check({
            "org": "mfg",
            "mode": "enforce",
            "tunnels": {
                "mfg-vpn": {
                    "kind": "checkpoint",
                    "gateway": "mfgvpn.melonfashion.ru",
                    "backend": "snx-rs",
                    "credentials_env": "NETGW_MFG_CREDS",
                    "dns": [f"127.0.0.1:{dns_port}"],
                    "allow": [f"api.mfg.internal:{echo_port}"],
                    "data_class": "personal",
                },
            },
        })
        cfg["tunnels"]["mfg-vpn"]["options"]["runner"] = fake_cp_runner
        buf = io.StringIO()
        audit = Audit({}, "mfg", stream=buf)
        tm = TunnelManager(cfg, audit)
        await tm.start(start_supervisor=False)

        plug = tm.get("mfg-vpn")
        assert isinstance(plug, CheckPointPlugin) and plug.state == TunnelState.CONNECTED
        assert spawned and spawned[0]["stdin"] == b"mfg_secret_pw\n"
        assert plug.status()["backend"] == "snx-rs"
        assert plug.status()["gateway"] == "mfgvpn.melonfashion.ru:443"
        assert plug.status()["dns"] == [f"127.0.0.1:{dns_port}"]
        assert "mfg_secret_pw" not in (json.dumps(plug.status()) + buf.getvalue())

        # dial() разрешает api.mfg.internal через локальный mock DNS (127.0.0.1:<dns_port>) и шлёт байты в echo_srv!
        r, w = await tm.dial("mfg-vpn", "api.mfg.internal", echo_port, client="analytics")
        w.write(b"HELLO-CHECKPOINT")
        await w.drain()
        got = await asyncio.wait_for(r.read(100), 3)
        w.close()
        tm.release_connection("mfg-vpn")
        assert got == b"TUNNEL-ECHO:HELLO-CHECKPOINT", got
        assert "api.mfg.internal" in dns_queries

        # Негативные проверки dns и checkpoint
        for bad in (
            {"tunnels": {"c": {"kind": "checkpoint", "allow": ["a:443"]}}},
            {"tunnels": {"c": {"kind": "checkpoint", "gateway": "v", "backend": "unknown", "allow": ["a:443"]}}},
            {"tunnels": {"c": {"kind": "checkpoint", "gateway": "v", "dns": ["not-an-ip"], "allow": ["a:443"]}}},
        ):
            try:
                check(bad)
                raise AssertionError(f"должен был отклонить: {bad}")
            except ConfigError:
                pass

        await tm.stop()
    finally:
        dns_transport.close()
        echo_srv.close()


def test_checkpoint_and_custom_dns() -> None:
    asyncio.run(_scenario_checkpoint_and_dns())


# 9. Управляемый SSH-туннель (прямой + цепочка `via:` поверх Check Point / VPN) --------------------------------------

async def _scenario_ssh_direct_and_chained() -> None:
    fake_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYMATERIALSECRET12345\n-----END OPENSSH PRIVATE KEY-----\n"
    os.environ["NETGW_TEST_SSH_KEY"] = fake_key
    os.environ["NETGW_TEST_SSH_CREDS"] = json.dumps({
        "user": "svc-netgw",
        "passphrase": "ssh-passphrase-secret",
        "known_hosts": "bastion.mfg.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTHOSTKEY",
    })

    # Негативные проверки SSH и `via:` (несуществующий родитель, self-reference, цикл a <-> b)
    for bad in (
        {"tunnels": {"s": {"kind": "ssh", "key_env": "NETGW_TEST_SSH_KEY", "allow": ["db:5432"]}}},
        {"tunnels": {"s": {"kind": "ssh", "host": "bastion:22", "allow": ["db:5432"]}}},
        {"tunnels": {"s": {"kind": "ssh", "host": "bastion:22", "key_env": "NETGW_TEST_SSH_KEY",
                           "via": "missing", "allow": ["db:5432"]}}},
        {"tunnels": {"s": {"kind": "ssh", "host": "bastion:22", "key_env": "NETGW_TEST_SSH_KEY",
                           "via": "s", "allow": ["db:5432"]}}},
        {"tunnels": {
            "a": {"kind": "ssh", "host": "h1:22", "key_env": "NETGW_TEST_SSH_KEY", "via": "b", "allow": ["db:5432"]},
            "b": {"kind": "ssh", "host": "h2:22", "key_env": "NETGW_TEST_SSH_KEY", "via": "a", "allow": ["db:5432"]},
        }},
    ):
        try:
            check(bad)
            raise AssertionError(f"должен был отклонить: {bad}")
        except ConfigError:
            pass

    # 1) Прямой SSH jump-host с mock SOCKS5 на порту -D + проверка known_hosts / ProxyCommand / 0600 ключа
    db_srv, db_port, _ = await start_echo_server()
    socks_srv, socks_port, socks_seen = await _start_mock_socks5(db_port)
    captured_direct: list[dict[str, Any]] = []

    async def direct_ssh_runner(cmd: list[str], stdin_data: bytes | None, env: dict[str, str] | None) -> _FakeProc:
        # проверяем, что приватный ключ записан с правами 0600, а known_hosts передан со StrictHostKeyChecking=yes
        key_idx = cmd.index("-i") + 1
        key_path = Path(cmd[key_idx])
        assert key_path.is_file() and (key_path.stat().st_mode & 0o777) == 0o600
        assert "TESTKEYMATERIALSECRET12345" in key_path.read_text(encoding="utf-8")
        assert "StrictHostKeyChecking=yes" in cmd
        assert any(a.startswith("UserKnownHostsFile=") for a in cmd)
        assert "ProxyCommand=nc -X 5 -x proxy:1080 %h %p" in cmd
        assert env is not None and env.get("NETGW_SSH_PASSPHRASE") == "ssh-passphrase-secret"
        assert env.get("SSH_ASKPASS_REQUIRE") == "force"
        assert "ssh-passphrase-secret" not in " ".join(cmd)
        assert "TESTKEYMATERIALSECRET12345" not in " ".join(cmd)
        captured_direct.append({"cmd": list(cmd), "key_path": key_path})
        return _FakeProc(ready_ok=True)

    direct_cfg = check({
        "org": "acme",
        "mode": "enforce",
        "tunnels": {
            "jump": {
                "kind": "ssh",
                "host": "jump.client.ru:2222",
                "key_env": "NETGW_TEST_SSH_KEY",
                "credentials_env": "NETGW_TEST_SSH_CREDS",
                "allow": ["pg-prod.internal:5432"],
                "data_class": "commercial",
                "options": {
                    "socks_port": socks_port,
                    "proxy_command": "nc -X 5 -x proxy:1080 %h %p",
                },
            },
        },
    })
    direct_cfg["tunnels"]["jump"]["options"]["runner"] = direct_ssh_runner
    buf = io.StringIO()
    audit = Audit({}, "acme", stream=buf)
    tm_direct = TunnelManager(direct_cfg, audit)
    await tm_direct.start(start_supervisor=False)

    jplug = tm_direct.get("jump")
    assert isinstance(jplug, SshPlugin) and jplug.state == TunnelState.CONNECTED
    r, w = await tm_direct.dial("jump", "pg-prod.internal", 5432, client="billing")
    w.write(b"PG-QUERY")
    await w.drain()
    got = await asyncio.wait_for(r.read(100), 3)
    w.close()
    tm_direct.release_connection("jump")
    assert got == b"TUNNEL-ECHO:PG-QUERY", got
    assert ("pg-prod.internal", 5432) in socks_seen
    # Секреты не попадают в статус и логи, а временный ключ удаляется при stop()
    assert "TESTKEYMATERIALSECRET12345" not in (json.dumps(jplug.status()) + buf.getvalue())
    assert "ssh-passphrase-secret" not in (json.dumps(jplug.status()) + buf.getvalue())
    key_file_created = captured_direct[0]["key_path"]
    await tm_direct.stop()
    assert not key_file_created.exists()

    # 2) Цепочка SSH поверх родительского туннеля (`via: mfg-vpn`) + локальный TCP-проброс `ports:`
    lifecycle_order: list[str] = []
    bastion_srv, bastion_port, _ = await start_echo_server()

    class _OrderedParent(TunnelPlugin):
        kind = "mock-parent"

        async def start(self) -> None:
            lifecycle_order.append(f"start:{self.name}")
            self.state = TunnelState.CONNECTED

        async def stop(self) -> None:
            lifecycle_order.append(f"stop:{self.name}")
            self.state = TunnelState.STOPPED

        async def dial(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            lifecycle_order.append(f"parent-dial:{host}:{port}")
            return await asyncio.wait_for(asyncio.open_connection("127.0.0.1", bastion_port), timeout)

    register_plugin("mock-parent", _OrderedParent)
    try:
        chained_cmds: list[list[str]] = []

        async def chained_ssh_runner(cmd: list[str], stdin_data: bytes | None, env: dict[str, str] | None) -> _FakeProc:
            lifecycle_order.append("start:mfg-db")
            chained_cmds.append(list(cmd))
            # проверяем, что SSH нацелен на локальный loopback-мост через HostKeyAlias + Hostname=127.0.0.1
            assert "HostKeyAlias=bastion.mfg.internal" in cmd, cmd
            assert "Hostname=127.0.0.1" in cmd, cmd
            return _FakeProc(ready_ok=True)

        # Намеренно объявляем дочерний `mfg-db` РАНЬШЕ родительского `mfg-vpn` в словаре,
        # чтобы проверить топологический порядок запуска!
        chained_cfg = check({
            "org": "mfg",
            "mode": "enforce",
            "tunnels": {
                "mfg-db": {
                    "kind": "ssh",
                    "via": "mfg-vpn",
                    "host": "bastion.mfg.internal:22",
                    "key_env": "NETGW_TEST_SSH_KEY",
                    "credentials_env": "NETGW_TEST_SSH_CREDS",
                    "allow": ["haproxy-internal.mfg.local:5001"],
                    "data_class": "personal",
                    "ports": {0: {"target": "haproxy-internal.mfg.local:5001", "bind": "127.0.0.1", "client": "analytics"}},
                    "options": {"socks_port": socks_port},
                },
                "mfg-vpn": {
                    "kind": "mock-parent",
                    "allow": ["bastion.mfg.internal:22"],
                    "data_class": "personal",
                },
            },
        })
        chained_cfg["tunnels"]["mfg-db"]["options"]["runner"] = chained_ssh_runner
        tm_chain = TunnelManager(chained_cfg, audit)
        await tm_chain.start(start_supervisor=False)

        assert lifecycle_order[:2] == ["start:mfg-vpn", "start:mfg-db"], lifecycle_order
        ssh_plug = tm_chain.get("mfg-db")
        assert isinstance(ssh_plug, SshPlugin) and ssh_plug.via_bridge_addr is not None

        # Проверяем, что локальный via-мост реально пробрасывает трафик через родительский туннель mfg-vpn -> bastion:22!
        br, bw = await asyncio.open_connection(*ssh_plug.via_bridge_addr)
        bw.write(b"SSH-2.0-TEST")
        await bw.drain()
        breply = await asyncio.wait_for(br.read(100), 3)
        bw.close()
        assert breply.startswith(b"TUNNEL-ECHO:SSH-2.0-TEST"), breply
        assert "parent-dial:bastion.mfg.internal:22" in lifecycle_order

        # Проверяем локальный TCP-проброс ports: к haproxy-internal.mfg.local:5001
        fwd_port = tm_chain.bound_ports[("mfg-db", 0)]
        pr, pw = await asyncio.open_connection("127.0.0.1", fwd_port)
        pw.write(b"SELECT 42;")
        await pw.drain()
        preply = await asyncio.wait_for(pr.read(100), 3)
        pw.close()
        assert preply.startswith(b"TUNNEL-ECHO:SELECT 42;"), preply
        assert ("haproxy-internal.mfg.local", 5001) in socks_seen

        # Проверяем остановку в обратном топологическом порядке
        await tm_chain.stop()
        assert lifecycle_order[-1] == "stop:mfg-vpn"
    finally:
        unregister_plugin("mock-parent")
        bastion_srv.close()
        socks_srv.close()
        db_srv.close()


def test_ssh_direct_and_chained() -> None:
    asyncio.run(_scenario_ssh_direct_and_chained())


# 10. Политики Cedar (`monitor` и `enforce`) на всех подключениях через туннели и SSH ---------------------------------

async def _scenario_cedar_tunnel_enforcement() -> None:
    # Проверяем, что схема и базовые правила Cedar содержат сущность Tunnel и действие tunnel
    assert "entity Tunnel" in CEDAR_SCHEMA and "action tunnel appliesTo" in CEDAR_SCHEMA
    assert 'Action::"tunnel"' in CEDAR_BASE and '@id("gateway.tunnel")' in CEDAR_BASE

    class _MockCedarPolicy:
        """Детерминированный мок-оценщик Cedar для проверки monitor / enforce без зависимости от cedarpy."""

        def __init__(self, mode: str):
            self.mode = mode
            self.calls: list[dict[str, Any]] = []

        def decide_tunnel(self, client: str, tunnel: str, tunnel_kind: str, dest: str,
                          data_class: str = "public", *, status: str = "active", via: str | None = None,
                          port_forward: bool = False, untrusted: bool = False) -> CedarDecision:
            self.calls.append({
                "client": client, "tunnel": tunnel, "tunnel_kind": tunnel_kind,
                "dest": dest, "data_class": data_class, "via": via,
                "port_forward": port_forward, "status": status, "untrusted": untrusted,
            })
            if client == "blocked-bot":
                return CedarDecision(False, ["acme.forbid-blocked-bot"])
            if port_forward and client == "denied-port-client":
                return CedarDecision(False, ["acme.forbid-port-forward"])
            return CedarDecision(True, ["gateway.tunnel"])

    register_plugin("mock", MockTunnelPlugin)
    up_srv, up_port, _ = await start_echo_server()
    try:
        for mode in ("enforce", "monitor"):
            cfg = check({
                "org": "mfg",
                "mode": "enforce",
                "tunnels": {
                    "mfg-db": {
                        "kind": "mock",
                        "allow": ["haproxy-internal.mfg.local:5001"],
                        "data_class": "personal",
                        "ports": {
                            0: {
                                "target": "haproxy-internal.mfg.local:5001",
                                "bind": "127.0.0.1",
                                "client": "denied-port-client",
                            },
                        },
                        "options": {"backend_port": up_port},
                    },
                },
                "egress": {
                    "clients": {
                        "blocks": {
                            "analytics": {"network": ["vpn:mfg-db/haproxy-internal.mfg.local:5001"]},
                            "blocked-bot": {"network": ["vpn:mfg-db/haproxy-internal.mfg.local:5001"]},
                        },
                    },
                },
            })
            buf = io.StringIO()
            audit = Audit({}, "mfg", stream=buf)
            cedar = _MockCedarPolicy(mode)
            tm = TunnelManager(cfg, audit, cedar_policy=cedar)
            await tm.start(start_supervisor=False)

            eg = Egress(cfg, audit, Scanner(cfg["dlp"]), tunnels=tm)
            proxy_srv = await eg.serve("127.0.0.1", 0)
            pport = int(proxy_srv.sockets[0].getsockname()[1])

            async def do_connect(client: str) -> tuple[str, bytes]:
                r, w = await asyncio.open_connection("127.0.0.1", pport)
                target = "vpn:mfg-db/haproxy-internal.mfg.local:5001"
                w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth_hdr(client)}\r\n".encode())
                await w.drain()
                head = (await r.readuntil(b"\r\n\r\n")).decode()
                st = head.split("\r\n")[0] + " "
                if " 200 " in st:
                    w.write(hello("haproxy-internal.mfg.local"))
                    await w.drain()
                    rest = await asyncio.wait_for(r.read(200), 3)
                else:
                    rest = await r.read()
                w.close()
                return st, rest

            # 1) Разрешённый клиент analytics проходит в обоих режимах
            st_ok, body_ok = await do_connect("analytics")
            assert " 200 " in st_ok and body_ok.startswith(b"TUNNEL-ECHO:"), (mode, st_ok, body_ok)

            # 2) Запрещённый Cedar клиент blocked-bot: 403 в enforce, 200 + would_deny в monitor
            st_blk, body_blk = await do_connect("blocked-bot")
            if mode == "enforce":
                assert " 403 " in st_blk and "Cedar" in body_blk.decode(), (st_blk, body_blk)
            else:
                assert " 200 " in st_blk and body_blk.startswith(b"TUNNEL-ECHO:"), (st_blk, body_blk)

            # 3) Локальный TCP-проброс ports: (client=denied-port-client)
            fwd_port = tm.bound_ports[("mfg-db", 0)]
            pr, pw = await asyncio.open_connection("127.0.0.1", fwd_port)
            try:
                pw.write(b"PING-DB")
                await pw.drain()
                preply = await asyncio.wait_for(pr.read(100), 3)
            except (ConnectionResetError, BrokenPipeError):
                preply = b""
            pw.close()
            await asyncio.sleep(0.05)

            if mode == "enforce":
                assert preply == b"", f"в enforce сокет должен быть закрыт Cedar, получено {preply!r}"
            else:
                assert preply.startswith(b"TUNNEL-ECHO:PING-DB"), preply

            # Проверяем события аудита и переданные контексты Cedar
            events = [json.loads(line) for line in buf.getvalue().splitlines()]
            expected_dec = "deny" if mode == "enforce" else "would_deny"
            connect_ev = [
                e for e in events
                if e["kind"] == "tunnel" and e.get("client") == "blocked-bot"
                and e.get("rule") == "cedar" and e.get("decision") == expected_dec
            ]
            assert connect_ev and "acme.forbid-blocked-bot" in connect_ev[0].get("rules", []), events

            port_ev = [
                e for e in events
                if e["kind"] == "tunnel_port" and e.get("client") == "denied-port-client"
                and e.get("rule") == "cedar" and e.get("decision") == expected_dec
            ]
            assert port_ev and "acme.forbid-port-forward" in port_ev[0].get("rules", []), events

            assert any(c["tunnel"] == "mfg-db" and c["data_class"] == "personal" and c["port_forward"] is True
                       for c in cedar.calls), cedar.calls

            # В enforce прямой вызов tm.dial() тоже бросает CedarDeniedError
            if mode == "enforce":
                try:
                    await tm.dial("mfg-db", "haproxy-internal.mfg.local", 5001, client="blocked-bot")
                    raise AssertionError("tm.dial должен бросить CedarDeniedError в enforce")
                except CedarDeniedError as e:
                    assert e.tunnel == "mfg-db" and "acme.forbid-blocked-bot" in e.rules

            proxy_srv.close()
            await tm.stop()
    finally:
        unregister_plugin("mock")
        up_srv.close()


def test_cedar_tunnel_enforcement() -> None:
    asyncio.run(_scenario_cedar_tunnel_enforcement())


if __name__ == "__main__":
    test_totp_rfc6238_vectors()
    test_config_and_profiles()
    test_egress_and_ports()
    test_mfa_lifecycle()
    test_relay_loopback()
    test_openvpn_mgmt_mfa()
    test_push_mfa_and_fortinet()
    test_checkpoint_and_custom_dns()
    test_ssh_direct_and_chained()
    test_cedar_tunnel_enforcement()
    print("tunnels: ок")


def test_checkpoint_ignores_warn_dbus_and_keeps_full_multiline_error(monkeypatch):
    import asyncio
    from netgw.tunnel_plugins.checkpoint import CheckPointPlugin
    from netgw.tunnel_plugins.base import TunnelError

    class FakeStdout:
        def __init__(self, lines):
            self._lines = [l.encode("utf-8") for l in lines]
        async def readline(self):
            if self._lines:
                return self._lines.pop(0)
            await asyncio.sleep(0.05)
            return b""

    class FakeProc:
        def __init__(self, lines, rc=None):
            self.stdout = FakeStdout(lines)
            self.returncode = rc
        def terminate(self): pass
        def kill(self): pass
        async def wait(self): return 0

    async def _ret(val): return val

    monkeypatch.setenv("TEST_CP_CREDS", "u\np")
    p1 = CheckPointPlugin("mfg", {
        "kind": "checkpoint", "gateway": "mfgvpn.example:443", "allow": ["a:443"],
        "credentials_env": "TEST_CP_CREDS",
    }, runner=lambda cmd, stdin, env: _ret(FakeProc([
        "WARN snx_rs: Unable to start network monitoring: failed to connect to dbus\n",
        "INFO snx_rs: tunnel is up, assigned ip 10.1.2.3\n",
    ])))
    asyncio.run(p1.start())
    assert p1.state.value == "connected"

    p2 = CheckPointPlugin("mfg", {
        "kind": "checkpoint", "gateway": "mfgvpn.example:443", "allow": ["a:443"],
        "credentials_env": "TEST_CP_CREDS",
    }, runner=lambda cmd, stdin, env: _ret(FakeProc([
        "WARN snx_rs: Unable to start network monitoring: dbus failed\n",
        "ERROR snx_rs: IO Error: Read-only file system (os error 30) on /proc/sys/net/ipv4/conf/snx-tun/rp_filter\n",
    ])))
    try:
        asyncio.run(p2.start())
        raise AssertionError("expected TunnelError")
    except TunnelError as e:
        msg = str(e)
        assert "Read-only file system" in msg and "snx-tun" in msg, msg



def test_checkpoint_strips_ansi_on_warn_and_keeps_clean_error():
    """ANSI-коды в выводе snx-rs не должны ломать распознавание WARN и обрывать подключение."""
    from pathlib import Path
    from netgw.tunnel_plugins.base import TunnelState
    from netgw.tunnel_plugins.checkpoint import CheckPointPlugin

    ansi_warn = (
        b"\x1b[2m2026-12-18T17:16:12.847851463+00:00\x1b[0m \x1b[33m WARN\x1b[0m "
        b"\x1b[2msnx_rs\x1b[0m\x1b[2m:\x1b[0m Unable to start network monitoring: "
        b"failed to connect to `unix:path=/var/run/dbus/system_bus_socket`: No such file or directory (os error 2)\n"
    )
    connected = b"\x1b[2m2026-12-18T17:16:14+00:00\x1b[0m \x1b[32m INFO\x1b[0m snx_rs: tunnel is up, assigned ip 10.255.192.98\n"

    class FakeProc:
        def __init__(self, lines):
            self.returncode = None
            self._lines = list(lines)
            self.stdout = self
        async def readline(self):
            return self._lines.pop(0) if self._lines else b""
        def terminate(self):
            self.returncode = -15
        async def wait(self):
            return self.returncode

    async def run():
        async def fake_runner(cmd, stdin_data, env):
            return FakeProc([ansi_warn, connected])
        p = CheckPointPlugin(
            "mfg",
            {"kind": "checkpoint", "gateway": "mfgvpn.melonfashion.ru", "allow": ["api-oms2.melonfashion.ru:443"],
             "options": {"login_type": "vpn", "tunnel_type": "ssl"}},
            runner=fake_runner,
        )
        await p.start()
        assert p.state == TunnelState.CONNECTED
        cfg_text = Path(p._write_snx_rs_config("u", "p")).read_text()
        assert "tunnel-type=ssl" in cfg_text
        assert "transport-type=" not in cfg_text
        await p.stop()

    asyncio.run(run())


def test_tunnel_manager_auto_reconnects_degraded_tunnel_and_parses_port_idle_timeout():
    """TunnelManager.check_once() переподключает DEGRADED-туннель с backoff, а ports.<p>.idle_timeout_s=0 проходит валидацию."""
    from netgw.audit import Audit
    from netgw.tunnel_plugins.base import TunnelPlugin, TunnelState
    from netgw.tunnels import TunnelManager, check_tunnels

    cfg_raw = {
        "pg": {
            "kind": "ssh",
            "host": "153.80.203.94",
            "port": 22,
            "user": "harness-fwd",
            "key_env": "NETGW_TUNNEL_PG_KEY",
            "allow": ["127.0.0.1:15440"],
            "ports": {"15441": {"target": "127.0.0.1:15440", "clients": ["harness-mcp"], "idle_timeout_s": 0}},
        }
    }
    norm = check_tunnels(cfg_raw, [443])
    assert norm["pg"]["ports"][15441]["idle_timeout_s"] == 0.0

    starts = []
    class FlakyPlugin(TunnelPlugin):
        kind = "flaky"
        async def start(self):
            starts.append("start")
            self.state = TunnelState.CONNECTED
        async def stop(self):
            self.state = TunnelState.STOPPED
        async def dial(self, host, port, timeout=15.0):
            raise NotImplementedError
        async def health(self):
            return self.state == TunnelState.CONNECTED

    async def run():
        now = [100.0]
        mgr = TunnelManager({"tunnels": {}}, Audit(None, "test", "org"), clock=lambda: now[0])
        pl = FlakyPlugin("pg", {"kind": "flaky", "allow": ["127.0.0.1:15440"]})
        pl.state = TunnelState.DEGRADED
        mgr.plugins["pg"] = pl
        await mgr.check_once()
        assert starts == ["start"]
        assert pl.state == TunnelState.CONNECTED

    asyncio.run(run())
