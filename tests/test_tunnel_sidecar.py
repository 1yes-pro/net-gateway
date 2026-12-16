"""Тесты v1.4.1: Fortinet auto-DNS (INTERNAL_IP4_DNS), Check Point snx-rs v6.7.2 config-file и TunnelSidecar (SOCKS5 + /healthz)."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netgw import __version__  # noqa: E402
from netgw.audit import Audit  # noqa: E402
from netgw.tunnel_plugins import (  # noqa: E402
    CheckPointPlugin,
    FortinetPlugin,
    TunnelPlugin,
    TunnelState,
    dial_socks5,
)
from netgw.tunnel_plugins.checkpoint import _SNX_CONNECTED_MARKERS  # noqa: E402
from netgw.tunnel_sidecar import TunnelSidecar, load_sidecar_config  # noqa: E402
from netgw.tunnels import target_allowed  # noqa: E402


class _FakeStreamReader:
    def __init__(self, lines: list[bytes]):
        self._lines = list(lines)

    async def readline(self) -> bytes:
        await asyncio.sleep(0.01)
        if self._lines:
            return self._lines.pop(0)
        await asyncio.sleep(0.2)
        return b""


class _FakeProc:
    def __init__(self, lines: list[bytes] | None = None, returncode: int | None = None):
        self.stdout = _FakeStreamReader(lines or [])
        self.stdin = None
        self.returncode = returncode
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = 0

    def kill(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = -9

    async def wait(self) -> int:
        return self.returncode if self.returncode is not None else 0


async def _start_echo_server() -> tuple[asyncio.AbstractServer, int]:
    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(r.read(4096), 3.0)
            if data:
                w.write(b"SIDECAR-ECHO:" + data)
                await w.drain()
        finally:
            w.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, int(srv.sockets[0].getsockname()[1])


async def _start_mock_udp_dns(records: dict[str, str]) -> tuple[asyncio.DatagramTransport, int, list[str]]:
    queries: list[str] = []

    class _Proto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            txid = data[:2]
            off = 12
            labels: list[str] = []
            while off < len(data) and data[off] != 0:
                ln = data[off]
                labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
                off += 1 + ln
            qname = ".".join(labels).lower()
            qend = off + 5
            qtype = struct.unpack("!H", data[off + 1:off + 3])[0]
            queries.append(qname)
            ip = records.get(qname)
            if ip and qtype == 1:
                header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
                resp = header + data[12:qend] + ans
            else:
                header = txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                resp = header + data[12:qend]
            self.transport.sendto(resp, addr)  # type: ignore[attr-defined]

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(_Proto, local_addr=("127.0.0.1", 0))
    port = int(transport.get_extra_info("sockname")[1])
    return transport, port, queries


async def _http_get(port: int, path: str) -> tuple[int, dict[str, Any]]:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii"))
    await w.drain()
    raw = await asyncio.wait_for(r.read(), 3.0)
    w.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, json.loads(body.decode("utf-8"))


async def _socks5_connect_raw(socks_port: int, host: str, port: int, atyp: int = 3) -> tuple[int, asyncio.StreamReader, asyncio.StreamWriter]:
    r, w = await asyncio.open_connection("127.0.0.1", socks_port)
    w.write(b"\x05\x01\x00")
    await w.drain()
    ver, method = await asyncio.wait_for(r.readexactly(2), 3.0)
    assert ver == 5 and method == 0, (ver, method)
    if atyp == 1:
        addr = b"\x01" + socket.inet_aton(host)
    elif atyp == 3:
        raw_h = host.encode("utf-8")
        addr = b"\x03" + bytes([len(raw_h)]) + raw_h
    else:
        raise ValueError(atyp)
    w.write(b"\x05\x01\x00" + addr + struct.pack("!H", port))
    await w.drain()
    hdr = await asyncio.wait_for(r.readexactly(4), 3.0)
    assert hdr[0] == 5, hdr
    rep = hdr[1]
    if hdr[3] == 1:
        await asyncio.wait_for(r.readexactly(6), 3.0)
    elif hdr[3] == 4:
        await asyncio.wait_for(r.readexactly(18), 3.0)
    elif hdr[3] == 3:
        ln = (await asyncio.wait_for(r.readexactly(1), 3.0))[0]
        await asyncio.wait_for(r.readexactly(ln + 2), 3.0)
    return rep, r, w


class TestVersionAndHelpers(unittest.TestCase):
    def test_version_bumped(self) -> None:
        self.assertEqual(__version__, "1.4.1")

    def test_target_allowed_helper(self) -> None:
        self.assertEqual(target_allowed(["*.mfg.local:5001", "10.10.0.0/16:443"], "api.mfg.local", 5001), "*.mfg.local:5001")
        self.assertEqual(target_allowed(["10.10.0.0/16:443"], "10.10.1.5", 443), "10.10.0.0/16:443")
        self.assertIsNone(target_allowed(["api.mfg.local:5001"], "evil.example.com", 443))


class TestFortinetAutoDns(unittest.TestCase):
    def test_build_command_backwards_compat_and_dns_capture(self) -> None:
        ft = FortinetPlugin("corp-ft", {
            "kind": "fortinet",
            "mode": "userspace",
            "gateway": "vpn.corp.ru:443",
            "allow": ["erp.corp.local:443"],
        })
        cmd_plain = ft.build_command("vpn.corp.ru:443", socks_port=11080, user="alice")
        idx = cmd_plain.index("--script") + 1
        self.assertEqual(cmd_plain[idx], "ocproxy -D 127.0.0.1:11080")

        cmd_dns = ft.build_command("vpn.corp.ru:443", socks_port=11080, user="alice", dns_file="/tmp/netgw-ft/dns.txt")
        idx2 = cmd_dns.index("--script") + 1
        self.assertTrue(cmd_dns[idx2].startswith("sh -c "))
        self.assertIn("INTERNAL_IP4_DNS", cmd_dns[idx2])
        self.assertIn("/tmp/netgw-ft/dns.txt", cmd_dns[idx2])
        self.assertIn("exec ocproxy -D 127.0.0.1:11080", cmd_dns[idx2])

    def test_fortinet_internal_ip4_dns_capture_merge_and_cleanup(self) -> None:
        async def _run() -> None:
            os.environ["NETGW_TEST_FT_DNS_CREDS"] = "ft_user\nft_secret_pw"
            captured_dns_file: list[Path] = []

            async def fake_runner(cmd: list[str], stdin_data: bytes | None, env: dict[str, str] | None) -> _FakeProc:
                script_arg = cmd[cmd.index("--script") + 1]
                # Проверяем реальное выполнение printf-части shell-обёртки с INTERNAL_IP4_DNS
                m = re.search(r">\s*([^\s;']+)", script_arg)
                self.assertIsNotNone(m, script_arg)
                dns_path = Path(m.group(1))
                captured_dns_file.append(dns_path)
                # Прогоняем реальный /bin/sh только для printf-части (без exec ocproxy)
                printf_part = script_arg.split("sh -c ", 1)[1].strip("'").split("; exec ")[0]
                subprocess.run(
                    ["sh", "-c", printf_part],
                    check=True,
                    env={**os.environ, "INTERNAL_IP4_DNS": "10.190.0.10 10.190.0.11 bogus-token 10.190.0.10"},
                )
                return _FakeProc(lines=[b"CSTP connected\n"])

            ft = FortinetPlugin(
                "ft-dns",
                {
                    "kind": "fortinet",
                    "mode": "userspace",
                    "gateway": "vpn.corp.ru:443",
                    "credentials_env": "NETGW_TEST_FT_DNS_CREDS",
                    "dns": ["10.50.0.1", "10.190.0.10"],
                    "allow": ["erp.corp.local:443"],
                    "options": {"skip_socks_probe": True},
                },
                runner=fake_runner,
            )
            await ft.start()
            self.assertEqual(ft.state, TunnelState.CONNECTED)
            self.assertEqual(ft._discovered_dns, ["10.190.0.10", "10.190.0.11"])
            # Явно заданные DNS сохраняются первыми, без дублей
            self.assertEqual(ft.dns, ["10.50.0.1", "10.190.0.10", "10.190.0.11"])
            st = ft.status()
            self.assertEqual(st["discovered_dns"], ["10.190.0.10", "10.190.0.11"])
            self.assertEqual(st["dns"], ["10.50.0.1", "10.190.0.10", "10.190.0.11"])
            self.assertNotIn("ft_secret_pw", json.dumps(st))

            tmp_dir = captured_dns_file[0].parent
            self.assertTrue(tmp_dir.is_dir())
            await ft.stop()
            self.assertFalse(tmp_dir.exists())
            self.assertEqual(ft._discovered_dns, [])
            self.assertEqual(ft.dns, ["10.50.0.1", "10.190.0.10"])
            self.assertNotIn("discovered_dns", ft.status())

        asyncio.run(_run())

    def test_fortinet_late_dns_picked_up_on_health(self) -> None:
        async def _run() -> None:
            os.environ["NETGW_TEST_FT_LATE_CREDS"] = "u\np"

            async def fake_runner(cmd: list[str], stdin_data: bytes | None, env: dict[str, str] | None) -> _FakeProc:
                return _FakeProc(lines=[b"Connected as 10.190.5.2\n"])

            ft = FortinetPlugin(
                "ft-late",
                {
                    "kind": "fortinet",
                    "mode": "userspace",
                    "gateway": "vpn.corp.ru:443",
                    "credentials_env": "NETGW_TEST_FT_LATE_CREDS",
                    "allow": ["erp.corp.local:443"],
                    "options": {"skip_socks_probe": True},
                },
                runner=fake_runner,
            )
            await ft.start()
            self.assertEqual(ft._discovered_dns, [])
            self.assertIsNotNone(ft._dns_file)
            ft._dns_file.write_text("10.190.0.53 10.190.0.54\n", encoding="utf-8")
            ok = await ft.health()
            self.assertTrue(ok)
            self.assertEqual(ft._discovered_dns, ["10.190.0.53", "10.190.0.54"])
            self.assertEqual(ft.dns, ["10.190.0.53", "10.190.0.54"])
            self.assertEqual(ft.status()["discovered_dns"], ["10.190.0.53", "10.190.0.54"])
            await ft.stop()

        asyncio.run(_run())


class TestCheckPointSnxRs(unittest.TestCase):
    def test_snx_rs_config_file_generation_and_cleanup(self) -> None:
        async def _run() -> None:
            secret_pw = "Super$ecret!Pass#2026"
            cp = CheckPointPlugin("mfg-vpn", {
                "kind": "checkpoint",
                "gateway": "mfgvpn.melonfashion.ru",
                "backend": "snx-rs",
                "dns": ["10.10.10.10", "10.10.10.11"],
                "allow": ["api.mfg.internal:443"],
                "options": {
                    "login_type": "vpn",
                    "transport_type": "tcpt",
                },
            })
            # Обратная совместимость build_command без config_path
            legacy = cp.build_command(user="mfg_user")
            self.assertEqual(legacy[:5], ["snx-rs", "--server", "mfgvpn.melonfashion.ru", "--username", "mfg_user"])

            # Генерация 0600-конфига в 0700-каталоге
            cfg_path = Path(cp._write_snx_rs_config("mfg_user", secret_pw, otp="654321"))
            self.assertTrue(cfg_path.is_file())
            self.assertEqual(cfg_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(cfg_path.parent.stat().st_mode & 0o777, 0o700)

            content = cfg_path.read_text(encoding="utf-8")
            kv = dict(line.split("=", 1) for line in content.strip().splitlines())
            self.assertEqual(kv["server-name"], "mfgvpn.melonfashion.ru")
            self.assertEqual(kv["login-type"], "vpn")
            self.assertEqual(kv["user-name"], "mfg_user")
            self.assertEqual(base64.b64decode(kv["password"]).decode("utf-8"), secret_pw)
            self.assertNotIn(secret_pw, content)
            self.assertEqual(kv["mfa-code"], "654321")
            self.assertEqual(kv["no-dns"], "true")
            self.assertEqual(kv["no-split-dns"], "true")
            self.assertEqual(kv["default-route"], "false")
            self.assertEqual(kv["transport-type"], "tcpt")
            self.assertEqual(kv["dns-servers"], "10.10.10.10,10.10.10.11")
            self.assertNotIn("ignore-server-cert", kv)

            cmd = cp.build_command(user="mfg_user", config_path=str(cfg_path))
            self.assertEqual(cmd, ["snx-rs", "-c", str(cfg_path), "-m", "standalone", "-l", "info"])
            self.assertNotIn(secret_pw, " ".join(cmd))
            self.assertNotIn(secret_pw, json.dumps(cp.status()))

            await cp.stop()
            self.assertFalse(cfg_path.exists())
            self.assertFalse(cfg_path.parent.exists())

        asyncio.run(_run())

    def test_snx_rs_ssl_tunnel_type_custom_port_and_ignore_cert(self) -> None:
        async def _run() -> None:
            cp = CheckPointPlugin("mfg-ssl", {
                "kind": "checkpoint",
                "gateway": "mfgvpn.melonfashion.ru:8443",
                "backend": "snx-rs",
                "allow": ["api.mfg.internal:443"],
                "options": {
                    "tunnel_type": "ssl",
                    "ignore_server_cert": True,
                    "log_level": "debug",
                },
            })
            cfg_path = Path(cp._write_snx_rs_config("alice", "pw123"))
            kv = dict(line.split("=", 1) for line in cfg_path.read_text(encoding="utf-8").strip().splitlines())
            self.assertEqual(kv["server-name"], "mfgvpn.melonfashion.ru:8443")
            self.assertEqual(kv["tunnel-type"], "ssl")
            self.assertNotIn("transport-type", kv)
            self.assertEqual(kv["ignore-server-cert"], "true")
            cmd = cp.build_command(config_path=str(cfg_path))
            self.assertEqual(cmd, ["snx-rs", "-c", str(cfg_path), "-m", "standalone", "-l", "debug"])
            await cp.stop()
            self.assertFalse(cfg_path.exists())

        asyncio.run(_run())

    def test_snx_rs_real_launch_path_uses_config_file_and_empty_stdin(self) -> None:
        async def _run() -> None:
            for marker in ("connected", "tunnel is up", "interface", "tun"):
                self.assertIn(marker, _SNX_CONNECTED_MARKERS)

            os.environ["NETGW_TEST_CP_REAL_CREDS"] = "real_user\nreal_cp_secret_99"
            seen_argv: list[str] = []
            seen_cfg: list[Path] = []
            fake_proc = _FakeProc(lines=[b"INFO snx_rs: created tun interface tun0\n"])

            async def fake_create_subprocess_exec(*args: Any, **kwargs: Any) -> _FakeProc:
                seen_argv.extend(str(a) for a in args)
                cfg_p = Path(seen_argv[seen_argv.index("-c") + 1])
                seen_cfg.append(cfg_p)
                self.assertTrue(cfg_p.is_file())
                self.assertEqual(cfg_p.stat().st_mode & 0o777, 0o600)
                return fake_proc

            buf = io.StringIO()
            cp = CheckPointPlugin(
                "cp-real",
                {
                    "kind": "checkpoint",
                    "gateway": "mfgvpn.melonfashion.ru",
                    "backend": "snx-rs",
                    "credentials_env": "NETGW_TEST_CP_REAL_CREDS",
                    "dns": ["10.10.10.10"],
                    "allow": ["api.mfg.internal:443"],
                },
                audit=Audit({}, "mfg", stream=buf),
            )
            with mock.patch("netgw.tunnel_plugins.checkpoint.shutil.which", return_value="/usr/local/bin/snx-rs"), \
                 mock.patch("asyncio.create_subprocess_exec", side_effect=fake_create_subprocess_exec):
                await cp.start()

            self.assertEqual(cp.state, TunnelState.CONNECTED)
            self.assertEqual(seen_argv[0], "/usr/local/bin/snx-rs")
            self.assertIn("-c", seen_argv)
            self.assertIn("-m", seen_argv)
            self.assertIn("standalone", seen_argv)
            self.assertNotIn("real_cp_secret_99", " ".join(seen_argv))
            self.assertNotIn("real_cp_secret_99", json.dumps(cp.status()) + buf.getvalue())
            await cp.stop()
            self.assertFalse(seen_cfg[0].exists())

        asyncio.run(_run())


class TestTunnelSidecar(unittest.TestCase):
    def test_load_sidecar_config_variants(self) -> None:
        # 1) Inline JSON single-tunnel config
        inline = json.dumps({
            "name": "mfg-vpn",
            "kind": "checkpoint",
            "gateway": "mfgvpn.melonfashion.ru",
            "credentials_env": "NETGW_TEST_SC_CREDS",
            "dns": ["10.10.10.10"],
            "allow": ["api.mfg.internal:443"],
        })
        name, tcfg, dports = load_sidecar_config(tunnel_config=inline)
        self.assertEqual(name, "mfg-vpn")
        self.assertEqual(tcfg["kind"], "checkpoint")
        self.assertEqual(tcfg["dns"], ["10.10.10.10"])
        self.assertEqual(dports, {443})

        # 2) File path with tunnels section
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tunnel.json"
            p.write_text(json.dumps({
                "tunnels": {
                    "corp": {
                        "kind": "fortinet",
                        "gateway": "vpn.corp.ru:443",
                        "allow": ["erp.corp.local:443"],
                    },
                },
            }), encoding="utf-8")
            name2, tcfg2, _ = load_sidecar_config(tunnel_config=str(p))
            self.assertEqual(name2, "corp")
            self.assertEqual(tcfg2["kind"], "fortinet")

    def test_sidecar_waiting_secrets_healthz_socks5_allow_and_dns_resolution(self) -> None:
        async def _run() -> None:
            secret_env = "NETGW_TEST_SIDECAR_SECRET_VAR"
            os.environ.pop(secret_env, None)

            echo_srv, echo_port = await _start_echo_server()
            dns_transport, dns_port, dns_queries = await _start_mock_udp_dns({
                "api.mfg.internal": "127.0.0.1",
            })

            dialed_hosts: list[tuple[str, int]] = []
            start_calls = 0
            healthy_flag = True

            class _SidecarMockPlugin(TunnelPlugin):
                kind = "checkpoint"

                async def start(self) -> None:
                    nonlocal start_calls
                    start_calls += 1
                    self.state = TunnelState.CONNECTED

                async def stop(self) -> None:
                    self.state = TunnelState.STOPPED

                async def health(self) -> bool:
                    return self.state == TunnelState.CONNECTED and healthy_flag

                async def dial(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
                    dialed_hosts.append((host, port))
                    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout)

            tcfg = {
                "kind": "checkpoint",
                "gateway": "mfgvpn.melonfashion.ru",
                "credentials_env": secret_env,
                "dns": [f"127.0.0.1:{dns_port}"],
                "allow": [f"api.mfg.internal:{echo_port}"],
            }
            buf = io.StringIO()
            audit = Audit({}, "mfg", stream=buf)
            plug = _SidecarMockPlugin("mfg-vpn", tcfg, audit=audit)
            sidecar = TunnelSidecar(
                "mfg-vpn",
                tcfg,
                plugin=plug,
                audit=audit,
                socks_host="127.0.0.1",
                socks_port=0,
                health_host="127.0.0.1",
                health_port=0,
                secret_poll_s=0.05,
                health_interval_s=0.05,
                backoff_initial_s=0.05,
                backoff_max_s=0.2,
            )
            try:
                await sidecar.start(start_lifecycle=True)
                self.assertIsNotNone(sidecar.health_bound_port)
                self.assertIsNotNone(sidecar.socks_bound_port)
                hport = sidecar.health_bound_port
                sport = sidecar.socks_bound_port
                assert hport is not None and sport is not None

                # 1) Пока секрета нет -> waiting_secrets (200 JSON), SOCKS5 отказывает с 0x04
                await asyncio.sleep(0.08)
                st_code, hbody = await _http_get(hport, "/healthz")
                self.assertEqual(st_code, 200)
                self.assertEqual(hbody["state"], "waiting_secrets")
                self.assertFalse(hbody["connected"])
                self.assertFalse(hbody["secrets_ready"])
                self.assertEqual(start_calls, 0)

                rep_wait, _, w_wait = await _socks5_connect_raw(sport, "api.mfg.internal", echo_port, atyp=3)
                w_wait.close()
                self.assertEqual(rep_wait, 0x04)

                # 2) Появляется секрет -> sidecar переходит в connected
                os.environ[secret_env] = "mfg_user\nmfg_top_secret_pw"
                for _ in range(30):
                    await asyncio.sleep(0.04)
                    if sidecar.sidecar_state == "connected":
                        break
                st_code2, hbody2 = await _http_get(hport, "/healthz")
                self.assertEqual(st_code2, 200)
                self.assertEqual(hbody2["state"], "connected")
                self.assertTrue(hbody2["connected"])
                self.assertTrue(hbody2["secrets_ready"])
                self.assertNotIn("mfg_top_secret_pw", json.dumps(hbody2) + buf.getvalue())

                # 3) SOCKS5 запрещённый хост -> 0x02 (not allowed by ruleset)
                rep_deny, _, w_deny = await _socks5_connect_raw(sport, "blocked.example.com", 443, atyp=3)
                w_deny.close()
                self.assertEqual(rep_deny, 0x02)

                # 4) SOCKS5 разрешённый домен (ATYP=0x03) -> резолвится через per-tunnel DNS (127.0.0.1:dns_port) и идёт в dial()
                r, w = await dial_socks5("127.0.0.1", sport, "api.mfg.internal", echo_port)
                w.write(b"PING-MFG")
                await w.drain()
                reply = await asyncio.wait_for(r.read(100), 3.0)
                w.close()
                self.assertEqual(reply, b"SIDECAR-ECHO:PING-MFG")
                self.assertIn("api.mfg.internal", dns_queries)
                self.assertIn(("127.0.0.1", echo_port), dialed_hosts)

                # 5) Разрыв туннеля (health=False) -> автоматический реконнект
                prev_starts = start_calls
                healthy_flag = False
                await asyncio.sleep(0.15)
                healthy_flag = True
                for _ in range(30):
                    await asyncio.sleep(0.04)
                    if start_calls > prev_starts and sidecar.sidecar_state == "connected":
                        break
                self.assertGreater(start_calls, prev_starts)
                self.assertEqual(sidecar.sidecar_state, "connected")
            finally:
                os.environ.pop(secret_env, None)
                await sidecar.stop()
                dns_transport.close()
                echo_srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
