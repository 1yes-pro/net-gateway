"""Плагин обратного туннеля (`kind: relay`) – исходящий коннектор из сети заказчика (zero-inbound).

Зачем: когда служба безопасности заказчика запрещает входящий VPN, либо доступ возможен только с машины
внутри периметра (браузерный SSO, аппаратный токен, корпоративный прокси). Лёгкий edge-коннектор (`RelayAgent`
или `python -m netgw relay-agent`) сам держит **исходящее** аутентифицированное TCP/TLS-соединение к шлюзу,
а шлюз мультиплексирует `dial(host, port)` поверх активной сессии без входящих портов на стороне заказчика.

Бинарный протокол фреймов (только stdlib):
  [4 байта длина payload (big-endian)][1 байт тип][4 байта stream_id (big-endian)][payload]
  Типы: 1=AUTH, 2=AUTH_OK, 3=AUTH_ERR, 4=OPEN, 5=OPEN_OK, 6=OPEN_ERR, 7=DATA, 8=CLOSE, 9=PING, 10=PONG.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
import socket
import ssl
import struct
import time
from typing import Any

from .base import MfaRequiredError, TunnelError, TunnelPlugin, TunnelState, streams_from_socket

FRAME_HDR = struct.Struct("!IBI")
MAX_FRAME_LEN = 1024 * 1024

FT_AUTH = 1
FT_AUTH_OK = 2
FT_AUTH_ERR = 3
FT_OPEN = 4
FT_OPEN_OK = 5
FT_OPEN_ERR = 6
FT_DATA = 7
FT_CLOSE = 8
FT_PING = 9
FT_PONG = 10


async def write_frame(w: asyncio.StreamWriter, ftype: int, stream_id: int, payload: bytes = b"") -> None:
    if len(payload) > MAX_FRAME_LEN:
        raise TunnelError("relay: фрейм превышает 1 МБ")
    w.write(FRAME_HDR.pack(len(payload), ftype, stream_id) + payload)
    await w.drain()


async def read_frame(r: asyncio.StreamReader, timeout: float | None = None) -> tuple[int, int, bytes]:
    coro = r.readexactly(FRAME_HDR.size)
    hdr = await (asyncio.wait_for(coro, timeout) if timeout is not None else coro)
    length, ftype, stream_id = FRAME_HDR.unpack(hdr)
    if length > MAX_FRAME_LEN:
        raise TunnelError(f"relay: слишком большой фрейм ({length} байт)")
    if length == 0:
        return ftype, stream_id, b""
    p_coro = r.readexactly(length)
    payload = await (asyncio.wait_for(p_coro, timeout) if timeout is not None else p_coro)
    return ftype, stream_id, payload


def _parse_listen(addr: str) -> tuple[str, int]:
    host, _, ps = addr.rpartition(":")
    host = host.strip("[]") or "0.0.0.0"
    if not ps.isdigit() or not 0 <= int(ps) < 65536:
        raise ValueError(f"relay: options.listen должен быть host:port (получено {addr})")
    return host, int(ps)


class _RelaySession:
    """Активная аутентифицированная сессия edge-агента на стороне шлюза."""

    def __init__(self, agent_id: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.agent_id = agent_id
        self.reader = reader
        self.writer = writer
        self.connected_at = time.time()
        self.next_stream_id = 1
        self._write_lock = asyncio.Lock()
        self._pending_open: dict[int, asyncio.Future[tuple[bool, str]]] = {}
        self._streams: dict[int, asyncio.StreamWriter] = {}
        self._pumps: dict[int, asyncio.Task[None]] = {}
        self._closed = False

    async def send(self, ftype: int, stream_id: int, payload: bytes = b"") -> None:
        async with self._write_lock:
            await write_frame(self.writer, ftype, stream_id, payload)

    async def open_stream(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._closed:
            raise TunnelError("relay: сессия агента закрыта")
        sid = self.next_stream_id
        self.next_stream_id += 1
        fut: asyncio.Future[tuple[bool, str]] = asyncio.get_running_loop().create_future()
        self._pending_open[sid] = fut
        try:
            await self.send(FT_OPEN, sid, json.dumps({"host": host, "port": port}).encode("utf-8"))
            ok, err = await asyncio.wait_for(fut, timeout)
            if not ok:
                raise TunnelError(f"relay: агент не смог открыть {host}:{port}: {err}")
        except Exception:
            self._pending_open.pop(sid, None)
            raise

        # локальная пара сокетов: клиент шлюза читает/пишет в (client_r, client_w),
        # мост читает/пишет в (bridge_r, bridge_w) и гоняет DATA-фреймы через relay-сессию
        sock_client, sock_bridge = socket.socketpair()
        client_r, client_w = await streams_from_socket(sock_client)
        bridge_r, bridge_w = await streams_from_socket(sock_bridge)
        self._streams[sid] = bridge_w
        self._pumps[sid] = asyncio.create_task(self._pump_to_agent(sid, bridge_r))
        return client_r, client_w

    async def _pump_to_agent(self, sid: int, bridge_r: asyncio.StreamReader) -> None:
        try:
            while True:
                chunk = await bridge_r.read(65536)
                if not chunk:
                    break
                await self.send(FT_DATA, sid, chunk)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            self._streams.pop(sid, None)
            self._pumps.pop(sid, None)
            if not self._closed:
                try:
                    await self.send(FT_CLOSE, sid)
                except Exception:  # noqa: BLE001
                    pass

    async def run(self) -> None:
        try:
            while True:
                ftype, sid, payload = await read_frame(self.reader)
                if ftype == FT_OPEN_OK:
                    fut = self._pending_open.pop(sid, None)
                    if fut and not fut.done():
                        fut.set_result((True, ""))
                elif ftype == FT_OPEN_ERR:
                    fut = self._pending_open.pop(sid, None)
                    if fut and not fut.done():
                        fut.set_result((False, payload.decode("utf-8", "replace")[:200]))
                elif ftype == FT_DATA:
                    w = self._streams.get(sid)
                    if w is not None:
                        try:
                            w.write(payload)
                            await w.drain()
                        except OSError:
                            self._drop_stream(sid)
                elif ftype == FT_CLOSE:
                    self._drop_stream(sid)
                elif ftype == FT_PING:
                    await self.send(FT_PONG, 0, payload)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, TunnelError):
            pass
        finally:
            await self.close()

    def _drop_stream(self, sid: int) -> None:
        w = self._streams.pop(sid, None)
        if w is not None:
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass
        t = self._pumps.pop(sid, None)
        if t is not None and not t.done():
            t.cancel()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for fut in list(self._pending_open.values()):
            if not fut.done():
                fut.set_exception(TunnelError("relay: агент отключился"))
        self._pending_open.clear()
        for sid in list(self._streams):
            self._drop_stream(sid)
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001
            pass


class RelayPlugin(TunnelPlugin):
    kind = "relay"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.options: dict[str, Any] = dict(cfg.get("options") or {})
        self._server: asyncio.AbstractServer | None = None
        self._session: _RelaySession | None = None
        self.listen_addr: tuple[str, int] | None = None

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        opts = cfg.get("options") or {}
        if not isinstance(opts, dict):
            raise ValueError("relay: options должен быть объектом")
        listen = str(opts.get("listen") or "0.0.0.0:9443")
        _parse_listen(listen)
        if not cfg.get("token_env") and not cfg.get("profile_env"):
            raise ValueError("relay: нужен token_env (переменная окружения с секретом агента)")
        if bool(opts.get("tls_cert")) != bool(opts.get("tls_key")):
            raise ValueError("relay: options.tls_cert и options.tls_key задаются вместе")

    def _secret(self) -> str:
        env_name = str(self.cfg.get("token_env") or self.cfg.get("profile_env") or "")
        return os.environ.get(env_name, "") if env_name else ""

    def _ssl_context(self) -> ssl.SSLContext | None:
        cert, key = self.options.get("tls_cert"), self.options.get("tls_key")
        if not cert or not key:
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert), str(key))
        return ctx

    async def start(self) -> None:
        self.state = TunnelState.STARTING
        self.started_at = time.time()
        self.last_error = ""
        host, port = _parse_listen(str(self.options.get("listen") or "0.0.0.0:9443"))
        self._server = await asyncio.start_server(self._handle_agent, host, port, ssl=self._ssl_context())
        sockname = self._server.sockets[0].getsockname()
        self.listen_addr = (sockname[0], int(sockname[1]))
        if self.mfa is not None and self.mfa.needs_auth():
            self.state = TunnelState.NEEDS_MFA
            await self.request_mfa(reason="initial_connect")
        self._emit("vpn", decision="allow", rule="relay-listen", listen=f"{self.listen_addr[0]}:{self.listen_addr[1]}")

    async def _handle_agent(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?",))[0]
        try:
            ftype, _, payload = await read_frame(reader, timeout=15.0)
            if ftype != FT_AUTH:
                await write_frame(writer, FT_AUTH_ERR, 0, b"expected AUTH")
                writer.close()
                return
            auth = json.loads(payload.decode("utf-8"))
            expected = self._secret()
            got_token = str(auth.get("token") or "")
            got_tunnel = str(auth.get("tunnel") or self.name)
            if not expected or got_tunnel != self.name or not hmac.compare_digest(expected, got_token):
                self._emit("vpn", decision="deny", rule="relay-auth", peer=peer)
                await write_frame(writer, FT_AUTH_ERR, 0, b"invalid credentials")
                writer.close()
                return
            agent_id = str(auth.get("agent_id") or peer)[:100]
            await write_frame(writer, FT_AUTH_OK, 0, json.dumps({"tunnel": self.name}).encode("utf-8"))
            if self._session is not None:
                await self._session.close()
            session = _RelaySession(agent_id, reader, writer)
            self._session = session
            if self.mfa is None or self.mfa.is_authenticated():
                self.state = TunnelState.CONNECTED
                self.connected_at = time.time()
            self._emit("vpn", decision="allow", rule="relay-connected", agent_id=agent_id, peer=peer)
            await session.run()
        except Exception as e:  # noqa: BLE001
            self._emit("vpn", decision="error", rule="relay-session", peer=peer, error=str(e)[:200])
        finally:
            if self._session is not None and self._session.writer is writer:
                self._session = None
                if self.state == TunnelState.CONNECTED:
                    self.state = TunnelState.DEGRADED
                self._emit("vpn", decision="alert", rule="relay-disconnected", peer=peer)
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        _ = credential
        if self._session is not None and not self._session._closed:
            self.state = TunnelState.CONNECTED
            self.connected_at = time.time()
            self.last_error = ""
        else:
            self.state = TunnelState.STARTING

    async def stop(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.state = TunnelState.STOPPED
        self._emit("vpn", decision="allow", rule="stop", state=self.state.value)

    async def health(self) -> bool:
        if self._session is None or self._session._closed:
            return False
        if self.mfa is not None and not self.mfa.is_authenticated():
            return False
        return self.state == TunnelState.CONNECTED

    async def dial(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.mfa is not None and not self.mfa.is_authenticated():
            pending_id = (self.mfa.pending or {}).get("challenge_id")
            raise MfaRequiredError(self.name, state=self.mfa.state, challenge_id=pending_id)
        if self._session is None or self._session._closed:
            raise TunnelError(f"relay ({self.name}): нет активного подключения edge-коннектора")
        return await self._session.open_stream(host, port, timeout=timeout)

    def status(self) -> dict[str, Any]:
        st = super().status()
        if self.listen_addr:
            st["listen"] = f"{self.listen_addr[0]}:{self.listen_addr[1]}"
        st["agent_connected"] = bool(self._session and not self._session._closed)
        if self._session:
            st["agent_id"] = self._session.agent_id
        return st


class RelayAgent:
    """Лёгкий исходящий edge-коннектор (запускается внутри сети заказчика, держит исходящее соединение к шлюзу)."""

    def __init__(self, gateway_host: str, gateway_port: int, tunnel: str, token: str,
                 agent_id: str = "edge-1", ssl_ctx: ssl.SSLContext | None = None,
                 local_allow: list[str] | None = None):
        self.gateway_host = gateway_host
        self.gateway_port = gateway_port
        self.tunnel = tunnel
        self.token = token
        self.agent_id = agent_id
        self.ssl_ctx = ssl_ctx
        self.local_allow = local_allow  # опциональный локальный список на стороне заказчика
        self._writer: asyncio.StreamWriter | None = None
        self._write_lock = asyncio.Lock()
        self._streams: dict[int, asyncio.StreamWriter] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._stop = asyncio.Event()

    async def _send(self, ftype: int, sid: int, payload: bytes = b"") -> None:
        assert self._writer is not None
        async with self._write_lock:
            await write_frame(self._writer, ftype, sid, payload)

    async def run_once(self) -> None:
        r, w = await asyncio.open_connection(self.gateway_host, self.gateway_port, ssl=self.ssl_ctx)
        self._writer = w
        try:
            await self._send(FT_AUTH, 0, json.dumps({
                "tunnel": self.tunnel, "token": self.token, "agent_id": self.agent_id,
            }).encode("utf-8"))
            ftype, _, payload = await read_frame(r, timeout=15.0)
            if ftype != FT_AUTH_OK:
                raise TunnelError(f"relay-agent: отказ авторизации: {payload.decode('utf-8', 'replace')}")
            while not self._stop.is_set():
                ftype, sid, payload = await read_frame(r)
                if ftype == FT_OPEN:
                    req = json.loads(payload.decode("utf-8"))
                    t = asyncio.create_task(self._open_local(sid, str(req["host"]), int(req["port"])))
                    self._tasks.add(t)
                    t.add_done_callback(self._tasks.discard)
                elif ftype == FT_DATA:
                    lw = self._streams.get(sid)
                    if lw is not None:
                        try:
                            lw.write(payload)
                            await lw.drain()
                        except OSError:
                            self._close_local(sid)
                elif ftype == FT_CLOSE:
                    self._close_local(sid)
                elif ftype == FT_PING:
                    await self._send(FT_PONG, 0, payload)
        finally:
            for sid in list(self._streams):
                self._close_local(sid)
            for t in list(self._tasks):
                t.cancel()
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass
            self._writer = None

    async def _open_local(self, sid: int, host: str, port: int) -> None:
        if self.local_allow is not None and f"{host}:{port}" not in self.local_allow and host not in self.local_allow:
            await self._send(FT_OPEN_ERR, sid, b"denied by local_allow")
            return
        try:
            lr, lw = await asyncio.wait_for(asyncio.open_connection(host, port), 15.0)
        except (OSError, asyncio.TimeoutError) as e:
            await self._send(FT_OPEN_ERR, sid, str(e)[:120].encode("utf-8"))
            return
        self._streams[sid] = lw
        await self._send(FT_OPEN_OK, sid)
        try:
            while True:
                chunk = await lr.read(65536)
                if not chunk:
                    break
                await self._send(FT_DATA, sid, chunk)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            self._close_local(sid)
            try:
                await self._send(FT_CLOSE, sid)
            except Exception:  # noqa: BLE001
                pass

    def _close_local(self, sid: int) -> None:
        lw = self._streams.pop(sid, None)
        if lw is not None:
            try:
                lw.close()
            except Exception:  # noqa: BLE001
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._writer is not None:
            try:
                self._writer.close()
            except Exception:  # noqa: BLE001
                pass
