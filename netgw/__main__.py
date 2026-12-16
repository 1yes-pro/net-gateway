"""python -m netgw <команда>

  egress       прокси выхода (3128), служебный HTTP (8081: /healthz, /metrics, /v1/policy, /v1/scan, /_tunnels),
               вход к LiteLLM (8080: только пути запросов к моделям) и менеджер туннелей
  llm          LiteLLM с DLP шлюза (127.0.0.1:4000) – конфигурация собирается из gateway.yaml при старте
  render       показать конфигурацию LiteLLM, которую соберёт шлюз
  check        проверить gateway.yaml (включая секцию tunnels и правила vpn:)
  scan         проверить текст из stdin: что найдёт DLP и что сделает
  token        токен клиента прокси: python -m netgw token <клиент> (нужен NETGW_CLIENT_SECRET)
  relay-agent     исходящий edge-коннектор для туннеля kind: relay (нужен NETGW_RELAY_TOKEN)
  tunnel-sidecar  изолированный sidecar туннеля (SOCKS5 :1080 + /healthz :8081) для TUN-подов (snx-rs и др.)
  cedar-schema    схема и базовые правила Cedar шлюза (для правил компании в секции cedar)

Конфигурация – NETGW_CONFIG (по умолчанию /etc/netgw/gateway.yaml).
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from . import __version__
from .audit import Audit
from .config import ConfigError, client_secret, client_token, load, salt
from .dlp import Scanner


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "help"
    path = os.environ.get("NETGW_CONFIG", "/etc/netgw/gateway.yaml")
    if cmd in ("help", "-h", "--help"):
        print(__doc__)
        return 0
    if cmd == "version":
        print(__version__)
        return 0
    if cmd == "cedar-schema":
        from .cedar import BASE, SCHEMA
        print(SCHEMA + "\n// ---- базовые правила шлюза ----\n" + BASE)
        return 0
    if cmd == "token":
        if len(argv) < 2 or not client_secret():
            print("python -m netgw token <клиент>; нужен NETGW_CLIENT_SECRET", file=sys.stderr)
            return 2
        print(client_token(client_secret(), argv[1]))
        return 0
    if cmd == "relay-agent":
        return _run_relay_agent(argv[1:])
    if cmd == "tunnel-sidecar":
        from .tunnel_sidecar import run_sidecar_cli
        return run_sidecar_cli(argv[1:])
    try:
        cfg = load(path)
    except (OSError, ConfigError) as e:
        print(f"конфигурация {path}: {e}", file=sys.stderr)
        return 2
    if cmd == "check":
        tcount = len(cfg.get("tunnels") or {})
        print(f"{path}: в порядке – режим выхода {cfg['egress']['mode']}, DLP {cfg['dlp']['mode']}, "
              f"адресов в списке {len(cfg['egress']['allow'])}, провайдеров моделей {len(cfg['llm']['upstreams'])}"
              + (f", туннелей {tcount}" if tcount else ""))
        return 0
    if cmd == "render":
        from .llm import render
        print(json.dumps(render(cfg), ensure_ascii=False, indent=1))
        return 0
    if cmd == "scan":
        v = Scanner(cfg["dlp"], salt()).scan(sys.stdin.read())
        print(json.dumps({**v.summary(), "found": [f.public() | {"at": f.start} for f in v.findings],
                          "masked": v.text}, ensure_ascii=False, indent=1))
        return 0
    if cmd == "llm":
        from .llm import exec_litellm
        exec_litellm(cfg, int(os.environ.get("NETGW_LITELLM_PORT", "4000")), Path(os.environ.get("NETGW_WORKDIR",
                                                                                           "/tmp/netgw")))
        return 0
    if cmd == "egress":
        return asyncio.run(run_egress(cfg))
    print(__doc__, file=sys.stderr)
    return 2


async def run_egress(cfg: dict) -> int:
    from .api import Api, Front
    from .egress import Egress
    from .tunnels import TunnelManager
    audit = Audit(cfg.get("audit"), cfg.get("org", ""))
    scanner = Scanner(cfg["dlp"], salt())
    tm = TunnelManager(cfg, audit)
    eg = Egress(cfg, audit, scanner, tunnels=tm)
    if cfg["egress"]["clients"]["auth"] == "token" and not client_secret():
        print("egress.clients.auth: token – нужен NETGW_CLIENT_SECRET", file=sys.stderr)
        return 2
    await tm.start()
    s1 = await eg.serve("0.0.0.0", int(os.environ.get("NETGW_PROXY_PORT", "3128")))
    s2_api = Api(cfg, audit, scanner, tunnels=tm)
    s2 = await s2_api.serve("0.0.0.0", int(os.environ.get("NETGW_API_PORT", "8081")))
    s3 = await Front(audit, ("127.0.0.1", int(os.environ.get("NETGW_LITELLM_PORT", "4000"))),
                     int(cfg["llm"]["max_request_mb"]), tunnels=tm).serve(
                         "0.0.0.0", int(os.environ.get("NETGW_LLM_PORT", "8080")))
    audit.emit("start", decision="allow", mode=cfg["egress"]["mode"], dlp_mode=cfg["dlp"]["mode"],
               allow=len(cfg["egress"]["allow"]), tunnels=len(tm.plugins))
    api = s2_api

    async def watch() -> None:
        """Облако (или вы) меняет gateway.yaml – шлюз подхватывает за ~10 с (Secret в поде обновляется до минуты)."""
        path = os.environ.get("NETGW_CONFIG", "/etc/netgw/gateway.yaml")
        last = _stamp(path)
        while True:
            await asyncio.sleep(10)
            now = _stamp(path)
            if now == last:
                continue
            last = now
            try:
                new = load(path)
            except (OSError, ConfigError) as e:
                audit.emit("config", decision="error", error=str(e)[:300])
                continue
            eg.reload(new)
            await tm.reload(new)
            api.cfg, api.scanner = new, eg.scanner
            audit.emit("config", decision="allow", mode=new["egress"]["mode"], dlp_mode=new["dlp"]["mode"],
                       allow=len(new["egress"]["allow"]), tunnels=len(tm.plugins))
    try:
        async with s1, s2, s3:
            await asyncio.gather(s1.serve_forever(), s2.serve_forever(), s3.serve_forever(), watch())
    finally:
        await tm.stop()
    return 0


def _run_relay_agent(argv: list[str]) -> int:
    """python -m netgw relay-agent <gateway_host:port> <tunnel_name> [--tls] [--agent-id ID] [--allow host:port,...]"""
    if len(argv) < 2:
        print("python -m netgw relay-agent <host:port> <туннель> [--tls] [--agent-id ID] [--allow a:1,b:2]; "
              "нужен NETGW_RELAY_TOKEN", file=sys.stderr)
        return 2
    token = os.environ.get("NETGW_RELAY_TOKEN", "")
    if not token:
        print("нужен NETGW_RELAY_TOKEN", file=sys.stderr)
        return 2
    host, _, ps = argv[0].rpartition(":")
    if not host or not ps.isdigit():
        print("адрес шлюза – host:port", file=sys.stderr)
        return 2
    tunnel = argv[1]
    use_tls = "--tls" in argv[2:]
    agent_id = os.uname().nodename if hasattr(os, "uname") else "edge"
    local_allow = None
    i = 2
    while i < len(argv):
        if argv[i] == "--agent-id" and i + 1 < len(argv):
            agent_id = argv[i + 1]
            i += 2
        elif argv[i] == "--allow" and i + 1 < len(argv):
            local_allow = [x.strip() for x in argv[i + 1].split(",") if x.strip()]
            i += 2
        else:
            i += 1
    import ssl
    from .tunnel_plugins.relay import RelayAgent
    ctx = ssl.create_default_context() if use_tls else None

    async def loop() -> None:
        agent = RelayAgent(host.strip("[]"), int(ps), tunnel, token, agent_id=agent_id,
                           ssl_ctx=ctx, local_allow=local_allow)
        while True:
            try:
                await agent.run_once()
            except Exception as e:  # noqa: BLE001
                print(f"relay-agent ({tunnel}): переподключение через 5с ({e})", file=sys.stderr)
                await asyncio.sleep(5)
    asyncio.run(loop())
    return 0


def _stamp(path: str) -> bytes:
    import hashlib
    try:
        return hashlib.sha256(Path(path).read_bytes()).digest()
    except OSError:
        return b""


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
