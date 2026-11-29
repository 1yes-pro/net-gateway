"""python -m netgw <команда>

  egress   прокси выхода (3128), служебный HTTP (8081: /healthz, /metrics, /v1/policy, /v1/scan) и вход к
           LiteLLM (8080: только пути запросов к моделям)
  llm      LiteLLM с DLP шлюза (127.0.0.1:4000) – конфигурация собирается из gateway.yaml при старте
  render   показать конфигурацию LiteLLM, которую соберёт шлюз
  check    проверить gateway.yaml
  scan     проверить текст из stdin: что найдёт DLP и что сделает
  token    токен клиента прокси: python -m netgw token <клиент> (нужен NETGW_CLIENT_SECRET)
  cedar-schema   схема и базовые правила Cedar шлюза (для правил компании в секции cedar)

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
    try:
        cfg = load(path)
    except (OSError, ConfigError) as e:
        print(f"конфигурация {path}: {e}", file=sys.stderr)
        return 2
    if cmd == "check":
        print(f"{path}: в порядке – режим выхода {cfg['egress']['mode']}, DLP {cfg['dlp']['mode']}, "
              f"адресов в списке {len(cfg['egress']['allow'])}, провайдеров моделей {len(cfg['llm']['upstreams'])}")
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
    audit = Audit(cfg.get("audit"), cfg.get("org", ""))
    scanner = Scanner(cfg["dlp"], salt())
    eg = Egress(cfg, audit, scanner)
    if cfg["egress"]["clients"]["auth"] == "token" and not client_secret():
        print("egress.clients.auth: token – нужен NETGW_CLIENT_SECRET", file=sys.stderr)
        return 2
    s1 = await eg.serve("0.0.0.0", int(os.environ.get("NETGW_PROXY_PORT", "3128")))
    s2_api = Api(cfg, audit, scanner)
    s2 = await s2_api.serve("0.0.0.0", int(os.environ.get("NETGW_API_PORT", "8081")))
    s3 = await Front(audit, ("127.0.0.1", int(os.environ.get("NETGW_LITELLM_PORT", "4000"))),
                     int(cfg["llm"]["max_request_mb"])).serve("0.0.0.0", int(os.environ.get("NETGW_LLM_PORT", "8080")))
    audit.emit("start", decision="allow", mode=cfg["egress"]["mode"], dlp_mode=cfg["dlp"]["mode"],
               allow=len(cfg["egress"]["allow"]))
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
            api.cfg, api.scanner = new, eg.scanner
            audit.emit("config", decision="allow", mode=new["egress"]["mode"], dlp_mode=new["dlp"]["mode"],
                       allow=len(new["egress"]["allow"]))
    async with s1, s2, s3:
        await asyncio.gather(s1.serve_forever(), s2.serve_forever(), s3.serve_forever(), watch())
    return 0


def _stamp(path: str) -> bytes:
    import hashlib
    try:
        return hashlib.sha256(Path(path).read_bytes()).digest()
    except OSError:
        return b""


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
