"""Журнал безопасности: одна строка JSON на событие – в stdout (журнал пода) и, если задано, в SIEM: HTTP (webhook)
и syslog (RFC 5424). Содержимое запросов в журнал не попадает: только кто, куда, сколько, какое правило сработало и
отпечаток найденного (HMAC с солью шлюза – одинаковые значения узнаются, восстановить значение нельзя).

Поля: ts, gw, org, kind (tunnel | http | llm | scan | policy), client, dest, decision (allow | alert | mask | deny |
would_deny | would_mask), rule, bytes_up, bytes_down, ms, dlp {action, rules, fingerprints}.
"""
from __future__ import annotations

import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from typing import Any

from . import __version__


class Audit:
    def __init__(self, cfg: dict[str, Any] | None = None, org: str = "", stream: Any = None):
        cfg = cfg or {}
        self.org = org
        self.stream = stream or sys.stdout
        self.lock = threading.Lock()
        self.counters: Counter[tuple[str, ...]] = Counter()
        self.webhook = cfg.get("webhook") or ""
        self.webhook_token = os.environ.get(cfg.get("webhook_token_env") or "NETGW_AUDIT_TOKEN", "")
        self.syslog = cfg.get("syslog") or ""
        self.q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=10000)
        self.dropped = 0
        if self.webhook or self.syslog:
            threading.Thread(target=self._ship, daemon=True, name="netgw-audit").start()

    def emit(self, kind: str, **ev: Any) -> dict[str, Any]:
        ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z",
              "gw": f"netgw/{__version__}", "org": self.org, "kind": kind,
              **{k: v for k, v in ev.items() if v is not None and v != ""}}
        line = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
        with self.lock:
            self.counters[("events", kind, str(ev.get("decision", "")))] += 1
            for r in (ev.get("dlp") or {}).get("rules", {}):
                self.counters[("dlp", r, str((ev.get("dlp") or {}).get("action", "")))] += 1
            self.stream.write(line + "\n")
            self.stream.flush()
        if self.webhook or self.syslog:
            try:
                self.q.put_nowait(ev)
            except queue.Full:
                self.dropped += 1
        return ev

    def metrics(self) -> str:
        """Prometheus: счётчики событий и срабатываний правил."""
        out = ["# TYPE netgw_events_total counter", "# TYPE netgw_dlp_findings_total counter",
               "# TYPE netgw_audit_dropped_total counter"]
        with self.lock:
            for key, n in sorted(self.counters.items()):
                if key[0] == "events":
                    out.append(f'netgw_events_total{{kind="{key[1]}",decision="{key[2]}"}} {n}')
                else:
                    out.append(f'netgw_dlp_findings_total{{rule="{key[1]}",action="{key[2]}"}} {n}')
        out.append(f"netgw_audit_dropped_total {self.dropped}")
        return "\n".join(out) + "\n"

    # отправка в SIEM: пачками, без блокировки трафика; не доставлено – повтор, переполнение – счётчик dropped ----------

    def _ship(self) -> None:
        sys_sock = None
        while True:
            batch = [self.q.get()]
            try:
                while len(batch) < 200:
                    batch.append(self.q.get(timeout=0.5))
            except queue.Empty:
                pass
            if self.webhook:
                self._post(batch)
            if self.syslog:
                sys_sock = self._syslog(batch, sys_sock)

    def _post(self, batch: list[dict[str, Any]]) -> None:
        body = "\n".join(json.dumps(e, ensure_ascii=False) for e in batch).encode()
        headers = {"Content-Type": "application/x-ndjson"}
        if self.webhook_token:
            headers["Authorization"] = f"Bearer {self.webhook_token}"
        for attempt in range(3):
            try:
                req = urllib.request.Request(self.webhook, data=body, headers=headers, method="POST")
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as r:
                    if r.status < 300:
                        return
            except OSError:
                pass
            time.sleep(1 + attempt * 2)
        self.dropped += len(batch)

    def _syslog(self, batch: list[dict[str, Any]], sock: Any) -> Any:
        u = urllib.parse.urlsplit(self.syslog)
        host, port = u.hostname or "localhost", u.port or 514
        try:
            if sock is None:
                if u.scheme == "tcp":
                    sock = socket.create_connection((host, port), timeout=10)
                else:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for e in batch:
                sev = 4 if str(e.get("decision", "")).startswith(("deny", "would", "mask", "alert")) else 6
                msg = (f"<{16 * 8 + sev}>1 {e['ts']} {socket.gethostname()} netgw - {e['kind']} - "
                       + json.dumps(e, ensure_ascii=False)).encode()
                if u.scheme == "tcp":
                    sock.sendall(f"{len(msg)} ".encode() + msg)   # RFC 6587, подсчёт октетов
                else:
                    sock.sendto(msg[:8000], (host, port))
            return sock
        except OSError:
            self.dropped += len(batch)
            try:
                if sock:
                    sock.close()
            except OSError:
                pass
            return None
