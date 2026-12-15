"""Универсальный обработчик MFA для любых плагинов туннелей (`totp`, `decision`, `webhook`, `push`).

- `totp` – чистая реализация RFC 6238 / RFC 4226 на стандартной библиотеке Python (`hmac` + `hashlib`), без
  зависимостей. Читает Base32-секрет из переменной окружения (`secret_env`) и никогда не логирует ни секрет, ни код.
- `decision` – интеграция с «Решениями» 1Yes (`1yes-human`): отправляет запрос на `decision_url` ответственным
  лицам (`deciders`, `route`, `due`), переводит туннель в состояние `pending_mfa`, принимает ответ через
  внутренний эндпоинт `/_tunnels/<name>/mfa` (или опрос `poll_url`), ведёт TTL сессии (`session_ttl`) и
  заранее инициирует переавторизацию за `reauth_before_s` до истечения или при обрыве сессии.
- `push` (`PushMfaProvider`) – out-of-band push-MFA (например, «Контур.Коннект» на телефоне сотрудника): шлюз
  отправляет уведомление / «Решение» (`mode: "push_notify"`) ответственному сотруднику с просьбой подтвердить
  push на телефоне и сразу возвращает управление, чтобы VPN-клиент (`openconnect`) дождался подтверждения в
  пределах `timeout_s` (по умолчанию 180 с) – вводить OTP обратно в шлюз не требуется.
- `webhook` – универсальный вызов внешнего MFA-провайдера по HTTP POST с тем же жизненным циклом.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
import urllib.request
from typing import Any, Awaitable, Callable

from ..audit import Audit

MFA_KINDS = ("totp", "decision", "webhook", "push")
TOTP_ALGORITHMS = ("sha1", "sha256", "sha512")
MFA_MODES = ("code", "push", "push_notify")
DECISION_ROUTES = ("any", "all", "chain")
DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$", re.IGNORECASE)


def parse_duration(val: Any, default: float) -> float:
    """Разобрать длительность: число в секундах или строка вида `30s`, `10m`, `8h`, `1d`."""
    if val is None or val == "":
        return float(default)
    if isinstance(val, (int, float)):
        if val < 0:
            raise ValueError("длительность не может быть отрицательной")
        return float(val)
    m = DURATION_RE.match(str(val))
    if not m:
        raise ValueError(f"некорректная длительность: {val}")
    num = float(m.group(1))
    unit = (m.group(2) or "s").lower()
    mult = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
    return num * mult


def _decode_totp_key(secret: str | bytes) -> bytes:
    """Декодировать ключ TOTP: bytes, `raw:<ascii>`, `hex:<hex>` или стандартный Base32 (RFC 4648)."""
    if isinstance(secret, bytes):
        return secret
    s = secret.strip()
    if s.startswith("raw:"):
        return s[4:].encode("utf-8")
    if s.startswith("hex:"):
        return bytes.fromhex(s[4:].strip())
    clean = re.sub(r"[\s-]+", "", s).upper()
    if not clean:
        raise ValueError("пустой секрет TOTP")
    pad = (-len(clean)) % 8
    return base64.b32decode(clean + "=" * pad, casefold=True)


def generate_totp(secret: str | bytes, for_time: float | None = None, period: int = 30, digits: int = 6,
                  algorithm: str = "sha1") -> str:
    """Вычислить одноразовый код TOTP по RFC 6238 (чистый stdlib).

    Поддерживает алгоритмы `sha1`, `sha256`, `sha512` и длину 6–10 цифр.
    """
    alg = algorithm.lower()
    if alg not in TOTP_ALGORITHMS:
        raise ValueError(f"неподдерживаемый алгоритм TOTP: {algorithm}")
    if period <= 0:
        raise ValueError("шаг period должен быть > 0")
    if not 6 <= digits <= 10:
        raise ValueError("digits должен быть от 6 до 10")
    key = _decode_totp_key(secret)
    t = time.time() if for_time is None else float(for_time)
    counter = int(t // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, getattr(hashlib, alg)).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp(secret: str | bytes, code: str, for_time: float | None = None, period: int = 30, digits: int = 6,
                algorithm: str = "sha1", window: int = 1) -> bool:
    """Проверить код TOTP с допуском ±window шагов времени (сравнение за постоянное время)."""
    t = time.time() if for_time is None else float(for_time)
    cand = str(code).strip()
    for step in range(-window, window + 1):
        expected = generate_totp(secret, for_time=t + step * period, period=period, digits=digits, algorithm=algorithm)
        if hmac.compare_digest(expected, cand):
            return True
    return False


HttpSender = Callable[[str, dict[str, Any], dict[str, str], float], Awaitable[tuple[int, dict[str, Any]]]]


async def _default_http_post(url: str, payload: dict[str, Any], headers: dict[str, str],
                             timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
    """Отправка HTTP POST без использования прокси (urllib в пуле потоков)."""
    def _send() -> tuple[int, dict[str, Any]]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", **headers},
                                     method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            try:
                data = json.loads(raw) if raw else {}
            except ValueError:
                data = {"raw": raw.decode("utf-8", "replace")[:200]}
            return resp.status, data if isinstance(data, dict) else {"value": data}

    return await asyncio.to_thread(_send)


async def _default_http_get(url: str, headers: dict[str, str], timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
    def _get() -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(url, headers=headers, method="GET")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            data = json.loads(raw) if raw else {}
            return resp.status, data if isinstance(data, dict) else {"value": data}

    return await asyncio.to_thread(_get)


class MfaHandler:
    """Управление состоянием и жизненным циклом MFA для одного туннеля.

    Состояния (`self.state`):
      - `needs_mfa`     – требуется первичная или повторная авторизация;
      - `pending_mfa`   – запрос отправлен («Решения» / webhook), ожидаем ответ;
      - `authenticated` – сессия активна до `session_expires_at`;
      - `expired`       – сессия истекла;
      - `denied`        – запрос MFA отклонён.
    """

    def __init__(self, cfg: dict[str, Any], org: str = "", audit: Audit | None = None,
                 http_post: HttpSender | None = None,
                 http_get: Callable[[str, dict[str, str], float], Awaitable[tuple[int, dict[str, Any]]]] | None = None,
                 clock: Callable[[], float] | None = None):
        self.cfg = dict(cfg)
        self.kind: str = str(self.cfg["kind"])
        self.org = org
        self.audit = audit
        self._http_post = http_post or _default_http_post
        self._http_get = http_get or _default_http_get
        self._clock = clock or time.time

        self.mode: str = str(self.cfg.get("mode") or ("push_notify" if self.kind == "push" else "code"))
        self.session_ttl: float = parse_duration(self.cfg.get("session_ttl"), 28800.0)  # 8 часов
        self.reauth_before_s: float = parse_duration(self.cfg.get("reauth_before_s"), 300.0)
        self.timeout_s: float = parse_duration(self.cfg.get("timeout_s"), 180.0)
        self.due_s: float = parse_duration(self.cfg.get("due"), self.timeout_s if self.kind == "push" else 600.0)

        self.state: str = "needs_mfa"
        self.session_expires_at: float | None = None
        self.last_auth_at: float | None = None
        self.last_decider: str | None = None
        self.pending: dict[str, Any] | None = None
        self._secret_credential: str | None = None  # одноразовый код в памяти; очищается после выдачи плагину

    def now(self) -> float:
        return float(self._clock())

    def is_authenticated(self) -> bool:
        """Есть ли действующая (не истёкшая) MFA-сессия."""
        if self.state != "authenticated" and not (self.state == "pending_mfa" and self.session_expires_at):
            return False
        if self.session_expires_at is None:
            return self.state == "authenticated"
        if self.now() >= self.session_expires_at:
            self.state = "expired"
            self.session_expires_at = None
            return False
        return True

    def needs_auth(self) -> bool:
        """Нужна ли авторизация прямо сейчас (сессии нет или она истекла)."""
        return not self.is_authenticated()

    def needs_proactive_reauth(self) -> bool:
        """Пора ли заранее запросить обновление MFA до истечения текущей сессии."""
        if self.session_expires_at is None or self.reauth_before_s <= 0:
            return False
        if self.pending is not None:
            # проверяем, не протух ли текущий запрос
            if self.now() < float(self.pending.get("expires_at", 0)):
                return False
            self.pending = None
        remaining = self.session_expires_at - self.now()
        return 0 < remaining <= self.reauth_before_s

    def invalidate(self, reason: str = "auth_dropped") -> None:
        """Сбросить сессию при обрыве авторизации со стороны VPN."""
        self.session_expires_at = None
        self._secret_credential = None
        if self.pending is None:
            self.state = "needs_mfa"
        if self.audit:
            self.audit.emit("tunnel_mfa", decision="alert", rule=reason, mfa_kind=self.kind, mfa_state=self.state)

    def pop_secret_credential(self) -> str | None:
        """Забрать одноразовый код MFA из памяти (однократно, для передачи в VPN-клиент)."""
        val, self._secret_credential = self._secret_credential, None
        return val

    def _auth_headers(self) -> dict[str, str]:
        env_name = str(self.cfg.get("token_env") or "")
        tok = os.environ.get(env_name, "") if env_name else ""
        return {"Authorization": f"Bearer {tok}"} if tok else {}

    def compute_totp(self) -> str:
        """Вычислить текущий код TOTP из `secret_env` (не логирует секрет и код)."""
        env_name = str(self.cfg.get("secret_env") or "")
        secret = os.environ.get(env_name, "") if env_name else ""
        if not secret:
            raise RuntimeError(f"не задана переменная окружения {env_name} с секретом TOTP")
        return generate_totp(
            secret,
            for_time=self.now(),
            period=int(self.cfg.get("period", 30)),
            digits=int(self.cfg.get("digits", 6)),
            algorithm=str(self.cfg.get("algorithm", "sha1")),
        )

    async def request(self, tunnel_name: str, reason: str = "connect", prompt: str = "") -> dict[str, Any]:
        """Инициировать MFA-проверку (для TOTP выполняется мгновенно; для decision/webhook создаёт запрос)."""
        now = self.now()
        if self.kind == "totp":
            code = self.compute_totp()
            self._secret_credential = code
            self.state = "authenticated"
            self.last_auth_at = now
            self.session_expires_at = now + self.session_ttl
            self.pending = None
            if self.audit:
                self.audit.emit("tunnel_mfa", tunnel=tunnel_name, mfa_kind="totp", decision="allow",
                                rule=f"totp:{reason}", session_ttl=int(self.session_ttl))
            return {"status": "authenticated", "kind": "totp", "session_expires_at": self.session_expires_at}

        if self.kind == "push":
            return await self._request_push(tunnel_name, reason=reason, prompt=prompt)

        # не плодим дублирующие запросы, пока активен предыдущий
        if self.pending is not None and now < float(self.pending.get("expires_at", 0)):
            return {"status": "pending_mfa", "kind": self.kind, "challenge_id": self.pending["challenge_id"],
                    "decision_id": self.pending.get("decision_id"), "expires_at": self.pending["expires_at"]}

        challenge_id = f"mfa_{secrets.token_hex(12)}"
        expires_at = now + self.due_s
        callback_path = f"/_tunnels/{tunnel_name}/mfa"
        prompt_text = prompt or (
            f"Требуется {'код MFA' if self.mode == 'code' else 'подтверждение MFA'} для VPN-туннеля «{tunnel_name}» "
            f"({reason})."
        )
        payload: dict[str, Any] = {
            "kind": "tunnel_mfa",
            "org": self.org,
            "tunnel": tunnel_name,
            "challenge_id": challenge_id,
            "mode": self.mode,
            "reason": reason,
            "prompt": prompt_text,
            "callback_path": callback_path,
            "due": self.cfg.get("due") or f"{int(self.due_s)}s",
        }
        if self.kind == "decision":
            url = str(self.cfg.get("decision_url") or "")
            payload["deciders"] = list(self.cfg.get("deciders") or [])
            payload["route"] = str(self.cfg.get("route") or "any")
        else:
            url = str(self.cfg.get("webhook_url") or "")

        decision_id = None
        if url:
            status_code, resp = await self._http_post(url, payload, self._auth_headers(), 15.0)
            if status_code >= 400:
                raise RuntimeError(f"MFA {self.kind} вернул HTTP {status_code}")
            decision_id = resp.get("decision_id") or resp.get("id")
            # синхронный ответ (например, webhook сразу вернул approved/code)
            if resp.get("approved") is True or resp.get("code"):
                self.pending = {"challenge_id": challenge_id, "decision_id": decision_id, "requested_at": now,
                                "expires_at": expires_at, "reason": reason}
                return await self.submit(tunnel_name, resp)

        self.pending = {
            "challenge_id": challenge_id,
            "decision_id": decision_id,
            "requested_at": now,
            "expires_at": expires_at,
            "reason": reason,
        }
        # при проактивной переавторизации оставляем активную сессию до её истечения
        if not self.is_authenticated():
            self.state = "pending_mfa"
        if self.audit:
            self.audit.emit("tunnel_mfa", tunnel=tunnel_name, mfa_kind=self.kind, decision="alert",
                            rule=f"requested:{reason}", challenge_id=challenge_id, decision_id=decision_id)
        return {
            "status": "pending_mfa",
            "kind": self.kind,
            "challenge_id": challenge_id,
            "decision_id": decision_id,
            "expires_at": expires_at,
            "callback_path": callback_path,
        }

    async def submit(self, tunnel_name: str, code_or_decision: str | dict[str, Any]) -> dict[str, Any]:
        """Принять ответ MFA (строка кода или JSON из 1Yes «Решения» / внешнего провайдера)."""
        now = self.now()
        if isinstance(code_or_decision, str):
            data: dict[str, Any] = {"code": code_or_decision.strip(), "approved": True}
        elif isinstance(code_or_decision, dict):
            data = dict(code_or_decision)
        else:
            raise ValueError("ответ MFA должен быть строкой кода или JSON-объектом")

        # если передан challenge_id и есть ожидающий challenge – сверяем
        cid = data.get("challenge_id")
        if cid and self.pending and str(cid) != str(self.pending.get("challenge_id")):
            raise ValueError("challenge_id не совпадает с активным запросом MFA")

        decision_str = str(data.get("decision") or "").strip().lower()
        approved = data.get("approved")
        rejected = (approved is False) or decision_str in ("reject", "rejected", "deny", "denied", "cancel", "cancelled")
        decider = str(data.get("decider") or data.get("actor") or "")[:120] or None

        if rejected:
            reason = str(data.get("reason") or "отклонено пользователем")[:200]
            self.pending = None
            if not self.is_authenticated():
                self.state = "denied"
            if self.audit:
                self.audit.emit("tunnel_mfa", tunnel=tunnel_name, mfa_kind=self.kind, decision="deny",
                                rule="mfa-rejected", decider=decider)
            return {"status": "denied", "kind": self.kind, "reason": reason}

        code = str(data.get("code") or data.get("otp") or data.get("answer") or "").strip()
        if self.mode == "code" and not code and approved is not True and decision_str not in ("approve", "approved"):
            raise ValueError("нужен code (OTP) или approved: true")

        # никогда не сохраняем код в логах и status(); держим только в _secret_credential до выдачи плагину
        self._secret_credential = code or None
        self.state = "authenticated"
        self.last_auth_at = now
        self.last_decider = decider
        self.session_expires_at = now + self.session_ttl
        self.pending = None
        if self.audit:
            self.audit.emit("tunnel_mfa", tunnel=tunnel_name, mfa_kind=self.kind, decision="allow",
                            rule="mfa-approved", decider=decider, session_ttl=int(self.session_ttl))
        return {
            "status": "authenticated",
            "kind": self.kind,
            "session_expires_at": self.session_expires_at,
            "decider": decider,
        }

    async def poll_once(self, tunnel_name: str) -> dict[str, Any] | None:
        """Однократный опрос `poll_url` (если настроен polling вместо входящего callback)."""
        poll_url = str(self.cfg.get("poll_url") or "")
        if not poll_url or self.pending is None:
            return None
        url = poll_url.replace("{challenge_id}", str(self.pending.get("challenge_id") or ""))
        url = url.replace("{decision_id}", str(self.pending.get("decision_id") or ""))
        status_code, data = await self._http_get(url, self._auth_headers(), 10.0)
        if status_code != 200:
            return None
        st = str(data.get("status") or data.get("decision") or "").lower()
        if st in ("approved", "approve", "resolved", "completed") or data.get("code") or data.get("approved") is True:
            return await self.submit(tunnel_name, data)
        if st in ("rejected", "reject", "denied", "deny", "expired", "cancelled") or data.get("approved") is False:
            return await self.submit(tunnel_name, {**data, "approved": False})
        return None

    async def _request_push(self, tunnel_name: str, reason: str = "connect", prompt: str = "") -> dict[str, Any]:
        """Отправить уведомление об out-of-band push MFA (mode: push_notify) и вернуть управление без ожидания OTP."""
        now = self.now()
        if self.pending is not None and now < float(self.pending.get("expires_at", 0)):
            return {
                "status": "push_sent",
                "kind": "push",
                "mode": self.mode,
                "out_of_band": True,
                "timeout_s": self.timeout_s,
                "challenge_id": self.pending["challenge_id"],
                "decision_id": self.pending.get("decision_id"),
                "expires_at": self.pending["expires_at"],
                "notified": bool(self.pending.get("notified", False)),
            }

        challenge_id = f"mfa_{secrets.token_hex(12)}"
        expires_at = now + self.timeout_s
        callback_path = f"/_tunnels/{tunnel_name}/mfa"
        prompt_text = (
            prompt
            or str(self.cfg.get("prompt") or "").strip()
            or f"Подтвердите push-уведомление MFA на телефоне для VPN-туннеля «{tunnel_name}» ({reason})."
        )
        payload: dict[str, Any] = {
            "kind": "tunnel_mfa",
            "org": self.org,
            "tunnel": tunnel_name,
            "challenge_id": challenge_id,
            "mode": self.mode,
            "reason": reason,
            "prompt": prompt_text,
            "deciders": list(self.cfg.get("deciders") or []),
            "route": str(self.cfg.get("route") or "any"),
            "timeout_s": int(self.timeout_s),
            "out_of_band": True,
            "callback_path": callback_path,
            "due": self.cfg.get("due") or f"{int(self.timeout_s)}s",
        }
        url = str(self.cfg.get("decision_url") or self.cfg.get("webhook_url") or "")
        decision_id = None
        notified = False
        if url:
            status_code, resp = await self._http_post(url, payload, self._auth_headers(), 15.0)
            if status_code >= 400:
                raise RuntimeError(f"MFA push ({self.kind}) вернул HTTP {status_code}")
            decision_id = resp.get("decision_id") or resp.get("id")
            notified = True

        self.pending = {
            "challenge_id": challenge_id,
            "decision_id": decision_id,
            "requested_at": now,
            "expires_at": expires_at,
            "reason": reason,
            "out_of_band": True,
            "notified": notified,
        }
        if not self.is_authenticated():
            self.state = "pending_mfa"
        if self.audit:
            self.audit.emit("tunnel_mfa", tunnel=tunnel_name, mfa_kind="push", decision="alert",
                            rule=f"push_notify:{reason}", challenge_id=challenge_id,
                            decision_id=decision_id, timeout_s=int(self.timeout_s))
        return {
            "status": "push_sent",
            "kind": "push",
            "mode": self.mode,
            "out_of_band": True,
            "timeout_s": self.timeout_s,
            "challenge_id": challenge_id,
            "decision_id": decision_id,
            "expires_at": expires_at,
            "notified": notified,
            "callback_path": callback_path,
        }

    def mark_approved(self, tunnel_name: str, decider: str | None = None, reason: str = "push-approved") -> dict[str, Any]:
        """Зафиксировать успешное out-of-band подтверждение push MFA (когда VPN-клиент установил сессию)."""
        now = self.now()
        self.state = "authenticated"
        self.last_auth_at = now
        if decider:
            self.last_decider = decider
        self.session_expires_at = now + self.session_ttl
        self.pending = None
        self._secret_credential = None
        if self.audit:
            self.audit.emit("tunnel_mfa", tunnel=tunnel_name, mfa_kind=self.kind, decision="allow",
                            rule=reason, decider=self.last_decider, session_ttl=int(self.session_ttl))
        return {
            "status": "authenticated",
            "kind": self.kind,
            "session_expires_at": self.session_expires_at,
        }

    def status(self) -> dict[str, Any]:
        """Безопасный снимок состояния MFA (ни секрет, ни код сюда никогда не попадают)."""
        # обновим состояние при истечении TTL
        if self.state == "authenticated" and self.session_expires_at is not None and self.now() >= self.session_expires_at:
            self.state = "expired"
            self.session_expires_at = None
        out: dict[str, Any] = {
            "enabled": True,
            "kind": self.kind,
            "mode": self.mode,
            "state": self.state,
            "session_ttl": int(self.session_ttl),
            "session_expires_at": self.session_expires_at,
            "last_auth_at": self.last_auth_at,
        }
        if self.kind == "push":
            out["timeout_s"] = int(self.timeout_s)
            out["out_of_band"] = True
        if self.last_decider:
            out["last_decider"] = self.last_decider
        if self.pending is not None:
            out["pending"] = {
                "challenge_id": self.pending["challenge_id"],
                "decision_id": self.pending.get("decision_id"),
                "requested_at": self.pending["requested_at"],
                "expires_at": self.pending["expires_at"],
                "reason": self.pending.get("reason"),
            }
        return out


class PushMfaProvider(MfaHandler):
    """Провайдер out-of-band push MFA (`kind: push`, например «Контур.Коннект»).

    При подключении или переподключении отправляет уведомление / «Решение» (`mode: "push_notify"`)
    ответственному сотруднику с просьбой нажать «Одобрить» на телефоне, и возвращает управление без
    ожидания OTP-кода, чтобы VPN-клиент (`openconnect`) дождался подтверждения за `timeout_s` (по умолчанию 180 с).
    """

    def __init__(self, cfg: dict[str, Any], org: str = "", audit: Audit | None = None,
                 http_post: HttpSender | None = None,
                 http_get: Callable[[str, dict[str, str], float], Awaitable[tuple[int, dict[str, Any]]]] | None = None,
                 clock: Callable[[], float] | None = None):
        merged = {"kind": "push", "mode": "push_notify", **cfg}
        merged["kind"] = "push"
        merged.setdefault("mode", "push_notify")
        super().__init__(merged, org=org, audit=audit, http_post=http_post, http_get=http_get, clock=clock)

    async def notify(self, tunnel_name: str, reason: str = "reconnect", prompt: str = "") -> dict[str, Any]:
        """Уведомить ответственного сотрудника о push-запросе и вернуть управление VPN-клиенту."""
        return await self.request(tunnel_name, reason=reason, prompt=prompt)


def create_mfa_handler(cfg: dict[str, Any], org: str = "", audit: Audit | None = None,
                       http_post: HttpSender | None = None,
                       http_get: Callable[[str, dict[str, str], float], Awaitable[tuple[int, dict[str, Any]]]] | None = None,
                       clock: Callable[[], float] | None = None) -> MfaHandler:
    """Создать подходящий обработчик MFA (`PushMfaProvider` для `kind: push`, иначе `MfaHandler`)."""
    kind = str(cfg.get("kind") or "").strip().lower()
    if kind == "push":
        return PushMfaProvider(cfg, org=org, audit=audit, http_post=http_post, http_get=http_get, clock=clock)
    return MfaHandler(cfg, org=org, audit=audit, http_post=http_post, http_get=http_get, clock=clock)
