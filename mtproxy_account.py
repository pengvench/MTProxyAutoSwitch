"""Optional Telegram account actions, independent from the proxy lifecycle."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import threading

import mtproxy_telegram as tg
from mtproxy_collector import parse_proxy_link


class TelegramAccount:
    def __init__(self, root: Path):
        self.path = root / "telegram" / "account.sec"
        self.session = self.path.with_name("user.sec")
        self.pending = None
        self.lock = threading.Lock()

    def _load(self):
        data = json.loads(tg._decrypt_session_blob(self.path, self.path.read_bytes()))
        return tg.TelegramAuthConfig(data["id"], data["hash"], self.session)

    def _store(self, cfg):
        tg.store_private(
            self.path, json.dumps({"id": cfg.api_id, "hash": cfg.api_hash}).encode()
        )

    def execute(self, runtime, action, fields):
        if not self.lock.acquire(False):
            return {"error": "Дождитесь завершения запроса."}
        try:
            return self._execute(runtime, action, fields)
        except Exception as exc:
            # No raw exceptions, identifiers, codes or proxy URLs in logs.
            message = str(exc)
            if message.startswith(tg.TELEGRAM_USER_ERROR_PREFIX):
                return {"error": message.removeprefix(tg.TELEGRAM_USER_ERROR_PREFIX)}
            if isinstance(exc, tg.errors.PasswordHashInvalidError):
                return {"error": "Неверный пароль 2FA."}
            return {
                "error": "Не удалось выполнить запрос. Проверьте соединение и данные входа."
            }
        finally:
            self.lock.release()

    def _execute(self, runtime, action, fields):
        rows = [
            row
            for row in runtime.pool_priority_list()
            if row.get("status") != "cooldown"
        ]
        proxies = [
            p
            for row in rows
            if (p := parse_proxy_link(str(row.get("url") or ""), "pool", "pool"))
            and not p.secret.startswith("ee")
        ]
        upstream = proxies[0] if fields.get("use_proxy") and proxies else None
        if fields.get("use_proxy") and not upstream:
            return {
                "error": "В пуле нет подходящего plain/dd прокси. Пополните пул или выберите прямое соединение."
            }
        run = asyncio.run
        if action == "code":
            phone = tg.normalize_telegram_phone(fields["phone"])
            api_id = fields["id"].strip()
            key = fields["hash"].strip()
            if (
                not api_id.isdigit()
                or not 0 < int(api_id) < 2**31
                or len(key) != 32
                or not all(ch in "0123456789abcdefABCDEF" for ch in key)
                or not phone
            ):
                return {"error": "Укажите API ID, API Hash и номер с кодом страны."}
            cfg = tg.TelegramAuthConfig(int(api_id), key, self.session, phone)
            old = self.pending
            code_hash = old[1] if old and old[1] and old[0] == cfg else ""
            result = run(
                tg.request_login_code(
                    cfg,
                    phone=phone,
                    resend_code_hash=code_hash,
                    upstream_proxy=upstream,
                )
            )
            if not result.get("authorized"):
                if not result.get("phone_code_hash"):
                    return {
                        "error": "Telegram не вернул подтверждение. Повторите запрос."
                    }
                self.pending = (cfg, result["phone_code_hash"])
                return {
                    "code_sent": True,
                    "wait": result.get("timeout") or 60,
                    "delivery": result.get("type"),
                }
        elif action == "login":
            if not self.pending:
                return {"error": "Запросите новый код."}
            cfg, code_hash = self.pending
            result = run(
                tg.complete_login(
                    cfg,
                    phone=cfg.phone,
                    code=fields["code"].strip(),
                    password=fields["password"],
                    phone_code_hash=code_hash,
                    upstream_proxy=upstream,
                )
            )
            if result.get("password_required"):
                self.pending = (cfg, None)
                return {"password_required": True}
        else:
            cfg = self._load()
            if action == "status":
                return {
                    "authorized": bool(
                        run(tg.get_auth_status(cfg, upstream_proxy=upstream))[
                            "authorized"
                        ]
                    )
                }
            if action == "logout":
                run(tg.logout(cfg, upstream_proxy=upstream))
                self.path.unlink(missing_ok=True)
                self.pending = None
                return {"authorized": False}
            if action == "saved":
                links = [row["url"] for row in rows if row.get("url")]
                if not links:
                    return {"error": "Пул MTProxy пуст."}
                result = run(
                    tg.send_proxy_list_to_saved_messages(
                        cfg, links, upstream_proxy=upstream
                    )
                )
                return {
                    "message": f"В «Избранное» отправлено ссылок: {result['sent']}."
                }
            if action == "collect":
                urls = fields["sources"].split()
                try:
                    valid = urls and all(
                        tg.parse_telegram_source_url(url) for url in urls
                    )
                except ValueError:
                    valid = False
                if not valid:
                    return {"error": "Укажите ссылки на каналы или обсуждения t.me."}
                if runtime.config.active_mode != "mtproxy_picker":
                    return {"error": "Сначала выберите режим «Прокси»."}
                records = run(
                    tg.collect_telegram_sources_proxies(
                        urls, cfg, upstream_proxy=upstream
                    )
                )
                result = runtime.import_mtproxy_urls_from_text(
                    "\n".join(p.url for p in records)
                )
                return {
                    "message": f"Найдено: {len(records)}. Добавлено в пул: {result['accepted']}."
                }
            if action == "media":
                if not proxies:
                    return {"error": "Для медиапроверки нужен plain/dd прокси."}
                probe = run(tg.deep_media_probe(proxies[0], cfg))
                if probe.download_kbps is None:
                    return {"error": "Не удалось измерить скорость медиа."}
                return {
                    "message": f"Загрузка {probe.download_kbps:.0f} КБ/с · Отдача {probe.upload_kbps or 0:.0f} КБ/с"
                }
            raise ValueError("unknown action")
        if not result.get("authorized"):
            return {"error": "Вход не подтверждён."}
        self._store(cfg)
        self.pending = None
        return {"authorized": True}
