# SPDX-License-Identifier: MIT
"""Вебхук Telegram-бота фаервола для Vercel Python: адрес токена в сообщении — вердикт в ответ.
Токен бота и секрет вебхука — только из окружения; запрос без верного секрета отклоняется."""
import hmac
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler

os.environ.setdefault("PDFW_CACHE", "/tmp/pdfw")
os.environ.setdefault("PDFW_FAST", "1")


def handle_update(body: bytes, secret_header: str, send=None) -> int:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
    if not token or not secret:
        return 503
    if not hmac.compare_digest(secret_header or "", secret):
        return 401
    try:
        upd = json.loads(body or b"{}")
    except ValueError:
        return 200
    msg = upd.get("message") or {}
    chat = (msg.get("chat") or {}).get("id")
    if chat is None:
        return 200
    from pdfw.telegram_bot import answer_for
    payload = json.dumps({"chat_id": chat, "text": answer_for(msg.get("text") or ""), "disable_web_page_preview": True}).encode()
    if send is not None:
        send(payload)
        return 200
    try:
        urllib.request.urlopen(urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=payload,
                                                      headers={"Content-Type": "application/json"}), timeout=20).read()
    except Exception:
        pass
    return 200


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        code = handle_update(self.rfile.read(min(n, 65536)), self.headers.get("X-Telegram-Bot-Api-Secret-Token") or "")
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b"{}")

    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/plain; charset=utf-8"); self.end_headers()
        self.wfile.write("Poisoned-Data Firewall Telegram webhook. Talk to the bot in Telegram.".encode())
