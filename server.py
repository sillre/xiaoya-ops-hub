import http.cookies
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VENDOR_DIR = os.path.join(BASE_DIR, "vendor")
if os.path.isdir(VENDOR_DIR) and VENDOR_DIR not in sys.path:
    sys.path.insert(0, VENDOR_DIR)

import ai_agent
import config_store
import emergency
import xiaoya_tokens

HOST = os.environ.get("OPS_HUB_HOST", "0.0.0.0")
PORT = int(os.environ.get("OPS_HUB_PORT", "8796"))
UI_PATH = os.path.join(BASE_DIR, "ui.html")
SESSION_COOKIE = "opshub_sess"


class OpsHubServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        # Quiet stdout logs unless errors occur
        pass

    def _send_json(self, code: int, payload: dict, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, path: str):
        if not os.path.isfile(path):
            self._send_json(404, {"ok": False, "error": "ui.html missing"})
            return
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > 2_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            d = json.loads(raw.decode("utf-8", errors="replace"))
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}

    def _is_authed(self) -> bool:
        if not config_store.is_pin_required():
            return True
        raw_cookie = self.headers.get("Cookie") or ""
        c = http.cookies.SimpleCookie()
        try:
            c.load(raw_cookie)
        except Exception:
            return False
        morsel = c.get(SESSION_COOKIE)
        return bool(morsel and config_store.verify_session_cookie(morsel.value))

    def _require_auth(self) -> bool:
        if self._is_authed():
            return True
        self._send_json(401, {"ok": False, "auth_required": True, "error": "请输入访问 PIN 码"})
        return False

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send_html(UI_PATH)
            return

        if path == "/api/ping":
            self._send_json(200, {
                "ok": True,
                "service": "ops_hub",
                "pin_required": config_store.is_pin_required(),
                "authed": self._is_authed(),
            })
            return

        if not self._require_auth():
            return

        if path == "/api/settings":
            res = config_store.get_public_settings()
            res["skills"] = ai_agent.load_skills_catalog()
            res["ok"] = True
            self._send_json(200, res)
            return

        if path == "/api/ops/health":
            self._send_json(200, emergency.get_health())
            return

        if path == "/api/ops/logs":
            source = (qs.get("source") or ["system"])[0]
            lines_s = (qs.get("lines") or ["120"])[0]
            try:
                lines = int(lines_s)
            except ValueError:
                lines = 120
            self._send_json(200, emergency.get_logs(source, lines))
            return

        if path == "/api/tokens/status":
            force = ((qs.get("force") or ["0"])[0] == "1")
            self._send_json(200, xiaoya_tokens.get_tokens_status(force=force))
            return

        if path == "/api/tokens/qr/poll":
            sid = (qs.get("session_id") or [""])[0]
            sync_ali = ((qs.get("sync_ali2115") or ["1"])[0] != "0")
            self._send_json(200, xiaoya_tokens.poll_qr_login(sid, sync_ali2115=sync_ali))
            return

        if path == "/api/ai/sessions":
            self._send_json(200, {"ok": True, "sessions": ai_agent.list_sessions()})
            return

        if path.startswith("/api/ai/sessions/"):
            sid = path[len("/api/ai/sessions/"):].strip("/")
            detail = ai_agent.get_session_detail(sid)
            if not detail:
                self._send_json(404, {"ok": False, "error": "会话不存在"})
            else:
                self._send_json(200, {"ok": True, **detail})
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/auth/login":
            pin = str(body.get("pin") or "")
            if config_store.verify_pin(pin):
                tok = config_store.create_session_cookie()
                self._send_json(
                    200,
                    {"ok": True},
                    extra_headers=[("Set-Cookie", f"{SESSION_COOKIE}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600")],
                )
            else:
                self._send_json(403, {"ok": False, "error": "PIN 码不正确"})
            return

        if path == "/api/auth/logout":
            self._send_json(
                200,
                {"ok": True},
                extra_headers=[("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0")],
            )
            return

        if not self._require_auth():
            return

        if path == "/api/settings":
            updated = config_store.update_settings(body)
            updated["skills"] = ai_agent.load_skills_catalog()
            updated["ok"] = True
            self._send_json(200, updated)
            return

        if path == "/api/ops/action":
            action_id = str(body.get("action_id") or "")
            confirm_text = str(body.get("confirm_text") or "")
            self._send_json(200, emergency.run_action(action_id, confirm_text=confirm_text))
            return

        if path == "/api/tokens/qr/start":
            provider = str(body.get("provider") or "")
            self._send_json(200, xiaoya_tokens.start_qr_login(provider))
            return

        if path == "/api/tokens/manual":
            provider = str(body.get("provider") or "")
            value = str(body.get("value") or "")
            sync_ali = bool(body.get("sync_ali2115", True))
            self._send_json(200, xiaoya_tokens.save_manual_token(provider, value, sync_ali2115=sync_ali))
            return

        if path == "/api/tokens/switch_opentoken_url":
            target = str(body.get("target") or "")
            self._send_json(200, xiaoya_tokens.switch_opentoken_url(target))
            return

        if path == "/api/ai/sessions":
            sess = ai_agent.create_session(str(body.get("title") or "新运维对话"))
            self._send_json(200, {"ok": True, "session": sess})
            return

        if path == "/api/ai/chat":
            sid = str(body.get("session_id") or "").strip()
            msg = str(body.get("message") or "")
            if not sid:
                sess = ai_agent.create_session(msg[:28] or "新运维对话")
                sid = sess["id"]
            res = ai_agent.chat_turn(sid, msg)
            res["session_id"] = sid
            self._send_json(200, res)
            return

        if path == "/api/ai/test":
            self._send_json(200, ai_agent.test_ai_connection(body.get("ai")))
            return

        if path.startswith("/api/ai/proposals/") and path.endswith("/approve"):
            pid = path[len("/api/ai/proposals/") : -len("/approve")].strip("/")
            self._send_json(200, ai_agent.approve_proposal(pid))
            return

        if path.startswith("/api/ai/proposals/") and path.endswith("/reject"):
            pid = path[len("/api/ai/proposals/") : -len("/reject")].strip("/")
            self._send_json(200, ai_agent.reject_proposal(pid))
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._require_auth():
            return
        if path.startswith("/api/ai/sessions/"):
            sid = path[len("/api/ai/sessions/"):].strip("/")
            ok = ai_agent.delete_session(sid)
            self._send_json(200, {"ok": ok})
            return
        self._send_json(404, {"ok": False, "error": "Not found"})


def main():
    server = OpsHubServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
