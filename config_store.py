import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Tuple

BASE_DIR = os.environ.get("OPS_HUB_BASE_DIR", os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("OPS_HUB_DATA_DIR", os.path.join(BASE_DIR, "data"))
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
SECRET_PATH = os.path.join(DATA_DIR, ".session_secret")
AUDIT_LOG_PATH = os.path.join(DATA_DIR, "audit.log")

PROVIDER_PRESETS: Dict[str, Dict[str, Any]] = {
    "deepseek": {
        "label": "DeepSeek (官方按量 · 推荐免代理)",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "use_proxy": False,
        "note": "直连极快，对话修故障通常几分钱一次",
    },
    "qwen": {
        "label": "通义千问 DashScope (国内直连)",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
        "use_proxy": False,
        "note": "阿里云百炼 OpenAI 兼容接口",
    },
    "siliconflow": {
        "label": "硅基流动 SiliconFlow (国内直连)",
        "base_url": "https://api.siliconflow.cn/v1",
        "model": "Qwen/Qwen2.5-Coder-32B-Instruct",
        "use_proxy": False,
        "note": "支持多种开源代码模型",
    },
    "gemini": {
        "label": "Google Gemini API (需走 OpenClash 代理)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "model": "gemini-2.5-flash",
        "use_proxy": True,
        "note": "OpenAI 兼容接口，默认经 127.0.0.1:7890",
    },
    "openrouter": {
        "label": "OpenRouter (需走 OpenClash 代理)",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "google/gemini-2.5-flash",
        "use_proxy": True,
        "note": "多模型聚合平台",
    },
    "custom": {
        "label": "自定义 OpenAI 兼容接口",
        "base_url": "",
        "model": "",
        "use_proxy": False,
        "note": "可填任意兼容 /chat/completions 的接口",
    },
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "access_pin_hash": "",
    "ai": {
        "provider": "deepseek",
        "base_url": "https://api.deepseek.com/v1",
        "api_key": "",
        "model": "deepseek-chat",
        "use_proxy": False,
        "proxy_url": "http://127.0.0.1:7890",
        "temperature": 0.2,
    },
}


def ensure_data_dir() -> None:
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass


def atomic_write_text(path: str, content: str, mode: int = 0o600) -> None:
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def mask_secret(s: str) -> str:
    s = (s or "").strip()
    if not s:
        return ""
    if len(s) < 10:
        return "****"
    return f"{s[:4]}****{s[-4:]}"


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config() -> Dict[str, Any]:
    ensure_data_dir()
    if not os.path.exists(CONFIG_PATH):
        save_config(DEFAULT_CONFIG)
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raw = {}
    except Exception:
        raw = {}
    return _deep_merge(DEFAULT_CONFIG, raw)


def save_config(cfg: Dict[str, Any]) -> None:
    ensure_data_dir()
    merged = _deep_merge(DEFAULT_CONFIG, cfg)
    atomic_write_text(CONFIG_PATH, json.dumps(merged, ensure_ascii=False, indent=2) + "\n", mode=0o600)


def get_public_settings() -> Dict[str, Any]:
    cfg = load_config()
    ai = dict(cfg.get("ai") or {})
    raw_key = str(ai.pop("api_key", "") or "")
    return {
        "pin_enabled": bool(cfg.get("access_pin_hash")),
        "presets": PROVIDER_PRESETS,
        "ai": {
            **ai,
            "has_api_key": bool(raw_key.strip()),
            "api_key_masked": mask_secret(raw_key),
        },
    }


def update_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    cfg = load_config()
    ai_in = payload.get("ai")
    if isinstance(ai_in, dict):
        ai = dict(cfg.get("ai") or {})
        for field in ("provider", "base_url", "model", "proxy_url"):
            if field in ai_in and ai_in[field] is not None:
                ai[field] = str(ai_in[field]).strip()
        if "use_proxy" in ai_in:
            ai["use_proxy"] = bool(ai_in["use_proxy"])
        if "temperature" in ai_in:
            try:
                t = float(ai_in["temperature"])
                ai["temperature"] = max(0.0, min(1.5, t))
            except (TypeError, ValueError):
                pass
        if ai_in.get("clear_api_key"):
            ai["api_key"] = ""
        elif "api_key" in ai_in:
            new_key = str(ai_in["api_key"] or "").strip()
            # Ignore masked placeholder if client echoes it back
            if new_key and "****" not in new_key:
                ai["api_key"] = new_key
        cfg["ai"] = ai

    if payload.get("clear_pin"):
        cfg["access_pin_hash"] = ""
    elif "new_pin" in payload and str(payload["new_pin"] or "").strip():
        pin = str(payload["new_pin"]).strip()
        cfg["access_pin_hash"] = hash_pin(pin)

    save_config(cfg)
    audit_log("settings", "update", f"provider={cfg['ai'].get('provider')} has_key={bool(cfg['ai'].get('api_key'))} pin={bool(cfg.get('access_pin_hash'))}")
    return get_public_settings()


def hash_pin(pin: str) -> str:
    salt = secrets.token_hex(12)
    digest = hashlib.sha256(f"{salt}:{pin}".encode("utf-8")).hexdigest()
    return f"{salt}${digest}"


def verify_pin(pin: str) -> bool:
    cfg = load_config()
    stored = str(cfg.get("access_pin_hash") or "")
    if not stored:
        return True
    if "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    actual = hashlib.sha256(f"{salt}:{pin}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(actual, expected)


def _get_session_secret() -> bytes:
    ensure_data_dir()
    if os.path.exists(SECRET_PATH):
        try:
            with open(SECRET_PATH, "r", encoding="utf-8") as f:
                s = f.read().strip()
            if len(s) >= 32:
                return s.encode("utf-8")
        except Exception:
            pass
    s = secrets.token_hex(32)
    atomic_write_text(SECRET_PATH, s + "\n", mode=0o600)
    return s.encode("utf-8")


def create_session_cookie(ttl_seconds: int = 86400 * 14) -> str:
    exp = int(time.time()) + ttl_seconds
    nonce = secrets.token_hex(8)
    body = f"{exp}.{nonce}"
    sig = hmac.new(_get_session_secret(), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_session_cookie(cookie_val: str) -> bool:
    cfg = load_config()
    if not cfg.get("access_pin_hash"):
        return True
    if not cookie_val or cookie_val.count(".") != 2:
        return False
    exp_s, nonce, sig = cookie_val.split(".", 2)
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    body = f"{exp_s}.{nonce}"
    expected = hmac.new(_get_session_secret(), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def is_pin_required() -> bool:
    return bool(load_config().get("access_pin_hash"))


def audit_log(category: str, action: str, detail: str = "") -> None:
    ensure_data_dir()
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [{category}] {action} | {detail}\n"
    try:
        # Keep log bounded (~1 MB)
        if os.path.exists(AUDIT_LOG_PATH) and os.path.getsize(AUDIT_LOG_PATH) > 1_000_000:
            with open(AUDIT_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
                tail = f.readlines()[-500:]
            atomic_write_text(AUDIT_LOG_PATH, "".join(tail), mode=0o600)
        with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
