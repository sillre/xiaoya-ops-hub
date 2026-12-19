import base64
import datetime
import hashlib
import http.cookiejar
import io
import json
import os
import random
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

import qrcode
import qrcode.image.svg

from config_store import audit_log

XIAOYA_DIR = os.environ.get("XIAOYA_DIR", "/etc/xiaoya")
BACKUP_DIR = os.path.join(XIAOYA_DIR, "backup")

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

ILAY_URL = os.environ.get("XIAOYA_OPENTOKEN_FALLBACK_URL", "https://i-tools.ilay.top/api/oauth/alipan/token")
LOCAL_CONNECTOR_URL = os.environ.get("XIAOYA_LOCAL_CONNECTOR_URL", "http://172.17.0.1:34278/oauth/alipan/token")
LOCAL_HOST_CONNECTOR_URL = os.environ.get("XIAOYA_HOST_CONNECTOR_URL", "http://127.0.0.1:34278/oauth/alipan/token")

_QR_SESSIONS: Dict[str, Dict[str, Any]] = {}
_STATUS_CACHE: Dict[str, Any] = {"ts": 0.0, "data": None}
_CACHE_TTL = 300.0  # 5 minutes


def make_qr_svg_data_uri(content: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(content)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def _format_bytes(n: int) -> str:
    if not n or n <= 0:
        return "-"
    gb = n / (1024 ** 3)
    if gb >= 1024:
        return f"{gb / 1024:.2f} TB"
    return f"{gb:.1f} GB"


def _prune_sessions() -> None:
    now = time.time()
    dead = [k for k, v in _QR_SESSIONS.items() if now - v.get("created_at", 0) > 600]
    for k in dead:
        _QR_SESSIONS.pop(k, None)


def _read_text(filename: str) -> str:
    p = os.path.join(XIAOYA_DIR, filename)
    if not os.path.isfile(p):
        return ""
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def _file_mtime_str(filename: str) -> Tuple[str, float]:
    p = os.path.join(XIAOYA_DIR, filename)
    if not os.path.isfile(p):
        return "", 0.0
    mt = os.path.getmtime(p)
    return datetime.datetime.fromtimestamp(mt).strftime("%Y-%m-%d %H:%M"), mt


def _backup_and_write(filename: str, content: str) -> str:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    target = os.path.join(XIAOYA_DIR, filename)
    bak_path = ""
    if os.path.exists(target):
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        bak_path = os.path.join(BACKUP_DIR, f"{filename}.bak-{stamp}")
        shutil.copy2(target, bak_path)

    tmp_path = f"{target}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
        try:
            os.chmod(target, 0o644)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    # Invalidate status cache after write
    _STATUS_CACHE["ts"] = 0.0
    return bak_path


def _sync_ali2115_cookie(cookie_str: str) -> str:
    """Backup ali2115.txt and update ONLY line 1 (cookie=...) while preserving dir_id / purge lines."""
    raw = _read_text("ali2115.txt")
    lines = raw.splitlines()
    new_first = f'cookie="{cookie_str}"'
    if lines:
        if lines[0].strip().startswith("cookie="):
            lines[0] = new_first
        else:
            lines.insert(0, new_first)
    else:
        lines = [new_first]
    return _backup_and_write("ali2115.txt", "\n".join(lines) + "\n")


def _http_req(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: float = 10.0,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> Tuple[int, str]:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        if opener is not None:
            resp = opener.open(req, timeout=timeout)
        else:
            resp = urllib.request.urlopen(req, timeout=timeout)
        with resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return e.code, body
    except Exception as e:
        return 0, str(e)


class ExtScreenTvClient:
    """Pure stdlib + OpenSSL client matching xiaoya-aliyuntvtoken_connector."""

    def __init__(self) -> None:
        code, body = _http_req("http://api.extscreen.com/timestamp", timeout=8.0)
        if code != 200:
            raise RuntimeError(f"无法获取 extscreen 时间戳 (HTTP {code}): {body[:120]}")
        self.timestamp = str(json.loads(body)["data"]["timestamp"])
        self.unique_id = uuid.uuid4().hex
        self.wifimac = str(random.randint(10**11, 10**12 - 1))
        self.base_headers = {
            "token": "6733b42e28cdba32",
            "User-Agent": (
                "Mozilla/5.0 (Linux; U; Android 9; zh-cn; SM-S908E Build/TP1A.220624.014) "
                "AppleWebKit/533.1 (KHTML, like Gecko) Mobile Safari/533.1"
            ),
            "Host": "api.extscreen.com",
        }

    def get_params(self) -> Dict[str, str]:
        return {
            "akv": "2.8.1496",
            "apv": "1.3.8",
            "b": "samsung",
            "d": self.unique_id,
            "m": "SM-S908E",
            "mac": "",
            "n": "SM-S908E",
            "t": self.timestamp,
            "wifiMac": self.wifimac,
        }

    def get_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {**self.get_params(), **self.base_headers}
        if extra:
            h.update(extra)
        return h

    def _h(self, char_array: List[str], modifier: str) -> str:
        unique_chars = list(dict.fromkeys(char_array))
        numeric_modifier = int(modifier[7:])
        out = []
        for c in unique_chars:
            v = abs(ord(c) - (numeric_modifier % 127) - 1)
            out.append(chr(v + 33 if v < 33 else v))
        return "".join(out)

    def generate_key(self) -> str:
        params = self.get_params()
        sorted_keys = sorted(params.keys())
        concatenated = "".join(params[k] for k in sorted_keys if k != "t")
        hashed_input = self._h(list(concatenated), self.timestamp)
        return hashlib.md5(hashed_input.encode("utf-8")).hexdigest()

    def decrypt(self, ciphertext_b64: str, iv_hex: str) -> str:
        key_hex = self.generate_key().encode("utf-8").hex()
        raw_ct = base64.b64decode(ciphertext_b64)
        proc = subprocess.run(
            ["openssl", "enc", "-aes-256-cbc", "-d", "-K", key_hex, "-iv", iv_hex],
            input=raw_ct,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="ignore")
            raise RuntimeError(f"OpenSSL 解密失败: {err.strip()}")
        return proc.stdout.decode("utf-8")

    def request_qr(self) -> Dict[str, Any]:
        body = b"scopes=user:base,file:all:read,file:all:write&width=300&height=300"
        code, resp = _http_req(
            "http://api.extscreen.com/aliyundrive/qrcode",
            method="POST",
            headers=self.get_headers({"Content-Type": "application/x-www-form-urlencoded"}),
            data=body,
            timeout=10.0,
        )
        if code != 200:
            raise RuntimeError(f"获取 TV 二维码失败 (HTTP {code}): {resp[:120]}")
        j = json.loads(resp)
        d = j.get("data") or {}
        if not d.get("sid") or not d.get("qrCodeUrl"):
            raise RuntimeError(f"TV 二维码返回异常: {resp[:120]}")
        return d

    def exchange_token(self, payload: Dict[str, str]) -> Dict[str, Any]:
        body = urllib.parse.urlencode(payload).encode("utf-8")
        code, resp = _http_req(
            "http://api.extscreen.com/aliyundrive/v3/token",
            method="POST",
            headers=self.get_headers({"Content-Type": "application/x-www-form-urlencoded"}),
            data=body,
            timeout=10.0,
        )
        if code != 200:
            raise RuntimeError(f"换取 OpenToken 失败 (HTTP {code}): {resp[:120]}")
        j = json.loads(resp)
        d = j.get("data") or {}
        dec = self.decrypt(d["ciphertext"], d["iv"])
        return json.loads(dec)


# ==================== Live Token Checks ====================

def _decode_jwt_payload(token: str) -> Dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3 or len(parts[1]) < 8:
        return {}
    try:
        pad = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(pad).decode("utf-8", errors="ignore"))
    except Exception:
        return {}


def _check_aliyun() -> Dict[str, Any]:
    mt_str, mt_ts = _file_mtime_str("mytoken.txt")
    token = _read_text("mytoken.txt").strip()
    est_exp = ""
    est_days = None
    if mt_ts > 0:
        exp_ts = mt_ts + 90 * 86400
        est_exp = datetime.datetime.fromtimestamp(exp_ts).strftime("%Y-%m-%d")
        est_days = round((exp_ts - time.time()) / 86400, 1)

    if not token:
        return {
            "id": "aliyun",
            "name": "阿里云盘主 Token",
            "file": "mytoken.txt",
            "required": True,
            "status": "missing",
            "status_text": "未配置",
            "updated_at": mt_str,
            "expiry_text": "未配置",
            "detail": "请扫码接入阿里云盘主 RefreshToken",
        }

    code, resp = _http_req(
        "https://auth.aliyundrive.com/v2/account/token",
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": BROWSER_UA},
        data=json.dumps({"grant_type": "refresh_token", "refresh_token": token}).encode("utf-8"),
        timeout=10.0,
    )
    j = json.loads(resp) if resp.strip().startswith("{") else {}
    at = j.get("access_token")
    if code == 200 and at:
        nick = j.get("nick_name") or j.get("user_name") or "阿里云盘用户"
        new_rt = (j.get("refresh_token") or "").strip()
        rotated = False
        if len(new_rt) >= 20 and new_rt != token:
            _backup_and_write("mytoken.txt", new_rt + "\n")
            mt_str, mt_ts = _file_mtime_str("mytoken.txt")
            exp_ts = mt_ts + 90 * 86400
            est_exp = datetime.datetime.fromtimestamp(exp_ts).strftime("%Y-%m-%d")
            est_days = round((exp_ts - time.time()) / 86400, 1)
            rotated = True

        space = ""
        vip = ""
        try:
            c2, r2 = _http_req(
                "https://api.aliyundrive.com/v2/databox/get_personal_info",
                method="POST",
                headers={"Authorization": f"Bearer {at}", "Content-Type": "application/json", "User-Agent": BROWSER_UA},
                data=b"{}",
                timeout=8.0,
            )
            if c2 == 200:
                j2 = json.loads(r2)
                pi = j2.get("personal_space_info") or {}
                used = int(pi.get("used_size") or 0)
                total = int(pi.get("total_size") or 0)
                if total:
                    space = f"{_format_bytes(used)} / {_format_bytes(total)}"
                vip = str((j2.get("personal_rights_info") or {}).get("name") or "")
        except Exception:
            pass

        return {
            "id": "aliyun",
            "name": "阿里云盘主 Token",
            "file": "mytoken.txt",
            "required": True,
            "status": "valid",
            "status_text": "有效",
            "account": nick,
            "vip": vip,
            "space": space,
            "updated_at": mt_str,
            "expiry_date": est_exp,
            "remain_days": est_days,
            "expiry_text": f"按更新日估算约 90 天（预计至 {est_exp}，实测有效）" if est_exp else "实测有效",
            "detail": ("已自动滚动续期并备份" if rotated else "实测换取 access_token 正常"),
        }

    return {
        "id": "aliyun",
        "name": "阿里云盘主 Token",
        "file": "mytoken.txt",
        "required": True,
        "status": "expired",
        "status_text": "已失效",
        "updated_at": mt_str,
        "expiry_text": "已失效，请重新扫码",
        "detail": j.get("message") or f"刷新失败 (HTTP {code})",
    }


def _check_opentoken() -> Dict[str, Any]:
    mt_str, _ = _file_mtime_str("myopentoken.txt")
    mot = _read_text("myopentoken.txt").strip()
    configured_url = _read_text("open_tv_token_url.txt").strip()
    opentoken_url = _read_text("opentoken_url.txt").strip()

    if not mot:
        return {
            "id": "opentoken",
            "name": "阿里云 OpenToken (TV JWT)",
            "file": "myopentoken.txt",
            "required": True,
            "status": "missing",
            "status_text": "未配置",
            "updated_at": mt_str,
            "expiry_text": "未配置",
            "detail": "请用阿里云盘 App 扫码获取 TV OpenToken",
            "configured_url": configured_url,
            "opentoken_url": opentoken_url,
        }

    payload = _decode_jwt_payload(mot)
    iat = int(payload.get("iat") or 0)
    exp = int(payload.get("exp") or 0)
    iat_str = datetime.datetime.fromtimestamp(iat).strftime("%Y-%m-%d") if iat else "-"
    exp_str = datetime.datetime.fromtimestamp(exp).strftime("%Y-%m-%d %H:%M") if exp else "-"
    remain_days = round((exp - time.time()) / 86400, 1) if exp else None

    # Test local 34278 connector AND configured remote URL
    endpoints: Dict[str, Any] = {}
    for label, url in [("local_34278", LOCAL_HOST_CONNECTOR_URL), ("configured_url", configured_url)]:
        if not url:
            continue
        code, resp = _http_req(
            url,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": BROWSER_UA},
            data=json.dumps({"grant_type": "refresh_token", "refresh_token": mot}).encode("utf-8"),
            timeout=8.0,
        )
        j = json.loads(resp) if resp.strip().startswith("{") else {}
        ok = code == 200 and bool(j.get("access_token"))
        endpoints[label] = {
            "url": url,
            "ok": ok,
            "http_code": code,
            "note": "刷新正常" if ok else (j.get("message") or j.get("error") or f"HTTP {code}"),
        }

    local_ok = (endpoints.get("local_34278") or {}).get("ok", False)
    remote_ok = (endpoints.get("configured_url") or {}).get("ok", False)
    jwt_not_expired = (remain_days is None) or (remain_days > 0)

    if jwt_not_expired and (local_ok or remote_ok):
        status = "valid" if (local_ok and remote_ok) else "warn"
        status_text = "有效" if status == "valid" else "Token有效(远端限流)"
    elif not jwt_not_expired:
        status = "expired"
        status_text = "已到期"
    else:
        status = "expired"
        status_text = "已失效"

    return {
        "id": "opentoken",
        "name": "阿里云 OpenToken (TV JWT)",
        "file": "myopentoken.txt",
        "required": True,
        "status": status,
        "status_text": status_text,
        "issued_at": iat_str,
        "expiry_date": exp_str,
        "remain_days": remain_days,
        "updated_at": mt_str,
        "expiry_text": f"精确到期 {exp_str}（剩余 {remain_days} 天）" if exp else "JWT 未含 exp 字段",
        "configured_url": configured_url,
        "opentoken_url": opentoken_url,
        "using_local_connector": "34278" in configured_url,
        "endpoints": endpoints,
        "detail": (
            "本地 34278 刷新正常" + ("" if remote_ok else f"；注意 {configured_url} 返回异常")
            if local_ok
            else "本地与配置刷新地址均未能换取 access_token，请重扫"
        ),
    }


def _check_115_cookie(cookie_raw: str) -> Dict[str, Any]:
    hdrs = {"Cookie": cookie_raw, "User-Agent": BROWSER_UA, "Referer": "https://115.com/"}
    code, resp = _http_req("https://my.115.com/?ct=ajax&ac=nav", headers=hdrs, timeout=10.0)
    j = json.loads(resp) if resp.strip().startswith("{") else {}
    d = j.get("data") or {}
    if code == 200 and j.get("state") and d:
        uid = str(d.get("user_id") or "")
        name = str(d.get("user_name") or uid or "115用户")
        vip = "VIP 会员" if d.get("vip") else "非 VIP"
        space = ""
        c2, r2 = _http_req("https://webapi.115.com/files/index_info", headers=hdrs, timeout=8.0)
        if c2 == 200 and r2.strip().startswith("{"):
            j2 = json.loads(r2)
            si = (j2.get("data") or {}).get("space_info") or {}
            used = (si.get("all_use") or {}).get("size_format", "")
            tot = (si.get("all_total") or {}).get("size_format", "")
            if used and tot:
                space = f"{used} / {tot}"
        return {"ok": True, "account": f"{name} (UID:{uid})", "vip": vip, "space": space}
    return {"ok": False, "error": f"Cookie 已失效或网络异常 (HTTP {code})"}


def _check_115_combined() -> Dict[str, Any]:
    mt_115, _ = _file_mtime_str("115_cookie.txt")
    mt_ali, _ = _file_mtime_str("ali2115.txt")

    c_115 = _read_text("115_cookie.txt").strip()
    c_ali_raw = _read_text("ali2115.txt")
    c_ali = ""
    for ln in c_ali_raw.splitlines():
        s = ln.strip()
        if s.startswith("cookie="):
            c_ali = s.split("=", 1)[1].strip().strip('"').strip("'")
            break

    if not c_115 and not c_ali:
        return {
            "id": "115",
            "name": "115 网盘 Cookie (含 ali2115)",
            "file": "115_cookie.txt + ali2115.txt",
            "required": True,
            "status": "missing",
            "status_text": "未配置",
            "updated_at": mt_115 or mt_ali,
            "expiry_text": "未配置",
            "detail": "请用 115 App 扫码，自动同步写入 115_cookie.txt 与 ali2115.txt",
        }

    res_115 = _check_115_cookie(c_115) if c_115 else {"ok": False, "error": "115_cookie.txt 为空"}
    if c_ali and c_ali == c_115:
        res_ali = dict(res_115)
    elif c_ali:
        res_ali = _check_115_cookie(c_ali)
    else:
        res_ali = {"ok": False, "error": "ali2115.txt 未配置 cookie"}

    both_ok = res_115.get("ok") and res_ali.get("ok")
    any_ok = res_115.get("ok") or res_ali.get("ok")
    main_res = res_115 if res_115.get("ok") else res_ali

    if both_ok:
        status, status_text = "valid", "双文件均有效"
    elif any_ok:
        status, status_text = "warn", "部分失效"
    else:
        status, status_text = "expired", "已失效"

    return {
        "id": "115",
        "name": "115 网盘 Cookie (含 ali2115)",
        "file": "115_cookie.txt + ali2115.txt",
        "required": True,
        "status": status,
        "status_text": status_text,
        "account": main_res.get("account", ""),
        "vip": main_res.get("vip", ""),
        "space": main_res.get("space", ""),
        "updated_at": mt_115 or mt_ali,
        "sub_checks": {
            "115_cookie.txt": {"ok": bool(res_115.get("ok")), "mtime": mt_115, "note": res_115.get("vip") or res_115.get("error")},
            "ali2115.txt": {"ok": bool(res_ali.get("ok")), "mtime": mt_ali, "note": res_ali.get("vip") or res_ali.get("error")},
        },
        "expiry_text": "Cookie 无固定到期日（通常数月有效，被踢或失效时重扫即可）",
        "detail": f"115_cookie: {'有效' if res_115.get('ok') else '失效'} / ali2115: {'有效' if res_ali.get('ok') else '失效'}",
    }


def _check_quark() -> Dict[str, Any]:
    mt, _ = _file_mtime_str("quark_cookie.txt")
    cookie = _read_text("quark_cookie.txt").strip()
    if not cookie:
        return {
            "id": "quark",
            "name": "夸克网盘 Cookie (可选)",
            "file": "quark_cookie.txt",
            "required": False,
            "status": "missing",
            "status_text": "未配置",
            "updated_at": mt,
            "expiry_text": "按需扫码配置",
            "detail": "当前小雅未启用夸克 Cookie（可选）",
        }
    hdrs = {"Cookie": cookie, "User-Agent": BROWSER_UA, "Referer": "https://pan.quark.cn/"}
    c1, r1 = _http_req("https://pan.quark.cn/account/info", headers=hdrs, timeout=8.0)
    j1 = json.loads(r1) if r1.strip().startswith("{") else {}
    nick = ((j1.get("data") or {}).get("nickname") or "")
    c2, r2 = _http_req("https://drive-pc.quark.cn/1/clouddrive/member?pr=ucpro&fr=pc&uc_param_str=", headers=hdrs, timeout=8.0)
    j2 = json.loads(r2) if r2.strip().startswith("{") else {}
    d2 = j2.get("data") or {}
    if c2 == 200 and d2:
        vip = d2.get("member_type") or "正常"
        space = f"{_format_bytes(int(d2.get('use_capacity') or 0))} / {_format_bytes(int(d2.get('total_capacity') or 0))}"
        return {
            "id": "quark",
            "name": "夸克网盘 Cookie (可选)",
            "file": "quark_cookie.txt",
            "required": False,
            "status": "valid",
            "status_text": "有效",
            "account": nick or "夸克用户",
            "vip": str(vip),
            "space": space,
            "updated_at": mt,
            "expiry_text": "Cookie 无固定到期日（失效时重扫）",
            "detail": "实测有效",
        }
    return {
        "id": "quark",
        "name": "夸克网盘 Cookie (可选)",
        "file": "quark_cookie.txt",
        "required": False,
        "status": "expired",
        "status_text": "已失效",
        "updated_at": mt,
        "expiry_text": "已失效，请重新扫码",
        "detail": f"校验失败 (HTTP {c2})",
    }


def _check_uc() -> Dict[str, Any]:
    mt, _ = _file_mtime_str("uc_cookie.txt")
    cookie = _read_text("uc_cookie.txt").strip()
    if not cookie:
        return {
            "id": "uc",
            "name": "UC 网盘 Cookie (可选)",
            "file": "uc_cookie.txt",
            "required": False,
            "status": "missing",
            "status_text": "未配置",
            "updated_at": mt,
            "expiry_text": "按需扫码配置",
            "detail": "当前小雅未启用 UC Cookie（可选）",
        }
    hdrs = {"Cookie": cookie, "User-Agent": BROWSER_UA, "Referer": "https://drive.uc.cn/"}
    c, r = _http_req("https://pc-api.uc.cn/1/clouddrive/member?pr=UCBrowser&fr=pc", headers=hdrs, timeout=8.0)
    j = json.loads(r) if r.strip().startswith("{") else {}
    d = j.get("data") or {}
    if c == 200 and d:
        vip = d.get("member_type") or "正常"
        space = f"{_format_bytes(int(d.get('use_capacity') or 0))} / {_format_bytes(int(d.get('total_capacity') or 0))}"
        return {
            "id": "uc",
            "name": "UC 网盘 Cookie (可选)",
            "file": "uc_cookie.txt",
            "required": False,
            "status": "valid",
            "status_text": "有效",
            "account": "UC网盘用户",
            "vip": str(vip),
            "space": space,
            "updated_at": mt,
            "expiry_text": "Cookie 无固定到期日（失效时重扫）",
            "detail": "实测有效",
        }
    return {
        "id": "uc",
        "name": "UC 网盘 Cookie (可选)",
        "file": "uc_cookie.txt",
        "required": False,
        "status": "expired",
        "status_text": "已失效",
        "updated_at": mt,
        "expiry_text": "已失效，请重新扫码",
        "detail": f"校验失败 (HTTP {c})",
    }


def _xiaoya_aux_info() -> Dict[str, Any]:
    folder_id = _read_text("temp_transfer_folder_id.txt").strip()
    folder_type = _read_text("folder_type.txt").strip()
    open_tv_url = _read_text("open_tv_token_url.txt").strip()
    opentoken_url = _read_text("opentoken_url.txt").strip()
    container_status = ""
    try:
        p = subprocess.run(
            ["docker", "ps", "--filter", "name=^xiaoya$", "--format", "{{.Status}}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=4
        )
        container_status = (p.stdout or "").strip()
    except Exception:
        pass
    return {
        "temp_transfer_folder_configured": bool(folder_id),
        "temp_transfer_folder_len": len(folder_id),
        "folder_type": folder_type or "-",
        "open_tv_token_url": open_tv_url,
        "opentoken_url": opentoken_url,
        "xiaoya_container_status": container_status or "未知",
    }


def get_tokens_status(force: bool = False) -> Dict[str, Any]:
    now = time.time()
    if not force and _STATUS_CACHE["data"] is not None and (now - _STATUS_CACHE["ts"]) < _CACHE_TTL:
        cached = dict(_STATUS_CACHE["data"])
        cached["from_cache"] = True
        return cached

    items = [
        _check_aliyun(),
        _check_opentoken(),
        _check_115_combined(),
        _check_quark(),
        _check_uc(),
    ]
    res = {
        "ok": True,
        "checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "from_cache": False,
        "tokens": items,
        "aux": _xiaoya_aux_info(),
    }
    _STATUS_CACHE["ts"] = now
    _STATUS_CACHE["data"] = res
    return res


# ==================== QR Login Flow ====================

def start_qr_login(provider: str) -> Dict[str, Any]:
    _prune_sessions()
    if provider not in ("aliyun", "opentoken", "115", "quark", "uc"):
        return {"ok": False, "error": f"不支持的平台: {provider}"}

    sid = uuid.uuid4().hex[:16]
    try:
        if provider == "aliyun":
            url = (
                "https://passport.aliyundrive.com/newlogin/qrcode/generate.do"
                "?appName=aliyun_drive&fromSite=52&appEntrance=web&isMobile=false&lang=zh_CN&returnUrl=&bizParams="
            )
            code, resp = _http_req(url, headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            j = json.loads(resp) if code == 200 else {}
            d = (j.get("content") or {}).get("data") or {}
            qr_url, ck, t_val = d.get("codeContent"), d.get("ck"), d.get("t")
            if not qr_url or not ck:
                return {"ok": False, "error": f"阿里云盘获取二维码失败 (HTTP {code})"}
            _QR_SESSIONS[sid] = {"provider": "aliyun", "ck": ck, "t": t_val, "created_at": time.time()}
            return {
                "ok": True,
                "session_id": sid,
                "provider": provider,
                "qr_svg": make_qr_svg_data_uri(qr_url),
                "tip": "请打开手机【阿里云盘 App】扫一扫，确认登录（更新 mytoken.txt）",
            }

        if provider == "opentoken":
            client = ExtScreenTvClient()
            d = client.request_qr()
            _QR_SESSIONS[sid] = {
                "provider": "opentoken",
                "tv_sid": d["sid"],
                "client": client,
                "created_at": time.time(),
            }
            return {
                "ok": True,
                "session_id": sid,
                "provider": provider,
                "qr_svg": make_qr_svg_data_uri(d["qrCodeUrl"]),
                "tip": "请打开手机【阿里云盘 App】扫一扫并确认授权（更新 myopentoken.txt）",
            }

        if provider == "115":
            code, resp = _http_req("https://qrcodeapi.115.com/api/1.0/web/1.0/token/", headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            j = json.loads(resp) if code == 200 else {}
            d = j.get("data") or {}
            uid, t_val, sign, qr_url = d.get("uid"), d.get("time"), d.get("sign"), d.get("qrcode")
            if not uid or not qr_url:
                return {"ok": False, "error": f"115 获取二维码失败 (HTTP {code})"}
            _QR_SESSIONS[sid] = {
                "provider": "115",
                "uid": uid,
                "time": t_val,
                "sign": sign,
                "created_at": time.time(),
            }
            return {
                "ok": True,
                "session_id": sid,
                "provider": provider,
                "qr_svg": make_qr_svg_data_uri(qr_url),
                "tip": "请打开手机【115 生活 / 115 网盘 App】扫码并点击确认（自动写入 115_cookie + ali2115）",
            }

        if provider == "quark":
            req_id = str(uuid.uuid4())
            url = f"https://uop.quark.cn/cas/ajax/getTokenForQrcodeLogin?client_id=532&v=1.2&request_id={req_id}"
            code, resp = _http_req(url, headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            j = json.loads(resp) if code == 200 else {}
            token = ((j.get("data") or {}).get("members") or {}).get("token")
            if not token:
                return {"ok": False, "error": f"夸克获取二维码失败: {j.get('message') or code}"}
            qr_url = (
                f"https://su.quark.cn/4_eMHBJ?token={token}&client_id=532&ssb=weblogin"
                "&uc_param_str=&uc_biz_str=S%3Acustom%7COPT%3ASAREA%400%7COPT%3AIMMERSIVE%401%7COPT%3ABACK_BTN_STYLE%400"
            )
            _QR_SESSIONS[sid] = {"provider": "quark", "token": token, "created_at": time.time()}
            return {
                "ok": True,
                "session_id": sid,
                "provider": provider,
                "qr_svg": make_qr_svg_data_uri(qr_url),
                "tip": "请打开手机【夸克 App】扫码确认登录（写入 quark_cookie.txt）",
            }

        if provider == "uc":
            req_id = str(uuid.uuid4())
            url = f"https://api.open.uc.cn/cas/ajax/getTokenForQrcodeLogin?client_id=381&v=1.2&request_id={req_id}"
            code, resp = _http_req(url, headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            j = json.loads(resp) if code == 200 else {}
            token = ((j.get("data") or {}).get("members") or {}).get("token")
            if not token:
                return {"ok": False, "error": f"UC 获取二维码失败: {j.get('message') or code}"}
            qr_url = (
                "https://su.uc.cn/1_n0ZCv?uc_param_str=dsdnfrpfbivesscpgimibtbmnijblauputogpintnwktprchmt"
                f"&token={token}&client_id=381&uc_biz_str=S%3Acustom%7CC%3Atitlebar_fix"
            )
            _QR_SESSIONS[sid] = {"provider": "uc", "token": token, "created_at": time.time()}
            return {
                "ok": True,
                "session_id": sid,
                "provider": provider,
                "qr_svg": make_qr_svg_data_uri(qr_url),
                "tip": "请打开手机【UC 网盘 / UC 浏览器 App】扫码确认（写入 uc_cookie.txt）",
            }
    except Exception as e:
        return {"ok": False, "error": str(e)}

    return {"ok": False, "error": "unknown"}


def poll_qr_login(session_id: str, sync_ali2115: bool = True) -> Dict[str, Any]:
    _prune_sessions()
    sess = _QR_SESSIONS.get(session_id)
    if not sess:
        return {"status": "expired", "message": "二维码会话已超时，请重新生成"}

    provider = sess["provider"]
    try:
        if provider == "aliyun":
            body = urllib.parse.urlencode({
                "t": sess["t"],
                "ck": sess["ck"],
                "appName": "aliyun_drive",
                "appEntrance": "web",
                "isMobile": "false",
                "lang": "zh_CN",
            }).encode("utf-8")
            code, resp = _http_req(
                "https://passport.aliyundrive.com/newlogin/qrcode/query.do?appName=aliyun_drive&fromSite=52",
                method="POST",
                headers={"User-Agent": BROWSER_UA, "Content-Type": "application/x-www-form-urlencoded"},
                data=body,
                timeout=10.0,
            )
            d = ((json.loads(resp) if code == 200 else {}).get("content") or {}).get("data") or {}
            st = d.get("qrCodeStatus")
            if st == "NEW":
                return {"status": "waiting", "message": "等待手机阿里云盘 App 扫码..."}
            if st == "SCANED":
                return {"status": "scanned", "message": "已扫码，请在手机上点击【确认登录】"}
            if st == "CONFIRMED":
                _QR_SESSIONS.pop(session_id, None)
                biz_raw = d.get("bizExt") or ""
                biz_json = json.loads(base64.b64decode(biz_raw).decode("gbk", errors="ignore"))
                pds = biz_json.get("pds_login_result") or {}
                rt = (pds.get("refreshToken") or "").strip()
                nick = pds.get("nickName") or pds.get("userName") or "阿里云盘"
                if not rt:
                    return {"status": "error", "message": "未拿到 refreshToken"}
                bak = _backup_and_write("mytoken.txt", rt + "\n")
                audit_log("token_qr", "aliyun_saved", f"backup={os.path.basename(bak)}")
                return {
                    "status": "success",
                    "message": f"阿里云盘主 Token 已自动写入 mytoken.txt（账号：{nick}）！提示：可点击顶部「重启小雅生效」",
                    "backup": bak,
                }
            _QR_SESSIONS.pop(session_id, None)
            return {"status": "expired", "message": "二维码已过期或被取消"}

        if provider == "opentoken":
            tv_sid = sess["tv_sid"]
            code, resp = _http_req(
                f"https://openapi.alipan.com/oauth/qrcode/{tv_sid}/status",
                headers={"User-Agent": BROWSER_UA},
                timeout=10.0,
            )
            j = json.loads(resp) if code == 200 else {}
            st = j.get("status")
            if st == "WaitLogin":
                return {"status": "waiting", "message": "等待手机阿里云盘 App 扫码..."}
            if st == "ScanSuccess":
                return {"status": "scanned", "message": "已扫码，请在手机上点击【确认授权】"}
            if st == "LoginSuccess":
                _QR_SESSIONS.pop(session_id, None)
                auth_code = j.get("authCode") or ""
                if not auth_code:
                    return {"status": "error", "message": "未拿到 authCode"}
                client: ExtScreenTvClient = sess["client"]
                tok = client.exchange_token({"code": auth_code})
                rt = (tok.get("refresh_token") or "").strip()
                if not rt or "." not in rt:
                    return {"status": "error", "message": "解密后未拿到有效 OpenToken"}
                bak = _backup_and_write("myopentoken.txt", rt + "\n")
                pl = _decode_jwt_payload(rt)
                exp_str = datetime.datetime.fromtimestamp(int(pl["exp"])).strftime("%Y-%m-%d") if pl.get("exp") else ""
                audit_log("token_qr", "opentoken_saved", f"exp={exp_str} backup={os.path.basename(bak)}")
                return {
                    "status": "success",
                    "message": f"OpenToken 已自动解密写入 myopentoken.txt（有效期至 {exp_str or '未知'}）！",
                    "backup": bak,
                }
            _QR_SESSIONS.pop(session_id, None)
            return {"status": "expired", "message": "二维码已过期或被取消"}

        if provider == "115":
            qs = urllib.parse.urlencode({
                "uid": sess["uid"],
                "time": sess["time"],
                "sign": sess["sign"],
                "_": int(time.time() * 1000),
            })
            code, resp = _http_req(f"https://qrcodeapi.115.com/get/status/?{qs}", headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            d = ((json.loads(resp) if code == 200 else {}).get("data") or {})
            st = d.get("status")
            if st == 0:
                return {"status": "waiting", "message": "等待手机 115 App 扫码..."}
            if st == 1:
                return {"status": "scanned", "message": "已扫码，请在手机上点击【确认登录】"}
            if st == 2:
                _QR_SESSIONS.pop(session_id, None)
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                body = urllib.parse.urlencode({"account": sess["uid"], "app": "web"}).encode("utf-8")
                c2, r2 = _http_req(
                    "https://passportapi.115.com/app/1.0/web/1.0/login/qrcode",
                    method="POST",
                    headers={"User-Agent": BROWSER_UA, "Content-Type": "application/x-www-form-urlencoded"},
                    data=body,
                    opener=opener,
                )
                j2 = json.loads(r2) if c2 == 200 and r2.strip().startswith("{") else {}
                cdict = (j2.get("data") or {}).get("cookie") or {}
                if cdict:
                    cookie_str = "; ".join(f"{k}={v}" for k, v in cdict.items() if v)
                else:
                    cookie_str = "; ".join(f"{c.name}={c.value}" for c in cj)
                if not cookie_str or "UID=" not in cookie_str:
                    return {"status": "error", "message": f"115 换取 Cookie 失败: {j2.get('message') or c2}"}
                bak1 = _backup_and_write("115_cookie.txt", cookie_str + "\n")
                bak2 = _sync_ali2115_cookie(cookie_str) if sync_ali2115 else ""
                audit_log("token_qr", "115_saved", f"sync_ali2115={sync_ali2115} bak={os.path.basename(bak1)}")
                msg = "115 Cookie 已自动写入 115_cookie.txt"
                if sync_ali2115:
                    msg += " 并同步更新 ali2115.txt 第 1 行！"
                return {"status": "success", "message": msg, "backup": bak1}
            _QR_SESSIONS.pop(session_id, None)
            return {"status": "expired", "message": "二维码已过期或被取消"}

        if provider == "quark":
            url = (
                "https://uop.quark.cn/cas/ajax/getServiceTicketByQrcodeToken"
                f"?client_id=532&v=1.2&token={urllib.parse.quote(sess['token'])}&request_id={uuid.uuid4()}"
            )
            code, resp = _http_req(url, headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            j = json.loads(resp) if code == 200 else {}
            st_code = j.get("status")
            if st_code == 50004001:
                return {"status": "waiting", "message": "等待手机夸克 App 扫码..."}
            if st_code == 50004002:
                _QR_SESSIONS.pop(session_id, None)
                return {"status": "expired", "message": "二维码已失效，请重新生成"}
            if st_code == 2000000:
                _QR_SESSIONS.pop(session_id, None)
                ticket = ((j.get("data") or {}).get("members") or {}).get("service_ticket")
                if not ticket:
                    return {"status": "error", "message": "未拿到 service_ticket"}
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                _http_req(
                    f"https://pan.quark.cn/account/info?st={urllib.parse.quote(ticket)}&lw=scan",
                    headers={"User-Agent": BROWSER_UA, "Referer": "https://pan.quark.cn/"},
                    opener=opener,
                )
                _http_req(
                    "https://drive-pc.quark.cn/1/clouddrive/config?pr=ucpro&fr=pc&uc_param_str=",
                    headers={"User-Agent": BROWSER_UA, "Referer": "https://pan.quark.cn/"},
                    opener=opener,
                )
                cookie_str = "; ".join(f"{c.name}={c.value}" for c in cj)
                if not cookie_str:
                    return {"status": "error", "message": "未获取到夸克 Cookie"}
                bak = _backup_and_write("quark_cookie.txt", cookie_str + "\n")
                audit_log("token_qr", "quark_saved", os.path.basename(bak))
                return {"status": "success", "message": "夸克 Cookie 已自动写入 quark_cookie.txt！", "backup": bak}
            return {"status": "waiting", "message": j.get("message") or "扫码处理中..."}

        if provider == "uc":
            url = (
                "https://api.open.uc.cn/cas/ajax/getServiceTicketByQrcodeToken"
                f"?client_id=381&v=1.2&token={urllib.parse.quote(sess['token'])}&request_id={uuid.uuid4()}"
            )
            code, resp = _http_req(url, headers={"User-Agent": BROWSER_UA}, timeout=10.0)
            j = json.loads(resp) if code == 200 else {}
            st_code = j.get("status")
            if st_code == 50004001:
                return {"status": "waiting", "message": "等待手机 UC App 扫码..."}
            if st_code == 50004002:
                _QR_SESSIONS.pop(session_id, None)
                return {"status": "expired", "message": "二维码已失效，请重新生成"}
            if st_code == 2000000:
                _QR_SESSIONS.pop(session_id, None)
                ticket = ((j.get("data") or {}).get("members") or {}).get("service_ticket")
                if not ticket:
                    return {"status": "error", "message": "未拿到 service_ticket"}
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                _http_req(
                    f"https://drive.uc.cn/account/info?st={urllib.parse.quote(ticket)}",
                    headers={"User-Agent": BROWSER_UA, "Referer": "https://drive.uc.cn/"},
                    opener=opener,
                )
                _http_req(
                    "https://pc-api.uc.cn/1/clouddrive/config?pr=UCBrowser&fr=pc",
                    headers={"User-Agent": BROWSER_UA, "Referer": "https://drive.uc.cn/"},
                    opener=opener,
                )
                cookie_str = "; ".join(f"{c.name}={c.value}" for c in cj)
                if not cookie_str:
                    return {"status": "error", "message": "未获取到 UC Cookie"}
                bak = _backup_and_write("uc_cookie.txt", cookie_str + "\n")
                audit_log("token_qr", "uc_saved", os.path.basename(bak))
                return {"status": "success", "message": "UC Cookie 已自动写入 uc_cookie.txt！", "backup": bak}
            return {"status": "waiting", "message": j.get("message") or "扫码处理中..."}

    except Exception as e:
        return {"status": "error", "message": f"轮询异常: {e}"}

    return {"status": "error", "message": "unknown"}


def save_manual_token(provider: str, value: str, sync_ali2115: bool = True) -> Dict[str, Any]:
    val = (value or "").strip()
    if not val:
        return {"ok": False, "error": "内容不能为空"}

    if provider == "aliyun":
        if len(val) < 20 or len(val) > 200 or " " in val:
            return {"ok": False, "error": "阿里云盘 RefreshToken 格式看着不对（通常约 32 位字符）"}
        bak = _backup_and_write("mytoken.txt", val + "\n")
        audit_log("token_manual", "aliyun_saved", os.path.basename(bak))
        return {"ok": True, "message": "已备份并写入 mytoken.txt"}

    if provider == "opentoken":
        if val.count(".") != 2 or len(val) < 60:
            return {"ok": False, "error": "OpenToken 应为三段式 JWT（含两个点 .）"}
        bak = _backup_and_write("myopentoken.txt", val + "\n")
        audit_log("token_manual", "opentoken_saved", os.path.basename(bak))
        return {"ok": True, "message": "已备份并写入 myopentoken.txt"}

    if provider == "115":
        if "UID=" not in val or "CID=" not in val:
            return {"ok": False, "error": "115 Cookie 需包含 UID= 和 CID="}
        bak1 = _backup_and_write("115_cookie.txt", val + "\n")
        if sync_ali2115:
            _sync_ali2115_cookie(val)
        audit_log("token_manual", "115_saved", f"sync_ali2115={sync_ali2115}")
        return {"ok": True, "message": "已备份并写入 115_cookie.txt" + (" 及 ali2115.txt" if sync_ali2115 else "")}

    if provider == "quark":
        bak = _backup_and_write("quark_cookie.txt", val + "\n")
        audit_log("token_manual", "quark_saved", os.path.basename(bak))
        return {"ok": True, "message": "已备份并写入 quark_cookie.txt"}

    if provider == "uc":
        bak = _backup_and_write("uc_cookie.txt", val + "\n")
        audit_log("token_manual", "uc_saved", os.path.basename(bak))
        return {"ok": True, "message": "已备份并写入 uc_cookie.txt"}

    return {"ok": False, "error": f"不支持的平台: {provider}"}


def switch_opentoken_url(target: str) -> Dict[str, Any]:
    if target == "local":
        url = LOCAL_CONNECTOR_URL
    elif target == "ilay":
        url = ILAY_URL
    else:
        return {"ok": False, "error": "target 必须为 local 或 ilay"}

    _backup_and_write("open_tv_token_url.txt", url + "\n")
    _backup_and_write("opentoken_url.txt", url + "\n")
    audit_log("token_url", f"switched_to_{target}", url)
    return {
        "ok": True,
        "url": url,
        "message": f"已备份并将 open_tv_token_url.txt 与 opentoken_url.txt 切换为 {url}（点击「安全重启小雅」立即生效）",
    }
