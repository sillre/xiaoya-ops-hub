import json
import os
import re
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

from config_store import DATA_DIR, audit_log, load_config
from emergency import sanitize_output

SKILLS_DIR = os.environ.get("OPS_HUB_SKILLS_DIR", "")
CHAT_DB_PATH = os.path.join(DATA_DIR, "chat.db")

_FORBIDDEN_CMD_FRAGMENTS = ["\n", "\r", ">", "<", "$(", "`", ";", "&&", "||"]
_ALLOWED_FIRST_CMDS = (
    "uptime",
    "free",
    "df",
    "ps",
    "top",
    "ip",
    "netstat",
    "route",
    "docker ps",
    "docker logs",
    "docker inspect",
    "docker stats",
    "logread",
    "dmesg",
    "cat",
    "head",
    "tail",
    "ls",
    "find",
    "grep",
    "uci show",
    "iptables -S",
    "iptables -t nat -S",
    "curl -s",
    "nslookup",
    "ping -c",
    "crontab -l",
)
_ALLOWED_PIPE_TOOLS = {"grep", "egrep", "fgrep", "head", "tail", "wc", "awk", "sort", "uniq", "cut", "tr"}
_SECRET_WORDS = (
    "credentials",
    "mytoken",
    "myopentoken",
    "115_cookie",
    "ali2115",
    "quark_cookie",
    "uc_cookie",
    "alist_auth_token",
    "oauth-token",
    "ops_hub/data",
    "/etc/shadow",
    "id_ed25519",
    "id_rsa",
    "byok-secrets",
    "session_secret",
    "infuse_api_key",
    "115_key",
    "environ",
)

_REDLINE_PATTERNS = [
    (re.compile(r"\bdocker\s+(rm|rmi)\b", re.I), "禁止删除或移除容器/镜像 (docker rm / rmi)"),
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.I), "禁止格式化磁盘 (mkfs)"),
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/($|\s)|/\*)", re.I), "禁止对根目录执行 rm -rf"),
    (re.compile(r"\breboot\b|\bpoweroff\b|\bhalt\b|\bshutdown\b", re.I), "禁止重启或关闭路由器"),
    (re.compile(r"(firewall\s+reload|/etc/init\.d/firewall\s+(reload|restart|stop))", re.I), "禁止重载或停止防火墙"),
]


def _db() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    conn = sqlite3.connect(CHAT_DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                meta_json TEXT DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proposals (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                title TEXT NOT NULL,
                cmd TEXT NOT NULL,
                reason TEXT DEFAULT '',
                risk TEXT DEFAULT 'medium',
                rollback_cmd TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                output TEXT DEFAULT '',
                created_at INTEGER NOT NULL,
                executed_at INTEGER DEFAULT 0
            );
            """
        )


init_db()


def load_skills_catalog() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if not os.path.isdir(SKILLS_DIR):
        return items
    for name in sorted(os.listdir(SKILLS_DIR)):
        sdir = os.path.join(SKILLS_DIR, name)
        skill_md = os.path.join(sdir, "SKILL.md")
        if not os.path.isdir(sdir) or not os.path.isfile(skill_md):
            continue
        desc = ""
        try:
            with open(skill_md, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read(4096)
            if txt.startswith("---"):
                parts = txt.split("---", 2)
                if len(parts) >= 3:
                    for ln in parts[1].splitlines():
                        if ln.strip().startswith("description:"):
                            desc = ln.split(":", 1)[1].strip()
                            break
        except Exception:
            pass
        files = []
        for root, _, fns in os.walk(sdir):
            for fn in sorted(fns):
                rel = os.path.relpath(os.path.join(root, fn), sdir)
                if not rel.startswith("."):
                    files.append(rel)
        items.append({"name": name, "description": desc, "files": files[:20]})
    return items


def read_skill_doc(skill_name: str, rel_path: str = "SKILL.md") -> Dict[str, Any]:
    if not SKILLS_DIR or not os.path.isdir(SKILLS_DIR):
        return {"ok": False, "error": "未配置知识库目录 (OPS_HUB_SKILLS_DIR)"}
    if not skill_name or "/" in skill_name or "\\" in skill_name or ".." in skill_name:
        return {"ok": False, "error": "非法 skill_name"}
    rel_path = (rel_path or "SKILL.md").lstrip("/").replace("\\", "/")
    if ".." in rel_path:
        return {"ok": False, "error": "非法路径"}
    base = os.path.realpath(os.path.join(SKILLS_DIR, skill_name))
    target = os.path.realpath(os.path.join(base, rel_path))
    if not target.startswith(base + os.sep) and target != base:
        return {"ok": False, "error": "路径越界"}
    if not os.path.isfile(target):
        return {"ok": False, "error": f"文件不存在: {skill_name}/{rel_path}"}
    with open(target, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read(16384)
    return {"ok": True, "skill": skill_name, "path": rel_path, "content": sanitize_output(content)}


def validate_readonly_cmd(cmd: str) -> Tuple[bool, str]:
    s = (cmd or "").strip()
    if not s:
        return False, "命令不能为空"
    if len(s) > 400:
        return False, "只读命令长度超过限制"
    for frag in _FORBIDDEN_CMD_FRAGMENTS:
        if frag in s:
            return False, f"只读命令不允许包含符号: {repr(frag)}"
    low = s.lower()
    if ".." in low:
        return False, "不允许包含 .. 路径跳转"
    for sw in _SECRET_WORDS:
        if sw in low:
            return False, f"安全策略禁止读取凭据路径 ({sw})"

    segments = [seg.strip() for seg in s.split("|")]
    if len(segments) > 3:
        return False, "管道段数过多（最多 3 段）"
    first = segments[0]
    first_low = first.lower()

    matched_prefix = False
    for p in _ALLOWED_FIRST_CMDS:
        if first_low == p.lower() or first_low.startswith(p.lower() + " "):
            matched_prefix = True
            break
    if not matched_prefix:
        return False, f"首条命令不在只读白名单中: {first.split()[0]}"

    if first_low.startswith("find ") and ("-exec" in first_low or "-delete" in first_low or "-ok" in first_low):
        return False, "find 不允许带 -exec/-delete/-ok"
    if first_low.startswith("curl ") and any(f in first_low for f in (" -o ", " -o", " -d ", "--data", "-x post", "-x put", "-x delete", "--upload")):
        return False, "curl 只允许只读 GET 请求"

    for seg in segments[1:]:
        if not seg:
            return False, "存在空管道段"
        head = seg.split()[0].lower()
        if head == "sed":
            if not seg.lower().startswith("sed -n "):
                return False, "管道中仅允许 sed -n 只读筛选"
        elif head not in _ALLOWED_PIPE_TOOLS:
            return False, f"管道命令 {head} 不在允许列表"
        if "system(" in seg.lower():
            return False, "awk 不允许调用 system()"

    return True, ""


def run_readonly_cmd(cmd: str) -> Dict[str, Any]:
    ok, err = validate_readonly_cmd(cmd)
    if not ok:
        return {"ok": False, "error": err}
    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", cmd.strip()],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10,
        )
        out = sanitize_output(proc.stdout or "")
        if len(out) > 8000:
            out = out[:8000] + "\n... (输出已截断)"
        return {"ok": True, "exit_code": proc.returncode, "output": out}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "只读命令执行超时 (10s)"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def check_redlines(cmd: str) -> Tuple[bool, str]:
    s = (cmd or "").strip()
    if not s:
        return False, "命令不能为空"
    for pat, msg in _REDLINE_PATTERNS:
        if pat.search(s):
            return False, msg
    return True, ""


def create_proposal(session_id: str, title: str, cmd: str, reason: str, risk: str, rollback_cmd: str) -> Dict[str, Any]:
    ok, err = check_redlines(cmd)
    if not ok:
        return {"ok": False, "error": f"触及路由器铁律红线，已拦截：{err}"}
    pid = uuid.uuid4().hex[:12]
    risk_norm = risk if risk in ("low", "medium", "high") else "medium"
    now = int(time.time())
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO proposals (id, session_id, title, cmd, reason, risk, rollback_cmd, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (pid, session_id, title[:120], cmd, reason[:400], risk_norm, rollback_cmd[:400], now),
        )
    audit_log("ai_proposal", "created", f"id={pid} risk={risk_norm} title={title[:60]}")
    return {
        "ok": True,
        "status": "pending_user_approval",
        "proposal_id": pid,
        "message": "已生成待审批命令卡片，请用户在界面检查风险与回滚命令后点击【确认执行】。",
    }


def approve_proposal(proposal_id: str) -> Dict[str, Any]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
    if not row:
        return {"ok": False, "error": "提案不存在"}
    if row["status"] != "pending":
        return {"ok": False, "error": f"当前状态为 {row['status']}，不可重复执行"}

    ok, err = check_redlines(row["cmd"])
    if not ok:
        return {"ok": False, "error": f"红线拦截：{err}"}

    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", row["cmd"]],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=30,
        )
        out = sanitize_output(proc.stdout or "").strip() or f"(exit {proc.returncode})"
        new_status = "executed" if proc.returncode == 0 else "failed"
    except subprocess.TimeoutExpired:
        out = "执行超时 (30s)"
        new_status = "failed"
    except Exception as e:
        out = str(e)
        new_status = "failed"

    now = int(time.time())
    with _db() as conn:
        conn.execute(
            "UPDATE proposals SET status = ?, output = ?, executed_at = ? WHERE id = ?",
            (new_status, out[:8000], now, proposal_id),
        )
        conn.execute(
            "INSERT INTO messages (session_id, role, content, meta_json, created_at) VALUES (?, 'assistant', ?, ?, ?)",
            (
                row["session_id"],
                f"已执行批准的操作「{row['title']}」（状态：{new_status}）：\n```text\n{out[:2000]}\n```",
                json.dumps({"proposal_event": proposal_id, "status": new_status}, ensure_ascii=False),
                now,
            ),
        )
        conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, row["session_id"]))
    audit_log("ai_proposal", new_status, f"id={proposal_id} title={row['title'][:60]}")
    return {"ok": True, "status": new_status, "output": out}


def reject_proposal(proposal_id: str) -> Dict[str, Any]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if not row:
            return {"ok": False, "error": "提案不存在"}
        if row["status"] != "pending":
            return {"ok": False, "error": "该提案已处理"}
        conn.execute("UPDATE proposals SET status = 'rejected', executed_at = ? WHERE id = ?", (int(time.time()), proposal_id))
    audit_log("ai_proposal", "rejected", f"id={proposal_id}")
    return {"ok": True, "status": "rejected"}


# ==================== Sessions & Chat ====================

def list_sessions() -> List[Dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, title, created_at, updated_at FROM sessions ORDER BY updated_at DESC LIMIT 40"
        ).fetchall()
    return [dict(r) for r in rows]


def create_session(title: str = "新运维对话") -> Dict[str, Any]:
    sid = uuid.uuid4().hex[:12]
    now = int(time.time())
    with _db() as conn:
        conn.execute(
            "INSERT INTO sessions (id, title, created_at, updated_at) VALUES (?, ?, ?, ?)",
            (sid, (title or "新运维对话")[:80], now, now),
        )
    return {"id": sid, "title": title, "created_at": now, "updated_at": now}


def get_session_detail(session_id: str) -> Optional[Dict[str, Any]]:
    with _db() as conn:
        s = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not s:
            return None
        msgs = conn.execute(
            "SELECT id, role, content, meta_json, created_at FROM messages WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
        props = conn.execute(
            "SELECT * FROM proposals WHERE session_id = ? ORDER BY created_at ASC",
            (session_id,),
        ).fetchall()
    m_list = []
    for m in msgs:
        d = dict(m)
        try:
            d["meta"] = json.loads(d.pop("meta_json") or "{}")
        except Exception:
            d["meta"] = {}
        m_list.append(d)
    return {
        "session": dict(s),
        "messages": m_list,
        "proposals": [dict(p) for p in props],
    }


def delete_session(session_id: str) -> bool:
    with _db() as conn:
        conn.execute("DELETE FROM proposals WHERE session_id = ?", (session_id,))
        conn.execute("DELETE FROM messages WHERE session_id = ?", (session_id,))
        cur = conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
        return cur.rowcount > 0


# ==================== OpenAI-Compatible Client ====================

def _call_llm(ai_cfg: Dict[str, Any], payload: Dict[str, Any], timeout: float = 45.0) -> Dict[str, Any]:
    base_url = str(ai_cfg.get("base_url") or "").strip().rstrip("/")
    api_key = str(ai_cfg.get("api_key") or "").strip()
    if not base_url:
        raise RuntimeError("请先在设置中填写 API Base URL")
    if not api_key:
        raise RuntimeError("API Key 暂未填写，请点击右上角【API 设置】填入后再对话")

    url = base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "OpenWrt-OpsHub/1.0",
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")

    use_proxy = bool(ai_cfg.get("use_proxy"))
    proxy_url = str(ai_cfg.get("proxy_url") or "http://127.0.0.1:7890").strip()
    if use_proxy and proxy_url:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")[:400]
        except Exception:
            pass
        raise RuntimeError(f"模型接口返回 HTTP {e.code}: {sanitize_output(err_body)}")
    except Exception as e:
        raise RuntimeError(f"请求模型接口失败: {e}")


def test_ai_connection(override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = load_config().get("ai") or {}
    if isinstance(override, dict):
        merged = dict(cfg)
        for k in ("base_url", "model", "proxy_url"):
            if override.get(k) is not None:
                merged[k] = str(override[k]).strip()
        if "use_proxy" in override:
            merged["use_proxy"] = bool(override["use_proxy"])
        if override.get("api_key") and "****" not in str(override["api_key"]):
            merged["api_key"] = str(override["api_key"]).strip()
        cfg = merged

    if not cfg.get("api_key"):
        return {"ok": False, "error": "请先输入有效的 API Key 再测试"}

    t0 = time.time()
    try:
        resp = _call_llm(
            cfg,
            {
                "model": cfg.get("model") or "deepseek-chat",
                "messages": [{"role": "user", "content": "Reply OK"}],
                "max_tokens": 8,
                "temperature": 0,
            },
            timeout=20.0,
        )
        ms = int((time.time() - t0) * 1000)
        reply = (((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
        return {"ok": True, "latency_ms": ms, "reply": reply[:60], "model": resp.get("model") or cfg.get("model")}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _build_system_prompt(skills: List[Dict[str, Any]]) -> str:
    catalog = "\n".join(f"- {s['name']}: {s['description']}" for s in skills)
    return (
        "你是部署在用户家庭 OpenWrt 旁路由上的内置运维 AI 助手。\n"
        "重要行为规范：\n"
        "1. 回答用极简大白话、短句中文，少堆术语，先给明确结论再给依据。\n"
        "2. 涉及家庭路由器、影音、Home Assistant、投影仪、VPS 等问题时，先调用 `read_skill_doc` 读取对应的本地知识手册再动手，不要凭猜测修改。\n"
        "3. 先用 `run_readonly_cmd` 只读排查；任何会改动系统、重启或写文件的命令，绝对不要假装已执行，必须调用 `propose_command` 生成待审批卡片（附带备份步骤和回滚命令），等待用户点击【确认执行】。\n"
        "4. 绝对铁律：绝不删除或重建现有容器（如 emby/xiaoya/cineflow/homeassistant），绝不重载防火墙，绝不破坏个人数据目录，绝不输出任何密码/Token。\n\n"
        f"当前已挂载的本地运维知识库 ({len(skills)} 份)：\n{catalog}\n"
    )


_TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "list_skills",
            "description": "列出本地已挂载的所有运维知识手册及其下属文档路径",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_skill_doc",
            "description": "读取指定运维技能的 SKILL.md 或 references/*.md 手册",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_name": {"type": "string", "description": "如 openwrt-router-ops"},
                    "rel_path": {"type": "string", "description": "默认 SKILL.md，也可填 references/playbook.md"},
                },
                "required": ["skill_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_readonly_cmd",
            "description": "在 OpenWrt 旁路由本机执行安全的只读排查命令（如 uptime/free/df/docker ps/docker logs/ip route）",
            "parameters": {
                "type": "object",
                "properties": {
                    "cmd": {"type": "string", "description": "单条只读命令（禁止重定向与写入）"},
                },
                "required": ["cmd"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_command",
            "description": "向用户提交一个需要手动点击确认才能执行的修改/重启命令卡片（修改配置前必须包含 cp -a 备份）",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "简短中文标题，如：重启小雅容器"},
                    "cmd": {"type": "string", "description": "要执行的完整 shell 命令（含备份）"},
                    "reason": {"type": "string", "description": "为什么需要改以及影响面"},
                    "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
                    "rollback_cmd": {"type": "string", "description": "出错时的回滚命令"},
                },
                "required": ["title", "cmd", "reason", "risk_level", "rollback_cmd"],
            },
        },
    },
]


def chat_turn(session_id: str, user_text: str) -> Dict[str, Any]:
    text = (user_text or "").strip()
    if not text:
        return {"ok": False, "error": "请输入问题"}

    cfg = load_config().get("ai") or {}
    if not (cfg.get("api_key") or "").strip():
        return {
            "ok": False,
            "need_api_key": True,
            "error": "API Key 暂未配置。这不影响【应急运维】和【小雅 Token 扫码】使用；当需要 AI 协助排查改配置时，点右上角【API 设置】填入 DeepSeek / 通义千问 / Gemini Key 即可立刻对话。",
        }

    with _db() as conn:
        s = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not s:
            return {"ok": False, "error": "会话不存在"}
        now = int(time.time())
        # Auto-title new session on first user message
        cnt = conn.execute("SELECT COUNT(*) FROM messages WHERE session_id = ?", (session_id,)).fetchone()[0]
        if cnt == 0:
            conn.execute("UPDATE sessions SET title = ?, updated_at = ? WHERE id = ?", (text[:28], now, session_id))
        conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at) VALUES (?, 'user', ?, ?)",
            (session_id, text, now),
        )
        history_rows = conn.execute(
            "SELECT role, content FROM messages WHERE session_id = ? ORDER BY id DESC LIMIT 16",
            (session_id,),
        ).fetchall()

    skills = load_skills_catalog()
    messages: List[Dict[str, Any]] = [{"role": "system", "content": _build_system_prompt(skills)}]
    for r in reversed(history_rows):
        if r["role"] in ("user", "assistant"):
            messages.append({"role": r["role"], "content": r["content"]})

    trace: List[Dict[str, Any]] = []
    created_proposals: List[str] = []
    final_reply = ""

    try:
        for _ in range(6):
            resp = _call_llm(
                cfg,
                {
                    "model": cfg.get("model") or "deepseek-chat",
                    "messages": messages,
                    "tools": _TOOLS_SCHEMA,
                    "temperature": float(cfg.get("temperature") or 0.2),
                },
                timeout=45.0,
            )
            msg = ((resp.get("choices") or [{}])[0]).get("message") or {}
            tool_calls = msg.get("tool_calls") or []
            content = (msg.get("content") or "").strip()

            if not tool_calls:
                final_reply = content or "（模型未返回文本内容）"
                break

            messages.append({
                "role": "assistant",
                "content": content,
                "tool_calls": tool_calls,
            })

            for tc in tool_calls:
                fn = (tc.get("function") or {}).get("name") or ""
                raw_args = (tc.get("function") or {}).get("arguments") or "{}"
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                except Exception:
                    args = {}

                if fn == "list_skills":
                    res = {"ok": True, "skills": skills}
                elif fn == "read_skill_doc":
                    res = read_skill_doc(str(args.get("skill_name") or ""), str(args.get("rel_path") or "SKILL.md"))
                elif fn == "run_readonly_cmd":
                    res = run_readonly_cmd(str(args.get("cmd") or ""))
                elif fn == "propose_command":
                    res = create_proposal(
                        session_id=session_id,
                        title=str(args.get("title") or "运维改动"),
                        cmd=str(args.get("cmd") or ""),
                        reason=str(args.get("reason") or ""),
                        risk=str(args.get("risk_level") or "medium"),
                        rollback_cmd=str(args.get("rollback_cmd") or ""),
                    )
                    if res.get("proposal_id"):
                        created_proposals.append(res["proposal_id"])
                else:
                    res = {"ok": False, "error": f"未知工具: {fn}"}

                trace.append({
                    "tool": fn,
                    "args": args,
                    "ok": bool(res.get("ok", True)),
                    "preview": str(res.get("output") or res.get("error") or res.get("message") or ("已读取" if fn == "read_skill_doc" else ""))[:260],
                })
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id") or fn,
                    "content": json.dumps(res, ensure_ascii=False)[:14000],
                })
        else:
            final_reply = "已达到单轮工具排查上限（6 步），请根据以上步骤继续追问。"
    except Exception as e:
        return {"ok": False, "error": str(e), "trace": trace}

    meta = {"trace": trace, "proposals": created_proposals}
    now2 = int(time.time())
    with _db() as conn:
        conn.execute(
            "INSERT INTO messages (session_id, role, content, meta_json, created_at) VALUES (?, 'assistant', ?, ?, ?)",
            (session_id, final_reply, json.dumps(meta, ensure_ascii=False), now2),
        )
        conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now2, session_id))

    return {"ok": True, "reply": final_reply, "meta": meta, "detail": get_session_detail(session_id)}
