import os
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Tuple

from config_store import AUDIT_LOG_PATH, audit_log

SYSTEM_LOG_FILE = os.environ.get("OPS_HUB_LOG_FILE", "")
GATEWAY_IP = os.environ.get("OPS_HUB_GATEWAY_IP", "")
DISK_PATHS = [
    p.strip()
    for p in os.environ.get("OPS_HUB_DISK_PATHS", "/overlay,/mnt/data").split(",")
    if p.strip()
]

KEY_PORTS: List[Tuple[int, str]] = [
    (2345, "小雅 Emby 反代"),
    (5678, "小雅 AList"),
    (6908, "Emby 本体"),
    (5244, "AList 本地"),
    (9090, "Clash API"),
    (8797, "CineFlow 影流"),
    (8123, "Home Assistant"),
    (4022, "IPTV udpxy"),
    (34278, "小雅 TV Token 服务"),
]

LOG_SOURCES = {
    "system": {"label": f"系统日志 ({SYSTEM_LOG_FILE or 'logread'})"},
    "system_err": {"label": "系统错误/警告筛选"},
    "xiaoya": {"label": "容器: xiaoya"},
    "emby": {"label": "容器: emby"},
    "cineflow": {"label": "容器: cineflow"},
    "homeassistant": {"label": "容器: homeassistant"},
    "xiaoya-aliyuntvtoken_connector": {"label": "容器: xiaoya-aliyuntvtoken_connector"},
    "openclash": {"label": "OpenClash 日志 (/tmp/openclash.log)"},
    "audit": {"label": "智控台操作审计 (audit.log)"},
}

SAFE_ACTIONS: Dict[str, Dict[str, Any]] = {
    "restart_emby": {
        "label": "安全重启 Emby",
        "desc": "仅执行 docker restart emby（绝不删建容器），约需 5-15 秒恢复",
        "cmd": ["docker", "restart", "emby"],
        "verify_ports": [6908],
        "wait": 3,
    },
    "restart_xiaoya": {
        "label": "安全重启小雅",
        "desc": "执行 docker restart xiaoya 使新 Token 或配置生效",
        "cmd": ["docker", "restart", "xiaoya"],
        "verify_ports": [2345, 5678],
        "wait": 4,
    },
    "restart_cineflow": {
        "label": "安全重启 CineFlow",
        "desc": "执行 docker restart cineflow（8797 影流）",
        "cmd": ["docker", "restart", "cineflow"],
        "verify_ports": [8797],
        "wait": 2,
    },
    "restart_ha": {
        "label": "安全重启 Home Assistant",
        "desc": "执行 docker restart homeassistant（8123 全屋智能）",
        "cmd": ["docker", "restart", "homeassistant"],
        "verify_ports": [8123],
        "wait": 3,
    },
    "restart_connector": {
        "label": "重启小雅 TV Token 服务",
        "desc": "执行 docker restart xiaoya-aliyuntvtoken_connector（34278）",
        "cmd": ["docker", "restart", "xiaoya-aliyuntvtoken_connector"],
        "verify_ports": [34278],
        "wait": 2,
    },
    "restart_openclash": {
        "label": "重启 OpenClash 代理",
        "desc": "执行 /etc/init.d/openclash restart（不改防火墙基础规则，短断流数秒）",
        "cmd": ["/etc/init.d/openclash", "restart"],
        "verify_ports": [9090],
        "wait": 4,
    },
    "run_docker_nat_guard": {
        "label": "修复 Docker NAT 转发链",
        "desc": "运行 /etc/docker_nat_guard.sh，补回被防火墙清空的 DOCKER 链",
        "cmd": ["/etc/docker_nat_guard.sh"],
        "verify_ports": [2345, 5678, 8797],
        "wait": 1,
    },
    "run_xiaoya_hosts_fix": {
        "label": "运行小雅 Hosts 修复",
        "desc": "运行 /etc/xiaoya_hosts_fix.sh，修复小雅容器内域名解析与存储重载",
        "cmd": ["/etc/xiaoya_hosts_fix.sh"],
        "verify_ports": [2345],
        "wait": 1,
    },
    "run_xiaoya_cache_fix": {
        "label": "运行小雅 302 缓存修复",
        "desc": "运行 /etc/xiaoya_cache_fix.sh，维持 3 分钟短直链缓存防止爆米花 404",
        "cmd": ["/etc/xiaoya_cache_fix.sh"],
        "verify_ports": [2345],
        "wait": 1,
    },
    "fix_ont_eth1": {
        "label": "拉起光猫管理网口 (ifup ont)",
        "desc": "当光猫管理后台打不开时重拉 ont 管理段地址",
        "cmd": ["ifup", "ont"],
        "verify_ports": [],
        "wait": 2,
    },
    "safe_reboot_router": {
        "label": "安全软重启路由器",
        "desc": "先 sync 落盘保硬盘再优雅软重启旁路由（需输入「重启」确认，约 1～2 分钟恢复）",
        "cmd": [],
        "verify_ports": [],
        "wait": 0,
        "danger": True,
        "require_confirm_text": "重启",
    },
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SECRET_PATTERNS = [
    (re.compile(r"(Authorization\s*:\s*(?:Bearer\s+)?)[^\s,;\"']+", re.I), r"\1<redacted>"),
    (re.compile(r"(refresh_token[\"']?\s*[:=]\s*[\"']?)[^\"'\s,;]+", re.I), r"\1<redacted>"),
    (re.compile(r"(access_token[\"']?\s*[:=]\s*[\"']?)[^\"'\s,;]+", re.I), r"\1<redacted>"),
    (re.compile(r"\b((?:UID|CID|SEID|KID)=)[^;\s\"']+", re.I), r"\1<redacted>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}"), "<redacted-jwt>"),
    (re.compile(r"\b(sk-|AIza)[A-Za-z0-9_-]{16,}"), "<redacted-key>"),
]


def sanitize_output(text: str) -> str:
    if not text:
        return ""
    cleaned = _ANSI_RE.sub("", text)
    for pat, repl in _SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def _run_cmd(args: List[str], timeout: int = 8) -> Tuple[int, str]:
    try:
        p = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        return p.returncode, p.stdout or ""
    except subprocess.TimeoutExpired:
        return 124, f"Command timed out after {timeout}s"
    except Exception as e:
        return 1, str(e)


def _probe_port(port: int, timeout: float = 1.2) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def _read_first_int(path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return int(f.read().strip())
    except Exception:
        return -1


def _format_uptime(seconds: float) -> str:
    s = int(seconds)
    days, rem = divmod(s, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days} 天")
    if hours or days:
        parts.append(f"{hours} 小时")
    parts.append(f"{mins} 分钟")
    return " ".join(parts)


def get_health() -> Dict[str, Any]:
    # Uptime & load
    uptime_sec = 0.0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_sec = float(f.read().split()[0])
    except Exception:
        pass

    load_1, load_5, load_15 = "0.00", "0.00", "0.00"
    try:
        with open("/proc/loadavg", "r", encoding="utf-8") as f:
            parts = f.read().split()
            load_1, load_5, load_15 = parts[0], parts[1], parts[2]
    except Exception:
        pass

    # Memory & Swap from /proc/meminfo (in kB)
    mem: Dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    num = v.strip().split()[0]
                    if num.isdigit():
                        mem[k] = int(num)
    except Exception:
        pass

    mem_total_mb = round(mem.get("MemTotal", 0) / 1024)
    mem_avail_mb = round(mem.get("MemAvailable", mem.get("MemFree", 0)) / 1024)
    mem_used_mb = max(0, mem_total_mb - mem_avail_mb)
    mem_pct = round(mem_used_mb / mem_total_mb * 100, 1) if mem_total_mb else 0.0
    swap_total_mb = round(mem.get("SwapTotal", 0) / 1024)
    swap_free_mb = round(mem.get("SwapFree", 0) / 1024)
    swap_used_mb = max(0, swap_total_mb - swap_free_mb)

    # Temperatures
    temps: Dict[str, Any] = {}
    for idx in (0, 1):
        val = _read_first_int(f"/sys/class/thermal/thermal_zone{idx}/temp")
        if val > 0:
            temps[f"zone{idx}_c"] = round(val / 1000.0, 1)
    rc_sm, out_sm = _run_cmd(["smartctl", "-A", "/dev/nvme0n1"], timeout=3)
    if rc_sm == 0:
        m = re.search(r"Temperature:\s*(\d+)\s*Celsius", out_sm)
        if m:
            temps["nvme_c"] = int(m.group(1))

    # Disks
    disks: List[Dict[str, str]] = []
    disk_targets = [p for p in DISK_PATHS if os.path.exists(p)] or ["/"]
    rc_df, out_df = _run_cmd(["df", "-h", *disk_targets], timeout=4)
    if rc_df == 0:
        seen_mnt = set()
        for ln in out_df.splitlines()[1:]:
            cols = ln.split()
            if len(cols) >= 6:
                mnt = cols[-1]
                if mnt in seen_mnt:
                    continue
                seen_mnt.add(mnt)
                disks.append({
                    "mount": mnt,
                    "size": cols[1],
                    "used": cols[2],
                    "avail": cols[3],
                    "pct": cols[4],
                })

    # Network & Core checks
    _, ip_route = _run_cmd(["ip", "route"], timeout=3)
    default_gw = ""
    for ln in ip_route.splitlines():
        if ln.startswith("default "):
            default_gw = ln
            break

    _, eth1_out = _run_cmd(["ip", "-4", "-br", "addr", "show", "eth1"], timeout=3)
    _, eth2_out = _run_cmd(["ip", "-4", "-br", "addr", "show", "eth2"], timeout=3)
    _, nat_out = _run_cmd(["iptables", "-t", "nat", "-S", "DOCKER"], timeout=4)
    docker_nat_rules = len([ln for ln in nat_out.splitlines() if ln.strip()])

    rc_clash, clash_pid = _run_cmd(["pidof", "clash"], timeout=3)
    if rc_clash != 0 or not clash_pid.strip():
        _, ps_out = _run_cmd(["sh", "-c", "ps w | grep '[o]penclash/clash'"], timeout=3)
        openclash_running = bool(ps_out.strip())
    else:
        openclash_running = True

    # Port probes
    ports = []
    for port, label in KEY_PORTS:
        ports.append({
            "port": port,
            "label": label,
            "ok": _probe_port(port),
        })

    # Docker containers
    containers: List[Dict[str, str]] = []
    rc_dk, out_dk = _run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"], timeout=6)
    if rc_dk == 0:
        for ln in out_dk.splitlines():
            parts = ln.split("\t")
            if len(parts) >= 3:
                containers.append({
                    "name": parts[0],
                    "state": parts[1],
                    "status": parts[2],
                })

    return {
        "ok": True,
        "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "system": {
            "uptime": _format_uptime(uptime_sec),
            "uptime_sec": int(uptime_sec),
            "load": f"{load_1} / {load_5} / {load_15}",
            "load_1": float(load_1),
            "ram_total_mb": mem_total_mb,
            "ram_used_mb": mem_used_mb,
            "ram_avail_mb": mem_avail_mb,
            "ram_pct": mem_pct,
            "swap_total_mb": swap_total_mb,
            "swap_used_mb": swap_used_mb,
            "temps": temps,
        },
        "disks": disks,
        "network": {
            "default_route": default_gw,
            "default_route_ok": (GATEWAY_IP in default_gw) if GATEWAY_IP else bool(default_gw.strip()),
            "eth1": eth1_out.strip(),
            "eth2": eth2_out.strip(),
            "docker_nat_rules": docker_nat_rules,
            "openclash_running": openclash_running,
        },
        "ports": ports,
        "containers": containers,
        "actions": [
            {
                "id": k,
                "label": v["label"],
                "desc": v["desc"],
                "danger": bool(v.get("danger")),
                "require_confirm_text": str(v.get("require_confirm_text") or ""),
            }
            for k, v in SAFE_ACTIONS.items()
        ],
        "log_sources": [
            {"id": k, "label": v["label"]}
            for k, v in LOG_SOURCES.items()
        ],
    }


def get_logs(source: str, lines: int = 120) -> Dict[str, Any]:
    lines = max(20, min(500, int(lines or 120)))
    if source not in LOG_SOURCES:
        return {"ok": False, "error": f"不支持的日志源: {source}"}

    if source == "system":
        if SYSTEM_LOG_FILE and os.path.exists(SYSTEM_LOG_FILE):
            rc, out = _run_cmd(["tail", "-n", str(lines), SYSTEM_LOG_FILE], timeout=6)
        else:
            rc, out = _run_cmd(["sh", "-c", f"logread | tail -n {lines}"], timeout=6)
    elif source == "system_err":
        if SYSTEM_LOG_FILE and os.path.exists(SYSTEM_LOG_FILE):
            rc, out = _run_cmd(["sh", "-c", f"grep -iE 'error|err\\.|warn|fail|oom|panic|segfault' {SYSTEM_LOG_FILE} | tail -n {lines}"], timeout=8)
        else:
            rc, out = _run_cmd(["sh", "-c", f"logread | grep -iE 'error|err\\.|warn|fail|oom' | tail -n {lines}"], timeout=8)
    elif source == "openclash":
        path = "/tmp/openclash.log"
        if os.path.exists(path):
            rc, out = _run_cmd(["tail", "-n", str(lines), path], timeout=6)
        else:
            rc, out = 0, "暂无 /tmp/openclash.log"
    elif source == "audit":
        if os.path.exists(AUDIT_LOG_PATH):
            rc, out = _run_cmd(["tail", "-n", str(lines), AUDIT_LOG_PATH], timeout=5)
        else:
            rc, out = 0, "暂无操作记录"
    else:
        rc, out = _run_cmd(["docker", "logs", "--tail", str(lines), source], timeout=8)

    return {
        "ok": True,
        "source": source,
        "label": LOG_SOURCES[source]["label"],
        "exit_code": rc,
        "content": sanitize_output(out),
    }


def run_action(action_id: str, confirm_text: str = "") -> Dict[str, Any]:
    spec = SAFE_ACTIONS.get(action_id)
    if not spec:
        return {"ok": False, "error": f"未在白名单中的操作: {action_id}"}

    req_txt = str(spec.get("require_confirm_text") or "")
    if req_txt and (confirm_text or "").strip() != req_txt:
        return {"ok": False, "error": f"安全拦截：请先输入「{req_txt}」完成二次确认"}

    if action_id == "safe_reboot_router":
        audit_log("ops_action", "safe_reboot_router", "confirmed -> sync && /sbin/reboot in 2s")
        subprocess.Popen(
            ["/bin/sh", "-c", "sleep 2; sync; sync; /sbin/reboot"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {
            "ok": True,
            "action_id": action_id,
            "label": spec["label"],
            "exit_code": 0,
            "output": "已触发安全落盘（sync）与软重启，2 秒后开始重启旁路由。请等待 1～2 分钟后刷新页面并点「立即体检」。",
            "verified_ports": [],
        }

    rc, out = _run_cmd(spec["cmd"], timeout=35)
    wait_s = int(spec.get("wait") or 1)
    if wait_s > 0:
        time.sleep(wait_s)

    verified = []
    for p in spec.get("verify_ports") or []:
        verified.append({"port": p, "ok": _probe_port(p, timeout=1.5)})

    safe_out = sanitize_output(out).strip()
    audit_log("ops_action", action_id, f"rc={rc} ports={verified}")
    return {
        "ok": rc == 0,
        "action_id": action_id,
        "label": spec["label"],
        "exit_code": rc,
        "output": safe_out or ("执行完成" if rc == 0 else "执行异常"),
        "verified_ports": verified,
    }
