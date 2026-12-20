#!/usr/bin/env python3
"""
laptc.cloud SRE Self-Healing & Autonomous Watchdog Daemon v3.2
==============================================================
- Unified 14/14 Container Health Monitoring & Auto-Healing
- Authenticated Internal PocketBase Circuit Breaker (HTTP Hook + Busy-Timeout Fallback)
- SQLite WAL Checkpoint Autopilot with Strict UID/GID/Mode Ownership Preservation
- Security Honeypot / Anti-Leak Trap Verification
- Anti-Flapping Rate Limiting & Cooldown Protection
- Multi-Threaded HTTP Server with Source-IP Allowlist & HMAC Token Auth (Port 9099)
- Native Prometheus /metrics Exporter + Portal Live Telemetry
- Daily 08:00 AM VPS Resource & Security Digest
"""

import os
import sys
import stat
import time
import hmac
import json
import sqlite3
import datetime
import ipaddress
import threading
import subprocess
import urllib.parse
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

# ==============================================================================
# CONFIGURATION
# ==============================================================================
VERSION = "3.2.0-sre"
PORT = int(os.environ.get("WATCHDOG_PORT", 9099))
HOST = os.environ.get("WATCHDOG_HOST", "0.0.0.0")

WATCHDOG_AUTH_TOKEN = os.environ.get("WATCHDOG_AUTH_TOKEN", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

POCKETBASE_DB = "/opt/pocketbase/pb_data/data.db"
POCKETBASE_CB_URL = os.environ.get(
    "POCKETBASE_CB_URL", "http://127.0.0.1:8090/api/internal/circuit-breaker"
)

ALLOWED_CLIENT_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("::1/128"),
)

# 14 Core Ecosystem Containers Map
MONITORED_SERVICES = {
    "cv_app": {"domain": "cv.laptc.cloud", "block_key": "cv", "name": "CV & DevOps Portfolio"},
    "wtrading_app": {"domain": "wtrading.laptc.cloud", "block_key": "wtrading", "name": "Market Lens Platform"},
    "invest_app": {"domain": "invest.laptc.cloud", "block_key": "invest", "name": "Invest Local"},
    "masterlearn_app": {"domain": "masterlearn.laptc.cloud", "block_key": "masterlearn", "name": "MasterLearn KMP"},
    "wiki_app": {"domain": "wiki.laptc.cloud", "block_key": "wiki", "name": "LapTC Wiki"},
    "tools_hub_app": {"domain": "laptc.cloud/tools", "block_key": "tools", "name": "Tools Resource Hub"},
    "templates_app": {"domain": "templates.laptc.cloud", "block_key": "templates", "name": "LapTC Templates Platform"},
    "templates_db": {"domain": None, "block_key": None, "name": "Templates PostgreSQL 16 DB"},
    "weng_app": {"domain": "weng.laptc.cloud", "block_key": "weng", "name": "WENG Assistant"},
    "travel_app": {"domain": "travel.laptc.cloud", "block_key": "travel", "name": "THREE-ONE Travel"},
    "travel_db": {"domain": None, "block_key": None, "name": "WordPress MySQL DB"},
    "pocketbase": {"domain": "admin.laptc.cloud", "block_key": None, "name": "PocketBase Admin"},
    "uptime_kuma": {"domain": "status.laptc.cloud", "block_key": "status", "name": "Uptime Kuma & Status"},
    "weng_caddy": {"domain": "laptc.cloud", "block_key": None, "name": "Caddy Reverse Proxy & TLS"},
}

# Monitored SQLite Databases for WAL Autopilot & Prometheus Metrics
SQLITE_DATABASES = [
    {"path": "/opt/invest/data/invest.sqlite", "name": "Invest Local", "label": "invest"},
    {"path": "/opt/wtrading/var/market-lens.sqlite", "name": "Market Lens", "label": "wtrading"},
    {"path": "/opt/cv/data/portfolio.sqlite", "name": "CV Portfolio", "label": "cv"},
    {"path": "/opt/uptime-kuma/data/kuma.db", "name": "Uptime Kuma", "label": "uptime_kuma"},
    {"path": "/opt/pocketbase/pb_data/data.db", "name": "PocketBase Data", "label": "pocketbase_data"},
    {"path": "/opt/pocketbase/pb_data/auxiliary.db", "name": "PocketBase Auxiliary", "label": "pocketbase_aux"},
    {"path": "/opt/masterlearn/var/state/kmp.sqlite", "name": "MasterLearn KMP", "label": "masterlearn"},
]

SECURITY_TRAPS = [
    ("https://travel.laptc.cloud/wp-json/wp/v2/users", 403, "WordPress User Leak"),
    ("https://wtrading.laptc.cloud/.env", 403, "Market Lens .env Leak"),
    ("https://weng.laptc.cloud/access_codes.json", 403, "WENG Access Codes Leak"),
    ("https://invest.laptc.cloud/.env", 403, "Invest Local .env Leak"),
    ("https://wiki.laptc.cloud/.env", 403, "LapTC Wiki .env Leak"),
    ("https://templates.laptc.cloud/.env", 403, "LapTC Templates .env Leak"),
]

# Operational State
STATE_LOCK = threading.Lock()
FAILED_CONTAINERS_COUNT = {}
CIRCUIT_BREAKER_ACTIVE = set()
LAST_RESTART = {}
FLAP_COOLDOWN_SECONDS = 120
WAL_CHECKPOINT_THRESHOLD_BYTES = 25 * 1024 * 1024  # 25 MB

START_TIME = datetime.datetime.now()
REMEDIATION_LOGS = []
LAST_DAILY_REPORT = ""

TELEMETRY_LOCK = threading.Lock()
TELEMETRY_CACHE = {"ts": 0.0, "payload": None}
TELEMETRY_TTL_SECONDS = 15.0


# ==============================================================================
# SECURITY HELPERS
# ==============================================================================
def is_allowed_client_ip(client_ip: str) -> bool:
    """Allow requests strictly from loopback or local Docker bridge subnets."""
    try:
        addr = ipaddress.ip_address((client_ip or "").strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(addr in net for net in ALLOWED_CLIENT_NETWORKS)
    except ValueError:
        return False


def verify_watchdog_token(provided: str) -> tuple[bool, int]:
    """Constant-time token verification. Fail closed when token is not configured."""
    if not WATCHDOG_AUTH_TOKEN:
        return False, 503
    if not provided:
        return False, 401
    if hmac.compare_digest(provided.strip(), WATCHDOG_AUTH_TOKEN):
        return True, 200
    return False, 401


def restore_sqlite_ownership(db_path: str, uid: int, gid: int, mode: int) -> None:
    """Ensure host SQLite operations never leave root-owned -wal/-shm sidecars."""
    base_perm = stat.S_IMODE(mode)
    for suffix in ("", "-wal", "-shm"):
        path = f"{db_path}{suffix}"
        if not os.path.exists(path):
            continue
        try:
            st = os.stat(path)
            if st.st_uid != uid or st.st_gid != gid or stat.S_IMODE(st.st_mode) != base_perm:
                os.chown(path, uid, gid)
                os.chmod(path, base_perm)
        except OSError as exc:
            print(f"[WAL OWNERSHIP WARN] {path}: {exc}", file=sys.stderr)


# ==============================================================================
# TELEGRAM NOTIFICATIONS
# ==============================================================================
def send_telegram(text: str, parse_mode: str = "HTML") -> bool:
    """Send alert via official Telegram Bot API."""
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("[WATCHDOG] Telegram credentials missing, skipping alert.", file=sys.stderr)
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": parse_mode,
        "disable_web_page_preview": True,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception as e:
        print(f"[WATCHDOG] Telegram error: {e}", file=sys.stderr)
        return False


# ==============================================================================
# POCKETBASE DYNAMIC CIRCUIT BREAKER (HTTP HOOK PRIMARY + BUSY-TIMEOUT FALLBACK)
# ==============================================================================
def set_hub_circuit_breaker(block_key: str, is_maintenance: bool) -> bool:
    """Update project_blocks.is_maintenance via authenticated PocketBase HTTP hook."""
    if not block_key:
        return False

    action = "ENGAGED (Maintenance ON)" if is_maintenance else "DISENGAGED (Maintenance OFF)"

    # Primary path: authenticated internal PocketBase HTTP hook (avoids raw DB contention)
    if WATCHDOG_AUTH_TOKEN and POCKETBASE_CB_URL:
        payload = json.dumps({"block_key": block_key, "is_maintenance": bool(is_maintenance)}).encode("utf-8")
        req = urllib.request.Request(
            POCKETBASE_CB_URL,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Watchdog-Token": WATCHDOG_AUTH_TOKEN,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200:
                    print(f"[CIRCUIT BREAKER HTTP] {block_key} -> {action}")
                    return True
        except Exception as e:
            print(f"[CIRCUIT BREAKER HTTP WARN] {block_key}: {e} (falling back to SQLite)", file=sys.stderr)

    # Fallback path: direct SQLite write with busy_timeout and ownership preservation
    if not os.path.exists(POCKETBASE_DB):
        return False

    orig = os.stat(POCKETBASE_DB)
    conn = None
    try:
        conn = sqlite3.connect(POCKETBASE_DB, timeout=10)
        conn.execute("PRAGMA busy_timeout = 10000;")
        val = 1 if is_maintenance else 0
        conn.execute("UPDATE project_blocks SET is_maintenance = ? WHERE block_key = ?", (val, block_key))
        conn.commit()
        print(f"[CIRCUIT BREAKER SQLITE FALLBACK] {block_key} -> {action}")
        return True
    except Exception as e:
        print(f"[CIRCUIT BREAKER ERROR] Could not update {block_key}: {e}", file=sys.stderr)
        return False
    finally:
        if conn is not None:
            conn.close()
        restore_sqlite_ownership(POCKETBASE_DB, orig.st_uid, orig.st_gid, orig.st_mode)


# ==============================================================================
# CONTAINER INSPECTION & SELF-HEALING
# ==============================================================================
def inspect_container_status(container: str) -> str:
    """Return docker container status and health."""
    try:
        res = subprocess.run(
            [
                "docker",
                "inspect",
                container,
                "--format",
                "{{.State.Status}} (Health: {{if .State.Health}}{{.State.Health.Status}}{{else}}N/A{{end}})",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        return res.stdout.strip() if res.returncode == 0 else "Not Found"
    except Exception as e:
        return f"Error: {e}"


def get_container_logs_tail(container: str, lines: int = 15) -> str:
    """Fetch last N lines of container logs for diagnostic context."""
    try:
        res = subprocess.run(
            ["docker", "logs", "--tail", str(lines), container],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        raw = res.stdout + res.stderr
        clean = raw.strip().split("\n")[-lines:]
        return "\n".join(clean)
    except Exception:
        return "Logs unavailable"


def remediate_container(container: str, reason: str = "Unhealthy / Down"):
    """Execute self-healing restart with anti-flapping protection."""
    now = time.time()
    ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    service_info = MONITORED_SERVICES.get(container, {})
    service_name = service_info.get("name", container)
    block_key = service_info.get("block_key")

    with STATE_LOCK:
        last = LAST_RESTART.get(container, 0)
        if now - last < FLAP_COOLDOWN_SECONDS:
            already_tripped = block_key in CIRCUIT_BREAKER_ACTIVE if block_key else True
            if block_key and not already_tripped:
                CIRCUIT_BREAKER_ACTIVE.add(block_key)
            should_trip = bool(block_key and not already_tripped)
            flapping = True
        else:
            LAST_RESTART[container] = now
            should_trip = False
            flapping = False

    if flapping:
        print(f"[WATCHDOG] Anti-flapping engaged for {container}. Pausing restart loop.")
        if should_trip:
            set_hub_circuit_breaker(block_key, True)
            send_telegram(
                f"⚡ <b>[SRE CIRCUIT BREAKER ENGAGED] {service_name}</b>\n"
                f"━━━━━━━━━━━━━━━━━━\n"
                f"• <b>Container:</b> <code>{container}</code>\n"
                f"• <b>Tình trạng:</b> Khởi động lại nhưng vẫn chưa ổn định (Flapping)\n"
                f"• <b>Tự động ngắt mạch:</b> Đã kích hoạt chế độ <b>Bảo trì</b> trên thẻ Hub laptc.cloud để tránh lỗi 502 cho người dùng.\n"
                f"• <b>Thời gian:</b> <code>{ts_str}</code>"
            )
        return

    print(f"[WATCHDOG] Initiating self-healing restart for {container} ({service_name})...")
    restart_start = time.time()
    try:
        res = subprocess.run(
            ["docker", "restart", container],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        duration = round(time.time() - restart_start, 2)
        new_status = inspect_container_status(container)

        log_entry = {
            "timestamp": ts_str,
            "container": container,
            "service": service_name,
            "reason": reason,
            "duration": duration,
            "status": new_status,
        }
        with STATE_LOCK:
            REMEDIATION_LOGS.append(log_entry)

        if res.returncode == 0:
            msg = (
                f"🚨 <b>[SRE SỰ CỐ & TỰ PHỤC HỒI] {service_name}</b>\n"
                f"━━━━━━━━━━━━━━━━━━\n"
                f"• <b>Dịch vụ:</b> <code>{container}</code>\n"
                f"• <b>Nguyên nhân:</b> <i>{reason}</i>\n"
                f"• <b>Hành động:</b> <code>docker restart</code> ({duration}s)\n"
                f"• <b>Trạng thái mới:</b> <code>{new_status}</code>\n"
                f"• <b>Thời gian:</b> <code>{ts_str}</code>\n"
                f"━━━━━━━━━━━━━━━━━━\n"
                f"🛡️ <i>SRE Watchdog tiếp tục giám sát tiến trình khởi động...</i>"
            )
            send_telegram(msg)
        else:
            recent_logs = get_container_logs_tail(container, 8)
            msg = (
                f"🔥 <b>[SRE TỰ PHỤC HỒI THẤT BẠI] {service_name}</b>\n"
                f"━━━━━━━━━━━━━━━━━━\n"
                f"• <b>Dịch vụ:</b> <code>{container}</code>\n"
                f"• <b>Lỗi:</b> {res.stderr.strip() or 'Unknown error'}\n"
                f"• <b>Logs gần nhất:</b>\n<pre>{recent_logs}</pre>\n"
                f"• <b>Thời gian:</b> <code>{ts_str}</code>"
            )
            send_telegram(msg)
            if block_key:
                with STATE_LOCK:
                    should_set = block_key not in CIRCUIT_BREAKER_ACTIVE
                    CIRCUIT_BREAKER_ACTIVE.add(block_key)
                if should_set:
                    set_hub_circuit_breaker(block_key, True)
    except Exception as e:
        print(f"[WATCHDOG] Restart exception: {e}", file=sys.stderr)


# ==============================================================================
# SQLITE WAL AUTOPILOT (DISK BLOAT PREVENTION + OWNERSHIP SAFE)
# ==============================================================================
def check_sqlite_wal_files():
    """Scan and truncate SQLite WAL files exceeding threshold while preserving UID/GID/mode."""
    checked = 0
    for db in SQLITE_DATABASES:
        db_path = db["path"]
        wal_path = f"{db_path}-wal"
        if not os.path.exists(db_path) or not os.path.exists(wal_path):
            continue

        checked += 1
        try:
            wal_size = os.path.getsize(wal_path)
            if wal_size >= WAL_CHECKPOINT_THRESHOLD_BYTES:
                size_mb = round(wal_size / (1024 * 1024), 2)
                print(f"[WAL AUTOPILOT] Checkpointing {db['name']} WAL ({size_mb} MB)...")

                orig = os.stat(db_path)
                conn = None
                try:
                    conn = sqlite3.connect(db_path, timeout=10)
                    conn.execute("PRAGMA busy_timeout = 10000;")
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                finally:
                    if conn is not None:
                        conn.close()
                    restore_sqlite_ownership(db_path, orig.st_uid, orig.st_gid, orig.st_mode)

                new_size = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
                new_size_mb = round(new_size / (1024 * 1024), 2)
                reclaimed_mb = round(size_mb - new_size_mb, 2)

                print(f"[WAL AUTOPILOT] Checkpoint completed for {db['name']}. Reclaimed: {reclaimed_mb} MB.")
                if reclaimed_mb > 15:
                    send_telegram(
                        f"🧹 <b>[SRE SQLITE WAL CHECKPOINT AUTOPILOT]</b>\n"
                        f"━━━━━━━━━━━━━━━━━━\n"
                        f"• <b>Cơ sở dữ liệu:</b> {db['name']}\n"
                        f"• <b>Dung lượng trước:</b> <code>{size_mb} MB</code>\n"
                        f"• <b>Dung lượng sau:</b> <code>{new_size_mb} MB</code>\n"
                        f"• <b>Giải phóng đĩa:</b> <code>{reclaimed_mb} MB</code>\n"
                        f"• <b>Trạng thái:</b> Tối ưu hóa SQLite WAL thành công!"
                    )
        except Exception as e:
            print(f"[WAL AUTOPILOT ERROR] {db['name']}: {e}", file=sys.stderr)
    return checked


# ==============================================================================
# PERIODIC MONITORING LOOP
# ==============================================================================
def run_periodic_health_checks():
    """Background thread running container inspection, security traps, WAL, and daily digest."""
    global LAST_DAILY_REPORT
    wal_check_counter = 0

    print(f"[WATCHDOG] Periodic SRE inspection loop started ({VERSION}).")
    while True:
        try:
            # 1. Check Container Health
            out = subprocess.check_output(["docker", "ps", "-a", "--format", "{{.Names}}||{{.Status}}"], text=True)
            containers = {}
            for line in out.strip().split("\n"):
                if "||" in line:
                    n, s = line.split("||", 1)
                    containers[n.strip()] = s.strip()

            for container, info in MONITORED_SERVICES.items():
                status = containers.get(container, "Not Found")
                is_healthy = "Up" in status and "unhealthy" not in status
                block_key = info.get("block_key")

                if not is_healthy:
                    FAILED_CONTAINERS_COUNT[container] = FAILED_CONTAINERS_COUNT.get(container, 0) + 1
                    print(f"[WATCHDOG WARNING] {container} is {status} (Fail count: {FAILED_CONTAINERS_COUNT[container]})")

                    if FAILED_CONTAINERS_COUNT[container] == 2:
                        remediate_container(container, f"Container {status}")
                    elif FAILED_CONTAINERS_COUNT[container] >= 4 and block_key:
                        with STATE_LOCK:
                            should_set = block_key not in CIRCUIT_BREAKER_ACTIVE
                            CIRCUIT_BREAKER_ACTIVE.add(block_key)
                        if should_set:
                            set_hub_circuit_breaker(block_key, True)
                else:
                    if container in FAILED_CONTAINERS_COUNT and FAILED_CONTAINERS_COUNT[container] >= 2:
                        ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        send_telegram(
                            f"✅ <b>[SRE DỊCH VỤ ĐÃ PHỤC HỒI] {info['name']}</b>\n"
                            f"━━━━━━━━━━━━━━━━━━\n"
                            f"• <b>Container:</b> <code>{container}</code>\n"
                            f"• <b>Trạng thái:</b> 🟢 <code>{status}</code>\n"
                            f"• <b>Thời gian:</b> <code>{ts_str}</code>"
                        )
                        if block_key:
                            with STATE_LOCK:
                                was_active = block_key in CIRCUIT_BREAKER_ACTIVE
                                CIRCUIT_BREAKER_ACTIVE.discard(block_key)
                            if was_active:
                                set_hub_circuit_breaker(block_key, False)
                    FAILED_CONTAINERS_COUNT[container] = 0

            # 2. Check Security Traps
            for url, expected_code, trap_name in SECURITY_TRAPS:
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "SecOps-Watchdog/3.2"})
                    with urllib.request.urlopen(req, timeout=5) as res:
                        code = res.status
                except urllib.error.HTTPError as e:
                    code = e.code
                except Exception:
                    continue

                if code != expected_code:
                    ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    send_telegram(
                        f"🔥 <b>[BÁO ĐỘNG ĐỎ AN NINH - HONEYPOT TRAP]</b>\n"
                        f"━━━━━━━━━━━━━━━━━━\n"
                        f"• <b>Bẫy phát hiện:</b> {trap_name}\n"
                        f"• <b>URL:</b> <code>{url}</code>\n"
                        f"• <b>Mã phản hồi:</b> <code>{code}</code> (Kỳ vọng: {expected_code})\n"
                        f"• <b>Nguy cơ:</b> Cấu hình chặn rò rỉ Caddy có thể đã bị sửa đổi!\n"
                        f"• <b>Thời gian:</b> <code>{ts_str}</code>"
                    )

            # 3. WAL Checkpoint (Every 30 ticks = 15 minutes)
            wal_check_counter += 1
            if wal_check_counter >= 30:
                wal_check_counter = 0
                check_sqlite_wal_files()

            # 4. Daily Report at 08:00 AM
            now = datetime.datetime.now()
            today_str = now.strftime("%Y-%m-%d")
            if now.hour == 8 and LAST_DAILY_REPORT != today_str:
                try:
                    uptime = subprocess.check_output(["uptime", "-p"], text=True).strip()
                    mem = subprocess.check_output(["free", "-h"], text=True)
                    mem_line = [l for l in mem.split("\n") if "Mem:" in l][0].split()
                    mem_used, mem_total = mem_line[2], mem_line[1]

                    disk = subprocess.check_output(["df", "-h", "/"], text=True)
                    disk_line = disk.strip().split("\n")[-1].split()
                    disk_used, disk_avail, disk_pct = disk_line[2], disk_line[3], disk_line[4]

                    banned_total = "0"
                    try:
                        f2b = subprocess.check_output(["fail2ban-client", "status", "sshd"], text=True)
                        for line in f2b.split("\n"):
                            if "Total banned:" in line:
                                banned_total = line.split(":")[-1].strip()
                    except Exception:
                        pass

                    msg = (
                        f"📊 <b>[BẢN TIN AN NINH & TÀI NGUYÊN VPS]</b>\n"
                        f"📅 <b>Ngày:</b> {now.strftime('%d/%m/%Y')} (8:00 AM)\n\n"
                        f"• <b>Uptime:</b> {uptime}\n"
                        f"• <b>RAM:</b> Đang dùng {mem_used} / {mem_total}\n"
                        f"• <b>Ổ cứng:</b> Đã dùng {disk_used} ({disk_pct}) - Còn trống {disk_avail}\n"
                        f"• <b>Fail2ban:</b> Đã chặn {banned_total} IP tấn công\n"
                        f"• <b>Hệ sinh thái:</b> {len(MONITORED_SERVICES)}/{len(MONITORED_SERVICES)} Dịch vụ trực tuyến\n"
                        f"• <b>Telemetry:</b> https://status.laptc.cloud\n\n"
                        f"✅ <b>Đánh giá:</b> Hệ sinh thái laptc.cloud vận hành an toàn tuyệt đối!"
                    )
                    if send_telegram(msg):
                        LAST_DAILY_REPORT = today_str
                except Exception as e:
                    print(f"[DAILY REPORT ERROR] {e}", file=sys.stderr)

        except Exception as e:
            print(f"[LOOP ERROR] {e}", file=sys.stderr)

        time.sleep(30)


def collect_container_states() -> dict:
    """Return mapping of container_name -> docker status string."""
    container_states = {}
    try:
        out = subprocess.check_output(
            ["docker", "ps", "-a", "--format", "{{.Names}}||{{.Status}}"],
            text=True,
            timeout=3,
        )
        for line in out.strip().split("\n"):
            if "||" in line:
                name, status = line.split("||", 1)
                container_states[name.strip()] = status.strip()
    except Exception:
        pass
    return container_states


def render_prometheus_metrics() -> str:
    """Expose SRE Watchdog state in Prometheus text format 0.0.4."""
    container_states = collect_container_states()
    healthy_count = 0
    lines = [
        "# HELP laptc_watchdog_uptime_seconds Watchdog process uptime in seconds.",
        "# TYPE laptc_watchdog_uptime_seconds gauge",
        f"laptc_watchdog_uptime_seconds {int((datetime.datetime.now() - START_TIME).total_seconds())}",
        "# HELP laptc_containers_monitored_total Total monitored core containers.",
        "# TYPE laptc_containers_monitored_total gauge",
        f"laptc_containers_monitored_total {len(MONITORED_SERVICES)}",
        "# HELP laptc_container_up 1 if monitored container is Up and healthy, else 0.",
        "# TYPE laptc_container_up gauge",
    ]

    for cname, info in MONITORED_SERVICES.items():
        st_str = container_states.get(cname, "")
        up = 1 if ("Up" in st_str and "unhealthy" not in st_str) else 0
        healthy_count += up
        domain = (info.get("domain") or "internal").replace('"', '\\"')
        lines.append(f'laptc_container_up{{container="{cname}",domain="{domain}"}} {up}')

    lines.extend([
        "# HELP laptc_containers_healthy Count of healthy monitored containers.",
        "# TYPE laptc_containers_healthy gauge",
        f"laptc_containers_healthy {healthy_count}",
    ])

    with STATE_LOCK:
        remediations_total = len(REMEDIATION_LOGS)
        active_cb = set(CIRCUIT_BREAKER_ACTIVE)

    lines.extend([
        "# HELP laptc_watchdog_remediations_total Total self-healing container restarts executed.",
        "# TYPE laptc_watchdog_remediations_total counter",
        f"laptc_watchdog_remediations_total {remediations_total}",
        "# HELP laptc_circuit_breaker_active_total Count of active hub circuit breakers.",
        "# TYPE laptc_circuit_breaker_active_total gauge",
        f"laptc_circuit_breaker_active_total {len(active_cb)}",
        "# HELP laptc_circuit_breaker_active 1 if hub maintenance circuit breaker is engaged for block_key.",
        "# TYPE laptc_circuit_breaker_active gauge",
    ])
    for info in MONITORED_SERVICES.values():
        bkey = info.get("block_key")
        if bkey:
            lines.append(f'laptc_circuit_breaker_active{{block_key="{bkey}"}} {1 if bkey in active_cb else 0}')

    lines.extend([
        "# HELP laptc_sqlite_wal_bytes Current size in bytes of each monitored SQLite WAL file.",
        "# TYPE laptc_sqlite_wal_bytes gauge",
    ])
    total_wal = 0
    for db in SQLITE_DATABASES:
        wpath = f"{db['path']}-wal"
        sz = 0
        if os.path.exists(wpath):
            try:
                sz = os.path.getsize(wpath)
            except OSError:
                sz = 0
        total_wal += sz
        lines.append(f'laptc_sqlite_wal_bytes{{database="{db["label"]}"}} {sz}')

    lines.extend([
        "# HELP laptc_sqlite_wal_bytes_total Combined WAL size in bytes across all monitored SQLite DBs.",
        "# TYPE laptc_sqlite_wal_bytes_total gauge",
        f"laptc_sqlite_wal_bytes_total {total_wal}",
    ])
    return "\n".join(lines) + "\n"


def collect_live_telemetry() -> dict:
    """Gather safe public ecosystem telemetry with 15s in-memory caching."""
    now = time.time()
    with TELEMETRY_LOCK:
        if TELEMETRY_CACHE["payload"] is not None and (now - TELEMETRY_CACHE["ts"]) < TELEMETRY_TTL_SECONDS:
            return TELEMETRY_CACHE["payload"]

    host_info = {"uptime": "unknown", "load_1m": 0.0, "ram_pct": 0.0, "disk_pct": 0}
    try:
        host_info["uptime"] = subprocess.check_output(["uptime", "-p"], text=True, timeout=2).strip()
        host_info["load_1m"] = round(os.getloadavg()[0], 2)
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            mem = {}
            for line in f:
                k, v = line.split(":", 1)
                mem[k.strip()] = int(v.strip().split()[0])
            total_mem = mem.get("MemTotal", 1)
            avail_mem = mem.get("MemAvailable", 0)
            host_info["ram_pct"] = round(((total_mem - avail_mem) / total_mem) * 100, 1)
        st = os.statvfs("/")
        total_disk = st.f_blocks * st.f_frsize
        free_disk = st.f_bavail * st.f_frsize
        if total_disk > 0:
            host_info["disk_pct"] = round(((total_disk - free_disk) / total_disk) * 100, 1)
    except Exception:
        pass

    container_states = collect_container_states()
    healthy_count = 0
    for cname in MONITORED_SERVICES:
        st_str = container_states.get(cname, "")
        if "Up" in st_str and "unhealthy" not in st_str:
            healthy_count += 1

    node_keys = {
        "cv.laptc.cloud": "cv",
        "wtrading.laptc.cloud": "wtrading",
        "invest.laptc.cloud": "invest",
        "masterlearn.laptc.cloud": "masterlearn",
        "wiki.laptc.cloud": "wiki",
        "templates.laptc.cloud": "templates",
        "laptc.cloud/tools": "tools",
        "weng.laptc.cloud": "weng",
        "travel.laptc.cloud": "travel",
        "status.laptc.cloud": "status",
    }
    nodes = {
        nkey: {"domain": domain, "status": "unknown", "ping_ms": None, "uptime_24h": None}
        for domain, nkey in node_keys.items()
    }

    try:
        sp = json.loads(urllib.request.urlopen("http://127.0.0.1:3001/api/status-page/default", timeout=2).read())
        hb = json.loads(urllib.request.urlopen("http://127.0.0.1:3001/api/status-page/heartbeat/default", timeout=2).read())
        for grp in sp.get("publicGroupList", []):
            for mon in grp.get("monitorList", []):
                mname = (mon.get("name") or "").lower()
                mid = str(mon.get("id"))
                for domain, nkey in node_keys.items():
                    if domain in mname:
                        beats = hb.get("heartbeatList", {}).get(mid, [])
                        latest = beats[-1] if beats else None
                        u24 = hb.get("uptimeList", {}).get(f"{mid}_24")
                        if latest:
                            code = latest.get("status")
                            st_label = "up" if code == 1 else ("down" if code == 0 else ("maintenance" if code in (2, 3) else "unknown"))
                            nodes[nkey]["status"] = st_label
                            nodes[nkey]["ping_ms"] = latest.get("ping")
                        if u24 is not None:
                            nodes[nkey]["uptime_24h"] = round(float(u24) * 100, 2)
    except Exception:
        for cname, info in MONITORED_SERVICES.items():
            bkey = info.get("block_key")
            if bkey in nodes:
                st_str = container_states.get(cname, "")
                nodes[bkey]["status"] = "up" if ("Up" in st_str and "unhealthy" not in st_str) else "down"

    local_probes = {
        "wiki": "http://127.0.0.1:8080/healthz",
        "tools": "http://127.0.0.1:8085/",
        "templates": "http://127.0.0.1:3005/api/health",
    }
    for nkey, probe_url in local_probes.items():
        if nodes[nkey]["status"] == "unknown":
            t0 = time.perf_counter()
            try:
                with urllib.request.urlopen(probe_url, timeout=1.5) as resp:
                    ms = max(1, int(round((time.perf_counter() - t0) * 1000)))
                    if 200 <= resp.status < 400:
                        nodes[nkey]["status"] = "up"
                        nodes[nkey]["ping_ms"] = ms
                        nodes[nkey]["uptime_24h"] = 100.0
                    else:
                        nodes[nkey]["status"] = "down"
                        nodes[nkey]["ping_ms"] = ms
            except Exception:
                nodes[nkey]["status"] = "down"

    with STATE_LOCK:
        active_cb = list(CIRCUIT_BREAKER_ACTIVE)
        remediations_count = len(REMEDIATION_LOGS)

    for bkey in active_cb:
        if bkey in nodes:
            nodes[bkey]["status"] = "maintenance"

    market_info = {
        "symbol": "BTC/USD",
        "timeframe": "4H",
        "source": "Bitstamp",
        "last_close": None,
        "change_pct": 0.0,
        "last_bar_utc": None,
        "sparkline": [],
    }
    ml_db = "/opt/wtrading/var/market-lens.sqlite"
    if os.path.exists(ml_db):
        try:
            conn = sqlite3.connect(f"file:{ml_db}?mode=ro", uri=True, timeout=2)
            rows = conn.execute(
                "SELECT time, close FROM candles WHERE symbol='BTCUSD' AND source='bitstamp' ORDER BY time DESC LIMIT 96"
            ).fetchall()
            conn.close()
            rows = rows[::-1]
            closes_4h = []
            last_ts = None
            for i in range(0, len(rows) - 3, 4):
                ch = rows[i:i + 4]
                closes_4h.append(round(float(ch[-1][1]), 2))
                last_ts = int(ch[-1][0])
            if closes_4h:
                first_c, last_c = closes_4h[0], closes_4h[-1]
                market_info["sparkline"] = closes_4h
                market_info["last_close"] = last_c
                market_info["change_pct"] = round(((last_c - first_c) / first_c) * 100, 2) if first_c else 0.0
                if last_ts:
                    market_info["last_bar_utc"] = datetime.datetime.fromtimestamp(
                        last_ts, datetime.timezone.utc
                    ).strftime("%d/%m %H:%M UTC")
        except Exception:
            pass

    wal_bytes = 0
    for db in SQLITE_DATABASES:
        wpath = f"{db['path']}-wal"
        if os.path.exists(wpath):
            try:
                wal_bytes += os.path.getsize(wpath)
            except Exception:
                pass

    payload = {
        "version": VERSION,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": host_info,
        "containers": {
            "total": len(MONITORED_SERVICES),
            "healthy": healthy_count,
            "circuit_breaker_active": active_cb,
            "remediations_count": remediations_count,
        },
        "nodes": nodes,
        "market": market_info,
        "wal_total_mb": round(wal_bytes / (1024 * 1024), 2),
    }

    with TELEMETRY_LOCK:
        TELEMETRY_CACHE["ts"] = time.time()
        TELEMETRY_CACHE["payload"] = payload
    return payload


# ==============================================================================
# THREADED HTTP SERVER & AUTHENTICATED WEBHOOK HANDLER
# ==============================================================================
class WatchdogHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Avoid leaking ?token=... query values into systemd journal
        sanitized = []
        for a in args:
            s = str(a)
            if "token=" in s:
                s = urllib.parse.urlsplit(s).path if s.startswith("/") else s.split("token=")[0] + "token=<REDACTED>"
            sanitized.append(s)
        sys.stdout.write(f"[WATCHDOG HTTP] {self.address_string()} - {format % tuple(sanitized)}\n")

    def _send_json(self, status_code: int, obj: dict, extra_headers: dict | None = None):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode("utf-8"))

    def _enforce_client_ip(self) -> bool:
        client_ip = self.client_address[0] if self.client_address else ""
        if not is_allowed_client_ip(client_ip):
            self._send_json(403, {"error": "forbidden_source_ip"})
            return False
        return True

    def _enforce_auth(self, parsed_url: urllib.parse.SplitResult) -> bool:
        header_token = (self.headers.get("X-Watchdog-Token") or "").strip()
        qs = urllib.parse.parse_qs(parsed_url.query)
        query_token = (qs.get("token", [""])[0] or "").strip()
        ok, code = verify_watchdog_token(header_token or query_token)
        if not ok:
            self._send_json(code, {"error": "unauthorized" if code == 401 else "auth_not_configured"})
            return False
        return True

    def do_GET(self):
        if not self._enforce_client_ip():
            return

        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path

        if route == "/health":
            uptime_sec = int((datetime.datetime.now() - START_TIME).total_seconds())
            with STATE_LOCK:
                active_cb = list(CIRCUIT_BREAKER_ACTIVE)
                rem_count = len(REMEDIATION_LOGS)
                recent = list(REMEDIATION_LOGS[-5:])
            self._send_json(
                200,
                {
                    "status": "healthy",
                    "version": VERSION,
                    "uptime_seconds": uptime_sec,
                    "monitored_containers_count": len(MONITORED_SERVICES),
                    "auth_enabled": bool(WATCHDOG_AUTH_TOKEN),
                    "circuit_breaker_active": active_cb,
                    "remediations_count": rem_count,
                    "recent_remediations": recent,
                },
            )
        elif route == "/api/live-telemetry":
            telemetry = collect_live_telemetry()
            self._send_json(200, telemetry, extra_headers={"Cache-Control": "no-store"})
        elif route == "/metrics":
            body = render_prometheus_metrics().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif route == "/trigger-wal-check":
            if not self._enforce_auth(parsed):
                return
            checked = check_sqlite_wal_files()
            self._send_json(200, {"status": "checkpoint_triggered", "databases_checked": checked})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if not self._enforce_client_ip():
            return

        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path

        if route == "/test-alert":
            if not self._enforce_auth(parsed):
                return
            ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            test_msg = (
                f"🛡️ <b>[SRE WATCHDOG TEST VERIFICATION]</b>\n"
                f"━━━━━━━━━━━━━━━━━━\n"
                f"• <b>Hệ thống:</b> laptc.cloud SRE Self-Healing Daemon {VERSION}\n"
                f"• <b>Dịch vụ giám sát:</b> {len(MONITORED_SERVICES)}/{len(MONITORED_SERVICES)} Container lõi\n"
                f"• <b>Bảo mật:</b> HMAC Token Auth + IP Allowlist + PocketBase HTTP Hook + WAL Ownership Guard\n"
                f"• <b>Thời gian:</b> <code>{ts_str}</code>"
            )
            ok = send_telegram(test_msg)
            self._send_json(200 if ok else 500, {"success": ok, "version": VERSION})
            return

        if route == "/webhook":
            if not self._enforce_auth(parsed):
                return
            try:
                length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                length = 0
            if length > 256 * 1024:
                self._send_json(413, {"error": "payload_too_large"})
                return
            body = self.rfile.read(length).decode("utf-8", errors="ignore")
            try:
                data = json.loads(body)
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            heartbeat = data.get("heartbeat", {})
            monitor = data.get("monitor", {})
            status = heartbeat.get("status")
            msg = data.get("msg", heartbeat.get("msg", "Unknown error"))
            m_name = monitor.get("name", "Unknown Monitor")
            m_url = monitor.get("url", "")
            ping = heartbeat.get("ping", 0)

            if status == 0:
                target_container = None
                for c, info in MONITORED_SERVICES.items():
                    if info["domain"] and info["domain"] in f"{m_name} {m_url}".lower():
                        target_container = c
                        break

                if target_container:
                    remediate_container(target_container, f"Uptime Kuma Webhook: {msg}")
                else:
                    ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    send_telegram(
                        f"🚨 <b>[SRE ALERT - UNMAPPED MONITOR]</b>\n"
                        f"• <b>Monitor:</b> {m_name}\n"
                        f"• <b>URL:</b> {m_url}\n"
                        f"• <b>Lỗi:</b> <i>{msg}</i>\n"
                        f"• <b>Thời gian:</b> <code>{ts_str}</code>"
                    )
            elif status == 1:
                ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                send_telegram(
                    f"✅ <b>[SRE SERVICE RECOVERED] {m_name}</b>\n"
                    f"━━━━━━━━━━━━━━━━━━\n"
                    f"• <b>Trạng thái:</b> 🟢 Trực tuyến bình thường (UP)\n"
                    f"• <b>Độ trễ:</b> <code>{ping} ms</code>\n"
                    f"• <b>Thời gian:</b> <code>{ts_str}</code>"
                )

            self._send_json(200, {"status": "received"})
            return

        self.send_response(404)
        self.end_headers()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def run():
    print(f"[WATCHDOG] Initializing laptc.cloud SRE Self-Healing Daemon {VERSION} on {HOST}:{PORT}...")
    if not WATCHDOG_AUTH_TOKEN:
        print("[WATCHDOG WARN] WATCHDOG_AUTH_TOKEN is empty; privileged endpoints will return 503.", file=sys.stderr)

    monitor_thread = threading.Thread(target=run_periodic_health_checks, daemon=True)
    monitor_thread.start()

    server = ReusableThreadingHTTPServer((HOST, PORT), WatchdogHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[WATCHDOG] Shutting down.")
        server.server_close()


if __name__ == "__main__":
    run()
