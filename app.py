import os
import time
import socket
import sqlite3
import threading
import logging
import re
import secrets
import subprocess
import json
import tempfile
import hashlib
from decimal import Decimal
from functools import wraps
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.parse import urlparse, urljoin, quote
import ipaddress
import gzip as _gzip

import requests
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify, Response, stream_with_context
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken
import base64
import hashlib as _hashlib
import ijson
import mysql_backup
# PyMonitor database-monitor extension v1
import monitor_extensions

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "pymonitor.db"))
os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)

CHECK_INTERVAL = max(30, int(os.environ.get("CHECK_INTERVAL", "60")))
REQUEST_TIMEOUT = max(3, int(os.environ.get("REQUEST_TIMEOUT", "12")))
SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-secret-before-production")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
REGION_AGENT_TOKEN = os.environ.get("REGION_AGENT_TOKEN", "")
REGIONS = {"sg": ("🇸🇬", "新加坡"), "jp": ("🇯🇵", "日本"), "us": ("🇺🇸", "美国"), "de": ("🇩🇪", "德国"), "fr": ("🇫🇷", "法国"), "au": ("🇦🇺", "澳大利亚")}
DEFAULT_TIMEZONE = "Asia/Shanghai"

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
log = logging.getLogger("pymonitor")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=64 * 1024 * 1024)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS monitors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            monitor_type TEXT NOT NULL DEFAULT 'http',
            interval_seconds INTEGER NOT NULL DEFAULT 60,
            timeout_seconds INTEGER NOT NULL DEFAULT 12,
            timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
            expected_status_codes TEXT NOT NULL DEFAULT '200-399'
        );
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL,
            checked_at INTEGER NOT NULL,
            status TEXT NOT NULL,
            response_time REAL,
            status_code INTEGER,
            message TEXT,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_checks_monitor_time ON checks(monitor_id, checked_at DESC);
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL,
            started_at INTEGER NOT NULL,
            ended_at INTEGER,
            status TEXT NOT NULL DEFAULT 'open',
            reason TEXT,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_monitor_time ON incidents(monitor_id, started_at DESC);
        CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS region_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, region TEXT NOT NULL, monitor_id INTEGER NOT NULL,
            checked_at INTEGER NOT NULL, status TEXT NOT NULL, response_time REAL,
            status_code INTEGER, message TEXT, FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_region_checks_monitor_region_time ON region_checks(monitor_id,region,checked_at DESC);
        CREATE TABLE IF NOT EXISTS region_agents (
            region TEXT PRIMARY KEY, last_seen INTEGER, agent_version TEXT
        );
        """)
        count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            con.execute(
                "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                (ADMIN_USER, generate_password_hash(ADMIN_PASSWORD), int(time.time()))
            )
        cols = {r["name"] for r in con.execute("PRAGMA table_info(monitors)")}
        if "db_config_enc" not in cols:
            con.execute("ALTER TABLE monitors ADD COLUMN db_config_enc TEXT NOT NULL DEFAULT ''")
        # Add missing timezone column when upgrading an early 4.0 database.
        cols = {r["name"] for r in con.execute("PRAGMA table_info(monitors)")}
        if "timezone" not in cols:
            con.execute("ALTER TABLE monitors ADD COLUMN timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai'")
        if "group_id" not in cols:
            con.execute("ALTER TABLE monitors ADD COLUMN group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL")
        cols = {r["name"] for r in con.execute("PRAGMA table_info(monitors)")}
        if "expected_status_codes" not in cols:
            con.execute("ALTER TABLE monitors ADD COLUMN expected_status_codes TEXT NOT NULL DEFAULT '200-399'")


def utc_now():
    return int(time.time())


def valid_timezone(name):
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        return False


def format_time(timestamp, tz_name=DEFAULT_TIMEZONE):
    if not timestamp:
        return "—"
    try:
        zone = ZoneInfo(tz_name if valid_timezone(tz_name) else DEFAULT_TIMEZONE)
        return datetime.fromtimestamp(int(timestamp), timezone.utc).astimezone(zone).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "—"


def display_reason(reason):
    """Return a short, truthful incident label without exposing long exceptions."""
    value = str(reason or "").strip()
    if not value:
        return "未知原因"
    match = re.search(r"\bHTTP\s*(\d{3})\b", value, re.IGNORECASE)
    if match:
        return f"HTTP {match.group(1)}"
    low = value.lower()
    labels = (
        (("timed out", "timeout", "瓒呮椂"), "TIMEOUT"),
        (("name or service not known", "temporary failure in name resolution", "getaddrinfo failed", "nodename nor servname", "dns"), "DNS ERROR"),
        (("ssl", "certificate", "tls"), "SSL ERROR"),
        (("connection refused", "actively refused"), "CONNECTION REFUSED"),
        (("connection reset", "remote end closed", "broken pipe"), "CONNECTION RESET"),
        (("network is unreachable", "no route to host"), "NETWORK ERROR"),
        (("系统未安装 ping",), "PING UNAVAILABLE"),
        (("ping failed",), "PING FAILED"),
        (("tcp 地址格式",), "INVALID TCP ADDRESS"),
    )
    for needles, label in labels:
        if any(term in low for term in needles):
            return label
    return "CHECK FAILED"


def _fernet():
    # Derive a stable encryption key from the deployment SECRET_KEY; no extra key file required.
    raw = _hashlib.pbkdf2_hmac("sha256", SECRET_KEY.encode(), b"PyMonitor-Tech-Telegram-v1", 180000, 32)
    return Fernet(base64.urlsafe_b64encode(raw))


def _mysql_backup_fernet():
    raw = _hashlib.pbkdf2_hmac("sha256", SECRET_KEY.encode(), b"PyMonitor-Tech-MySQL-Backup-v1", 180000, 32)
    return Fernet(base64.urlsafe_b64encode(raw))


def mysql_backup_config():
    with db() as con:
        row = con.execute("SELECT value FROM app_settings WHERE key='mysql_backup_config_enc'").fetchone()
    if not row:
        return {}
    try:
        raw = _mysql_backup_fernet().decrypt(row[0].encode()).decode()
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (InvalidToken, ValueError, json.JSONDecodeError):
        log.error("Stored MySQL backup settings cannot be decrypted; check SECRET_KEY")
        return {}


def save_mysql_backup_config(config):
    encrypted = _mysql_backup_fernet().encrypt(json.dumps(config, ensure_ascii=False).encode()).decode()
    with db() as con:
        con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('mysql_backup_config_enc',?)", (encrypted,))


def _mysql_backup_is_configured(config):
    return all(str(config.get(k, "")).strip() for k in ("host", "database", "username", "password"))


def mysql_backup_scheduler_loop():
    """Daily best-effort MySQL snapshots; SQLite remains independent."""
    log.info("MySQL backup scheduler started")
    while True:
        try:
            config = mysql_backup_config()
            if config.get("auto_enabled") and _mysql_backup_is_configured(config):
                with db() as con:
                    row = con.execute("SELECT value FROM app_settings WHERE key='mysql_backup_last_auto' ").fetchone()
                last = int(row[0]) if row and str(row[0]).isdigit() else 0
                now = utc_now()
                if now - last >= 86400:
                    with db() as con:
                        result = mysql_backup.create_backup(config, con, config.get("retention", 14))
                    with db() as con:
                        con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('mysql_backup_last_auto',?)", (str(now),))
                    log.info("Automatic MySQL backup completed: %s", result["backup_id"])
        except Exception:
            log.exception("Automatic MySQL backup failed; SQLite monitoring remains active")
        time.sleep(60)


def telegram_config():
    with db() as con:
        rows = {r["key"]: r["value"] for r in con.execute(
            "SELECT key,value FROM app_settings WHERE key IN ('telegram_token_enc','telegram_chat_id','telegram_enabled','telegram_down','telegram_recovery')")}
    token = ""
    if rows.get("telegram_token_enc"):
        try:
            token = _fernet().decrypt(rows["telegram_token_enc"].encode()).decode()
        except (InvalidToken, ValueError):
            log.error("Stored Telegram token cannot be decrypted; check that SECRET_KEY has not changed")
    # Environment variables remain the fallback when panel values are absent.
    token = token or TELEGRAM_BOT_TOKEN
    chat_id = rows.get("telegram_chat_id") or TELEGRAM_CHAT_ID
    enabled = rows.get("telegram_enabled", "1") == "1"
    return token, chat_id, enabled, rows.get("telegram_down", "1") == "1", rows.get("telegram_recovery", "1") == "1"


def notify_telegram(text, event="down"):
    token, chat_id, enabled, down_enabled, recovery_enabled = telegram_config()
    if not enabled or not token or not chat_id:
        return
    if event == "down" and not down_enabled:
        return
    if event == "up" and not recovery_enabled:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True},
            timeout=10
        ).raise_for_status()
    except Exception as exc:
        log.warning("Telegram notification failed: %s", exc)


def check_http(target, timeout, expected_status_codes="200-399"):
    start = time.perf_counter()
    try:
        response = requests.get(target, timeout=timeout, allow_redirects=True,
                                headers={"User-Agent": "PyMonitor-Tech/4.1"})
        elapsed = (time.perf_counter() - start) * 1000
        ok = monitor_extensions.status_code_is_expected(response.status_code, expected_status_codes)
        return ("up" if ok else "down", round(elapsed, 2), response.status_code,
                f"HTTP {response.status_code}" if ok else f"HTTP {response.status_code}")
    except requests.RequestException as exc:
        elapsed = (time.perf_counter() - start) * 1000
        return "down", round(elapsed, 2), None, str(exc)[:500]


def check_tcp(target, timeout):
    parsed = urlparse(target if "://" in target else f"tcp://{target}")
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        return "down", None, None, "TCP 地址格式应为 hostname:port"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed = (time.perf_counter() - start) * 1000
        return "up", round(elapsed, 2), None, "TCP connection successful"
    except OSError as exc:
        return "down", round((time.perf_counter() - start) * 1000, 2), None, str(exc)[:500]


def check_ping(target, timeout):
    host = urlparse(target).hostname if "://" in target else target.strip()
    if not host:
        return "down", None, None, "Ping 地址无效"
    start = time.perf_counter()
    try:
        result = subprocess.run(["ping", "-c", "1", "-W", str(max(1, int(timeout))), host],
                                capture_output=True, text=True, timeout=timeout + 2)
        elapsed = (time.perf_counter() - start) * 1000
        if result.returncode == 0:
            return "up", round(elapsed, 2), None, "Ping successful"
        return "down", round(elapsed, 2), None, (result.stderr or result.stdout or "Ping failed")[:500]
    except FileNotFoundError:
        return "down", None, None, "系统未安装 ping 命令"
    except Exception as exc:
        return "down", round((time.perf_counter() - start) * 1000, 2), None, str(exc)[:500]


def perform_check(monitor):
    kind = monitor["monitor_type"]
    timeout = int(monitor["timeout_seconds"])
    if kind in ("mysql", "mariadb"):
        return monitor_extensions.check_database(monitor, SECRET_KEY)
    if kind == "tcp":
        return check_tcp(monitor["url"], timeout)
    if kind == "ping":
        return monitor_extensions.check_ping(monitor["url"], timeout)
    expected = monitor["expected_status_codes"] if "expected_status_codes" in monitor.keys() else "200-399"
    return check_http(monitor["url"], timeout, expected)


def record_check(monitor, result):
    status, latency, code, message = result
    now = utc_now()
    event_to_send = None
    with db() as con:
        con.execute(
            "INSERT INTO checks(monitor_id,checked_at,status,response_time,status_code,message) VALUES(?,?,?,?,?,?)",
            (monitor["id"], now, status, latency, code, message)
        )
        open_incident = con.execute(
            "SELECT * FROM incidents WHERE monitor_id=? AND status='open' ORDER BY id DESC LIMIT 1",
            (monitor["id"],)
        ).fetchone()
        if status == "down" and not open_incident:
            con.execute(
                "INSERT INTO incidents(monitor_id,started_at,status,reason) VALUES(?,?,?,?)",
                (monitor["id"], now, "open", message)
            )
            event_to_send = ("down", now, message)
        elif status == "up" and open_incident:
            con.execute("UPDATE incidents SET ended_at=?, status='resolved' WHERE id=?", (now, open_incident["id"]))
            event_to_send = ("up", now, "服务已恢复")
    if event_to_send:
        state, ts, detail = event_to_send
        zone = monitor["timezone"] or DEFAULT_TIMEZONE
        local_time = format_time(ts, zone)
        label = "故障发生" if state == "down" else "服务恢复"
        notify_telegram(
    f"PyMonitor Tech 4.1 {label}\n"
    f"项目：{monitor['name']}\n"
    f"地址：{monitor['url']}\n"
    f"时间：{local_time} ({zone})\n"
    f"详情：{detail}",
    "down" if state == "down" else "up"
)


def checker_loop():
    log.info("Monitoring scheduler started; per-monitor intervals enabled")
    while True:
        try:
            with db() as con:
                monitors = con.execute("""
                    SELECT m.*,
                      (SELECT MAX(c.checked_at) FROM checks c WHERE c.monitor_id=m.id) AS last_checked
                    FROM monitors m WHERE m.enabled=1 ORDER BY m.id
                """).fetchall()
            now = utc_now()
            for monitor in monitors:
                interval = max(30, int(monitor["interval_seconds"] or CHECK_INTERVAL))
                if monitor["last_checked"] and now - int(monitor["last_checked"]) < interval:
                    continue
                try:
                    record_check(monitor, perform_check(monitor))
                except Exception:
                    log.exception("Monitor check failed: id=%s", monitor["id"])
        except Exception:
            log.exception("Scheduler cycle failed")
        # Poll frequently; actual cadence is controlled independently per monitor.
        time.sleep(5)


_scheduler_started = False
_scheduler_lock = threading.Lock()


def start_scheduler():
    global _scheduler_started
    if os.environ.get("RUN_SCHEDULER", "1").lower() not in ("1", "true", "yes"):
        return
    with _scheduler_lock:
        if not _scheduler_started:
            thread = threading.Thread(target=checker_loop, daemon=True, name="pymonitor-scheduler")
            thread.start()
            backup_thread = threading.Thread(target=mysql_backup_scheduler_loop, daemon=True, name="pymonitor-mysql-backup")
            backup_thread.start()
            _scheduler_started = True


def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_globals():
    return {"app_version": "4.1", "format_time": format_time,
            "display_reason": display_reason, "utc_now": utc_now}


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": "4.1"})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("账号或密码不正确", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM monitors").fetchone()[0]
        enabled = con.execute("SELECT COUNT(*) FROM monitors WHERE enabled=1").fetchone()[0]
        rows = con.execute("""
            SELECT m.*,
              (SELECT status FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_status,
              (SELECT response_time FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_latency,
              (SELECT checked_at FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_checked,
              (SELECT COUNT(*) FROM checks c WHERE c.monitor_id=m.id AND c.checked_at>=?) AS checks_24h,
              (SELECT COUNT(*) FROM checks c WHERE c.monitor_id=m.id AND c.checked_at>=? AND c.status='up') AS ups_24h
            FROM monitors m LEFT JOIN groups g ON g.id=m.group_id
            ORDER BY COALESCE(g.sort_order, 999999), g.id, m.id DESC
        """, (utc_now()-86400, utc_now()-86400)).fetchall()
        incidents = con.execute("""
            SELECT i.*,m.name,m.timezone FROM incidents i JOIN monitors m ON m.id=i.monitor_id
            ORDER BY i.started_at DESC LIMIT 8
        """).fetchall()
        groups = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
    monitor_cards = []
    with db() as con:
        for row in rows:
            item = dict(row)
            history = con.execute(
                "SELECT status FROM checks WHERE monitor_id=? ORDER BY checked_at DESC,id DESC LIMIT 36",
                (row["id"],)
            ).fetchall()
            item["history"] = [h["status"] for h in reversed(history)]
            monitor_cards.append(item)
    online = sum(1 for r in rows if r["last_status"] == "up")
    offline = sum(1 for r in rows if r["last_status"] == "down")
    avg_latency_values = [r["last_latency"] for r in rows if r["last_status"] == "up" and r["last_latency"] is not None]
    avg_latency = round(sum(avg_latency_values)/len(avg_latency_values), 1) if avg_latency_values else None
    grouped_monitors = []
    for group in groups:
        members = [m for m in monitor_cards if m.get("group_id") == group["id"]]
        if members:
            grouped_monitors.append({"id": group["id"], "name": group["name"], "monitors": members})
    ungrouped = [m for m in monitor_cards if not m.get("group_id")]
    if ungrouped or not grouped_monitors:
        grouped_monitors.append({"id": "ungrouped", "name": "未分组", "monitors": ungrouped})
    return render_template("dashboard.html", monitors=monitor_cards, grouped_monitors=grouped_monitors,
                           incidents=incidents, total=total, enabled=enabled, online=online,
                           offline=offline, avg_latency=avg_latency)



@app.route("/offline")
@login_required
def offline_monitors():
    with db() as con:
        rows = con.execute("""
            SELECT m.*,
              (SELECT status FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_status,
              (SELECT response_time FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_latency,
              (SELECT checked_at FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_checked,
              (SELECT message FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_message,
              (SELECT started_at FROM incidents i WHERE i.monitor_id=m.id AND i.status='open' ORDER BY i.id DESC LIMIT 1) AS incident_since
            FROM monitors m
            WHERE (SELECT status FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1)='down'
            ORDER BY m.id DESC
        """).fetchall()
    return render_template("offline.html", monitors=rows)


@app.route("/monitors/new", methods=["GET", "POST"])
@app.route("/monitors/<int:monitor_id>/edit", methods=["GET", "POST"])
@login_required
def monitor_form(monitor_id=None):
    with db() as con:
        monitor = con.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone() if monitor_id else None
    if monitor_id and not monitor:
        abort(404)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        target = request.form.get("url", "").strip()
        kind = request.form.get("monitor_type", "http")
        tz = request.form.get("timezone", DEFAULT_TIMEZONE).strip()
        interval = max(30, min(3600, int(request.form.get("interval_seconds", CHECK_INTERVAL) or CHECK_INTERVAL)))
        timeout = max(3, min(60, int(request.form.get("timeout_seconds", REQUEST_TIMEOUT) or REQUEST_TIMEOUT)))
        enabled = 1 if request.form.get("enabled") == "on" else 0
        raw_group_id = request.form.get("group_id", "").strip()
        group_id = int(raw_group_id) if raw_group_id.isdigit() else None
        db_config_enc, config_error = monitor_extensions.prepare_config(request.form, monitor, SECRET_KEY, kind, target)
        try:
            expected_status_codes = monitor_extensions.parse_expected_status_codes(
                request.form.get("expected_status_codes", ""))
            status_codes_error = None
        except ValueError as exc:
            expected_status_codes = "200-399"
            status_codes_error = str(exc)
        if not name or not target:
            flash("监控名称和地址不能为空", "error")
        elif kind not in ("http", "https", "tcp", "ping", "mysql", "mariadb"):
            flash("监控类型无效", "error")
        elif config_error:
            flash(config_error, "error")
        elif status_codes_error:
            flash(status_codes_error, "error")
        elif not valid_timezone(tz):
            flash("时区无效，请使用 IANA 时区名称，例如 Asia/Shanghai", "error")
        elif kind in ("http", "https") and not target.startswith(("http://", "https://")):
            flash("HTTP/HTTPS 地址必须以 http:// 或 https:// 开头", "error")
        else:
            if kind == "https" and target.startswith("http://"):
                target = "https://" + target[7:]
            if kind == "http" and target.startswith("https://"):
                kind = "https"
            with db() as con:
                if group_id is not None and not con.execute("SELECT 1 FROM groups WHERE id=?", (group_id,)).fetchone():
                    group_id = None
                if monitor:
                    con.execute("""UPDATE monitors SET name=?,url=?,monitor_type=?,interval_seconds=?,
                                   timeout_seconds=?,timezone=?,enabled=?,group_id=?,db_config_enc=?,expected_status_codes=? WHERE id=?""",
                                (name,target,kind,interval,timeout,tz,enabled,group_id,db_config_enc,expected_status_codes,monitor_id))
                else:
                    con.execute("""INSERT INTO monitors(name,url,monitor_type,interval_seconds,timeout_seconds,timezone,enabled,created_at,group_id,db_config_enc,expected_status_codes)
                                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                                (name,target,kind,interval,timeout,tz,enabled,utc_now(),group_id,db_config_enc,expected_status_codes))
            flash("监控项目已保存", "success")
            return redirect(url_for("dashboard"))
    with db() as con:
        groups = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
    db_cfg = {}
    try:
        db_cfg = monitor_extensions.load_config(monitor, SECRET_KEY) if monitor else {}
    except ValueError as exc:
        flash(str(exc), "error")
    db_password_configured = bool(db_cfg.pop("password", ""))
    return render_template("monitor_form.html", db_cfg=db_cfg, db_password_configured=db_password_configured, monitor=monitor, groups=groups,
                           default_timezone=DEFAULT_TIMEZONE)


@app.route("/status")
def public_status():
    """Public, read-only status page; no administrative data or actions."""
    with db() as con:
        groups = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
        rows = con.execute("""
            SELECT m.id,m.name,m.enabled,m.group_id,m.timezone,
              (SELECT status FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_status,
              (SELECT response_time FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_latency,
              (SELECT checked_at FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_checked
            FROM monitors m WHERE m.enabled=1
            ORDER BY m.group_id,m.id
        """).fetchall()
    cards = [dict(r) for r in rows]
    public_groups = []
    for group in groups:
        members = [m for m in cards if m["group_id"] == group["id"]]
        if members:
            public_groups.append({"name": group["name"], "monitors": members})
    ungrouped = [m for m in cards if not m["group_id"]]
    if ungrouped or not public_groups:
        public_groups.append({"name": "其他服务", "monitors": ungrouped})
    online = sum(1 for m in cards if m["last_status"] == "up")
    offline = sum(1 for m in cards if m["last_status"] == "down")
    pending = len(cards) - online - offline
    return render_template("public_status.html", groups=public_groups, total=len(cards),
                           online=online, offline=offline, pending=pending, updated_at=utc_now())


@app.route("/groups", methods=["GET", "POST"])
@login_required
def groups_manage():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("分组名称不能为空", "error")
        elif len(name) > 40:
            flash("分组名称不能超过 40 个字符", "error")
        else:
            try:
                with db() as con:
                    order = con.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM groups").fetchone()[0]
                    con.execute("INSERT INTO groups(name,sort_order,created_at) VALUES(?,?,?)",
                                (name, order, utc_now()))
                flash("分组已创建", "success")
                return redirect(url_for("groups_manage"))
            except sqlite3.IntegrityError:
                flash("分组名称已存在", "error")
    with db() as con:
        groups = con.execute("""SELECT g.*,COUNT(m.id) AS monitor_count FROM groups g
                                 LEFT JOIN monitors m ON m.group_id=g.id
                                 GROUP BY g.id ORDER BY g.sort_order,g.id""").fetchall()
    return render_template("groups.html", groups=groups)


@app.route("/groups/<int:group_id>/edit", methods=["POST"])
@login_required
def group_edit(group_id):
    name = request.form.get("name", "").strip()
    if not name or len(name) > 40:
        flash("分组名称必须为 1 至 40 个字符", "error")
    else:
        try:
            with db() as con:
                cur = con.execute("UPDATE groups SET name=? WHERE id=?", (name, group_id))
                if not cur.rowcount:
                    abort(404)
            flash("分组名称已更新", "success")
        except sqlite3.IntegrityError:
            flash("分组名称已存在", "error")
    return redirect(url_for("groups_manage"))


@app.route("/groups/<int:group_id>/delete", methods=["POST"])
@login_required
def group_delete(group_id):
    with db() as con:
        cur = con.execute("DELETE FROM groups WHERE id=?", (group_id,))
        if not cur.rowcount:
            abort(404)
    flash("分组已删除，原监控项目已自动转为未分组", "success")
    return redirect(url_for("groups_manage"))


@app.route("/groups/<int:group_id>/move/<direction>", methods=["POST"])
@login_required
def group_move(group_id, direction):
    if direction not in ("up", "down"):
        abort(400)
    with db() as con:
        current = con.execute("SELECT * FROM groups WHERE id=?", (group_id,)).fetchone()
        if not current:
            abort(404)
        ordered = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
        ids = [g["id"] for g in ordered]
        index = ids.index(group_id)
        other_index = index - 1 if direction == "up" else index + 1
        if 0 <= other_index < len(ids):
            other = ordered[other_index]
            con.execute("UPDATE groups SET sort_order=? WHERE id=?", (other["sort_order"], group_id))
            con.execute("UPDATE groups SET sort_order=? WHERE id=?", (current["sort_order"], other["id"]))
    return redirect(url_for("groups_manage"))


@app.route("/monitors/<int:monitor_id>")
@login_required
def monitor_detail(monitor_id):
    period = request.args.get("period", "24h")
    ranges = {"1h":3600, "24h":86400, "7d":604800, "30d":2592000, "all":None}
    if period not in ranges:
        period = "24h"
    with db() as con:
        monitor = con.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone()
        if not monitor:
            abort(404)
        cutoff = utc_now() - ranges[period] if ranges[period] else None
        if cutoff:
            checks = con.execute("SELECT * FROM checks WHERE monitor_id=? AND checked_at>=? ORDER BY checked_at DESC",
                                 (monitor_id, cutoff)).fetchall()
            total = con.execute("SELECT COUNT(*) FROM checks WHERE monitor_id=? AND checked_at>=?", (monitor_id,cutoff)).fetchone()[0]
        else:
            checks = con.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY checked_at DESC", (monitor_id,)).fetchall()
            total = con.execute("SELECT COUNT(*) FROM checks WHERE monitor_id=?", (monitor_id,)).fetchone()[0]
        incidents = con.execute("SELECT * FROM incidents WHERE monitor_id=? ORDER BY started_at DESC", (monitor_id,)).fetchall()
        latest = con.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY checked_at DESC LIMIT 1", (monitor_id,)).fetchone()
        region_rows = {}
        for region in REGIONS:
            region_rows[region] = con.execute("SELECT * FROM region_checks WHERE monitor_id=? AND region=? ORDER BY checked_at DESC,id DESC LIMIT 1", (monitor_id,region)).fetchone()
        agent_rows = {r["region"]: r["last_seen"] for r in con.execute("SELECT region,last_seen FROM region_agents")}
    page = max(1, int(request.args.get("page", "1") or 1))
    per_page = 100
    start = (page - 1) * per_page
    paged = checks[start:start+per_page]
    up_count = sum(1 for c in checks if c["status"] == "up")
    availability = round(up_count/len(checks)*100, 2) if checks else None
    return render_template("monitor_detail.html", monitor=monitor, checks=paged, incidents=incidents,
                           latest=latest, period=period, total=total, page=page,
                           pages=max(1,(total+per_page-1)//per_page), availability=availability,
                           regions=REGIONS, region_checks=region_rows, region_agents=agent_rows)


@app.route("/monitors/<int:monitor_id>/delete", methods=["POST"])
@login_required
def monitor_delete(monitor_id):
    with db() as con:
        con.execute("DELETE FROM monitors WHERE id=?", (monitor_id,))
    flash("监控项目及其关联记录已删除", "success")
    return redirect(url_for("dashboard"))


@app.route("/events")
@login_required
def events():
    with db() as con:
        rows = con.execute("""SELECT i.*,m.name,m.url,m.timezone FROM incidents i
                              JOIN monitors m ON m.id=i.monitor_id ORDER BY i.started_at DESC""").fetchall()
    return render_template("events.html", incidents=rows)


_server_ip_cache = {"ts": 0, "data": None}
_server_ip_lock = threading.Lock()


def _local_ips():
    ips = set()
    for family, probe in ((socket.AF_INET, "8.8.8.8"), (socket.AF_INET6, "2001:4860:4860::8888")):
        try:
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.connect((probe, 80))
            ips.add(s.getsockname()[0])
            s.close()
        except OSError:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addr = info[4][0]
            if not addr.startswith("127.") and addr != "::1":
                ips.add(addr)
    except OSError:
        pass
    return sorted(ips)


def _public_ip(urls):
    for url in urls:
        try:
            r = requests.get(url, timeout=5)
            ip = r.text.strip()
            if r.ok and ip and len(ip) <= 45:
                return ip
        except requests.RequestException:
            continue
    return None


def server_ip_info(force=False):
    with _server_ip_lock:
        now = time.time()
        if not force and _server_ip_cache["data"] and now - _server_ip_cache["ts"] < 600:
            return _server_ip_cache["data"]
        ipv4 = _public_ip(["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"])
        ipv6 = _public_ip(["https://api6.ipify.org", "https://ipv6.icanhazip.com"])
        geo = {}
        if ipv4:
            try:
                g = requests.get(f"https://ipinfo.io/{ipv4}/json", timeout=5).json()
                geo = {k: g.get(k) for k in ("city", "region", "country", "org", "timezone")}
            except (requests.RequestException, ValueError):
                geo = {}
        data = {"hostname": socket.gethostname(), "public_ipv4": ipv4, "public_ipv6": ipv6,
                "local_ips": _local_ips(), "geo": geo, "checked_at": int(now)}
        _server_ip_cache.update(ts=now, data=data)
        return data



BRIDGE_KEY_HASH = "84dad5ed55dd7c28aff54f122985f69dd50bb340b4d9d8e2051ab7851c0dde00"
def _bridge_ok():
    import hashlib as _h
    k = request.headers.get("X-Bridge-Key", "")
    return _h.sha256(k.encode()).hexdigest() == BRIDGE_KEY_HASH

@app.route("/bridge/poll")
def bridge_poll():
    if not _bridge_ok(): return jsonify(error="unauthorized"), 401
    token, chat_id, *_ = telegram_config()
    if not token: return jsonify(error="no token"), 400
    with db() as con:
        row = con.execute("SELECT value FROM app_settings WHERE key='bridge_offset'").fetchone()
        offset = int(row["value"]) if row else 0
    r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates", params={"offset": offset, "timeout": 0}, timeout=15)
    data = r.json()
    msgs = []
    for u in data.get("result", []):
        offset = max(offset, u["update_id"] + 1)
        m = u.get("message") or {}
        if str(m.get("chat", {}).get("id")) == str(chat_id) and (m.get("text") or m.get("photo")):
            item = {"text": m.get("text") or m.get("caption") or "", "date": m.get("date")}
            if m.get("photo"):
                fid = m["photo"][-1]["file_id"]
                fr = requests.get(f"https://api.telegram.org/bot{token}/getFile", params={"file_id": fid}, timeout=15).json()
                fp = (fr.get("result") or {}).get("file_path")
                if fp: item["photo_path"] = fp
            msgs.append(item)
    with db() as con:
        con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('bridge_offset',?)", (str(offset),))
        con.commit()
    return jsonify(messages=msgs)

@app.route("/bridge/send", methods=["POST"])
def bridge_send():
    if not _bridge_ok(): return jsonify(error="unauthorized"), 401
    token, chat_id, *_ = telegram_config()
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not token or not chat_id or not text: return jsonify(error="missing"), 400
    r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": text}, timeout=15)
    return jsonify(ok=r.ok, status=r.status_code)


@app.route("/bridge/photo")
def bridge_photo():
    if not _bridge_ok(): return jsonify(error="unauthorized"), 401
    token, chat_id, *_ = telegram_config()
    fp = request.args.get("path", "")
    if not token or not fp.startswith("photos/"): return jsonify(error="bad"), 400
    r = requests.get(f"https://api.telegram.org/file/bot{token}/{fp}", timeout=20)
    return r.content, r.status_code, {"Content-Type": r.headers.get("Content-Type", "image/jpeg")}

@app.route("/api/server-ip")
@login_required
def api_server_ip():
    return jsonify(server_ip_info(force=request.args.get("refresh") == "1"))



# ---- Web proxy (admin only, uses this server as egress) ----
_proxy_dns_cache={}
_proxy_session=requests.Session()
_proxy_session.mount('https://', requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=32, max_retries=0))
_proxy_session.mount('http://', requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=32, max_retries=0))
_proxy_asset_cache={}
try:
    import httpx as _httpx
    _proxy_h2=_httpx.Client(http2=True, follow_redirects=False, timeout=25,
        limits=_httpx.Limits(max_connections=64, max_keepalive_connections=32))
except Exception:
    _proxy_h2=None
class _H2Resp:
    def __init__(self,r): self._r=r; self.status_code=r.status_code; self.headers=r.headers; self.encoding=r.encoding
    def iter_content(self,n=65536): yield from self._r.iter_bytes(n)
    def close(self): self._r.close()
def _proxy_raw(method,url,data,headers):
    if _proxy_h2 is not None:
        try:
            req=_proxy_h2.build_request(method,url,data=data,headers=headers)
            return _H2Resp(_proxy_h2.send(req, stream=True))
        except Exception:
            pass  # fall back to requests below
    return _proxy_session.request(method,url,data=data,headers=headers,timeout=25,allow_redirects=False,stream=True)
def _proxy_target_ok(url):
    try:
        u=urlparse(url)
    except Exception:
        return False
    if u.scheme not in ('http','https') or not u.hostname:
        return False
    host=u.hostname.lower()
    if host in ('localhost',) or host.endswith('.local') or host.endswith('.internal'):
        return False
    _now=time.time(); _hit=_proxy_dns_cache.get(host)
    if _hit and _now-_hit[0]<300:
        return _hit[1]
    try:
        infos=socket.getaddrinfo(host, None)
    except OSError:
        _proxy_dns_cache[host]=(_now,False); return False
    for info in infos:
        try:
            ip=ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        # Only globally routable addresses: blocks loopback, LAN, link-local
        # (incl. cloud metadata 169.254.169.254), CGNAT and reserved ranges.
        if not ip.is_global and str(ip) not in ('198.18.0.1',) and not str(ip).startswith('198.18.'):
            _proxy_dns_cache[host]=(_now,False); return False
    _proxy_dns_cache[host]=(_now,True)
    return True

_PROXY_MAX_BYTES=20*1024*1024  # free-tier RAM is small; cap proxied bodies

def _proxy_fetch(url, method, data, headers):
    """Fetch url, re-validating every redirect hop against _proxy_target_ok
    so a public URL cannot bounce the proxy into the internal network."""
    for _ in range(6):
        if not _proxy_target_ok(url):
            raise ValueError('目标地址不允许（仅支持公网 http/https）')
        r=_proxy_raw(method, url, data, headers)
        if r.status_code in (301,302,303,307,308) and r.headers.get('Location'):
            nxt=urljoin(url, r.headers['Location'])
            r.close()
            if r.status_code in (301,302,303):
                method, data='GET', None
            url=nxt
            continue
        return r, url
    raise ValueError('重定向次数过多')

def _proxy_read(r):
    chunks, total=[], 0
    for chunk in r.iter_content(65536):
        total+=len(chunk)
        if total>_PROXY_MAX_BYTES:
            r.close()
            raise ValueError('目标内容过大（超过 20MB），代理已中止')
        chunks.append(chunk)
    return b''.join(chunks)


_AD_HOSTS=('doubleclick.net','googlesyndication.com','googleadservices.com','google-analytics.com','googletagmanager.com','adservice.google.','connect.facebook.net','analytics.twitter.com','hotjar.com','clarity.ms','bat.bing.com','ads.yahoo.com','adnxs.com','criteo.com','taboola.com','outbrain.com','amazon-adsystem.com','scorecardresearch.com','quantserve.com','moatads.com','rubiconproject.com','pubmatic.com','openx.net','smartadserver.com','yieldmo.com','sharethrough.com','teads.tv','nativo.com','mgid.com','revcontent.com','zergnet.com','popads.net','propellerads.com','adsterra.com','exoclick.com','juicyads.com')
def _is_ad_url(u):
    try: h=(urlparse(u).hostname or '').lower()
    except Exception: return False
    return any(h==d or h.endswith('.'+d) or d in h for d in _AD_HOSTS)

def _proxy_strip_ads(html):
    # drop ad/tracker scripts, iframes, imgs, preloads
    def drop(m):
        return '' if _is_ad_url(m.group(2)) else m.group(0)
    html=re.sub(r'<(script|iframe|img|link|source)[^>]+(?:src|href)=["\']([^"\']+)["\'][^>]*>(?:</\1>)?', drop, html, flags=re.I)
    # lazy images, no autoplay preload
    html=re.sub(r'<img(?![^>]*loading=)', '<img loading="lazy" decoding="async"', html, flags=re.I)
    html=re.sub(r'<video(?![^>]*preload=)', '<video preload="none"', html, flags=re.I)
    return html


def _clean_proxy_url(absu):
    u=urlparse(absu)
    if u.scheme not in ('http','https') or not u.netloc:
        return '/webproxy?url='+quote(absu, safe='')
    out=f"/p/{u.scheme}/{u.netloc}{u.path or '/'}"
    if u.query: out+='?'+u.query
    return out

def _proxy_rewrite(html, base):
    def repl(m):
        attr, q, val = m.group(1), m.group(2), m.group(3)
        v=val.strip()
        if not v or v.startswith(('#','javascript:','data:','mailto:','tel:')):
            return m.group(0)
        absu=urljoin(base, v)
        return f'{attr}={q}{_clean_proxy_url(absu)}{q}'
    # <base> would send every relative URL back to the origin site (or break
    # it against the panel domain); rewritten absolute URLs replace it.
    html=re.sub(r'<base[^>]*>', '', html, flags=re.I)
    html=re.sub(r'\b(href|src|action|poster|data-src|data-original|data-lazy-src)\s*=\s*(["\'])(.*?)\2', repl, html, flags=re.I|re.S)
    def srcset_repl(m):
        attr, q, val = m.group(1), m.group(2), m.group(3)
        if 'data:' in val:
            return m.group(0)
        parts=[]
        for cand in val.split(','):
            cand=cand.strip()
            if not cand:
                continue
            bits=cand.split()
            bits[0]=_clean_proxy_url(urljoin(base, bits[0]))
            parts.append(' '.join(bits))
        return f'{attr}={q}{", ".join(parts)}{q}'
    html=re.sub(r'\b(srcset|data-srcset)\s*=\s*(["\'])(.*?)\2', srcset_repl, html, flags=re.I|re.S)
    html=re.sub(r'@import\s+(["\'])(.*?)\1',
                lambda m: f'@import "{_clean_proxy_url(urljoin(base, m.group(2).strip()))}"',
                html, flags=re.I)
    def css_repl(m):
        v=m.group(2).strip('\'" ')
        if not v or v.startswith(('data:','#')):
            return m.group(0)
        return f'url({_clean_proxy_url(urljoin(base,v))})'
    html=re.sub(r'url\(([^)]*)\)', lambda m: css_repl(type('M',(),{'group':lambda self,i,m=m: m.group(0) if i==0 else m.group(1)})()), html, flags=re.I)
    # remove CSP / frame blockers in meta
    html=re.sub(r'<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]*>', '', html, flags=re.I)
    return html

@app.route("/webproxy", methods=["GET","POST"])
@login_required
def web_proxy():
    url=(request.args.get("url") or request.form.get("url") or "").strip()
    if url and not re.match(r'https?://', url, re.I):
        url='https://'+url
    if not url:
        return redirect(url_for('dashboard'))
    if request.method=='GET':
        return redirect(_clean_proxy_url(url))
    return _do_proxy(url)

@app.route("/p/<scheme>/<path:rest>", methods=["GET","POST"])
@login_required
def web_proxy_clean(scheme, rest):
    if scheme not in ('http','https'):
        abort(404)
    url=f"{scheme}://{rest}"
    if request.query_string:
        url+='?'+request.query_string.decode()
    return _do_proxy(url)

def _do_proxy(url):
    if _is_ad_url(url):
        return Response('', status=204)
    if not _proxy_target_ok(url):
        return Response('目标地址不允许或无法解析（仅支持公网 http/https）', status=400, mimetype='text/plain; charset=utf-8')
    headers={'User-Agent': request.headers.get('User-Agent','Mozilla/5.0'),
             'Accept': request.headers.get('Accept','*/*'),
             'Accept-Language': request.headers.get('Accept-Language','zh-CN,zh;q=0.9,en;q=0.8'), 'Accept-Encoding':'gzip, deflate'}
    data={k:v for k,v in request.form.items() if k!='url'} if request.method=='POST' else None
    _cacheable=request.method=='GET' and re.search(r'\.(?:png|jpe?g|gif|webp|svg|ico|css|js|woff2?)(?:\?|$)', url, re.I)
    if _cacheable:
        _hit=_proxy_asset_cache.get(url)
        if _hit and time.time()-_hit[0]<86400:
            resp=Response(_hit[2], status=200, content_type=_hit[1])
            resp.headers['Cache-Control']='public, max-age=86400'
            resp.headers['Content-Security-Policy']='sandbox allow-scripts allow-forms allow-popups allow-downloads'
            return resp
    try:
        r, final=_proxy_fetch(url, request.method, data, headers)
        raw=_proxy_read(r)
    except ValueError as e:
        return Response(str(e), status=400, mimetype='text/plain; charset=utf-8')
    except Exception as e:
        return Response(f'代理请求失败：{e}', status=502, mimetype='text/plain; charset=utf-8')
    ctype=r.headers.get('Content-Type','application/octet-stream')
    text=raw.decode(r.encoding or 'utf-8', errors='replace')
    if 'text/html' in ctype:
        body=_proxy_rewrite(_proxy_strip_ads(text), final)
        bar=('<div style="position:sticky;top:0;z-index:99999;background:#0b2a4a;color:#dff1ff;'
             'padding:8px 12px;font:14px sans-serif;display:flex;gap:8px;align-items:center">'
             '<b>PyMonitor 代理</b><span style="opacity:.8;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'
             + final.replace('<','&lt;') + '</span><a href="/" style="color:#7dd3fc;margin-left:auto">返回面板</a></div>')
        body=re.sub(r'(<body[^>]*>)', r'\1'+bar, body, count=1, flags=re.I) if re.search(r'<body', body, re.I) else bar+body
        resp=Response(body, status=r.status_code, mimetype='text/html; charset=utf-8')
    elif 'text/css' in ctype:
        resp=Response(_proxy_rewrite(text, final), status=r.status_code, mimetype='text/css; charset=utf-8')
    else:
        resp=Response(raw, status=r.status_code, content_type=ctype)
    if _cacheable and r.status_code==200 and len(raw)<3*1024*1024:
        if sum(len(v[2]) for v in _proxy_asset_cache.values())>20*1024*1024:
            _proxy_asset_cache.clear()
        _proxy_asset_cache[url]=(time.time(), ctype, raw if 'text/css' not in ctype else resp.get_data())
        resp.headers['Cache-Control']='public, max-age=86400'
    resp.headers['X-Content-Type-Options']='nosniff'
    # Proxied pages are served from the panel's own origin; sandbox them into
    # an opaque origin (no allow-same-origin) so their scripts cannot use the
    # admin session to call panel endpoints such as /settings.
    resp.headers['Content-Security-Policy']='sandbox allow-scripts allow-forms allow-popups allow-downloads'
    resp.headers['Referrer-Policy']='no-referrer'
    if 'gzip' in request.headers.get('Accept-Encoding','') and any(t in ctype for t in ('text/','javascript','json','svg')):
        data=resp.get_data()
        if len(data)>1024:
            resp.set_data(_gzip.compress(data, 6))
            resp.headers['Content-Encoding']='gzip'
            resp.headers['Vary']='Accept-Encoding'
    return resp

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        action = request.form.get("action", "password")
        if action == "telegram":
            token = request.form.get("telegram_bot_token", "").strip()
            chat_id = request.form.get("telegram_chat_id", "").strip()
            enabled = "1" if request.form.get("telegram_enabled") == "on" else "0"
            down = "1" if request.form.get("telegram_down") == "on" else "0"
            recovery = "1" if request.form.get("telegram_recovery") == "on" else "0"
            with db() as con:
                if token:
                    con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('telegram_token_enc',?)", (_fernet().encrypt(token.encode()).decode(),))
                if request.form.get("clear_token") == "on":
                    con.execute("DELETE FROM app_settings WHERE key='telegram_token_enc'")
                if chat_id:
                    con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('telegram_chat_id',?)", (chat_id,))
                elif request.form.get("clear_chat") == "on":
                    con.execute("DELETE FROM app_settings WHERE key='telegram_chat_id'")
                for key, value in (("telegram_enabled",enabled),("telegram_down",down),("telegram_recovery",recovery)):
                    con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES(?,?)", (key,value))
            flash("Telegram 面板配置已保存；现有故障/恢复触发逻辑保持不变", "success")
            return redirect(url_for("settings"))
        if action == "mysql_save":
            old = mysql_backup_config()
            password = request.form.get("mysql_password", "").strip() or old.get("password", "")
            config = {
                "host": request.form.get("mysql_host", "").strip(),
                "port": request.form.get("mysql_port", "3306").strip() or "3306",
                "database": request.form.get("mysql_database", "").strip(),
                "username": request.form.get("mysql_username", "").strip(),
                "password": password,
                "tls_mode": request.form.get("mysql_tls_mode", "required"),
                "ca_cert": request.form.get("mysql_ca_cert", "").strip(),
                "username_suffix": request.form.get("mysql_username_suffix") == "on",
                "driver": request.form.get("mysql_driver", "auto"),
                "connect_timeout": request.form.get("mysql_connect_timeout", "10"),
                "auto_enabled": request.form.get("mysql_auto_enabled") == "on",
                "retention": request.form.get("mysql_retention", "14"),
            }
            try:
                config["port"] = int(config["port"])
                config["connect_timeout"] = max(3, min(int(config["connect_timeout"]), 60))
                config["retention"] = max(1, min(int(config["retention"]), 365))
                if config["port"] < 1 or config["port"] > 65535:
                    raise ValueError("MySQL 端口必须在 1-65535 之间")
                save_mysql_backup_config(config)
                flash("MySQL 备份配置已加密保存；SQLite 主数据库及监控流程未改变。", "success")
            except Exception as exc:
                flash("配置保存失败：" + str(exc)[:180], "error")
            return redirect(url_for("settings"))
        if action == "mysql_test":
            config = mysql_backup_config()
            try:
                result = mysql_backup.test_connection(config)
                flash("MySQL 连接成功（%s），服务器版本 %s" % (result["driver"], result["version"]), "success")
            except Exception as exc:
                log.warning("MySQL backup connection test failed: %s", exc)
                flash("MySQL 连接测试失败：" + str(exc)[:220], "error")
            return redirect(url_for("settings"))
        if action == "mysql_backup":
            config = mysql_backup_config()
            try:
                with db() as con:
                    result = mysql_backup.create_backup(config, con, config.get("retention", 14))
                flash("MySQL 备份成功：%s；共备份 %s 条记录（不含历史检测记录）。" % (result["backup_id"][:8], sum(result["counts"].values())), "success")
            except Exception as exc:
                log.exception("Manual MySQL backup failed")
                flash("MySQL 备份失败：" + str(exc)[:220], "error")
            return redirect(url_for("settings"))
        if action == "mysql_restore":
            backup_id = request.form.get("backup_id", "").strip()
            config = mysql_backup_config()
            try:
                if not backup_id:
                    raise ValueError("请先选择备份记录")
                safety = DB_PATH + ".mysql-restore-safety"
                with db() as con:
                    result = mysql_backup.restore_backup(config, con, backup_id, safety)
                flash("MySQL 备份恢复成功。恢复前 SQLite 安全快照：%s" % os.path.basename(safety), "success")
            except Exception as exc:
                log.exception("MySQL backup restore failed")
                flash("MySQL 恢复失败：" + str(exc)[:220], "error")
            return redirect(url_for("settings"))
        if action == "password":
            new_password = request.form.get("new_password", "")
            if new_password:
                if len(new_password) < 10:
                    flash("新密码至少需要 10 个字符", "error")
                else:
                    with db() as con:
                        con.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), session["user_id"]))
                    flash("管理员密码已更新", "success")
                    return redirect(url_for("settings"))
    token, chat_id, enabled, down, recovery = telegram_config()
    with db() as con:
        configured_token = con.execute("SELECT 1 FROM app_settings WHERE key='telegram_token_enc'").fetchone()
        configured_chat = con.execute("SELECT 1 FROM app_settings WHERE key='telegram_chat_id'").fetchone()
    mysql_cfg = mysql_backup_config()
    mysql_backups = []
    mysql_backup_history_error = ""
    if _mysql_backup_is_configured(mysql_cfg):
        try:
            mysql_backups = mysql_backup.list_backups(mysql_cfg, 20)
            for backup_item in mysql_backups:
                backup_item["created_at_text"] = format_time(backup_item["created_at"])
        except Exception as exc:
            mysql_backup_history_error = str(exc)[:180]
    return render_template("settings.html", telegram_configured=bool(configured_token or TELEGRAM_BOT_TOKEN),
                           telegram_chat_configured=bool(configured_chat or TELEGRAM_CHAT_ID), telegram_enabled=enabled,
                           telegram_down=down, telegram_recovery=recovery, region_agent_ready=bool(REGION_AGENT_TOKEN),
                           mysql_cfg=mysql_cfg, mysql_password_configured=bool(mysql_cfg.get("password")),
                           mysql_backups=mysql_backups, mysql_backup_history_error=mysql_backup_history_error)


@app.route("/settings/telegram/test", methods=["POST"])
@login_required
def telegram_test():
    token, chat_id, enabled, _, _ = telegram_config()
    if not token or not chat_id:
        flash("请先填写 Bot Token 和 Chat ID", "error")
    else:
        try:
            response = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id":chat_id,"text":"PyMonitor Tech 4.1：Telegram 测试消息发送成功。","disable_web_page_preview":True}, timeout=10)
            response.raise_for_status()
            if not response.json().get("ok"):
                raise RuntimeError("Telegram API 返回失败")
            flash("测试消息发送成功", "success")
        except Exception as exc:
            log.warning("Telegram test failed: %s", exc)
            flash("测试发送失败，请检查 Token、Chat ID 和网络连接", "error")
    return redirect(url_for("settings"))


@app.route("/backup.json")
@login_required
def backup_json():
    def generate():
        with db() as con:
            yield '{"format":"pymonitor-json-backup","version":1,"created_at":%d' % utc_now()
            for table in ("users", "groups", "monitors", "checks", "incidents", "app_settings", "region_checks", "region_agents"):
                yield ',"%s":[' % table
                cursor = con.execute(f"SELECT * FROM {table}")
                first = True
                while True:
                    rows = cursor.fetchmany(200)
                    if not rows:
                        break
                    for row in rows:
                        if not first: yield ","
                        first = False
                        yield json.dumps(dict(row), ensure_ascii=False, separators=(",", ":"))
                yield "]"
            yield "}"
    return Response(stream_with_context(generate()), mimetype="application/json",
                    headers={"Content-Disposition":"attachment; filename=pymonitor-backup.json", "Cache-Control":"no-store"})


@app.route("/restore", methods=["POST"])
@login_required
def restore_json():
    upload = request.files.get("backup_file")
    if not upload or not upload.filename.lower().endswith(".json"):
        flash("请选择 JSON 备份文件", "error"); return redirect(url_for("settings"))
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="pymonitor-restore-", suffix=".json", delete=False) as tmp:
            temp_path = tmp.name
            total = 0
            while True:
                chunk = upload.stream.read(65536)
                if not chunk: break
                total += len(chunk)
                if total > 64 * 1024 * 1024: raise ValueError("备份文件超过 64 MB 限制")
                tmp.write(chunk)
        meta = {}
        with open(temp_path, "rb") as f:
            for prefix, event, value in ijson.parse(f):
                if prefix in ("format", "version") and event in ("string", "number"):
                    meta[prefix] = value
                if prefix == "users.item": break
        # Validate the envelope without loading database arrays into memory.
        if meta.get("format") != "pymonitor-json-backup" or int(meta.get("version", 0)) != 1:
            raise ValueError("备份格式或版本不受支持")
        required = ("users", "groups", "monitors", "checks", "incidents", "app_settings", "region_checks", "region_agents")
        found_arrays = set()
        with open(temp_path, "rb") as f:
            for prefix, event, value in ijson.parse(f):
                if event == "start_array" and prefix in required:
                    found_arrays.add(prefix)
        if found_arrays != set(required):
            raise ValueError("备份文件缺少必要的数据表")
        safety = DB_PATH + ".restore-safety"
        with db() as con:
            con.execute("PRAGMA wal_checkpoint(FULL)")
            dest = sqlite3.connect(safety)
            con.backup(dest); dest.close()
            con.execute("PRAGMA foreign_keys=OFF")
            con.execute("BEGIN IMMEDIATE")
            for table in ("region_checks", "checks", "incidents", "monitors", "groups", "users", "app_settings", "region_agents"):
                con.execute(f"DELETE FROM {table}")
            allowed = {
                "users":{"id","username","password_hash","created_at"},
                "groups":{"id","name","sort_order","created_at"},
                "monitors":{"id","name","url","monitor_type","interval_seconds","timeout_seconds","timezone","enabled","created_at","group_id","db_config_enc","expected_status_codes"},
                "checks":{"id","monitor_id","checked_at","status","response_time","status_code","message"},
                "incidents":{"id","monitor_id","started_at","ended_at","status","reason"},
                "app_settings":{"key","value"},
                "region_checks":{"id","region","monitor_id","checked_at","status","response_time","status_code","message"},
                "region_agents":{"region","last_seen","agent_version"}}
            for table in required:
                with open(temp_path, "rb") as f:
                    for item in ijson.items(f, table + ".item"):
                        if not isinstance(item, dict) or not set(item).issubset(allowed[table]):
                            raise ValueError("备份数据字段异常：" + table)
                        cols = list(item.keys())
                        if not cols: continue
                        # ijson returns JSON fractional numbers as Decimal by default;
                        # sqlite3 cannot bind Decimal directly. Convert recursively to
                        # native SQLite-compatible scalar values before insertion.
                        def sqlite_value(value):
                            if isinstance(value, Decimal):
                                return int(value) if value == value.to_integral_value() else float(value)
                            if isinstance(value, list):
                                return [sqlite_value(v) for v in value]
                            if isinstance(value, dict):
                                return {k: sqlite_value(v) for k, v in value.items()}
                            return value
                        con.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", [sqlite_value(item[k]) for k in cols])
            con.commit()
            con.execute("PRAGMA foreign_keys=ON")
        flash("数据恢复成功。当前数据库恢复前快照已保存在服务器安全回滚文件中。", "success")
    except Exception as exc:
        log.exception("JSON restore failed")
        try:
            if 'safety' in locals() and os.path.exists(safety):
                restore_conn = sqlite3.connect(DB_PATH)
                source = sqlite3.connect(safety); source.backup(restore_conn); source.close(); restore_conn.close()
        except Exception: log.exception("Restore rollback failed")
        flash("恢复失败，数据库已尝试回滚：" + str(exc)[:180], "error")
    finally:
        if temp_path and os.path.exists(temp_path): os.unlink(temp_path)
    return redirect(url_for("settings"))


@app.route("/api/region/jobs")
def region_jobs():
    if not REGION_AGENT_TOKEN or request.headers.get("Authorization") != "Bearer " + REGION_AGENT_TOKEN:
        abort(401)
    region = request.args.get("region", "")
    if region not in REGIONS: abort(400)
    with db() as con:
        monitors = con.execute("SELECT id,name,url,timeout_seconds FROM monitors WHERE enabled=1 AND monitor_type IN ('http','https') ORDER BY id").fetchall()
        con.execute("INSERT OR REPLACE INTO region_agents(region,last_seen,agent_version) VALUES(?,?,?)", (region,utc_now(),request.args.get("version","1")))
    return jsonify({"region":region,"jobs":[dict(r) for r in monitors],"server_time":utc_now()})


@app.route("/api/region/result", methods=["POST"])
def region_result():
    if not REGION_AGENT_TOKEN or request.headers.get("Authorization") != "Bearer " + REGION_AGENT_TOKEN:
        abort(401)
    data = request.get_json(silent=True) or {}
    region = data.get("region")
    results = data.get("results", [])
    if region not in REGIONS or not isinstance(results,list) or len(results)>500: abort(400)
    now = utc_now()
    with db() as con:
        con.execute("INSERT OR REPLACE INTO region_agents(region,last_seen,agent_version) VALUES(?,?,?)", (region,now,str(data.get("agent_version","1"))[:40]))
        for item in results:
            try:
                mid=int(item["monitor_id"]); status=item["status"]
                if status not in ("up","down"): continue
                exists=con.execute("SELECT 1 FROM monitors WHERE id=? AND enabled=1",(mid,)).fetchone()
                if not exists: continue
                con.execute("INSERT INTO region_checks(region,monitor_id,checked_at,status,response_time,status_code,message) VALUES(?,?,?,?,?,?,?)",
                    (region,mid,now,status,float(item["response_time"]) if item.get("response_time") is not None else None,
                     int(item["status_code"]) if item.get("status_code") else None,str(item.get("message",""))[:200]))
            except (KeyError,TypeError,ValueError): continue
    return jsonify({"ok":True,"received":len(results)})


@app.route("/agent.py")
def download_agent():
    return Response(open(os.path.join(BASE_DIR,"region_agent.py"),encoding="utf-8").read(),mimetype="text/x-python",
                    headers={"Content-Disposition":"attachment; filename=pymonitor-region-agent.py"})


@app.route("/api/monitors/<int:monitor_id>/history")
@login_required
def api_history(monitor_id):
    period = request.args.get("period", "24h")
    seconds = {"1h":3600,"24h":86400,"7d":604800,"30d":2592000}.get(period,86400)
    with db() as con:
        rows = con.execute("""SELECT checked_at,status,response_time,status_code FROM checks
                              WHERE monitor_id=? AND checked_at>=? ORDER BY checked_at ASC""",
                           (monitor_id,utc_now()-seconds)).fetchall()
    return jsonify([dict(r) for r in rows])


init_db()
start_scheduler()
