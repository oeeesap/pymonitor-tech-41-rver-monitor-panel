"""MySQL/MariaDB and safe ICMP probes for the standalone Python app."""
import base64
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
import subprocess
import time
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken

DATABASE_TYPES = {"mysql", "mariadb"}

DEFAULT_EXPECTED_STATUS_CODES = "200-399"


def parse_expected_status_codes(value):
    """Normalize an expected-status-code rule such as '200,201,301-302,2xx'.

    Returns the normalized rule string. Raises ValueError with a user-facing
    message when the rule is empty or contains an invalid token.
    """
    raw = str(value or "").strip()
    if not raw:
        return DEFAULT_EXPECTED_STATUS_CODES
    tokens = [t for t in re.split(r"[\s,，;；]+", raw) if t]
    normalized = []
    for token in tokens:
        token = token.lower()
        if re.fullmatch(r"[1-5]xx", token):
            start = int(token[0]) * 100
            item = f"{start}-{start + 99}"
        elif re.fullmatch(r"\d{3}", token):
            code = int(token)
            if not 100 <= code <= 599:
                raise ValueError(f"有效状态码无效：{token}，状态码应在 100-599 之间")
            item = token
        else:
            match = re.fullmatch(r"(\d{3})-(\d{3})", token)
            if not match:
                raise ValueError(f"有效状态码格式无效：{token}，例如 200,201,301-302 或 200-399")
            start, end = int(match.group(1)), int(match.group(2))
            if not (100 <= start <= 599 and 100 <= end <= 599) or start > end:
                raise ValueError(f"有效状态码范围无效：{token}，应在 100-599 之间且起始不大于结束")
            item = token
        if item not in normalized:
            normalized.append(item)
    if not normalized:
        return DEFAULT_EXPECTED_STATUS_CODES
    return ",".join(normalized)


def status_code_is_expected(code, expected):
    """Return True when an HTTP status code matches the expected rule."""
    try:
        rule = parse_expected_status_codes(expected)
    except ValueError:
        rule = DEFAULT_EXPECTED_STATUS_CODES
    try:
        code = int(code)
    except (TypeError, ValueError):
        return False
    for token in rule.split(","):
        if "-" in token:
            start, end = token.split("-", 1)
            if int(start) <= code <= int(end):
                return True
        elif code == int(token):
            return True
    return False


def cipher(secret):
    key = hashlib.pbkdf2_hmac("sha256", secret.encode(), b"PyMonitor-monitor-credentials-v1", 180000, 32)
    return Fernet(base64.urlsafe_b64encode(key))


def load_config(monitor, secret):
    token = dict(monitor or {}).get("db_config_enc", "")
    if not token:
        return {}
    try:
        return json.loads(cipher(secret).decrypt(token.encode()))
    except (InvalidToken, ValueError, TypeError):
        raise ValueError("数据库凭据无法解密，请重新填写；升级时请保持 SECRET_KEY 不变") from None


def valid_host(host):
    if not host or host.startswith("-") or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?", host))


def database_target(target):
    try:
        parsed = urlparse(target if "://" in target else "mysql://" + target)
        if parsed.scheme not in DATABASE_TYPES or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ValueError()
        host, port = parsed.hostname, parsed.port or 3306
        if not valid_host(host) or not 1 <= port <= 65535:
            raise ValueError()
        return host, port
    except (ValueError, TypeError):
        raise ValueError("数据库地址应为主机或主机:端口，IPv6 使用 [地址]:端口；请勿在地址中填写密码") from None


def ping_host(target):
    host = urlparse(target).hostname if "://" in target else target.strip()
    if host and host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not valid_host(host):
        raise ValueError("Ping 地址应为 IP 或域名，不含端口或命令参数")
    return host


def prepare_config(form, monitor, secret, kind, target):
    """Return ciphertext/error without putting passwords in URLs or messages."""
    try:
        if kind == "ping":
            ping_host(target)
        if kind not in DATABASE_TYPES:
            return "", None
        database_target(target)
        old = load_config(monitor, secret) if monitor else {}
        config = {
            "username": form.get("db_username", "").strip(),
            "password": form.get("db_password", "") or old.get("password", ""),
            "database": form.get("db_database", "").strip(),
            "tls_mode": form.get("db_tls_mode", "required"),
            "ca_cert": form.get("db_ca_cert", "").strip(),
        }
        if not config["username"]:
            raise ValueError("请填写数据库用户名")
        if config["tls_mode"] not in {"required", "verify_identity", "disabled"}:
            raise ValueError("TLS 模式无效")
        if config["tls_mode"] == "verify_identity":
            ssl.create_default_context(cadata=config["ca_cert"] or None)
        token = cipher(secret).encrypt(json.dumps(config).encode()).decode()
        return token, None
    except (ValueError, ssl.SSLError) as exc:
        return "", str(exc)


def check_database(monitor, secret):
    started = time.perf_counter()
    conn = None
    try:
        import pymysql
        host, port = database_target(monitor["url"])
        config = load_config(monitor, secret)
        if not config.get("username"):
            return "down", None, None, "数据库凭据未配置，请编辑监控"
        timeout = max(1, int(monitor["timeout_seconds"]))
        options = dict(host=host, port=port, user=config["username"], password=config.get("password", ""),
                       connect_timeout=timeout, read_timeout=timeout, write_timeout=timeout,
                       autocommit=True, charset="utf8mb4")
        if config.get("database"):
            options["database"] = config["database"]
        mode = config.get("tls_mode", "required")
        if mode == "disabled":
            options["ssl_disabled"] = True
        elif mode == "verify_identity":
            options["ssl"] = ssl.create_default_context(cadata=config.get("ca_cert") or None)
        elif mode == "required":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            options["ssl"] = context
        else:
            raise ValueError("TLS 模式无效")
        class MonitorConnection(pymysql.connections.Connection):
            def _request_auth(self):
                # Refuse before sending credentials if the server cannot use TLS.
                if mode != "disabled" and not self.server_capabilities & pymysql.constants.CLIENT.SSL:
                    raise pymysql.err.OperationalError(2026, "TLS required")
                return super()._request_auth()

        conn = MonitorConnection(**options)
        # PyMySQL silently continues without TLS on a server lacking TLS support.
        if mode != "disabled" and not getattr(conn, "_secure", False):
            return "down", None, None, "数据库未启用 TLS，已拒绝未加密连接"
        with conn.cursor() as cursor:
            cursor.execute("SELECT 1")
            row = cursor.fetchone()
            if not row or row[0] != 1:
                return "down", None, None, "数据库 SELECT 1 检测失败"
        return "up", round((time.perf_counter() - started) * 1000, 2), None, monitor["monitor_type"].upper() + " SELECT 1 OK"
    except ImportError:
        return "down", None, None, "未安装 PyMySQL，请重新构建镜像"
    except Exception as exc:
        # Never expose driver errors: they may contain a password or username.
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else None
        reason = {1045: "数据库认证失败", 1049: "数据库不存在", 2003: "数据库连接失败", 2013: "数据库连接中断或超时"}.get(code, "数据库检测失败（连接、TLS 或凭据问题）")
        return "down", round((time.perf_counter() - started) * 1000, 2), None, reason
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def check_ping(target, timeout):
    started = time.perf_counter()
    try:
        host = ping_host(target)
        seconds = max(1, float(timeout))
        result = subprocess.run(["ping", "-n", "-c", "1", "-W", str(math.ceil(seconds)), "--", host],
                                capture_output=True, text=True, timeout=seconds + 2)
        elapsed = round((time.perf_counter() - started) * 1000, 2)
        if result.returncode == 0:
            match = re.search(r"time[=<]([\d.]+)\s*ms", result.stdout)
            latency = float(match.group(1)) if match else elapsed
            return "up", latency, None, "PING OK"
        output = (result.stderr or result.stdout).lower()
        if "operation not permitted" in output or "permission denied" in output:
            return "down", elapsed, None, "Ping 权限不足，请为容器添加 NET_RAW"
        return "down", elapsed, None, "Ping 无响应（主机离线或 ICMP 被拦截）"
    except FileNotFoundError:
        return "down", None, None, "系统未安装 ping 命令，请安装 iputils-ping"
    except subprocess.TimeoutExpired:
        return "down", round((time.perf_counter() - started) * 1000, 2), None, "Ping 超时"
    except ValueError as exc:
        return "down", None, None, str(exc)
    except OSError:
        return "down", None, None, "Ping 执行失败"