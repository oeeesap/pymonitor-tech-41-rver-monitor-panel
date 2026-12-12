import importlib.util
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
import monitor_extensions as ext
import upgrade


def config_monitor(kind="mysql"):
    token, error = ext.prepare_config({"db_username": "probe", "db_password": "test-only-value", "db_tls_mode": "disabled"}, None, "test-key", kind, "localhost:3306")
    assert error is None
    return {"url": "localhost:3306", "monitor_type": kind, "timeout_seconds": 3, "db_config_enc": token}


@pytest.mark.parametrize("kind", ["mysql", "mariadb"])
def test_database_type_logs_in_and_executes_select_one(kind, monkeypatch):
    import pymysql
    connection = MagicMock()
    connection.cursor.return_value.__enter__.return_value.fetchone.return_value = (1,)
    monkeypatch.setattr(pymysql.connections, "Connection", lambda **kwargs: connection)
    # Patch the base class used by the extension through a lightweight class.
    class FakeConnection:
        def __new__(cls, **kwargs):
            assert kwargs["port"] == 3306
            assert kwargs["user"] == "probe"
            return connection
    monkeypatch.setattr(pymysql.connections, "Connection", FakeConnection)
    result = ext.check_database(config_monitor(kind), "test-key")
    assert result[0] == "up"
    connection.cursor.return_value.__enter__.return_value.execute.assert_called_once_with("SELECT 1")
    connection.close.assert_called_once()


def test_database_authentication_failure_is_down_without_secret(monkeypatch):
    import pymysql
    class FailedConnection:
        def __init__(self, **kwargs):
            raise pymysql.err.OperationalError(1045, "test-only-value")
    monkeypatch.setattr(pymysql.connections, "Connection", FailedConnection)
    result = ext.check_database(config_monitor(), "test-key")
    assert result[0] == "down"
    assert result[3] == "数据库认证失败"
    assert "test-only-value" not in str(result)


def test_password_encrypted_and_blank_edit_preserves_it():
    monitor = config_monitor()
    assert "test-only-value" not in monitor["db_config_enc"]
    token, error = ext.prepare_config({"db_username": "probe", "db_password": "", "db_tls_mode": "disabled"}, monitor, "test-key", "mysql", monitor["url"])
    assert error is None
    assert ext.load_config({"db_config_enc": token}, "test-key")["password"] == "test-only-value"


def test_database_urls_cannot_contain_password():
    with pytest.raises(ValueError):
        ext.database_target("mysql://probe:secret@localhost/db")


def test_ping_reports_icmp_latency(monkeypatch):
    def ping(args, **kwargs):
        assert args[-2:] == ["--", "1.1.1.1"]
        assert "shell" not in kwargs
        return SimpleNamespace(returncode=0, stdout="64 bytes: time=12.3 ms", stderr="")
    monkeypatch.setattr(ext.subprocess, "run", ping)
    assert ext.check_ping("1.1.1.1", 3)[:2] == ("up", 12.3)


@pytest.mark.parametrize("host", ["example.com", "127.0.0.1", "::1", "[::1]"])
def test_ping_accepts_domains_ipv4_ipv6(host):
    assert ext.ping_host(host)


@pytest.mark.parametrize("host", ["-f", "localhost;echo bad", "localhost:3306", "$(id)"])
def test_ping_rejects_command_options(host):
    assert ext.check_ping(host, 3)[0] == "down"


def test_ping_timeout_is_down(monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("ping", 3)
    monkeypatch.setattr(ext.subprocess, "run", timeout)
    assert ext.check_ping("localhost", 3)[3] == "Ping 超时"


def test_ping_missing_command_is_down(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError()
    monkeypatch.setattr(ext.subprocess, "run", missing)
    assert "未安装 ping" in ext.check_ping("localhost", 3)[3]


def test_ping_localhost_real():
    if not shutil.which("ping"):
        pytest.skip("sandbox has no ping executable")
    assert ext.check_ping("127.0.0.1", 3)[0] == "up"


def test_required_tls_rejects_before_auth(monkeypatch):
    import pymysql
    calls = []
    class NoTLS:
        server_capabilities = 0
        def __init__(self, **kwargs):
            self._request_auth()
        def _request_auth(self):
            calls.append("credentials sent")
    monkeypatch.setattr(pymysql.connections, "Connection", NoTLS)
    token, error = ext.prepare_config({"db_username": "probe"}, None, "key", "mysql", "localhost")
    assert error is None
    result = ext.check_database({"url": "localhost", "monitor_type": "mysql", "timeout_seconds": 3, "db_config_enc": token}, "key")
    assert result[0] == "down"
    assert calls == []


def test_upgrade_mismatch_does_not_modify_files(tmp_path):
    (tmp_path / "app.py").write_text("print('custom version')")
    with pytest.raises(ValueError):
        upgrade.apply(tmp_path)
    assert (tmp_path / "app.py").read_text() == "print('custom version')"
    assert list(tmp_path.iterdir()) == [tmp_path / "app.py"]