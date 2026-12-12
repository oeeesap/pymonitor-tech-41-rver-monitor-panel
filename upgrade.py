#!/usr/bin/env python3
"""Apply only narrowly matched edits; preserve IP panels and all other pages."""
import argparse
import ast
from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys

MARKER = "# PyMonitor database-monitor extension v1"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("版本不匹配，未修改文件；请上传当前项目 ZIP。定位内容：" + old[:90])
    return text.replace(old, new, 1)


def build_changes(root):
    app_path = root / "app.py"
    app = app_path.read_text(encoding="utf-8")
    if MARKER in app:
        raise ValueError("此版本升级已安装，无需重复运行")
    app = replace_once(app, "import mysql_backup\n", "import mysql_backup\n" + MARKER + "\nimport monitor_extensions\n")
    app = replace_once(app, '        # Add missing timezone column', '        cols = {r["name"] for r in con.execute("PRAGMA table_info(monitors)")}\n        if "db_config_enc" not in cols:\n            con.execute("ALTER TABLE monitors ADD COLUMN db_config_enc TEXT NOT NULL DEFAULT \'\'")\n        # Add missing timezone column')
    app = replace_once(app, '    if kind == "tcp":\n', '    if kind in ("mysql", "mariadb"):\n        return monitor_extensions.check_database(monitor, SECRET_KEY)\n    if kind == "tcp":\n')
    app = replace_once(app, '        return check_ping(monitor["url"], timeout)', '        return monitor_extensions.check_ping(monitor["url"], timeout)')
    app = replace_once(app, '        if not name or not target:\n', '        db_config_enc, config_error = monitor_extensions.prepare_config(request.form, monitor, SECRET_KEY, kind, target)\n        if not name or not target:\n')
    app = replace_once(app, 'elif kind not in ("http", "https", "tcp", "ping"):', 'elif kind not in ("http", "https", "tcp", "ping", "mysql", "mariadb"):')
    app = replace_once(app, '        elif not valid_timezone(tz):', '        elif config_error:\n            flash(config_error, "error")\n        elif not valid_timezone(tz):')
    app = replace_once(app, 'timeout_seconds=?,timezone=?,enabled=?,group_id=? WHERE id=?', 'timeout_seconds=?,timezone=?,enabled=?,group_id=?,db_config_enc=? WHERE id=?')
    app = replace_once(app, '(name,target,kind,interval,timeout,tz,enabled,group_id,monitor_id)', '(name,target,kind,interval,timeout,tz,enabled,group_id,db_config_enc,monitor_id)')
    app = replace_once(app, 'INSERT INTO monitors(name,url,monitor_type,interval_seconds,timeout_seconds,timezone,enabled,created_at,group_id)\n                                   VALUES(?,?,?,?,?,?,?,?,?)', 'INSERT INTO monitors(name,url,monitor_type,interval_seconds,timeout_seconds,timezone,enabled,created_at,group_id,db_config_enc)\n                                   VALUES(?,?,?,?,?,?,?,?,?,?)')
    app = replace_once(app, '(name,target,kind,interval,timeout,tz,enabled,utc_now(),group_id)', '(name,target,kind,interval,timeout,tz,enabled,utc_now(),group_id,db_config_enc)')
    app = replace_once(app, '    return render_template("monitor_form.html", monitor=monitor, groups=groups,', '    db_cfg = {}\n    try:\n        db_cfg = monitor_extensions.load_config(monitor, SECRET_KEY) if monitor else {}\n    except ValueError as exc:\n        flash(str(exc), "error")\n    db_password_configured = bool(db_cfg.pop("password", ""))\n    return render_template("monitor_form.html", db_cfg=db_cfg, db_password_configured=db_password_configured, monitor=monitor, groups=groups,')
    app = replace_once(app, '"monitors":{"id","name","url","monitor_type","interval_seconds","timeout_seconds","timezone","enabled","created_at","group_id"}', '"monitors":{"id","name","url","monitor_type","interval_seconds","timeout_seconds","timezone","enabled","created_at","group_id","db_config_enc"}')
    ast.parse(app)
    form_path = root / "templates" / "monitor_form.html"
    form = form_path.read_text(encoding="utf-8")
    form = replace_once(form, "['http','https','tcp','ping']", "['http','https','tcp','mysql','mariadb','ping']")
    fields = '''
    <style>
      .db-monitor-field textarea { width:100%; min-width:0; background:var(--bg); color:var(--text); border:1px solid var(--line); border-radius:10px; padding:12px 13px; font:inherit; resize:vertical; }
      .db-monitor-field textarea:focus { outline:1px solid var(--cyan); }
    </style>
    <div class="field full db-monitor-field"><label>数据库用户名</label><input name="db_username" autocomplete="off" value="{{ db_cfg.get('username', '') }}"></div>
    <div class="field db-monitor-field"><label>数据库密码</label><input type="password" name="db_password" autocomplete="new-password" placeholder="{{ '已保存，留空保持不变' if db_password_configured else '数据库密码（可为空密码）' }}"></div>
    <div class="field db-monitor-field"><label>数据库名称（可选）</label><input name="db_database" value="{{ db_cfg.get('database', '') }}"></div>
    <div class="field db-monitor-field"><label>数据库 TLS</label><select name="db_tls_mode">{% for value, label in [('required', '要求加密'), ('verify_identity', '加密并验证证书及主机名'), ('disabled', '不加密（仅可信内网）')] %}<option value="{{ value }}" {% if db_cfg.get('tls_mode', 'required') == value %}selected{% endif %}>{{ label }}</option>{% endfor %}</select></div>
    <div class="field full db-monitor-field"><label>CA 证书（可选，PEM）</label><textarea name="db_ca_cert" rows="3">{{ db_cfg.get('ca_cert', '') }}</textarea></div>
'''
    form = replace_once(form, '    <div class="field"><label>所属分组', fields + '    <div class="field"><label>所属分组')
    script = '''
<script>
(() => {
  const type = document.querySelector('select[name="monitor_type"]');
  const target = document.querySelector('input[name="url"]');
  function update() {
    const database = ['mysql', 'mariadb'].includes(type.value);
    document.querySelectorAll('.db-monitor-field').forEach(field => {
      field.hidden = !database;
      field.style.display = database ? '' : 'none';
      field.querySelectorAll('input,select,textarea').forEach(input => { input.disabled = !database; });
    });
    document.querySelector('input[name="db_username"]').required = database;
    target.placeholder = database ? 'db.example.com:3306 或 [IPv6]:3306' : type.value === 'ping' ? '例如 1.1.1.1 或 example.com' : 'https://example.com 或 host:port';
  }
  type.addEventListener('change', update);
  update();
})();
</script>
'''
    form = replace_once(form, '</form>\n{% endblock %}', '</form>\n' + script + '{% endblock %}')
    backup_path = root / "mysql_backup.py"
    backup = backup_path.read_text(encoding="utf-8")
    backup = replace_once(backup, 'not set(data).issubset(REQUIRED_COLUMNS[table])', 'not set(data).issubset(REQUIRED_COLUMNS[table] | ({"db_config_enc"} if table == "monitors" else set()))')
    ast.parse(backup)
    return {app_path: app, form_path: form, backup_path: backup}


def apply(root, dry_run=False):
    changes = build_changes(root)
    module = Path(__file__).with_name("monitor_extensions.py")
    if (root / module.name).exists():
        raise ValueError("目标已有 monitor_extensions.py，未修改任何文件，请先核对版本")
    if dry_run:
        print("兼容性检查通过；未修改任何文件")
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    backup_dir = root / ("monitor-upgrade-backup-" + stamp)
    backup_dir.mkdir(mode=0o700)
    for path in changes:
        destination = backup_dir / path.relative_to(root)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
    try:
        shutil.copy2(module, root / module.name)
        for path, text in changes.items():
            temporary = path.with_name(path.name + ".monitor-upgrade-tmp")
            temporary.write_text(text, encoding="utf-8")
            shutil.copymode(path, temporary)
            temporary.replace(path)
    except Exception:
        for path in changes:
            shutil.copy2(backup_dir / path.relative_to(root), path)
            path.with_name(path.name + ".monitor-upgrade-tmp").unlink(missing_ok=True)
        (root / module.name).unlink(missing_ok=True)
        raise
    print("升级完成；原文件备份目录：" + backup_dir.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PyMonitor MySQL/MariaDB/Ping 安全增量升级")
    parser.add_argument("--project", type=Path, required=True, help="现有项目目录")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        apply(args.project.resolve(), args.dry_run)
    except (ValueError, OSError, SyntaxError) as exc:
        print("升级停止：" + str(exc), file=sys.stderr)
        sys.exit(1)