"""
tools.py — Công cụ thu thập thông tin và ứng phó trên agent qua SSH
"""

import ipaddress
import json
import re
import shlex
import subprocess
from datetime import datetime, timedelta
from pathlib import PurePosixPath
from urllib.parse import urlparse

from config_loader import load_config


# ============================================================
# Tool 4: Chạy lệnh đọc-only trên máy agent qua SSH
# ============================================================

# Danh sách lệnh được phép — AI chỉ được chọn từ đây, không tự compose lệnh tùy ý
_SSH_ALLOWED_COMMANDS = {
    "ps_full":       "ps aux --sort=-%cpu",
    "ps_new":        "ps aux --sort=-etimes | head -30",
    "netstat":       "ss -tnp",
    "netstat_all":   "ss -tnap",
    "who":           "who",
    "last_logins":   "last -n 20",
    "tmp_files":     "find /tmp /var/tmp /dev/shm -maxdepth 3 -ls 2>/dev/null | head -40",
    "crontabs":      "for u in $(cut -f1 -d: /etc/passwd); do ct=$(crontab -l -u $u 2>/dev/null); [ -n \"$ct\" ] && echo \"=== $u ===\"  && echo \"$ct\"; done; ls -la /etc/cron* /var/spool/cron 2>/dev/null",
    "listening_ports": "ss -tlnp",
    "logged_users":  "w",
    "process_tree":  "ps axjf 2>/dev/null | head -60",
    "recent_auth":   "tail -n 50 /var/log/auth.log 2>/dev/null || tail -n 50 /var/log/secure 2>/dev/null",
    "startup_items": "ls -la /etc/init.d/ /etc/systemd/system/ 2>/dev/null | head -50",
}


def _nested_value(value: dict, path: tuple[str, ...]):
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _absolute_linux_path(value) -> str | None:
    if not isinstance(value, str) or "\x00" in value:
        return None
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts:
        return None
    return str(path)


def extract_response_targets(alert: dict) -> dict:
    """Extract process targets only from explicit Wazuh alert fields."""
    pid_paths = (
        ("data", "audit", "pid"),
        ("data", "audit", "process", "pid"),
        ("data", "process", "pid"),
        ("process", "pid"),
        ("data", "pid"),
    )
    pid = next(
        (
            str(value)
            for path in pid_paths
            if (value := _nested_value(alert, path)) is not None
            and re.fullmatch(r"\d{1,7}", str(value))
            and int(value) > 1
        ),
        None,
    )

    executable_paths = (
        ("data", "audit", "exe"),
        ("data", "audit", "process", "exe"),
        ("data", "process", "executable"),
        ("data", "process", "exe"),
        ("process", "executable"),
        ("data", "audit", "execve", "exe"),
        ("data", "audit", "execve", "a0"),
    )
    executable = next(
        (
            path
            for field in executable_paths
            if (path := _absolute_linux_path(_nested_value(alert, field)))
        ),
        None,
    )

    directory_paths = (
        ("data", "file", "directory"),
        ("data", "process", "cwd"),
        ("data", "audit", "cwd"),
        ("data", "syscheck", "path"),
        ("syscheck", "path"),
        ("data", "file", "path"),
    )
    directories = []
    for field in directory_paths:
        candidate = _absolute_linux_path(_nested_value(alert, field))
        if candidate:
            if field not in directory_paths[:3]:
                candidate = str(PurePosixPath(candidate).parent)
            directories.append(candidate)
    if executable:
        directories.append(str(PurePosixPath(executable).parent))

    return {
        "pid": pid,
        "executable": executable,
        "directories": list(dict.fromkeys(directories)),
    }


def is_allowed_response_directory(path: str, allowed_directories: list) -> bool:
    """Allow only a strict child of a configured absolute Linux directory."""
    target = _absolute_linux_path(path)
    if not target:
        return False

    for configured_root in allowed_directories:
        root = _absolute_linux_path(configured_root)
        if not root or root == "/":
            continue
        if target != root and target.startswith(root.rstrip("/") + "/"):
            return True
    return False


def run_remote_command(agent_ip: str, command_key: str, pid: str = "") -> dict:
    """
    Chạy lệnh đọc-only trên máy agent qua SSH.

    Tham số:
        agent_ip   : IP máy cần kiểm tra (phải là IP hợp lệ)
        command_key: Tên lệnh trong _SSH_ALLOWED_COMMANDS, hoặc 'pid_detail'
        pid        : PID (chỉ dùng khi command_key = 'pid_detail')

    Trả về:
        {
            "agent_ip": str,
            "command_key": str,
            "output": str
        }
        hoặc {"error": str} nếu thất bại.
    """
    # Xác thực IP
    try:
        agent_ip = str(ipaddress.ip_address(agent_ip))
    except ValueError:
        return {"error": f"IP không hợp lệ: {agent_ip}"}

    # Lệnh pid_detail — cần pid là số nguyên hợp lệ
    if command_key == "pid_detail":
        if not pid or not re.fullmatch(r"\d{1,7}", str(pid)):
            return {"error": "pid_detail yêu cầu tham số pid là số nguyên hợp lệ (tối đa 7 chữ số)"}
        pid = str(pid)
        cmd_str = (
            f"echo '=== cmdline ===' && tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null; "
            f"echo && echo '=== exe ===' && ls -la /proc/{pid}/exe 2>/dev/null; "
            f"echo && echo '=== fd count ===' && ls /proc/{pid}/fd 2>/dev/null | wc -l; "
            f"echo && echo '=== status ===' && cat /proc/{pid}/status 2>/dev/null | head -20"
        )
    else:
        if command_key not in _SSH_ALLOWED_COMMANDS:
            allowed = ", ".join(sorted(_SSH_ALLOWED_COMMANDS.keys())) + ", pid_detail"
            return {"error": f"Lệnh không được phép: '{command_key}'. Các lệnh hợp lệ: {allowed}"}
        cmd_str = _SSH_ALLOWED_COMMANDS[command_key]

    cfg = load_config()
    ssh_cfg = cfg.get("ssh", {})
    key_path = ssh_cfg.get("key_path", "")
    ssh_user = ssh_cfg.get("user", "root")
    timeout = int(ssh_cfg.get("timeout", 15))

    if not key_path:
        return {"error": "Chưa cấu hình ssh.key_path trong config.yaml"}

    ssh_cmd = [
        "ssh",
        "-i", key_path,
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        "-o", "BatchMode=yes",
        f"{ssh_user}@{agent_ip}",
        cmd_str,
    ]

    try:
        result = subprocess.run(
            ssh_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = result.stdout.strip()
        stderr = result.stderr.strip()

        if result.returncode != 0 and not output:
            return {
                "agent_ip": agent_ip,
                "command_key": command_key,
                "output": "",
                "error": stderr or f"SSH thoát với mã lỗi {result.returncode}",
            }

        return {
            "agent_ip": agent_ip,
            "command_key": command_key,
            "output": output[:8000],  # Giới hạn kích thước trả về cho LLM
        }

    except subprocess.TimeoutExpired:
        return {
            "agent_ip": agent_ip,
            "command_key": command_key,
            "error": f"SSH timeout sau {timeout}s — máy có thể không phản hồi",
        }
    except FileNotFoundError:
        return {"error": "Không tìm thấy lệnh ssh trên hệ thống"}
    except Exception as e:
        return {"agent_ip": agent_ip, "command_key": command_key, "error": str(e)}


def run_remote_response_action(
    agent_ip: str,
    action: str,
    pid: str = "",
    executable: str = "",
    path: str = "",
) -> tuple[bool, str]:
    """Run a narrowly validated, admin-confirmed process or directory action."""
    try:
        agent_ip = str(ipaddress.ip_address(agent_ip))
    except (TypeError, ValueError):
        return False, f"IP không hợp lệ: {agent_ip}"

    cfg = load_config()
    policy = cfg.get("response_actions", {})
    if not isinstance(policy, dict) or policy.get("enabled") is not True:
        return False, "Thao tác tiến trình/thư mục đang bị tắt trong cấu hình"

    allowed_directories = policy.get("allowed_directories", [])
    if not isinstance(allowed_directories, list):
        return False, "response_actions.allowed_directories phải là danh sách"
    normalized_roots = [_absolute_linux_path(root) for root in allowed_directories]
    if any(root is None for root in normalized_roots):
        return False, "Mọi response_actions.allowed_directories phải là đường dẫn tuyệt đối hợp lệ"
    allowed_directories = normalized_roots

    if action == "terminate_process":
        if not re.fullmatch(r"\d{1,7}", str(pid)) or int(pid) <= 1:
            return False, "PID không hợp lệ hoặc thuộc tiến trình hệ thống"
        executable = _absolute_linux_path(executable)
        if not executable:
            return False, "Thiếu đường dẫn executable tuyệt đối để xác minh PID"
        action_args = [str(pid), executable, "", json.dumps(allowed_directories)]
        action_label = f"dừng tiến trình PID {pid}"
    elif action == "delete_directory":
        path = _absolute_linux_path(path)
        if not path or not is_allowed_response_directory(path, allowed_directories):
            return False, "Thư mục nằm ngoài các thư mục được phép hoặc đường dẫn không hợp lệ"
        action_args = ["", "", path, json.dumps(allowed_directories)]
        action_label = f"xóa thư mục {path}"
    else:
        return False, f"Thao tác không được phép: {action}"

    ssh_cfg = cfg.get("ssh", {})
    if not isinstance(ssh_cfg, dict):
        return False, "ssh phải là một object/map"
    key_path = ssh_cfg.get("key_path", "")
    ssh_user = ssh_cfg.get("user", "root")
    try:
        timeout = int(ssh_cfg.get("timeout", 15))
    except (TypeError, ValueError):
        return False, "ssh.timeout phải là số nguyên"
    if timeout <= 0:
        return False, "ssh.timeout phải lớn hơn 0"
    if not isinstance(key_path, str) or not key_path:
        return False, "Chưa cấu hình ssh.key_path trong config.yaml"
    if not isinstance(ssh_user, str) or not ssh_user:
        return False, "ssh.user phải là chuỗi không rỗng"

    remote_script = (
        "import json, os, shutil, signal, sys\n"
        "action, pid, expected_exe, target, roots_json = sys.argv[1:]\n"
        "roots = json.loads(roots_json)\n"
        "if action == 'terminate_process':\n"
        "    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):\n"
        "        raise RuntimeError('Linux pidfd không được hỗ trợ; từ chối dừng tiến trình')\n"
        "    pidfd = os.pidfd_open(int(pid), 0)\n"
        "    try:\n"
        "        actual_exe = os.path.realpath('/proc/' + pid + '/exe')\n"
        "        if actual_exe != os.path.realpath(expected_exe):\n"
        "            raise RuntimeError('Executable của PID đã thay đổi; từ chối thao tác')\n"
        "        signal.pidfd_send_signal(pidfd, signal.SIGTERM)\n"
        "    finally:\n"
        "        os.close(pidfd)\n"
        "    print('Đã gửi SIGTERM tới tiến trình đã xác minh')\n"
        "elif action == 'delete_directory':\n"
        "    real_target = os.path.realpath(target)\n"
        "    real_roots = [os.path.realpath(root) for root in roots]\n"
        "    if os.path.islink(target) or real_target != os.path.abspath(target):\n"
        "        raise RuntimeError('Đường dẫn là symlink hoặc không chuẩn hóa; từ chối xóa')\n"
        "    if not any(real_target.startswith(root.rstrip('/') + '/') for root in real_roots if root != '/'):\n"
        "        raise RuntimeError('Thư mục nằm ngoài allowlist')\n"
        "    if not os.path.isdir(real_target) or real_target in real_roots:\n"
        "        raise RuntimeError('Đích không phải thư mục con hợp lệ')\n"
        "    shutil.rmtree(real_target)\n"
        "    print('Đã xóa thư mục được xác nhận')\n"
        "else:\n"
        "    raise RuntimeError('Thao tác không được phép')\n"
    )
    remote_command = " ".join(
        shlex.quote(part)
        for part in [
            "python3", "-c", remote_script,
            action, *action_args,
        ]
    )
    ssh_cmd = [
        "ssh",
        "-i", key_path,
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=10",
        "-o", "BatchMode=yes",
        f"{ssh_user}@{agent_ip}",
        remote_command,
    ]

    try:
        result = subprocess.run(
            ssh_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"SSH timeout sau {timeout}s khi {action_label}"
    except OSError as e:
        return False, f"Không chạy được SSH: {e}"

    output = result.stdout.strip()
    if result.returncode != 0:
        return False, result.stderr.strip() or output or f"SSH thoát với mã lỗi {result.returncode}"
    return True, output or f"Đã thực hiện: {action_label}"


# ============================================================
# Tool 1: Truy vấn các alert gần đây liên quan đến một IP
# ============================================================
def query_recent_logs(src_ip: str, direction: str = "source") -> dict:
    """
    Đọc lại alerts.json, tìm alert liên quan đến IP nguồn hoặc IP đích
    trong N phút gần nhất (config: lookback_minutes).

    Trả về:
        {
            "ip": str,
            "count": int,
            "alert_types": list[str],
            "first_seen": str,
            "last_seen": str,
            "raw_alerts": list[dict]   # tối đa 10 alert gần nhất
        }
    """
    if direction not in ("source", "destination"):
        return {"error": f"Hướng truy vấn không hợp lệ: {direction}"}

    cfg = load_config()
    alerts_file = cfg["wazuh"]["alerts_file"]
    lookback = cfg["wazuh"]["lookback_minutes"]
    cutoff = datetime.utcnow() - timedelta(minutes=lookback)

    matched = []

    try:
        with open(alerts_file, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    alert = json.loads(line)
                except json.JSONDecodeError:
                    continue

                data = alert.get("data", {})
                if not isinstance(data, dict):
                    continue

                if direction == "source":
                    alert_ip = (
                        data.get("srcip")
                        or data.get("src_ip")
                        or alert.get("src_ip", "")
                    )
                    matches_ip = alert_ip == src_ip
                else:
                    alert_ip = (
                        data.get("dstip")
                        or data.get("dst_ip")
                        or data.get("destination_ip")
                    )
                    matches_ip = alert_ip == src_ip
                    if not matches_ip:
                        audit = data.get("audit", {})
                        execve = audit.get("execve", {}) if isinstance(audit, dict) else {}
                        values = list(execve.values()) if isinstance(execve, dict) else []
                        full_log = alert.get("full_log", "")
                        if values and isinstance(full_log, str):
                            values.append(full_log)
                        for value in values:
                            if not isinstance(value, str):
                                continue
                            for match in re.finditer(r"https?://[^\s\"'<>]+", value, re.IGNORECASE):
                                try:
                                    hostname = urlparse(match.group(0).rstrip(".,;:)]}")).hostname
                                except ValueError:
                                    continue
                                if hostname == src_ip:
                                    matches_ip = True
                                    break
                            if matches_ip:
                                break

                if not matches_ip:
                    continue

                # Kiểm tra thời gian
                ts_str = alert.get("timestamp", "")
                try:
                    ts = datetime.strptime(ts_str[:19], "%Y-%m-%dT%H:%M:%S")
                    if ts < cutoff:
                        continue
                except Exception:
                    pass  # Nếu parse lỗi, vẫn giữ alert

                matched.append(alert)

    except FileNotFoundError:
        return {"error": f"Không tìm thấy file: {alerts_file}"}

    if not matched:
        return {
            "ip": src_ip,
            "count": 0,
            "alert_types": [],
            "first_seen": None,
            "last_seen": None,
            "raw_alerts": []
        }

    alert_types = list({
        a.get("rule", {}).get("description", "Unknown")
        for a in matched
    })

    timestamps = []
    for a in matched:
        ts_str = a.get("timestamp", "")
        if ts_str:
            timestamps.append(ts_str[:19])

    timestamps.sort()

    return {
        "ip": src_ip,
        "count": len(matched),
        "alert_types": alert_types,
        "first_seen": timestamps[0] if timestamps else None,
        "last_seen": timestamps[-1] if timestamps else None,
        "raw_alerts": matched[-10:]   # 10 alert gần nhất
    }


# ============================================================
# Tool 2: Kiểm tra IP có trong whitelist không
# ============================================================
def check_ip_whitelist(src_ip: str) -> dict:
    """
    Kiểm tra IP có nằm trong danh sách whitelist config không.

    Trả về:
        {
            "ip": str,
            "is_whitelisted": bool,
            "reason": str
        }
    """
    cfg = load_config()
    whitelist = cfg.get("whitelist", [])

    if src_ip in whitelist:
        return {
            "ip": src_ip,
            "is_whitelisted": True,
            "reason": "IP nằm trong whitelist hệ thống"
        }

    try:
        ip_obj = ipaddress.ip_address(src_ip)
    except ValueError:
        return {
            "ip": src_ip,
            "is_whitelisted": False,
            "reason": "IP không hợp lệ hoặc không xác định"
        }

    for entry in whitelist:
        if "/" in str(entry):
            try:
                if ip_obj in ipaddress.ip_network(entry, strict=False):
                    return {
                        "ip": src_ip,
                        "is_whitelisted": True,
                        "reason": f"IP thuộc subnet {entry}"
                    }
            except ValueError:
                continue

    return {
        "ip": src_ip,
        "is_whitelisted": False,
        "reason": "IP không nằm trong whitelist"
    }


# ============================================================
# Tool 3: Truy vấn lịch sử chi tiết từ agent_detail.log
# ============================================================
def query_detail_logs(target: str = "", limit: int = 5) -> dict:
    """
    Đọc file agent_detail.log để lấy lịch sử phân tích chi tiết các alert.
    Nếu có target (IP hoặc alert_id), lọc các bản ghi khớp target.
    Trả về tối đa `limit` bản ghi gần nhất.
    """
    cfg = load_config()
    log_path = cfg.get("logging", {}).get("detail_log", "")
    if not log_path:
        return {"error": "Chưa cấu hình logging.detail_log"}

    matched = []
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue

                analysis = record.get("analysis", {})
                raw_alert = record.get("raw_alert", {})

                if target:
                    src_ip = analysis.get("src_ip", "")
                    alert_id = str(raw_alert.get("id", ""))
                    if target != src_ip and target != alert_id:
                        continue

                matched.append({
                    "logged_at": record.get("logged_at"),
                    "alert_id": raw_alert.get("id"),
                    "timestamp": raw_alert.get("timestamp"),
                    "rule_id": raw_alert.get("rule", {}).get("id"),
                    "rule_level": raw_alert.get("rule", {}).get("level"),
                    "rule_description": raw_alert.get("rule", {}).get("description"),
                    "analysis": analysis,
                })
    except FileNotFoundError:
        return {"count": 0, "records": [], "note": f"Chưa có file log: {log_path}"}

    recent = matched[-limit:]
    return {
        "target": target or "all",
        "count": len(matched),
        "records": recent,
    }
