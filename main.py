"""
main.py — Vòng lặp chính: tail alerts.json realtime, lọc, gửi Agent xử lý
"""

import ipaddress
import json
import os
import sys
import time
import signal
import threading
from datetime import datetime

from config_loader import load_config
from llm_client import _extract_source_ip, run_agent
from notifier import notify_all
from responder import TelegramResponder, block_ip


# ============================================================
# Deduplication — tránh xử lý cùng 1 alert nhiều lần
# ============================================================
class AlertDeduplicator:    
    def __init__(self, ttl_seconds: int = 60):
        self._seen: dict[str, float] = {}
        self._ttl = ttl_seconds
        self._lock = threading.Lock()

    def is_new(self, alert_id: str) -> bool:
        if self._ttl <= 0:
            return True
        now = time.time()
        with self._lock:
            # Dọn dẹp các entry cũ
            self._seen = {
                k: v for k, v in self._seen.items()
                if now - v < self._ttl
            }
            if alert_id in self._seen:
                return False
            self._seen[alert_id] = now
            return True


class AlertCooldown:
    def __init__(self, ttl_seconds: int = 300):
        self._seen: dict[tuple[str, str], tuple[float, int]] = {}
        self._ttl = ttl_seconds
        self._lock = threading.Lock()

    def should_process(self, src_ip: str, category: str, level: int) -> bool:
        if self._ttl <= 0 or not src_ip or src_ip == "unknown":
            return True
        now = time.time()
        key = (src_ip, category)
        with self._lock:
            self._seen = {
                item: value for item, value in self._seen.items()
                if now - value[0] < self._ttl
            }
            previous = self._seen.get(key)
            if previous and level <= previous[1]:
                return False
            self._seen[key] = (now, level)
            return True


def _alert_category(alert: dict) -> str:
    rule = alert.get("rule", {})
    description = str(rule.get("description", "")).lower()
    groups = {str(group).lower() for group in rule.get("groups", [])}

    success_indicators = (
        "followed by a success",
        "successful login",
        "login success",
        "authentication success",
        "accepted password",
    )
    if any(indicator in description for indicator in success_indicators) or any(
        "authentication_success" in group for group in groups
    ):
        return "authentication-success"

    failure_indicators = (
        "authentication failure",
        "authentication failures",
        "failed login",
        "failed logins",
        "missed the password",
        "brute force",
        "failed password",
    )
    if any(indicator in description for indicator in failure_indicators) or any(
        "authentication_failed" in group or "auth_fail" in group for group in groups
    ):
        return "authentication-failure"

    if groups:
        return "groups:" + ",".join(sorted(groups))
    return f"rule:{rule.get('id', '')}"


def _should_auto_block(alert: dict, result: dict, policy: dict) -> bool:
    if not policy.get("enabled", False):
        return False

    rule = alert.get("rule", {})
    try:
        level = int(rule.get("level", 0))
        default_minimum_level = int(policy.get("min_wazuh_level", 12))
        minimum_level = int(
            policy.get(
                "auth_failure_min_level",
                default_minimum_level,
            )
            if _alert_category(alert) == "authentication-failure"
            else default_minimum_level
        )
    except (AttributeError, TypeError, ValueError):
        return False

    if level < minimum_level:
        return False
    if result.get("recommend_block") is not True:
        return False
    if result.get("whitelist_verified") is not True:
        return False
    if result.get("is_whitelisted") is not False:
        return False
    if result.get("block_direction") not in ("source", "destination"):
        return False

    target_ip = result.get("block_target_ip")
    try:
        ipaddress.ip_address(target_ip)
    except (TypeError, ValueError):
        return False

    return True


# ============================================================
# Tail file realtime
# ============================================================
class AlertTailer:
    """
    Đọc file alerts.json theo kiểu tail -f:
    - Mở file, seek đến cuối
    - Mỗi vòng lặp đọc các dòng mới
    - Nếu file bị rotate (inode thay đổi), mở lại từ đầu
    """

    def __init__(self, filepath: str):
        self.filepath = filepath
        self._file = None
        self._inode = None
        self._open()

    def _open(self):
        if self._file:
            self._file.close()
        self._file = open(self.filepath, "r", encoding="utf-8")
        # Seek về cuối để chỉ đọc alert mới
        self._file.seek(0, 2)
        self._inode = os.stat(self.filepath).st_ino
        print(f"[Tailer] Đang theo dõi: {self.filepath}")

    def _check_rotate(self):
        """Kiểm tra file có bị rotate không."""
        try:
            current_inode = os.stat(self.filepath).st_ino
            if current_inode != self._inode:
                print("[Tailer] File đã rotate, mở lại...")
                self._open()
        except FileNotFoundError:
            time.sleep(2)

    def readlines(self):
        """Trả về các dòng mới từ file."""
        self._check_rotate()
        lines = []
        while True:
            line = self._file.readline()
            if not line:
                break
            line = line.strip()
            if line:
                lines.append(line)
        return lines

    def close(self):
        if self._file:
            self._file.close()


# ============================================================
# Xử lý từng alert
# ============================================================
def process_alert(
    alert: dict,
    min_level: int,
    dedup: AlertDeduplicator,
    cooldown: AlertCooldown,
    ignore_rules: set[str],
    ignore_groups: set[str],
    auto_block_policy: dict | None = None
):
    """
    Kiểm tra level, rule bỏ qua, dedup, cooldown theo IP, rồi chạy Agent nếu hợp lệ.
    Chạy trong thread riêng để không block vòng lặp chính.
    """
    rule = alert.get("rule", {})
    level = rule.get("level", 0)

    # Lọc theo level
    try:
        level = int(level)
    except (ValueError, TypeError):
        return

    if level < min_level:
        return

    # Lọc bỏ qua theo rule.id
    rule_id = str(rule.get("id", ""))
    if rule_id in ignore_rules:
        return

    # Lọc bỏ qua theo rule.groups
    rule_groups = set(str(g).lower() for g in rule.get("groups", []))
    if rule_groups & ignore_groups:
        return

    # Deduplication theo alert id hoặc nội dung
    alert_id = alert.get("id") or f"{alert.get('timestamp','')}_{rule.get('id','')}_{alert.get('agent',{}).get('ip','')}"
    if not dedup.is_new(alert_id):
        return

    # Gộp alert cùng nhóm từ một IP, nhưng vẫn cho phép level tăng cao hơn.
    src_ip = _extract_source_ip(alert)
    if not cooldown.should_process(src_ip, _alert_category(alert), level):
        return

    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] Alert mới — Level {level} — {rule.get('description', 'N/A')}")

    # Chạy Agent trong thread riêng
    def _run():
        try:
            result = run_agent(alert)
            if _should_auto_block(alert, result, auto_block_policy or {}):
                direction = result["block_direction"]
                target_ip = str(ipaddress.ip_address(result["block_target_ip"]))
                label = "IP đích" if direction == "destination" else "IP nguồn"
                result["recommend_block"] = True
                result["auto_block_attempted"] = True
                success, message = block_ip(
                    target_ip,
                    direction=direction,
                    send_confirmation=False
                )
                result["auto_block_success"] = success
                result["auto_block_message"] = message
                if success:
                    command = "/unblock-dst" if direction == "destination" else "/unblock-src"
                    result["recommendation"] = (
                        f"Đã tự động block {label} {target_ip} theo chính sách Wazuh level cao. "
                        f"Gỡ block bằng Telegram: {command} {target_ip}"
                    )
                else:
                    result["recommendation"] = (
                        f"Tự động block {label} {target_ip} thất bại: {message}. "
                        "Kiểm tra lỗi và có thể thử block thủ công qua Telegram."
                    )
            notify_all(result, alert)
        except Exception as e:
            print(f"[Agent] Lỗi xử lý alert: {e}")

    t = threading.Thread(target=_run, daemon=True)
    t.start()


# ============================================================
# Main loop
# ============================================================
def main():
    cfg = load_config()
    alerts_file = cfg["wazuh"]["alerts_file"]
    min_level = cfg["wazuh"]["min_level"]
    cooldown_seconds = int(cfg["wazuh"].get("cooldown_seconds", 300))
    ignore_rules = set(str(r) for r in cfg["wazuh"].get("ignore_rules", []))
    ignore_groups = set(str(g).lower() for g in cfg["wazuh"].get("ignore_groups", []))
    auto_block_policy = cfg.get("auto_block", {})
    if not isinstance(auto_block_policy, dict):
        raise ValueError("config auto_block phải là một object/map")
    if auto_block_policy.get("enabled", False):
        try:
            auto_block_min_level = int(auto_block_policy.get("min_wazuh_level", 12))
        except (TypeError, ValueError) as e:
            raise ValueError("auto_block.min_wazuh_level phải là số nguyên") from e
        if not 0 <= auto_block_min_level <= 15:
            raise ValueError("auto_block.min_wazuh_level phải nằm trong khoảng 0-15")
        auto_block_policy["min_wazuh_level"] = auto_block_min_level
        try:
            auth_failure_min_level = int(
                auto_block_policy.get("auth_failure_min_level", auto_block_min_level)
            )
        except (TypeError, ValueError) as e:
            raise ValueError(
                "auto_block.auth_failure_min_level phải là số nguyên"
            ) from e
        if not 0 <= auth_failure_min_level <= 15:
            raise ValueError(
                "auto_block.auth_failure_min_level phải nằm trong khoảng 0-15"
            )
        auto_block_policy["auth_failure_min_level"] = auth_failure_min_level

    # Kiểm tra file tồn tại
    if not os.path.exists(alerts_file):
        print(f"[ERROR] Không tìm thấy file alerts: {alerts_file}")
        print("Hãy kiểm tra Wazuh Manager đang chạy và đường dẫn trong config.yaml")
        sys.exit(1)

    print("=" * 55)
    print("  Mini-SOC AI Agent đang khởi động...")
    print(f"  File alerts : {alerts_file}")
    print(f"  Min level   : {min_level}")
    print(f"  Cooldown    : {cooldown_seconds}s / IP + nhóm sự kiện")
    if auto_block_policy.get("enabled", False):
        print(
            "  Auto-block  : Bật, Wazuh level >= "
            f"{auto_block_policy['min_wazuh_level']} + IP hợp lệ, không whitelist"
        )
        print(
            "  Auth block  : Wazuh level >= "
            f"{auto_block_policy['auth_failure_min_level']}"
        )
    else:
        print("  Auto-block  : Tắt")
    if ignore_rules:
        print(f"  Ignore rules: {', '.join(sorted(ignore_rules))}")
    if ignore_groups:
        print(f"  Ignore grps : {', '.join(sorted(ignore_groups))}")
    print(f"  LLM         : {cfg['llm']['model']}")
    print("=" * 55)

    # Khởi động Telegram responder
    responder = TelegramResponder()
    responder.start()

    # Khởi động tailer
    tailer = AlertTailer(alerts_file)
    dedup = AlertDeduplicator(ttl_seconds=60)
    cooldown = AlertCooldown(ttl_seconds=cooldown_seconds)

    # Graceful shutdown
    _shutdown = threading.Event()

    def _signal_handler(sig, frame):
        print("\n[Main] Nhận tín hiệu dừng, đang thoát...")
        _shutdown.set()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    print("[Main] Đang chờ alert mới...\n")

    try:
        while not _shutdown.is_set():
            lines = tailer.readlines()

            for line in lines:
                try:
                    alert = json.loads(line)
                    process_alert(
                        alert,
                        min_level,
                        dedup,
                        cooldown,
                        ignore_rules,
                        ignore_groups,
                        auto_block_policy
                    )
                except json.JSONDecodeError:
                    continue

            # Poll mỗi 1 giây
            time.sleep(1)

    finally:
        tailer.close()
        responder.stop()
        print("[Main] Agent đã dừng.")


if __name__ == "__main__":
    main()
