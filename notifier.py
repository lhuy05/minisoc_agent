"""
notifier.py — In ra console, ghi file log chi tiết, gửi Telegram
"""

import json
import ipaddress
import os
import re
import secrets
import requests
import threading
import time
from datetime import datetime
from html import escape

from config_loader import load_config
from tools import extract_response_targets, is_allowed_response_directory


# ============================================================
# Màu terminal
# ============================================================
class Color:
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"


SEVERITY_COLOR = {
    "CRITICAL": Color.RED,
    "HIGH":     Color.RED,
    "MEDIUM":   Color.YELLOW,
    "LOW":      Color.GREEN,
}

_RESPONSE_ACTION_TICKETS: dict[str, tuple[float, dict]] = {}
_RESPONSE_ACTION_TICKETS_LOCK = threading.Lock()


def resolve_admin_user_ids(telegram_config: dict) -> set[str]:
    """Resolve configured admins, using a positive private chat ID as fallback."""
    admin_user_ids = telegram_config.get("admin_user_ids", [])
    if not isinstance(admin_user_ids, list):
        raise ValueError("telegram.admin_user_ids phải là danh sách")

    resolved_ids = {str(user_id) for user_id in admin_user_ids}
    chat_id = str(telegram_config.get("chat_id", ""))
    if (
        not resolved_ids
        and re.fullmatch(r"[0-9]+", chat_id)
        and int(chat_id) > 0
    ):
        resolved_ids.add(chat_id)
    return resolved_ids


def register_response_action(action: dict) -> str:
    """Create a short-lived, one-time token for a Telegram response action."""
    now = time.time()
    with _RESPONSE_ACTION_TICKETS_LOCK:
        expired = [
            token for token, (created_at, _) in _RESPONSE_ACTION_TICKETS.items()
            if now - created_at > 600
        ]
        for token in expired:
            del _RESPONSE_ACTION_TICKETS[token]

        token = secrets.token_urlsafe(9)
        _RESPONSE_ACTION_TICKETS[token] = (now, action)
    return token


def consume_response_action(token: str) -> dict | None:
    """Consume a one-time response action token unless it has expired."""
    with _RESPONSE_ACTION_TICKETS_LOCK:
        entry = _RESPONSE_ACTION_TICKETS.pop(token, None)
    if not entry or time.time() - entry[0] > 600:
        return None
    return entry[1]


def _display_ip(value) -> str:
    if value in (None, "", "unknown"):
        return "Không có trong alert"
    return str(value)


def _whitelist_status(result: dict) -> str:
    if result.get("whitelist_verified") is not True:
        return "Chưa xác minh"
    return "Có" if result.get("is_whitelisted") else "Không"


# ============================================================
# 1. In ra console (gọn)
# ============================================================
def print_console(result: dict):
    severity = result.get("severity", "MEDIUM")
    color = SEVERITY_COLOR.get(severity, Color.CYAN)
    ts = datetime.now().strftime("%H:%M:%S")

    print(f"\n{color}{Color.BOLD}{'='*55}{Color.RESET}")
    print(f"{color}{Color.BOLD}[{ts}] CẢNH BÁO AN NINH — {severity}{Color.RESET}")
    print(f"{color}{'='*55}{Color.RESET}")
    print(f"  IP nguồn   : {Color.BOLD}{_display_ip(result.get('src_ip'))}{Color.RESET}")
    endpoint_ip = result.get("endpoint_ip")
    if endpoint_ip not in (None, "", "unknown"):
        print(f"  Máy/agent  : {_display_ip(endpoint_ip)}")
    print(f"  IP đích    : {_display_ip(result.get('destination_ip'))}")
    print(f"  Tấn công   : {result.get('attack_type', 'N/A')}")
    print(f"  MITRE      : {result.get('mitre_technique', 'N/A')}")
    print(f"  IP mục tiêu trong whitelist: {_whitelist_status(result)}")
    print(f"\n  {Color.BOLD}Tóm tắt:{Color.RESET} {result.get('summary', '')}")
    print(f"\n  {Color.BOLD}Đề xuất:{Color.RESET} {result.get('recommendation', '')}")

    if result.get("auto_block_attempted"):
        direction = result.get("block_direction", "source")
        target_ip = result.get("block_target_ip", "unknown")
        target_label = "IP đích" if direction == "destination" else "IP nguồn"
        status = "THÀNH CÔNG" if result.get("auto_block_success") else "THẤT BẠI"
        print(
            f"\n  {Color.RED}{Color.BOLD}→ TỰ ĐỘNG BLOCK {status}: "
            f"{target_label} {target_ip}{Color.RESET}"
        )
        print(f"  Kết quả: {result.get('auto_block_message', '')}")
    elif result.get("recommend_block"):
        direction = result.get("block_direction", "source")
        target_ip = result.get("block_target_ip", result.get("src_ip", "unknown"))
        target_label = "IP đích" if direction == "destination" else "IP nguồn"
        print(
            f"\n  {Color.RED}{Color.BOLD}→ AGENT ĐỀ XUẤT BLOCK "
            f"{target_label} {target_ip}{Color.RESET}"
        )
    print(f"{color}{'='*55}{Color.RESET}")


# ============================================================
# 2. Ghi file log chi tiết (JSON)
# ============================================================
def write_detail_log(result: dict, raw_alert: dict):
    cfg = load_config()
    log_path = cfg["logging"]["detail_log"]

    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    record = {
        "logged_at": datetime.utcnow().isoformat(),
        "analysis": result,
        "raw_alert": raw_alert
    }

    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def write_action_log(action: str, src_ip: str, success: bool, detail: str = ""):
    cfg = load_config()
    log_path = cfg["logging"]["action_log"]

    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    record = {
        "logged_at": datetime.utcnow().isoformat(),
        "action": action,
        "src_ip": src_ip,
        "success": success,
        "detail": detail
    }

    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


# ============================================================
# 3. Gửi Telegram với nút BLOCK / Bỏ qua
# ============================================================
def send_telegram(result: dict, raw_alert: dict | None = None):
    cfg = load_config()
    tg = cfg["telegram"]
    bot_token = tg["bot_token"]
    chat_id = tg["chat_id"]

    severity = result.get("severity", "MEDIUM")
    src_ip = result.get("src_ip", "N/A")
    destination_ip = result.get("destination_ip", "unknown")
    endpoint_ip = result.get("endpoint_ip")
    block_direction = result.get("block_direction", "none")
    block_target_ip = result.get("block_target_ip", "unknown")
    auto_block_attempted = result.get("auto_block_attempted", False)
    auto_block_success = result.get("auto_block_success", False)

    # Icon theo severity
    icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
    endpoint_line = (
        f"🖥 <b>Máy/agent:</b> <code>{escape(_display_ip(endpoint_ip))}</code>\n"
        if endpoint_ip not in (None, "", "unknown")
        else ""
    )
    auto_block_line = (
        f"🤖 <b>Tự động block:</b> "
        f"{'Thành công' if auto_block_success else 'Thất bại'} — "
        f"{escape(str(result.get('auto_block_message', '')))}\n"
        if auto_block_attempted else ""
    )

    text = (
        f"{icon} <b>CẢNH BÁO AN NINH — {escape(str(severity))}</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"🌐 <b>IP nguồn:</b> <code>{escape(_display_ip(src_ip))}</code>\n"
        f"{endpoint_line}"
        f"🎯 <b>IP đích:</b> <code>{escape(_display_ip(destination_ip))}</code>\n"
        f"⚔️ <b>Tấn công:</b> {escape(str(result.get('attack_type', 'N/A')))}\n"
        f"🎯 <b>MITRE:</b> {escape(str(result.get('mitre_technique', 'N/A')))}\n"
        f"🛡 <b>IP mục tiêu trong whitelist:</b> {escape(_whitelist_status(result))}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"📋 <b>Tóm tắt:</b> {escape(str(result.get('summary', '')))}\n\n"
        + auto_block_line
        + f"💡 <b>Đề xuất:</b> {escape(str(result.get('recommendation', '')))}"
    )

    manual_block_target = None
    if (
        result.get("whitelist_verified") is True
        and result.get("is_whitelisted") is False
        and not auto_block_success
        and block_direction in ("source", "destination")
    ):
        try:
            manual_block_target = str(ipaddress.ip_address(block_target_ip))
        except (TypeError, ValueError):
            manual_block_target = None

    if manual_block_target:
        is_destination = block_direction == "destination"
        block_label = "IP đích" if is_destination else "IP nguồn"
        block_callback = "block-dst" if is_destination else "block-src"
        keyboard = {
            "inline_keyboard": [[
                {
                    "text": f"🚫 Block thủ công {block_label} {manual_block_target}",
                    "callback_data": f"{block_callback}:{manual_block_target}"
                },
                {
                    "text": "❌ Bỏ qua",
                    "callback_data": f"ignore:{manual_block_target}"
                }
            ]]
        }
    else:
        keyboard = {
            "inline_keyboard": [[
                {
                    "text": "👁 Theo dõi",
                    "callback_data": f"ignore:{block_target_ip}"
                }
            ]]
        }

    response_policy = cfg.get("response_actions", {})
    admin_user_ids = resolve_admin_user_ids(tg)
    targets = (
        extract_response_targets(raw_alert)
        if isinstance(raw_alert, dict)
        else {"pid": None, "executable": None, "directories": []}
    )
    process_recommended = result.get("recommend_process_response") is True
    if process_recommended:
        process_details = []
        if targets["pid"]:
            process_details.append(f"PID <code>{escape(targets['pid'])}</code>")
        if targets["executable"]:
            process_details.append(
                f"Executable <code>{escape(targets['executable'])}</code>"
            )
        text += (
            "\n\n🚨 <b>NGHI VẤN TIẾN TRÌNH ĐỘC HẠI</b>\n"
            + ("\n".join(process_details) if process_details else
               "Không tìm thấy PID/executable đủ căn cứ cho thao tác an toàn.")
        )

    endpoint_ip = result.get("endpoint_ip")
    response_buttons = []
    if (
        process_recommended
        and isinstance(response_policy, dict)
        and response_policy.get("enabled") is True
        and admin_user_ids
        and isinstance(raw_alert, dict)
        and endpoint_ip not in (None, "", "unknown")
    ):
        try:
            endpoint_ip = str(ipaddress.ip_address(endpoint_ip))
        except ValueError:
            endpoint_ip = None

        if endpoint_ip:
            if targets["pid"] and targets["executable"]:
                token = register_response_action({
                    "action": "terminate_process",
                    "agent_ip": endpoint_ip,
                    "pid": targets["pid"],
                    "executable": targets["executable"],
                })
                response_buttons.append({
                    "text": f"⏹ Dừng PID {targets['pid']}",
                    "callback_data": f"resp:{token}:process",
                })

            allowed_directories = response_policy.get("allowed_directories", [])
            target_directory = next(
                (
                    candidate
                    for candidate in targets["directories"]
                    if isinstance(allowed_directories, list)
                    and is_allowed_response_directory(
                        candidate, allowed_directories
                    )
                ),
                None,
            )
            if target_directory:
                token = register_response_action({
                    "action": "delete_directory",
                    "agent_ip": endpoint_ip,
                    "path": target_directory,
                })
                response_buttons.append({
                    "text": "🗑 Xóa thư mục được phát hiện",
                    "callback_data": f"resp:{token}:directory",
                })

    if response_buttons:
        keyboard["inline_keyboard"].extend(
            [[button] for button in response_buttons]
        )
        text += (
            "\n\n⚠️ <b>Thao tác tiến trình/thư mục chỉ chạy sau khi admin "
            "được cấu hình xác nhận thêm lần nữa.</b>"
        )
    elif process_recommended:
        text += (
            "\n\nℹ️ <b>Không có nút thao tác:</b> kiểm tra "
            "telegram.admin_user_ids, response_actions.enabled, PID/executable "
            "và allowlist thư mục."
        )

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": json.dumps(keyboard)
    }

    try:
        resp = requests.post(url, json=payload, timeout=10)
        if not resp.ok:
            print(f"[Telegram] Lỗi gửi: {resp.text}")
    except requests.RequestException as e:
        print(f"[Telegram] Không gửi được: {e}")


# ============================================================
# Hàm tổng hợp — gọi 1 lần cho mỗi alert xử lý xong
# ============================================================
def notify_all(result: dict, raw_alert: dict):
    print_console(result)
    try:
        write_detail_log(result, raw_alert)
    except OSError as e:
        print(f"[Log] Không ghi được agent_detail.log: {e}")
    send_telegram(result, raw_alert)
