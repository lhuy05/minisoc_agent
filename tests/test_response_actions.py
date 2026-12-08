import json
import unittest
from unittest.mock import Mock, patch

import notifier
import responder
import tools
from tools import extract_response_targets, is_allowed_response_directory


class ResponseTargetTests(unittest.TestCase):
    def test_extracts_pid_executable_and_directory_from_alert_fields(self):
        alert = {
            "data": {
                "audit": {
                    "pid": "4242",
                    "exe": "/tmp/incident/malware",
                }
            }
        }

        self.assertEqual(
            extract_response_targets(alert),
            {
                "pid": "4242",
                "executable": "/tmp/incident/malware",
                "directories": ["/tmp/incident"],
            },
        )

    def test_rejects_invalid_pid_and_paths_outside_allowed_roots(self):
        targets = extract_response_targets({
            "data": {
                "audit": {
                    "pid": "1; rm -rf /",
                    "exe": "../../etc/passwd",
                }
            }
        })

        self.assertIsNone(targets["pid"])
        self.assertIsNone(targets["executable"])
        self.assertEqual(targets["directories"], [])
        self.assertFalse(is_allowed_response_directory("/tmp", ["/tmp"]))
        self.assertFalse(is_allowed_response_directory("/tmp/../etc", ["/tmp"]))
        self.assertFalse(is_allowed_response_directory("/tmp-other/incident", ["/tmp"]))
        self.assertTrue(is_allowed_response_directory("/tmp/incident", ["/tmp"]))


class ResponseActionNotificationTests(unittest.TestCase):
    @patch("notifier.requests.post")
    @patch("notifier.load_config")
    def test_private_chat_fallback_displays_process_action_buttons(
        self, load_config, post
    ):
        post.return_value = Mock(ok=True)
        load_config.return_value = {
            "telegram": {
                "bot_token": "test-token",
                "chat_id": "123456",
                "admin_user_ids": [],
            },
            "response_actions": {
                "enabled": True,
                "allowed_directories": ["/tmp"],
            },
        }

        notifier.send_telegram(
            {
                "endpoint_ip": "192.0.2.10",
                "recommend_process_response": True,
            },
            {
                "data": {
                    "audit": {
                        "pid": "4242",
                        "exe": "/tmp/incident/malware",
                    }
                }
            },
        )

        rows = json.loads(post.call_args.kwargs["json"]["reply_markup"])[
            "inline_keyboard"
        ]
        callbacks = [button["callback_data"] for row in rows for button in row]
        self.assertTrue(any(value.startswith("resp:") for value in callbacks))

    @patch("notifier.requests.post")
    @patch("notifier.load_config")
    def test_verified_target_gets_manual_block_and_ignore_without_ai_recommendation(
        self, load_config, post
    ):
        post.return_value = Mock(ok=True)
        load_config.return_value = {
            "telegram": {"bot_token": "test-token", "chat_id": "test-chat"},
            "response_actions": {"enabled": False},
        }

        notifier.send_telegram(
            {
                "block_direction": "source",
                "block_target_ip": "203.0.113.5",
                "whitelist_verified": True,
                "is_whitelisted": False,
                "recommend_block": False,
            }
        )

        payload = post.call_args.kwargs["json"]
        rows = json.loads(payload["reply_markup"])["inline_keyboard"]
        callbacks = [button["callback_data"] for row in rows for button in row]
        labels = [button["text"] for row in rows for button in row]
        self.assertIn("block-src:203.0.113.5", callbacks)
        self.assertTrue(any(value.startswith("ignore:") for value in callbacks))
        self.assertTrue(any("Block thủ công" in value for value in labels))

    @patch("notifier.requests.post")
    @patch("notifier.load_config")
    def test_whitelisted_or_successfully_auto_blocked_target_has_no_manual_block(
        self, load_config, post
    ):
        post.return_value = Mock(ok=True)
        load_config.return_value = {
            "telegram": {"bot_token": "test-token", "chat_id": "test-chat"},
            "response_actions": {"enabled": False},
        }
        result = {
            "block_direction": "source",
            "block_target_ip": "203.0.113.5",
            "whitelist_verified": True,
            "is_whitelisted": True,
            "recommend_block": True,
        }

        notifier.send_telegram(result)
        result.update(
            is_whitelisted=False,
            auto_block_attempted=True,
            auto_block_success=True,
        )
        notifier.send_telegram(result)

        for call in post.call_args_list:
            callbacks = [
                button["callback_data"]
                for row in json.loads(call.kwargs["json"]["reply_markup"])["inline_keyboard"]
                for button in row
            ]
            self.assertFalse(any(value.startswith("block-src:") for value in callbacks))

    @patch("notifier.requests.post")
    @patch("notifier.load_config")
    def test_malicious_process_notice_has_admin_action_buttons(
        self, load_config, post
    ):
        post.return_value = Mock(ok=True)
        load_config.return_value = {
            "telegram": {
                "bot_token": "test-token",
                "chat_id": "test-chat",
                "admin_user_ids": ["123"],
            },
            "response_actions": {
                "enabled": True,
                "allowed_directories": ["/tmp"],
            },
        }
        alert = {
            "data": {
                "audit": {
                    "pid": "4242",
                    "exe": "/tmp/incident/malware",
                }
            }
        }

        notifier.send_telegram(
            {
                "severity": "HIGH",
                "endpoint_ip": "192.0.2.10",
                "recommend_process_response": True,
            },
            alert,
        )

        payload = post.call_args.kwargs["json"]
        rows = json.loads(payload["reply_markup"])["inline_keyboard"]
        response_buttons = [
            button
            for row in rows
            for button in row
            if button["callback_data"].startswith("resp:")
        ]
        self.assertEqual(len(response_buttons), 2)

        actions = [
            notifier.consume_response_action(button["callback_data"].split(":")[1])
            for button in response_buttons
        ]
        process_action = next(
            action for action in actions
            if action["action"] == "terminate_process"
        )
        self.assertEqual(process_action["pid"], "4242")
        self.assertEqual(process_action["agent_ip"], "192.0.2.10")

    @patch("notifier.requests.post")
    @patch("notifier.load_config")
    def test_no_action_buttons_without_process_recommendation(
        self, load_config, post
    ):
        post.return_value = Mock(ok=True)
        load_config.return_value = {
            "telegram": {
                "bot_token": "test-token",
                "chat_id": "test-chat",
                "admin_user_ids": ["123"],
            },
            "response_actions": {
                "enabled": True,
                "allowed_directories": ["/tmp"],
            },
        }

        notifier.send_telegram(
            {"endpoint_ip": "192.0.2.10", "recommend_process_response": False},
            {"data": {"audit": {"pid": "4242", "exe": "/tmp/incident/malware"}}},
        )

        payload = post.call_args.kwargs["json"]
        callbacks = [
            button["callback_data"]
            for row in json.loads(payload["reply_markup"])["inline_keyboard"]
            for button in row
        ]
        self.assertFalse(any(value.startswith("resp:") for value in callbacks))


class ResponseActionAuthorizationTests(unittest.TestCase):
    @patch("responder.load_config")
    def test_private_chat_id_is_admin_when_admin_list_is_empty(self, load_config):
        load_config.return_value = {
            "telegram": {
                "bot_token": "test-token",
                "chat_id": "123456",
                "admin_user_ids": [],
            },
            "response_actions": {"enabled": True},
        }

        instance = responder.TelegramResponder()

        self.assertEqual(instance.admin_user_ids, {"123456"})

    @patch("builtins.print")
    @patch("responder.load_config")
    def test_group_chat_id_does_not_grant_admin_access(self, load_config, _):
        load_config.return_value = {
            "telegram": {
                "bot_token": "test-token",
                "chat_id": "-100123456",
                "admin_user_ids": [],
            },
            "response_actions": {"enabled": True},
        }

        instance = responder.TelegramResponder()

        self.assertEqual(instance.admin_user_ids, set())

    def test_only_configured_admin_can_start_confirmed_action(self):
        instance = responder.TelegramResponder.__new__(responder.TelegramResponder)
        instance.chat_id = "test-chat"
        instance.admin_user_ids = {"123"}
        instance._answer_callback = Mock()
        instance._send_reply = Mock()
        action = {
            "action": "terminate_process",
            "agent_ip": "192.0.2.10",
            "pid": "4242",
            "executable": "/tmp/incident/malware",
        }

        with patch("responder.consume_response_action", return_value=action) as consume, \
                patch("responder.register_response_action", return_value="confirm-token"):
            instance._handle_callback({
                "id": "callback-1",
                "data": "resp:ticket:process",
                "from": {"id": 999},
                "message": {"chat": {"id": "test-chat"}},
            })

        consume.assert_not_called()
        self.assertIn("không nằm trong", instance._send_reply.call_args.args[0])

        with patch("responder.consume_response_action", return_value=action), \
                patch("responder.register_response_action", return_value="confirm-token"):
            instance._handle_callback({
                "id": "callback-2",
                "data": "resp:ticket:process",
                "from": {"id": 123},
                "message": {"chat": {"id": "test-chat"}},
            })

        confirmation = instance._send_reply.call_args.kwargs["reply_markup"]
        confirm_data = confirmation["inline_keyboard"][0][0]["callback_data"]
        self.assertEqual(confirm_data, "resp-confirm:confirm-token")

    @patch("responder.write_action_log")
    @patch("responder.run_remote_response_action", return_value=(True, "sent SIGTERM"))
    @patch("responder.consume_response_action")
    def test_process_action_executes_only_after_confirmation(
        self, consume, run_action, write_log
    ):
        instance = responder.TelegramResponder.__new__(responder.TelegramResponder)
        instance.chat_id = "test-chat"
        instance.admin_user_ids = {"123"}
        instance._answer_callback = Mock()
        instance._send_reply = Mock()
        consume.return_value = {
            "action": "terminate_process",
            "agent_ip": "192.0.2.10",
            "pid": "4242",
            "executable": "/tmp/incident/malware",
        }

        instance._handle_callback({
            "id": "callback-3",
            "data": "resp-confirm:confirm-token",
            "from": {"id": 123},
            "message": {"chat": {"id": "test-chat"}},
        })

        run_action.assert_called_once_with(
            "192.0.2.10",
            "terminate_process",
            pid="4242",
            executable="/tmp/incident/malware",
            path="",
        )
        write_log.assert_called_once()


class RemoteActionValidationTests(unittest.TestCase):
    @patch("tools.subprocess.run")
    @patch("tools.load_config")
    def test_refuses_unapproved_directory_before_ssh(self, load_config, run):
        load_config.return_value = {
            "response_actions": {
                "enabled": True,
                "allowed_directories": ["/tmp"],
            },
            "ssh": {"key_path": "/key", "user": "agent", "timeout": 10},
        }

        success, message = tools.run_remote_response_action(
            "192.0.2.10",
            "delete_directory",
            path="/etc",
        )

        self.assertFalse(success)
        self.assertIn("ngoài", message)
        run.assert_not_called()

    @patch("tools.subprocess.run")
    @patch("tools.load_config")
    def test_allowed_directory_uses_validated_remote_deletion(
        self, load_config, run
    ):
        load_config.return_value = {
            "response_actions": {
                "enabled": True,
                "allowed_directories": ["/tmp"],
            },
            "ssh": {"key_path": "/key", "user": "agent", "timeout": 10},
        }
        run.return_value = Mock(returncode=0, stdout="directory removed", stderr="")

        success, message = tools.run_remote_response_action(
            "192.0.2.10",
            "delete_directory",
            path="/tmp/incident",
        )

        self.assertTrue(success)
        self.assertEqual(message, "directory removed")
        command = run.call_args.args[0][-1]
        self.assertIn("shutil.rmtree", command)
        self.assertIn("/tmp/incident", command)
        self.assertIn("StrictHostKeyChecking=yes", run.call_args.args[0])

    @patch("tools.subprocess.run")
    @patch("tools.load_config")
    def test_process_termination_uses_confirmed_pid_and_executable(
        self, load_config, run
    ):
        load_config.return_value = {
            "response_actions": {
                "enabled": True,
                "allowed_directories": ["/tmp"],
            },
            "ssh": {"key_path": "/key", "user": "agent", "timeout": 10},
        }
        run.return_value = Mock(returncode=0, stdout="SIGTERM sent", stderr="")

        success, message = tools.run_remote_response_action(
            "192.0.2.10",
            "terminate_process",
            pid="4242",
            executable="/tmp/incident/malware",
        )

        self.assertTrue(success)
        self.assertEqual(message, "SIGTERM sent")
        remote_command = run.call_args.args[0][-1]
        self.assertIn("pidfd_send_signal", remote_command)
        self.assertIn("4242", remote_command)
        self.assertNotIn("sudo", remote_command)
        self.assertNotIn("rm -rf", remote_command)


if __name__ == "__main__":
    unittest.main()
