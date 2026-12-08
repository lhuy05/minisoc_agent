import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import llm_client
import main


def _response(content=None, tool_calls=None):
    message = SimpleNamespace(content=content, tool_calls=tool_calls or [])
    return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def _tool_call(name, arguments, call_id="call-1"):
    function = SimpleNamespace(name=name, arguments=arguments)
    return SimpleNamespace(id=call_id, function=function)


class DispatchToolTests(unittest.TestCase):
    @patch("llm_client.check_ip_whitelist")
    def test_dispatch_validates_and_normalizes_whitelist_ip(self, check_whitelist):
        check_whitelist.return_value = {"is_whitelisted": False}

        result = llm_client.dispatch_tool(
            "check_ip_whitelist",
            json.dumps({"ip": "192.0.2.1"}),
        )

        self.assertEqual(result, {"is_whitelisted": False})
        check_whitelist.assert_called_once_with("192.0.2.1")

    @patch("llm_client.query_recent_logs")
    def test_dispatch_rejects_invalid_direction(self, query_logs):
        result = llm_client.dispatch_tool(
            "query_recent_logs",
            {"ip": "192.0.2.1", "direction": "both"},
        )

        self.assertIn("error", result)
        query_logs.assert_not_called()

    def test_dispatch_never_exposes_unknown_or_action_tool(self):
        result = llm_client.dispatch_tool("block_ip", {"ip": "192.0.2.1"})

        self.assertIn("error", result)
        available_tools = {
            tool["function"]["name"] for tool in llm_client.TOOLS
        }
        self.assertNotIn("block_ip", available_tools)


class ToolCallLoopTests(unittest.TestCase):
    def test_runs_read_only_tool_then_returns_final_answer(self):
        client = Mock()
        client.chat.completions.create.side_effect = [
            _response(tool_calls=[
                _tool_call("query_recent_logs", '{"ip":"192.0.2.1"}')
            ]),
            _response(content='{"summary":"checked"}'),
        ]
        messages = [{"role": "user", "content": "Check this IP"}]

        with patch(
            "llm_client.dispatch_tool",
            return_value={"count": 2},
        ) as dispatch:
            content, error = llm_client._run_tool_call_loop(
                client,
                {
                    "model": "test-model",
                    "max_tokens": 100,
                    "temperature": 0,
                },
                messages,
            )

        self.assertEqual(content, '{"summary":"checked"}')
        self.assertIsNone(error)
        dispatch.assert_called_once_with(
            "query_recent_logs",
            '{"ip":"192.0.2.1"}',
        )
        self.assertEqual(messages[-1]["role"], "tool")
        self.assertEqual(json.loads(messages[-1]["content"]), {"count": 2})

    def test_stops_before_exceeding_tool_call_limit(self):
        client = Mock()
        call_response = _response(tool_calls=[
            _tool_call("query_detail_logs", '{"target":"192.0.2.1"}')
        ])
        client.chat.completions.create.side_effect = [
            call_response for _ in range(llm_client.MAX_TOOL_CALLS + 1)
        ]

        with patch("llm_client.dispatch_tool", return_value={"count": 0}) as dispatch:
            content, error = llm_client._run_tool_call_loop(
                client,
                {
                    "model": "test-model",
                    "max_tokens": 100,
                    "temperature": 0,
                },
                [{"role": "user", "content": "Check history"}],
            )

        self.assertEqual(content, "")
        self.assertIn("ngân sách", error)
        self.assertEqual(dispatch.call_count, llm_client.MAX_TOOL_CALLS)

    @patch("llm_client._run_tool_call_loop")
    @patch("llm_client.check_ip_whitelist")
    @patch("llm_client.OpenAI")
    @patch("llm_client.load_config")
    def test_analysis_loop_error_fails_closed_for_auto_block(
        self,
        load_config,
        openai_client,
        check_whitelist,
        run_tool_loop,
    ):
        load_config.return_value = {
            "llm": {
                "api_key": "test-key",
                "base_url": "https://example.invalid",
            },
        }
        check_whitelist.return_value = {"is_whitelisted": False}
        run_tool_loop.return_value = (
            json.dumps({
                "recommend_block": True,
                "recommend_process_response": True,
            }),
            "tool call limit reached",
        )
        alert = {
            "rule": {"id": "test", "level": 12, "description": "test alert"},
            "data": {"srcip": "203.0.113.5"},
        }

        result = llm_client.run_agent(alert)

        self.assertFalse(result["recommend_block"])
        self.assertFalse(result["recommend_process_response"])
        self.assertEqual(result["analysis_error"], "tool call limit reached")
        self.assertIn("không tự động block", result["recommendation"])
        openai_client.assert_called_once()


class AutoBlockPolicyTests(unittest.TestCase):
    def test_auto_block_requires_explicit_ai_recommendation(self):
        alert = {
            "rule": {"level": 12, "description": "test alert", "groups": []},
        }
        policy = {"enabled": True, "min_wazuh_level": 12}
        result = {
            "recommend_block": False,
            "whitelist_verified": True,
            "is_whitelisted": False,
            "block_direction": "source",
            "block_target_ip": "203.0.113.5",
        }

        self.assertFalse(main._should_auto_block(alert, result, policy))

        result["recommend_block"] = True
        self.assertTrue(main._should_auto_block(alert, result, policy))


if __name__ == "__main__":
    unittest.main()
