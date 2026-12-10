"""Tests for scanner.api: retry, chunking, scan orchestration."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402

from scanner import api  # noqa: E402
from test.helpers import FakeResponse  # noqa: E402
from test.fixtures import SAMPLE_SCAN_RESULT  # noqa: E402


class ChunkedTests(unittest.TestCase):
    def test_splits_into_max_size_chunks(self):
        chunks = list(api.chunked(list(range(250)), 100))
        self.assertEqual([len(c) for c in chunks], [100, 100, 50])

    def test_empty(self):
        self.assertEqual(list(api.chunked([], 100)), [])

    def test_invalid_size(self):
        with self.assertRaises(ValueError):
            list(api.chunked([1, 2], 0))


class RetryTests(unittest.TestCase):
    def test_retries_on_429_then_succeeds(self):
        session = mock.Mock()
        session.request.side_effect = [
            FakeResponse(429, headers={"Retry-After": "0"}),
            FakeResponse(200, json_data={"ok": True}),
        ]
        slept = []
        resp = api.request_with_retry(session, "GET", "http://x", sleep=slept.append)
        self.assertEqual(resp.json(), {"ok": True})
        self.assertEqual(session.request.call_count, 2)
        self.assertEqual(slept, [0.0])

    def test_default_timeout_applied(self):
        session = mock.Mock()
        session.request.return_value = FakeResponse(200, {"ok": True})
        api.request_with_retry(session, "GET", "http://x")
        _, kwargs = session.request.call_args
        self.assertIn("timeout", kwargs)
        self.assertEqual(kwargs["timeout"], api.DEFAULT_TIMEOUT)

    def test_explicit_timeout_preserved(self):
        session = mock.Mock()
        session.request.return_value = FakeResponse(200, {"ok": True})
        api.request_with_retry(session, "GET", "http://x", timeout=5)
        _, kwargs = session.request.call_args
        self.assertEqual(kwargs["timeout"], 5)

    def test_raises_after_max_retries(self):
        session = mock.Mock()
        session.request.return_value = FakeResponse(500, headers={"Retry-After": "0"})
        with self.assertRaises(requests.HTTPError):
            api.request_with_retry(
                session, "GET", "http://x", max_retries=2, sleep=lambda _: None
            )

    def test_non_retryable_4xx_raises_immediately(self):
        session = mock.Mock()
        session.request.return_value = FakeResponse(403)
        with self.assertRaises(requests.HTTPError):
            api.request_with_retry(session, "GET", "http://x", sleep=lambda _: None)
        self.assertEqual(session.request.call_count, 1)


class SubmitScanTests(unittest.TestCase):
    def test_rejects_more_than_100_workspaces(self):
        with self.assertRaises(ValueError):
            api.submit_scan(mock.Mock(), ["w"] * 101)

    def test_rejects_empty(self):
        with self.assertRaises(ValueError):
            api.submit_scan(mock.Mock(), [])


class ScanAllWorkspacesTests(unittest.TestCase):
    def test_batches_and_collects_results(self):
        ids = [f"w{i}" for i in range(250)]
        with mock.patch.object(
            api, "submit_scan", side_effect=lambda s, b, **k: f"scan-{len(b)}"
        ) as sub, mock.patch.object(api, "poll_scan") as poll, mock.patch.object(
            api, "get_scan_result", return_value=SAMPLE_SCAN_RESULT
        ) as res:
            results = api.scan_all_workspaces(mock.Mock(), ids)
        self.assertEqual(sub.call_count, 3)
        self.assertEqual(poll.call_count, 3)
        self.assertEqual(res.call_count, 3)
        self.assertEqual(len(results), 3)


class FabricConnectionsTests(unittest.TestCase):
    def test_lists_all_pages(self):
        with mock.patch.object(
            api,
            "request_with_retry",
            side_effect=[
                FakeResponse(
                    200,
                    {
                        "value": [{"id": "connection-1"}],
                        "continuationUri": "https://next-page",
                    },
                ),
                FakeResponse(200, {"value": [{"id": "connection-2"}]}),
            ],
        ) as request:
            rows = api.list_fabric_connections(mock.Mock())

        self.assertEqual([row["id"] for row in rows], ["connection-1", "connection-2"])
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args_list[1].args[2], "https://next-page")


class CloudTests(unittest.TestCase):
    def tearDown(self):
        api.apply_cloud("AzureCloud")  # restore public cloud for other tests

    def test_us_government_endpoints(self):
        cfg = api.apply_cloud("AzureUSGovernment")
        self.assertEqual(cfg["authority_host"], "https://login.microsoftonline.us")
        self.assertEqual(api.PBI_BASE, "https://api.powerbigov.us/v1.0/myorg")
        self.assertEqual(api.GRAPH_RESOURCE, "https://graph.microsoft.us")
        self.assertEqual(api.PBI_SCOPE, [f"{api.PBI_RESOURCE}/.default"])

    def test_unknown_cloud_raises(self):
        with self.assertRaises(ValueError):
            api.apply_cloud("MarsCloud")

    def test_env_override(self):
        with mock.patch.dict(
            os.environ, {"FABRIC_PBI_BASE": "https://custom.example/v1.0/myorg"}
        ):
            api.apply_cloud("AzureCloud")
        self.assertEqual(api.PBI_BASE, "https://custom.example/v1.0/myorg")


class PollScanTests(unittest.TestCase):
    def test_stops_on_succeeded(self):
        with mock.patch.object(
            api,
            "request_with_retry",
            side_effect=[
                FakeResponse(200, {"status": "Running"}),
                FakeResponse(200, {"status": "Succeeded"}),
            ],
        ):
            api.poll_scan(mock.Mock(), "sid", interval=0, sleep=lambda _: None)

    def test_raises_on_failed(self):
        with mock.patch.object(
            api, "request_with_retry", return_value=FakeResponse(200, {"status": "Failed"})
        ):
            with self.assertRaises(RuntimeError):
                api.poll_scan(mock.Mock(), "sid", interval=0, sleep=lambda _: None)


if __name__ == "__main__":
    unittest.main()
