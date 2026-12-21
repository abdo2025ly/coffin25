"""Unit tests for ABDO Subdomain Scanner v2.0."""

from __future__ import annotations

import csv
import json
import os
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Ensure local modules can be tested even in minimal stdlib-only environments.
try:
    import requests  # noqa: F401
except ModuleNotFoundError:
    requests_stub = types.ModuleType("requests")

    class _RequestException(Exception):
        pass

    class _Session:
        def __init__(self) -> None:
            self.headers = {}

        def mount(self, *_args, **_kwargs) -> None:
            pass

        def get(self, *_args, **_kwargs):
            raise NotImplementedError

        def post(self, *_args, **_kwargs):
            raise NotImplementedError

        def close(self) -> None:
            pass

    requests_stub.RequestException = _RequestException
    requests_stub.Session = _Session
    requests_stub.get = lambda *_a, **_kw: None
    requests_stub.post = lambda *_a, **_kw: None
    adapters_stub = types.ModuleType("requests.adapters")
    adapters_stub.HTTPAdapter = object
    urllib3_stub = types.ModuleType("urllib3")
    urllib3_stub.disable_warnings = lambda *_a, **_kw: None
    urllib3_stub.exceptions = types.SimpleNamespace(InsecureRequestWarning=Warning)
    sys.modules["requests"] = requests_stub
    sys.modules["requests.adapters"] = adapters_stub
    sys.modules["urllib3"] = urllib3_stub

from abdo_scanner.config import (
    clear_telegram_config,
    load_telegram_config,
    save_telegram_config,
)
from abdo_scanner.discovery import discover_subdomains, query_source
from abdo_scanner.exporter import build_output_dir, export_results
from abdo_scanner.models import HostResult, ScanConfig, ScanSummary, TelegramConfig
from abdo_scanner.scanner import probe_host, scan_subdomains
from abdo_scanner.telegram_client import (
    deliver_scan_report,
    format_summary_message,
    validate_bot,
)
from abdo_scanner.utils import (
    clean_subdomains,
    extract_title,
    is_subdomain_of,
    is_valid_domain,
    mask_secret,
    normalize_domain,
    parse_status_filter,
)


class FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        json_data=None,
        text: str = "",
        headers: dict | None = None,
        url: str = "",
        body: bytes = b"",
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text
        self.headers = headers or {}
        self.url = url
        self._body = body
        self.encoding = "utf-8"

    def json(self):
        if self._json_data is None:
            raise ValueError("No JSON data")
        return self._json_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 8192):
        if self._body:
            yield self._body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class UtilsTests(unittest.TestCase):
    def test_normalize_domain(self) -> None:
        self.assertEqual(normalize_domain("  HTTPS://Example.COM:443/login "), "example.com")
        self.assertEqual(normalize_domain("*.sub.example.com."), "sub.example.com")
        self.assertEqual(normalize_domain("user@api.example.com/v1"), "api.example.com")
        self.assertEqual(normalize_domain(""), "")

    def test_is_valid_domain(self) -> None:
        self.assertTrue(is_valid_domain("example.com"))
        self.assertTrue(is_valid_domain("sub-1.example.co.ly"))
        self.assertFalse(is_valid_domain("127.0.0.1"))
        self.assertFalse(is_valid_domain("localhost"))
        self.assertFalse(is_valid_domain("-bad.example.com"))
        self.assertFalse(is_valid_domain("bad..example.com"))

    def test_strict_subdomain_scoping(self) -> None:
        self.assertTrue(is_subdomain_of("api.example.com", "example.com"))
        self.assertTrue(is_subdomain_of("example.com", "example.com"))
        self.assertFalse(is_subdomain_of("evil-example.com", "example.com"))
        self.assertFalse(is_subdomain_of("example.com.evil.org", "example.com"))

    def test_clean_subdomains_filters_wildcards_and_duplicates(self) -> None:
        raw = [
            "*.example.com\nAPI.example.com",
            "https://www.example.com/home",
            "evil-example.com",
            "api.example.com",
            "bad*mid.example.com",
            "mail.example.com",
        ]
        self.assertEqual(
            clean_subdomains(raw, "example.com"),
            ["api.example.com", "example.com", "mail.example.com", "www.example.com"],
        )

    def test_parse_status_filter(self) -> None:
        self.assertIsNone(parse_status_filter("  "))
        self.assertEqual(parse_status_filter("200, 301,403"), {200, 301, 403})
        with self.assertRaises(ValueError):
            parse_status_filter("200,abc")
        with self.assertRaises(ValueError):
            parse_status_filter("99")

    def test_extract_title_and_mask_secret(self) -> None:
        snippet = "<html><head><TITLE>\n  Hello &amp;  World  </TITLE></head></html>"
        self.assertEqual(extract_title(snippet), "Hello & World")
        self.assertEqual(extract_title("<title>" + "A" * 100 + "</title>", max_length=10), "AAAAAAAAA…")
        self.assertEqual(extract_title("<html>no title</html>"), "")
        self.assertEqual(mask_secret("1234567890abcdef"), "1234…cdef")
        self.assertEqual(mask_secret("short"), "*****")


class ConfigTests(unittest.TestCase):
    def test_save_load_override_and_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            tg = TelegramConfig(bot_token="123:ABC", chat_id="999")
            saved = save_telegram_config(tg, config_path=cfg_path)
            self.assertEqual(saved, cfg_path)
            mode = stat.S_IMODE(cfg_path.stat().st_mode)
            self.assertEqual(mode, 0o600)

            with patch.dict(os.environ, {}, clear=True):
                loaded = load_telegram_config(config_path=cfg_path)
                self.assertEqual(loaded, tg)

            with patch.dict(os.environ, {"ABDO_BOT_TOKEN": "env:tok"}, clear=False):
                overridden = load_telegram_config(config_path=cfg_path)
                self.assertEqual(overridden.bot_token, "env:tok")
                self.assertEqual(overridden.chat_id, "999")

            explicit = load_telegram_config(
                config_path=cfg_path,
                token_override="cli:tok",
                chat_id_override="42",
            )
            self.assertEqual(explicit, TelegramConfig(bot_token="cli:tok", chat_id="42"))
            self.assertTrue(clear_telegram_config(config_path=cfg_path))
            self.assertFalse(clear_telegram_config(config_path=cfg_path))


class DiscoveryTests(unittest.TestCase):
    def test_crtsh_source_parsing(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(
            status_code=200,
            json_data=[
                {"name_value": "*.example.com\napi.example.com", "common_name": "www.example.com"},
                {"name_value": "fakeexample.com"},
            ],
        )
        result = query_source("crtsh", "example.com", retries=0, session=session)
        self.assertTrue(result.ok)
        self.assertEqual(result.subdomains, ["api.example.com", "example.com", "www.example.com"])

    def test_hackertarget_source_parsing(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(
            status_code=200,
            text="portal.example.com,1.2.3.4\napi.example.com,5.6.7.8\nother.net,9.9.9.9\n",
        )
        result = query_source("hackertarget", "example.com", retries=0, session=session)
        self.assertTrue(result.ok)
        self.assertEqual(result.subdomains, ["api.example.com", "portal.example.com"])

    def test_otx_and_anubis_sources(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(
            status_code=200,
            json_data={"passive_dns": [{"hostname": "vpn.example.com"}, {"hostname": "evil.com"}]},
        )
        otx = query_source("otx", "example.com", retries=0, session=session)
        self.assertEqual(otx.subdomains, ["vpn.example.com"])

        session.get.return_value = FakeResponse(
            status_code=200,
            json_data=["dev.example.com", "staging.example.com", "nope.org"],
        )
        anubis = query_source("anubis", "example.com", retries=0, session=session)
        self.assertEqual(anubis.subdomains, ["dev.example.com", "staging.example.com"])

    def test_discover_merges_and_reports_errors(self) -> None:
        from abdo_scanner.models import SourceResult

        def fake_query(source, domain, timeout, retries, user_agent):
            if source == "crtsh":
                return SourceResult(source="crtsh", subdomains=["api.example.com", "www.example.com"])
            if source == "hackertarget":
                return SourceResult(source="hackertarget", subdomains=["api.example.com", "blog.example.com"])
            return SourceResult(source=source, error="timeout")

        with patch("abdo_scanner.discovery.query_source", side_effect=fake_query):
            subs, counts, errors = discover_subdomains(
                "example.com",
                sources=("crtsh", "hackertarget", "otx"),
            )

        self.assertEqual(subs, ["api.example.com", "blog.example.com", "www.example.com"])
        self.assertEqual(counts, {"crtsh": 2, "hackertarget": 2, "otx": 0})
        self.assertEqual(errors, {"otx": "timeout"})


class ScannerTests(unittest.TestCase):
    def test_probe_host_captures_metadata(self) -> None:
        cfg = ScanConfig(domain="example.com", schemes=("https", "http"), resolve_dns=True)
        session = MagicMock()
        session.get.return_value = FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx", "Content-Length": "42"},
            url="https://api.example.com/v1",
            body=b"<html><head><title>API Portal</title></head></html>",
        )
        with patch("abdo_scanner.scanner.resolve_ip", return_value="93.184.216.34"):
            result = probe_host("api.example.com", cfg, session=session)

        self.assertTrue(result.alive)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.ip, "93.184.216.34")
        self.assertEqual(result.title, "API Portal")
        self.assertEqual(result.server, "nginx")
        self.assertEqual(result.content_length, 42)
        self.assertEqual(result.redirect_url, "https://api.example.com/v1")

    def test_probe_host_status_filter_and_dns_fail(self) -> None:
        cfg = ScanConfig(domain="example.com", status_filter={200}, resolve_dns=True)
        with patch("abdo_scanner.scanner.resolve_ip", return_value=None):
            dead = probe_host("missing.example.com", cfg)
        self.assertFalse(dead.alive)
        self.assertEqual(dead.error, "DNS resolution failed")

        session = MagicMock()
        session.get.return_value = FakeResponse(status_code=404, url="https://old.example.com")
        with patch("abdo_scanner.scanner.resolve_ip", return_value="1.2.3.4"):
            filtered = probe_host("old.example.com", cfg, session=session)
        self.assertFalse(filtered.alive)
        self.assertEqual(filtered.error, "Filtered status 404")

    def test_scan_subdomains_sorts_live_results(self) -> None:
        cfg = ScanConfig(domain="example.com", threads=4)
        fake_map = {
            "b.example.com": HostResult(host="b.example.com", alive=True, status_code=301, url="https://b.example.com"),
            "a.example.com": HostResult(host="a.example.com", alive=True, status_code=200, url="https://a.example.com"),
            "c.example.com": HostResult(host="c.example.com", alive=False, error="timeout"),
        }
        with patch("abdo_scanner.scanner.probe_host", side_effect=lambda h, _c: fake_map[h]):
            live, scanned, interrupted = scan_subdomains(list(fake_map.keys()), cfg)

        self.assertFalse(interrupted)
        self.assertEqual(scanned, 3)
        self.assertEqual([h.host for h in live], ["a.example.com", "b.example.com"])


class ExporterAndTelegramTests(unittest.TestCase):
    def _sample_summary(self) -> ScanSummary:
        return ScanSummary(
            domain="example.com",
            started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:05+00:00",
            duration_seconds=5.0,
            total_discovered=2,
            total_scanned=2,
            live_hosts=[
                HostResult(
                    host="api.example.com",
                    alive=True,
                    url="https://api.example.com",
                    scheme="https",
                    status_code=200,
                    ip="1.2.3.4",
                    title="API <Home>",
                    server="cloudflare",
                    response_time_ms=123.4,
                )
            ],
            all_subdomains=["api.example.com", "dead.example.com"],
            source_stats={"crtsh": 2},
        )

    def test_export_txt_csv_json(self) -> None:
        summary = self._sample_summary()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = build_output_dir("example.com", Path(tmp) / "out")
            artifacts = export_results(summary, out_dir, formats=("txt", "csv", "json"))

            self.assertTrue(artifacts["subdomains_txt"].is_file())
            self.assertEqual(artifacts["live_txt"].read_text(encoding="utf-8").strip(), "https://api.example.com")

            with artifacts["csv"].open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status_code"], "200")
            self.assertEqual(rows[0]["ip"], "1.2.3.4")

            data = json.loads(artifacts["json"].read_text(encoding="utf-8"))
            self.assertEqual(data["totals"]["live"], 1)
            self.assertEqual(data["domain"], "example.com")

    def test_telegram_validate_format_and_deliver(self) -> None:
        summary = self._sample_summary()
        tg = TelegramConfig(bot_token="123:TOKEN", chat_id="555")
        session = MagicMock()
        session.get.return_value = FakeResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            json_data={"ok": True, "result": {"id": 555}},
        )
        ok, detail = validate_bot(tg, session=session)
        self.assertTrue(ok)
        self.assertEqual(detail, "OK")

        msg = format_summary_message(summary)
        self.assertIn("example.com", msg)
        self.assertIn("Live: <b>1</b>", msg)

        session.post.return_value = FakeResponse(status_code=200)
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            report.write_text("{}", encoding="utf-8")
            sent, err = deliver_scan_report(tg, summary, [report], session=session)
            self.assertTrue(sent)
            self.assertEqual(err, "OK")
            self.assertEqual(session.post.call_count, 2)


if __name__ == "__main__":
    unittest.main()
