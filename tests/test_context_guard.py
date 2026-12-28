"""Tests use clearly fake secret values only."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from context_guard import build_bundle, estimate_tokens, redact  # noqa: E402


def test_redacts_provider_keys():
    text = ("key = 'sk-proj-FAKEFAKEFAKEFAKEFAKE1234'\n"
            "gh = 'ghp_" + "A" * 36 + "'\n"
            "aws = 'AKIAIOSFODNN7EXAMPLE'\n")
    clean, findings = redact(text)
    assert "FAKEFAKE" not in clean and "AKIA" not in clean
    assert sum(f["count"] for f in findings) == 3


def test_redacts_mcp_style_token_and_url_password():
    text = ('{"env": {"GITHUB_TOKEN": "ghp_' + "B" * 36 + '"}}\n'
            "DATABASE_URL=postgres://user:s3cr3tpass@db.example.com:5432/app\n")
    clean, _ = redact(text)
    assert "s3cr3tpass" not in clean
    assert "postgres://user:[REDACTED:url-password]@db.example.com" in clean


def test_keeps_normal_code_untouched():
    text = "def add(a, b):\n    return a + b  # token budget is 4000\n"
    clean, findings = redact(text)
    assert clean == text and findings == []


def test_bundle_excludes_env_and_reports(tmp_path):
    (tmp_path / ".env").write_text("SECRET_KEY=do-not-share-this\n")
    (tmp_path / "app.py").write_text(
        "API_KEY = 'sk-ant-FAKEFAKEFAKEFAKEFAKE99'\nprint('hi')\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("ignored")
    bundle, report = build_bundle(tmp_path)
    assert "do-not-share-this" not in bundle
    assert "FAKEFAKE" not in bundle and "print('hi')" in bundle
    assert report["secret_files_excluded"] == [".env"]
    assert report["total_redactions"] == 1
    assert report["files_included"] == 1


def test_token_estimate():
    assert estimate_tokens("x" * 400) == 100
