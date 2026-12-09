import json

from secops_showcase.cli import main


def test_cli_headers_json_pass(tmp_path, capsys):
    hdr_file = tmp_path / "headers.json"
    hdr_file.write_text(
        json.dumps({
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }),
        encoding="utf-8",
    )
    code = main(["--headers-json", str(hdr_file)])
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert out["passed"] is True
    assert out["score"] == 100.0


def test_cli_headers_json_fail(tmp_path, capsys):
    hdr_file = tmp_path / "headers.json"
    hdr_file.write_text(json.dumps({"X-Frame-Options": "DENY"}), encoding="utf-8")
    code = main(["--headers-json", str(hdr_file)])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["passed"] is False
