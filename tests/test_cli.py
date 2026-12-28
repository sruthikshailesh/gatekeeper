from toolcall_gatekeeper.cli import main


def test_init_then_check(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    assert main(["init"]) == 0  # running it again keeps what is there
    good = '{"to": "a@yourcompany.com", "subject": "Hi", "body": "Hello"}'
    assert main(["check", "send_email", good]) == 0
    assert main(["check", "send_email", good.replace("yourcompany", "evil")]) == 1
    assert "domain_not_in_allowlist" in capsys.readouterr().out
    assert main(["check", "send_email", "{"]) == 2
    assert main(["check", "send_email", "{}", "--policy", "missing.yaml"]) == 2


def test_serve_refuses_a_public_address_without_a_key(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GATEKEEPER_API_KEY", raising=False)
    main(["init"])
    assert main(["serve", "--host", "0.0.0.0"]) == 2
    assert "GATEKEEPER_API_KEY" in capsys.readouterr().err
