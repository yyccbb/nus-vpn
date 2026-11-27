from __future__ import annotations

import inspect
import os
import subprocess
import sys
import time

import pytest

from nus_vpn import cli


@pytest.fixture
def config_home(tmp_path, monkeypatch):
    """Point openconnect-sso's config at a temp dir instead of ~/.config."""
    import xdg.BaseDirectory as base

    monkeypatch.setattr(base, "xdg_config_home", str(tmp_path))
    monkeypatch.setattr(base, "xdg_config_dirs", [str(tmp_path)])
    return tmp_path


# --- auto-fill rules ---------------------------------------------------------


def _rules():
    return cli.AUTO_FILL_RULES["https://*"]


def test_error_stops_come_before_any_fill_or_click():
    # A rejected password must end the pass before it can be submitted again.
    rules = _rules()
    first_action = next(i for i, r in enumerate(rules) if r.get("action") != "stop")
    stops = [r["selector"] for r in rules[:first_action]]
    assert stops == ["div[id=passwordError]", "span[id=errorText]:not(:empty)"]


def test_nus_submit_is_clicked_once():
    rules = _rules()
    click = rules.index({"selector": "span[id=submitButton]", "action": "click"})
    assert rules[click + 1] == {"selector": "span[id=submitButton]", "action": "stop"}


def test_password_is_filled_before_the_nus_submit_click():
    rules = _rules()
    fill = rules.index({"selector": "input[id=passwordInput]", "fill": "password"})
    click = rules.index({"selector": "span[id=submitButton]", "action": "click"})
    assert fill < click


def test_rules_leave_mfa_to_the_user():
    assert all(rule.get("fill") != "totp" for rule in _rules())
    selectors = {rule["selector"] for rule in _rules()}
    assert "a[id=signInAnotherWay]" not in selectors
    assert "div[data-value=PhoneAppOTP]" not in selectors


# --- config, through openconnect-sso's own loader ----------------------------


def test_not_set_up_before_setup(config_home):
    assert cli._saved() is None


def test_saved_config_round_trips(config_home):
    from openconnect_sso import config as sso

    cli.save_config("https://vpn.example/Group", "alice@nus.edu.sg")

    assert cli._saved() == ("https://vpn.example/Group", "alice@nus.edu.sg")
    loaded = sso.load()
    assert loaded.default_profile.vpn_url == "https://vpn.example/Group"
    reloaded = [
        {k: v for k, v in rule.as_dict().items() if v is not None}
        for rule in loaded.auto_fill_rules["https://*"]
    ]
    assert reloaded == _rules()


def test_config_file_never_holds_the_password(config_home):
    import tomllib

    cli.save_config("https://vpn.example/Group", "alice@nus.edu.sg")
    text = (config_home / "openconnect-sso" / "config.toml").read_text()
    assert tomllib.loads(text)["credentials"] == {"username": "alice@nus.edu.sg"}


def test_up_before_setup_says_so(config_home, capsys):
    assert cli.main(["up"]) == 1
    assert "vpn setup" in capsys.readouterr().err


# --- the parts of openconnect-sso this module calls directly -----------------


def test_openconnect_sso_internals_match_what_we_call():
    from openconnect_sso import config as sso
    from openconnect_sso.authenticator import AuthCompleteResponse, Authenticator

    assert list(inspect.signature(Authenticator.__init__).parameters) == [
        "self", "host", "proxy", "credentials", "version",
    ]  # fmt: skip
    assert inspect.iscoroutinefunction(Authenticator.authenticate)
    fields = {a.name for a in AuthCompleteResponse.__attrs_attrs__}
    assert {"session_token", "server_cert_hash"} <= fields
    assert sso.DisplayMode.SHOWN
    assert sso.APP_NAME == "openconnect-sso"


# --- Touch ID for sudo -------------------------------------------------------

TEMPLATE = (
    "# sudo_local: local config file which survives system update\n"
    "# uncomment following line to enable Touch ID for sudo\n"
    "#auth       sufficient     pam_tid.so\n"
)


def test_commented_template_is_not_enabled():
    assert not cli.touch_id_enabled(TEMPLATE)
    assert not cli.touch_id_enabled("")


def test_enabling_keeps_existing_lines_and_is_idempotent():
    other = "auth       sufficient     pam_watchid.so\n"
    once = cli.with_touch_id(other)
    assert once == other + cli.TOUCH_ID_LINE + "\n"
    assert cli.touch_id_enabled(once)
    assert cli.with_touch_id(once) == once


def test_enabling_from_nothing_writes_just_the_line():
    assert cli.with_touch_id("") == cli.TOUCH_ID_LINE + "\n"


def test_differently_spaced_line_counts_as_enabled():
    assert cli.touch_id_enabled("auth sufficient pam_tid.so\n")


# --- starting the tunnel -----------------------------------------------------


def test_tunnel_command_backgrounds_and_reads_cookie_from_stdin():
    argv = cli.tunnel_argv("/opt/homebrew/bin/openconnect", "https://vpn/G", "sha1:ab")
    assert argv[0] == "sudo"
    oc = argv.index("/opt/homebrew/bin/openconnect")
    assert argv[oc - 1] == cli._DETACH
    assert "--background" in argv and "--cookie-on-stdin" in argv
    assert argv[argv.index("--servercert") + 1] == "sha1:ab"
    assert argv[-1] == "https://vpn/G"
    assert not any("cookie=" in a or a == "--cookie" for a in argv)


def test_detach_launcher_runs_the_command_in_its_own_session(tmp_path):
    out = tmp_path / "out"
    log = tmp_path / "log"
    script = 'cat > "$1"; echo to-stdout; sleep 1'
    with open(log, "w") as log_file:  # a file, as in `vpn up`: a pipe would block
        started = subprocess.run(
            [sys.executable, "-I", "-c", cli._DETACH, "/bin/sh", "-c", script, "sh", str(out)],
            input=b"the-cookie",
            stdout=subprocess.PIPE,
            stderr=log_file,
            timeout=10,
        )
    # The launcher returns at once, reporting the pid of the detached command.
    pid = int(started.stdout)
    assert cli._alive(pid)
    assert os.getsid(pid) == pid != os.getsid(0)
    assert cli._wait(lambda: not cli._alive(pid), 5)
    # stdin reached the command; its stdout was folded into stderr (the log).
    assert out.read_text() == "the-cookie"
    assert log.read_text() == "to-stdout\n"


def test_alive_is_false_for_a_reaped_process():
    proc = subprocess.Popen(["/usr/bin/true"])
    proc.wait()
    assert not cli._alive(proc.pid)


def test_wait_times_out():
    start = time.monotonic()
    assert not cli._wait(lambda: False, 0.3)
    assert time.monotonic() - start < 2


# --- status / down -----------------------------------------------------------


def test_status_reports_and_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_pids", lambda: [])
    assert cli.main(["status"]) == 1
    assert "Not connected" in capsys.readouterr().out

    monkeypatch.setattr(cli, "_pids", lambda: [4242])
    assert cli.main(["status"]) == 0
    assert "4242" in capsys.readouterr().out


def test_down_when_not_connected_does_not_call_sudo(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_pids", lambda: [])
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))
    assert cli.main(["down"]) == 0
    assert "Not connected" in capsys.readouterr().out


def test_up_when_already_connected_does_nothing(config_home, monkeypatch, capsys):
    cli.save_config("https://vpn.example/Group", "alice@nus.edu.sg")
    monkeypatch.setattr(cli, "_find_openconnect", lambda: "/opt/homebrew/bin/openconnect")
    monkeypatch.setattr(cli, "_pids", lambda: [4242])
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))
    assert cli.main(["up"]) == 0
    assert "Already connected" in capsys.readouterr().out


def test_up_without_openconnect_says_how_to_install(config_home, monkeypatch, capsys):
    cli.save_config("https://vpn.example/Group", "alice@nus.edu.sg")
    monkeypatch.setattr(cli, "_find_openconnect", lambda: None)
    assert cli.main(["up"]) == 1
    assert "brew install openconnect" in capsys.readouterr().err


def test_bare_command_prints_help(capsys):
    assert cli.main([]) == 0
    assert "setup" in capsys.readouterr().out
