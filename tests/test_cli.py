from __future__ import annotations

import inspect
import os
import subprocess
import time
from pathlib import Path

import pytest

from nus_vpn import cli

OPENCONNECT = "/opt/homebrew/bin/openconnect"
VPNC_SCRIPT = "/opt/homebrew/etc/vpnc/vpnc-script"


@pytest.fixture
def config_home(tmp_path, monkeypatch):
    """Point openconnect-sso's config at a temp dir instead of ~/.config."""
    import xdg.BaseDirectory as base

    monkeypatch.setattr(base, "xdg_config_home", str(tmp_path))
    monkeypatch.setattr(base, "xdg_config_dirs", [str(tmp_path)])
    return tmp_path


@pytest.fixture
def installed(config_home, tmp_path, monkeypatch):
    """As `vpn setup` leaves things: login saved, root files current, no tunnel."""
    cli.save_config("https://vpn.example/Group", "alice@nus.edu.sg")
    monkeypatch.setattr(cli, "_find_openconnect", lambda: OPENCONNECT)
    monkeypatch.setattr(cli, "_find_vpnc_script", lambda openconnect: VPNC_SCRIPT)
    monkeypatch.setattr(cli, "HELPER_PATH", tmp_path / "helper")
    monkeypatch.setattr(cli, "SCRIPT_PATH", tmp_path / "script")
    monkeypatch.setattr(cli, "LOG_PATH", tmp_path / "log")
    monkeypatch.setattr(cli, "_pids", lambda: [])
    cli.HELPER_PATH.write_text(cli.helper_source(OPENCONNECT))
    cli.SCRIPT_PATH.write_text(cli.script_source(VPNC_SCRIPT))


@pytest.fixture
def running(tmp_path, monkeypatch):
    """A running openconnect. Returns the path of its log, which is not there yet."""
    monkeypatch.setattr(cli, "LOG_PATH", tmp_path / "log")
    monkeypatch.setattr(cli, "_pids", lambda: [4242])
    return tmp_path / "log"


@pytest.fixture
def no_commands(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))


def _rules():
    return cli.AUTO_FILL_RULES["https://*"]


def test_error_stops_come_before_any_fill_or_click():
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


@pytest.fixture
def helper(tmp_path):
    """The helper as `vpn setup` would install it, around a fake openconnect
    that records its arguments and stdin. Run unprivileged."""
    fake = tmp_path / "openconnect"
    fake.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" > {tmp_path}/args\n'
        f"cat > {tmp_path}/stdin\necho to-stdout\nsleep 1\n"
    )
    fake.chmod(0o755)
    path = tmp_path / "helper"
    path.write_text(cli.helper_source(str(fake)))
    path.chmod(0o755)
    return path


def test_up_connects_to_the_node_the_sign_in_ended_on(installed, monkeypatch):
    node = "https://node7.vpn.example/Group"
    monkeypatch.setattr(cli, "_sign_in", lambda *a: (node, "cookie", "sha256:ab"))
    monkeypatch.setattr(cli, "_alive", lambda pid: False)
    pids = iter([[], [4242]])  # not connected before; connected after
    monkeypatch.setattr(cli, "_pids", lambda: next(pids))
    ran = []

    def run(argv, **kwargs):
        ran.append((argv, kwargs.get("input")))
        return subprocess.CompletedProcess(argv, 0, stdout=b"4241\n")

    monkeypatch.setattr(subprocess, "run", run)

    assert cli.main(["up"]) == 0
    assert ran == [
        (["sudo", str(cli.HELPER_PATH), "check"], None),
        (["sudo", str(cli.HELPER_PATH), "up", node, "sha256:ab"], b"cookie"),
    ]


def test_helper_starts_openconnect_in_its_own_session(helper, tmp_path):
    log = tmp_path / "log"
    with open(log, "w") as log_file:  # a file, as in `vpn up`: a pipe would block
        started = subprocess.run(
            [str(helper), "up", "https://node1.vpn.example/Group", "pin-sha256:jO6M+ak/RuR="],
            input=b"the-cookie",
            stdout=subprocess.PIPE,
            stderr=log_file,
            timeout=10,
        )
    pid = int(started.stdout)
    assert cli._alive(pid)
    assert os.getsid(pid) == pid != os.getsid(0)
    assert cli._wait(lambda: not cli._alive(pid), 5)
    assert (tmp_path / "stdin").read_text() == "the-cookie"
    assert (tmp_path / "args").read_text().splitlines() == [
        "--background", "--cookie-on-stdin",
        "--script", str(cli.SCRIPT_PATH),
        "--servercert", "pin-sha256:jO6M+ak/RuR=",
        "--useragent", f"AnyConnect Linux_64 {cli.AC_VERSION}",
        "--version-string", cli.AC_VERSION,
        "https://node1.vpn.example/Group",
    ]  # fmt: skip
    assert log.read_text() == "to-stdout\n"


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["up"],
        ["up", "https://vpn.example/Group"],
        ["up", "sha256:ab", "https://vpn.example/Group"],
        ["up", "http://vpn.example/Group", "sha256:ab"],
        ["up", "--script=/tmp/evil", "sha256:ab"],
        ["up", "https://vpn.example/Group --script=/tmp/evil", "sha256:ab"],
        ["up", "https://vpn.example/Group", "--script=/tmp/evil"],
        ["up", "https://vpn.example/Group", "sha256:ab", "--script=/tmp/evil"],
        ["check", "extra"],
        ["down", "-KILL"],
        ["shell"],
    ],
)
def test_helper_refuses_anything_but_its_three_commands(helper, tmp_path, argv):
    done = subprocess.run([str(helper), *argv], capture_output=True, timeout=10)
    assert done.returncode != 0
    assert not (tmp_path / "args").exists()


def test_helper_check_does_nothing(helper, tmp_path):
    assert subprocess.run([str(helper), "check"], timeout=10).returncode == 0
    assert not (tmp_path / "args").exists()


@pytest.mark.parametrize("openconnect", ["/tmp/it's/openconnect", "/tmp/a\\b", "openconnect"])
def test_helper_source_refuses_a_path_it_cannot_quote(openconnect):
    with pytest.raises(cli.VpnError):
        cli.helper_source(openconnect)


def test_sudo_rule_covers_only_the_helper_and_passes_visudo(tmp_path):
    rule = cli.sudoers_rule("alice")
    active = [line for line in rule.splitlines() if not line.startswith("#")]
    assert active == [f"alice ALL=(root) NOPASSWD: {cli.HELPER_PATH}"]
    path = tmp_path / "sudoers"
    path.write_text(rule)
    checked = subprocess.run(["/usr/sbin/visudo", "-cf", str(path)], capture_output=True)
    assert checked.returncode == 0, checked.stderr


def test_sudo_rule_refuses_an_odd_user_name():
    with pytest.raises(cli.VpnError):
        cli.sudoers_rule("alice ALL=(ALL) NOPASSWD: ALL\n")


@pytest.mark.parametrize("name", ["HELPER_PATH", "SCRIPT_PATH"])
def test_up_with_a_missing_or_stale_root_file_asks_for_setup(installed, no_commands, capsys, name):
    path = getattr(cli, name)
    for_another_install = path.read_text().replace("/opt/homebrew", "/usr/local")
    path.unlink()
    assert cli.main(["up"]) == 1
    assert cli.NEEDS_SETUP in capsys.readouterr().err

    path.write_text(for_another_install)
    assert cli.main(["up"]) == 1
    assert cli.NEEDS_SETUP in capsys.readouterr().err


_changes_routes = pytest.mark.skipif(
    os.geteuid() == 0, reason="as root this would change the routing table"
)


@pytest.fixture
def script(tmp_path):
    """The script as `vpn setup` would install it, around a fake vpnc-script
    that records why it was called. Run unprivileged."""
    fake = tmp_path / "vpnc-script"
    fake.write_text(f'#!/bin/sh\necho "$reason" > {tmp_path}/reason\n')
    fake.chmod(0o755)
    path = tmp_path / "script"
    path.write_text(cli.script_source(str(fake)))
    path.chmod(0o755)
    return path


def _run_script(script, **env):
    return subprocess.run([str(script)], env=env, capture_output=True, text=True, timeout=10)


@_changes_routes
@pytest.mark.parametrize("reason", ["pre-init", "connect", "reconnect", "disconnect"])
def test_script_hands_everything_but_a_reconnect_attempt_to_vpnc_script(script, tmp_path, reason):
    done = _run_script(script, reason=reason, VPNGATEWAY="192.0.2.1", TUNDEV="utun9")
    assert done.returncode == 0
    assert (tmp_path / "reason").read_text() == f"{reason}\n"


def _dead_routes(script, tmp_path, netstat, routes, addresses):
    """Run the script's dead_routes against a routing table, the address each
    route is bound to, and the addresses each interface has."""
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "netstat").write_text(f"#!/bin/sh\ncat <<'EOF'\n{netstat}EOF\n")
    cases = "".join(
        f'"{interface} {net}") echo "sockaddrs: <DST,GATEWAY,NETMASK,IFP,IFA>";'
        f' echo " {net} index: 11 {interface}:aa.bb {bound}" ;;\n'
        for (interface, net), bound in routes.items()
    )
    (tools / "route").write_text(f'#!/bin/sh\ncase "$5 $7" in\n{cases}esac\n')
    cases = "".join(
        f'{interface}) printf "\\tinet %s netmask 0xffffc000\\n" {" ".join(have)} ;;\n'
        for interface, have in addresses.items()
        if have
    )
    (tools / "ifconfig").write_text(f'#!/bin/sh\ncase "$1" in\n{cases}esac\n')
    for tool in tools.iterdir():
        tool.chmod(0o755)
    source = script.read_text()
    for path in ("/usr/sbin/netstat", "/sbin/route", "/sbin/ifconfig"):
        source = source.replace(path, str(tools / Path(path).name))
    functions = source[source.index("dead_routes() {") : source.index("drop_dead_routes() {")]
    done = subprocess.run(
        ["/bin/sh", "-c", functions + "dead_routes"],
        env={"TUNDEV": "utun8"},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


# The table from the Mac this was found on, with the tunnel up: en0 holds
# 172.24.161.105, and a route from an earlier day is bound to 172.24.133.232.
_NETSTAT = """\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.195.4.129       UGScg               utun8
default            172.24.128.1       UGScIg                en0
10.195/16          10.195.4.129       UGSc                utun8
13.214.16.109      172.24.128.1       UGHS                  en0
169.254            link#11            UCSI                  en0      !
172.24.128/18      link#11            UCS                   en0      !
172.24.128/18      link#11            UCSI                  en0      !
172.24.128.1/32    link#11            UCSI                  en0      !
172.24.128.1       0:0:c:9f:f4:80     UHLWIir               en0   1160
172.24.133.232     de:3e:e5:5a:55:da  UHLWI                 lo0
192.168.1          link#11            UCSI                  en0      !
10.8/24            link#30            UCSI                utun3      !
"""


def test_script_finds_the_scoped_routes_bound_to_an_address_that_is_gone(script, tmp_path):
    dead = _dead_routes(
        script,
        tmp_path,
        _NETSTAT,
        routes={
            ("en0", "169.254"): "172.24.161.105",
            ("en0", "172.24.128/18"): "172.24.133.232",
            ("en0", "172.24.128.1/32"): "172.24.161.105",
            ("en0", "192.168.1"): "192.168.1.70",
            ("utun3", "10.8/24"): "10.9.9.9",
        },
        addresses={"en0": ["172.24.161.105"], "utun3": ["10.8.0.2"]},
    )
    # Not the unscoped route, not the routes bound to the address en0 has,
    # and nothing on a tunnel, this one or another VPN's.
    assert dead == [
        "172.24.128/18 en0 172.24.133.232",
        "192.168.1 en0 192.168.1.70",
    ]


def test_script_drops_no_routes_while_the_interface_has_no_address(script, tmp_path):
    # Just after waking, before DHCP has put the address back, every route
    # would look dead.
    dead = _dead_routes(
        script,
        tmp_path,
        _NETSTAT,
        routes={("en0", "172.24.128/18"): "172.24.161.105"},
        addresses={"en0": []},
    )
    assert dead == []


@_changes_routes
def test_script_handles_a_reconnect_attempt_itself(script, tmp_path):
    # vpnc-script would add a second route to the VPN server, through the
    # tunnel, and leave the dead one in place. It must not be called.
    done = _run_script(script, reason="attempt-reconnect", VPNGATEWAY="192.0.2.1", TUNDEV="utun9")
    assert done.returncode == 0
    assert not (tmp_path / "reason").exists()


def test_script_leaves_an_ipv6_reconnect_attempt_to_vpnc_script(script, tmp_path):
    done = _run_script(script, reason="attempt-reconnect", VPNGATEWAY="2001:db8::1")
    assert done.returncode == 0
    assert (tmp_path / "reason").read_text() == "attempt-reconnect\n"


def test_script_passes_a_syntax_check(script):
    assert subprocess.run(["/bin/sh", "-n", str(script)], capture_output=True).returncode == 0


def test_script_source_refuses_a_path_it_cannot_quote():
    with pytest.raises(cli.VpnError):
        cli.script_source("/tmp/it's/vpnc-script")


def test_vpnc_script_is_found_beside_openconnect(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "etc/vpnc").mkdir(parents=True)
    found = tmp_path / "etc/vpnc/vpnc-script"
    found.write_text("#!/bin/sh\n")
    found.chmod(0o755)
    assert cli._find_vpnc_script(str(tmp_path / "bin/openconnect")) == str(found)


def test_alive_is_false_for_a_reaped_process():
    proc = subprocess.Popen(["/usr/bin/true"])
    proc.wait()
    assert not cli._alive(proc.pid)


def test_wait_times_out():
    start = time.monotonic()
    assert not cli._wait(lambda: False, 0.3)
    assert time.monotonic() - start < 2


_UP = (
    "CSTP connected. DPD 30, Keepalive 20\n"
    "Established DTLS connection (using GnuTLS). Ciphersuite (DTLS1.2)-(ECDHE-RSA)-(AES-256-GCM).\n"
    "Continuing in background; pid 99838\n"
    "add net default: gateway 10.195.20.153\n"
)
_DROPPED = (
    "DTLS Dead Peer Detection detected dead peer!\n"
    "CSTP Dead Peer Detection detected dead peer!\n"
)
_RETRYING = (
    "Failed to reconnect to host node1.vpn.example: Can't assign requested address\n"
    "sleep 10s, remaining timeout 300s\n"
)


def test_status_when_not_running(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_pids", lambda: [])
    assert cli.main(["status"]) == 1
    assert "Not connected" in capsys.readouterr().out


@pytest.mark.parametrize(
    "log, code",
    [
        (None, 0),  # openconnect was started some other way
        (_UP, 0),
        (_UP + _DROPPED, 2),
        (_UP + _DROPPED + _RETRYING, 2),
        (_UP + _RETRYING * 3, 2),
        (_UP + _DROPPED + _RETRYING + _UP, 0),
        # The tunnel carries on over TLS when only the DTLS (UDP) half dies.
        (_UP + "DTLS Dead Peer Detection detected dead peer!\n", 0),
    ],
)
def test_status_of_a_running_openconnect_follows_its_log(running, capsys, log, code):
    if log is not None:
        running.write_text(log)
    assert cli.main(["status"]) == code
    out = capsys.readouterr().out
    if code == 0:
        assert out == "Connected (openconnect pid 4242).\n"
    else:
        assert out.startswith("Reconnecting (openconnect pid 4242)")
        assert "vpn down" in out and "Connected" not in out


def test_down_when_not_connected_does_not_call_sudo(monkeypatch, no_commands, capsys):
    monkeypatch.setattr(cli, "_pids", lambda: [])
    assert cli.main(["down"]) == 0
    assert "Not connected" in capsys.readouterr().out


def test_down_without_the_helper_asks_for_setup(running, no_commands, monkeypatch, capsys):
    monkeypatch.setattr(cli, "HELPER_PATH", running.parent / "helper")
    assert cli.main(["down"]) == 1
    assert cli.NEEDS_SETUP in capsys.readouterr().err


def test_up_when_already_connected_does_nothing(installed, no_commands, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_pids", lambda: [4242])
    assert cli.main(["up"]) == 0
    assert "Already connected" in capsys.readouterr().out


def test_up_without_openconnect_says_how_to_install(installed, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_find_openconnect", lambda: None)
    assert cli.main(["up"]) == 1
    assert "brew install openconnect" in capsys.readouterr().err


def test_bare_command_prints_help(capsys):
    assert cli.main([]) == 0
    assert "setup" in capsys.readouterr().out
