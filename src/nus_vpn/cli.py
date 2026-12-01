"""nus-vpn: sign in to the NUS VPN without typing your credentials. macOS only.

`vpn setup` stores your NUS password in the macOS Keychain and writes the
auto-fill rules for the NUS sign-in pages. `vpn up` then opens the sign-in
window, fills and submits your ID and password, waits for you to approve MFA,
and leaves openconnect running in the background. `vpn down` stops it.
`vpn setup` also installs a small root-owned helper and a sudo rule for it, so
neither command asks for your Mac password, and the script openconnect runs
to set up routes, so the tunnel can reconnect after the Mac sleeps.

The browser sign-in is openconnect-sso's; this module only configures it,
calls it, and starts openconnect with the session it returns.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_SERVER = "https://8d0c.vpn.sse.cisco.com/NUSStaff"
AC_VERSION = "4.7.00136"  # the AnyConnect version openconnect-sso reports by default
LOG_PATH = Path("~/Library/Logs/nus-vpn.log").expanduser()
# Every directory above the helper is root-owned, so only root can replace it.
HELPER_PATH = Path("/Library/PrivilegedHelperTools/nus-vpn-helper")
SCRIPT_PATH = Path("/Library/PrivilegedHelperTools/nus-vpn-script")
SUDOERS_PATH = Path("/etc/sudoers.d/nus-vpn")
NEEDS_SETUP = "The root helper is missing or out of date. Run: vpn setup"

# Rules run top to bottom, once a second, on every sign-in page. A `stop` rule
# that matches ends the pass AND the once-a-second repeat for that page.
AUTO_FILL_RULES = {
    "https://*": [
        # A rejected password is never resubmitted: repeated failures can lock
        # the account. The NUS error span is present but empty until an error.
        {"selector": "div[id=passwordError]", "action": "stop"},
        {"selector": "span[id=errorText]:not(:empty)", "action": "stop"},
        {"selector": "input[type=email]", "fill": "username"},
        {"selector": "input[name=passwd]", "fill": "password"},
        {"selector": "input[id=passwordInput]", "fill": "password"},
        # Without the stop, the click repeats every second and cancels a
        # submission still in flight: an endless login loop on a slow network.
        {"selector": "span[id=submitButton]", "action": "click"},
        {"selector": "span[id=submitButton]", "action": "stop"},
        # Microsoft's Next / "Stay signed in?" button can render late, so it
        # keeps the repeat.
        {"selector": "input[data-report-event=Signin_Submit]", "action": "click"},
    ]
}

# The only code `vpn` runs as root. `up` moves openconnect into a session of
# its own before sudo returns, so neither sudo ending nor the terminal closing
# can hang up the tunnel. The parent waits for the pipe to close, which happens
# only after setsid, then lets sudo exit. It is Perl because /usr/bin/perl is
# the one root-owned interpreter on macOS that can call setsid.
_HELPER = r"""#!/usr/bin/perl -T
# nus-vpn-helper: installed by `vpn setup`, run through sudo by `vpn`.
use strict;
use warnings;
use POSIX ();

%ENV = (PATH => '/usr/bin:/bin:/usr/sbin:/sbin');
my $openconnect = '@OPENCONNECT@';
my $script = '@SCRIPT@';
my $version = '@AC_VERSION@';

my ($command, @args) = @ARGV;
$command //= '';
if ($command eq 'check' && !@args) {
    exit 0;
}
if ($command eq 'down' && !@args) {
    # SIGINT makes openconnect log off and restore DNS and routes on its way out.
    exec '/usr/bin/pkill', '-INT', '-x', 'openconnect';
    die "pkill: $!\n";
}
if ($command eq 'up' && @args == 2) {
    my ($url) = $args[0] =~ m{^(https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~%+/-]*)?)$}
        or die "nus-vpn-helper: bad VPN URL\n";
    my ($server_cert) = $args[1] =~ m{^([A-Za-z0-9][A-Za-z0-9:+/=_-]*)$}
        or die "nus-vpn-helper: bad server certificate hash\n";
    pipe(my $r, my $w) or die "pipe: $!\n";
    my $pid = fork() // die "fork: $!\n";
    if ($pid) {
        close $w;
        sysread $r, my $byte, 1;
        POSIX::_exit(0);
    }
    POSIX::setsid();
    $| = 1;
    print "$$\n";
    POSIX::dup2(2, 1);
    close $w;
    exec {$openconnect} $openconnect,
        '--background',
        '--cookie-on-stdin',
        '--script', $script,
        '--servercert', $server_cert,
        '--useragent', "AnyConnect Linux_64 $version",
        '--version-string', $version,
        $url;
    die "$openconnect: $!\n";
}
die "usage: nus-vpn-helper check | up URL SERVER_CERT_HASH | down\n";
"""

# What openconnect runs to set up routes and DNS: vpnc-script, with two things
# done first.
#
# Before connecting and before each attempt to reconnect, it deletes the
# interface-scoped routes that are bound to an address their interface no
# longer has. macOS adds such a route for the Wi-Fi subnet while a VPN is the
# primary service, and can leave it behind. The next time the Mac is on that
# subnet with another address, the kernel still picks the old address as the
# source of anything sent through the subnet's router, the VPN server
# included, and connect() fails with "Can't assign requested address".
#
# Before each attempt to reconnect, it also puts the route to the VPN server
# back through the router of the network that is up now. vpnc-script cannot:
# it only adds, so the earlier route stays, and it reads the router off the
# default route, which by then is the tunnel itself.
_SCRIPT = r"""#!/bin/sh
# nus-vpn-script: installed by `vpn setup`, run as root by openconnect.
vpnc_script='@VPNC_SCRIPT@'

# "NET INTERFACE ADDRESS" for each scoped subnet route on a real interface
# that is bound to ADDRESS while INTERFACE no longer has ADDRESS.
dead_routes() {
    /usr/sbin/netstat -rn -f inet |
    /usr/bin/awk -v tun="$TUNDEV" '
        $3 ~ /C/ && $3 ~ /I/ && $4 != tun && $4 !~ /^(utun|lo)/ { print $1, $4 }' |
    while read -r net interface; do
        bound=$(/sbin/route -n -v get -ifscope "$interface" -net "$net" 2>/dev/null |
            /usr/bin/awk '/^sockaddrs: .*IFA>/ { found = 1; next } found { print $NF; exit }')
        /sbin/ifconfig "$interface" 2>/dev/null |
            /usr/bin/awk -v bound="$bound" -v net="$net" -v interface="$interface" '
                $1 == "inet" { addresses++; if ($2 == bound) live = 1 }
                END { if (bound != "" && addresses && !live) print net, interface, bound }'
    done
}

drop_dead_routes() {
    dead_routes | while read -r net interface bound; do
        /sbin/route -n delete -ifscope "$interface" -net "$net" >/dev/null 2>&1 &&
            echo "nus-vpn: dropped the $interface route for $net, bound to $bound," \
                "which $interface no longer has" >&2
    done
}

case "$reason" in
connect | attempt-reconnect) drop_dead_routes ;;
esac

# The router of the first network service, in service order, that has one and
# is not a tunnel. While connected, vpnc-script makes the tunnel the primary
# service, so the global router is the tunnel's own address.
physical_router() {
    {
        echo 'show Setup:/Network/Global/IPv4' | /usr/sbin/scutil
        echo 'list State:/Network/Service/[^/]+/IPv4' | /usr/sbin/scutil
    } | /usr/bin/grep -oE '[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}' |
    while read -r service; do
        echo "show State:/Network/Service/$service/IPv4" | /usr/sbin/scutil |
            /usr/bin/awk -v tun="$TUNDEV" '
                $1 == "InterfaceName" { interface = $3 }
                $1 == "Router" { router = $3 }
                END {
                    if (router == "" || interface == tun || interface ~ /^utun/) exit 1
                    print router
                }' && break
    done
}

if [ "$reason" = attempt-reconnect ]; then
    case "$VPNGATEWAY" in
    '' | *[!0-9.]*) ;;  # not an IPv4 address: leave it to vpnc-script
    *)
        router=$(physical_router)
        case "$router" in
        '' | *[!0-9.]*)
            # No network yet, just after waking. The next attempt tries again.
            echo "nus-vpn: no network to reach $VPNGATEWAY through yet" >&2
            ;;
        *)
            /sbin/route -n delete -host "$VPNGATEWAY" >/dev/null 2>&1
            /sbin/route -n add -host "$VPNGATEWAY" "$router" >/dev/null &&
                echo "nus-vpn: route to $VPNGATEWAY reset through $router" >&2
            ;;
        esac
        exit 0
        ;;
    esac
fi
exec "$vpnc_script" "$@"
"""

# A path that can be written into a single-quoted string as it is.
_PLAIN_PATH = re.compile(r"/[A-Za-z0-9._/+-]+")

# openconnect's own lines in the log of the running tunnel.
_CONNECTED = "CSTP connected"
_DROPPED = re.compile(
    r"CSTP Dead Peer Detection detected dead peer|Failed to reconnect to|remaining timeout"
)


class VpnError(Exception):
    """A failure to report to the user as one line."""


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def _saved() -> tuple[str, str] | None:
    """(server, user) from openconnect-sso's config, or None before setup."""
    from openconnect_sso import config as sso

    cfg = sso.load()
    if not cfg.default_profile or not cfg.credentials:
        return None
    return cfg.default_profile.address, cfg.credentials.username


def save_config(server: str, user: str) -> None:
    from openconnect_sso import config as sso

    sso.save(
        sso.Config(
            default_profile={"address": server, "user_group": "", "name": ""},
            credentials={"username": user},
            auto_fill_rules=AUTO_FILL_RULES,
        )
    )


def _ask(prompt: str, default: str | None) -> str:
    answer = input(f"{prompt} [{default}]: " if default else f"{prompt}: ").strip()
    return answer or default or ""


def setup() -> int:
    from openconnect_sso import config as sso

    old_server, old_user = _saved() or (DEFAULT_SERVER, None)
    server = _ask("VPN server", old_server)
    user = _ask("NUS user ID, as you type it on the NUS sign-in page", old_user)
    if not server or not user:
        raise VpnError("Server and user ID are both required.")

    credentials = sso.Credentials(user)
    has_password = bool(credentials.password)
    hint = "; Enter keeps the saved one" if has_password else ""
    password = getpass.getpass(f"NUS password (goes to the macOS Keychain{hint}): ")
    if password:
        credentials.password = password
        if credentials.password != password:
            raise VpnError("Could not save the password to the Keychain.")
    elif not has_password:
        raise VpnError("A password is required.")

    save_config(server, user)
    print("Saved the sign-in settings and auto-fill rules.")
    openconnect = _find_openconnect()
    if openconnect is None:
        raise VpnError(
            "openconnect is missing. Install it (brew install openconnect), "
            "then run `vpn setup` again to finish."
        )
    _install_root_files(openconnect)
    print("Done. Connect with: vpn up")
    return 0


def helper_source(openconnect: str) -> str:
    """The root helper, with the openconnect path written in."""
    if not _PLAIN_PATH.fullmatch(openconnect):
        raise VpnError(f"Unsupported openconnect path: {openconnect}")
    return (
        _HELPER.replace("@OPENCONNECT@", openconnect)
        .replace("@SCRIPT@", str(SCRIPT_PATH))
        .replace("@AC_VERSION@", AC_VERSION)
    )


def script_source(vpnc_script: str) -> str:
    """The script openconnect runs, with the vpnc-script path written in."""
    if not _PLAIN_PATH.fullmatch(vpnc_script):
        raise VpnError(f"Unsupported vpnc-script path: {vpnc_script}")
    return _SCRIPT.replace("@VPNC_SCRIPT@", vpnc_script)


def _find_openconnect() -> str | None:
    for candidate in (
        shutil.which("openconnect"),
        "/opt/homebrew/bin/openconnect",
        "/usr/local/bin/openconnect",
    ):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def _find_vpnc_script(openconnect: str) -> str | None:
    """The vpnc-script installed with this openconnect (its built-in default)."""
    for candidate in (
        Path(openconnect).parent.parent / "etc/vpnc/vpnc-script",
        Path("/etc/vpnc/vpnc-script"),
    ):
        if os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def sudoers_rule(user: str) -> str:
    """The sudo rule: `user` may run the helper, and only the helper, unasked."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", user):
        raise VpnError(f"Cannot write a sudo rule for the user name {user!r}.")
    return (
        "# Installed by `vpn setup` (nus-vpn). Delete this file to make\n"
        "# `vpn up` and `vpn down` ask for your Mac password again.\n"
        f"{user} ALL=(root) NOPASSWD: {HELPER_PATH}\n"
    )


def _root_files(openconnect: str) -> dict[Path, str]:
    """What `vpn setup` installs root-owned, by path, in the order to install
    it: the helper must never name a script that is not there."""
    vpnc_script = _find_vpnc_script(openconnect)
    if vpnc_script is None:
        raise VpnError(
            "vpnc-script is missing. Reinstall openconnect "
            "(brew reinstall openconnect), then run `vpn setup` again."
        )
    return {SCRIPT_PATH: script_source(vpnc_script), HELPER_PATH: helper_source(openconnect)}


def _install_root_files(openconnect: str) -> None:
    files = _root_files(openconnect)
    rule = sudoers_rule(pwd.getpwuid(os.getuid()).pw_name)
    print(
        "Installing the root helper, its network script and its sudo rule, so `vpn up`\n"
        "and `vpn down` stop asking for your Mac password. This asks for it one last time."
    )
    install = ["sudo", "/usr/bin/install", "-o", "root", "-g", "wheel", "-m"]
    with tempfile.TemporaryDirectory() as tmp:
        rule_file = Path(tmp, "sudoers")
        rule_file.write_text(rule)
        # A sudoers file with a syntax error locks you out of sudo altogether.
        check = ["/usr/sbin/visudo", "-cf", str(rule_file)]
        if subprocess.run(check, capture_output=True).returncode != 0:
            raise VpnError("The sudo rule failed visudo's check. Nothing was installed.")
        try:
            if not HELPER_PATH.parent.is_dir():
                subprocess.run([*install, "0755", "-d", str(HELPER_PATH.parent)], check=True)
            for path, text in files.items():
                staged = Path(tmp, path.name)
                staged.write_text(text)
                subprocess.run([*install, "0755", str(staged), str(path)], check=True)
            subprocess.run([*install, "0440", str(rule_file), str(SUDOERS_PATH)], check=True)
        except subprocess.CalledProcessError:
            raise VpnError("Could not install the root helper.") from None


def _pids() -> list[int]:
    """PIDs of running openconnect processes (any user)."""
    out = subprocess.run(
        ["/usr/bin/pgrep", "-x", "openconnect"], capture_output=True, text=True
    ).stdout
    return [int(pid) for pid in out.split()]


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # it exists; it is root's, so we may not signal it
        pass
    return True


def _wait(done, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while not done():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


@contextlib.contextmanager
def _output_to(log):
    """Send this process's (and its children's) stdout and stderr to the log."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1), os.dup(2)
    os.dup2(log.fileno(), 1)
    os.dup2(log.fileno(), 2)
    try:
        yield
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        os.close(saved[0])
        os.close(saved[1])


def _sign_in(server: str, user: str) -> tuple[str, str, str]:
    """Run the browser sign-in. Returns (vpn url, session cookie, server cert).

    The URL is not the configured one: the sign-in follows the server's
    redirect to one node, and the session and the certificate belong to it.
    """
    import asyncio
    import logging

    from openconnect_sso import config as sso
    from openconnect_sso.app import configure_logger
    from openconnect_sso.authenticator import Authenticator

    configure_logger(logging.getLogger(), logging.INFO)
    profile = sso.HostProfile(server, "", "")
    authenticator = Authenticator(profile, None, sso.Credentials(user), AC_VERSION)
    reply = asyncio.run(authenticator.authenticate(sso.DisplayMode.SHOWN))
    return profile.vpn_url, reply.session_token, reply.server_cert_hash


def _log_tail(lines: int = 15) -> str:
    return "\n".join(_read(LOG_PATH).splitlines()[-lines:])


def up() -> int:
    saved = _saved()
    if saved is None:
        raise VpnError("Not set up yet. Run: vpn setup")
    openconnect = _find_openconnect()
    if openconnect is None:
        raise VpnError("openconnect is missing. Install it: brew install openconnect")
    if _pids():
        print("Already connected. Run `vpn down` first to reconnect.")
        return 0
    if any(_read(path) != text for path, text in _root_files(openconnect).items()):
        raise VpnError(NEEDS_SETUP)
    # Silent with the sudo rule in place. Without it, sudo asks for the Mac
    # password here, before the sign-in, so a refusal costs no MFA approval.
    if subprocess.run(["sudo", str(HELPER_PATH), "check"]).returncode != 0:
        raise VpnError("sudo is needed to start the tunnel.")

    print("Opening the NUS sign-in window. Approve the MFA request when it appears.")
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_PATH, "w") as log:
        os.chmod(LOG_PATH, 0o600)
        try:
            with _output_to(log):
                url, cookie, server_cert = _sign_in(*saved)
        except KeyboardInterrupt:
            raise VpnError("Cancelled.") from None
        except Exception as exc:
            raise VpnError(
                f"Sign-in did not finish ({type(exc).__name__}). "
                f"Details: {LOG_PATH}\n{_log_tail()}"
            ) from None

        print("Signed in. Starting the tunnel.")
        started = subprocess.run(
            ["sudo", str(HELPER_PATH), "up", url, server_cert],
            input=cookie.encode(),
            stdout=subprocess.PIPE,
            stderr=log,
        )
    try:
        first_pid = int(started.stdout)
    except ValueError:
        raise VpnError(f"openconnect did not start. Details: {LOG_PATH}") from None

    # With --background, the process we started exits once the tunnel is up
    # (a child carries on) or once the connection has failed (nothing is left).
    if not _wait(lambda: not _alive(first_pid), 60):
        raise VpnError(f"Still connecting after 60s. Follow it in {LOG_PATH}")
    if not _pids():
        raise VpnError(f"The tunnel did not come up. Details: {LOG_PATH}\n{_log_tail()}")
    print("Connected. Disconnect with: vpn down")
    return 0


def down() -> int:
    if not _pids():
        print("Not connected.")
        return 0
    if not HELPER_PATH.exists():
        raise VpnError(NEEDS_SETUP)
    stop = ["sudo", str(HELPER_PATH), "down"]
    if subprocess.run(stop).returncode != 0 or not _wait(lambda: not _pids(), 15):
        raise VpnError("Could not stop openconnect.")
    print("Disconnected.")
    return 0


def _reconnecting() -> bool:
    """Whether the running tunnel has dropped and not come back yet."""
    since_connected = _read(LOG_PATH).rpartition(_CONNECTED)[2]
    return bool(_DROPPED.search(since_connected))


def status() -> int:
    pids = _pids()
    if not pids:
        print("Not connected.")
        return 1
    running = f"openconnect pid {', '.join(map(str, pids))}"
    if _reconnecting():
        print(
            f"Reconnecting ({running}). The tunnel dropped and openconnect is retrying;\n"
            "no traffic gets through until it succeeds or gives up (5 minutes at most).\n"
            "To get your normal connection back now: vpn down"
        )
        return 2
    print(f"Connected ({running}).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vpn", description="Sign in to the NUS VPN without typing your credentials."
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    commands.add_parser("setup", help="save your NUS login and install the root helper")
    commands.add_parser("up", help="sign in (you approve MFA) and connect")
    commands.add_parser("down", help="disconnect")
    commands.add_parser("status", help="show whether the VPN is connected")
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0
    try:
        if sys.platform != "darwin":
            raise VpnError("nus-vpn only supports macOS.")
        if os.geteuid() == 0:
            raise VpnError("Run vpn as yourself, not with sudo; it asks for sudo itself.")
        return {"setup": setup, "up": up, "down": down, "status": status}[args.command]()
    except VpnError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
