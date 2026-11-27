"""nus-vpn: sign in to the NUS VPN without typing your credentials. macOS only.

`vpn setup` stores your NUS password in the macOS Keychain and writes the
auto-fill rules for the NUS sign-in pages. `vpn up` then opens the sign-in
window, fills and submits your ID and password, waits for you to approve MFA,
and leaves openconnect running in the background. `vpn down` stops it.

The browser sign-in is openconnect-sso's; this module only configures it,
calls it, and starts openconnect with the session it returns.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_SERVER = "https://8d0c.vpn.sse.cisco.com/NUSStaff"
AC_VERSION = "4.7.00136"  # the AnyConnect version openconnect-sso reports by default
LOG_PATH = Path("~/Library/Logs/nus-vpn.log").expanduser()
SUDO_PAM = Path("/etc/pam.d/sudo")
SUDO_LOCAL = Path("/etc/pam.d/sudo_local")
TOUCH_ID_LINE = "auth       sufficient     pam_tid.so"

# Rules run top to bottom, once a second, on every sign-in page. A `stop` rule
# that matches ends the pass AND the once-a-second repeat for that page.
AUTO_FILL_RULES = {
    "https://*": [
        # A rejected password must never be resubmitted: repeated failures can
        # lock the account. Microsoft's page, then the NUS (ADFS) page, whose
        # error span is always present but empty until there is an error.
        {"selector": "div[id=passwordError]", "action": "stop"},
        {"selector": "span[id=errorText]:not(:empty)", "action": "stop"},
        {"selector": "input[type=email]", "fill": "username"},
        {"selector": "input[name=passwd]", "fill": "password"},
        {"selector": "input[id=passwordInput]", "fill": "password"},
        # Click the NUS "Sign in" button exactly once. Without the stop, the
        # click repeats every second and cancels a submission still in flight,
        # so a slow network turns it into an endless login loop.
        {"selector": "span[id=submitButton]", "action": "click"},
        {"selector": "span[id=submitButton]", "action": "stop"},
        # Microsoft's Next / "Stay signed in?" button. It can render late, so
        # it keeps the repeat. Nothing here touches the MFA step.
        {"selector": "input[data-report-event=Signin_Submit]", "action": "click"},
    ]
}

# Runs as root under sudo. It moves openconnect into a session of its own
# before sudo returns, so neither sudo ending nor the terminal closing can
# hang up the tunnel. The parent waits for the pipe to close, which happens
# only after setsid, then lets sudo exit.
_DETACH = """\
import os, sys
r, w = os.pipe()
if os.fork():
    os.close(w); os.read(r, 1); os._exit(0)
os.setsid()
print(os.getpid(), flush=True)
os.dup2(2, 1)
os.close(w)
os.execv(sys.argv[1], sys.argv[1:])
"""


class VpnError(Exception):
    """A failure to report to the user as one line."""


# --- Touch ID for sudo -------------------------------------------------------


def touch_id_enabled(sudo_local_text: str) -> bool:
    return any(
        line.split()[:3] == TOUCH_ID_LINE.split()
        for line in sudo_local_text.splitlines()
    )


def with_touch_id(sudo_local_text: str) -> str:
    """The sudo_local content with Touch ID enabled; existing lines are kept."""
    if touch_id_enabled(sudo_local_text):
        return sudo_local_text
    head = sudo_local_text.rstrip("\n")
    return (head + "\n" if head else "") + TOUCH_ID_LINE + "\n"


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def _offer_touch_id() -> None:
    if touch_id_enabled(_read(SUDO_LOCAL)):
        print("Touch ID for sudo is already on.")
        return
    if "sudo_local" not in _read(SUDO_PAM):
        print("This macOS has no sudo_local; sudo will ask for your Mac password.")
        return
    answer = input(
        f"Turn on Touch ID for sudo? Adds one line to {SUDO_LOCAL}; "
        "applies to every sudo command. [Y/n] "
    )
    if answer.strip().lower() not in ("", "y", "yes"):
        print("Skipped. sudo will ask for your Mac password on each connect.")
        return
    with tempfile.NamedTemporaryFile("w", suffix=".sudo_local", delete=False) as tmp:
        tmp.write(with_touch_id(_read(SUDO_LOCAL)))
    try:
        subprocess.run(
            ["sudo", "install", "-o", "root", "-g", "wheel", "-m", "0444",
             tmp.name, str(SUDO_LOCAL)],
            check=True,
        )
    except subprocess.CalledProcessError:
        raise VpnError(f"Could not write {SUDO_LOCAL}.") from None
    finally:
        os.unlink(tmp.name)
    print("Touch ID for sudo is on.")


# --- setup -------------------------------------------------------------------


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
    _offer_touch_id()
    if _find_openconnect() is None:
        print("openconnect is missing. Install it: brew install openconnect")
    print("Done. Connect with: vpn up")
    return 0


# --- connect / disconnect ----------------------------------------------------


def _find_openconnect() -> str | None:
    for candidate in (
        shutil.which("openconnect"),
        "/opt/homebrew/bin/openconnect",
        "/usr/local/bin/openconnect",
    ):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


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
        return True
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
    """Run the browser sign-in. Returns (vpn url, session cookie, server cert)."""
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


def tunnel_argv(openconnect: str, url: str, server_cert: str) -> list[str]:
    """The sudo command that starts openconnect. The cookie goes on stdin."""
    return [
        "sudo", sys.executable, "-I", "-c", _DETACH, openconnect,
        "--background",
        "--cookie-on-stdin",
        "--servercert", server_cert,
        "--useragent", f"AnyConnect Linux_64 {AC_VERSION}",
        "--version-string", AC_VERSION,
        url,
    ]  # fmt: skip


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
    # Ask for sudo before the sign-in, so a refusal costs no MFA approval.
    if subprocess.run(["sudo", "-v"]).returncode != 0:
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
            tunnel_argv(openconnect, url, server_cert),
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
    # SIGINT makes openconnect log off and restore DNS and routes on its way out.
    stop = ["sudo", "/usr/bin/pkill", "-INT", "-x", "openconnect"]
    if subprocess.run(stop).returncode != 0 or not _wait(lambda: not _pids(), 15):
        raise VpnError("Could not stop openconnect.")
    print("Disconnected.")
    return 0


def status() -> int:
    pids = _pids()
    if pids:
        print(f"Connected (openconnect pid {', '.join(map(str, pids))}).")
        return 0
    print("Not connected.")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vpn", description="Sign in to the NUS VPN without typing your credentials."
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    commands.add_parser("setup", help="save your NUS login and turn on Touch ID for sudo")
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
