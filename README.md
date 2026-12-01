# nus-vpn

A small macOS command that signs in to the NUS VPN for you. It fills in and
submits your NUS ID and password; you only approve the MFA request.

It is one Python module on top of [`openconnect-sso`](https://github.com/vlaci/openconnect-sso)
(which provides the sign-in browser) and `openconnect` (which runs the tunnel).

## Install

```sh
brew install openconnect
```

```sh
uv tool install git+https://github.com/yyccbb/nus-vpn
```

This needs [uv](https://docs.astral.sh/uv/) (`brew install uv`) and puts `vpn`
on your PATH (run `uv tool update-shell` if `~/.local/bin` is not on it yet).
The install is about 600 MB, almost all of it the Qt browser that
`openconnect-sso` needs.

To upgrade, run the same command with `--reinstall` added.

To install from a local checkout instead, run `uv tool install .` in the
repository (`uv tool install . --force` after pulling changes).

## Set up (once)

```sh
vpn setup
```

It asks for:

- **VPN server** — defaults to the NUS staff endpoint; change it if yours differs.
- **NUS user ID** — exactly as you type it on the NUS sign-in page.
- **NUS password** — stored in the macOS Keychain, never in a file.
- **Mac password** — once, by `sudo`, to install the root helper described
  under [No Mac password](#no-mac-password).

Run it again any time to change the password or the server, and after
upgrading nus-vpn or reinstalling `openconnect` if `vpn up` asks you to.

## Use

| Command      | What it does |
|--------------|--------------|
| `vpn up`     | Opens the sign-in window, fills and submits your login, waits for your MFA approval, then leaves the tunnel running in the background |
| `vpn down`   | Disconnects and restores DNS and routes |
| `vpn status` | Says whether the tunnel is connected (exit code 0), not running (1), or dropped and reconnecting (2) |

The tunnel keeps running after you close the terminal.

### After sleep

When the tunnel drops, most often because the Mac slept, `openconnect`
reconnects by itself with the same session, so there is no new sign-in or MFA
request. It keeps trying for 5 minutes. No traffic gets through while it
does, VPN or otherwise, and `vpn status` says `Reconnecting`. If it gives up,
the tunnel stops, your normal connection comes back, and you need `vpn up`
again. To stop waiting, run `vpn down`.

### No Mac password

Starting and stopping the tunnel needs root. So that `vpn up` and `vpn down`
do not ask for your Mac password each time, `vpn setup` installs three files:

- `/Library/PrivilegedHelperTools/nus-vpn-helper`, a short root-owned script
  that can do two things: start `openconnect` against an `https` URL, and
  stop it. The `openconnect` path and its options are fixed in the script;
  only the URL and the server certificate pin from the sign-in are passed in.
- `/Library/PrivilegedHelperTools/nus-vpn-script`, the root-owned script
  `openconnect` runs to set up routes and DNS. It hands that work to
  `openconnect`'s own `vpnc-script`, after two steps that make the reconnect
  after sleep work: it deletes Wi-Fi routes that macOS left bound to an
  address the Mac no longer has, and before a reconnect it puts back the
  route to the VPN server.
- `/etc/sudoers.d/nus-vpn`, a rule letting your account run the helper
  through `sudo` without a password. No other `sudo` command is affected.

The trade-off: any program running as you can now stop the VPN, or connect
this Mac to a VPN server of its choosing, without asking. Homebrew's
`openconnect` is also writable by your account, so a program running as you
could swap it and have the helper run it as root. If you would rather keep
the password prompt, delete the rule:

```sh
sudo rm /etc/sudoers.d/nus-vpn
```

`vpn` keeps working and `sudo` asks for your Mac password again, before the
sign-in window opens. Running `vpn setup` puts the rule back.

## What it does not do

- **No reconnect beyond `openconnect`'s own.** If the tunnel is still down
  after 5 minutes of retrying, or the session has expired, run `vpn up` again.
- **No routing control.** You get whatever routes NUS pushes; expect all
  traffic to go through NUS while connected.
- **No MFA automation.** The MFA step is left entirely to you.
- **No support for other VPNs or proxies** running alongside it.

`vpn down` stops every running `openconnect`, not only the one `vpn up` started.

## Where things live

| What | Where |
|------|-------|
| Password | macOS Keychain, service `openconnect-sso` |
| Server, user ID, auto-fill rules | `~/.config/openconnect-sso/config.toml` |
| Log of the last `vpn up` and its tunnel | `~/Library/Logs/nus-vpn.log` |
| Root helper | `/Library/PrivilegedHelperTools/nus-vpn-helper` |
| Script `openconnect` runs for routes and DNS | `/Library/PrivilegedHelperTools/nus-vpn-script` |
| Sudo rule for the helper | `/etc/sudoers.d/nus-vpn` |

The auto-fill rules are written by `vpn setup` and are specific to the NUS
sign-in pages. Two of them are safety rules:

- The NUS "Sign in" button is clicked once. `openconnect-sso` otherwise
  repeats the click every second, which restarts a slow submission and can
  loop forever.
- Nothing is filled or clicked while a sign-in error is showing, so a wrong
  saved password is submitted once, not repeatedly.

If you edit the rules by hand, note that `vpn setup` rewrites them.

## Troubleshooting

- **Sign-in window shows a password error:** the saved password is wrong or
  expired. Run `vpn setup` and enter the new one.
- **`vpn up` fails or hangs:** read `~/Library/Logs/nus-vpn.log`.
- **"The root helper is missing or out of date":** run `vpn setup`. It
  rewrites the helper for the current `openconnect` path.
- **No internet at all after waking the Mac:** `vpn status`. If it says
  `Reconnecting`, wait for it or run `vpn down`. The reason each attempt
  failed is at the end of `~/Library/Logs/nus-vpn.log`. If it is
  `Can't assign requested address`, the Mac is sending from an address it no
  longer has; `vpn down` then `vpn up` clears the routes that cause it.
- **Stuck half-connected:** `vpn down`, then `vpn up`.

## Uninstall

```sh
vpn down
```

```sh
uv tool uninstall nus-vpn
```

```sh
rm -r ~/.config/openconnect-sso ~/Library/Logs/nus-vpn.log
```

```sh
sudo rm /etc/sudoers.d/nus-vpn /Library/PrivilegedHelperTools/nus-vpn-helper /Library/PrivilegedHelperTools/nus-vpn-script
```

Remove the saved password in Keychain Access (search for `openconnect-sso`).

## Development

```sh
uv sync
```

```sh
uv run pytest
```

`openconnect-sso` is pinned to an exact version because `vpn up` calls its
sign-in code directly; a test checks that the parts it relies on are still
there.
