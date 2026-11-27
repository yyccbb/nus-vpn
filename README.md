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
uv tool install .
```

This puts `vpn` on your PATH (run `uv tool update-shell` if `~/.local/bin` is
not on it yet). The install is about 600 MB, almost all of it the Qt browser
that `openconnect-sso` needs.

To upgrade after pulling changes: `uv tool install . --force`.

## Set up (once)

```sh
vpn setup
```

It asks for:

- **VPN server** — defaults to the NUS staff endpoint; change it if yours differs.
- **NUS user ID** — exactly as you type it on the NUS sign-in page.
- **NUS password** — stored in the macOS Keychain, never in a file.
- **Touch ID for sudo** — optional. Starting the tunnel needs `sudo`; this adds
  one line to `/etc/pam.d/sudo_local` so a fingerprint replaces your Mac
  password. It applies to every `sudo` command, not only this tool.

Run it again any time to change the password or the server.

## Use

| Command      | What it does |
|--------------|--------------|
| `vpn up`     | Opens the sign-in window, fills and submits your login, waits for your MFA approval, then leaves the tunnel running in the background |
| `vpn down`   | Disconnects and restores DNS and routes |
| `vpn status` | Says whether the tunnel is running (exit code 0 if connected, 1 if not) |

`vpn up` asks for `sudo` first (Touch ID or your Mac password), so a refusal
does not cost you an MFA approval. The tunnel keeps running after you close
the terminal.

## What it does not do

- **No auto-reconnect.** If the tunnel drops, run `vpn up` again.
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
| Log of the last `vpn up` | `~/Library/Logs/nus-vpn.log` |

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

Remove the saved password in Keychain Access (search for `openconnect-sso`).
To turn Touch ID for sudo back off, delete the `pam_tid.so` line from
`/etc/pam.d/sudo_local` with `sudo`.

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
