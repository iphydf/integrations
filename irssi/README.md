# Irssi Tox plugin

Tox protocol plugin for Irssi 1.4 and later.

## Features

- Profiles are saved in `~/.irssi/tox/<profile>.tox`, or the path given with
  `-file`. You can encrypt them with a password using toxencryptsave.
- Built-in UDP and TCP bootstrap nodes, an optional custom bootstrap node, and
  non-blocking DNS.
- SOCKS5 and HTTP proxies, including Irssi's `use_proxy` for HTTP `CONNECT`. We
  turn off UDP, LAN discovery, and local DNS while a proxy is active, and refuse
  to connect on invalid or unsupported proxy settings.
- Friends, friend requests, presence, nicknames, status messages, and optional
  typing notices.
- Direct messages and `/me` actions in query windows.
- Tox group chats (not conferences) as Irssi channels, including topics, roles,
  and kicks.
- File transfers with pause and resume. Fixed-size transfers resume
  automatically when a friend reconnects.

## Building

### CMake

You need c-toxcore 0.3.0 or newer, glib-2.0 2.52 or newer, and Irssi
development headers (1.4 or newer, e.g. `irssi-dev`).

```sh
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build
```

To install without root, copy `build/libtox.so` into `~/.irssi/modules/`.

### Bazel

In toktok-stack:

```sh
bazel build //integrations/irssi:libtox
bazel test //integrations/irssi/...
```

## Using the plugin

```text
/load tox
/tox connect -nick Alice
/tox id
/tox add <76-char-tox-id> Hello!
/tox requests
/tox accept 1
/query Bob
```

To load the plugin on startup, add `load tox` to `~/.irssi/startup`. You can
also connect with `/connect -toxnet <net> <profile>`, or pass `-password` and
`-file` to `/tox connect`. If you want to encrypt an existing plaintext profile,
also pass `-encrypt`.

## Commands

- `/tox connect [-file <path>] [-password <pass>] [-encrypt] [-nick <nick>] [-noproxy] [<profile>]`
- `/tox disconnect`, `/tox save`, `/tox id`, `/tox nospam [<8-hex>]`
- `/tox status [online|away|busy] [<message>]`, `/tox statusmsg [<message>]`
- `/tox bootstrap <host> <port> <64-hex-key>`
- `/tox friends`, `/tox add <tox-id|pubkey> [<message>]`, `/tox remove <friend>`
- `/tox requests`, `/tox accept <id|pubkey>`, `/tox decline <id|pubkey>`
- `/tox group list`, `/tox group create [-public] [-password <pass>] <name>`
- `/tox group join <chat-id> [<password>]`,
  `/tox group leave [<group|*> [<reason>]]`
- `/tox group invite <friend> [<group>]`, `/tox group invites`,
  `/tox group accept <id> [<password>]`, `/tox group decline <id>`
- `/tox file list`, `/tox file send <friend> <path>`,
  `/tox file accept <id> [<path>]`, `/tox file cancel|pause|resume <id>`

Standard Irssi commands also work: `/msg`, `/query`, `/me`, `/nick`, `/away`,
`/join`, `/part [-leave]`, `/topic [-delete]`, `/invite`, `/kick`, `/whois`,
`/names`, and `/list`.

`/join` only joins a 64-hex chat ID or reopens a known group. It won't create a
new group. `/part` and `/window close` only close the window, so `/cycle` and
accidental closes don't leave a private group. Use `/part -leave` or
`/tox group leave` to leave permanently.

## Settings

You can view and change settings with `/set tox_`:

| Setting                       | Default                     | Description                                  |
| ----------------------------- | --------------------------- | -------------------------------------------- |
| `tox_udp`                     | `ON`                        | Enable UDP (disabled with a proxy)           |
| `tox_ipv6`                    | `ON`                        | Enable IPv6                                  |
| `tox_local_discovery`         | `ON`                        | Enable LAN discovery (disabled with a proxy) |
| `tox_bootstrap_builtin`       | `ON`                        | Use the built-in bootstrap nodes             |
| `tox_bootstrap_host`          | `""`                        | Custom bootstrap host or IP                  |
| `tox_bootstrap_port`          | `33445`                     | Custom bootstrap port                        |
| `tox_bootstrap_key`           | `""`                        | Custom bootstrap 64-hex public key           |
| `tox_proxy_type`              | `none`                      | `none`, `socks5`, or `http`                  |
| `tox_proxy_host`              | `""`                        | Proxy host                                   |
| `tox_proxy_port`              | `0`                         | Proxy port                                   |
| `tox_download_dir`            | `~/Downloads`               | Default directory for received files         |
| `tox_typing_notify`           | `OFF`                       | Show typing notices in open queries          |
| `tox_default_request_message` | `Hi, please add me on Tox.` | Default friend request message               |
