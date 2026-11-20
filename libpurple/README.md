# libpurple Tox plugin

Tox protocol plugin (`prpl-tox`) for libpurple 2 hosts (Pidgin, Finch, BitlBee,
and Spectrum 2).

## Features

- Profiles are saved as `.tox` files. You can encrypt them with a password using
  toxencryptsave.
- Built-in UDP and TCP bootstrap nodes, and an optional custom bootstrap node.
- Friends, friend requests, presence, nicknames, status messages, and typing
  notifications.
- Direct messages and `/me` actions.
- Tox group chats (not conferences), including invites, topics, and room lists.
  Use `/leave` to leave a group permanently.
- File transfers using local files. We don't support hosts that handle I/O with
  `ui_read` or `ui_write`.
- Account actions to show your Tox ID and change your nospam.

## Building

### CMake

You need the development packages for c-toxcore, libpurple, and glib-2.0.

```sh
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build
```

### Bazel

In toktok-stack:

```sh
bazel build //integrations/libpurple:libtoxprpl
bazel test //integrations/libpurple/...
```

## Profiles

We store each profile at `tox/<account>.tox` in the libpurple user directory
(e.g. `~/.purple/tox/<account>.tox`). Any byte in the account name other than a
letter, digit, `_`, `-`, or a non-leading `.` is written as uppercase `%XX`,
e.g. `alice@home` becomes `alice%40home.tox`.

To use a profile from another client, copy its `.tox` file there before you
first connect. Don't symlink another client's file, because we save through
symlinks. If the account has a password, we also encrypt a plaintext file on
first login.
