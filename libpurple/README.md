# libpurple Tox Protocol Plugin (`libtoxprpl`)

A C protocol plugin (`prpl-tox`) that adds Tox support to libpurple 2 hosts:
Pidgin, Finch, BitlBee, and Spectrum 2.

## Features

- Persistent Tox profile saved under the libpurple user directory (with optional
  `toxencryptsave` password encryption)
- Built-in UDP and TCP bootstrap nodes, plus configurable custom bootstrap host,
  port, and public key
- Friend list, friend requests (accept/decline), presence (Online, Away, Busy,
  Offline), nicknames, status messages, and typing notifications
- Direct messages and `/me` actions
- Group chats (new-style Tox groups: join, create, invite, chat, topic, nick
  changes, peer list, room list, `/leave` to leave permanently)
- File transfers (send, receive, accept, cancel)
- Account actions: show Tox ID and change nospam

## Building

### Standalone (CMake)

Dependencies: `c-toxcore` (`toxcore`), `libpurple` (`purple`), `glib-2.0`.

```sh
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build
```

### Monorepo (Bazel)

```sh
bazel build //integrations/libpurple:libtoxprpl
bazel test //integrations/libpurple/...
```
