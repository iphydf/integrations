# Tox Integrations

Plugins and bridges that add Tox support to existing multi-protocol chat clients
and homeservers.

## Overview

| Integration | Host applications | Language | Status |
| :--- | :--- | :--- | :--- |
| [libpurple](libpurple/) | Pidgin, Finch, BitlBee, Spectrum 2 | C | In progress |
| [weechat](weechat/) | WeeChat | C | Planned |
| [matrix](matrix/) | Matrix homeservers (via `mautrix-go`) | Go | Planned |
| `irssi` | Irssi | C | Planned |
| `slidge` | XMPP servers (via Slidge) | Python | Planned |
| `matterbridge` | Matterbridge | Go | Planned |

## Building

Inside the TokTok monorepo, integrations build with Bazel:

```sh
bazel build //integrations/libpurple:libtoxprpl
bazel test //integrations/libpurple/...
```

Each integration also carries its own native build file (such as `CMakeLists.txt`
or `go.mod`) for distro packaging and standalone builds.
