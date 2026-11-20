# Tox Integrations

This repository contains Tox plugins and bridges for existing chat clients and
servers.

- [libpurple](libpurple/) C plugin for Pidgin, Finch, BitlBee, and Spectrum 2
  (in progress).
- [irssi](irssi/) C plugin for Irssi (in progress).
- [weechat](weechat/) C plugin for WeeChat (planned).
- [matrix](matrix/) Go bridge for Matrix using mautrix-go (planned).

We also plan to add Slidge (XMPP, Python) and Matterbridge (Go).

## Building

In toktok-stack, build and test with Bazel:

```sh
bazel build //integrations/...
bazel test //integrations/...
```

You can also build each plugin without Bazel using its `CMakeLists.txt`.
