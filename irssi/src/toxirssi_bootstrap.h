/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_BOOTSTRAP_H
#define TOXIRSSI_BOOTSTRAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>

typedef struct Toxirssi_Node {
    const char *host;
    uint16_t port;
    uint16_t tcp_port; /* 0 if no TCP relay */
    const char *pubkey_hex;
} Toxirssi_Node;

typedef struct Toxirssi_Proxy_Config {
    Tox_Proxy_Type type;
    char *host; /* NULL when type == TOX_PROXY_TYPE_NONE; free with g_free. */
    uint16_t port;
} Toxirssi_Proxy_Config;

/** Return the built-in bootstrap node table and its count. */
const Toxirssi_Node *toxirssi_builtin_nodes(size_t *count);

/**
 * Pick up to `max_nodes` built-in nodes starting at a random offset.
 * If `ip_only` is true, skip nodes that use a DNS hostname.
 */
size_t toxirssi_bootstrap_pick(const Toxirssi_Node **out, size_t max_nodes, bool ip_only);

/**
 * Bootstrap `tox` and optionally add a TCP relay using a numeric IP literal.
 * Returns false without calling DNS if `ip` is not a numeric IP address.
 */
bool toxirssi_bootstrap_ip(
    Tox *tox,
    const char *ip,
    uint16_t udp_port,
    uint16_t tcp_port,
    const uint8_t key[TOX_PUBLIC_KEY_SIZE]);

/**
 * Resolve proxy settings, failing closed on unknown types, missing host/port,
 * or unsupported irssi proxy options (such as proxy authentication).
 * On failure, returns false and sets `*error_out` (free with `g_free`).
 */
bool toxirssi_proxy_resolve(
    const char *tox_type,
    const char *tox_host,
    int tox_port,
    const char *irssi_proxy,
    int irssi_proxy_port,
    const char *irssi_proxy_string,
    const char *irssi_proxy_string_after,
    const char *irssi_proxy_password,
    Toxirssi_Proxy_Config *out,
    char **error_out);

#endif /* TOXIRSSI_BOOTSTRAP_H */
