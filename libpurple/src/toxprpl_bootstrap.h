/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXPRPL_BOOTSTRAP_H
#define TOXPRPL_BOOTSTRAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>

typedef struct Toxprpl_Node {
    const char *host;
    uint16_t port;
    uint16_t tcp_port; /* 0 if no TCP relay */
    const char *pubkey_hex;
} Toxprpl_Node;

/** Return the built-in bootstrap node table and its count. */
const Toxprpl_Node *toxprpl_builtin_nodes(size_t *count);

/**
 * Pick up to `max_nodes` built-in nodes starting at a random offset.
 * When `ip_only` is true, skip nodes with a DNS hostname.
 */
size_t toxprpl_bootstrap_pick(const Toxprpl_Node **out, size_t max_nodes, bool ip_only);

/**
 * Bootstrap `tox` and optionally add a TCP relay using a numeric IP literal only.
 * Returns false without invoking DNS if `ip` is not a numeric IP address.
 */
bool toxprpl_bootstrap_ip(
    Tox *tox,
    const char *ip,
    uint16_t udp_port,
    uint16_t tcp_port,
    const uint8_t key[TOX_PUBLIC_KEY_SIZE]);

#endif /* TOXPRPL_BOOTSTRAP_H */
