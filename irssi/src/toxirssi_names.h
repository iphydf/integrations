/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_NAMES_H
#define TOXIRSSI_NAMES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>

typedef struct Toxirssi_Name_Entry {
    const char *raw_name;
    const char *key_hex;
    uint32_t id;
    bool allow_reserved;
    char *display_name; /* Output; caller frees with g_free. */
} Toxirssi_Name_Entry;

/**
 * Assign unique display names (under Unicode case folding) to `entries`.
 * Colliding names and names matching `reserved` (unless `allow_reserved` is
 * set) get a key or ID suffix without spaces. Always terminates with strictly
 * unique names, even for long collision chains or duplicate keys.
 */
void toxirssi_reconcile_names(
    Toxirssi_Name_Entry *entries,
    size_t count,
    const char *const *reserved,
    size_t reserved_count);

/** Parse "online", "away", or "busy" (case-insensitive). */
bool toxirssi_parse_status(const char *str, Tox_User_Status *out);

/** Return a short lowercase label for `status`. */
const char *toxirssi_status_name(Tox_User_Status status);

/** Return a short label for `conn` ("offline", "TCP", or "UDP"). */
const char *toxirssi_connection_name(Tox_Connection conn);

/** Return a human-readable message for a group join failure. */
const char *toxirssi_group_join_fail_message(Tox_Group_Join_Fail fail_type);

/** Return a human-readable message for `tox_new` failure and set `*fatal_out`. */
const char *toxirssi_new_error_message(Tox_Err_New err, bool *fatal_out);

/** Format a byte count, or "unknown (streaming)" for `UINT64_MAX`. Free with `g_free`. */
char *toxirssi_format_size(uint64_t size);

/** Parse a strictly positive or zero decimal `uint32_t` with no trailing junk. */
bool toxirssi_parse_u32(const char *str, uint32_t *out);

#endif /* TOXIRSSI_NAMES_H */
