/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_SAVEDATA_H
#define TOXIRSSI_SAVEDATA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>
#include <tox/toxencryptsave.h>

typedef enum Toxirssi_Load_Status {
    TOXIRSSI_LOAD_OK = 0,
    TOXIRSSI_LOAD_NOT_FOUND,
    TOXIRSSI_LOAD_EMPTY,
    TOXIRSSI_LOAD_NEEDS_PASSWORD,
    TOXIRSSI_LOAD_BAD_PASSWORD,
    TOXIRSSI_LOAD_IO_ERROR,
} Toxirssi_Load_Status;

/**
 * Build `<user_dir>/tox/<sanitized_profile>.tox`.
 * Returns NULL if `user_dir` or `profile` is NULL or empty. Free with `g_free`.
 */
char *toxirssi_savedata_path(const char *user_dir, const char *profile);

/**
 * Derive a reusable encryption key from `password`.
 * Returns NULL on empty password or failure. Free with `tox_pass_key_free`.
 */
Tox_Pass_Key *toxirssi_savedata_derive_key(const char *password);

/**
 * Load and optionally decrypt Tox savedata from `path`.
 * Only a genuinely absent path returns `TOXIRSSI_LOAD_NOT_FOUND`. Dangling
 * symlinks and permission errors return `TOXIRSSI_LOAD_IO_ERROR`, and 0-byte
 * files return `TOXIRSSI_LOAD_EMPTY`, so callers do not overwrite an identity.
 * On `TOXIRSSI_LOAD_OK`, wipe and free `*data_out` with `g_free`.
 */
Toxirssi_Load_Status toxirssi_savedata_load(
    const char *path,
    const char *password,
    uint8_t **data_out,
    size_t *len_out,
    Tox_Pass_Key **key_out);

/**
 * Save Tox state to `path` atomically with mode 0600, encrypting with
 * `pass_key` if non-NULL. If `path` is a symlink, writes to its resolved
 * target and fails if the symlink is dangling.
 */
bool toxirssi_savedata_save(const Tox *tox, const char *path, const Tox_Pass_Key *pass_key);

/** Return true if `a` and `b` refer to the same path or the same existing inode. */
bool toxirssi_savedata_same_file(const char *a, const char *b);

#endif /* TOXIRSSI_SAVEDATA_H */
