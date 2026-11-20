/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXPRPL_SAVEDATA_H
#define TOXPRPL_SAVEDATA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>
#include <tox/toxencryptsave.h>

typedef enum Toxprpl_Load_Status {
    TOXPRPL_LOAD_OK = 0,
    TOXPRPL_LOAD_NOT_FOUND,
    TOXPRPL_LOAD_NEEDS_PASSWORD,
    TOXPRPL_LOAD_BAD_PASSWORD,
    TOXPRPL_LOAD_IO_ERROR,
} Toxprpl_Load_Status;

/**
 * Build the savedata file path `<user_dir>/tox/<sanitized_username>.tox`.
 * Caller owns the returned string and frees it with `g_free`.
 */
char *toxprpl_savedata_path(const char *user_dir, const char *username);

/**
 * Derive a reusable encryption key from `password` using scrypt.
 * Returns NULL if `password` is NULL, empty, or key derivation fails.
 * Caller owns the returned key and frees it with `tox_pass_key_free`.
 */
Tox_Pass_Key *toxprpl_savedata_derive_key(const char *password);

/**
 * Load and optionally decrypt Tox savedata from `path`.
 * On `TOXPRPL_LOAD_OK`, `*data_out` is allocated with `g_malloc`; wipe it with
 * `toxprpl_memzero` and free it with `g_free`. If the file was encrypted and
 * `key_out` is non-NULL, `*key_out` receives the derived `Tox_Pass_Key` for
 * reuse on subsequent saves.
 */
Toxprpl_Load_Status toxprpl_savedata_load(
    const char *path,
    const char *password,
    uint8_t **data_out,
    size_t *len_out,
    Tox_Pass_Key **key_out);

/**
 * Save Tox state to `path` atomically (mode 0600), encrypting with `pass_key`
 * if non-NULL (no scrypt key derivation on save). On POSIX, if `path` is a
 * symlink, writes to its resolved target and fails if the symlink is dangling.
 */
bool toxprpl_savedata_save(const Tox *tox, const char *path, const Tox_Pass_Key *pass_key);

#endif /* TOXPRPL_SAVEDATA_H */
