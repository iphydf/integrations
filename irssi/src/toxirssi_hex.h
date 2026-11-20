/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_HEX_H
#define TOXIRSSI_HEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>

#define TOXIRSSI_PUBLIC_KEY_HEX_LEN (TOX_PUBLIC_KEY_SIZE * 2)
#define TOXIRSSI_ADDRESS_HEX_LEN (TOX_ADDRESS_SIZE * 2)
#define TOXIRSSI_CHAT_ID_HEX_LEN (TOX_GROUP_CHAT_ID_SIZE * 2)

/** Wipe `len` bytes at `ptr` so the compiler cannot drop the store. */
void toxirssi_memzero(void *ptr, size_t len);

/** Encode `len` bytes as uppercase hex into `out` (needs `len * 2 + 1` bytes). */
void toxirssi_bytes_to_hex(const uint8_t *bytes, size_t len, char *out);

/** Decode `expected_len * 2` hex characters into `out`. Returns false on bad input. */
bool toxirssi_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len);

/** Check that `hex` is a 76-character Tox address with a valid XOR checksum. */
bool toxirssi_address_is_valid(const char *hex);

/**
 * Strip ASCII whitespace and uppercase hex digits from `input` into `out`.
 * Returns false if `input` is empty, has non-hex bytes, or does not fit.
 */
bool toxirssi_normalize_hex_id(const char *input, char *out, size_t out_size);

/**
 * Return the longest prefix of `str` (length `len`) that fits in `max_bytes`
 * without splitting a multi-byte UTF-8 sequence.
 */
size_t toxirssi_utf8_chunk_len(const char *str, size_t len, size_t max_bytes);

/**
 * Split `msg` into a NULL-terminated array of UTF-8 chunks, each at most
 * `max_bytes` long. Returns an empty array for NULL or empty input.
 * Free with `g_strfreev`.
 */
char **toxirssi_split_message(const char *msg, size_t max_bytes);

/**
 * Convert raw peer bytes into valid NUL-terminated UTF-8 and replace control
 * characters (including ANSI escapes and irssi format bytes). If
 * `allow_newlines` is true, line breaks become '\n'; otherwise they become ' '.
 * Free with `g_free`.
 */
char *toxirssi_sanitize_text(const uint8_t *bytes, size_t len, bool allow_newlines);

/**
 * Turn a raw Tox name into a single whitespace-free token safe to use as an
 * irssi nick or channel suffix. Uses `fallback` if nothing printable remains.
 * Free with `g_free`.
 */
char *toxirssi_sanitize_nick(const char *raw, const char *fallback);

/**
 * Sanitize a peer-supplied or local file name. Strips POSIX, Windows, and
 * drive-relative path prefixes, replaces control characters, and falls back to
 * "file.bin" for empty, ".", or "..". Free with `g_free`.
 */
char *toxirssi_sanitize_filename(const uint8_t *bytes, size_t len);

#endif /* TOXIRSSI_HEX_H */
