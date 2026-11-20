/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXPRPL_HEX_H
#define TOXPRPL_HEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tox/tox.h>

#define TOXPRPL_PUBLIC_KEY_HEX_LEN (TOX_PUBLIC_KEY_SIZE * 2)
#define TOXPRPL_ADDRESS_HEX_LEN (TOX_ADDRESS_SIZE * 2)
#define TOXPRPL_CHAT_ID_HEX_LEN (TOX_GROUP_CHAT_ID_SIZE * 2)

/** Wipe `len` bytes at `ptr` so the compiler cannot drop the store. */
void toxprpl_memzero(void *ptr, size_t len);

/** Encode `len` bytes as uppercase hex into `out` (needs `len * 2 + 1` bytes). */
void toxprpl_bytes_to_hex(const uint8_t *bytes, size_t len, char *out);

/** Decode `expected_len * 2` hex characters into `out`. Returns false on bad input. */
bool toxprpl_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len);

/**
 * Validate a 76-character Tox address: valid hex and matching 2-byte XOR checksum
 * over the public key and nospam.
 */
bool toxprpl_address_is_valid(const char *hex);

/**
 * Normalize a Tox public key or address: strip ASCII whitespace and uppercase hex.
 * Returns false if the result does not fit in `out_size` or contains non-hex characters.
 */
bool toxprpl_normalize_hex_id(const char *input, char *out, size_t out_size);

/** Check whether `str` is exactly a public key or address in hex, with nothing around it. */
bool toxprpl_is_hex_id(const char *str);

/**
 * Find the longest valid UTF-8 prefix of `str` (length `len`) that fits in `max_bytes`.
 * Never splits a multi-byte UTF-8 sequence.
 */
size_t toxprpl_utf8_chunk_len(const char *str, size_t len, size_t max_bytes);

/**
 * Convert raw peer bytes of length `len` into a valid NUL-terminated UTF-8 string.
 * Invalid sequences and embedded NUL bytes become U+FFFD. Free with `g_free`.
 */
char *toxprpl_utf8_sanitize(const uint8_t *bytes, size_t len);

/**
 * Sanitize a peer-supplied file name: ensure valid UTF-8, strip any POSIX or
 * Windows directory components, replace ASCII control characters, and fall back
 * to "file.bin" for empty, ".", or ".." names. Free with `g_free`.
 */
char *toxprpl_sanitize_filename(const uint8_t *bytes, size_t len);

#endif /* TOXPRPL_HEX_H */
