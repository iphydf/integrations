/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxirssi_hex.h"

#include <string.h>

#include <glib.h>

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static bool is_control_unichar(gunichar ch)
{
    return ch < 0x20 || ch == 0x7F || (ch >= 0x80 && ch <= 0x9F);
}

static bool is_bidi_control(gunichar ch)
{
    return ch == 0x061C || ch == 0x200E || ch == 0x200F
        || (ch >= 0x202A && ch <= 0x202E) || (ch >= 0x2066 && ch <= 0x2069);
}

void toxirssi_memzero(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

void toxirssi_bytes_to_hex(const uint8_t *bytes, size_t len, char *out)
{
    static const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[(bytes[i] >> 4) & 0x0F];
        out[2 * i + 1] = digits[bytes[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

bool toxirssi_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len)
{
    if (hex == NULL || out == NULL) {
        return false;
    }
    if (expected_len > SIZE_MAX / 2 || strlen(hex) != expected_len * 2) {
        return false;
    }
    for (size_t i = 0; i < expected_len; ++i) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

bool toxirssi_address_is_valid(const char *hex)
{
    uint8_t addr[TOX_ADDRESS_SIZE];
    if (!toxirssi_hex_to_bytes(hex, addr, sizeof(addr))) {
        return false;
    }
    uint8_t checksum[2] = {0, 0};
    const size_t body_len = TOX_PUBLIC_KEY_SIZE + TOX_NOSPAM_SIZE;
    for (size_t i = 0; i < body_len; ++i) {
        checksum[i % 2] ^= addr[i];
    }
    return checksum[0] == addr[body_len] && checksum[1] == addr[body_len + 1];
}

bool toxirssi_normalize_hex_id(const char *input, char *out, size_t out_size)
{
    if (input == NULL || out == NULL || out_size == 0) {
        return false;
    }
    size_t pos = 0;
    for (const char *p = input; *p != '\0'; ++p) {
        if (g_ascii_isspace(*p)) {
            continue;
        }
        if (hex_nibble(*p) < 0) {
            return false;
        }
        if (pos + 1 >= out_size) {
            return false;
        }
        out[pos++] = g_ascii_toupper(*p);
    }
    out[pos] = '\0';
    return pos > 0;
}

size_t toxirssi_utf8_chunk_len(const char *str, size_t len, size_t max_bytes)
{
    if (str == NULL || max_bytes == 0) {
        return 0;
    }
    if (len <= max_bytes) {
        return len;
    }
    size_t end = max_bytes;
    while (end > 0 && ((unsigned char)str[end] & 0xC0) == 0x80) {
        --end;
    }
    return end > 0 ? end : max_bytes;
}

char **toxirssi_split_message(const char *msg, size_t max_bytes)
{
    GPtrArray *parts = g_ptr_array_new();
    if (msg != NULL && msg[0] != '\0' && max_bytes > 0) {
        size_t rem = strlen(msg);
        const char *p = msg;
        while (rem > 0) {
            const size_t n = toxirssi_utf8_chunk_len(p, rem, max_bytes);
            g_ptr_array_add(parts, g_strndup(p, n));
            p += n;
            rem -= n;
        }
    }
    g_ptr_array_add(parts, NULL);
    return (char **)g_ptr_array_free(parts, FALSE);
}

char *toxirssi_sanitize_text(const uint8_t *bytes, size_t len, bool allow_newlines)
{
    if (bytes == NULL || len == 0) {
        return g_strdup("");
    }
    char *valid = g_utf8_make_valid((const char *)bytes, (gssize)len);
    GString *out = g_string_sized_new(strlen(valid));
    for (const char *p = valid; *p != '\0';) {
        const gunichar ch = g_utf8_get_char(p);
        const char *next = g_utf8_next_char(p);
        if (ch == '\r') {
            if (allow_newlines) {
                if (*next != '\n') {
                    g_string_append_c(out, '\n');
                }
            } else {
                g_string_append_c(out, ' ');
            }
        } else if (ch == '\n') {
            g_string_append_c(out, allow_newlines ? '\n' : ' ');
        } else if (ch == '\t') {
            g_string_append_c(out, ' ');
        } else if (is_control_unichar(ch) || is_bidi_control(ch)) {
            /* Strip C0/C1 controls so peers cannot inject irssi 0x04 codes or ANSI escapes. */
            g_string_append_unichar(out, 0xFFFD);
        } else {
            g_string_append_unichar(out, ch);
        }
        p = next;
    }
    g_free(valid);
    return g_string_free(out, FALSE);
}

char *toxirssi_sanitize_nick(const char *raw, const char *fallback)
{
    const char *fb = (fallback != NULL && fallback[0] != '\0') ? fallback : "user";
    if (raw == NULL || raw[0] == '\0') {
        return g_strdup(fb);
    }
    char *valid = g_utf8_make_valid(raw, -1);
    GString *out = g_string_sized_new(strlen(valid));
    bool last_underscore = true;

    for (const char *p = valid; *p != '\0'; p = g_utf8_next_char(p)) {
        const gunichar ch = g_utf8_get_char(p);
        if (is_control_unichar(ch) || is_bidi_control(ch) || ch == 0x200B) {
            continue;
        }
        const bool is_sep = g_unichar_isspace(ch)
            || ch == ',' || ch == '!' || ch == ':' || ch == ';'
            || ch == '/' || ch == '\\' || ch == '"' || ch == '\'' || ch == '`';
        if (is_sep) {
            if (!last_underscore) {
                g_string_append_c(out, '_');
                last_underscore = true;
            }
        } else {
            g_string_append_unichar(out, ch);
            last_underscore = (ch == '_');
        }
    }
    g_free(valid);

    while (out->len > 0 && out->str[out->len - 1] == '_') {
        g_string_truncate(out, out->len - 1);
    }
    if (out->len == 0) {
        g_string_free(out, TRUE);
        return g_strdup(fb);
    }
    /* Avoid prefixes that irssi parses as channels, flags, options, or special targets. */
    if (strchr("#&+@%=-*.,", out->str[0]) != NULL) {
        g_string_prepend_c(out, '_');
    }
    if (out->len > TOX_MAX_NAME_LENGTH) {
        const size_t cut = toxirssi_utf8_chunk_len(out->str, out->len, TOX_MAX_NAME_LENGTH);
        g_string_truncate(out, cut);
    }
    return g_string_free(out, FALSE);
}

char *toxirssi_sanitize_filename(const uint8_t *bytes, size_t len)
{
    if (bytes == NULL || len == 0) {
        return g_strdup("file.bin");
    }
    char *utf8 = g_utf8_make_valid((const char *)bytes, (gssize)len);
    size_t end = strlen(utf8);
    while (end > 0 && (utf8[end - 1] == '/' || utf8[end - 1] == '\\')) {
        --end;
    }
    size_t start = end;
    while (start > 0 && utf8[start - 1] != '/' && utf8[start - 1] != '\\'
        && utf8[start - 1] != ':') {
        --start;
    }
    char *base = g_strndup(utf8 + start, end - start);
    g_free(utf8);

    GString *out = g_string_sized_new(strlen(base));
    for (const char *p = base; *p != '\0'; p = g_utf8_next_char(p)) {
        const gunichar ch = g_utf8_get_char(p);
        if (is_control_unichar(ch) || is_bidi_control(ch)) {
            g_string_append_c(out, '_');
        } else {
            g_string_append_unichar(out, ch);
        }
    }
    g_free(base);

    if (out->len == 0 || strcmp(out->str, ".") == 0 || strcmp(out->str, "..") == 0) {
        g_string_free(out, TRUE);
        return g_strdup("file.bin");
    }
    return g_string_free(out, FALSE);
}
