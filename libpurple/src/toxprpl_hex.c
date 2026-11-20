/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxprpl_hex.h"

#include <ctype.h>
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

void toxprpl_memzero(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

void toxprpl_bytes_to_hex(const uint8_t *bytes, size_t len, char *out)
{
    static const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[(bytes[i] >> 4) & 0x0F];
        out[2 * i + 1] = digits[bytes[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

bool toxprpl_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len)
{
    if (hex == NULL || out == NULL) {
        return false;
    }
    if (strlen(hex) != expected_len * 2) {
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

bool toxprpl_address_is_valid(const char *hex)
{
    uint8_t addr[TOX_ADDRESS_SIZE];
    if (!toxprpl_hex_to_bytes(hex, addr, sizeof(addr))) {
        return false;
    }
    uint8_t checksum[2] = {0, 0};
    const size_t body_len = TOX_PUBLIC_KEY_SIZE + TOX_NOSPAM_SIZE;
    for (size_t i = 0; i < body_len; ++i) {
        checksum[i % 2] ^= addr[i];
    }
    return checksum[0] == addr[body_len] && checksum[1] == addr[body_len + 1];
}

bool toxprpl_is_hex_id(const char *str)
{
    if (str == NULL) {
        return false;
    }
    const size_t len = strlen(str);
    if (len != TOXPRPL_PUBLIC_KEY_HEX_LEN && len != TOXPRPL_ADDRESS_HEX_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (hex_nibble(str[i]) < 0) {
            return false;
        }
    }
    return true;
}

bool toxprpl_normalize_hex_id(const char *input, char *out, size_t out_size)
{
    if (input == NULL || out == NULL || out_size == 0) {
        return false;
    }
    size_t pos = 0;
    for (const unsigned char *p = (const unsigned char *)input; *p != '\0'; ++p) {
        if (isspace(*p)) {
            continue;
        }
        if (hex_nibble((char)*p) < 0) {
            return false;
        }
        if (pos + 1 >= out_size) {
            return false;
        }
        out[pos++] = (char)toupper(*p);
    }
    out[pos] = '\0';
    return pos > 0;
}

size_t toxprpl_utf8_chunk_len(const char *str, size_t len, size_t max_bytes)
{
    if (len <= max_bytes) {
        return len;
    }
    if (max_bytes == 0) {
        return 0;
    }
    size_t end = max_bytes;
    /* Back up past any UTF-8 continuation bytes (10xxxxxx). */
    while (end > 0 && ((unsigned char)str[end] & 0xC0) == 0x80) {
        --end;
    }
    return end > 0 ? end : max_bytes;
}

char *toxprpl_utf8_sanitize(const uint8_t *bytes, size_t len)
{
    if (bytes == NULL || len == 0) {
        return g_strdup("");
    }
    return g_utf8_make_valid((const char *)bytes, (gssize)len);
}

char *toxprpl_sanitize_filename(const uint8_t *bytes, size_t len)
{
    if (bytes == NULL || len == 0) {
        return g_strdup("file.bin");
    }
    char *utf8 = toxprpl_utf8_sanitize(bytes, len);
    size_t end = strlen(utf8);
    while (end > 0 && (utf8[end - 1] == '/' || utf8[end - 1] == '\\')) {
        --end;
    }
    size_t start = end;
    while (start > 0 && utf8[start - 1] != '/' && utf8[start - 1] != '\\') {
        --start;
    }
    char *base = g_strndup(utf8 + start, end - start);
    g_free(utf8);

    for (unsigned char *p = (unsigned char *)base; *p != '\0'; ++p) {
        if (*p < 0x20 || *p == 0x7F) {
            *p = '_';
        }
    }
    if (base[0] == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) {
        g_free(base);
        return g_strdup("file.bin");
    }
    return base;
}
