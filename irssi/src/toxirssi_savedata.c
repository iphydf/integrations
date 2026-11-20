/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _XOPEN_SOURCE 700

#include "toxirssi_savedata.h"

#include "toxirssi_hex.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <glib.h>
#include <glib/gstdio.h>

#define TOXIRSSI_MAX_SAVEDATA_BYTES (64u * 1024u * 1024u)

static bool read_regular_file(const char *path, uint8_t **data_out, size_t *len_out)
{
    int fd = -1;
    do {
        fd = open(path, O_RDONLY | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return false;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0
        || (uintmax_t)st.st_size > (uintmax_t)TOXIRSSI_MAX_SAVEDATA_BYTES) {
        close(fd);
        return false;
    }

    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) != 0) {
        (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }

    size_t cap = (size_t)st.st_size + 1;
    uint8_t *buf = (uint8_t *)g_try_malloc(cap);
    if (buf == NULL) {
        close(fd);
        return false;
    }

    size_t total = 0;
    for (;;) {
        if (total == cap) {
            if (cap > TOXIRSSI_MAX_SAVEDATA_BYTES) {
                toxirssi_memzero(buf, total);
                g_free(buf);
                close(fd);
                return false;
            }
            size_t next_cap = cap <= TOXIRSSI_MAX_SAVEDATA_BYTES / 2
                ? cap * 2
                : (size_t)TOXIRSSI_MAX_SAVEDATA_BYTES + 1;
            uint8_t *grown = (uint8_t *)g_try_malloc(next_cap);
            if (grown == NULL) {
                toxirssi_memzero(buf, total);
                g_free(buf);
                close(fd);
                return false;
            }
            memcpy(grown, buf, total);
            toxirssi_memzero(buf, total);
            g_free(buf);
            buf = grown;
            cap = next_cap;
        }
        const ssize_t n = read(fd, buf + total, cap - total);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            toxirssi_memzero(buf, total);
            g_free(buf);
            close(fd);
            return false;
        }
        total += (size_t)n;
        if (total > TOXIRSSI_MAX_SAVEDATA_BYTES) {
            toxirssi_memzero(buf, total);
            g_free(buf);
            close(fd);
            return false;
        }
    }
    close(fd);

    if (total == 0) {
        g_free(buf);
        *data_out = NULL;
        *len_out = 0;
        return true;
    }
    *data_out = buf;
    *len_out = total;
    return true;
}

static bool sync_fd(int fd)
{
    int rc = 0;
    do {
        rc = fsync(fd);
    } while (rc != 0 && errno == EINTR);
    return rc == 0;
}

static void sync_dir(const char *dir)
{
    const int fd = open(dir, O_RDONLY);
    if (fd >= 0) {
        (void)sync_fd(fd);
        close(fd);
    }
}

char *toxirssi_savedata_path(const char *user_dir, const char *profile)
{
    if (user_dir == NULL || user_dir[0] == '\0' || profile == NULL || profile[0] == '\0') {
        return NULL;
    }
    GString *safe = g_string_new(NULL);
    for (size_t i = 0; profile[i] != '\0'; ++i) {
        const char c = profile[i];
        if (g_ascii_isalnum(c) || c == '_' || c == '-' || (c == '.' && i > 0)) {
            g_string_append_c(safe, c);
        } else {
            g_string_append_printf(safe, "%%%02X", (unsigned int)(unsigned char)c);
        }
    }
    g_string_append(safe, ".tox");
    char *path = g_build_filename(user_dir, "tox", safe->str, NULL);
    g_string_free(safe, TRUE);
    return path;
}

Tox_Pass_Key *toxirssi_savedata_derive_key(const char *password)
{
    if (password == NULL || password[0] == '\0') {
        return NULL;
    }
    Tox_Err_Key_Derivation err = TOX_ERR_KEY_DERIVATION_OK;
    Tox_Pass_Key *key = tox_pass_key_derive(
        (const uint8_t *)password, strlen(password), &err);
    if (key == NULL || err != TOX_ERR_KEY_DERIVATION_OK) {
        tox_pass_key_free(key);
        return NULL;
    }
    return key;
}

Toxirssi_Load_Status toxirssi_savedata_load(
    const char *path,
    const char *password,
    uint8_t **data_out,
    size_t *len_out,
    Tox_Pass_Key **key_out)
{
    if (data_out != NULL) {
        *data_out = NULL;
    }
    if (len_out != NULL) {
        *len_out = 0;
    }
    if (key_out != NULL) {
        *key_out = NULL;
    }
    if (path == NULL || path[0] == '\0' || data_out == NULL || len_out == NULL) {
        return TOXIRSSI_LOAD_IO_ERROR;
    }

    /* Use lstat so a dangling symlink is treated as an error, not a missing file. */
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? TOXIRSSI_LOAD_NOT_FOUND : TOXIRSSI_LOAD_IO_ERROR;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!read_regular_file(path, &raw, &raw_len)) {
        return TOXIRSSI_LOAD_IO_ERROR;
    }
    if (raw_len == 0) {
        return TOXIRSSI_LOAD_EMPTY;
    }

    const size_t extra = tox_pass_encryption_extra_size();
    if (raw_len >= extra && tox_is_data_encrypted((const uint8_t *)raw)) {
        if (password == NULL || password[0] == '\0') {
            g_free(raw);
            return TOXIRSSI_LOAD_NEEDS_PASSWORD;
        }
        Tox_Pass_Salt salt;
        Tox_Err_Get_Salt salt_err = TOX_ERR_GET_SALT_OK;
        if (!tox_get_salt((const uint8_t *)raw, salt, &salt_err)
            || salt_err != TOX_ERR_GET_SALT_OK) {
            g_free(raw);
            return TOXIRSSI_LOAD_BAD_PASSWORD;
        }
        Tox_Err_Key_Derivation kerr = TOX_ERR_KEY_DERIVATION_OK;
        Tox_Pass_Key *key = tox_pass_key_derive_with_salt(
            (const uint8_t *)password, strlen(password), salt, &kerr);
        if (key == NULL || kerr != TOX_ERR_KEY_DERIVATION_OK) {
            tox_pass_key_free(key);
            g_free(raw);
            return TOXIRSSI_LOAD_BAD_PASSWORD;
        }
        const size_t plain_len = raw_len - extra;
        uint8_t *plain = (uint8_t *)g_try_malloc(plain_len > 0 ? plain_len : 1);
        if (plain == NULL) {
            g_free(raw);
            tox_pass_key_free(key);
            return TOXIRSSI_LOAD_IO_ERROR;
        }
        Tox_Err_Decryption err = TOX_ERR_DECRYPTION_OK;
        const bool ok = tox_pass_key_decrypt(
            key, (const uint8_t *)raw, raw_len, plain, &err);
        g_free(raw);
        if (!ok || err != TOX_ERR_DECRYPTION_OK) {
            toxirssi_memzero(plain, plain_len);
            g_free(plain);
            tox_pass_key_free(key);
            return TOXIRSSI_LOAD_BAD_PASSWORD;
        }
        if (plain_len == 0) {
            g_free(plain);
            tox_pass_key_free(key);
            return TOXIRSSI_LOAD_EMPTY;
        }
        if (key_out != NULL) {
            *key_out = key;
        } else {
            tox_pass_key_free(key);
        }
        *data_out = plain;
        *len_out = plain_len;
        return TOXIRSSI_LOAD_OK;
    }

    *data_out = raw;
    *len_out = raw_len;
    return TOXIRSSI_LOAD_OK;
}

static char *resolve_save_target(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? g_strdup(path) : NULL;
    }
    if (!S_ISLNK(st.st_mode)) {
        return g_strdup(path);
    }
    char *resolved = realpath(path, NULL);
    if (resolved == NULL) {
        return NULL;
    }
    char *copy = g_strdup(resolved);
    free(resolved);
    return copy;
}

bool toxirssi_savedata_save(const Tox *tox, const char *path, const Tox_Pass_Key *pass_key)
{
    if (tox == NULL || path == NULL || path[0] == '\0') {
        return false;
    }
    char *target = resolve_save_target(path);
    if (target == NULL) {
        return false;
    }
    char *dir = g_path_get_dirname(target);
    if (g_mkdir_with_parents(dir, 0700) != 0) {
        g_free(dir);
        g_free(target);
        return false;
    }

    const size_t plain_len = tox_get_savedata_size(tox);
    if (plain_len == 0) {
        g_free(dir);
        g_free(target);
        return false;
    }
    uint8_t *plain = (uint8_t *)g_malloc(plain_len);
    Tox_Err_Get_Savedata get_err = TOX_ERR_GET_SAVEDATA_OK;
    if (!tox_get_savedata(tox, plain, plain_len, &get_err)
        || get_err != TOX_ERR_GET_SAVEDATA_OK) {
        toxirssi_memzero(plain, plain_len);
        g_free(plain);
        g_free(dir);
        g_free(target);
        return false;
    }

    const uint8_t *out_buf = plain;
    size_t out_len = plain_len;
    uint8_t *enc = NULL;

    if (pass_key != NULL) {
        const size_t extra = tox_pass_encryption_extra_size();
        if (plain_len > SIZE_MAX - extra) {
            toxirssi_memzero(plain, plain_len);
            g_free(plain);
            g_free(dir);
            g_free(target);
            return false;
        }
        out_len = plain_len + extra;
        enc = (uint8_t *)g_malloc(out_len);
        Tox_Err_Encryption err = TOX_ERR_ENCRYPTION_OK;
        if (!tox_pass_key_encrypt(pass_key, plain, plain_len, enc, &err)
            || err != TOX_ERR_ENCRYPTION_OK) {
            g_free(enc);
            toxirssi_memzero(plain, plain_len);
            g_free(plain);
            g_free(dir);
            g_free(target);
            return false;
        }
        out_buf = enc;
    }

    char *tmp_path = g_strdup_printf("%s.tmp.XXXXXX", target);
    const int fd = g_mkstemp_full(tmp_path, O_RDWR, 0600);
    bool ok = false;
    if (fd >= 0) {
        FILE *fp = fdopen(fd, "wb");
        if (fp != NULL) {
            ok = fwrite(out_buf, 1, out_len, fp) == out_len;
            if (ok && fflush(fp) != 0) {
                ok = false;
            }
            if (ok && !sync_fd(fileno(fp))) {
                ok = false;
            }
            if (fclose(fp) != 0) {
                ok = false;
            }
        } else {
            g_close(fd, NULL);
        }
        if (ok) {
            if (g_rename(tmp_path, target) == 0) {
                sync_dir(dir);
            } else {
                ok = false;
            }
        }
        if (!ok) {
            g_unlink(tmp_path);
        }
    }

    g_free(tmp_path);
    g_free(dir);
    g_free(target);
    g_free(enc);
    toxirssi_memzero(plain, plain_len);
    g_free(plain);
    return ok;
}

bool toxirssi_savedata_same_file(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    if (strcmp(a, b) == 0) {
        return true;
    }
    struct stat sa;
    struct stat sb;
    if (stat(a, &sa) == 0 && stat(b, &sb) == 0) {
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    }
    return false;
}
