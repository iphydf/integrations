/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _XOPEN_SOURCE 700

#include "toxprpl_savedata.h"

#include "toxprpl_hex.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <glib.h>
#include <glib/gstdio.h>

static bool sync_fd(int fd)
{
#ifdef _WIN32
    return _commit(fd) == 0;
#else
    int rc = 0;
    do {
        rc = fsync(fd);
    } while (rc != 0 && errno == EINTR);
    return rc == 0;
#endif
}

static void sync_dir(const char *dir)
{
#ifndef _WIN32
    const int fd = open(dir, O_RDONLY);
    if (fd >= 0) {
        (void)sync_fd(fd);
        close(fd);
    }
#else
    (void)dir;
#endif
}

char *toxprpl_savedata_path(const char *user_dir, const char *username)
{
    if (user_dir == NULL || username == NULL || username[0] == '\0') {
        return NULL;
    }
    GString *safe = g_string_new(NULL);
    for (size_t i = 0; username[i] != '\0'; ++i) {
        const unsigned char c = (unsigned char)username[i];
        if (isalnum(c) || c == '_' || c == '-' || (c == '.' && i > 0)) {
            g_string_append_c(safe, (char)c);
        } else {
            g_string_append_printf(safe, "%%%02X", (unsigned int)c);
        }
    }
    g_string_append(safe, ".tox");
    char *path = g_build_filename(user_dir, "tox", safe->str, NULL);
    g_string_free(safe, TRUE);
    return path;
}

Tox_Pass_Key *toxprpl_savedata_derive_key(const char *password)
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

Toxprpl_Load_Status toxprpl_savedata_load(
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
    if (path == NULL || data_out == NULL || len_out == NULL) {
        return TOXPRPL_LOAD_IO_ERROR;
    }
    char *raw = NULL;
    gsize raw_len = 0;
    GError *error = NULL;
    if (!g_file_get_contents(path, &raw, &raw_len, &error)) {
        /* A link to a profile that's missing (e.g. on a disk that isn't
         * mounted) isn't a new account. */
        const bool missing = g_error_matches(error, G_FILE_ERROR, G_FILE_ERROR_NOENT)
            && !g_file_test(path, G_FILE_TEST_IS_SYMLINK);
        g_error_free(error);
        return missing ? TOXPRPL_LOAD_NOT_FOUND : TOXPRPL_LOAD_IO_ERROR;
    }
    if (raw_len == 0) {
        /* Toxcore never saves an empty profile. */
        g_free(raw);
        return TOXPRPL_LOAD_IO_ERROR;
    }

    const size_t extra = tox_pass_encryption_extra_size();
    if (raw_len >= extra && tox_is_data_encrypted((const uint8_t *)raw)) {
        if (password == NULL || password[0] == '\0') {
            g_free(raw);
            return TOXPRPL_LOAD_NEEDS_PASSWORD;
        }
        Tox_Pass_Salt salt;
        Tox_Err_Get_Salt salt_err = TOX_ERR_GET_SALT_OK;
        if (!tox_get_salt((const uint8_t *)raw, salt, &salt_err) || salt_err != TOX_ERR_GET_SALT_OK) {
            g_free(raw);
            return TOXPRPL_LOAD_BAD_PASSWORD;
        }
        Tox_Err_Key_Derivation kerr = TOX_ERR_KEY_DERIVATION_OK;
        Tox_Pass_Key *key = tox_pass_key_derive_with_salt(
            (const uint8_t *)password, strlen(password), salt, &kerr);
        if (key == NULL || kerr != TOX_ERR_KEY_DERIVATION_OK) {
            tox_pass_key_free(key);
            g_free(raw);
            return TOXPRPL_LOAD_BAD_PASSWORD;
        }
        const size_t plain_len = raw_len - extra;
        uint8_t *plain = (uint8_t *)g_malloc(plain_len > 0 ? plain_len : 1);
        Tox_Err_Decryption err = TOX_ERR_DECRYPTION_OK;
        const bool ok = tox_pass_key_decrypt(
            key, (const uint8_t *)raw, raw_len, plain, &err);
        g_free(raw);
        if (!ok || err != TOX_ERR_DECRYPTION_OK) {
            tox_pass_key_free(key);
            toxprpl_memzero(plain, plain_len);
            g_free(plain);
            return TOXPRPL_LOAD_BAD_PASSWORD;
        }
        if (key_out != NULL) {
            *key_out = key;
        } else {
            tox_pass_key_free(key);
        }
        *data_out = plain;
        *len_out = plain_len;
        return TOXPRPL_LOAD_OK;
    }

    *data_out = (uint8_t *)raw;
    *len_out = raw_len;
    return TOXPRPL_LOAD_OK;
}

static char *resolve_save_target(const char *path)
{
#ifdef _WIN32
    return g_strdup(path);
#else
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
#endif
}

bool toxprpl_savedata_save(const Tox *tox, const char *path, const Tox_Pass_Key *pass_key)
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
    uint8_t *plain = (uint8_t *)g_malloc(plain_len > 0 ? plain_len : 1);
    tox_get_savedata(tox, plain);

    const uint8_t *out_buf = plain;
    size_t out_len = plain_len;
    uint8_t *enc = NULL;

    if (pass_key != NULL) {
        const size_t extra = tox_pass_encryption_extra_size();
        out_len = plain_len + extra;
        enc = (uint8_t *)g_malloc(out_len);
        Tox_Err_Encryption err = TOX_ERR_ENCRYPTION_OK;
        if (!tox_pass_key_encrypt(pass_key, plain, plain_len, enc, &err)
            || err != TOX_ERR_ENCRYPTION_OK) {
            g_free(enc);
            toxprpl_memzero(plain, plain_len);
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
            ok = (out_len == 0 || fwrite(out_buf, 1, out_len, fp) == out_len);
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

    g_free(dir);
    g_free(target);
    g_free(tmp_path);
    g_free(enc);
    toxprpl_memzero(plain, plain_len);
    g_free(plain);
    return ok;
}
