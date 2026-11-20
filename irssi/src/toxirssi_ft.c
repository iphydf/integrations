/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L

#include "toxirssi.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <glib/gstdio.h>

static uint64_t make_xfer_key(Tox_Friend_Number fnum, Tox_File_Number filenum)
{
    return ((uint64_t)fnum << 32) | (uint64_t)filenum;
}

static bool seek_file(FILE *fp, uint64_t pos)
{
    if (fp == NULL) {
        return false;
    }
    const uint64_t max_off = sizeof(off_t) >= 8 ? (uint64_t)INT64_MAX : (uint64_t)INT32_MAX;
    if (pos > max_off) {
        return false;
    }
    return fseeko(fp, (off_t)pos, SEEK_SET) == 0;
}

static void xfer_free(gpointer data)
{
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)data;
    if (x->fp != NULL) {
        fclose(x->fp);
        x->fp = NULL;
    }
    g_free(x->filename);
    g_free(x->local_path);
    g_free(x);
}

static void attach_key(TOX_SERVER_REC *server, Toxirssi_Xfer *x)
{
    x->key = make_xfer_key(x->friend_number, x->file_number);
    uint64_t *k = g_new(uint64_t, 1);
    *k = x->key;
    g_hash_table_insert(server->xfers_by_key, k, x);
    x->in_key_map = true;
}

static void detach_key(TOX_SERVER_REC *server, Toxirssi_Xfer *x)
{
    if (!x->in_key_map) {
        return;
    }
    if (server->xfers_by_key != NULL) {
        gpointer cur = g_hash_table_lookup(server->xfers_by_key, &x->key);
        if (cur == x) {
            g_hash_table_remove(server->xfers_by_key, &x->key);
        }
    }
    x->in_key_map = false;
}

static void remove_xfer(TOX_SERVER_REC *server, Toxirssi_Xfer *x)
{
    detach_key(server, x);
    g_hash_table_remove(server->xfers_by_id, GUINT_TO_POINTER(x->id));
}

static uint32_t alloc_xfer_id(TOX_SERVER_REC *server)
{
    uint32_t id = server->next_xfer_id++;
    if (server->next_xfer_id == 0) {
        server->next_xfer_id = 1;
    }
    while (g_hash_table_contains(server->xfers_by_id, GUINT_TO_POINTER(id))) {
        id = server->next_xfer_id++;
        if (server->next_xfer_id == 0) {
            server->next_xfer_id = 1;
        }
    }
    return id;
}

static void sync_xfer_pause_state(Toxirssi_Xfer *x)
{
    x->state = (x->paused_by_us || x->paused_by_peer)
        ? TOXIRSSI_XFER_PAUSED
        : TOXIRSSI_XFER_ACTIVE;
}

static char *xfer_target_dup(TOX_SERVER_REC *server, Tox_Friend_Number fnum)
{
    if (server == NULL || server->friends == NULL) {
        return NULL;
    }
    const Toxirssi_Friend *f = (const Toxirssi_Friend *)g_hash_table_lookup(
        server->friends, GUINT_TO_POINTER(fnum));
    if (f == NULL || f->display_nick == NULL) {
        return NULL;
    }
    QUERY_REC *q = toxirssi_query_find(SERVER(server), f->pubkey_hex);
    return q != NULL ? g_strdup(q->name) : NULL;
}

static void cancel_and_remove(TOX_SERVER_REC *server, Toxirssi_Xfer *x, bool notify_peer)
{
    if (notify_peer && x->tox_active && server->tox != NULL) {
        (void)tox_file_control(
            server->tox, x->friend_number, x->file_number, TOX_FILE_CONTROL_CANCEL, NULL);
    }
    x->tox_active = false;
    remove_xfer(server, x);
}

static void fail_and_remove_xfer(
    TOX_SERVER_REC *server, Toxirssi_Xfer *x, bool notify_peer, const char *detail)
{
    const uint32_t id = x->id;
    char *name = g_strdup(x->filename);
    char *target = xfer_target_dup(server, x->friend_number);
    cancel_and_remove(server, x, notify_peer);
    toxirssi_error(server, target, "File #%u (%s) %s", id, name, detail);
    g_free(target);
    g_free(name);
}

static void maybe_report_progress(TOX_SERVER_REC *server, Toxirssi_Xfer *x)
{
    if (x->file_size == UINT64_MAX || x->file_size < 65536) {
        return;
    }
    const int bucket = (int)(x->transferred / (x->file_size / 4));
    if (bucket > x->last_progress_bucket && bucket >= 1 && bucket <= 3) {
        x->last_progress_bucket = bucket;
        char *target = xfer_target_dup(server, x->friend_number);
        toxirssi_notice(server, target,
            "File #%u (%s): %d%%.", x->id, x->filename, bucket * 25);
        g_free(target);
    }
}

void toxirssi_ft_init_server(TOX_SERVER_REC *server)
{
    server->xfers_by_id = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, xfer_free);
    server->xfers_by_key = g_hash_table_new_full(
        g_int64_hash, g_int64_equal, g_free, NULL);
    server->next_xfer_id = 1;
}

void toxirssi_ft_deinit_server(TOX_SERVER_REC *server)
{
    if (server->xfers_by_key != NULL) {
        g_hash_table_destroy(server->xfers_by_key);
        server->xfers_by_key = NULL;
    }
    if (server->xfers_by_id != NULL) {
        g_hash_table_destroy(server->xfers_by_id);
        server->xfers_by_id = NULL;
    }
}

void toxirssi_ft_cancel_all(TOX_SERVER_REC *server)
{
    if (server == NULL || server->xfers_by_id == NULL) {
        return;
    }
    GList *list = g_hash_table_get_values(server->xfers_by_id);
    for (GList *it = list; it != NULL; it = it->next) {
        Toxirssi_Xfer *x = (Toxirssi_Xfer *)it->data;
        cancel_and_remove(server, x, true);
    }
    g_list_free(list);
}

void toxirssi_ft_cancel_friend(TOX_SERVER_REC *server, Tox_Friend_Number friend_number)
{
    if (server == NULL || server->xfers_by_id == NULL) {
        return;
    }
    GList *list = g_hash_table_get_values(server->xfers_by_id);
    for (GList *it = list; it != NULL; it = it->next) {
        Toxirssi_Xfer *x = (Toxirssi_Xfer *)it->data;
        if (x->friend_number == friend_number) {
            cancel_and_remove(server, x, true);
        }
    }
    g_list_free(list);
}

void toxirssi_ft_on_friend_offline(TOX_SERVER_REC *server, Tox_Friend_Number friend_number)
{
    if (server == NULL || server->closing || server->xfers_by_id == NULL) {
        return;
    }
    server_ref(SERVER(server));
    GList *ids = g_hash_table_get_keys(server->xfers_by_id);
    for (GList *it = ids; it != NULL; it = it->next) {
        if (server->closing || server->xfers_by_id == NULL) {
            break;
        }
        Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(server->xfers_by_id, it->data);
        if (x == NULL || x->friend_number != friend_number) {
            continue;
        }
        /* Tox drops all file numbers for a friend on disconnect. */
        detach_key(server, x);
        x->tox_active = false;

        const bool was_waiting = (x->state == TOXIRSSI_XFER_WAITING_RESUME);
        const bool resumable_state = x->state == TOXIRSSI_XFER_ACTIVE
            || x->state == TOXIRSSI_XFER_PAUSED
            || x->state == TOXIRSSI_XFER_WAITING_RESUME
            || (x->dir == TOXIRSSI_XFER_SEND && x->state == TOXIRSSI_XFER_PENDING
                && x->resumed_offer);
        /* For sends, keep the transfer while the final chunk may still be unacked. */
        const bool size_ok = x->dir == TOXIRSSI_XFER_SEND
            ? (x->file_size > 0 && x->transferred <= x->file_size)
            : (x->transferred < x->file_size);
        bool can_resume = resumable_state
            && x->has_file_id
            && x->fp != NULL
            && x->file_size != UINT64_MAX
            && size_ok;
        if (can_resume && x->dir == TOXIRSSI_XFER_RECV) {
            if (fflush(x->fp) != 0 || ferror(x->fp)) {
                can_resume = false;
            }
        }
        if (can_resume) {
            x->state = TOXIRSSI_XFER_WAITING_RESUME;
            x->paused_by_peer = false;
            if (!was_waiting) {
                char *target = xfer_target_dup(server, friend_number);
                toxirssi_notice(server, target,
                    "File #%u (%s) paused; waiting for peer to reconnect.", x->id, x->filename);
                g_free(target);
            }
        } else {
            const uint32_t id = x->id;
            char *name = g_strdup(x->filename);
            char *target = xfer_target_dup(server, friend_number);
            remove_xfer(server, x);
            toxirssi_notice(server, target,
                "File #%u (%s) cancelled (peer went offline).", id, name);
            g_free(target);
            g_free(name);
        }
    }
    g_list_free(ids);
    server_unref(SERVER(server));
}

void toxirssi_ft_on_friend_online(TOX_SERVER_REC *server, Tox_Friend_Number friend_number)
{
    if (!toxirssi_server_alive(server) || server->xfers_by_id == NULL) {
        return;
    }
    server_ref(SERVER(server));
    GList *ids = g_hash_table_get_keys(server->xfers_by_id);
    for (GList *it = ids; it != NULL; it = it->next) {
        if (!toxirssi_server_alive(server) || server->xfers_by_id == NULL) {
            break;
        }
        Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(server->xfers_by_id, it->data);
        if (x == NULL
            || x->friend_number != friend_number
            || x->dir != TOXIRSSI_XFER_SEND
            || x->state != TOXIRSSI_XFER_WAITING_RESUME) {
            continue;
        }
        Tox_Err_File_Send err = TOX_ERR_FILE_SEND_OK;
        const Tox_File_Number fnum = tox_file_send(
            server->tox, friend_number, TOX_FILE_KIND_DATA, x->file_size,
            x->file_id, (const uint8_t *)x->filename, strlen(x->filename), &err);
        if (err != TOX_ERR_FILE_SEND_OK || fnum == UINT32_MAX) {
            const uint32_t id = x->id;
            char *name = g_strdup(x->filename);
            char *target = xfer_target_dup(server, friend_number);
            remove_xfer(server, x);
            toxirssi_error(server, target, "Could not resume file #%u (%s).", id, name);
            g_free(target);
            g_free(name);
            continue;
        }
        x->file_number = fnum;
        x->tox_active = true;
        x->paused_by_peer = false;
        x->resumed_offer = true;
        x->state = TOXIRSSI_XFER_PENDING;
        attach_key(server, x);
        char *target = xfer_target_dup(server, friend_number);
        toxirssi_notice(server, target,
            "Re-offered file #%u (%s) to resume.", x->id, x->filename);
        g_free(target);
    }
    g_list_free(ids);
    server_unref(SERVER(server));
}

uint32_t toxirssi_ft_send(TOX_SERVER_REC *server, const char *friend_spec, const char *path)
{
    if (!toxirssi_server_alive(server) || path == NULL || path[0] == '\0') {
        return 0;
    }
    bool ambiguous = false;
    Toxirssi_Friend *f = toxirssi_friend_resolve(server, friend_spec, &ambiguous);
    if (f == NULL) {
        toxirssi_error(server, NULL,
            ambiguous ? "Ambiguous friend '%s'." : "Unknown friend '%s'.",
            friend_spec != NULL ? friend_spec : "");
        return 0;
    }

    char *expanded = convert_home(path);
    int fd = -1;
    do {
        fd = open(expanded, O_RDONLY | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        toxirssi_error(server, NULL, "Could not open '%s': %s.", expanded, g_strerror(errno));
        g_free(expanded);
        return 0;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        toxirssi_error(server, NULL, "'%s' is not a regular file.", expanded);
        g_free(expanded);
        return 0;
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) != 0) {
        (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    FILE *fp = fdopen(fd, "rb");
    if (fp == NULL) {
        close(fd);
        toxirssi_error(server, NULL, "Could not open stream for '%s'.", expanded);
        g_free(expanded);
        return 0;
    }

    char *base = g_path_get_basename(expanded);
    char *fname = toxirssi_sanitize_filename((const uint8_t *)base, strlen(base));
    g_free(base);
    if (strlen(fname) > TOX_MAX_FILENAME_LENGTH) {
        fclose(fp);
        toxirssi_error(server, NULL,
            "File name is too long (%zu bytes; max %u).",
            strlen(fname), (unsigned int)TOX_MAX_FILENAME_LENGTH);
        g_free(fname);
        g_free(expanded);
        return 0;
    }

    const uint64_t fsize = (uint64_t)st.st_size;
    Tox_Err_File_Send err = TOX_ERR_FILE_SEND_OK;
    const Tox_File_Number filenum = tox_file_send(
        server->tox, f->friend_number, TOX_FILE_KIND_DATA, fsize, NULL,
        (const uint8_t *)fname, strlen(fname), &err);
    if (err != TOX_ERR_FILE_SEND_OK || filenum == UINT32_MAX) {
        fclose(fp);
        char *target = xfer_target_dup(server, f->friend_number);
        toxirssi_error(server, target,
            "Could not offer '%s' to %s.", fname, f->display_nick);
        g_free(target);
        g_free(fname);
        g_free(expanded);
        return 0;
    }

    Toxirssi_Xfer *x = g_new0(Toxirssi_Xfer, 1);
    x->id = alloc_xfer_id(server);
    x->dir = TOXIRSSI_XFER_SEND;
    x->state = TOXIRSSI_XFER_PENDING;
    x->friend_number = f->friend_number;
    memcpy(x->friend_pk, f->pubkey, TOX_PUBLIC_KEY_SIZE);
    x->file_number = filenum;
    x->tox_active = true;
    x->file_size = fsize;
    x->filename = fname;
    x->local_path = expanded;
    x->fp = fp;
    x->has_file_id = tox_file_get_file_id(
        server->tox, f->friend_number, filenum, x->file_id, NULL);

    g_hash_table_insert(server->xfers_by_id, GUINT_TO_POINTER(x->id), x);
    attach_key(server, x);

    const uint32_t id = x->id;
    char *sz = toxirssi_format_size(fsize);
    char *target = xfer_target_dup(server, f->friend_number);
    toxirssi_notice(server, target,
        "Offered file #%u '%s' (%s) to %s.", id, x->filename, sz, f->display_nick);
    g_free(target);
    g_free(sz);
    return id;
}

static int open_unique_in_dir(const char *dir, const char *filename, char **path_out)
{
    for (unsigned int i = 0; i < 10000; ++i) {
        char *cand = i == 0
            ? g_build_filename(dir, filename, NULL)
            : g_strdup_printf("%s%c%s.%u", dir, G_DIR_SEPARATOR, filename, i);
        const int fd = open(cand, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            *path_out = cand;
            return fd;
        }
        const int saved = errno;
        g_free(cand);
        if (saved != EEXIST) {
            errno = saved;
            return -1;
        }
    }
    errno = EEXIST;
    return -1;
}

bool toxirssi_ft_accept(TOX_SERVER_REC *server, uint32_t id, const char *dest_path)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(
        server->xfers_by_id, GUINT_TO_POINTER(id));
    if (x == NULL || x->dir != TOXIRSSI_XFER_RECV || x->state != TOXIRSSI_XFER_PENDING) {
        toxirssi_error(server, NULL, "No pending incoming file transfer #%u.", id);
        return false;
    }

    int fd = -1;
    char *chosen = NULL;
    if (dest_path == NULL || dest_path[0] == '\0') {
        const char *cfg = settings_get_str("tox_download_dir");
        char *dir = convert_home((cfg != NULL && cfg[0] != '\0') ? cfg : "~/Downloads");
        if (g_mkdir_with_parents(dir, 0700) != 0) {
            toxirssi_error(server, NULL,
                "Could not create download directory '%s': %s.", dir, g_strerror(errno));
            g_free(dir);
            return false;
        }
        fd = open_unique_in_dir(dir, x->filename, &chosen);
        if (fd < 0) {
            toxirssi_error(server, NULL,
                "Could not create file in '%s': %s.", dir, g_strerror(errno));
            g_free(dir);
            return false;
        }
        g_free(dir);
    } else {
        char *expanded = convert_home(dest_path);
        if (g_file_test(expanded, G_FILE_TEST_IS_DIR)) {
            fd = open_unique_in_dir(expanded, x->filename, &chosen);
            if (fd < 0) {
                toxirssi_error(server, NULL,
                    "Could not create file in '%s': %s.", expanded, g_strerror(errno));
                g_free(expanded);
                return false;
            }
            g_free(expanded);
        } else {
            fd = open(expanded, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0) {
                toxirssi_error(server, NULL,
                    "Could not create '%s': %s.", expanded, g_strerror(errno));
                g_free(expanded);
                return false;
            }
            chosen = expanded;
        }
    }

    FILE *fp = fdopen(fd, "wb");
    if (fp == NULL) {
        close(fd);
        g_unlink(chosen);
        toxirssi_error(server, NULL, "Could not open stream for '%s'.", chosen);
        g_free(chosen);
        return false;
    }

    Tox_Err_File_Control err = TOX_ERR_FILE_CONTROL_OK;
    if (!tox_file_control(
            server->tox, x->friend_number, x->file_number, TOX_FILE_CONTROL_RESUME, &err)
        || err != TOX_ERR_FILE_CONTROL_OK) {
        fclose(fp);
        g_unlink(chosen);
        g_free(chosen);
        char *target = xfer_target_dup(server, x->friend_number);
        if (err == TOX_ERR_FILE_CONTROL_SENDQ) {
            toxirssi_error(server, target,
                "Could not accept file #%u (%s): send queue is full; try again.",
                x->id, x->filename);
        } else {
            char *name = g_strdup(x->filename);
            cancel_and_remove(server, x, true);
            toxirssi_error(server, target, "Could not accept file #%u (%s).", id, name);
            g_free(name);
        }
        g_free(target);
        return false;
    }

    x->fp = fp;
    x->local_path = chosen;
    x->paused_by_us = false;
    x->paused_by_peer = false;
    x->state = TOXIRSSI_XFER_ACTIVE;
    char *target = xfer_target_dup(server, x->friend_number);
    toxirssi_notice(server, target, "Receiving file #%u into %s.", x->id, x->local_path);
    g_free(target);
    return true;
}

bool toxirssi_ft_cancel(TOX_SERVER_REC *server, uint32_t id)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(
        server->xfers_by_id, GUINT_TO_POINTER(id));
    if (x == NULL) {
        toxirssi_error(server, NULL, "No file transfer #%u.", id);
        return false;
    }
    char *target = xfer_target_dup(server, x->friend_number);
    char *name = g_strdup(x->filename);
    cancel_and_remove(server, x, true);
    toxirssi_notice(server, target, "Cancelled file #%u (%s).", id, name);
    g_free(name);
    g_free(target);
    return true;
}

bool toxirssi_ft_pause(TOX_SERVER_REC *server, uint32_t id)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(
        server->xfers_by_id, GUINT_TO_POINTER(id));
    if (x == NULL || !x->tox_active
        || (x->state != TOXIRSSI_XFER_ACTIVE && x->state != TOXIRSSI_XFER_PAUSED)) {
        toxirssi_error(server, NULL, "File transfer #%u is not active.", id);
        return false;
    }
    if (x->paused_by_us) {
        toxirssi_error(server, NULL, "File transfer #%u is already paused.", id);
        return false;
    }
    Tox_Err_File_Control err = TOX_ERR_FILE_CONTROL_OK;
    if (!tox_file_control(
            server->tox, x->friend_number, x->file_number, TOX_FILE_CONTROL_PAUSE, &err)
        || err != TOX_ERR_FILE_CONTROL_OK) {
        toxirssi_error(server, NULL, "Could not pause file #%u.", id);
        return false;
    }
    x->paused_by_us = true;
    sync_xfer_pause_state(x);
    char *target = xfer_target_dup(server, x->friend_number);
    toxirssi_notice(server, target, "Paused file #%u (%s).", x->id, x->filename);
    g_free(target);
    return true;
}

bool toxirssi_ft_resume(TOX_SERVER_REC *server, uint32_t id)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(
        server->xfers_by_id, GUINT_TO_POINTER(id));
    if (x == NULL || x->state != TOXIRSSI_XFER_PAUSED || !x->tox_active) {
        toxirssi_error(server, NULL, "File transfer #%u is not paused.", id);
        return false;
    }
    if (!x->paused_by_us) {
        toxirssi_error(server, NULL, "File transfer #%u is paused by the peer.", id);
        return false;
    }
    Tox_Err_File_Control err = TOX_ERR_FILE_CONTROL_OK;
    if (!tox_file_control(
            server->tox, x->friend_number, x->file_number, TOX_FILE_CONTROL_RESUME, &err)
        || err != TOX_ERR_FILE_CONTROL_OK) {
        toxirssi_error(server, NULL, "Could not resume file #%u.", id);
        return false;
    }
    x->paused_by_us = false;
    sync_xfer_pause_state(x);
    char *target = xfer_target_dup(server, x->friend_number);
    if (x->paused_by_peer) {
        toxirssi_notice(server, target,
            "Cleared local pause for file #%u (%s); waiting for peer.", x->id, x->filename);
    } else {
        toxirssi_notice(server, target, "Resumed file #%u (%s).", x->id, x->filename);
    }
    g_free(target);
    return true;
}

static const char *xfer_state_name(Toxirssi_Xfer_State state)
{
    switch (state) {
    case TOXIRSSI_XFER_PENDING:
        return "pending";
    case TOXIRSSI_XFER_ACTIVE:
        return "active";
    case TOXIRSSI_XFER_PAUSED:
        return "paused";
    case TOXIRSSI_XFER_WAITING_RESUME:
        return "waiting-resume";
    }
    return "unknown";
}

static gint compare_xfer_ids(gconstpointer a, gconstpointer b)
{
    const guint ia = GPOINTER_TO_UINT(a);
    const guint ib = GPOINTER_TO_UINT(b);
    return ia < ib ? -1 : (ia > ib ? 1 : 0);
}

void toxirssi_ft_print_list(TOX_SERVER_REC *server)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    GList *ids = g_hash_table_get_keys(server->xfers_by_id);
    if (ids == NULL) {
        toxirssi_notice(server, NULL, "No active file transfers.");
        return;
    }
    ids = g_list_sort(ids, compare_xfer_ids);
    server_ref(SERVER(server));
    for (GList *it = ids; it != NULL; it = it->next) {
        if (!toxirssi_server_alive(server) || server->xfers_by_id == NULL) {
            break;
        }
        const Toxirssi_Xfer *x = (const Toxirssi_Xfer *)g_hash_table_lookup(
            server->xfers_by_id, it->data);
        if (x == NULL) {
            continue;
        }
        const uint32_t id = x->id;
        const char *dir = x->dir == TOXIRSSI_XFER_SEND ? "send" : "recv";
        const char *state = xfer_state_name(x->state);
        const Tox_Friend_Number fnum = x->friend_number;
        char *name = g_strdup(x->filename);
        char *done = toxirssi_format_size(x->transferred);
        char *total = toxirssi_format_size(x->file_size);
        const char *label = toxirssi_friend_label(server, fnum);
        if (toxirssi_server_alive(server)) {
            toxirssi_notice(server, NULL, "  #%u %s %s %s [%s] %s / %s",
                id, dir, label, name, state, done, total);
        }
        g_free(total);
        g_free(done);
        g_free(name);
    }
    server_unref(SERVER(server));
    g_list_free(ids);
}

static Toxirssi_Xfer *find_resumable_recv(
    TOX_SERVER_REC *server, const uint8_t pk[TOX_PUBLIC_KEY_SIZE],
    const uint8_t file_id[TOX_FILE_ID_SIZE], uint64_t file_size)
{
    if (file_size == UINT64_MAX) {
        return NULL;
    }
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->xfers_by_id);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Xfer *x = (Toxirssi_Xfer *)val;
        if (x->dir == TOXIRSSI_XFER_RECV
            && x->state == TOXIRSSI_XFER_WAITING_RESUME
            && x->has_file_id
            && x->fp != NULL
            && x->file_size == file_size
            && x->transferred < file_size
            && memcmp(x->friend_pk, pk, TOX_PUBLIC_KEY_SIZE) == 0
            && memcmp(x->file_id, file_id, TOX_FILE_ID_SIZE) == 0) {
            return x;
        }
    }
    return NULL;
}

static size_t count_pending_recv(const TOX_SERVER_REC *server)
{
    size_t n = 0;
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->xfers_by_id);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        const Toxirssi_Xfer *x = (const Toxirssi_Xfer *)val;
        if (x->dir == TOXIRSSI_XFER_RECV && x->state == TOXIRSSI_XFER_PENDING) {
            ++n;
        }
    }
    return n;
}

void toxirssi_on_file_recv(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number, uint32_t kind,
    uint64_t file_size, const uint8_t *filename, size_t filename_length, void *user_data)
{
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    if (kind != TOX_FILE_KIND_DATA) {
        (void)tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    if (!tox_friend_get_public_key(tox, friend_number, pk, NULL)) {
        (void)tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }

    uint8_t file_id[TOX_FILE_ID_SIZE];
    const bool has_id = tox_file_get_file_id(tox, friend_number, file_number, file_id, NULL);
    if (has_id) {
        Toxirssi_Xfer *res = find_resumable_recv(server, pk, file_id, file_size);
        if (res != NULL) {
            bool ok = true;
            if (res->transferred > 0) {
                Tox_Err_File_Seek serr = TOX_ERR_FILE_SEEK_OK;
                ok = tox_file_seek(tox, friend_number, file_number, res->transferred, &serr)
                    && serr == TOX_ERR_FILE_SEEK_OK;
            }
            /*
             * If we paused this download locally, leave the transfer unaccepted
             * after seeking. We will accept it when the user runs /tox file resume.
             */
            if (ok && !res->paused_by_us) {
                Tox_Err_File_Control cerr = TOX_ERR_FILE_CONTROL_OK;
                ok = tox_file_control(
                        tox, friend_number, file_number, TOX_FILE_CONTROL_RESUME, &cerr)
                    && cerr == TOX_ERR_FILE_CONTROL_OK;
            }
            char *target = xfer_target_dup(server, friend_number);
            if (ok) {
                res->friend_number = friend_number;
                res->file_number = file_number;
                res->tox_active = true;
                res->paused_by_peer = false;
                sync_xfer_pause_state(res);
                attach_key(server, res);
                if (res->paused_by_us) {
                    toxirssi_notice(server, target,
                        "File #%u (%s) re-offered at %" PRIu64 " bytes; still paused (/tox file resume %u).",
                        res->id, res->filename, res->transferred, res->id);
                } else {
                    toxirssi_notice(server, target,
                        "Resuming file #%u (%s) at %" PRIu64 " bytes.",
                        res->id, res->filename, res->transferred);
                }
            } else {
                (void)tox_file_control(
                    tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
                const uint32_t id = res->id;
                char *name = g_strdup(res->filename);
                remove_xfer(server, res);
                toxirssi_error(server, target, "Failed to resume file #%u (%s).", id, name);
                g_free(name);
            }
            g_free(target);
            return;
        }
    }

    if (count_pending_recv(server) >= TOXIRSSI_MAX_PENDING_XFERS) {
        (void)tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }

    Toxirssi_Xfer *x = g_new0(Toxirssi_Xfer, 1);
    x->id = alloc_xfer_id(server);
    x->dir = TOXIRSSI_XFER_RECV;
    x->state = TOXIRSSI_XFER_PENDING;
    x->friend_number = friend_number;
    memcpy(x->friend_pk, pk, TOX_PUBLIC_KEY_SIZE);
    x->file_number = file_number;
    x->has_file_id = has_id;
    if (has_id) {
        memcpy(x->file_id, file_id, TOX_FILE_ID_SIZE);
    }
    x->tox_active = true;
    x->file_size = file_size;
    x->filename = toxirssi_sanitize_filename(filename, filename_length);

    g_hash_table_insert(server->xfers_by_id, GUINT_TO_POINTER(x->id), x);
    attach_key(server, x);

    const uint32_t id = x->id;
    char *name = g_strdup(x->filename);
    char *sz = toxirssi_format_size(file_size);
    server_ref(SERVER(server));
    const char *from = toxirssi_friend_label(server, friend_number);
    if (toxirssi_server_alive(server)) {
        char *target = xfer_target_dup(server, friend_number);
        toxirssi_notice(server, target,
            "Incoming file #%u '%s' (%s) from %s (/tox file accept %u [<path>] or /tox file cancel %u)",
            id, name, sz, from, id, id);
        g_free(target);
    }
    server_unref(SERVER(server));
    g_free(sz);
    g_free(name);
}

void toxirssi_on_file_recv_chunk(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, const uint8_t *data, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    const uint64_t key = make_xfer_key(friend_number, file_number);
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(server->xfers_by_key, &key);
    if (x == NULL || x->dir != TOXIRSSI_XFER_RECV) {
        return;
    }

    if (length == 0) {
        x->tox_active = false;
        const bool size_ok = (x->file_size == UINT64_MAX || x->transferred == x->file_size);
        bool io_ok = (x->fp != NULL);
        if (x->fp != NULL) {
            if (fflush(x->fp) != 0 || ferror(x->fp)) {
                io_ok = false;
            }
            if (fclose(x->fp) != 0) {
                io_ok = false;
            }
            x->fp = NULL;
        }
        const uint32_t id = x->id;
        const uint64_t transferred = x->transferred;
        const uint64_t file_size = x->file_size;
        char *name = g_strdup(x->filename);
        char *local_path = g_strdup(x->local_path);
        char *target = xfer_target_dup(server, friend_number);
        remove_xfer(server, x);
        if (!size_ok) {
            toxirssi_error(server, target,
                "File #%u (%s) ended early (%" PRIu64 " of %" PRIu64 " bytes).",
                id, name, transferred, file_size);
        } else if (!io_ok) {
            toxirssi_error(server, target,
                "File #%u (%s) failed while flushing to disk.", id, name);
        } else {
            toxirssi_notice(server, target,
                "File #%u (%s) saved to %s.", id, name, local_path);
        }
        g_free(target);
        g_free(local_path);
        g_free(name);
        return;
    }

    const bool bounds_ok = data != NULL
        && x->fp != NULL
        && position == x->transferred
        && position <= UINT64_MAX - (uint64_t)length
        && (x->file_size == UINT64_MAX || position + (uint64_t)length <= x->file_size);
    if (!bounds_ok || !seek_file(x->fp, position) || fwrite(data, 1, length, x->fp) != length) {
        fail_and_remove_xfer(server, x, true, "failed while writing chunk; cancelling.");
        return;
    }

    x->transferred += (uint64_t)length;
    maybe_report_progress(server, x);
}

static void on_file_chunk_request(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, size_t length, void *user_data)
{
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    const uint64_t key = make_xfer_key(friend_number, file_number);
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(server->xfers_by_key, &key);
    if (x == NULL || x->dir != TOXIRSSI_XFER_SEND) {
        return;
    }
    if (length == 0) {
        x->tox_active = false;
        const uint32_t id = x->id;
        char *name = g_strdup(x->filename);
        char *target = xfer_target_dup(server, friend_number);
        remove_xfer(server, x);
        toxirssi_notice(server, target, "File #%u (%s) sent.", id, name);
        g_free(target);
        g_free(name);
        return;
    }

    if (x->fp == NULL || !seek_file(x->fp, position)) {
        fail_and_remove_xfer(server, x, true, "seek failed; cancelling.");
        return;
    }
    uint8_t *buf = (uint8_t *)g_malloc(length);
    const size_t nread = fread(buf, 1, length, x->fp);
    if (nread != length) {
        g_free(buf);
        fail_and_remove_xfer(server, x, true, "read failed; cancelling.");
        return;
    }

    Tox_Err_File_Send_Chunk err = TOX_ERR_FILE_SEND_CHUNK_OK;
    const bool ok = tox_file_send_chunk(
        tox, friend_number, file_number, position, buf, length, &err);
    g_free(buf);
    if (!ok || err != TOX_ERR_FILE_SEND_CHUNK_OK) {
        /* If the friend just disconnected in this tick, let on_friend_offline pause it. */
        if (err == TOX_ERR_FILE_SEND_CHUNK_FRIEND_NOT_CONNECTED) {
            return;
        }
        fail_and_remove_xfer(server, x, true, "send failed; cancelling.");
        return;
    }

    const uint64_t end = position + (uint64_t)length;
    if (end > x->transferred) {
        x->transferred = end;
    }
    maybe_report_progress(server, x);
}

void toxirssi_on_file_recv_control(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    Tox_File_Control control, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    const uint64_t key = make_xfer_key(friend_number, file_number);
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(server->xfers_by_key, &key);
    if (x == NULL) {
        return;
    }
    if (control == TOX_FILE_CONTROL_CANCEL) {
        x->tox_active = false;
        const uint32_t id = x->id;
        char *name = g_strdup(x->filename);
        char *target = xfer_target_dup(server, friend_number);
        remove_xfer(server, x);
        toxirssi_notice(server, target, "File #%u (%s) cancelled by peer.", id, name);
        g_free(target);
        g_free(name);
    } else if (control == TOX_FILE_CONTROL_RESUME) {
        if (x->state == TOXIRSSI_XFER_PENDING && (x->dir == TOXIRSSI_XFER_SEND || x->fp != NULL)) {
            x->paused_by_peer = false;
            if (x->dir == TOXIRSSI_XFER_SEND && x->paused_by_us && x->tox_active) {
                Tox_Err_File_Control perr = TOX_ERR_FILE_CONTROL_OK;
                if (!tox_file_control(
                        server->tox, friend_number, file_number, TOX_FILE_CONTROL_PAUSE, &perr)
                    || perr != TOX_ERR_FILE_CONTROL_OK) {
                    x->paused_by_us = false;
                }
            }
            sync_xfer_pause_state(x);
        } else if (x->state == TOXIRSSI_XFER_ACTIVE || x->state == TOXIRSSI_XFER_PAUSED) {
            x->paused_by_peer = false;
            sync_xfer_pause_state(x);
        }
    } else if (control == TOX_FILE_CONTROL_PAUSE) {
        if (x->state == TOXIRSSI_XFER_ACTIVE || x->state == TOXIRSSI_XFER_PAUSED) {
            x->paused_by_peer = true;
            sync_xfer_pause_state(x);
        }
    }
}

void toxirssi_ft_register_callbacks(Tox *tox)
{
    tox_callback_file_recv(tox, toxirssi_on_file_recv);
    tox_callback_file_recv_chunk(tox, toxirssi_on_file_recv_chunk);
    tox_callback_file_chunk_request(tox, on_file_chunk_request);
    tox_callback_file_recv_control(tox, toxirssi_on_file_recv_control);
}
