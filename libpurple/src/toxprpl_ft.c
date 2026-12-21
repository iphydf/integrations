/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif

#include "toxprpl.h"

#include "toxprpl_hex.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#ifndef _WIN32
#include <sys/types.h>
_Static_assert(sizeof(off_t) >= 8, "off_t must be at least 64 bits for >2 GB file transfers");
#endif

static uint64_t xfer_key(Tox_Friend_Number friend_number, Tox_File_Number file_number)
{
    return ((uint64_t)friend_number << 32) | (uint64_t)file_number;
}

static size_t clamp_size_t(uint64_t value)
{
    return value > (uint64_t)SIZE_MAX ? SIZE_MAX : (size_t)value;
}

bool toxprpl_xfer_seek(FILE *fp, uint64_t position)
{
    if (fp == NULL) {
        return false;
    }
#ifdef _WIN32
    if (position > (uint64_t)INT64_MAX) {
        return false;
    }
    return _fseeki64(fp, (__int64)position, SEEK_SET) == 0;
#else
    const off_t off = (off_t)position;
    if (off < 0 || (uint64_t)off != position) {
        return false;
    }
    return fseeko(fp, off, SEEK_SET) == 0;
#endif
}

static bool xfer_file_size(FILE *fp, uint64_t *size_out)
{
    if (fp == NULL || size_out == NULL) {
        return false;
    }
#ifdef _WIN32
    if (_fseeki64(fp, 0, SEEK_END) != 0) {
        return false;
    }
    const __int64 end = _ftelli64(fp);
    if (end < 0 || _fseeki64(fp, 0, SEEK_SET) != 0) {
        return false;
    }
    *size_out = (uint64_t)end;
    return true;
#else
    if (fseeko(fp, 0, SEEK_END) != 0) {
        return false;
    }
    const off_t end = ftello(fp);
    if (end < 0 || fseeko(fp, 0, SEEK_SET) != 0) {
        return false;
    }
    *size_out = (uint64_t)end;
    return true;
#endif
}

static void detach_from_xfers_map(PurpleXfer *xfer, Toxprpl_Xfer_Data *xd)
{
    if (xd != NULL && xd->in_xfers_map && xd->ctx != NULL && xd->ctx->xfers != NULL) {
        if (g_hash_table_lookup(xd->ctx->xfers, &xd->key) == xfer) {
            g_hash_table_remove(xd->ctx->xfers, &xd->key);
        }
        xd->in_xfers_map = false;
    }
}

/* We keep a reference to every transfer in all_xfers, so these pointers stay
 * valid when libpurple drops a transfer without telling us. */
static void track_xfer(Toxprpl_Context *ctx, PurpleXfer *xfer)
{
    purple_xfer_ref(xfer);
    g_hash_table_add(ctx->all_xfers, xfer);
}

/* Stop tracking the transfer. This may free the transfer, so callers that use
 * the transfer afterwards hold a reference. */
static void xfer_cleanup(PurpleXfer *xfer)
{
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd == NULL) {
        return;
    }
    const bool tracked = xd->ctx != NULL && xd->ctx->all_xfers != NULL
        && g_hash_table_remove(xd->ctx->all_xfers, xfer);
    detach_from_xfers_map(xfer, xd);
    g_free(xd);
    xfer->data = NULL;
    if (tracked) {
        purple_xfer_unref(xfer);
    }
}

/* Return the tracked transfers. libpurple drops a file it won't send without
 * telling us, and then only our reference is left. Forget those first. */
static GList *tracked_xfers(Toxprpl_Context *ctx)
{
    GList *list = g_hash_table_get_keys(ctx->all_xfers);
    for (GList *it = list; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        if (xfer->ref == 1) {
            xfer_cleanup(xfer);
        }
    }
    g_list_free(list);
    return g_hash_table_get_keys(ctx->all_xfers);
}

static void xfer_cancel_local(PurpleXfer *xfer)
{
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd != NULL && xd->tox_active && xd->ctx != NULL && xd->ctx->tox != NULL && !xd->ctx->closing) {
        xd->tox_active = false;
        tox_file_control(xd->ctx->tox, xd->friend_number, xd->file_number, TOX_FILE_CONTROL_CANCEL, NULL);
    }
    xfer_cleanup(xfer);
}

static void xfer_end(PurpleXfer *xfer)
{
    xfer_cleanup(xfer);
}

static void xfer_init_send(PurpleXfer *xfer)
{
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd == NULL || xd->ctx == NULL || xd->ctx->tox == NULL || xd->ctx->closing) {
        purple_xfer_cancel_local(xfer);
        return;
    }
    /* Hold a ref because purple_xfer_start cancels and unrefs on file open failure. */
    purple_xfer_ref(xfer);
    purple_xfer_start(xfer, -1, NULL, 0);
    xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd != NULL && xfer->dest_fp == NULL && !purple_xfer_is_canceled(xfer)) {
        /* libpurple opens no file for hosts that read and write files themselves. */
        purple_xfer_cancel_local(xfer);
    }
    if (xfer->data == NULL || xfer->dest_fp == NULL || purple_xfer_is_canceled(xfer)) {
        purple_xfer_unref(xfer);
        return;
    }

    uint64_t fsize = (uint64_t)purple_xfer_get_size(xfer);
    (void)xfer_file_size(xfer->dest_fp, &fsize);
    if (purple_xfer_get_filename(xfer) == NULL) {
        /* libpurple leaves the name unset when the local one isn't UTF-8. */
        char *name = g_filename_display_basename(purple_xfer_get_local_filename(xfer));
        purple_xfer_set_filename(xfer, name);
        g_free(name);
    }
    const char *filename = purple_xfer_get_filename(xfer);
    Tox_Err_File_Send err = TOX_ERR_FILE_SEND_OK;
    const Tox_File_Number fnum = tox_file_send(
        xd->ctx->tox, xd->friend_number, TOX_FILE_KIND_DATA, fsize, NULL,
        (const uint8_t *)filename, strlen(filename), &err);
    if (err != TOX_ERR_FILE_SEND_OK) {
        purple_xfer_cancel_local(xfer);
        purple_xfer_unref(xfer);
        return;
    }
    xd->file_number = fnum;
    xd->key = xfer_key(xd->friend_number, fnum);
    xd->file_size = fsize;
    xd->tox_active = true;
    xd->in_xfers_map = true;

    Tox_Err_File_Get get_err = TOX_ERR_FILE_GET_OK;
    xd->has_file_id = tox_file_get_file_id(
        xd->ctx->tox, xd->friend_number, fnum, xd->file_id, &get_err)
        && get_err == TOX_ERR_FILE_GET_OK;

    uint64_t *k = g_new(uint64_t, 1);
    *k = xd->key;
    g_hash_table_insert(xd->ctx->xfers, k, xfer);
    purple_xfer_unref(xfer);
}

static void xfer_init_recv(PurpleXfer *xfer)
{
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd == NULL || xd->ctx == NULL || xd->ctx->tox == NULL || xd->ctx->closing) {
        purple_xfer_cancel_local(xfer);
        return;
    }
    purple_xfer_ref(xfer);
    purple_xfer_start(xfer, -1, NULL, 0);
    xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd != NULL && xfer->dest_fp == NULL && !purple_xfer_is_canceled(xfer)) {
        /* libpurple opens no file for hosts that read and write files themselves. */
        purple_xfer_cancel_local(xfer);
    }
    if (xfer->data == NULL || xfer->dest_fp == NULL || purple_xfer_is_canceled(xfer)) {
        purple_xfer_unref(xfer);
        return;
    }
    xd = (Toxprpl_Xfer_Data *)xfer->data;

    Tox_Err_File_Control err = TOX_ERR_FILE_CONTROL_OK;
    if (!tox_file_control(xd->ctx->tox, xd->friend_number, xd->file_number, TOX_FILE_CONTROL_RESUME, &err)
        || err != TOX_ERR_FILE_CONTROL_OK) {
        purple_xfer_cancel_local(xfer);
    }
    purple_xfer_unref(xfer);
}

static PurpleXfer *find_waiting_recv_xfer(
    Toxprpl_Context *ctx,
    Tox_Friend_Number friend_number,
    const uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE],
    const uint8_t file_id[TOX_FILE_ID_SIZE],
    uint64_t file_size)
{
    if (ctx == NULL || ctx->all_xfers == NULL) {
        return NULL;
    }
    PurpleXfer *found = NULL;
    GList *list = tracked_xfers(ctx);
    for (GList *it = list; it != NULL && found == NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
        if (xd == NULL || !xd->waiting_resume || !xd->has_file_id || !xd->has_friend_pk) {
            continue;
        }
        if (purple_xfer_get_type(xfer) != PURPLE_XFER_RECEIVE || xfer->dest_fp == NULL) {
            continue;
        }
        if (xd->friend_number == friend_number
            && xd->file_size == file_size
            && memcmp(xd->friend_pk, friend_pk, TOX_PUBLIC_KEY_SIZE) == 0
            && memcmp(xd->file_id, file_id, TOX_FILE_ID_SIZE) == 0) {
            found = xfer;
        }
    }
    g_list_free(list);
    return found;
}

static void resume_waiting_recv(
    Tox *tox,
    Toxprpl_Context *ctx,
    PurpleXfer *xfer,
    Tox_Friend_Number friend_number,
    Tox_File_Number file_number,
    uint64_t file_size)
{
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (xd == NULL || xfer->dest_fp == NULL) {
        tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }
    uint64_t seek_pos = xd->received_offset;
    /* Tox rejects tox_file_seek at or past file_size; step back one byte if EOF was lost. */
    if (file_size > 0 && seek_pos >= file_size) {
        seek_pos = file_size - 1;
    }
    if (seek_pos > 0) {
        Tox_Err_File_Seek serr = TOX_ERR_FILE_SEEK_OK;
        if (!tox_file_seek(tox, friend_number, file_number, seek_pos, &serr)
            || serr != TOX_ERR_FILE_SEEK_OK) {
            tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
            purple_xfer_ref(xfer);
            purple_xfer_cancel_remote(xfer);
            if (xfer->data != NULL) {
                xfer_cleanup(xfer);
            }
            purple_xfer_unref(xfer);
            return;
        }
        xd->received_offset = seek_pos;
    }

    Tox_Err_File_Control cerr = TOX_ERR_FILE_CONTROL_OK;
    if (!tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_RESUME, &cerr)
        || cerr != TOX_ERR_FILE_CONTROL_OK) {
        tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        purple_xfer_ref(xfer);
        purple_xfer_cancel_remote(xfer);
        if (xfer->data != NULL) {
            xfer_cleanup(xfer);
        }
        purple_xfer_unref(xfer);
        return;
    }

    xd->file_number = file_number;
    xd->key = xfer_key(friend_number, file_number);
    xd->tox_active = true;
    xd->waiting_resume = false;
    xd->in_xfers_map = true;

    uint64_t *k = g_new(uint64_t, 1);
    *k = xd->key;
    g_hash_table_insert(ctx->xfers, k, xfer);

    char *msg = g_strdup_printf("Resuming transfer of %s.", purple_xfer_get_filename(xfer));
    purple_xfer_conversation_write(xfer, msg, FALSE);
    g_free(msg);
}

static void on_file_recv(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint32_t kind, uint64_t file_size, const uint8_t *filename, size_t filename_length,
    void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->account == NULL || ctx->closing) {
        return;
    }
    if (kind != TOX_FILE_KIND_DATA) {
        tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }

    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    if (!tox_friend_get_public_key(tox, friend_number, pk, NULL)) {
        tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }

    uint8_t file_id[TOX_FILE_ID_SIZE];
    Tox_Err_File_Get get_err = TOX_ERR_FILE_GET_OK;
    const bool has_id = tox_file_get_file_id(tox, friend_number, file_number, file_id, &get_err)
        && get_err == TOX_ERR_FILE_GET_OK;

    if (has_id) {
        PurpleXfer *waiting = find_waiting_recv_xfer(ctx, friend_number, pk, file_id, file_size);
        if (waiting != NULL) {
            resume_waiting_recv(tox, ctx, waiting, friend_number, file_number, file_size);
            return;
        }
    }

    char who[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    toxprpl_bytes_to_hex(pk, sizeof(pk), who);

    PurpleXfer *xfer = purple_xfer_new(ctx->account, PURPLE_XFER_RECEIVE, who);
    if (xfer == NULL) {
        tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_CANCEL, NULL);
        return;
    }

    char *fname = toxprpl_sanitize_filename(filename, filename_length);
    purple_xfer_set_filename(xfer, fname);
    g_free(fname);
    purple_xfer_set_size(xfer, clamp_size_t(file_size));

    Toxprpl_Xfer_Data *xd = g_new0(Toxprpl_Xfer_Data, 1);
    xd->ctx = ctx;
    xd->friend_number = friend_number;
    xd->file_number = file_number;
    xd->key = xfer_key(friend_number, file_number);
    xd->file_size = file_size;
    memcpy(xd->friend_pk, pk, TOX_PUBLIC_KEY_SIZE);
    xd->has_friend_pk = true;
    xd->has_file_id = has_id;
    if (has_id) {
        memcpy(xd->file_id, file_id, TOX_FILE_ID_SIZE);
    }
    xd->tox_active = true;
    xd->in_xfers_map = true;
    xfer->data = xd;

    purple_xfer_set_init_fnc(xfer, xfer_init_recv);
    purple_xfer_set_cancel_recv_fnc(xfer, xfer_cancel_local);
    purple_xfer_set_request_denied_fnc(xfer, xfer_cancel_local);
    purple_xfer_set_end_fnc(xfer, xfer_end);

    track_xfer(ctx, xfer);
    uint64_t *k = g_new(uint64_t, 1);
    *k = xd->key;
    g_hash_table_insert(ctx->xfers, k, xfer);

    purple_xfer_request(xfer);
}

void toxprpl_on_file_recv_chunk(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, const uint8_t *data, size_t length, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->xfers == NULL) {
        return;
    }
    const uint64_t key = xfer_key(friend_number, file_number);
    PurpleXfer *xfer = (PurpleXfer *)g_hash_table_lookup(ctx->xfers, &key);
    if (xfer == NULL || xfer->data == NULL) {
        return;
    }
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (length == 0) {
        xd->tox_active = false;
        /* Senders can end files early with short chunks. */
        if (xd->file_size != UINT64_MAX && xd->received_offset != xd->file_size) {
            purple_xfer_cancel_remote(xfer);
            return;
        }
        /* libpurple closes the file without checking for errors. */
        if (xfer->dest_fp == NULL || fflush(xfer->dest_fp) != 0 || ferror(xfer->dest_fp)) {
            purple_xfer_cancel_local(xfer);
            return;
        }
        purple_xfer_set_completed(xfer, TRUE);
        purple_xfer_end(xfer);
        return;
    }
    if (xfer->dest_fp == NULL || !toxprpl_xfer_seek(xfer->dest_fp, position)
        || fwrite(data, 1, length, xfer->dest_fp) != length) {
        purple_xfer_cancel_local(xfer);
        return;
    }
    const uint64_t end_pos = position + (uint64_t)length;
    if (position <= xd->received_offset && end_pos > xd->received_offset) {
        xd->received_offset = end_pos;
    }
    purple_xfer_set_bytes_sent(xfer, clamp_size_t(xd->received_offset));
    purple_xfer_update_progress(xfer);
}

static void on_file_chunk_request(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, size_t length, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->xfers == NULL) {
        return;
    }
    const uint64_t key = xfer_key(friend_number, file_number);
    PurpleXfer *xfer = (PurpleXfer *)g_hash_table_lookup(ctx->xfers, &key);
    if (xfer == NULL || xfer->data == NULL) {
        return;
    }
    Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
    if (length == 0) {
        xd->tox_active = false;
        purple_xfer_set_completed(xfer, TRUE);
        purple_xfer_end(xfer);
        return;
    }
    if (xfer->dest_fp == NULL || !toxprpl_xfer_seek(xfer->dest_fp, position)) {
        purple_xfer_cancel_local(xfer);
        return;
    }
    uint8_t *buf = (uint8_t *)g_malloc(length);
    const size_t got = fread(buf, 1, length, xfer->dest_fp);
    if (got != length) {
        g_free(buf);
        purple_xfer_cancel_local(xfer);
        return;
    }
    Tox_Err_File_Send_Chunk err = TOX_ERR_FILE_SEND_CHUNK_OK;
    const bool ok = tox_file_send_chunk(tox, friend_number, file_number, position, buf, length, &err);
    g_free(buf);
    if (!ok || err != TOX_ERR_FILE_SEND_CHUNK_OK) {
        purple_xfer_cancel_local(xfer);
        return;
    }
    purple_xfer_set_bytes_sent(xfer, clamp_size_t(position + (uint64_t)length));
    purple_xfer_update_progress(xfer);
}

static void on_file_recv_control(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    Tox_File_Control control, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->xfers == NULL) {
        return;
    }
    const uint64_t key = xfer_key(friend_number, file_number);
    PurpleXfer *xfer = (PurpleXfer *)g_hash_table_lookup(ctx->xfers, &key);
    if (xfer == NULL) {
        return;
    }
    if (control == TOX_FILE_CONTROL_CANCEL) {
        Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
        if (xd != NULL) {
            xd->tox_active = false;
        }
        /* Hold a ref across cancel_remote in case it unrefs the transfer to zero. */
        purple_xfer_ref(xfer);
        purple_xfer_cancel_remote(xfer);
        if (xfer->data != NULL) {
            xfer_cleanup(xfer);
        }
        purple_xfer_unref(xfer);
    }
}

void toxprpl_register_file_callbacks(Tox *tox)
{
    tox_callback_file_recv(tox, on_file_recv);
    tox_callback_file_recv_chunk(tox, toxprpl_on_file_recv_chunk);
    tox_callback_file_chunk_request(tox, on_file_chunk_request);
    tox_callback_file_recv_control(tox, on_file_recv_control);
}

gboolean toxprpl_can_receive_file(PurpleConnection *gc, const char *who)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        return FALSE;
    }
    const Tox_Friend_Number num = toxprpl_find_friend(ctx, who);
    if (num == UINT32_MAX) {
        return FALSE;
    }
    return tox_friend_get_connection_status(ctx->tox, num, NULL) != TOX_CONNECTION_NONE;
}

PurpleXfer *toxprpl_new_xfer_for_ctx(Toxprpl_Context *ctx, const char *who)
{
    if (ctx == NULL || ctx->tox == NULL || ctx->closing) {
        return NULL;
    }
    const Tox_Friend_Number num = toxprpl_find_friend(ctx, who);
    if (num == UINT32_MAX) {
        return NULL;
    }
    PurpleXfer *xfer = purple_xfer_new(ctx->account, PURPLE_XFER_SEND, who);
    if (xfer == NULL) {
        return NULL;
    }
    Toxprpl_Xfer_Data *xd = g_new0(Toxprpl_Xfer_Data, 1);
    xd->ctx = ctx;
    xd->friend_number = num;
    xd->has_friend_pk = tox_friend_get_public_key(ctx->tox, num, xd->friend_pk, NULL);
    xfer->data = xd;

    purple_xfer_set_init_fnc(xfer, xfer_init_send);
    purple_xfer_set_cancel_send_fnc(xfer, xfer_cancel_local);
    purple_xfer_set_request_denied_fnc(xfer, xfer_cancel_local);
    purple_xfer_set_end_fnc(xfer, xfer_end);

    track_xfer(ctx, xfer);
    return xfer;
}

PurpleXfer *toxprpl_new_xfer(PurpleConnection *gc, const char *who)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    return toxprpl_new_xfer_for_ctx(ctx, who);
}

void toxprpl_send_file(PurpleConnection *gc, const char *who, const char *filename)
{
    PurpleXfer *xfer = toxprpl_new_xfer(gc, who);
    if (xfer == NULL) {
        return;
    }
    if (filename != NULL) {
        purple_xfer_request_accepted(xfer, filename);
    } else {
        purple_xfer_request(xfer);
    }
}

void toxprpl_on_friend_offline(Toxprpl_Context *ctx, Tox_Friend_Number friend_number)
{
    if (ctx == NULL || ctx->all_xfers == NULL) {
        return;
    }
    GList *list = tracked_xfers(ctx);
    GList *matching = NULL;
    for (GList *it = list; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
        if (xd != NULL && xd->friend_number == friend_number) {
            purple_xfer_ref(xfer);
            matching = g_list_prepend(matching, xfer);
        }
    }
    g_list_free(list);

    for (GList *it = matching; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        if (g_hash_table_contains(ctx->all_xfers, xfer)) {
            Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
            if (xd != NULL) {
                /* Tox drops all file numbers for a friend on disconnect. */
                detach_from_xfers_map(xfer, xd);
                xd->tox_active = false;
            }
            const bool can_resume = xd != NULL
                && xd->has_file_id
                && xfer->dest_fp != NULL
                && purple_xfer_get_status(xfer) == PURPLE_XFER_STATUS_STARTED
                && !purple_xfer_is_completed(xfer)
                && !purple_xfer_is_canceled(xfer);
            if (can_resume) {
                if (purple_xfer_get_type(xfer) == PURPLE_XFER_RECEIVE) {
                    (void)fflush(xfer->dest_fp);
                }
                if (!xd->waiting_resume) {
                    xd->waiting_resume = true;
                    char *msg = g_strdup_printf(
                        "Friend went offline; waiting to resume %s.",
                        purple_xfer_get_filename(xfer));
                    purple_xfer_conversation_write(xfer, msg, FALSE);
                    g_free(msg);
                }
            } else {
                purple_xfer_cancel_remote(xfer);
                if (g_hash_table_contains(ctx->all_xfers, xfer)) {
                    xfer_cleanup(xfer);
                }
            }
        }
        purple_xfer_unref(xfer);
    }
    g_list_free(matching);
}

void toxprpl_on_friend_online(Toxprpl_Context *ctx, Tox_Friend_Number friend_number)
{
    if (ctx == NULL || ctx->tox == NULL || ctx->all_xfers == NULL || ctx->closing) {
        return;
    }
    GList *list = tracked_xfers(ctx);
    GList *matching = NULL;
    for (GList *it = list; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
        if (xd != NULL && xd->friend_number == friend_number && xd->waiting_resume
            && purple_xfer_get_type(xfer) == PURPLE_XFER_SEND) {
            purple_xfer_ref(xfer);
            matching = g_list_prepend(matching, xfer);
        }
    }
    g_list_free(list);

    uint8_t cur_pk[TOX_PUBLIC_KEY_SIZE];
    const bool has_cur_pk = tox_friend_get_public_key(ctx->tox, friend_number, cur_pk, NULL);

    for (GList *it = matching; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        if (g_hash_table_contains(ctx->all_xfers, xfer)) {
            Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
            const char *filename = purple_xfer_get_filename(xfer);
            const bool pk_matches = has_cur_pk && xd != NULL && xd->has_friend_pk
                && memcmp(xd->friend_pk, cur_pk, TOX_PUBLIC_KEY_SIZE) == 0;
            if (xd != NULL && xd->waiting_resume && xd->has_file_id && pk_matches
                && xfer->dest_fp != NULL && filename != NULL) {
                Tox_Err_File_Send err = TOX_ERR_FILE_SEND_OK;
                const Tox_File_Number fnum = tox_file_send(
                    ctx->tox, friend_number, TOX_FILE_KIND_DATA, xd->file_size, xd->file_id,
                    (const uint8_t *)filename, strlen(filename), &err);
                if (err == TOX_ERR_FILE_SEND_OK) {
                    xd->file_number = fnum;
                    xd->key = xfer_key(friend_number, fnum);
                    xd->tox_active = true;
                    xd->waiting_resume = false;
                    xd->in_xfers_map = true;
                    uint64_t *k = g_new(uint64_t, 1);
                    *k = xd->key;
                    g_hash_table_insert(ctx->xfers, k, xfer);
                    char *msg = g_strdup_printf("Resuming transfer of %s.", filename);
                    purple_xfer_conversation_write(xfer, msg, FALSE);
                    g_free(msg);
                } else {
                    xd->waiting_resume = false;
                    purple_xfer_cancel_remote(xfer);
                    if (g_hash_table_contains(ctx->all_xfers, xfer)) {
                        xfer_cleanup(xfer);
                    }
                }
            } else if (xd != NULL) {
                xd->waiting_resume = false;
                purple_xfer_cancel_remote(xfer);
                if (g_hash_table_contains(ctx->all_xfers, xfer)) {
                    xfer_cleanup(xfer);
                }
            }
        }
        purple_xfer_unref(xfer);
    }
    g_list_free(matching);
}

void toxprpl_cancel_friend_xfers(Toxprpl_Context *ctx, Tox_Friend_Number friend_number)
{
    if (ctx == NULL || ctx->all_xfers == NULL) {
        return;
    }
    GList *list = tracked_xfers(ctx);
    GList *matching = NULL;
    for (GList *it = list; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
        if (xd != NULL && xd->friend_number == friend_number) {
            purple_xfer_ref(xfer);
            matching = g_list_prepend(matching, xfer);
        }
    }
    g_list_free(list);

    for (GList *it = matching; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        if (g_hash_table_contains(ctx->all_xfers, xfer)) {
            Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
            if (xd != NULL) {
                xd->waiting_resume = false;
            }
            purple_xfer_cancel_local(xfer);
            if (g_hash_table_contains(ctx->all_xfers, xfer)) {
                xfer_cleanup(xfer);
            }
        }
        purple_xfer_unref(xfer);
    }
    g_list_free(matching);
}

void toxprpl_cancel_all_xfers(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->all_xfers == NULL) {
        return;
    }
    GList *list = tracked_xfers(ctx);
    for (GList *it = list; it != NULL; it = it->next) {
        purple_xfer_ref((PurpleXfer *)it->data);
    }
    for (GList *it = list; it != NULL; it = it->next) {
        PurpleXfer *xfer = (PurpleXfer *)it->data;
        if (g_hash_table_contains(ctx->all_xfers, xfer)) {
            Toxprpl_Xfer_Data *xd = (Toxprpl_Xfer_Data *)xfer->data;
            if (xd != NULL) {
                xd->tox_active = false;
                xd->waiting_resume = false;
            }
            purple_xfer_cancel_local(xfer);
            if (g_hash_table_contains(ctx->all_xfers, xfer)) {
                xfer_cleanup(xfer);
            }
        }
        purple_xfer_unref(xfer);
    }
    g_list_free(list);
}
