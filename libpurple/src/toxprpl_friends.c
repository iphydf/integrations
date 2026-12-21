/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxprpl.h"

#include "toxprpl_hex.h"

#include <errno.h>
#include <string.h>

typedef struct Toxprpl_Auth_Req {
    Toxprpl_Context *ctx;
    uint8_t pubkey[TOX_PUBLIC_KEY_SIZE];
    char pubkey_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
} Toxprpl_Auth_Req;

typedef struct Toxprpl_Buddy_Removal {
    Toxprpl_Context *ctx;
    PurpleBuddy *buddy;
    char *name;
    guint timer;
} Toxprpl_Buddy_Removal;

static void buddy_removal_free(Toxprpl_Buddy_Removal *rem)
{
    if (rem == NULL) {
        return;
    }
    g_free(rem->name);
    g_free(rem);
}

static gboolean remove_buddy_idle_cb(gpointer data)
{
    Toxprpl_Buddy_Removal *rem = (Toxprpl_Buddy_Removal *)data;
    Toxprpl_Context *ctx = rem->ctx;
    rem->timer = 0;
    if (ctx != NULL && ctx->buddy_removals != NULL) {
        g_hash_table_remove(ctx->buddy_removals, rem);
    }
    if (ctx != NULL && !ctx->closing && ctx->account != NULL && rem->name != NULL) {
        GSList *matches = purple_find_buddies(ctx->account, rem->name);
        for (GSList *it = matches; it != NULL; it = it->next) {
            if ((PurpleBuddy *)it->data == rem->buddy) {
                purple_blist_remove_buddy(rem->buddy);
                break;
            }
        }
        g_slist_free(matches);
    }
    buddy_removal_free(rem);
    return FALSE;
}

static void schedule_buddy_removal(Toxprpl_Context *ctx, PurpleBuddy *buddy)
{
    if (ctx == NULL || buddy == NULL || ctx->closing || ctx->buddy_removals == NULL) {
        return;
    }
    const char *name = purple_buddy_get_name(buddy);
    if (name == NULL) {
        return;
    }
    Toxprpl_Buddy_Removal *rem = g_new0(Toxprpl_Buddy_Removal, 1);
    rem->ctx = ctx;
    rem->buddy = buddy;
    rem->name = g_strdup(name);
    g_hash_table_add(ctx->buddy_removals, rem);
    const guint timer = purple_timeout_add(0, remove_buddy_idle_cb, rem);
    if (g_hash_table_contains(ctx->buddy_removals, rem)) {
        rem->timer = timer;
    }
}

void toxprpl_cancel_buddy_removals(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->buddy_removals == NULL) {
        return;
    }
    GList *list = g_hash_table_get_keys(ctx->buddy_removals);
    for (GList *it = list; it != NULL; it = it->next) {
        Toxprpl_Buddy_Removal *rem = (Toxprpl_Buddy_Removal *)it->data;
        if (g_hash_table_remove(ctx->buddy_removals, rem)) {
            if (rem->timer != 0) {
                purple_timeout_remove(rem->timer);
            }
            buddy_removal_free(rem);
        }
    }
    g_list_free(list);
}

Tox_Friend_Number toxprpl_find_friend(const Toxprpl_Context *ctx, const char *who)
{
    if (ctx == NULL || ctx->tox == NULL || who == NULL) {
        return UINT32_MAX;
    }
    char normalized[TOXPRPL_ADDRESS_HEX_LEN + 1];
    if (!toxprpl_normalize_hex_id(who, normalized, sizeof(normalized))) {
        return UINT32_MAX;
    }
    const size_t len = strlen(normalized);
    if (len != TOXPRPL_PUBLIC_KEY_HEX_LEN && len != TOXPRPL_ADDRESS_HEX_LEN) {
        return UINT32_MAX;
    }
    /* First 64 hex chars are always the public key. */
    char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    memcpy(pk_hex, normalized, TOXPRPL_PUBLIC_KEY_HEX_LEN);
    pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN] = '\0';

    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    if (!toxprpl_hex_to_bytes(pk_hex, pk, sizeof(pk))) {
        return UINT32_MAX;
    }
    Tox_Err_Friend_By_Public_Key err = TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK;
    const Tox_Friend_Number num = tox_friend_by_public_key(ctx->tox, pk, &err);
    return err == TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK ? num : UINT32_MAX;
}

static bool friend_key_hex(const Tox *tox, Tox_Friend_Number num, char out[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1])
{
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    Tox_Err_Friend_Get_Public_Key err = TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK;
    if (!tox_friend_get_public_key(tox, num, pk, &err) || err != TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK) {
        return false;
    }
    toxprpl_bytes_to_hex(pk, sizeof(pk), out);
    return true;
}

static char *friend_name_dup(const Tox *tox, Tox_Friend_Number num)
{
    Tox_Err_Friend_Query err = TOX_ERR_FRIEND_QUERY_OK;
    const size_t size = tox_friend_get_name_size(tox, num, &err);
    if (err != TOX_ERR_FRIEND_QUERY_OK || size == 0) {
        return NULL;
    }
    uint8_t *buf = (uint8_t *)g_malloc(size);
    if (!tox_friend_get_name(tox, num, buf, &err) || err != TOX_ERR_FRIEND_QUERY_OK) {
        g_free(buf);
        return NULL;
    }
    char *clean = toxprpl_utf8_sanitize(buf, size);
    g_free(buf);
    return clean;
}

static char *friend_status_msg_dup(const Tox *tox, Tox_Friend_Number num)
{
    Tox_Err_Friend_Query err = TOX_ERR_FRIEND_QUERY_OK;
    const size_t size = tox_friend_get_status_message_size(tox, num, &err);
    if (err != TOX_ERR_FRIEND_QUERY_OK || size == 0) {
        return NULL;
    }
    uint8_t *buf = (uint8_t *)g_malloc(size);
    if (!tox_friend_get_status_message(tox, num, buf, &err) || err != TOX_ERR_FRIEND_QUERY_OK) {
        g_free(buf);
        return NULL;
    }
    char *clean = toxprpl_utf8_sanitize(buf, size);
    g_free(buf);
    return clean;
}

static void update_buddy_presence(Toxprpl_Context *ctx, Tox_Friend_Number num)
{
    char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    if (!friend_key_hex(ctx->tox, num, pk_hex)) {
        return;
    }
    const Tox_Connection conn = tox_friend_get_connection_status(ctx->tox, num, NULL);
    if (conn == TOX_CONNECTION_NONE) {
        purple_prpl_got_user_status(ctx->account, pk_hex, TOXPRPL_STATUS_OFFLINE, NULL);
        return;
    }
    const Tox_User_Status st = tox_friend_get_status(ctx->tox, num, NULL);
    char *msg = friend_status_msg_dup(ctx->tox, num);
    if (msg != NULL) {
        purple_prpl_got_user_status(ctx->account, pk_hex, toxprpl_status_id_from_tox(st), "message", msg, NULL);
        g_free(msg);
    } else {
        purple_prpl_got_user_status(ctx->account, pk_hex, toxprpl_status_id_from_tox(st), NULL);
    }
}

static PurpleBuddy *ensure_buddy(Toxprpl_Context *ctx, const char *pk_hex, const char *alias)
{
    PurpleBuddy *buddy = purple_find_buddy(ctx->account, pk_hex);
    if (buddy != NULL) {
        if (alias != NULL && alias[0] != '\0') {
            serv_got_alias(ctx->gc, pk_hex, alias);
        }
        return buddy;
    }
    PurpleGroup *group = purple_find_group(TOXPRPL_OPT_DEFAULT_GROUP);
    if (group == NULL) {
        group = purple_group_new(TOXPRPL_OPT_DEFAULT_GROUP);
        purple_blist_add_group(group, NULL);
    }
    buddy = purple_buddy_new(ctx->account, pk_hex, alias);
    purple_blist_add_buddy(buddy, NULL, group, NULL);
    return buddy;
}

void toxprpl_sync_friends_on_login(Toxprpl_Context *ctx)
{
    const size_t count = tox_self_get_friend_list_size(ctx->tox);
    if (count == 0) {
        return;
    }
    Tox_Friend_Number *list = g_new(Tox_Friend_Number, count);
    tox_self_get_friend_list(ctx->tox, list);
    for (size_t i = 0; i < count; ++i) {
        char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
        if (!friend_key_hex(ctx->tox, list[i], pk_hex)) {
            continue;
        }
        char *name = friend_name_dup(ctx->tox, list[i]);
        ensure_buddy(ctx, pk_hex, name);
        g_free(name);
        update_buddy_presence(ctx, list[i]);
        if (tox_friend_get_connection_status(ctx->tox, list[i], NULL) != TOX_CONNECTION_NONE) {
            toxprpl_av_on_friend_connection(ctx, list[i], true);
        }
    }
    g_free(list);
}

static void on_friend_auth_accept(void *user_data)
{
    Toxprpl_Auth_Req *req = (Toxprpl_Auth_Req *)user_data;
    Toxprpl_Context *ctx = req->ctx;
    if (ctx != NULL && ctx->auth_reqs != NULL) {
        g_hash_table_steal(ctx->auth_reqs, req);
    }
    if (ctx != NULL && ctx->tox != NULL && !ctx->closing) {
        Tox_Err_Friend_Add err = TOX_ERR_FRIEND_ADD_OK;
        const Tox_Friend_Number num = tox_friend_add_norequest(ctx->tox, req->pubkey, &err);
        if (err == TOX_ERR_FRIEND_ADD_OK) {
            ensure_buddy(ctx, req->pubkey_hex, NULL);
            update_buddy_presence(ctx, num);
            toxprpl_schedule_save(ctx);
        }
    }
    g_free(req);
}

static void on_friend_auth_deny(void *user_data)
{
    Toxprpl_Auth_Req *req = (Toxprpl_Auth_Req *)user_data;
    if (req->ctx != NULL && req->ctx->auth_reqs != NULL) {
        g_hash_table_steal(req->ctx->auth_reqs, req);
    }
    g_free(req);
}

void toxprpl_on_friend_request(
    Tox *tox, const Tox_Public_Key public_key, const uint8_t *message, size_t length, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->account == NULL || ctx->closing) {
        return;
    }
    /* Anyone can make new keys. Ask once per key, and only up to a limit. */
    if (g_hash_table_size(ctx->auth_reqs) >= TOXPRPL_MAX_PENDING_REQUESTS) {
        return;
    }
    GHashTableIter iter;
    gpointer key = NULL;
    g_hash_table_iter_init(&iter, ctx->auth_reqs);
    while (g_hash_table_iter_next(&iter, &key, NULL)) {
        const Toxprpl_Auth_Req *pending = (const Toxprpl_Auth_Req *)key;
        if (memcmp(pending->pubkey, public_key, TOX_PUBLIC_KEY_SIZE) == 0) {
            return;
        }
    }
    Toxprpl_Auth_Req *req = g_new0(Toxprpl_Auth_Req, 1);
    req->ctx = ctx;
    memcpy(req->pubkey, public_key, TOX_PUBLIC_KEY_SIZE);
    toxprpl_bytes_to_hex(public_key, TOX_PUBLIC_KEY_SIZE, req->pubkey_hex);
    g_hash_table_add(ctx->auth_reqs, req);

    char *msg = toxprpl_utf8_sanitize(message, length);
    void *handle = purple_account_request_authorization(
        ctx->account, req->pubkey_hex, NULL, NULL, msg,
        purple_find_buddy(ctx->account, req->pubkey_hex) != NULL,
        on_friend_auth_accept, on_friend_auth_deny, req);
    g_free(msg);
    if (handle == NULL && g_hash_table_contains(ctx->auth_reqs, req)) {
        g_hash_table_remove(ctx->auth_reqs, req);
    }
}

static void on_friend_message(
    Tox *tox, Tox_Friend_Number friend_number, Tox_Message_Type type,
    const uint8_t *message, size_t length, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    if (ctx == NULL || ctx->gc == NULL || !friend_key_hex(tox, friend_number, pk_hex)) {
        return;
    }
    char *clean = toxprpl_utf8_sanitize(message, length);
    char *escaped = purple_markup_escape_text(clean, -1);
    g_free(clean);
    if (type == TOX_MESSAGE_TYPE_ACTION) {
        char *action = g_strdup_printf("/me %s", escaped);
        serv_got_im(ctx->gc, pk_hex, action, PURPLE_MESSAGE_RECV, time(NULL));
        g_free(action);
    } else {
        serv_got_im(ctx->gc, pk_hex, escaped, PURPLE_MESSAGE_RECV, time(NULL));
    }
    g_free(escaped);
}

static void on_friend_name(
    Tox *tox, Tox_Friend_Number friend_number, const uint8_t *name, size_t length, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    if (ctx == NULL || ctx->gc == NULL || !friend_key_hex(tox, friend_number, pk_hex)) {
        return;
    }
    char *alias = toxprpl_utf8_sanitize(name, length);
    serv_got_alias(ctx->gc, pk_hex, alias);
    g_free(alias);
    toxprpl_schedule_save(ctx);
}

static void on_friend_status_message(
    Tox *tox, Tox_Friend_Number friend_number, const uint8_t *message, size_t length, void *user_data)
{
    (void)tox;
    (void)message;
    (void)length;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL) {
        return;
    }
    update_buddy_presence(ctx, friend_number);
}

static void on_friend_status(
    Tox *tox, Tox_Friend_Number friend_number, Tox_User_Status status, void *user_data)
{
    (void)tox;
    (void)status;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL) {
        return;
    }
    update_buddy_presence(ctx, friend_number);
}

static void on_friend_connection_status(
    Tox *tox, Tox_Friend_Number friend_number, Tox_Connection status, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL) {
        return;
    }
    if (status == TOX_CONNECTION_NONE) {
        toxprpl_on_friend_offline(ctx, friend_number);
        toxprpl_av_on_friend_connection(ctx, friend_number, false);
    } else {
        toxprpl_on_friend_online(ctx, friend_number);
    }
    update_buddy_presence(ctx, friend_number);
    if (status != TOX_CONNECTION_NONE) {
        toxprpl_av_on_friend_connection(ctx, friend_number, true);
    }
    toxprpl_schedule_save(ctx);
}

static void on_friend_typing(
    Tox *tox, Tox_Friend_Number friend_number, bool typing, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    if (ctx == NULL || ctx->gc == NULL || !friend_key_hex(tox, friend_number, pk_hex)) {
        return;
    }
    if (typing) {
        serv_got_typing(ctx->gc, pk_hex, 0, PURPLE_TYPING);
    } else {
        serv_got_typing_stopped(ctx->gc, pk_hex);
    }
}

void toxprpl_register_friend_callbacks(Tox *tox)
{
    tox_callback_friend_request(tox, toxprpl_on_friend_request);
    tox_callback_friend_message(tox, on_friend_message);
    tox_callback_friend_name(tox, on_friend_name);
    tox_callback_friend_status_message(tox, on_friend_status_message);
    tox_callback_friend_status(tox, on_friend_status);
    tox_callback_friend_connection_status(tox, on_friend_connection_status);
    tox_callback_friend_typing(tox, on_friend_typing);
}

void toxprpl_add_buddy_with_invite(
    PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group, const char *message)
{
    (void)group;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || buddy == NULL) {
        return;
    }
    const char *raw_name = purple_buddy_get_name(buddy);
    char norm[TOXPRPL_ADDRESS_HEX_LEN + 1];
    if (!toxprpl_normalize_hex_id(raw_name, norm, sizeof(norm))) {
        purple_notify_error(gc, "Invalid Tox ID", "Expected a 76-character Tox ID or 64-character public key.", NULL);
        schedule_buddy_removal(ctx, buddy);
        return;
    }
    const size_t len = strlen(norm);
    Tox_Err_Friend_Add err = TOX_ERR_FRIEND_ADD_OK;
    Tox_Friend_Number num = UINT32_MAX;
    bool rename_to_pk = false;

    if (len == TOXPRPL_ADDRESS_HEX_LEN) {
        if (!toxprpl_address_is_valid(norm)) {
            purple_notify_error(gc, "Invalid Tox ID", "Tox ID checksum failed.", NULL);
            schedule_buddy_removal(ctx, buddy);
            return;
        }
        uint8_t addr[TOX_ADDRESS_SIZE];
        toxprpl_hex_to_bytes(norm, addr, sizeof(addr));
        const char *invite = (message != NULL && message[0] != '\0') ? message : "Hello, please add me on Tox.";
        size_t invite_len = strlen(invite);
        if (invite_len > TOX_MAX_FRIEND_REQUEST_LENGTH) {
            invite_len = toxprpl_utf8_chunk_len(invite, invite_len, TOX_MAX_FRIEND_REQUEST_LENGTH);
        }
        num = tox_friend_add(ctx->tox, addr, (const uint8_t *)invite, invite_len, &err);
        rename_to_pk = true;
    } else if (len == TOXPRPL_PUBLIC_KEY_HEX_LEN) {
        uint8_t pk[TOX_PUBLIC_KEY_SIZE];
        toxprpl_hex_to_bytes(norm, pk, sizeof(pk));
        num = tox_friend_add_norequest(ctx->tox, pk, &err);
    } else {
        purple_notify_error(gc, "Invalid Tox ID", "Expected a 76-character Tox ID or 64-character public key.", NULL);
        schedule_buddy_removal(ctx, buddy);
        return;
    }

    if (err != TOX_ERR_FRIEND_ADD_OK && err != TOX_ERR_FRIEND_ADD_ALREADY_SENT) {
        purple_notify_error(gc, "Could not add friend", "Adding Tox friend failed.", NULL);
        schedule_buddy_removal(ctx, buddy);
        return;
    }
    if (rename_to_pk) {
        /* Store buddy by 64-char public key so incoming messages match. */
        norm[TOXPRPL_PUBLIC_KEY_HEX_LEN] = '\0';
        purple_blist_rename_buddy(buddy, norm);
    }
    if (num != UINT32_MAX) {
        update_buddy_presence(ctx, num);
    }
    toxprpl_schedule_save(ctx);
}

void toxprpl_add_buddy(PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group)
{
    toxprpl_add_buddy_with_invite(gc, buddy, group, NULL);
}

void toxprpl_remove_buddy(PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group)
{
    (void)group;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || buddy == NULL) {
        return;
    }
    const Tox_Friend_Number num = toxprpl_find_friend(ctx, purple_buddy_get_name(buddy));
    if (num != UINT32_MAX) {
        toxprpl_cancel_friend_xfers(ctx, num);
        toxprpl_av_cancel_friend(ctx, num);
        tox_friend_delete(ctx->tox, num, NULL);
        /* Drop any deferred cancel if the hangup failed before we deleted the friend. */
        toxprpl_av_cancel_friend(ctx, num);
        toxprpl_schedule_save(ctx);
    }
}

int toxprpl_send_im(
    PurpleConnection *gc, const char *who, const char *message, PurpleMessageFlags flags)
{
    (void)flags;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        return -ENOTCONN;
    }
    const Tox_Friend_Number num = toxprpl_find_friend(ctx, who);
    if (num == UINT32_MAX) {
        return -ENOENT;
    }
    if (tox_friend_get_connection_status(ctx->tox, num, NULL) == TOX_CONNECTION_NONE) {
        return -ENOTCONN;
    }

    char *plain = purple_markup_strip_html(message);
    Tox_Message_Type type = TOX_MESSAGE_TYPE_NORMAL;
    const char *body = plain;
    if (g_str_has_prefix(plain, "/me ")) {
        type = TOX_MESSAGE_TYPE_ACTION;
        body = plain + 4;
    }

    size_t remaining = strlen(body);
    const char *cursor = body;
    while (remaining > 0) {
        const size_t chunk = toxprpl_utf8_chunk_len(cursor, remaining, TOX_MAX_MESSAGE_LENGTH);
        Tox_Err_Friend_Send_Message err = TOX_ERR_FRIEND_SEND_MESSAGE_OK;
        tox_friend_send_message(ctx->tox, num, type, (const uint8_t *)cursor, chunk, &err);
        if (err != TOX_ERR_FRIEND_SEND_MESSAGE_OK) {
            g_free(plain);
            return err == TOX_ERR_FRIEND_SEND_MESSAGE_FRIEND_NOT_CONNECTED ? -ENOTCONN : -EIO;
        }
        cursor += chunk;
        remaining -= chunk;
    }

    g_free(plain);
    return 1;
}

unsigned int toxprpl_send_typing(
    PurpleConnection *gc, const char *name, PurpleTypingState state)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        return 0;
    }
    const Tox_Friend_Number num = toxprpl_find_friend(ctx, name);
    if (num == UINT32_MAX) {
        return 0;
    }
    tox_self_set_typing(ctx->tox, num, state == PURPLE_TYPING, NULL);
    return 0;
}

void toxprpl_get_info(PurpleConnection *gc, const char *who)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        return;
    }
    const Tox_Friend_Number num = toxprpl_find_friend(ctx, who);
    PurpleNotifyUserInfo *info = purple_notify_user_info_new();
    purple_notify_user_info_add_pair_plaintext(info, "Public Key", who);
    if (num != UINT32_MAX) {
        char *name = friend_name_dup(ctx->tox, num);
        char *msg = friend_status_msg_dup(ctx->tox, num);
        if (name != NULL) {
            purple_notify_user_info_add_pair_plaintext(info, "Name", name);
            g_free(name);
        }
        if (msg != NULL) {
            purple_notify_user_info_add_pair_plaintext(info, "Status message", msg);
            g_free(msg);
        }
    }
    purple_notify_userinfo(gc, who, info, NULL, NULL);
    purple_notify_user_info_destroy(info);
}

char *toxprpl_status_text(PurpleBuddy *buddy)
{
    const PurplePresence *presence = purple_buddy_get_presence(buddy);
    const PurpleStatus *status = purple_presence_get_active_status(presence);
    const char *msg = purple_status_get_attr_string(status, "message");
    if (msg != NULL && msg[0] != '\0') {
        return g_markup_escape_text(msg, -1);
    }
    return NULL;
}

void toxprpl_tooltip_text(PurpleBuddy *buddy, PurpleNotifyUserInfo *user_info, gboolean full)
{
    (void)full;
    const PurplePresence *presence = purple_buddy_get_presence(buddy);
    const PurpleStatus *status = purple_presence_get_active_status(presence);
    const char *msg = purple_status_get_attr_string(status, "message");
    if (msg != NULL && msg[0] != '\0') {
        purple_notify_user_info_add_pair_plaintext(user_info, "Status", msg);
    }
}
