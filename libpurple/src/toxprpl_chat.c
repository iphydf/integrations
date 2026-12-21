/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxprpl.h"

#include "toxprpl_hex.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

typedef struct Toxprpl_Peer {
    Tox_Group_Peer_Number peer_id;
    char *raw_name;
    char *display_name;
    char *kick_reason;
    char key_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    bool is_self;
    bool in_chat;
} Toxprpl_Peer;

static void toxprpl_peer_free(gpointer data)
{
    Toxprpl_Peer *peer = (Toxprpl_Peer *)data;
    if (peer == NULL) {
        return;
    }
    g_free(peer->raw_name);
    g_free(peer->display_name);
    g_free(peer->kick_reason);
    g_free(peer);
}

static char *format_peer_candidate(const Toxprpl_Peer_Entry *entry, int level)
{
    const char *base = (entry->raw_name != NULL && entry->raw_name[0] != '\0')
        ? entry->raw_name
        : "peer";
    /* A name that is a bare key would match a buddy with that key. */
    if (level == 0 && toxprpl_is_hex_id(base)) {
        level = 1;
    }
    if (level == 0) {
        return g_strdup(base);
    }
    const size_t key_len = entry->key_hex != NULL ? strlen(entry->key_hex) : 0;
    if (key_len > 0) {
        if (level == 1) {
            const size_t n = key_len < 8 ? key_len : 8;
            return g_strdup_printf("%s [%.*s]", base, (int)n, entry->key_hex);
        }
        if (level == 2) {
            const size_t n = key_len < 16 ? key_len : 16;
            return g_strdup_printf("%s [%.*s]", base, (int)n, entry->key_hex);
        }
        if (level == 3) {
            return g_strdup_printf("%s [%s]", base, entry->key_hex);
        }
        const size_t n = key_len < 8 ? key_len : 8;
        return g_strdup_printf("%s [%.*s-%u]", base, (int)n, entry->key_hex, entry->peer_id);
    }
    return g_strdup_printf("%s [#%u]", base, entry->peer_id);
}

void toxprpl_reconcile_peer_names(Toxprpl_Peer_Entry *entries, size_t count)
{
    if (entries == NULL || count == 0) {
        return;
    }
    int *levels = g_new0(int, count);
    char **candidates = g_new0(char *, count);
    char **folded = g_new0(char *, count);

    for (int round = 0; round < 5; ++round) {
        GHashTable *counts = g_hash_table_new(g_str_hash, g_str_equal);
        for (size_t i = 0; i < count; ++i) {
            g_free(candidates[i]);
            g_free(folded[i]);
            candidates[i] = format_peer_candidate(&entries[i], levels[i]);
            folded[i] = g_utf8_casefold(candidates[i], -1);
            gpointer cur = g_hash_table_lookup(counts, folded[i]);
            g_hash_table_insert(counts, folded[i], GINT_TO_POINTER(GPOINTER_TO_INT(cur) + 1));
        }

        bool collided = false;
        for (size_t i = 0; i < count; ++i) {
            if (GPOINTER_TO_INT(g_hash_table_lookup(counts, folded[i])) > 1) {
                collided = true;
                if (levels[i] < 4) {
                    levels[i] += 1;
                }
            }
        }
        g_hash_table_destroy(counts);
        if (!collided) {
            break;
        }
    }

    for (size_t i = 0; i < count; ++i) {
        entries[i].display_name = candidates[i];
        g_free(folded[i]);
    }
    g_free(candidates);
    g_free(folded);
    g_free(levels);
}

bool toxprpl_parse_group_privacy(const char *value, Tox_Group_Privacy_State *out)
{
    if (out == NULL) {
        return false;
    }
    if (value == NULL) {
        *out = TOX_GROUP_PRIVACY_STATE_PRIVATE;
        return true;
    }
    while (*value != '\0' && isspace((unsigned char)*value)) {
        ++value;
    }
    size_t len = strlen(value);
    while (len > 0 && isspace((unsigned char)value[len - 1])) {
        --len;
    }
    if (len == 0) {
        *out = TOX_GROUP_PRIVACY_STATE_PRIVATE;
        return true;
    }
    if (len == 7 && g_ascii_strncasecmp(value, "private", 7) == 0) {
        *out = TOX_GROUP_PRIVACY_STATE_PRIVATE;
        return true;
    }
    if (len == 6 && g_ascii_strncasecmp(value, "public", 6) == 0) {
        *out = TOX_GROUP_PRIVACY_STATE_PUBLIC;
        return true;
    }
    return false;
}

static char *self_nick_dup(const Toxprpl_Context *ctx)
{
    const size_t size = tox_self_get_name_size(ctx->tox);
    if (size > 0) {
        uint8_t *buf = (uint8_t *)g_malloc(size);
        tox_self_get_name(ctx->tox, buf);
        char *clean = toxprpl_utf8_sanitize(buf, size);
        g_free(buf);
        if (clean[0] != '\0') {
            return clean;
        }
        g_free(clean);
    }
    const char *uname = purple_account_get_username(ctx->account);
    return g_strdup(uname != NULL && uname[0] != '\0' ? uname : "self");
}

static char *group_name_dup(const Tox *tox, Tox_Group_Number group_number)
{
    Tox_Err_Group_State_Query err = TOX_ERR_GROUP_STATE_QUERY_OK;
    const size_t size = tox_group_get_name_size(tox, group_number, &err);
    if (err == TOX_ERR_GROUP_STATE_QUERY_OK && size > 0) {
        uint8_t *buf = (uint8_t *)g_malloc(size);
        if (tox_group_get_name(tox, group_number, buf, &err)
            && err == TOX_ERR_GROUP_STATE_QUERY_OK) {
            char *clean = toxprpl_utf8_sanitize(buf, size);
            g_free(buf);
            if (clean[0] != '\0') {
                return clean;
            }
            g_free(clean);
        } else {
            g_free(buf);
        }
    }
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    if (tox_group_get_chat_id(tox, group_number, chat_id, NULL)) {
        char hex[TOXPRPL_CHAT_ID_HEX_LEN + 1];
        toxprpl_bytes_to_hex(chat_id, sizeof(chat_id), hex);
        return g_strdup(hex);
    }
    return g_strdup_printf("group-%u", group_number);
}

static char *group_peer_raw_name(const Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id)
{
    Tox_Err_Group_Peer_Query err = TOX_ERR_GROUP_PEER_QUERY_OK;
    const size_t size = tox_group_peer_get_name_size(tox, group_number, peer_id, &err);
    if (err == TOX_ERR_GROUP_PEER_QUERY_OK && size > 0) {
        uint8_t *buf = (uint8_t *)g_malloc(size);
        if (tox_group_peer_get_name(tox, group_number, peer_id, buf, &err)
            && err == TOX_ERR_GROUP_PEER_QUERY_OK) {
            char *clean = toxprpl_utf8_sanitize(buf, size);
            g_free(buf);
            if (clean[0] != '\0') {
                return clean;
            }
            g_free(clean);
        } else {
            g_free(buf);
        }
    }
    return g_strdup_printf("peer-%u", peer_id);
}

static void fill_peer_key_hex(
    const Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    bool is_self, char out[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1])
{
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    bool ok = false;
    if (is_self) {
        Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
        ok = tox_group_self_get_public_key(tox, group_number, pk, &err) && err == TOX_ERR_GROUP_SELF_QUERY_OK;
    } else {
        Tox_Err_Group_Peer_Query err = TOX_ERR_GROUP_PEER_QUERY_OK;
        ok = tox_group_peer_get_public_key(tox, group_number, peer_id, pk, &err) && err == TOX_ERR_GROUP_PEER_QUERY_OK;
    }
    if (ok) {
        toxprpl_bytes_to_hex(pk, sizeof(pk), out);
    } else {
        out[0] = '\0';
    }
}

static PurpleConvChatBuddyFlags purple_flags_for_role(Tox_Group_Role role)
{
    switch (role) {
    case TOX_GROUP_ROLE_FOUNDER:
        return PURPLE_CBFLAGS_FOUNDER;
    case TOX_GROUP_ROLE_MODERATOR:
        return PURPLE_CBFLAGS_OP;
    case TOX_GROUP_ROLE_OBSERVER:
        return PURPLE_CBFLAGS_NONE;
    case TOX_GROUP_ROLE_USER:
    default:
        return PURPLE_CBFLAGS_VOICE;
    }
}

static GHashTable *peers_table(Toxprpl_Context *ctx, Tox_Group_Number group_number)
{
    gpointer key = GUINT_TO_POINTER(group_number);
    GHashTable *peers = (GHashTable *)g_hash_table_lookup(ctx->group_peers, key);
    if (peers == NULL) {
        peers = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, toxprpl_peer_free);
        g_hash_table_insert(ctx->group_peers, key, peers);
    }
    return peers;
}

static void reconcile_group_conv(PurpleConversation *conv, GHashTable *peers)
{
    const guint count = g_hash_table_size(peers);
    if (count == 0) {
        return;
    }

    Toxprpl_Peer **list = g_new(Toxprpl_Peer *, count);
    Toxprpl_Peer_Entry *entries = g_new0(Toxprpl_Peer_Entry, count);
    GHashTableIter iter;
    gpointer key = NULL;
    gpointer val = NULL;
    guint idx = 0;
    g_hash_table_iter_init(&iter, peers);
    while (g_hash_table_iter_next(&iter, &key, &val)) {
        Toxprpl_Peer *p = (Toxprpl_Peer *)val;
        list[idx] = p;
        entries[idx].peer_id = p->peer_id;
        entries[idx].raw_name = p->raw_name;
        entries[idx].key_hex = p->key_hex;
        ++idx;
    }

    toxprpl_reconcile_peer_names(entries, count);

    /* Apply renames for members already in the conversation without colliding. */
    bool *pending = g_new0(bool, count);
    size_t remaining = 0;
    for (guint i = 0; i < count; ++i) {
        if (!list[i]->in_chat || list[i]->display_name == NULL) {
            g_free(list[i]->display_name);
            list[i]->display_name = entries[i].display_name;
            entries[i].display_name = NULL;
        } else if (strcmp(list[i]->display_name, entries[i].display_name) == 0) {
            g_free(entries[i].display_name);
            entries[i].display_name = NULL;
        } else {
            pending[i] = true;
            ++remaining;
        }
    }

    PurpleConvChat *chat = conv != NULL ? PURPLE_CONV_CHAT(conv) : NULL;
    while (remaining > 0) {
        bool progressed = false;
        for (guint i = 0; i < count; ++i) {
            if (!pending[i]) {
                continue;
            }
            char *target_fold = g_utf8_casefold(entries[i].display_name, -1);
            bool blocked = false;
            for (guint j = 0; j < count; ++j) {
                if (i == j || !pending[j]) {
                    continue;
                }
                char *other_old_fold = g_utf8_casefold(list[j]->display_name, -1);
                if (strcmp(target_fold, other_old_fold) == 0) {
                    blocked = true;
                }
                g_free(other_old_fold);
                if (blocked) {
                    break;
                }
            }
            g_free(target_fold);
            if (!blocked) {
                if (chat != NULL) {
                    purple_conv_chat_rename_user(chat, list[i]->display_name, entries[i].display_name);
                    if (list[i]->is_self) {
                        purple_conv_chat_set_nick(chat, entries[i].display_name);
                    }
                }
                g_free(list[i]->display_name);
                list[i]->display_name = entries[i].display_name;
                entries[i].display_name = NULL;
                pending[i] = false;
                --remaining;
                progressed = true;
            }
        }
        if (!progressed) {
            /* Break any remaining swap cycle via a unique temporary name. */
            for (guint i = 0; i < count; ++i) {
                if (!pending[i]) {
                    continue;
                }
                char *tmp = g_strdup_printf("%s [%u]", list[i]->display_name, list[i]->peer_id);
                if (chat != NULL) {
                    purple_conv_chat_rename_user(chat, list[i]->display_name, tmp);
                }
                g_free(list[i]->display_name);
                list[i]->display_name = tmp;
                break;
            }
        }
    }

    g_free(pending);
    g_free(entries);
    g_free(list);
}

static Toxprpl_Peer *upsert_peer(
    Toxprpl_Context *ctx,
    Tox_Group_Number group_number,
    Tox_Group_Peer_Number peer_id,
    char *raw_name,
    bool is_self)
{
    GHashTable *peers = peers_table(ctx, group_number);
    Toxprpl_Peer *peer = (Toxprpl_Peer *)g_hash_table_lookup(peers, GUINT_TO_POINTER(peer_id));
    if (peer == NULL) {
        peer = g_new0(Toxprpl_Peer, 1);
        peer->peer_id = peer_id;
        peer->is_self = is_self;
        fill_peer_key_hex(ctx->tox, group_number, peer_id, is_self, peer->key_hex);
        g_hash_table_insert(peers, GUINT_TO_POINTER(peer_id), peer);
    } else if (peer->key_hex[0] == '\0') {
        fill_peer_key_hex(ctx->tox, group_number, peer_id, is_self, peer->key_hex);
    }
    g_free(peer->raw_name);
    peer->raw_name = raw_name;
    return peer;
}

static const char *lookup_peer_display_name(
    Toxprpl_Context *ctx,
    PurpleConversation *conv,
    Tox_Group_Number group_number,
    Tox_Group_Peer_Number peer_id)
{
    GHashTable *peers = peers_table(ctx, group_number);
    Toxprpl_Peer *peer = (Toxprpl_Peer *)g_hash_table_lookup(peers, GUINT_TO_POINTER(peer_id));
    if (peer == NULL) {
        char *raw = group_peer_raw_name(ctx->tox, group_number, peer_id);
        peer = upsert_peer(ctx, group_number, peer_id, raw, false);
        reconcile_group_conv(conv, peers);
    }
    return peer->display_name != NULL ? peer->display_name : peer->raw_name;
}

static char *self_display_name_dup(Toxprpl_Context *ctx, Tox_Group_Number group_number)
{
    Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(ctx->tox, group_number, &err);
    if (err == TOX_ERR_GROUP_SELF_QUERY_OK) {
        GHashTable *peers = peers_table(ctx, group_number);
        Toxprpl_Peer *peer = (Toxprpl_Peer *)g_hash_table_lookup(peers, GUINT_TO_POINTER(self_id));
        if (peer != NULL && peer->display_name != NULL) {
            return g_strdup(peer->display_name);
        }
    }
    return self_nick_dup(ctx);
}

static PurpleConversation *find_active_chat(PurpleConnection *gc, int id)
{
    if (gc == NULL || id <= 0) {
        return NULL;
    }
    for (GSList *it = gc->buddy_chats; it != NULL; it = it->next) {
        PurpleConversation *conv = (PurpleConversation *)it->data;
        if (conv != NULL && purple_conv_chat_get_id(PURPLE_CONV_CHAT(conv)) == id) {
            return conv;
        }
    }
    return NULL;
}

static PurpleConversation *ensure_chat_conv(Toxprpl_Context *ctx, Tox_Group_Number group_number)
{
    const int chat_id = (int)group_number + 1;
    PurpleConversation *conv = find_active_chat(ctx->gc, chat_id);
    if (conv != NULL) {
        return conv;
    }
    /* Pidgin and Finch rejoin chats by conversation name. Group names aren't
     * unique, so we use the chat ID as the name and the group name as the title. */
    char *name = group_name_dup(ctx->tox, group_number);
    uint8_t id[TOX_GROUP_CHAT_ID_SIZE];
    char id_hex[TOXPRPL_CHAT_ID_HEX_LEN + 1];
    if (tox_group_get_chat_id(ctx->tox, group_number, id, NULL)) {
        toxprpl_bytes_to_hex(id, sizeof(id), id_hex);
        conv = serv_got_joined_chat(ctx->gc, chat_id, id_hex);
    } else {
        conv = serv_got_joined_chat(ctx->gc, chat_id, name);
    }
    purple_conversation_set_title(conv, name);
    g_free(name);

    Tox_Err_Group_State_Query err = TOX_ERR_GROUP_STATE_QUERY_OK;
    const size_t tlen = tox_group_get_topic_size(ctx->tox, group_number, &err);
    if (err == TOX_ERR_GROUP_STATE_QUERY_OK && tlen > 0) {
        uint8_t *buf = (uint8_t *)g_malloc(tlen);
        if (tox_group_get_topic(ctx->tox, group_number, buf, &err)
            && err == TOX_ERR_GROUP_STATE_QUERY_OK) {
            char *topic = toxprpl_utf8_sanitize(buf, tlen);
            purple_conv_chat_set_topic(PURPLE_CONV_CHAT(conv), NULL, topic);
            g_free(topic);
        }
        g_free(buf);
    }
    return conv;
}

static void register_self_in_group(Toxprpl_Context *ctx, PurpleConversation *conv, Tox_Group_Number group_number)
{
    Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(ctx->tox, group_number, &err);
    if (err != TOX_ERR_GROUP_SELF_QUERY_OK) {
        char *nick = self_nick_dup(ctx);
        purple_conv_chat_set_nick(PURPLE_CONV_CHAT(conv), nick);
        purple_conv_chat_add_user(
            PURPLE_CONV_CHAT(conv), nick, NULL,
            purple_flags_for_role(tox_group_self_get_role(ctx->tox, group_number, NULL)),
            FALSE);
        g_free(nick);
        return;
    }
    GHashTable *peers = peers_table(ctx, group_number);
    Toxprpl_Peer *self_peer = upsert_peer(ctx, group_number, self_id, self_nick_dup(ctx), true);
    reconcile_group_conv(conv, peers);
    purple_conv_chat_set_nick(PURPLE_CONV_CHAT(conv), self_peer->display_name);
    if (!self_peer->in_chat) {
        purple_conv_chat_add_user(
            PURPLE_CONV_CHAT(conv), self_peer->display_name, NULL,
            purple_flags_for_role(tox_group_self_get_role(ctx->tox, group_number, NULL)),
            FALSE);
        self_peer->in_chat = true;
    }
}

void toxprpl_sync_groups_on_login(Toxprpl_Context *ctx)
{
    const uint32_t count = tox_group_get_group_list_size(ctx->tox);
    if (count == 0) {
        return;
    }
    Tox_Group_Number *list = g_new(Tox_Group_Number, count);
    tox_group_get_group_list(ctx->tox, list);
    for (uint32_t i = 0; i < count; ++i) {
        if (!tox_group_is_connected(ctx->tox, list[i], NULL)) {
            continue;
        }
        PurpleConversation *conv = ensure_chat_conv(ctx, list[i]);
        register_self_in_group(ctx, conv, list[i]);
    }
    g_free(list);
}

static void on_group_self_join(Tox *tox, Tox_Group_Number group_number, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    if (ctx->new_joins != NULL) {
        g_hash_table_remove(ctx->new_joins, GUINT_TO_POINTER(group_number));
    }
    PurpleConversation *conv = ensure_chat_conv(ctx, group_number);
    register_self_in_group(ctx, conv, group_number);
    toxprpl_schedule_save(ctx);
}

void toxprpl_on_group_peer_join(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    PurpleConversation *conv = ensure_chat_conv(ctx, group_number);
    GHashTable *peers = peers_table(ctx, group_number);
    char *raw = group_peer_raw_name(tox, group_number, peer_id);
    Toxprpl_Peer *peer = upsert_peer(ctx, group_number, peer_id, raw, false);
    reconcile_group_conv(conv, peers);

    if (!peer->in_chat) {
        const Tox_Group_Role role = tox_group_peer_get_role(tox, group_number, peer_id, NULL);
        purple_conv_chat_add_user(
            PURPLE_CONV_CHAT(conv), peer->display_name, NULL, purple_flags_for_role(role), TRUE);
        peer->in_chat = true;
    }
}

void toxprpl_on_group_peer_exit(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    Tox_Group_Exit_Type exit_type, const uint8_t *name, size_t name_length,
    const uint8_t *part_message, size_t part_message_length, void *user_data)
{
    (void)tox;
    (void)name;
    (void)name_length;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    PurpleConversation *conv = find_active_chat(ctx->gc, (int)group_number + 1);
    GHashTable *peers = (GHashTable *)g_hash_table_lookup(
        ctx->group_peers, GUINT_TO_POINTER(group_number));
    Toxprpl_Peer *peer = peers != NULL
        ? (Toxprpl_Peer *)g_hash_table_lookup(peers, GUINT_TO_POINTER(peer_id))
        : NULL;
    /* Remove only peers we track. Another peer can have this name. */
    if (peer == NULL) {
        return;
    }
    const char *who = peer->display_name;

    if (conv != NULL && who != NULL) {
        char *reason = NULL;
        if (part_message != NULL && part_message_length > 0) {
            reason = toxprpl_utf8_sanitize(part_message, part_message_length);
        } else if (exit_type == TOX_GROUP_EXIT_TYPE_KICK) {
            reason = peer->kick_reason != NULL ? g_strdup(peer->kick_reason) : g_strdup("Kicked");
        }
        purple_conv_chat_remove_user(PURPLE_CONV_CHAT(conv), who, reason);
        g_free(reason);
    }
    g_hash_table_remove(peers, GUINT_TO_POINTER(peer_id));

    if (conv != NULL) {
        reconcile_group_conv(conv, peers);
    }
}

void toxprpl_on_group_peer_name(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    const uint8_t *name, size_t length, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    PurpleConversation *conv = find_active_chat(ctx->gc, (int)group_number + 1);
    GHashTable *peers = peers_table(ctx, group_number);
    char *clean = (name != NULL && length > 0)
        ? toxprpl_utf8_sanitize(name, length)
        : g_strdup_printf("peer-%u", peer_id);
    if (clean[0] == '\0') {
        g_free(clean);
        clean = g_strdup_printf("peer-%u", peer_id);
    }
    upsert_peer(ctx, group_number, peer_id, clean, false);
    reconcile_group_conv(conv, peers);
}

void toxprpl_on_group_topic(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    const uint8_t *topic, size_t length, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    PurpleConversation *conv = ensure_chat_conv(ctx, group_number);
    /* Toxcore passes peer_id 0 when the setter is offline, and 0 is also our
     * own ID, so leave the author unset and don't add a phantom peer. */
    const char *who = peer_id != 0
        ? lookup_peer_display_name(ctx, conv, group_number, peer_id)
        : NULL;
    char *text = toxprpl_utf8_sanitize(topic, length);
    purple_conv_chat_set_topic(PURPLE_CONV_CHAT(conv), who, text);
    g_free(text);
}

void toxprpl_on_group_message(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    Tox_Message_Type type, const uint8_t *message, size_t length,
    Tox_Group_Message_Id message_id, void *user_data)
{
    (void)tox;
    (void)message_id;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    PurpleConversation *conv = ensure_chat_conv(ctx, group_number);
    const char *who = lookup_peer_display_name(ctx, conv, group_number, peer_id);
    char *clean = toxprpl_utf8_sanitize(message, length);
    char *escaped = purple_markup_escape_text(clean, -1);
    g_free(clean);
    if (type == TOX_MESSAGE_TYPE_ACTION) {
        char *action = g_strdup_printf("/me %s", escaped);
        serv_got_chat_in(ctx->gc, (int)group_number + 1, who, PURPLE_MESSAGE_RECV, action, time(NULL));
        g_free(action);
    } else {
        serv_got_chat_in(ctx->gc, (int)group_number + 1, who, PURPLE_MESSAGE_RECV, escaped, time(NULL));
    }
    g_free(escaped);
}

static void on_group_invite(
    Tox *tox, Tox_Friend_Number friend_number,
    const uint8_t *invite_data, size_t invite_data_length,
    const uint8_t *group_name, size_t group_name_length, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    if (!tox_friend_get_public_key(tox, friend_number, pk, NULL)) {
        return;
    }
    char who[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    toxprpl_bytes_to_hex(pk, sizeof(pk), who);

    char *name = (group_name != NULL && group_name_length > 0)
        ? toxprpl_utf8_sanitize(group_name, group_name_length)
        : g_strdup("Tox group");
    if (name[0] == '\0') {
        g_free(name);
        name = g_strdup("Tox group");
    }
    char *invite_hex = (char *)g_malloc(invite_data_length * 2 + 1);
    toxprpl_bytes_to_hex(invite_data, invite_data_length, invite_hex);

    GHashTable *components = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_hash_table_insert(components, g_strdup("name"), g_strdup(name));
    g_hash_table_insert(components, g_strdup("invite_data"), invite_hex);
    g_hash_table_insert(components, g_strdup("invite_friend"), g_strdup(who));

    serv_got_chat_invite(ctx->gc, name, who, NULL, components);
    g_free(name);
}

const char *toxprpl_group_join_fail_message(Tox_Group_Join_Fail fail_type)
{
    switch (fail_type) {
    case TOX_GROUP_JOIN_FAIL_PEER_LIMIT:
        return "Group is full.";
    case TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD:
        return "Invalid group password.";
    case TOX_GROUP_JOIN_FAIL_UNKNOWN:
    default:
        return "Could not reach group.";
    }
}

void toxprpl_on_group_join_fail(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Join_Fail fail_type, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    const char *msg = toxprpl_group_join_fail_message(fail_type);
    const int chat_id = (int)group_number + 1;
    PurpleConversation *conv = find_active_chat(ctx->gc, chat_id);
    if (conv != NULL) {
        purple_conv_chat_write(
            PURPLE_CONV_CHAT(conv), "", msg,
            PURPLE_MESSAGE_SYSTEM | PURPLE_MESSAGE_ERROR, time(NULL));
        serv_got_chat_left(ctx->gc, chat_id);
    }
    purple_notify_error(ctx->gc, "Could not join group", msg, NULL);
    g_hash_table_remove(ctx->group_peers, GUINT_TO_POINTER(group_number));
    /* Toxcore also refuses to reconnect a saved group, e.g. when it's full. We
     * keep those for the next try. */
    if (ctx->new_joins != NULL && g_hash_table_remove(ctx->new_joins, GUINT_TO_POINTER(group_number))) {
        tox_group_leave(tox, group_number, NULL, 0, NULL);
        toxprpl_schedule_save(ctx);
    }
}

static void refresh_all_peer_roles(
    Tox *tox, PurpleConversation *conv, Tox_Group_Number group_number, GHashTable *peers)
{
    if (conv == NULL || peers == NULL) {
        return;
    }
    PurpleConvChat *chat = PURPLE_CONV_CHAT(conv);
    GHashTableIter iter;
    gpointer key = NULL;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, peers);
    while (g_hash_table_iter_next(&iter, &key, &val)) {
        Toxprpl_Peer *peer = (Toxprpl_Peer *)val;
        if (!peer->in_chat || peer->display_name == NULL) {
            continue;
        }
        Tox_Group_Role role = TOX_GROUP_ROLE_USER;
        if (peer->is_self) {
            role = tox_group_self_get_role(tox, group_number, NULL);
        } else {
            role = tox_group_peer_get_role(tox, group_number, peer->peer_id, NULL);
        }
        purple_conv_chat_user_set_flags(chat, peer->display_name, purple_flags_for_role(role));
    }
}

void toxprpl_on_group_moderation(
    Tox *tox, Tox_Group_Number group_number,
    Tox_Group_Peer_Number source_peer_id, Tox_Group_Peer_Number target_peer_id,
    Tox_Group_Mod_Event mod_type, void *user_data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    const int chat_id = (int)group_number + 1;
    PurpleConversation *conv = find_active_chat(ctx->gc, chat_id);
    GHashTable *peers = peers_table(ctx, group_number);
    Toxprpl_Peer *source = (Toxprpl_Peer *)g_hash_table_lookup(peers, GUINT_TO_POINTER(source_peer_id));
    Toxprpl_Peer *target = (Toxprpl_Peer *)g_hash_table_lookup(peers, GUINT_TO_POINTER(target_peer_id));

    Tox_Err_Group_Self_Query self_err = TOX_ERR_GROUP_SELF_QUERY_OK;
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(tox, group_number, &self_err);
    const bool target_is_self = (self_err == TOX_ERR_GROUP_SELF_QUERY_OK && target_peer_id == self_id);

    if (mod_type == TOX_GROUP_MOD_EVENT_KICK) {
        if (target_is_self) {
            if (conv != NULL) {
                char *msg = NULL;
                if (source != NULL && source->display_name != NULL) {
                    char *esc = purple_markup_escape_text(source->display_name, -1);
                    msg = g_strdup_printf("You were kicked from the group by %s.", esc);
                    g_free(esc);
                } else {
                    msg = g_strdup("You were kicked from the group.");
                }
                purple_conv_chat_write(
                    PURPLE_CONV_CHAT(conv), "", msg,
                    PURPLE_MESSAGE_SYSTEM | PURPLE_MESSAGE_ERROR, time(NULL));
                g_free(msg);
                serv_got_chat_left(ctx->gc, chat_id);
            }
            g_hash_table_remove(ctx->group_peers, GUINT_TO_POINTER(group_number));
            g_hash_table_remove(ctx->new_joins, GUINT_TO_POINTER(group_number));
            tox_group_leave(tox, group_number, NULL, 0, NULL);
            toxprpl_schedule_save(ctx);
            return;
        }
        /* Defer the notice to peer_exit so the kick is announced only once. */
        if (target != NULL) {
            g_free(target->kick_reason);
            if (source != NULL && source->display_name != NULL) {
                target->kick_reason = g_strdup_printf("Kicked by %s", source->display_name);
            } else {
                target->kick_reason = g_strdup("Kicked");
            }
        }
        return;
    }

    if (conv == NULL) {
        return;
    }
    if (source == NULL || target == NULL || !target->in_chat || target->display_name == NULL) {
        refresh_all_peer_roles(tox, conv, group_number, peers);
        return;
    }
    Tox_Group_Role role = TOX_GROUP_ROLE_USER;
    if (mod_type == TOX_GROUP_MOD_EVENT_OBSERVER) {
        role = TOX_GROUP_ROLE_OBSERVER;
    } else if (mod_type == TOX_GROUP_MOD_EVENT_MODERATOR) {
        role = TOX_GROUP_ROLE_MODERATOR;
    }
    purple_conv_chat_user_set_flags(
        PURPLE_CONV_CHAT(conv), target->display_name, purple_flags_for_role(role));
}

void toxprpl_register_group_callbacks(Tox *tox)
{
    tox_callback_group_self_join(tox, on_group_self_join);
    tox_callback_group_join_fail(tox, toxprpl_on_group_join_fail);
    tox_callback_group_moderation(tox, toxprpl_on_group_moderation);
    tox_callback_group_peer_join(tox, toxprpl_on_group_peer_join);
    tox_callback_group_peer_exit(tox, toxprpl_on_group_peer_exit);
    tox_callback_group_peer_name(tox, toxprpl_on_group_peer_name);
    tox_callback_group_topic(tox, toxprpl_on_group_topic);
    tox_callback_group_message(tox, toxprpl_on_group_message);
    tox_callback_group_invite(tox, on_group_invite);
}

GList *toxprpl_chat_info(PurpleConnection *gc)
{
    (void)gc;
    GList *list = NULL;

    struct proto_chat_entry *entry = g_new0(struct proto_chat_entry, 1);
    entry->label = "_Chat ID (64 hex or blank to create):";
    entry->identifier = "chat_id";
    entry->required = FALSE;
    list = g_list_append(list, entry);

    entry = g_new0(struct proto_chat_entry, 1);
    entry->label = "_Name (when creating):";
    entry->identifier = "name";
    entry->required = FALSE;
    list = g_list_append(list, entry);

    entry = g_new0(struct proto_chat_entry, 1);
    entry->label = "_Password:";
    entry->identifier = "password";
    entry->required = FALSE;
    entry->secret = TRUE;
    list = g_list_append(list, entry);

    entry = g_new0(struct proto_chat_entry, 1);
    entry->label = "Pri_vacy (private or public):";
    entry->identifier = "privacy";
    entry->required = FALSE;
    list = g_list_append(list, entry);

    return list;
}

GHashTable *toxprpl_chat_info_defaults(PurpleConnection *gc, const char *chat_name)
{
    (void)gc;
    GHashTable *defaults = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, g_free);
    g_hash_table_insert(defaults, (gpointer)"privacy", g_strdup("private"));
    if (chat_name != NULL && chat_name[0] != '\0') {
        char norm[TOXPRPL_CHAT_ID_HEX_LEN + 1];
        if (toxprpl_normalize_hex_id(chat_name, norm, sizeof(norm))
            && strlen(norm) == TOXPRPL_CHAT_ID_HEX_LEN) {
            g_hash_table_insert(defaults, (gpointer)"chat_id", g_strdup(norm));
        } else {
            g_hash_table_insert(defaults, (gpointer)"name", g_strdup(chat_name));
        }
    }
    return defaults;
}

char *toxprpl_get_chat_name(GHashTable *components)
{
    /* Use the chat ID: conversations are named after it. */
    const char *chat_id = (const char *)g_hash_table_lookup(components, "chat_id");
    char norm[TOXPRPL_CHAT_ID_HEX_LEN + 1];
    if (chat_id != NULL && toxprpl_normalize_hex_id(chat_id, norm, sizeof(norm))
        && strlen(norm) == TOXPRPL_CHAT_ID_HEX_LEN) {
        return g_strdup(norm);
    }
    const char *name = (const char *)g_hash_table_lookup(components, "name");
    if (name != NULL && name[0] != '\0') {
        return g_strdup(name);
    }
    return g_strdup("Tox group");
}

void toxprpl_join_chat(PurpleConnection *gc, GHashTable *components)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || components == NULL) {
        return;
    }

    char *nick = self_nick_dup(ctx);
    const char *password = (const char *)g_hash_table_lookup(components, "password");
    const size_t pass_len = password != NULL ? strlen(password) : 0;

    const char *invite_hex = (const char *)g_hash_table_lookup(components, "invite_data");
    const char *invite_friend = (const char *)g_hash_table_lookup(components, "invite_friend");
    if (invite_hex != NULL && invite_friend != NULL) {
        const size_t data_len = strlen(invite_hex) / 2;
        uint8_t *data = (uint8_t *)g_malloc(data_len > 0 ? data_len : 1);
        if (toxprpl_hex_to_bytes(invite_hex, data, data_len)) {
            const Tox_Friend_Number fnum = toxprpl_find_friend(ctx, invite_friend);
            if (fnum == UINT32_MAX) {
                purple_notify_error(
                    gc, "Could not join group",
                    "Inviting friend is no longer on your friend list.", NULL);
                g_free(data);
                g_free(nick);
                return;
            }
            /* Accepting an invite to a group we're in gives back that group. */
            const uint32_t count = tox_group_get_group_list_size(ctx->tox);
            Tox_Group_Number *before = g_new(Tox_Group_Number, count > 0 ? count : 1);
            tox_group_get_group_list(ctx->tox, before);
            Tox_Err_Group_Invite_Accept err = TOX_ERR_GROUP_INVITE_ACCEPT_OK;
            const Tox_Group_Number gnum = tox_group_invite_accept(
                ctx->tox, fnum, data, data_len,
                (const uint8_t *)nick, strlen(nick),
                pass_len > 0 ? (const uint8_t *)password : NULL, pass_len, &err);
            bool known = false;
            for (uint32_t i = 0; i < count; ++i) {
                known = known || before[i] == gnum;
            }
            g_free(before);
            if (err == TOX_ERR_GROUP_INVITE_ACCEPT_OK) {
                if (!known) {
                    g_hash_table_add(ctx->new_joins, GUINT_TO_POINTER(gnum));
                }
                PurpleConversation *conv = ensure_chat_conv(ctx, gnum);
                register_self_in_group(ctx, conv, gnum);
                toxprpl_schedule_save(ctx);
            } else {
                purple_notify_error(gc, "Could not join group", "Failed to accept Tox group invite.", NULL);
            }
        }
        g_free(data);
        g_free(nick);
        return;
    }

    const char *chat_id_str = (const char *)g_hash_table_lookup(components, "chat_id");
    if (chat_id_str != NULL && chat_id_str[0] != '\0') {
        uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
        char norm[TOXPRPL_CHAT_ID_HEX_LEN + 1];
        if (!toxprpl_normalize_hex_id(chat_id_str, norm, sizeof(norm))
            || !toxprpl_hex_to_bytes(norm, chat_id, sizeof(chat_id))) {
            purple_notify_error(gc, "Invalid chat ID", "Chat ID must be 64 hexadecimal characters.", NULL);
            g_free(nick);
            return;
        }
        Tox_Err_Group_By_Id by_id_err = TOX_ERR_GROUP_BY_ID_OK;
        Tox_Group_Number gnum = tox_group_by_id(ctx->tox, chat_id, &by_id_err);
        /* Only join when not connected: joining drops all peers and reconnects. */
        if (by_id_err != TOX_ERR_GROUP_BY_ID_OK || !tox_group_is_connected(ctx->tox, gnum, NULL)) {
            Tox_Err_Group_Join err = TOX_ERR_GROUP_JOIN_OK;
            gnum = tox_group_join(
                ctx->tox, chat_id, (const uint8_t *)nick, strlen(nick),
                pass_len > 0 ? (const uint8_t *)password : NULL, pass_len, &err);
            if (err != TOX_ERR_GROUP_JOIN_OK) {
                purple_notify_error(gc, "Could not join group", "Joining Tox group failed.", NULL);
                g_free(nick);
                return;
            }
            if (by_id_err != TOX_ERR_GROUP_BY_ID_OK) {
                g_hash_table_add(ctx->new_joins, GUINT_TO_POINTER(gnum));
            }
        }
        PurpleConversation *conv = ensure_chat_conv(ctx, gnum);
        register_self_in_group(ctx, conv, gnum);
        toxprpl_schedule_save(ctx);
        g_free(nick);
        return;
    }

    const char *privacy_str = (const char *)g_hash_table_lookup(components, "privacy");
    Tox_Group_Privacy_State privacy = TOX_GROUP_PRIVACY_STATE_PRIVATE;
    if (!toxprpl_parse_group_privacy(privacy_str, &privacy)) {
        purple_notify_error(gc, "Invalid privacy", "Privacy must be private or public.", NULL);
        g_free(nick);
        return;
    }

    const char *group_name = (const char *)g_hash_table_lookup(components, "name");
    if (group_name == NULL || group_name[0] == '\0') {
        group_name = "Tox group";
    }
    if (pass_len > tox_group_max_password_length()) {
        char *msg = g_strdup_printf("Group passwords are at most %u bytes.", tox_group_max_password_length());
        purple_notify_error(gc, "Could not create group", msg, NULL);
        g_free(msg);
        g_free(nick);
        return;
    }
    Tox_Err_Group_New err = TOX_ERR_GROUP_NEW_OK;
    const Tox_Group_Number gnum = tox_group_new(
        ctx->tox, privacy,
        (const uint8_t *)group_name, strlen(group_name),
        (const uint8_t *)nick, strlen(nick), &err);
    if (err == TOX_ERR_GROUP_NEW_OK) {
        /* Don't keep a group without the password we were asked for: anyone could join it. */
        if (pass_len > 0 && !tox_group_set_password(ctx->tox, gnum, (const uint8_t *)password, pass_len, NULL)) {
            tox_group_leave(ctx->tox, gnum, NULL, 0, NULL);
            purple_notify_error(gc, "Could not create group", "Setting the group password failed.", NULL);
            g_free(nick);
            return;
        }
        PurpleConversation *conv = ensure_chat_conv(ctx, gnum);
        register_self_in_group(ctx, conv, gnum);
        toxprpl_schedule_save(ctx);
    } else {
        purple_notify_error(gc, "Could not create group", "Creating Tox group failed.", NULL);
    }
    g_free(nick);
}

void toxprpl_reject_chat(PurpleConnection *gc, GHashTable *components)
{
    (void)gc;
    (void)components;
}

void toxprpl_chat_leave(PurpleConnection *gc, int id)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || id <= 0) {
        return;
    }
    const Tox_Group_Number gnum = (Tox_Group_Number)(id - 1);
    /* Closing a tab disconnects while preserving group keys, role, and private-group access. */
    Tox_Err_Group_Disconnect err = TOX_ERR_GROUP_DISCONNECT_OK;
    if (tox_group_disconnect(ctx->tox, gnum, &err) && err == TOX_ERR_GROUP_DISCONNECT_OK) {
        toxprpl_schedule_save(ctx);
    }
    g_hash_table_remove(ctx->group_peers, GUINT_TO_POINTER(gnum));
}

int toxprpl_chat_send(
    PurpleConnection *gc, int id, const char *message, PurpleMessageFlags flags)
{
    (void)flags;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || id <= 0) {
        return -ENOTCONN;
    }
    const Tox_Group_Number gnum = (Tox_Group_Number)(id - 1);
    char *plain = purple_markup_strip_html(message);
    Tox_Message_Type type = TOX_MESSAGE_TYPE_NORMAL;
    const char *body = plain;
    if (g_str_has_prefix(plain, "/me ")) {
        type = TOX_MESSAGE_TYPE_ACTION;
        body = plain + 4;
    }

    const size_t max_len = tox_group_max_message_length();
    size_t remaining = strlen(body);
    const char *cursor = body;
    while (remaining > 0) {
        const size_t chunk = toxprpl_utf8_chunk_len(cursor, remaining, max_len);
        Tox_Err_Group_Send_Message err = TOX_ERR_GROUP_SEND_MESSAGE_OK;
        tox_group_send_message(ctx->tox, gnum, type, (const uint8_t *)cursor, chunk, &err);
        if (err != TOX_ERR_GROUP_SEND_MESSAGE_OK) {
            g_free(plain);
            return -EIO;
        }
        cursor += chunk;
        remaining -= chunk;
    }

    /* Echo our own message in the chat window. */
    char *self_nick = self_display_name_dup(ctx, gnum);
    serv_got_chat_in(gc, id, self_nick, PURPLE_MESSAGE_SEND, message, time(NULL));
    g_free(self_nick);
    g_free(plain);
    return 1;
}

void toxprpl_chat_invite(PurpleConnection *gc, int id, const char *message, const char *who)
{
    (void)message;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || id <= 0) {
        return;
    }
    const Tox_Friend_Number fnum = toxprpl_find_friend(ctx, who);
    if (fnum == UINT32_MAX) {
        return;
    }
    const Tox_Group_Number gnum = (Tox_Group_Number)(id - 1);
    tox_group_invite_friend(ctx->tox, gnum, fnum, NULL);
}

void toxprpl_set_chat_topic(PurpleConnection *gc, int id, const char *topic)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || id <= 0) {
        return;
    }
    const Tox_Group_Number gnum = (Tox_Group_Number)(id - 1);
    const char *text = topic != NULL ? topic : "";
    size_t len = strlen(text);
    const size_t max_len = tox_group_max_topic_length();
    if (len > max_len) {
        len = toxprpl_utf8_chunk_len(text, len, max_len);
    }
    Tox_Err_Group_Topic_Set err = TOX_ERR_GROUP_TOPIC_SET_OK;
    if (tox_group_set_topic(ctx->tox, gnum, (const uint8_t *)text, len, &err)
        && err == TOX_ERR_GROUP_TOPIC_SET_OK) {
        PurpleConversation *conv = find_active_chat(gc, id);
        if (conv != NULL) {
            char *self_nick = self_display_name_dup(ctx, gnum);
            purple_conv_chat_set_topic(PURPLE_CONV_CHAT(conv), self_nick, text);
            g_free(self_nick);
        }
    }
}

static PurpleCmdId g_leave_cmd_id = 0;

static PurpleCmdRet toxprpl_cmd_leave(
    PurpleConversation *conv, const gchar *cmd, gchar **args, gchar **error, void *data)
{
    (void)cmd;
    (void)data;
    PurpleConnection *gc = purple_conversation_get_gc(conv);
    Toxprpl_Context *ctx = gc != NULL
        ? (Toxprpl_Context *)purple_connection_get_protocol_data(gc)
        : NULL;
    PurpleConvChat *chat = PURPLE_CONV_CHAT(conv);
    const int id = chat != NULL ? purple_conv_chat_get_id(chat) : 0;
    if (ctx == NULL || ctx->tox == NULL || id <= 0) {
        if (error != NULL) {
            *error = g_strdup("Not connected to a Tox group.");
        }
        return PURPLE_CMD_RET_FAILED;
    }
    /* Toxcore reuses the group number of a tab that left. */
    if (purple_conv_chat_has_left(chat)) {
        if (error != NULL) {
            *error = g_strdup("This tab has left its group. Rejoin the group to leave it.");
        }
        return PURPLE_CMD_RET_FAILED;
    }
    const Tox_Group_Number gnum = (Tox_Group_Number)(id - 1);
    const char *part = (args != NULL && args[0] != NULL) ? args[0] : NULL;
    size_t part_len = part != NULL ? strlen(part) : 0;
    const size_t max_part = tox_group_max_part_length();
    if (part_len > max_part) {
        part_len = toxprpl_utf8_chunk_len(part, part_len, max_part);
    }
    /* On TOX_ERR_GROUP_LEAVE_FAIL_SEND the group is gone all the same. */
    if (!tox_group_leave(ctx->tox, gnum, part_len > 0 ? (const uint8_t *)part : NULL, part_len, NULL)) {
        if (error != NULL) {
            *error = g_strdup("Failed to leave Tox group.");
        }
        return PURPLE_CMD_RET_FAILED;
    }
    g_hash_table_remove(ctx->group_peers, GUINT_TO_POINTER(gnum));
    g_hash_table_remove(ctx->new_joins, GUINT_TO_POINTER(gnum));
    serv_got_chat_left(gc, id);
    toxprpl_schedule_save(ctx);
    return PURPLE_CMD_RET_OK;
}

void toxprpl_register_chat_commands(void)
{
    if (g_leave_cmd_id != 0) {
        return;
    }
    g_leave_cmd_id = purple_cmd_register(
        "leave", "s", PURPLE_CMD_P_PRPL,
        (PurpleCmdFlag)(PURPLE_CMD_FLAG_CHAT | PURPLE_CMD_FLAG_PRPL_ONLY | PURPLE_CMD_FLAG_ALLOW_WRONG_ARGS),
        TOXPRPL_PLUGIN_ID, toxprpl_cmd_leave,
        "leave [message]:  Permanently leave this Tox group and remove it from your profile.",
        NULL);
}

void toxprpl_unregister_chat_commands(void)
{
    if (g_leave_cmd_id != 0) {
        purple_cmd_unregister(g_leave_cmd_id);
        g_leave_cmd_id = 0;
    }
}

PurpleRoomlist *toxprpl_roomlist_get_list(PurpleConnection *gc)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || ctx->account == NULL) {
        return NULL;
    }
    PurpleRoomlist *list = purple_roomlist_new(ctx->account);
    GList *fields = NULL;
    fields = g_list_append(
        fields, purple_roomlist_field_new(PURPLE_ROOMLIST_FIELD_STRING, "Status", "status", FALSE));
    fields = g_list_append(
        fields, purple_roomlist_field_new(PURPLE_ROOMLIST_FIELD_STRING, "Chat ID", "chat_id", FALSE));
    fields = g_list_append(
        fields, purple_roomlist_field_new(PURPLE_ROOMLIST_FIELD_STRING, "Name", "name", TRUE));
    purple_roomlist_set_fields(list, fields);

    const uint32_t count = tox_group_get_group_list_size(ctx->tox);
    if (count > 0) {
        Tox_Group_Number *groups = g_new(Tox_Group_Number, count);
        tox_group_get_group_list(ctx->tox, groups);
        for (uint32_t i = 0; i < count; ++i) {
            uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
            if (!tox_group_get_chat_id(ctx->tox, groups[i], chat_id, NULL)) {
                continue;
            }
            char chat_id_hex[TOXPRPL_CHAT_ID_HEX_LEN + 1];
            toxprpl_bytes_to_hex(chat_id, sizeof(chat_id), chat_id_hex);
            char *name = group_name_dup(ctx->tox, groups[i]);
            const bool connected = tox_group_is_connected(ctx->tox, groups[i], NULL);

            PurpleRoomlistRoom *room = purple_roomlist_room_new(
                PURPLE_ROOMLIST_ROOMTYPE_ROOM, name, NULL);
            purple_roomlist_room_add_field(list, room, connected ? "Connected" : "Disconnected");
            purple_roomlist_room_add_field(list, room, chat_id_hex);
            purple_roomlist_room_add_field(list, room, name);
            purple_roomlist_room_add(list, room);
            g_free(name);
        }
        g_free(groups);
    }

    purple_roomlist_set_in_progress(list, FALSE);
    return list;
}

void toxprpl_roomlist_cancel(PurpleRoomlist *list)
{
    if (list != NULL) {
        purple_roomlist_set_in_progress(list, FALSE);
    }
}
