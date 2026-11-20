/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxirssi.h"

#include <string.h>

static void friend_free(gpointer data)
{
    Toxirssi_Friend *f = (Toxirssi_Friend *)data;
    g_free(f->raw_name);
    g_free(f->display_nick);
    g_free(f->status_message);
    g_free(f);
}

static void friend_req_free(gpointer data)
{
    Toxirssi_Friend_Req *req = (Toxirssi_Friend_Req *)data;
    g_free(req->message);
    g_free(req);
}

void toxirssi_friends_init_server(TOX_SERVER_REC *server)
{
    server->friends = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, friend_free);
    server->friend_reqs = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, friend_req_free);
    server->next_friend_req_id = 1;
}

void toxirssi_friends_deinit_server(TOX_SERVER_REC *server)
{
    if (server->friends != NULL) {
        g_hash_table_destroy(server->friends);
        server->friends = NULL;
    }
    if (server->friend_reqs != NULL) {
        g_hash_table_destroy(server->friend_reqs);
        server->friend_reqs = NULL;
    }
}

static char *read_friend_name(const Tox *tox, Tox_Friend_Number num)
{
    Tox_Err_Friend_Query err = TOX_ERR_FRIEND_QUERY_OK;
    const size_t size = tox_friend_get_name_size(tox, num, &err);
    if (err != TOX_ERR_FRIEND_QUERY_OK || size == 0) {
        return g_strdup("");
    }
    uint8_t *buf = (uint8_t *)g_malloc(size);
    if (!tox_friend_get_name(tox, num, buf, size, &err) || err != TOX_ERR_FRIEND_QUERY_OK) {
        g_free(buf);
        return g_strdup("");
    }
    char *clean = toxirssi_sanitize_text(buf, size, false);
    g_free(buf);
    return clean;
}

static char *read_friend_status_msg(const Tox *tox, Tox_Friend_Number num)
{
    Tox_Err_Friend_Query err = TOX_ERR_FRIEND_QUERY_OK;
    const size_t size = tox_friend_get_status_message_size(tox, num, &err);
    if (err != TOX_ERR_FRIEND_QUERY_OK || size == 0) {
        return g_strdup("");
    }
    uint8_t *buf = (uint8_t *)g_malloc(size);
    if (!tox_friend_get_status_message(tox, num, buf, size, &err)
        || err != TOX_ERR_FRIEND_QUERY_OK) {
        g_free(buf);
        return g_strdup("");
    }
    char *clean = toxirssi_sanitize_text(buf, size, false);
    g_free(buf);
    return clean;
}

static Toxirssi_Friend *ensure_friend_record(TOX_SERVER_REC *server, Tox_Friend_Number num)
{
    Toxirssi_Friend *f = (Toxirssi_Friend *)g_hash_table_lookup(
        server->friends, GUINT_TO_POINTER(num));
    if (f != NULL) {
        return f;
    }
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    if (!tox_friend_get_public_key(server->tox, num, pk, NULL)) {
        return NULL;
    }
    f = g_new0(Toxirssi_Friend, 1);
    f->friend_number = num;
    memcpy(f->pubkey, pk, TOX_PUBLIC_KEY_SIZE);
    toxirssi_bytes_to_hex(pk, TOX_PUBLIC_KEY_SIZE, f->pubkey_hex);
    f->raw_name = read_friend_name(server->tox, num);
    f->status_message = read_friend_status_msg(server->tox, num);
    f->connection = tox_friend_get_connection_status(server->tox, num, NULL);
    f->user_status = tox_friend_get_status(server->tox, num, NULL);
    f->typing = tox_friend_get_typing(server->tox, num, NULL);
    g_hash_table_insert(server->friends, GUINT_TO_POINTER(num), f);
    return f;
}

static bool has_friend_with_pubkey(const TOX_SERVER_REC *server, const char *pubkey_hex)
{
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->friends);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        const Toxirssi_Friend *f = (const Toxirssi_Friend *)val;
        if (g_ascii_strcasecmp(f->pubkey_hex, pubkey_hex) == 0) {
            return true;
        }
    }
    return false;
}

static QUERY_REC *find_query_for_friend(TOX_SERVER_REC *server, const Toxirssi_Friend *f)
{
    for (GSList *it = server->queries; it != NULL; it = it->next) {
        QUERY_REC *q = (QUERY_REC *)it->data;
        if (q->address != NULL && g_ascii_strcasecmp(q->address, f->pubkey_hex) == 0) {
            return q;
        }
    }
    if (f->display_nick != NULL) {
        for (GSList *it = server->queries; it != NULL; it = it->next) {
            QUERY_REC *q = (QUERY_REC *)it->data;
            if (q->address == NULL && g_ascii_strcasecmp(q->name, f->display_nick) == 0) {
                return q;
            }
        }
    }
    return NULL;
}

void toxirssi_friends_reconcile(TOX_SERVER_REC *server)
{
    if (server == NULL || server->friends == NULL) {
        return;
    }
    const guint count = g_hash_table_size(server->friends);
    if (count == 0) {
        return;
    }

    Toxirssi_Friend **list = g_new(Toxirssi_Friend *, count);
    Toxirssi_Name_Entry *entries = g_new0(Toxirssi_Name_Entry, count);
    char **bases = g_new(char *, count);
    QUERY_REC **matched_queries = g_new0(QUERY_REC *, count);

    GHashTableIter iter;
    gpointer val = NULL;
    guint idx = 0;
    g_hash_table_iter_init(&iter, server->friends);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Friend *f = (Toxirssi_Friend *)val;
        char fallback[16];
        g_snprintf(fallback, sizeof(fallback), "tox-%.8s", f->pubkey_hex);
        list[idx] = f;
        bases[idx] = toxirssi_sanitize_nick(f->raw_name, fallback);
        entries[idx].raw_name = bases[idx];
        entries[idx].key_hex = f->pubkey_hex;
        entries[idx].id = f->friend_number;
        entries[idx].allow_reserved = false;
        matched_queries[idx] = find_query_for_friend(server, f);
        ++idx;
    }

    /*
     * Reserve server->nick so a friend never shares our nick. Irssi's
     * fe-messages.c treats an incoming private message with nick == server->nick
     * as our own bouncer echo. Also reserve names of open queries pinned to a
     * different or removed public key so a new friend cannot reuse them, and
     * reserve bare 64- or 76-hex names so they cannot collide with key lookups.
     */
    GPtrArray *reserved = g_ptr_array_new_with_free_func(g_free);
    if (server->nick != NULL && server->nick[0] != '\0') {
        g_ptr_array_add(reserved, g_utf8_make_valid(server->nick, -1));
    }
    for (guint i = 0; i < count; ++i) {
        char norm[TOXIRSSI_ADDRESS_HEX_LEN + 1];
        if (toxirssi_normalize_hex_id(bases[i], norm, sizeof(norm))) {
            const size_t nlen = strlen(norm);
            if (nlen == TOXIRSSI_PUBLIC_KEY_HEX_LEN || nlen == TOXIRSSI_ADDRESS_HEX_LEN) {
                g_ptr_array_add(reserved, g_strdup(bases[i]));
            }
        }
    }
    for (GSList *it = server->queries; it != NULL; it = it->next) {
        const QUERY_REC *q = (const QUERY_REC *)it->data;
        if (!q->destroying && q->name != NULL && q->name[0] != '\0'
            && q->address != NULL && q->address[0] != '\0'
            && !has_friend_with_pubkey(server, q->address)) {
            g_ptr_array_add(reserved, g_utf8_make_valid(q->name, -1));
        }
    }
    toxirssi_reconcile_names(
        entries, count, (const char *const *)reserved->pdata, reserved->len);
    g_ptr_array_free(reserved, TRUE);

    char **new_nicks = g_new0(char *, count);
    char **pks = g_new0(char *, count);
    bool *changed = g_new0(bool, count);
    for (guint i = 0; i < count; ++i) {
        Toxirssi_Friend *f = list[i];
        changed[i] = f->display_nick != NULL
            && strcmp(f->display_nick, entries[i].display_name) != 0;
        g_free(f->display_nick);
        f->display_nick = entries[i].display_name;
        entries[i].display_name = NULL;
        if (matched_queries[i] != NULL) {
            new_nicks[i] = g_strdup(f->display_nick);
            pks[i] = g_strdup(f->pubkey_hex);
        }
        g_free(bases[i]);
    }
    g_free(bases);
    g_free(entries);
    g_free(list);

    server_ref(SERVER(server));
    for (guint i = 0; i < count; ++i) {
        QUERY_REC *q = matched_queries[i];
        if (q != NULL && toxirssi_server_alive(server)
            && g_slist_find(server->queries, q) != NULL && !q->destroying) {
            if (q->address == NULL
                || (g_ascii_strcasecmp(q->address, pks[i]) == 0
                    && strcmp(q->address, pks[i]) != 0)) {
                query_change_address(q, pks[i]);
            }
            if (toxirssi_server_alive(server)
                && g_slist_find(server->queries, q) != NULL && !q->destroying
                && q->address != NULL && g_ascii_strcasecmp(q->address, pks[i]) == 0
                && (changed[i] || strcmp(q->name, new_nicks[i]) != 0)) {
                query_change_nick(q, new_nicks[i]);
            }
        }
        g_free(new_nicks[i]);
        g_free(pks[i]);
    }
    server_unref(SERVER(server));

    g_free(changed);
    g_free(pks);
    g_free(new_nicks);
    g_free(matched_queries);
}

void toxirssi_friends_sync(TOX_SERVER_REC *server)
{
    if (server == NULL || server->tox == NULL || server->friends == NULL) {
        return;
    }
    GArray *went_online = NULL;
    GArray *went_offline = NULL;
    const size_t count = tox_self_get_friend_list_size(server->tox);
    if (count > 0) {
        Tox_Friend_Number *nums = g_new(Tox_Friend_Number, count);
        Tox_Err_Self_Get_Friend_List err = TOX_ERR_SELF_GET_FRIEND_LIST_OK;
        if (tox_self_get_friend_list(server->tox, nums, count, &err)
            && err == TOX_ERR_SELF_GET_FRIEND_LIST_OK) {
            for (size_t i = 0; i < count; ++i) {
                const bool existed = g_hash_table_contains(
                    server->friends, GUINT_TO_POINTER(nums[i]));
                Toxirssi_Friend *f = ensure_friend_record(server, nums[i]);
                if (f != NULL) {
                    const Tox_Connection prev = f->connection;
                    g_free(f->raw_name);
                    f->raw_name = read_friend_name(server->tox, nums[i]);
                    g_free(f->status_message);
                    f->status_message = read_friend_status_msg(server->tox, nums[i]);
                    f->connection = tox_friend_get_connection_status(server->tox, nums[i], NULL);
                    f->user_status = tox_friend_get_status(server->tox, nums[i], NULL);
                    if (existed && prev == TOX_CONNECTION_NONE
                        && f->connection != TOX_CONNECTION_NONE) {
                        if (went_online == NULL) {
                            went_online = g_array_new(FALSE, FALSE, sizeof(Tox_Friend_Number));
                        }
                        g_array_append_val(went_online, nums[i]);
                    } else if (existed && prev != TOX_CONNECTION_NONE
                        && f->connection == TOX_CONNECTION_NONE) {
                        f->typing = false;
                        if (went_offline == NULL) {
                            went_offline = g_array_new(FALSE, FALSE, sizeof(Tox_Friend_Number));
                        }
                        g_array_append_val(went_offline, nums[i]);
                    }
                }
            }
        }
        g_free(nums);
    }
    server_ref(SERVER(server));
    toxirssi_friends_reconcile(server);
    if (went_online != NULL) {
        for (guint i = 0; i < went_online->len && toxirssi_server_alive(server); ++i) {
            toxirssi_ft_on_friend_online(server, g_array_index(went_online, Tox_Friend_Number, i));
        }
        g_array_free(went_online, TRUE);
    }
    if (went_offline != NULL) {
        for (guint i = 0; i < went_offline->len && toxirssi_server_alive(server); ++i) {
            toxirssi_ft_on_friend_offline(
                server, g_array_index(went_offline, Tox_Friend_Number, i));
        }
        g_array_free(went_offline, TRUE);
    }
    server_unref(SERVER(server));
}

Toxirssi_Friend *toxirssi_friend_get(TOX_SERVER_REC *server, Tox_Friend_Number num)
{
    if (server == NULL || server->friends == NULL) {
        return NULL;
    }
    Toxirssi_Friend *f = (Toxirssi_Friend *)g_hash_table_lookup(
        server->friends, GUINT_TO_POINTER(num));
    if (f == NULL && server->tox != NULL) {
        f = ensure_friend_record(server, num);
        if (f != NULL) {
            server_ref(SERVER(server));
            toxirssi_friends_reconcile(server);
            f = (toxirssi_server_alive(server) && server->friends != NULL)
                ? (Toxirssi_Friend *)g_hash_table_lookup(server->friends, GUINT_TO_POINTER(num))
                : NULL;
            server_unref(SERVER(server));
        }
    }
    return f;
}

const char *toxirssi_friend_label(TOX_SERVER_REC *server, Tox_Friend_Number num)
{
    Toxirssi_Friend *f = toxirssi_friend_get(server, num);
    if (f != NULL && f->display_nick != NULL) {
        return f->display_nick;
    }
    return "unknown";
}

Toxirssi_Friend *toxirssi_friend_resolve(
    TOX_SERVER_REC *server, const char *spec, bool *ambiguous_out)
{
    if (ambiguous_out != NULL) {
        *ambiguous_out = false;
    }
    if (server == NULL || server->friends == NULL || spec == NULL || spec[0] == '\0') {
        return NULL;
    }

    char norm[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    const bool is_hex = toxirssi_normalize_hex_id(spec, norm, sizeof(norm));
    const size_t norm_len = is_hex ? strlen(norm) : 0;

    if (is_hex && (norm_len == TOXIRSSI_PUBLIC_KEY_HEX_LEN
            || norm_len == TOXIRSSI_ADDRESS_HEX_LEN)) {
        norm[TOXIRSSI_PUBLIC_KEY_HEX_LEN] = '\0';
        GHashTableIter iter;
        gpointer val = NULL;
        g_hash_table_iter_init(&iter, server->friends);
        while (g_hash_table_iter_next(&iter, NULL, &val)) {
            Toxirssi_Friend *f = (Toxirssi_Friend *)val;
            if (strcmp(f->pubkey_hex, norm) == 0) {
                return f;
            }
        }
        return NULL;
    }

    char *valid_spec = g_utf8_make_valid(spec, -1);
    char *spec_fold = g_utf8_casefold(valid_spec, -1);
    g_free(valid_spec);
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->friends);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Friend *f = (Toxirssi_Friend *)val;
        if (f->display_nick == NULL) {
            continue;
        }
        char *nick_fold = g_utf8_casefold(f->display_nick, -1);
        const bool match = strcmp(nick_fold, spec_fold) == 0;
        g_free(nick_fold);
        if (match) {
            g_free(spec_fold);
            return f;
        }
    }
    g_free(spec_fold);

    if (is_hex && norm_len >= 8 && norm_len < TOXIRSSI_PUBLIC_KEY_HEX_LEN) {
        Toxirssi_Friend *found = NULL;
        g_hash_table_iter_init(&iter, server->friends);
        while (g_hash_table_iter_next(&iter, NULL, &val)) {
            Toxirssi_Friend *f = (Toxirssi_Friend *)val;
            if (strncmp(f->pubkey_hex, norm, norm_len) == 0) {
                if (found != NULL) {
                    if (ambiguous_out != NULL) {
                        *ambiguous_out = true;
                    }
                    return NULL;
                }
                found = f;
            }
        }
        return found;
    }

    return NULL;
}

QUERY_REC *toxirssi_query_create(const char *server_tag, const char *nick, int automatic)
{
    g_return_val_if_fail(nick != NULL, NULL);

    TOX_SERVER_REC *server = server_tag != NULL ? TOX_SERVER(server_find_tag(server_tag)) : NULL;
    Toxirssi_Friend *f = server != NULL ? toxirssi_friend_resolve(server, nick, NULL) : NULL;

    QUERY_REC *rec = g_new0(QUERY_REC, 1);
    rec->chat_type = TOX_PROTOCOL;
    rec->name = g_strdup((f != NULL && f->display_nick != NULL) ? f->display_nick : nick);
    rec->server_tag = g_strdup(server_tag);
    if (f != NULL) {
        rec->address = g_strdup(f->pubkey_hex);
    }
    query_init(rec, automatic);
    return rec;
}

QUERY_REC *toxirssi_query_find(SERVER_REC *raw_server, const char *nick)
{
    TOX_SERVER_REC *server = TOX_SERVER(raw_server);
    if (server == NULL || nick == NULL || nick[0] == '\0') {
        return NULL;
    }
    Toxirssi_Friend *f = toxirssi_friend_resolve(server, nick, NULL);
    if (f != NULL) {
        return find_query_for_friend(server, f);
    }
    for (GSList *it = server->queries; it != NULL; it = it->next) {
        QUERY_REC *q = (QUERY_REC *)it->data;
        if (g_ascii_strcasecmp(q->name, nick) == 0) {
            return q;
        }
    }
    return NULL;
}

static void drop_friend_req_by_pk(TOX_SERVER_REC *server, const uint8_t pk[TOX_PUBLIC_KEY_SIZE])
{
    if (server->friend_reqs == NULL) {
        return;
    }
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->friend_reqs);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Friend_Req *req = (Toxirssi_Friend_Req *)val;
        if (memcmp(req->pubkey, pk, TOX_PUBLIC_KEY_SIZE) == 0) {
            g_hash_table_iter_remove(&iter);
        }
    }
}

bool toxirssi_friend_add(TOX_SERVER_REC *server, const char *id_str, const char *message)
{
    if (!toxirssi_server_alive(server) || id_str == NULL) {
        return false;
    }
    char norm[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    if (!toxirssi_normalize_hex_id(id_str, norm, sizeof(norm))) {
        toxirssi_error(server, NULL,
            "Invalid Tox ID; expected 76 hex chars (Tox ID) or 64 hex chars (public key).");
        return false;
    }
    const size_t len = strlen(norm);
    Tox_Err_Friend_Add err = TOX_ERR_FRIEND_ADD_OK;
    Tox_Friend_Number num = UINT32_MAX;
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];

    if (len == TOXIRSSI_ADDRESS_HEX_LEN) {
        if (!toxirssi_address_is_valid(norm)) {
            toxirssi_error(server, NULL, "Invalid Tox ID checksum.");
            return false;
        }
        uint8_t addr[TOX_ADDRESS_SIZE];
        toxirssi_hex_to_bytes(norm, addr, sizeof(addr));
        memcpy(pk, addr, TOX_PUBLIC_KEY_SIZE);

        const char *raw_msg = (message != NULL && message[0] != '\0')
            ? message
            : settings_get_str("tox_default_request_message");
        if (raw_msg == NULL || raw_msg[0] == '\0') {
            raw_msg = "Hi, please add me on Tox.";
        }
        const size_t mlen = toxirssi_utf8_chunk_len(
            raw_msg, strlen(raw_msg), TOX_MAX_FRIEND_REQUEST_LENGTH);
        num = tox_friend_add(server->tox, addr, (const uint8_t *)raw_msg, mlen, &err);
    } else if (len == TOXIRSSI_PUBLIC_KEY_HEX_LEN) {
        toxirssi_hex_to_bytes(norm, pk, sizeof(pk));
        num = tox_friend_add_norequest(server->tox, pk, &err);
    } else {
        toxirssi_error(server, NULL,
            "Invalid Tox ID length (%zu); expected 76 or 64 hex chars.", len);
        return false;
    }

    if (err == TOX_ERR_FRIEND_ADD_SET_NEW_NOSPAM) {
        drop_friend_req_by_pk(server, pk);
        toxirssi_schedule_save(server);
        toxirssi_notice(server, NULL,
            "Updated nospam and resent friend request for %.8s.", norm);
        return true;
    }
    if (err == TOX_ERR_FRIEND_ADD_ALREADY_SENT) {
        drop_friend_req_by_pk(server, pk);
        toxirssi_notice(server, NULL, "Friend %.8s is already on your friend list.", norm);
        return true;
    }
    if (err != TOX_ERR_FRIEND_ADD_OK || num == UINT32_MAX) {
        const char *reason = "unknown error";
        if (err == TOX_ERR_FRIEND_ADD_OWN_KEY) {
            reason = "cannot add your own Tox ID";
        } else if (err == TOX_ERR_FRIEND_ADD_BAD_CHECKSUM) {
            reason = "bad checksum";
        } else if (err == TOX_ERR_FRIEND_ADD_TOO_LONG) {
            reason = "request message is too long";
        } else if (err == TOX_ERR_FRIEND_ADD_NO_MESSAGE) {
            reason = "request message is empty";
        } else if (err == TOX_ERR_FRIEND_ADD_MALLOC) {
            reason = "out of memory";
        }
        toxirssi_error(server, NULL, "Could not add friend: %s.", reason);
        return false;
    }

    drop_friend_req_by_pk(server, pk);
    (void)ensure_friend_record(server, num);
    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    toxirssi_friends_reconcile(server);
    if (toxirssi_server_alive(server)) {
        Toxirssi_Friend *f = (Toxirssi_Friend *)g_hash_table_lookup(
            server->friends, GUINT_TO_POINTER(num));
        toxirssi_notice(server, NULL,
            len == TOXIRSSI_ADDRESS_HEX_LEN
                ? "Sent friend request to %s (%s)."
                : "Added friend %s (%s) without sending a request.",
            f != NULL ? f->display_nick : norm,
            f != NULL ? f->pubkey_hex : norm);
    }
    server_unref(SERVER(server));
    return true;
}

bool toxirssi_friend_remove(TOX_SERVER_REC *server, const char *spec)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    bool ambiguous = false;
    Toxirssi_Friend *f = toxirssi_friend_resolve(server, spec, &ambiguous);
    if (f == NULL) {
        toxirssi_error(server, NULL,
            ambiguous ? "Ambiguous friend prefix '%s'." : "Unknown friend '%s'.",
            spec != NULL ? spec : "");
        return false;
    }
    const Tox_Friend_Number num = f->friend_number;
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    memcpy(pk, f->pubkey, TOX_PUBLIC_KEY_SIZE);
    char pk_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    memcpy(pk_hex, f->pubkey_hex, sizeof(pk_hex));
    char *label = g_strdup(f->display_nick);
    QUERY_REC *open_query = find_query_for_friend(server, f);

    toxirssi_ft_cancel_friend(server, num);
    Tox_Err_Friend_Delete err = TOX_ERR_FRIEND_DELETE_OK;
    if (!tox_friend_delete(server->tox, num, &err) || err != TOX_ERR_FRIEND_DELETE_OK) {
        toxirssi_error(server, NULL, "Failed to remove friend %s.", label);
        g_free(label);
        return false;
    }
    toxirssi_groups_drop_invites_for_friend(server, pk);
    g_hash_table_remove(server->friends, GUINT_TO_POINTER(num));
    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    if (open_query != NULL && g_slist_find(server->queries, open_query) != NULL
        && !open_query->destroying && open_query->address == NULL) {
        query_change_address(open_query, pk_hex);
    }
    if (toxirssi_server_alive(server)) {
        toxirssi_friends_reconcile(server);
    }
    if (toxirssi_server_alive(server)) {
        toxirssi_notice(server, NULL, "Removed friend %s.", label);
    }
    server_unref(SERVER(server));
    g_free(label);
    return true;
}

static Toxirssi_Friend_Req *resolve_friend_req(
    TOX_SERVER_REC *server, const char *spec, bool *ambiguous_out)
{
    *ambiguous_out = false;
    if (server->friend_reqs == NULL || spec == NULL || spec[0] == '\0') {
        return NULL;
    }
    uint32_t id = 0;
    if (toxirssi_parse_u32(spec, &id)) {
        Toxirssi_Friend_Req *req = (Toxirssi_Friend_Req *)g_hash_table_lookup(
            server->friend_reqs, GUINT_TO_POINTER(id));
        if (req != NULL) {
            return req;
        }
    }
    char norm[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    if (!toxirssi_normalize_hex_id(spec, norm, sizeof(norm))) {
        return NULL;
    }
    const size_t nlen = strlen(norm);
    if (nlen < 8) {
        return NULL;
    }
    Toxirssi_Friend_Req *found = NULL;
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->friend_reqs);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Friend_Req *req = (Toxirssi_Friend_Req *)val;
        if (strncmp(req->pubkey_hex, norm, nlen) == 0) {
            if (nlen == TOXIRSSI_PUBLIC_KEY_HEX_LEN) {
                return req;
            }
            if (found != NULL) {
                *ambiguous_out = true;
                return NULL;
            }
            found = req;
        }
    }
    return found;
}

bool toxirssi_friend_accept(TOX_SERVER_REC *server, const char *spec)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    bool ambiguous = false;
    Toxirssi_Friend_Req *req = resolve_friend_req(server, spec, &ambiguous);
    if (req == NULL) {
        toxirssi_error(server, NULL,
            ambiguous ? "Ambiguous request '%s'." : "No pending friend request '%s'.",
            spec != NULL ? spec : "");
        return false;
    }
    char pk_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    memcpy(pk_hex, req->pubkey_hex, sizeof(pk_hex));
    return toxirssi_friend_add(server, pk_hex, NULL);
}

bool toxirssi_friend_decline(TOX_SERVER_REC *server, const char *spec)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    bool ambiguous = false;
    Toxirssi_Friend_Req *req = resolve_friend_req(server, spec, &ambiguous);
    if (req == NULL) {
        toxirssi_error(server, NULL,
            ambiguous ? "Ambiguous request '%s'." : "No pending friend request '%s'.",
            spec != NULL ? spec : "");
        return false;
    }
    const uint32_t id = req->id;
    char pk_short[9];
    g_snprintf(pk_short, sizeof(pk_short), "%.8s", req->pubkey_hex);
    g_hash_table_remove(server->friend_reqs, GUINT_TO_POINTER(id));
    toxirssi_notice(server, NULL, "Declined friend request #%u (%s).", id, pk_short);
    return true;
}

static gint compare_friends(gconstpointer a, gconstpointer b)
{
    const Toxirssi_Friend *fa = (const Toxirssi_Friend *)a;
    const Toxirssi_Friend *fb = (const Toxirssi_Friend *)b;
    const bool oa = fa->connection != TOX_CONNECTION_NONE;
    const bool ob = fb->connection != TOX_CONNECTION_NONE;
    if (oa != ob) {
        return oa ? -1 : 1;
    }
    return g_ascii_strcasecmp(
        fa->display_nick != NULL ? fa->display_nick : "",
        fb->display_nick != NULL ? fb->display_nick : "");
}

void toxirssi_friends_print_list(TOX_SERVER_REC *server)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    GList *list = g_hash_table_get_values(server->friends);
    if (list == NULL) {
        toxirssi_notice(server, NULL, "No Tox friends yet. Use /tox add <tox-id>.");
        return;
    }
    list = g_list_sort(list, compare_friends);
    const guint count = g_list_length(list);
    Tox_Friend_Number *nums = g_new(Tox_Friend_Number, count);
    guint idx = 0;
    for (GList *it = list; it != NULL; it = it->next) {
        nums[idx++] = ((const Toxirssi_Friend *)it->data)->friend_number;
    }
    g_list_free(list);

    server_ref(SERVER(server));
    toxirssi_notice(server, NULL, "Friends (%u):", count);
    for (guint i = 0; i < count && toxirssi_server_alive(server); ++i) {
        const Toxirssi_Friend *f = (const Toxirssi_Friend *)g_hash_table_lookup(
            server->friends, GUINT_TO_POINTER(nums[i]));
        if (f == NULL) {
            continue;
        }
        const char *state = f->connection == TOX_CONNECTION_NONE
            ? "offline"
            : toxirssi_status_name(f->user_status);
        const char *smsg = (f->status_message != NULL && f->status_message[0] != '\0')
            ? f->status_message
            : "";
        if (f->connection == TOX_CONNECTION_NONE) {
            toxirssi_notice(server, NULL, "  %s [offline] %.8s%s%s",
                f->display_nick, f->pubkey_hex, smsg[0] != '\0' ? " - " : "", smsg);
        } else {
            toxirssi_notice(server, NULL, "  %s [%s/%s] %.8s%s%s",
                f->display_nick, state, toxirssi_connection_name(f->connection),
                f->pubkey_hex, smsg[0] != '\0' ? " - " : "", smsg);
        }
    }
    server_unref(SERVER(server));
    g_free(nums);
}

static gint compare_req_ids(gconstpointer a, gconstpointer b)
{
    const guint ia = GPOINTER_TO_UINT(a);
    const guint ib = GPOINTER_TO_UINT(b);
    return ia < ib ? -1 : (ia > ib ? 1 : 0);
}

void toxirssi_friend_requests_print(TOX_SERVER_REC *server)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    GList *ids = g_hash_table_get_keys(server->friend_reqs);
    if (ids == NULL) {
        toxirssi_notice(server, NULL, "No pending friend requests.");
        return;
    }
    ids = g_list_sort(ids, compare_req_ids);
    server_ref(SERVER(server));
    for (GList *it = ids; it != NULL && toxirssi_server_alive(server); it = it->next) {
        const Toxirssi_Friend_Req *req = (const Toxirssi_Friend_Req *)g_hash_table_lookup(
            server->friend_reqs, it->data);
        if (req == NULL) {
            continue;
        }
        toxirssi_notice(server, NULL, "  #%u %s: %s", req->id, req->pubkey_hex, req->message);
    }
    server_unref(SERVER(server));
    g_list_free(ids);
}

bool toxirssi_friend_send(
    TOX_SERVER_REC *server, const char *target, const char *msg, Tox_Message_Type type)
{
    if (!toxirssi_server_alive(server) || target == NULL || msg == NULL || msg[0] == '\0') {
        return false;
    }
    bool ambiguous = false;
    Toxirssi_Friend *f = toxirssi_friend_resolve(server, target, &ambiguous);
    if (f == NULL) {
        toxirssi_error(server, NULL,
            ambiguous ? "Ambiguous friend '%s'." : "Unknown Tox friend '%s'.", target);
        return false;
    }
    for (GSList *it = server->queries; it != NULL; it = it->next) {
        const QUERY_REC *q = (const QUERY_REC *)it->data;
        if (!q->destroying && q->name != NULL
            && g_ascii_strcasecmp(q->name, target) == 0
            && q->address != NULL && q->address[0] != '\0'
            && g_ascii_strcasecmp(q->address, f->pubkey_hex) != 0) {
            toxirssi_error(server, NULL,
                "Refusing to send to '%s': open query belongs to a different public key (%s).",
                target, q->address);
            return false;
        }
    }

    char **chunks = toxirssi_split_message(msg, TOX_MAX_MESSAGE_LENGTH);
    bool ok = true;
    for (size_t i = 0; chunks[i] != NULL; ++i) {
        Tox_Err_Friend_Send_Message err = TOX_ERR_FRIEND_SEND_MESSAGE_OK;
        (void)tox_friend_send_message(
            server->tox, f->friend_number, type,
            (const uint8_t *)chunks[i], strlen(chunks[i]), &err);
        if (err != TOX_ERR_FRIEND_SEND_MESSAGE_OK) {
            const char *reason = "send failed";
            if (err == TOX_ERR_FRIEND_SEND_MESSAGE_FRIEND_NOT_CONNECTED) {
                reason = "friend is offline";
            } else if (err == TOX_ERR_FRIEND_SEND_MESSAGE_SENDQ) {
                reason = "send queue is full";
            } else if (err == TOX_ERR_FRIEND_SEND_MESSAGE_TOO_LONG) {
                reason = "message is too long";
            } else if (err == TOX_ERR_FRIEND_SEND_MESSAGE_EMPTY) {
                reason = "message is empty";
            }
            QUERY_REC *q = find_query_for_friend(server, f);
            toxirssi_error(server, q != NULL ? q->name : NULL,
                "Could not send message to %s: %s.", f->display_nick, reason);
            ok = false;
            break;
        }
    }
    g_strfreev(chunks);
    return ok;
}

bool toxirssi_friend_print_whois(TOX_SERVER_REC *server, const char *spec)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    bool ambiguous = false;
    Toxirssi_Friend *f = toxirssi_friend_resolve(server, spec, &ambiguous);
    if (f == NULL) {
        if (ambiguous) {
            toxirssi_error(server, NULL, "Ambiguous friend prefix '%s'.", spec);
            return true;
        }
        return false;
    }
    char pk_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    memcpy(pk_hex, f->pubkey_hex, sizeof(pk_hex));
    const Tox_Connection conn = f->connection;
    const Tox_User_Status ustatus = f->user_status;
    char *smsg = (f->status_message != NULL && f->status_message[0] != '\0')
        ? g_strdup(f->status_message)
        : NULL;

    server_ref(SERVER(server));
    toxirssi_notice(server, NULL, "Friend %s (name: %s)",
        f->display_nick,
        (f->raw_name != NULL && f->raw_name[0] != '\0') ? f->raw_name : "<unset>");
    if (toxirssi_server_alive(server)) {
        toxirssi_notice(server, NULL, "  Public key: %s", pk_hex);
    }
    if (toxirssi_server_alive(server)) {
        toxirssi_notice(server, NULL, "  Connection: %s (%s)",
            toxirssi_connection_name(conn), toxirssi_status_name(ustatus));
    }
    if (smsg != NULL && toxirssi_server_alive(server)) {
        toxirssi_notice(server, NULL, "  Status: %s", smsg);
    }
    server_unref(SERVER(server));
    g_free(smsg);
    return true;
}

void toxirssi_on_friend_request(
    Tox *tox, const uint8_t *public_key, const uint8_t *message, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server) || public_key == NULL) {
        return;
    }
    char *msg = toxirssi_sanitize_text(message, length, false);

    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->friend_reqs);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Friend_Req *existing = (Toxirssi_Friend_Req *)val;
        if (memcmp(existing->pubkey, public_key, TOX_PUBLIC_KEY_SIZE) == 0) {
            g_free(existing->message);
            existing->message = msg;
            existing->received_at = time(NULL);
            toxirssi_notice(server, NULL,
                "Updated friend request #%u from %s: %s",
                existing->id, existing->pubkey_hex, existing->message);
            return;
        }
    }

    if (g_hash_table_size(server->friend_reqs) >= TOXIRSSI_MAX_PENDING_REQUESTS) {
        g_free(msg);
        return;
    }

    Toxirssi_Friend_Req *req = g_new0(Toxirssi_Friend_Req, 1);
    req->id = server->next_friend_req_id++;
    if (server->next_friend_req_id == 0) {
        server->next_friend_req_id = 1;
    }
    memcpy(req->pubkey, public_key, TOX_PUBLIC_KEY_SIZE);
    toxirssi_bytes_to_hex(public_key, TOX_PUBLIC_KEY_SIZE, req->pubkey_hex);
    req->message = msg;
    req->received_at = time(NULL);
    g_hash_table_insert(server->friend_reqs, GUINT_TO_POINTER(req->id), req);

    toxirssi_notice(server, NULL,
        "Friend request #%u from %s: %s (/tox accept %u or /tox decline %u)",
        req->id, req->pubkey_hex, req->message, req->id, req->id);
}

static void on_friend_message(
    Tox *tox, Tox_Friend_Number friend_number, Tox_Message_Type type,
    const uint8_t *message, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    Toxirssi_Friend *f = toxirssi_friend_get(server, friend_number);
    if (f == NULL) {
        return;
    }
    char *nick = g_strdup(f->display_nick);
    char *pk_hex = g_strdup(f->pubkey_hex);
    char *text = toxirssi_sanitize_text(message, length, true);
    char **lines = g_strsplit(text, "\n", -1);
    g_free(text);

    for (size_t i = 0; lines[i] != NULL; ++i) {
        if (i > 0 && lines[i][0] == '\0' && lines[i + 1] == NULL) {
            break;
        }
        if (type == TOX_MESSAGE_TYPE_ACTION) {
            QUERY_REC *q = privmsg_get_query(SERVER(server), nick, FALSE, MSGLEVEL_MSGS);
            if (!toxirssi_server_alive(server)) {
                break;
            }
            if (q != NULL && g_slist_find(server->queries, q) != NULL
                && !q->destroying && q->address == NULL) {
                query_change_address(q, pk_hex);
                if (!toxirssi_server_alive(server)) {
                    break;
                }
            }
            const bool in_query = q != NULL
                && g_slist_find(server->queries, q) != NULL
                && !q->destroying
                && (q->address == NULL || g_ascii_strcasecmp(q->address, pk_hex) == 0);
            printformat_module(
                MODULE_NAME, server, nick, MSGLEVEL_ACTIONS | MSGLEVEL_MSGS,
                in_query ? TOXTXT_ACTION_PRIVATE_QUERY : TOXTXT_ACTION_PRIVATE,
                nick, pk_hex, lines[i]);
        } else {
            signal_emit("message private", 5, server, lines[i], nick, pk_hex, server->nick);
        }
        if (!toxirssi_server_alive(server)) {
            break;
        }
    }

    g_strfreev(lines);
    g_free(nick);
    g_free(pk_hex);
}

static void on_friend_name(
    Tox *tox, Tox_Friend_Number friend_number,
    const uint8_t *name, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    Toxirssi_Friend *f = toxirssi_friend_get(server, friend_number);
    if (f == NULL) {
        return;
    }
    char *clean = toxirssi_sanitize_text(name, length, false);
    if (g_strcmp0(f->raw_name, clean) == 0 && f->display_nick != NULL) {
        g_free(clean);
        return;
    }
    g_free(f->raw_name);
    f->raw_name = clean;
    toxirssi_schedule_save(server);
    toxirssi_friends_reconcile(server);
}

static void on_friend_status_message(
    Tox *tox, Tox_Friend_Number friend_number,
    const uint8_t *message, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    Toxirssi_Friend *f = toxirssi_friend_get(server, friend_number);
    if (f == NULL) {
        return;
    }
    g_free(f->status_message);
    f->status_message = toxirssi_sanitize_text(message, length, false);
}

static void on_friend_status(
    Tox *tox, Tox_Friend_Number friend_number, Tox_User_Status status, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    Toxirssi_Friend *f = toxirssi_friend_get(server, friend_number);
    if (f == NULL || f->user_status == status) {
        return;
    }
    f->user_status = status;
    QUERY_REC *q = find_query_for_friend(server, f);
    if (q != NULL) {
        toxirssi_notice(server, q->name, "%s is now %s.",
            f->display_nick, toxirssi_status_name(status));
    }
}

static void on_friend_connection_status(
    Tox *tox, Tox_Friend_Number friend_number, Tox_Connection status, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    Toxirssi_Friend *f = toxirssi_friend_get(server, friend_number);
    if (f == NULL) {
        return;
    }
    const Tox_Connection prev = f->connection;
    f->connection = status;
    QUERY_REC *q = find_query_for_friend(server, f);
    const char *target = q != NULL ? q->name : NULL;

    if (prev == TOX_CONNECTION_NONE && status != TOX_CONNECTION_NONE) {
        toxirssi_notice(server, target, "%s is online (%s).",
            f->display_nick, toxirssi_connection_name(status));
        if (toxirssi_server_alive(server)) {
            toxirssi_ft_on_friend_online(server, friend_number);
        }
    } else if (prev != TOX_CONNECTION_NONE && status == TOX_CONNECTION_NONE) {
        f->typing = false;
        toxirssi_notice(server, target, "%s went offline.", f->display_nick);
        if (toxirssi_server_alive(server)) {
            toxirssi_ft_on_friend_offline(server, friend_number);
        }
    }
}

static void on_friend_typing(
    Tox *tox, Tox_Friend_Number friend_number, bool is_typing, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    Toxirssi_Friend *f = toxirssi_friend_get(server, friend_number);
    if (f == NULL || f->typing == is_typing) {
        return;
    }
    f->typing = is_typing;
    if (!is_typing || !settings_get_bool("tox_typing_notify")) {
        return;
    }
    QUERY_REC *q = find_query_for_friend(server, f);
    if (q != NULL) {
        toxirssi_notice(server, q->name, "%s is typing...", f->display_nick);
    }
}

void toxirssi_friends_register_callbacks(Tox *tox)
{
    tox_callback_friend_request(tox, toxirssi_on_friend_request);
    tox_callback_friend_message(tox, on_friend_message);
    tox_callback_friend_name(tox, on_friend_name);
    tox_callback_friend_status_message(tox, on_friend_status_message);
    tox_callback_friend_status(tox, on_friend_status);
    tox_callback_friend_connection_status(tox, on_friend_connection_status);
    tox_callback_friend_typing(tox, on_friend_typing);
}
