/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxirssi.h"

#include <string.h>

static void peer_free(gpointer data)
{
    Toxirssi_Peer *p = (Toxirssi_Peer *)data;
    g_free(p->raw_name);
    g_free(p->display_nick);
    g_free(p->kicker_name);
    g_free(p->kicker_key);
    g_free(p);
}

static void group_free(gpointer data)
{
    Toxirssi_Group *g = (Toxirssi_Group *)data;
    g_free(g->chan_name);
    g_free(g->raw_name);
    g_free(g->visible_name);
    if (g->peers != NULL) {
        g_hash_table_destroy(g->peers);
    }
    g_free(g);
}

static void invite_free(gpointer data)
{
    Toxirssi_Group_Invite *inv = (Toxirssi_Group_Invite *)data;
    g_free(inv->group_name);
    g_free(inv->data);
    g_free(inv);
}

void toxirssi_groups_init_server(TOX_SERVER_REC *server)
{
    server->groups = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, group_free);
    server->group_invites = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, invite_free);
    server->left_groups_tick = g_hash_table_new(g_direct_hash, g_direct_equal);
    server->next_invite_id = 1;
}

void toxirssi_groups_deinit_server(TOX_SERVER_REC *server)
{
    if (server->groups != NULL) {
        g_hash_table_destroy(server->groups);
        server->groups = NULL;
    }
    if (server->group_invites != NULL) {
        g_hash_table_destroy(server->group_invites);
        server->group_invites = NULL;
    }
    if (server->left_groups_tick != NULL) {
        g_hash_table_destroy(server->left_groups_tick);
        server->left_groups_tick = NULL;
    }
}

static bool group_was_left_this_tick(const TOX_SERVER_REC *server, Tox_Group_Number gnum)
{
    return server->left_groups_tick != NULL
        && g_hash_table_contains(server->left_groups_tick, GUINT_TO_POINTER(gnum));
}

static Toxirssi_Group *lookup_group(const TOX_SERVER_REC *server, Tox_Group_Number gnum)
{
    if (!toxirssi_server_alive(server) || server->groups == NULL) {
        return NULL;
    }
    return (Toxirssi_Group *)g_hash_table_lookup(server->groups, GUINT_TO_POINTER(gnum));
}

static TOX_CHANNEL_REC *lookup_live_channel(
    const TOX_SERVER_REC *server, Tox_Group_Number gnum, const TOX_CHANNEL_REC *expected)
{
    Toxirssi_Group *g = lookup_group(server, gnum);
    if (g == NULL || g->channel == NULL || g->channel->destroying) {
        return NULL;
    }
    if (expected != NULL && g->channel != expected) {
        return NULL;
    }
    return g->channel;
}

static unsigned int role_is_chanop(Tox_Group_Role role)
{
    return (role == TOX_GROUP_ROLE_FOUNDER || role == TOX_GROUP_ROLE_MODERATOR) ? 1 : 0;
}

static bool group_matches_tox(const TOX_SERVER_REC *server, const Toxirssi_Group *group)
{
    if (server == NULL || server->tox == NULL || group == NULL) {
        return false;
    }
    uint8_t cid[TOX_GROUP_CHAT_ID_SIZE];
    if (!tox_group_get_chat_id(server->tox, group->group_number, cid, NULL)) {
        return false;
    }
    return memcmp(cid, group->chat_id, TOX_GROUP_CHAT_ID_SIZE) == 0;
}

static char *read_group_name(const Tox *tox, Tox_Group_Number gnum)
{
    Tox_Err_Group_State_Query err = TOX_ERR_GROUP_STATE_QUERY_OK;
    const size_t size = tox_group_get_name_size(tox, gnum, &err);
    if (err != TOX_ERR_GROUP_STATE_QUERY_OK || size == 0) {
        return g_strdup("");
    }
    uint8_t *buf = (uint8_t *)g_malloc(size);
    if (!tox_group_get_name(tox, gnum, buf, size, &err) || err != TOX_ERR_GROUP_STATE_QUERY_OK) {
        g_free(buf);
        return g_strdup("");
    }
    char *clean = toxirssi_sanitize_text(buf, size, false);
    g_free(buf);
    g_strstrip(clean);
    return clean;
}

static char *read_group_topic(const Tox *tox, Tox_Group_Number gnum)
{
    Tox_Err_Group_State_Query err = TOX_ERR_GROUP_STATE_QUERY_OK;
    const size_t size = tox_group_get_topic_size(tox, gnum, &err);
    if (err != TOX_ERR_GROUP_STATE_QUERY_OK || size == 0) {
        return g_strdup("");
    }
    uint8_t *buf = (uint8_t *)g_malloc(size);
    if (!tox_group_get_topic(tox, gnum, buf, size, &err) || err != TOX_ERR_GROUP_STATE_QUERY_OK) {
        g_free(buf);
        return g_strdup("");
    }
    char *clean = toxirssi_sanitize_text(buf, size, false);
    g_free(buf);
    return clean;
}

static char *read_peer_name(
    const TOX_SERVER_REC *server, Tox_Group_Number gnum,
    Tox_Group_Peer_Number peer_id, bool is_self)
{
    if (is_self) {
        Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
        const size_t size = tox_group_self_get_name_size(server->tox, gnum, &err);
        if (err == TOX_ERR_GROUP_SELF_QUERY_OK && size > 0) {
            uint8_t *buf = (uint8_t *)g_malloc(size);
            if (tox_group_self_get_name(server->tox, gnum, buf, size, &err)
                && err == TOX_ERR_GROUP_SELF_QUERY_OK) {
                char *clean = toxirssi_sanitize_text(buf, size, false);
                g_free(buf);
                if (clean[0] != '\0') {
                    return clean;
                }
                g_free(clean);
            } else {
                g_free(buf);
            }
        }
        return toxirssi_self_raw_name_dup(server);
    }

    Tox_Err_Group_Peer_Query err = TOX_ERR_GROUP_PEER_QUERY_OK;
    const size_t size = tox_group_peer_get_name_size(server->tox, gnum, peer_id, &err);
    if (err == TOX_ERR_GROUP_PEER_QUERY_OK && size > 0) {
        uint8_t *buf = (uint8_t *)g_malloc(size);
        if (tox_group_peer_get_name(server->tox, gnum, peer_id, buf, size, &err)
            && err == TOX_ERR_GROUP_PEER_QUERY_OK) {
            char *clean = toxirssi_sanitize_text(buf, size, false);
            g_free(buf);
            return clean;
        }
        g_free(buf);
    }
    return g_strdup("");
}

static void fill_peer_key(
    const Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    bool is_self, char out[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1])
{
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    const bool ok = is_self
        ? tox_group_self_get_public_key(tox, gnum, pk, NULL)
        : tox_group_peer_get_public_key(tox, gnum, peer_id, pk, NULL);
    if (ok) {
        toxirssi_bytes_to_hex(pk, TOX_PUBLIC_KEY_SIZE, out);
    }
}

static Tox_Group_Role read_peer_role(
    const Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id, bool is_self)
{
    if (is_self) {
        Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
        const Tox_Group_Role role = tox_group_self_get_role(tox, gnum, &err);
        return err == TOX_ERR_GROUP_SELF_QUERY_OK ? role : TOX_GROUP_ROLE_USER;
    }
    Tox_Err_Group_Peer_Query err = TOX_ERR_GROUP_PEER_QUERY_OK;
    const Tox_Group_Role role = tox_group_peer_get_role(tox, gnum, peer_id, &err);
    return err == TOX_ERR_GROUP_PEER_QUERY_OK ? role : TOX_GROUP_ROLE_USER;
}

static const char *role_name(Tox_Group_Role role)
{
    switch (role) {
    case TOX_GROUP_ROLE_FOUNDER:
        return "founder";
    case TOX_GROUP_ROLE_MODERATOR:
        return "moderator";
    case TOX_GROUP_ROLE_USER:
        return "user";
    case TOX_GROUP_ROLE_OBSERVER:
        return "observer";
    }
    return "user";
}

static void apply_role_to_nick(NICK_REC *nick, Tox_Group_Role role)
{
    nick->op = 0;
    nick->halfop = 0;
    nick->voice = 0;
    memset(nick->prefixes, 0, sizeof(nick->prefixes));
    switch (role) {
    case TOX_GROUP_ROLE_FOUNDER:
        nick->op = 1;
        nick->prefixes[0] = '@';
        break;
    case TOX_GROUP_ROLE_MODERATOR:
        nick->halfop = 1;
        nick->prefixes[0] = '%';
        break;
    case TOX_GROUP_ROLE_USER:
        nick->voice = 1;
        nick->prefixes[0] = '+';
        break;
    case TOX_GROUP_ROLE_OBSERVER:
        break;
    }
}

static void reconcile_group_visible_names(TOX_SERVER_REC *server)
{
    if (server == NULL || server->groups == NULL) {
        return;
    }
    const guint count = g_hash_table_size(server->groups);
    if (count == 0) {
        return;
    }
    Toxirssi_Group **list = g_new(Toxirssi_Group *, count);
    Toxirssi_Name_Entry *entries = g_new0(Toxirssi_Name_Entry, count);
    char **bases = g_new(char *, count);
    const char **reserved = g_new(const char *, count);

    GHashTableIter iter;
    gpointer val = NULL;
    guint idx = 0;
    g_hash_table_iter_init(&iter, server->groups);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Group *g = (Toxirssi_Group *)val;
        char fallback[20];
        g_snprintf(fallback, sizeof(fallback), "group-%.8s", g->chat_id_hex);
        const char *raw = g->raw_name;
        if (raw != NULL && raw[0] == '#') {
            raw += 1;
        }
        list[idx] = g;
        bases[idx] = toxirssi_sanitize_nick(raw, fallback);
        entries[idx].raw_name = bases[idx];
        entries[idx].key_hex = g->chat_id_hex;
        entries[idx].id = g->group_number;
        entries[idx].allow_reserved = false;
        /* Prevent a group named after another group's 64-hex ID from colliding with it. */
        reserved[idx] = g->chat_id_hex;
        ++idx;
    }

    toxirssi_reconcile_names(entries, count, reserved, count);

    Tox_Group_Number *gnums = g_new(Tox_Group_Number, count);
    char **pending_vis = g_new0(char *, count);
    bool any_pending = false;
    for (guint i = 0; i < count; ++i) {
        Toxirssi_Group *g = list[i];
        gnums[i] = g->group_number;
        char *vis = g_strdup_printf("#%s", entries[i].display_name);
        g_free(entries[i].display_name);
        g_free(bases[i]);
        if (g_strcmp0(g->visible_name, vis) != 0) {
            g_free(g->visible_name);
            g->visible_name = vis;
            if (g->channel != NULL && !g->channel->destroying) {
                pending_vis[i] = g_strdup(vis);
                any_pending = true;
            }
        } else {
            g_free(vis);
        }
    }

    g_free(reserved);
    g_free(bases);
    g_free(entries);
    g_free(list);

    if (any_pending) {
        server_ref(SERVER(server));
        for (guint i = 0; i < count; ++i) {
            if (pending_vis[i] == NULL) {
                continue;
            }
            TOX_CHANNEL_REC *chan = lookup_live_channel(server, gnums[i], NULL);
            if (chan != NULL) {
                channel_change_visible_name(CHANNEL(chan), pending_vis[i]);
            }
            g_free(pending_vis[i]);
        }
        server_unref(SERVER(server));
    }
    g_free(pending_vis);
    g_free(gnums);
}

static Toxirssi_Group *ensure_group_record(TOX_SERVER_REC *server, Tox_Group_Number gnum)
{
    if (!toxirssi_server_alive(server) || group_was_left_this_tick(server, gnum)) {
        return NULL;
    }
    uint8_t cid[TOX_GROUP_CHAT_ID_SIZE];
    if (!tox_group_get_chat_id(server->tox, gnum, cid, NULL)) {
        return NULL;
    }
    server_ref(SERVER(server));
    Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
        server->groups, GUINT_TO_POINTER(gnum));
    if (g != NULL) {
        if (memcmp(g->chat_id, cid, TOX_GROUP_CHAT_ID_SIZE) == 0) {
            server_unref(SERVER(server));
            return g;
        }
        TOX_CHANNEL_REC *old_chan = g->channel;
        g->channel = NULL;
        g_hash_table_remove(server->groups, GUINT_TO_POINTER(gnum));
        if (old_chan != NULL && !old_chan->destroying) {
            old_chan->left = TRUE;
            channel_destroy(CHANNEL(old_chan));
        }
        if (!toxirssi_server_alive(server) || group_was_left_this_tick(server, gnum)) {
            server_unref(SERVER(server));
            return NULL;
        }
    }

    g = g_new0(Toxirssi_Group, 1);
    g->group_number = gnum;
    memcpy(g->chat_id, cid, TOX_GROUP_CHAT_ID_SIZE);
    toxirssi_bytes_to_hex(cid, TOX_GROUP_CHAT_ID_SIZE, g->chat_id_hex);
    g->chan_name = g_strdup_printf("#%s", g->chat_id_hex);
    g->raw_name = read_group_name(server->tox, gnum);
    g->peers = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, peer_free);
    g_hash_table_insert(server->groups, GUINT_TO_POINTER(gnum), g);
    reconcile_group_visible_names(server);
    g = lookup_group(server, gnum);
    server_unref(SERVER(server));
    return g;
}

typedef struct Peer_Rename {
    Tox_Group_Peer_Number peer_id;
    char *old_nick;
    char *new_nick;
    bool is_self;
} Peer_Rename;

static void reconcile_group_peers(
    TOX_SERVER_REC *server, Toxirssi_Group *group, bool announce)
{
    const guint count = g_hash_table_size(group->peers);
    if (count == 0) {
        return;
    }
    Toxirssi_Peer **list = g_new(Toxirssi_Peer *, count);
    Toxirssi_Name_Entry *entries = g_new0(Toxirssi_Name_Entry, count);
    char **bases = g_new(char *, count);

    GHashTableIter iter;
    gpointer val = NULL;
    guint idx = 0;
    g_hash_table_iter_init(&iter, group->peers);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Peer *p = (Toxirssi_Peer *)val;
        char fallback[24];
        if (p->key_hex[0] != '\0') {
            g_snprintf(fallback, sizeof(fallback), "peer-%.8s", p->key_hex);
        } else {
            g_snprintf(fallback, sizeof(fallback), "peer-%u", p->peer_id);
        }
        list[idx] = p;
        bases[idx] = toxirssi_sanitize_nick(p->raw_name, fallback);
        entries[idx].raw_name = bases[idx];
        entries[idx].key_hex = p->key_hex;
        entries[idx].id = p->peer_id;
        entries[idx].allow_reserved = p->is_self;
        ++idx;
    }

    /* Reserve server->nick for non-self peers so strangers cannot mimic our own-message nick. */
    const char *reserved[1] = {server->nick};
    const size_t reserved_count = (server->nick != NULL && server->nick[0] != '\0') ? 1 : 0;
    toxirssi_reconcile_names(entries, count, reserved, reserved_count);

    const Tox_Group_Number gnum = group->group_number;
    const bool has_chan = group->channel != NULL && !group->channel->destroying;
    GArray *renames = NULL;
    for (guint i = 0; i < count; ++i) {
        Toxirssi_Peer *p = list[i];
        char *new_nick = entries[i].display_name;
        entries[i].display_name = NULL;
        g_free(bases[i]);

        if (p->display_nick != NULL && strcmp(p->display_nick, new_nick) != 0) {
            char *old_nick = p->display_nick;
            p->display_nick = new_nick;
            if (p->in_channel && has_chan) {
                if (renames == NULL) {
                    renames = g_array_new(FALSE, FALSE, sizeof(Peer_Rename));
                }
                Peer_Rename r = {p->peer_id, old_nick, g_strdup(new_nick), p->is_self};
                g_array_append_val(renames, r);
            } else {
                g_free(old_nick);
            }
        } else {
            g_free(p->display_nick);
            p->display_nick = new_nick;
        }
    }

    g_free(bases);
    g_free(entries);
    g_free(list);

    if (renames != NULL) {
        server_ref(SERVER(server));
        for (guint i = 0; i < renames->len; ++i) {
            Peer_Rename *r = &g_array_index(renames, Peer_Rename, i);
            Toxirssi_Group *g = lookup_group(server, gnum);
            if (g != NULL && g->channel != NULL && !g->channel->destroying) {
                Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(
                    g->peers, GUINT_TO_POINTER(r->peer_id));
                if (p != NULL && p->in_channel) {
                    /* unique_id is the per-group peer pointer, so other groups are untouched. */
                    nicklist_rename_unique(SERVER(server), p, r->old_nick, p, r->new_nick);
                    if (announce) {
                        TOX_CHANNEL_REC *chan = lookup_live_channel(server, gnum, NULL);
                        if (chan != NULL) {
                            char *vis = g_strdup(chan->visible_name);
                            const int level = r->is_self
                                ? (MSGLEVEL_NICKS | MSGLEVEL_NO_ACT)
                                : MSGLEVEL_NICKS;
                            printformat_module(
                                MODULE_NAME, server, vis, level,
                                r->is_self ? TOXTXT_YOUR_NICK_CHANGED : TOXTXT_NICK_CHANGED,
                                r->old_nick, r->new_nick);
                            g_free(vis);
                        }
                    }
                }
            }
            g_free(r->old_nick);
            g_free(r->new_nick);
        }
        server_unref(SERVER(server));
        g_array_free(renames, TRUE);
    }
}

static Toxirssi_Peer *upsert_peer(
    TOX_SERVER_REC *server, Toxirssi_Group *group,
    Tox_Group_Peer_Number peer_id, char *raw_name, bool is_self)
{
    const Tox_Group_Number gnum = group->group_number;
    char fresh_key[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1] = {0};
    fill_peer_key(server->tox, gnum, peer_id, is_self, fresh_key);

    Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(
        group->peers, GUINT_TO_POINTER(peer_id));
    if (p != NULL) {
        const bool different = (p->is_self != is_self)
            || (fresh_key[0] != '\0' && p->key_hex[0] != '\0'
                && strcmp(p->key_hex, fresh_key) != 0);
        if (different) {
            /* Toxcore reuses peer IDs. Replace the stale record. */
            g_hash_table_steal(group->peers, GUINT_TO_POINTER(peer_id));
            if (p->in_channel && group->channel != NULL && !group->channel->destroying) {
                NICK_REC *nr = nicklist_find_unique(CHANNEL(group->channel), p->display_nick, p);
                if (nr != NULL) {
                    server_ref(SERVER(server));
                    nicklist_remove(CHANNEL(group->channel), nr);
                    group = lookup_group(server, gnum);
                    server_unref(SERVER(server));
                }
            }
            peer_free(p);
            p = NULL;
            if (group == NULL) {
                g_free(raw_name);
                return NULL;
            }
        }
    }

    if (p == NULL) {
        p = g_new0(Toxirssi_Peer, 1);
        p->peer_id = peer_id;
        p->is_self = is_self;
        p->role = read_peer_role(server->tox, gnum, peer_id, is_self);
        memcpy(p->key_hex, fresh_key, sizeof(p->key_hex));
        p->raw_name = raw_name;
        g_hash_table_insert(group->peers, GUINT_TO_POINTER(peer_id), p);
        return p;
    }

    bool key_changed = false;
    if (fresh_key[0] != '\0' && p->key_hex[0] == '\0') {
        memcpy(p->key_hex, fresh_key, sizeof(p->key_hex));
        key_changed = true;
    }
    const Tox_Group_Role new_role = read_peer_role(server->tox, gnum, peer_id, p->is_self);
    const bool role_changed = (new_role != p->role);
    p->role = new_role;
    g_free(p->raw_name);
    p->raw_name = raw_name;

    if (p->in_channel && group->channel != NULL && !group->channel->destroying
        && (key_changed || role_changed)) {
        NICK_REC *nr = nicklist_find_unique(CHANNEL(group->channel), p->display_nick, p);
        if (nr != NULL) {
            if (role_changed) {
                apply_role_to_nick(nr, p->role);
                if (p->is_self) {
                    group->channel->chanop = role_is_chanop(p->role);
                }
            }
            if (key_changed) {
                server_ref(SERVER(server));
                nicklist_set_host(CHANNEL(group->channel), nr, p->key_hex);
                group = lookup_group(server, gnum);
                p = group != NULL
                    ? (Toxirssi_Peer *)g_hash_table_lookup(group->peers, GUINT_TO_POINTER(peer_id))
                    : NULL;
                server_unref(SERVER(server));
            }
        }
    }
    return p;
}

static void insert_peer_into_channel(
    TOX_SERVER_REC *server, Tox_Group_Number gnum, TOX_CHANNEL_REC *chan, Toxirssi_Peer *p)
{
    if (chan == NULL || chan->destroying || p->in_channel) {
        return;
    }
    const bool is_self = p->is_self;
    const Tox_Group_Role role = p->role;
    NICK_REC *nick = g_new0(NICK_REC, 1);
    nick->nick = g_strdup(p->display_nick);
    nick->host = g_strdup(p->key_hex[0] != '\0' ? p->key_hex : "tox");
    nick->unique_id = p;
    nick->gone = (p->status != TOX_USER_STATUS_NONE) ? 1 : 0;
    apply_role_to_nick(nick, role);
    p->in_channel = true;
    nicklist_insert(CHANNEL(chan), nick);
    if (is_self && lookup_live_channel(server, gnum, chan) != NULL) {
        nicklist_set_own(CHANNEL(chan), nick);
        chan->chanop = role_is_chanop(role);
    }
}

static void register_self_in_group(
    TOX_SERVER_REC *server, Toxirssi_Group *group, bool announce)
{
    const Tox_Group_Number gnum = group->group_number;
    Tox_Err_Group_Self_Query err = TOX_ERR_GROUP_SELF_QUERY_OK;
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(
        server->tox, gnum, &err);
    if (err != TOX_ERR_GROUP_SELF_QUERY_OK) {
        return;
    }
    server_ref(SERVER(server));
    char *raw = read_peer_name(server, gnum, self_id, true);
    if (upsert_peer(server, group, self_id, raw, true) == NULL) {
        server_unref(SERVER(server));
        return;
    }
    group = lookup_group(server, gnum);
    if (group == NULL) {
        server_unref(SERVER(server));
        return;
    }
    reconcile_group_peers(server, group, announce);
    group = lookup_group(server, gnum);
    Toxirssi_Peer *self = group != NULL
        ? (Toxirssi_Peer *)g_hash_table_lookup(group->peers, GUINT_TO_POINTER(self_id))
        : NULL;
    if (group != NULL && self != NULL && group->channel != NULL && !group->channel->destroying) {
        if (!self->in_channel) {
            insert_peer_into_channel(server, gnum, group->channel, self);
        } else {
            NICK_REC *nr = nicklist_find_unique(
                CHANNEL(group->channel), self->display_nick, self);
            if (nr != NULL) {
                apply_role_to_nick(nr, self->role);
                nicklist_set_own(CHANNEL(group->channel), nr);
            }
            group->channel->chanop = role_is_chanop(self->role);
        }
    }
    server_unref(SERVER(server));
}

static void set_channel_topic_fields(
    TOX_CHANNEL_REC *chan, const char *topic, const char *by, time_t when)
{
    g_free(chan->topic);
    chan->topic = g_strdup(topic != NULL ? topic : "");
    g_free(chan->topic_by);
    /*
     * Irssi's fe-irc-commands.c calls strchr(channel->topic_by, '!') when
     * topic_time is positive. Keep topic_time at 0 if the author is unknown.
     */
    if (by != NULL && by[0] != '\0' && when > 0) {
        chan->topic_by = g_strdup(by);
        chan->topic_time = when;
    } else {
        chan->topic_by = NULL;
        chan->topic_time = 0;
    }
    signal_emit("channel topic changed", 1, chan);
}

static bool group_is_joined(const TOX_SERVER_REC *server, const Toxirssi_Group *group)
{
    /* tox_group_is_connected also returns true while still connecting. */
    return group != NULL && group->joined
        && tox_group_is_connected(server->tox, group->group_number, NULL);
}

static void clear_group_joined(Toxirssi_Group *group)
{
    group->joined = false;
    if (group->channel != NULL && !group->channel->destroying) {
        group->channel->joined = FALSE;
        group->channel->names_got = FALSE;
        group->channel->synced = FALSE;
    }
}

static void mark_channel_joined(
    TOX_SERVER_REC *server, Tox_Group_Number gnum, TOX_CHANNEL_REC *chan)
{
    if (chan == NULL || chan->destroying || chan->joined) {
        return;
    }
    server_ref(SERVER(server));
    chan->joined = TRUE;
    chan->names_got = TRUE;
    chan->synced = TRUE;
    signal_emit("channel joined", 1, chan);
    if (lookup_live_channel(server, gnum, chan) != NULL) {
        signal_emit("channel sync", 1, chan);
    }
    server_unref(SERVER(server));
}

static TOX_CHANNEL_REC *ensure_group_channel(
    TOX_SERVER_REC *server, Toxirssi_Group *group, bool automatic)
{
    if (group->channel != NULL && !group->channel->destroying) {
        return group->channel;
    }
    const Tox_Group_Number gnum = group->group_number;
    group->closed_by_user = false;

    TOX_CHANNEL_REC *chan = g_new0(TOX_CHANNEL_REC, 1);
    chan->group_number = gnum;
    memcpy(chan->chat_id, group->chat_id, TOX_GROUP_CHAT_ID_SIZE);
    memcpy(chan->chat_id_hex, group->chat_id_hex, sizeof(chan->chat_id_hex));
    chan->no_modes = TRUE;
    /* Link before channel_init so a "channel created" hook destroying it clears group->channel. */
    group->channel = chan;

    server_ref(SERVER(server));
    channel_init(
        (CHANNEL_REC *)chan, SERVER(server),
        group->chan_name, group->visible_name, automatic ? TRUE : FALSE);
    if (lookup_live_channel(server, gnum, chan) == NULL) {
        server_unref(SERVER(server));
        return NULL;
    }

    group = lookup_group(server, gnum);
    register_self_in_group(server, group, false);
    if (lookup_live_channel(server, gnum, chan) == NULL) {
        server_unref(SERVER(server));
        return NULL;
    }

    group = lookup_group(server, gnum);
    GList *peer_ids = g_hash_table_get_keys(group->peers);
    for (GList *it = peer_ids; it != NULL; it = it->next) {
        if (lookup_live_channel(server, gnum, chan) == NULL) {
            break;
        }
        group = lookup_group(server, gnum);
        Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(group->peers, it->data);
        if (p != NULL) {
            insert_peer_into_channel(server, gnum, chan, p);
        }
    }
    g_list_free(peer_ids);

    if (lookup_live_channel(server, gnum, chan) == NULL) {
        server_unref(SERVER(server));
        return NULL;
    }

    char *topic = read_group_topic(server->tox, gnum);
    if (topic[0] != '\0') {
        set_channel_topic_fields(chan, topic, NULL, 0);
    }
    g_free(topic);

    if (lookup_live_channel(server, gnum, chan) != NULL
        && group_is_joined(server, lookup_group(server, gnum))) {
        mark_channel_joined(server, gnum, chan);
    }
    TOX_CHANNEL_REC *res = lookup_live_channel(server, gnum, chan);
    server_unref(SERVER(server));
    return res;
}

static void focus_channel(TOX_CHANNEL_REC *chan)
{
    if (chan == NULL || chan->destroying) {
        return;
    }
    WINDOW_REC *win = window_item_window((WI_ITEM_REC *)chan);
    if (win != NULL) {
        if (win != active_win) {
            window_set_active(win);
        }
        window_item_set_active(win, (WI_ITEM_REC *)chan);
    }
}

CHANNEL_REC *toxirssi_channel_create(
    SERVER_REC *server, const char *name, const char *visible_name, int automatic)
{
    g_return_val_if_fail(IS_TOX_SERVER(server), NULL);
    g_return_val_if_fail(name != NULL, NULL);

    TOX_CHANNEL_REC *chan = g_new0(TOX_CHANNEL_REC, 1);
    chan->group_number = UINT32_MAX;
    chan->no_modes = TRUE;
    channel_init((CHANNEL_REC *)chan, server, name, visible_name, automatic);
    return (CHANNEL_REC *)chan;
}

CHANNEL_REC *toxirssi_channel_find(SERVER_REC *raw_server, const char *name)
{
    TOX_SERVER_REC *server = TOX_SERVER(raw_server);
    if (server == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (GSList *it = server->channels; it != NULL; it = it->next) {
        CHANNEL_REC *c = (CHANNEL_REC *)it->data;
        if (g_ascii_strcasecmp(c->name, name) == 0) {
            return c;
        }
    }
    for (GSList *it = server->channels; it != NULL; it = it->next) {
        CHANNEL_REC *c = (CHANNEL_REC *)it->data;
        if (c->visible_name != NULL && g_ascii_strcasecmp(c->visible_name, name) == 0) {
            return c;
        }
    }
    if (name[0] != '#') {
        char norm[TOXIRSSI_CHAT_ID_HEX_LEN + 1];
        if (toxirssi_normalize_hex_id(name, norm, sizeof(norm))
            && strlen(norm) == TOXIRSSI_CHAT_ID_HEX_LEN) {
            for (GSList *it = server->channels; it != NULL; it = it->next) {
                TOX_CHANNEL_REC *tc = TOX_CHANNEL(it->data);
                if (tc != NULL && strcmp(tc->chat_id_hex, norm) == 0) {
                    return (CHANNEL_REC *)tc;
                }
            }
        }
    }
    return NULL;
}

void toxirssi_groups_on_channel_destroyed(TOX_CHANNEL_REC *channel)
{
    TOX_SERVER_REC *server = channel->server;
    if (server == NULL || server->groups == NULL) {
        return;
    }
    Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
        server->groups, GUINT_TO_POINTER(channel->group_number));
    if (g == NULL || g->channel != channel) {
        return;
    }
    g->channel = NULL;
    if (!server->closing && !server->disconnected) {
        g->closed_by_user = true;
    }
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, g->peers);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Peer *p = (Toxirssi_Peer *)val;
        p->in_channel = false;
    }
}

void toxirssi_groups_sync(TOX_SERVER_REC *server, bool open_connected)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    const uint32_t count = tox_group_get_group_list_size(server->tox);
    if (count == 0) {
        return;
    }
    Tox_Group_Number *nums = g_new(Tox_Group_Number, count);
    Tox_Err_Group_Get_Group_List err = TOX_ERR_GROUP_GET_GROUP_LIST_OK;
    if (tox_group_get_group_list(server->tox, nums, count, &err)
        && err == TOX_ERR_GROUP_GET_GROUP_LIST_OK) {
        server_ref(SERVER(server));
        for (uint32_t i = 0; i < count && toxirssi_server_alive(server); ++i) {
            Toxirssi_Group *g = ensure_group_record(server, nums[i]);
            if (g == NULL) {
                continue;
            }
            if (open_connected && !g->closed_by_user
                && tox_group_is_connected(server->tox, nums[i], NULL)) {
                (void)ensure_group_channel(server, g, true);
            }
        }
        server_unref(SERVER(server));
    }
    g_free(nums);
}

void toxirssi_groups_on_self_nick_changed(TOX_SERVER_REC *server, const char *raw_name)
{
    if (!toxirssi_server_alive(server) || server->groups == NULL || raw_name == NULL) {
        return;
    }
    const size_t len = toxirssi_utf8_chunk_len(raw_name, strlen(raw_name), TOX_MAX_NAME_LENGTH);
    server_ref(SERVER(server));
    GList *gnums = g_hash_table_get_keys(server->groups);
    for (GList *it = gnums; it != NULL && toxirssi_server_alive(server); it = it->next) {
        Toxirssi_Group *g = lookup_group(server, GPOINTER_TO_UINT(it->data));
        if (g == NULL || !group_matches_tox(server, g)) {
            continue;
        }
        (void)tox_group_self_set_name(
            server->tox, g->group_number, (const uint8_t *)raw_name, len, NULL);
        register_self_in_group(server, g, true);
    }
    g_list_free(gnums);
    server_unref(SERVER(server));
}

void toxirssi_groups_on_self_status_changed(TOX_SERVER_REC *server, Tox_User_Status status)
{
    if (!toxirssi_server_alive(server) || server->groups == NULL) {
        return;
    }
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->groups);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Group *g = (Toxirssi_Group *)val;
        if (group_matches_tox(server, g)) {
            (void)tox_group_self_set_status(server->tox, g->group_number, status, NULL);
        }
    }
}

void toxirssi_groups_drop_invites_for_friend(
    TOX_SERVER_REC *server, const uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE])
{
    if (server == NULL || server->group_invites == NULL) {
        return;
    }
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->group_invites);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Group_Invite *inv = (Toxirssi_Group_Invite *)val;
        if (memcmp(inv->friend_pk, friend_pk, TOX_PUBLIC_KEY_SIZE) == 0) {
            g_hash_table_iter_remove(&iter);
        }
    }
}

Toxirssi_Group *toxirssi_group_resolve(
    TOX_SERVER_REC *server, const char *spec, WI_ITEM_REC *item)
{
    if (server == NULL || server->groups == NULL) {
        return NULL;
    }
    if (spec == NULL || spec[0] == '\0' || strcmp(spec, "*") == 0) {
        TOX_CHANNEL_REC *tc = TOX_CHANNEL(item);
        if (tc == NULL || tc->server != server) {
            return NULL;
        }
        Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
            server->groups, GUINT_TO_POINTER(tc->group_number));
        if (g != NULL && memcmp(g->chat_id, tc->chat_id, TOX_GROUP_CHAT_ID_SIZE) == 0) {
            return g;
        }
        return NULL;
    }

    const char *stripped = spec[0] == '#' ? spec + 1 : spec;
    char norm[TOXIRSSI_CHAT_ID_HEX_LEN + 1];
    const bool is_hex = toxirssi_normalize_hex_id(stripped, norm, sizeof(norm));
    const size_t nlen = is_hex ? strlen(norm) : 0;

    GHashTableIter iter;
    gpointer val = NULL;
    if (is_hex && nlen == TOXIRSSI_CHAT_ID_HEX_LEN) {
        g_hash_table_iter_init(&iter, server->groups);
        while (g_hash_table_iter_next(&iter, NULL, &val)) {
            Toxirssi_Group *g = (Toxirssi_Group *)val;
            if (strcmp(g->chat_id_hex, norm) == 0) {
                return g;
            }
        }
    }

    g_hash_table_iter_init(&iter, server->groups);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Group *g = (Toxirssi_Group *)val;
        if (g->visible_name != NULL && g_ascii_strcasecmp(g->visible_name, spec) == 0) {
            return g;
        }
    }

    if (is_hex && nlen >= 8 && nlen < TOXIRSSI_CHAT_ID_HEX_LEN) {
        Toxirssi_Group *found = NULL;
        g_hash_table_iter_init(&iter, server->groups);
        while (g_hash_table_iter_next(&iter, NULL, &val)) {
            Toxirssi_Group *g = (Toxirssi_Group *)val;
            if (strncmp(g->chat_id_hex, norm, nlen) == 0) {
                if (found != NULL) {
                    return NULL;
                }
                found = g;
            }
        }
        return found;
    }
    return NULL;
}

bool toxirssi_group_create(
    TOX_SERVER_REC *server,
    const char *name,
    Tox_Group_Privacy_State privacy,
    const char *password)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    char *clean = (name != NULL)
        ? toxirssi_sanitize_text((const uint8_t *)name, strlen(name), false)
        : g_strdup("");
    g_strstrip(clean);
    const size_t name_len = strlen(clean);
    const size_t max_name = tox_group_max_group_name_length();
    if (name_len == 0) {
        toxirssi_error(server, NULL, "Group name cannot be empty.");
        g_free(clean);
        return false;
    }
    if (name_len > max_name) {
        toxirssi_error(server, NULL,
            "Group name is too long (%zu bytes; max %zu).", name_len, max_name);
        g_free(clean);
        return false;
    }

    const size_t pass_len = password != NULL ? strlen(password) : 0;
    const size_t max_pass = tox_group_max_password_length();
    if (pass_len > max_pass) {
        toxirssi_error(server, NULL,
            "Group password is too long (%zu bytes; max %zu).", pass_len, max_pass);
        g_free(clean);
        return false;
    }

    char *nick = toxirssi_self_raw_name_dup(server);
    Tox_Err_Group_New err = TOX_ERR_GROUP_NEW_OK;
    const Tox_Group_Number gnum = tox_group_new(
        server->tox, privacy,
        (const uint8_t *)clean, name_len,
        (const uint8_t *)nick, strlen(nick), &err);
    g_free(nick);
    g_free(clean);

    if (err != TOX_ERR_GROUP_NEW_OK || gnum == UINT32_MAX) {
        toxirssi_error(server, NULL, "Failed to create Tox group.");
        return false;
    }

    if (pass_len > 0) {
        Tox_Err_Group_Set_Password perr = TOX_ERR_GROUP_SET_PASSWORD_OK;
        if (!tox_group_set_password(
                server->tox, gnum, (const uint8_t *)password, pass_len, &perr)
            || perr != TOX_ERR_GROUP_SET_PASSWORD_OK) {
            /* Never leave a newly created group open without the requested password. */
            g_hash_table_add(server->left_groups_tick, GUINT_TO_POINTER(gnum));
            (void)tox_group_leave(server->tox, gnum, NULL, 0, NULL);
            toxirssi_error(server, NULL, "Failed to set group password; group was not created.");
            return false;
        }
    }

    g_hash_table_remove(server->left_groups_tick, GUINT_TO_POINTER(gnum));
    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g != NULL) {
        g->joined = true;
        (void)ensure_group_channel(server, g, false);
        g = lookup_group(server, gnum);
        if (g != NULL) {
            char *vis = g_strdup(g->visible_name);
            const char *target = (g->channel != NULL && !g->channel->destroying) ? vis : NULL;
            toxirssi_notice(server, target,
                "Created %s group %s (chat ID: %s).",
                privacy == TOX_GROUP_PRIVACY_STATE_PUBLIC ? "public" : "private",
                vis, g->chat_id_hex);
            g_free(vis);
        }
    }
    server_unref(SERVER(server));
    return true;
}

bool toxirssi_group_join(
    TOX_SERVER_REC *server, const char *spec, const char *password, bool automatic)
{
    if (!toxirssi_server_alive(server) || spec == NULL || spec[0] == '\0') {
        return false;
    }
    const size_t pass_len = password != NULL ? strlen(password) : 0;
    const size_t max_pass = tox_group_max_password_length();
    if (pass_len > max_pass) {
        toxirssi_error(server, NULL,
            "Group password is too long (%zu bytes; max %zu).", pass_len, max_pass);
        return false;
    }

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    const char *stripped = spec[0] == '#' ? spec + 1 : spec;
    char norm[TOXIRSSI_CHAT_ID_HEX_LEN + 1];
    if (toxirssi_normalize_hex_id(stripped, norm, sizeof(norm))
        && toxirssi_hex_to_bytes(norm, chat_id, sizeof(chat_id))) {
        /* Parsed canonical 64-hex chat ID. */
    } else {
        Toxirssi_Group *existing = toxirssi_group_resolve(server, spec, NULL);
        if (existing == NULL) {
            toxirssi_error(server, NULL,
                "Expected a 64-hex chat ID or known group name (use /tox group create to create one).");
            return false;
        }
        memcpy(chat_id, existing->chat_id, TOX_GROUP_CHAT_ID_SIZE);
    }

    Tox_Err_Group_By_Id by_err = TOX_ERR_GROUP_BY_ID_OK;
    Tox_Group_Number gnum = tox_group_by_id(server->tox, chat_id, &by_err);
    bool started_join = false;
    /* Calling tox_group_join on a connected group drops all peers and reconnects. */
    if (by_err != TOX_ERR_GROUP_BY_ID_OK
        || !tox_group_is_connected(server->tox, gnum, NULL)) {
        char *nick = toxirssi_self_raw_name_dup(server);
        Tox_Err_Group_Join jerr = TOX_ERR_GROUP_JOIN_OK;
        gnum = tox_group_join(
            server->tox, chat_id,
            (const uint8_t *)nick, strlen(nick),
            pass_len > 0 ? (const uint8_t *)password : NULL, pass_len, &jerr);
        g_free(nick);
        if (jerr != TOX_ERR_GROUP_JOIN_OK || gnum == UINT32_MAX) {
            toxirssi_error(server, NULL, "Failed to join Tox group.");
            return false;
        }
        g_hash_table_remove(server->left_groups_tick, GUINT_TO_POINTER(gnum));
        started_join = true;
    }

    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g != NULL) {
        if (started_join) {
            clear_group_joined(g);
        }
        TOX_CHANNEL_REC *chan = ensure_group_channel(server, g, automatic);
        if (!automatic && chan != NULL) {
            focus_channel(chan);
        }
    }
    server_unref(SERVER(server));
    return true;
}

void toxirssi_channels_join(SERVER_REC *raw_server, const char *data, int automatic)
{
    TOX_SERVER_REC *server = TOX_SERVER(raw_server);
    if (!toxirssi_server_alive(server) || data == NULL || data[0] == '\0') {
        return;
    }
    char *chans_str = NULL;
    char *keys_str = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params(data, &free_arg, 2 | PARAM_FLAG_GETREST, &chans_str, &keys_str)) {
        return;
    }
    char **chanlist = g_strsplit(chans_str, ",", -1);
    char **keylist = (keys_str != NULL && keys_str[0] != '\0')
        ? g_strsplit(keys_str, ",", -1)
        : NULL;
    size_t kidx = 0;
    server_ref(SERVER(server));
    for (size_t i = 0; chanlist[i] != NULL && toxirssi_server_alive(server); ++i) {
        const char *key = NULL;
        if (keylist != NULL && keylist[kidx] != NULL) {
            key = keylist[kidx++];
        }
        if (chanlist[i][0] != '\0') {
            (void)toxirssi_group_join(server, chanlist[i], key, automatic != 0);
        }
    }
    server_unref(SERVER(server));
    g_strfreev(keylist);
    g_strfreev(chanlist);
    cmd_params_free(free_arg);
}

void toxirssi_group_close_channel(TOX_SERVER_REC *server, Toxirssi_Group *group)
{
    if (server == NULL || group == NULL) {
        return;
    }
    group->closed_by_user = true;
    if (group->channel != NULL && !group->channel->destroying) {
        char *vis = g_strdup(group->visible_name);
        TOX_CHANNEL_REC *chan = group->channel;
        chan->left = TRUE;
        server_ref(SERVER(server));
        channel_destroy(CHANNEL(chan));
        if (toxirssi_server_alive(server)) {
            toxirssi_notice(server, NULL,
                "Closed %s (still a member; use /tox group leave %s to leave permanently).",
                vis, vis);
        }
        server_unref(SERVER(server));
        g_free(vis);
    }
}

bool toxirssi_group_leave(TOX_SERVER_REC *server, Toxirssi_Group *group, const char *part_msg)
{
    if (!toxirssi_server_alive(server) || group == NULL) {
        return false;
    }
    if (!group_matches_tox(server, group)) {
        toxirssi_error(server, NULL, "Group is no longer active.");
        return false;
    }
    const Tox_Group_Number gnum = group->group_number;
    size_t plen = part_msg != NULL ? strlen(part_msg) : 0;
    if (plen > 0) {
        plen = toxirssi_utf8_chunk_len(part_msg, plen, tox_group_max_part_length());
    }

    Tox_Err_Group_Leave err = TOX_ERR_GROUP_LEAVE_OK;
    const bool ok = tox_group_leave(
        server->tox, gnum, plen > 0 ? (const uint8_t *)part_msg : NULL, plen, &err);
    /* tox_group_leave returns true on TOX_ERR_GROUP_LEAVE_FAIL_SEND because the group is gone. */
    if (!ok) {
        toxirssi_error(server, NULL, "Failed to leave group %s.", group->visible_name);
        return false;
    }

    server_ref(SERVER(server));
    g_hash_table_add(server->left_groups_tick, GUINT_TO_POINTER(gnum));
    char *vis = g_strdup(group->visible_name);
    TOX_CHANNEL_REC *chan = group->channel;
    group->channel = NULL;
    g_hash_table_remove(server->groups, GUINT_TO_POINTER(gnum));
    toxirssi_schedule_save(server);
    if (chan != NULL && !chan->destroying) {
        chan->left = TRUE;
        channel_destroy(CHANNEL(chan));
    }
    if (toxirssi_server_alive(server)) {
        reconcile_group_visible_names(server);
    }
    if (toxirssi_server_alive(server)) {
        if (err == TOX_ERR_GROUP_LEAVE_FAIL_SEND) {
            toxirssi_notice(server, NULL,
                "Left group %s (could not deliver part message to peers).", vis);
        } else {
            toxirssi_notice(server, NULL, "Left group %s.", vis);
        }
    }
    g_free(vis);
    server_unref(SERVER(server));
    return true;
}

bool toxirssi_group_set_topic(TOX_SERVER_REC *server, Toxirssi_Group *group, const char *topic)
{
    if (!toxirssi_server_alive(server) || group == NULL || !group_matches_tox(server, group)) {
        return false;
    }
    const char *src = topic != NULL ? topic : "";
    char *clean = toxirssi_sanitize_text((const uint8_t *)src, strlen(src), false);
    const size_t len = strlen(clean);
    const size_t max_len = tox_group_max_topic_length();
    if (len > max_len) {
        toxirssi_error(server, group->visible_name,
            "Topic is too long (%zu bytes; max %zu).", len, max_len);
        g_free(clean);
        return false;
    }

    Tox_Err_Group_Topic_Set err = TOX_ERR_GROUP_TOPIC_SET_OK;
    if (!tox_group_set_topic(
            server->tox, group->group_number,
            len > 0 ? (const uint8_t *)clean : NULL, len, &err)
        || err != TOX_ERR_GROUP_TOPIC_SET_OK) {
        toxirssi_error(server, group->visible_name,
            "Could not set topic for %s.", group->visible_name);
        g_free(clean);
        return false;
    }

    const Tox_Group_Number gnum = group->group_number;
    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    if (group->channel != NULL && !group->channel->destroying) {
        TOX_CHANNEL_REC *chan = group->channel;
        set_channel_topic_fields(chan, clean, server->nick, time(NULL));
        chan = lookup_live_channel(server, gnum, chan);
        if (chan != NULL) {
            char *vis = g_strdup(chan->visible_name);
            char *nick = g_strdup(server->nick != NULL ? server->nick : "");
            signal_emit("message topic", 5, server, vis, clean, nick, "");
            g_free(nick);
            g_free(vis);
        }
    }
    g_free(clean);
    server_unref(SERVER(server));
    return true;
}

void toxirssi_group_print_topic(TOX_SERVER_REC *server, Toxirssi_Group *group)
{
    if (!toxirssi_server_alive(server) || group == NULL) {
        return;
    }
    char *topic = read_group_topic(server->tox, group->group_number);
    const char *target = group->channel != NULL ? group->channel->visible_name : NULL;
    if (topic[0] == '\0') {
        toxirssi_notice(server, target, "No topic set for %s.", group->visible_name);
    } else {
        toxirssi_notice(server, target, "Topic for %s: %s", group->visible_name, topic);
    }
    g_free(topic);
}

bool toxirssi_group_invite(
    TOX_SERVER_REC *server, Toxirssi_Group *group, const char *friend_spec)
{
    if (!toxirssi_server_alive(server) || group == NULL || !group_matches_tox(server, group)) {
        return false;
    }
    bool ambiguous = false;
    Toxirssi_Friend *f = toxirssi_friend_resolve(server, friend_spec, &ambiguous);
    if (f == NULL) {
        toxirssi_error(server, group->visible_name,
            ambiguous ? "Ambiguous friend '%s'." : "Unknown friend '%s'.",
            friend_spec != NULL ? friend_spec : "");
        return false;
    }
    Tox_Err_Group_Invite_Friend err = TOX_ERR_GROUP_INVITE_FRIEND_OK;
    if (!tox_group_invite_friend(server->tox, group->group_number, f->friend_number, &err)
        || err != TOX_ERR_GROUP_INVITE_FRIEND_OK) {
        toxirssi_error(server, group->visible_name,
            "Failed to invite %s to %s.", f->display_nick, group->visible_name);
        return false;
    }
    toxirssi_notice(server, group->visible_name,
        "Invited %s to %s.", f->display_nick, group->visible_name);
    return true;
}

bool toxirssi_group_accept_invite(TOX_SERVER_REC *server, uint32_t id, const char *password)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    Toxirssi_Group_Invite *inv = (Toxirssi_Group_Invite *)g_hash_table_lookup(
        server->group_invites, GUINT_TO_POINTER(id));
    if (inv == NULL) {
        toxirssi_error(server, NULL, "No pending group invite #%u.", id);
        return false;
    }
    const size_t pass_len = password != NULL ? strlen(password) : 0;
    const size_t max_pass = tox_group_max_password_length();
    if (pass_len > max_pass) {
        toxirssi_error(server, NULL,
            "Group password is too long (%zu bytes; max %zu).", pass_len, max_pass);
        return false;
    }
    Tox_Err_Friend_By_Public_Key ferr = TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK;
    const Tox_Friend_Number fnum = tox_friend_by_public_key(server->tox, inv->friend_pk, &ferr);
    if (ferr != TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK || fnum == UINT32_MAX) {
        g_hash_table_remove(server->group_invites, GUINT_TO_POINTER(id));
        toxirssi_error(server, NULL, "Inviting friend is no longer on your friend list.");
        return false;
    }

    char *nick = toxirssi_self_raw_name_dup(server);
    Tox_Err_Group_Invite_Accept err = TOX_ERR_GROUP_INVITE_ACCEPT_OK;
    const Tox_Group_Number gnum = tox_group_invite_accept(
        server->tox, fnum, inv->data, inv->data_len,
        (const uint8_t *)nick, strlen(nick),
        pass_len > 0 ? (const uint8_t *)password : NULL, pass_len, &err);
    g_free(nick);

    if (err != TOX_ERR_GROUP_INVITE_ACCEPT_OK || gnum == UINT32_MAX) {
        toxirssi_error(server, NULL, "Failed to accept group invite #%u.", id);
        return false;
    }
    g_hash_table_remove(server->group_invites, GUINT_TO_POINTER(id));

    /*
     * Accepting an invite for a group we already joined gives back that group.
     * Older toxcore made a second slot with the same chat ID instead. Drop the
     * duplicate and focus the existing group.
     */
    uint8_t cid[TOX_GROUP_CHAT_ID_SIZE];
    if (tox_group_get_chat_id(server->tox, gnum, cid, NULL)) {
        Toxirssi_Group *existing = NULL;
        GHashTableIter iter;
        gpointer val = NULL;
        g_hash_table_iter_init(&iter, server->groups);
        while (g_hash_table_iter_next(&iter, NULL, &val)) {
            Toxirssi_Group *other = (Toxirssi_Group *)val;
            if (memcmp(other->chat_id, cid, TOX_GROUP_CHAT_ID_SIZE) == 0
                && group_matches_tox(server, other)) {
                existing = other;
                break;
            }
        }
        if (existing != NULL) {
            if (existing->group_number != gnum) {
                g_hash_table_add(server->left_groups_tick, GUINT_TO_POINTER(gnum));
                (void)tox_group_leave(server->tox, gnum, NULL, 0, NULL);
            }
            const Tox_Group_Number other_num = existing->group_number;
            char *vis = g_strdup(existing->visible_name);
            server_ref(SERVER(server));
            TOX_CHANNEL_REC *chan = ensure_group_channel(server, existing, false);
            if (chan != NULL) {
                focus_channel(chan);
            }
            if (toxirssi_server_alive(server)) {
                const char *target = lookup_live_channel(server, other_num, NULL) != NULL
                    ? vis
                    : NULL;
                toxirssi_notice(server, target, "Already in group %s.", vis);
            }
            server_unref(SERVER(server));
            g_free(vis);
            return true;
        }
    }

    g_hash_table_remove(server->left_groups_tick, GUINT_TO_POINTER(gnum));
    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g != NULL) {
        clear_group_joined(g);
        TOX_CHANNEL_REC *chan = ensure_group_channel(server, g, false);
        if (chan != NULL) {
            focus_channel(chan);
        }
    }
    server_unref(SERVER(server));
    return true;
}

bool toxirssi_group_decline_invite(TOX_SERVER_REC *server, uint32_t id)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    if (!g_hash_table_remove(server->group_invites, GUINT_TO_POINTER(id))) {
        toxirssi_error(server, NULL, "No pending group invite #%u.", id);
        return false;
    }
    toxirssi_notice(server, NULL, "Declined group invite #%u.", id);
    return true;
}

static Toxirssi_Peer *resolve_peer(Toxirssi_Group *group, const char *spec)
{
    if (group == NULL || spec == NULL || spec[0] == '\0') {
        return NULL;
    }
    char *valid_spec = g_utf8_make_valid(spec, -1);
    char *fold = g_utf8_casefold(valid_spec, -1);
    g_free(valid_spec);
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, group->peers);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Peer *p = (Toxirssi_Peer *)val;
        if (p->display_nick == NULL) {
            continue;
        }
        char *pf = g_utf8_casefold(p->display_nick, -1);
        const bool match = strcmp(pf, fold) == 0;
        g_free(pf);
        if (match) {
            g_free(fold);
            return p;
        }
    }
    g_free(fold);
    return NULL;
}

bool toxirssi_group_kick(TOX_SERVER_REC *server, Toxirssi_Group *group, const char *peer_spec)
{
    if (!toxirssi_server_alive(server) || group == NULL || !group_matches_tox(server, group)) {
        return false;
    }
    Toxirssi_Peer *p = resolve_peer(group, peer_spec);
    if (p == NULL) {
        toxirssi_error(server, group->visible_name,
            "No peer named '%s' in %s.", peer_spec != NULL ? peer_spec : "", group->visible_name);
        return false;
    }
    Tox_Err_Group_Kick_Peer err = TOX_ERR_GROUP_KICK_PEER_OK;
    if (!tox_group_kick_peer(server->tox, group->group_number, p->peer_id, &err)
        || err != TOX_ERR_GROUP_KICK_PEER_OK) {
        toxirssi_error(server, group->visible_name,
            "Could not kick %s from %s.", p->display_nick, group->visible_name);
        return false;
    }
    /*
     * Toxcore does not call peer_exit when we kick a peer ourselves. Drop the
     * peer here before the next joiner can reuse the peer ID.
     */
    const Tox_Group_Number gnum = group->group_number;
    const Tox_Group_Peer_Number pid = p->peer_id;
    const bool in_chan = p->in_channel && group->channel != NULL && !group->channel->destroying;
    TOX_CHANNEL_REC *chan = in_chan ? group->channel : NULL;
    char *vis = g_strdup(in_chan ? chan->visible_name : group->visible_name);
    char *nick = g_strdup(p->display_nick);
    char *kicker = g_strdup(server->nick != NULL ? server->nick : "self");

    g_hash_table_steal(group->peers, GUINT_TO_POINTER(pid));
    server_ref(SERVER(server));
    if (in_chan) {
        signal_emit("message kick", 6, server, vis, nick, kicker, "", "Kicked");
        chan = lookup_live_channel(server, gnum, chan);
        if (chan != NULL) {
            NICK_REC *nr = nicklist_find_unique(CHANNEL(chan), nick, p);
            if (nr != NULL) {
                nicklist_remove(CHANNEL(chan), nr);
            }
        }
    } else {
        toxirssi_notice(server, NULL, "Kicked %s from %s.", nick, vis);
    }
    peer_free(p);

    group = lookup_group(server, gnum);
    if (group != NULL) {
        reconcile_group_peers(server, group, true);
    }
    server_unref(SERVER(server));
    g_free(kicker);
    g_free(nick);
    g_free(vis);
    return true;
}

bool toxirssi_group_send(
    TOX_SERVER_REC *server, const char *target, const char *msg, Tox_Message_Type type)
{
    if (!toxirssi_server_alive(server) || target == NULL || msg == NULL || msg[0] == '\0') {
        return false;
    }
    Toxirssi_Group *g = toxirssi_group_resolve(server, target, NULL);
    if (g == NULL || !group_matches_tox(server, g)) {
        toxirssi_error(server, NULL, "Unknown Tox group '%s'.", target);
        return false;
    }

    char **chunks = toxirssi_split_message(msg, tox_group_max_message_length());
    bool ok = true;
    for (size_t i = 0; chunks[i] != NULL; ++i) {
        Tox_Err_Group_Send_Message err = TOX_ERR_GROUP_SEND_MESSAGE_OK;
        (void)tox_group_send_message(
            server->tox, g->group_number, type,
            (const uint8_t *)chunks[i], strlen(chunks[i]), &err);
        if (err != TOX_ERR_GROUP_SEND_MESSAGE_OK) {
            const char *reason = "send failed";
            if (err == TOX_ERR_GROUP_SEND_MESSAGE_DISCONNECTED) {
                reason = "group is disconnected";
            } else if (err == TOX_ERR_GROUP_SEND_MESSAGE_PERMISSIONS) {
                reason = "no permission to speak";
            } else if (err == TOX_ERR_GROUP_SEND_MESSAGE_TOO_LONG) {
                reason = "message is too long";
            } else if (err == TOX_ERR_GROUP_SEND_MESSAGE_EMPTY) {
                reason = "message is empty";
            }
            toxirssi_error(server, g->visible_name,
                "Could not send message to %s: %s.", g->visible_name, reason);
            ok = false;
            break;
        }
    }
    g_strfreev(chunks);
    return ok;
}

static gint compare_groups(gconstpointer a, gconstpointer b)
{
    const Toxirssi_Group *ga = (const Toxirssi_Group *)a;
    const Toxirssi_Group *gb = (const Toxirssi_Group *)b;
    return g_ascii_strcasecmp(
        ga->visible_name != NULL ? ga->visible_name : "",
        gb->visible_name != NULL ? gb->visible_name : "");
}

void toxirssi_groups_print_list(TOX_SERVER_REC *server)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    server_ref(SERVER(server));
    toxirssi_groups_sync(server, false);
    if (!toxirssi_server_alive(server)) {
        server_unref(SERVER(server));
        return;
    }
    GList *list = g_hash_table_get_values(server->groups);
    if (list == NULL) {
        toxirssi_notice(server, NULL, "No Tox groups. Use /tox group create or /join #<chat-id>.");
        server_unref(SERVER(server));
        return;
    }
    list = g_list_sort(list, compare_groups);
    const guint count = g_list_length(list);
    Tox_Group_Number *gnums = g_new(Tox_Group_Number, count);
    guint idx = 0;
    for (GList *it = list; it != NULL; it = it->next) {
        gnums[idx++] = ((const Toxirssi_Group *)it->data)->group_number;
    }
    g_list_free(list);

    toxirssi_notice(server, NULL, "Groups (%u):", count);
    for (guint i = 0; i < count && toxirssi_server_alive(server); ++i) {
        const Toxirssi_Group *g = lookup_group(server, gnums[i]);
        if (g == NULL) {
            continue;
        }
        const bool active = tox_group_is_connected(server->tox, g->group_number, NULL);
        const char *state = !active ? "disconnected" : (g->joined ? "connected" : "connecting");
        const Tox_Group_Privacy_State priv = tox_group_get_privacy_state(
            server->tox, g->group_number, NULL);
        toxirssi_notice(server, NULL, "  %s [%s, %s%s] %s",
            g->visible_name,
            state,
            priv == TOX_GROUP_PRIVACY_STATE_PUBLIC ? "public" : "private",
            g->channel == NULL ? ", closed" : "",
            g->chat_id_hex);
    }
    g_free(gnums);
    server_unref(SERVER(server));
}

static gint compare_invite_ids(gconstpointer a, gconstpointer b)
{
    const guint ia = GPOINTER_TO_UINT(a);
    const guint ib = GPOINTER_TO_UINT(b);
    return ia < ib ? -1 : (ia > ib ? 1 : 0);
}

void toxirssi_group_invites_print(TOX_SERVER_REC *server)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    GList *ids = g_hash_table_get_keys(server->group_invites);
    if (ids == NULL) {
        toxirssi_notice(server, NULL, "No pending group invites.");
        return;
    }
    ids = g_list_sort(ids, compare_invite_ids);
    server_ref(SERVER(server));
    for (GList *it = ids; it != NULL && toxirssi_server_alive(server); it = it->next) {
        const Toxirssi_Group_Invite *inv = (const Toxirssi_Group_Invite *)g_hash_table_lookup(
            server->group_invites, it->data);
        if (inv == NULL) {
            continue;
        }
        Toxirssi_Friend *f = toxirssi_friend_resolve(server, inv->friend_pk_hex, NULL);
        toxirssi_notice(server, NULL, "  #%u '%s' from %s",
            inv->id, inv->group_name,
            f != NULL ? f->display_nick : inv->friend_pk_hex);
    }
    server_unref(SERVER(server));
    g_list_free(ids);
}

bool toxirssi_group_print_peer_whois(
    TOX_SERVER_REC *server, Toxirssi_Group *group, const char *spec)
{
    if (!toxirssi_server_alive(server)) {
        return false;
    }
    Toxirssi_Peer *p = resolve_peer(group, spec);
    if (p == NULL) {
        return false;
    }
    const Tox_Group_Number gnum = group->group_number;
    char *target = group->channel != NULL ? g_strdup(group->channel->visible_name) : NULL;
    char key_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    memcpy(key_hex, p->key_hex, sizeof(key_hex));

    server_ref(SERVER(server));
    toxirssi_notice(server, target, "Peer %s in %s (name: %s, role: %s, status: %s)",
        p->display_nick, group->visible_name,
        (p->raw_name != NULL && p->raw_name[0] != '\0') ? p->raw_name : "<unset>",
        role_name(p->role), toxirssi_status_name(p->status));
    if (key_hex[0] != '\0' && toxirssi_server_alive(server)) {
        const char *live_target = lookup_live_channel(server, gnum, NULL) != NULL ? target : NULL;
        toxirssi_notice(server, live_target, "  Group public key: %s", key_hex);
    }
    server_unref(SERVER(server));
    g_free(target);
    return true;
}

static Toxirssi_Peer *lookup_or_add_peer(
    TOX_SERVER_REC *server, Toxirssi_Group *group, Tox_Group_Peer_Number peer_id)
{
    Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(
        group->peers, GUINT_TO_POINTER(peer_id));
    if (p != NULL) {
        return p;
    }
    const Tox_Group_Number gnum = group->group_number;
    Tox_Err_Group_Self_Query serr = TOX_ERR_GROUP_SELF_QUERY_OK;
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(
        server->tox, gnum, &serr);
    const bool is_self = (serr == TOX_ERR_GROUP_SELF_QUERY_OK && self_id == peer_id);
    char *raw = read_peer_name(server, gnum, peer_id, is_self);
    server_ref(SERVER(server));
    p = upsert_peer(server, group, peer_id, raw, is_self);
    group = lookup_group(server, gnum);
    if (p != NULL && group != NULL) {
        reconcile_group_peers(server, group, false);
        group = lookup_group(server, gnum);
        p = group != NULL
            ? (Toxirssi_Peer *)g_hash_table_lookup(group->peers, GUINT_TO_POINTER(peer_id))
            : NULL;
    } else {
        p = NULL;
    }
    server_unref(SERVER(server));
    return p;
}

static void on_group_self_join(Tox *tox, Tox_Group_Number gnum, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL) {
        return;
    }
    g->joined = true;
    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    char *fresh = read_group_name(server->tox, gnum);
    if (fresh[0] != '\0' && g_strcmp0(g->raw_name, fresh) != 0) {
        g_free(g->raw_name);
        g->raw_name = fresh;
        reconcile_group_visible_names(server);
        g = lookup_group(server, gnum);
        if (g == NULL) {
            server_unref(SERVER(server));
            return;
        }
    } else {
        g_free(fresh);
    }

    if (!g->closed_by_user) {
        TOX_CHANNEL_REC *chan = ensure_group_channel(server, g, true);
        g = lookup_group(server, gnum);
        if (chan != NULL && g != NULL) {
            register_self_in_group(server, g, false);
            chan = lookup_live_channel(server, gnum, chan);
        }
        if (chan != NULL) {
            char *topic = read_group_topic(server->tox, gnum);
            if (topic[0] != '\0' && g_strcmp0(chan->topic, topic) != 0) {
                set_channel_topic_fields(chan, topic, NULL, 0);
            }
            g_free(topic);
            chan = lookup_live_channel(server, gnum, chan);
            if (chan != NULL && group_is_joined(server, lookup_group(server, gnum))) {
                mark_channel_joined(server, gnum, chan);
            }
        }
    } else {
        register_self_in_group(server, g, false);
    }
    server_unref(SERVER(server));
}

void toxirssi_on_group_join_fail(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Join_Fail fail_type, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL) {
        return;
    }
    clear_group_joined(g);
    /* Do not call tox_group_leave: reconnecting to a saved group must keep its keys and role. */
    const char *msg = toxirssi_group_join_fail_message(fail_type);
    const char *target = g->channel != NULL ? g->channel->visible_name : NULL;
    toxirssi_error(server, target,
        "Could not join %s: %s (retry with /join %s [<password>], or /tox group leave %s).",
        g->visible_name, msg, g->chan_name, g->chan_name);
}

void toxirssi_on_group_peer_join(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL) {
        return;
    }
    server_ref(SERVER(server));
    char *raw = read_peer_name(server, gnum, peer_id, false);
    if (upsert_peer(server, g, peer_id, raw, false) != NULL) {
        g = lookup_group(server, gnum);
        if (g != NULL) {
            reconcile_group_peers(server, g, true);
        }
        g = lookup_group(server, gnum);
        Toxirssi_Peer *p = g != NULL
            ? (Toxirssi_Peer *)g_hash_table_lookup(g->peers, GUINT_TO_POINTER(peer_id))
            : NULL;
        if (g != NULL && p != NULL && g->channel != NULL
            && !g->channel->destroying && !p->in_channel) {
            TOX_CHANNEL_REC *chan = g->channel;
            char *vis = g_strdup(chan->visible_name);
            char *nick = g_strdup(p->display_nick);
            char *addr = g_strdup(p->key_hex[0] != '\0' ? p->key_hex : "tox");
            insert_peer_into_channel(server, gnum, chan, p);
            if (lookup_live_channel(server, gnum, chan) != NULL) {
                signal_emit("message join", 6, server, vis, nick, addr, "", "");
            }
            g_free(addr);
            g_free(nick);
            g_free(vis);
        }
    }
    server_unref(SERVER(server));
}

void toxirssi_on_group_peer_exit(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    Tox_Group_Exit_Type exit_type, const uint8_t *name, size_t name_length,
    const uint8_t *part_message, size_t part_message_length, void *user_data)
{
    (void)tox;
    (void)name;
    (void)name_length;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server) || group_was_left_this_tick(server, gnum)) {
        return;
    }
    Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
        server->groups, GUINT_TO_POINTER(gnum));
    if (g == NULL) {
        return;
    }
    /* Only remove a peer we actually tracked so a stale exit cannot drop another peer. */
    Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(
        g->peers, GUINT_TO_POINTER(peer_id));
    if (p == NULL) {
        return;
    }

    server_ref(SERVER(server));
    Toxirssi_Peer *orig_p = p;
    if (p->in_channel && g->channel != NULL && !g->channel->destroying) {
        char *vis = g_strdup(g->channel->visible_name);
        char *nick = g_strdup(p->display_nick);
        char *addr = g_strdup(p->key_hex[0] != '\0' ? p->key_hex : "tox");
        char *reason = (part_message != NULL && part_message_length > 0)
            ? toxirssi_sanitize_text(part_message, part_message_length, false)
            : NULL;
        if (exit_type == TOX_GROUP_EXIT_TYPE_KICK) {
            char *kicker = g_strdup(p->kicker_name != NULL ? p->kicker_name : "moderator");
            char *kaddr = g_strdup(p->kicker_key != NULL ? p->kicker_key : "");
            signal_emit("message kick", 6,
                server, vis, nick, kicker, kaddr, reason != NULL ? reason : "Kicked");
            g_free(kaddr);
            g_free(kicker);
        } else if (exit_type != TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED) {
            const char *fallback = "";
            if (exit_type == TOX_GROUP_EXIT_TYPE_TIMEOUT) {
                fallback = "Timed out";
            } else if (exit_type == TOX_GROUP_EXIT_TYPE_DISCONNECTED) {
                fallback = "Disconnected";
            } else if (exit_type == TOX_GROUP_EXIT_TYPE_SYNC_ERROR) {
                fallback = "Sync error";
            }
            signal_emit("message part", 5,
                server, vis, nick, addr, reason != NULL ? reason : fallback);
        }
        g_free(reason);
        g_free(addr);
        g_free(nick);
        g_free(vis);

        g = lookup_group(server, gnum);
        p = g != NULL
            ? (Toxirssi_Peer *)g_hash_table_lookup(g->peers, GUINT_TO_POINTER(peer_id))
            : NULL;
        if (g == NULL || p != orig_p) {
            server_unref(SERVER(server));
            return;
        }
        const bool was_in_chan = p->in_channel;
        p->in_channel = false;
        if (was_in_chan && g->channel != NULL && !g->channel->destroying) {
            NICK_REC *nr = nicklist_find_unique(CHANNEL(g->channel), p->display_nick, p);
            if (nr != NULL) {
                nicklist_remove(CHANNEL(g->channel), nr);
                g = lookup_group(server, gnum);
                p = g != NULL
                    ? (Toxirssi_Peer *)g_hash_table_lookup(g->peers, GUINT_TO_POINTER(peer_id))
                    : NULL;
                if (g == NULL || p != orig_p) {
                    server_unref(SERVER(server));
                    return;
                }
            }
        }
    }

    g_hash_table_remove(g->peers, GUINT_TO_POINTER(peer_id));
    reconcile_group_peers(server, g, true);
    server_unref(SERVER(server));
}

static void on_group_peer_name(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    const uint8_t *name, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL) {
        return;
    }
    server_ref(SERVER(server));
    char *raw = toxirssi_sanitize_text(name, length, false);
    if (upsert_peer(server, g, peer_id, raw, false) != NULL) {
        g = lookup_group(server, gnum);
        if (g != NULL) {
            reconcile_group_peers(server, g, true);
        }
    }
    server_unref(SERVER(server));
}

static void on_group_peer_status(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    Tox_User_Status status, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server) || group_was_left_this_tick(server, gnum)) {
        return;
    }
    Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
        server->groups, GUINT_TO_POINTER(gnum));
    if (g == NULL) {
        return;
    }
    Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(
        g->peers, GUINT_TO_POINTER(peer_id));
    if (p == NULL) {
        return;
    }
    p->status = status;
    if (p->in_channel && g->channel != NULL && !g->channel->destroying) {
        NICK_REC *nr = nicklist_find_unique(CHANNEL(g->channel), p->display_nick, p);
        if (nr != NULL) {
            nr->gone = (status != TOX_USER_STATUS_NONE) ? 1 : 0;
            signal_emit("nicklist gone changed", 2, g->channel, nr);
        }
    }
}

void toxirssi_on_group_topic(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    const uint8_t *topic, size_t length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL || g->channel == NULL || g->channel->destroying) {
        return;
    }
    char *text = toxirssi_sanitize_text(topic, length, false);

    /*
     * Toxcore passes peer_id 0 when the topic setter is offline, and peer_id 0
     * can also be our own ID, so do not create a phantom peer or blame self.
     */
    Toxirssi_Peer *setter = NULL;
    if (peer_id != 0) {
        setter = (Toxirssi_Peer *)g_hash_table_lookup(g->peers, GUINT_TO_POINTER(peer_id));
    }

    server_ref(SERVER(server));
    TOX_CHANNEL_REC *chan = g->channel;
    if (setter != NULL && setter->display_nick != NULL) {
        char *setter_nick = g_strdup(setter->display_nick);
        char *setter_key = g_strdup(setter->key_hex);
        set_channel_topic_fields(chan, text, setter_nick, time(NULL));
        chan = lookup_live_channel(server, gnum, chan);
        if (chan != NULL) {
            char *vis = g_strdup(chan->visible_name);
            signal_emit("message topic", 5, server, vis, text, setter_nick, setter_key);
            g_free(vis);
        }
        g_free(setter_key);
        g_free(setter_nick);
    } else {
        set_channel_topic_fields(chan, text, NULL, 0);
        chan = lookup_live_channel(server, gnum, chan);
        if (chan != NULL) {
            char *vis = g_strdup(chan->visible_name);
            if (text[0] != '\0') {
                printformat_module(MODULE_NAME, server, vis,
                    MSGLEVEL_TOPICS, TOXTXT_TOPIC_SET_UNKNOWN, vis, text);
            } else {
                printformat_module(MODULE_NAME, server, vis,
                    MSGLEVEL_TOPICS, TOXTXT_TOPIC_UNSET_UNKNOWN, vis);
            }
            g_free(vis);
        }
    }
    server_unref(SERVER(server));
    g_free(text);
}

void toxirssi_on_group_message(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    Tox_Message_Type type, const uint8_t *message, size_t length,
    Tox_Group_Message_Id message_id, void *user_data)
{
    (void)tox;
    (void)message_id;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL) {
        return;
    }
    server_ref(SERVER(server));
    TOX_CHANNEL_REC *chan = ensure_group_channel(server, g, true);
    g = lookup_group(server, gnum);
    if (chan == NULL || g == NULL) {
        server_unref(SERVER(server));
        return;
    }
    Toxirssi_Peer *p = lookup_or_add_peer(server, g, peer_id);
    chan = lookup_live_channel(server, gnum, chan);
    g = lookup_group(server, gnum);
    if (p == NULL || chan == NULL || g == NULL) {
        server_unref(SERVER(server));
        return;
    }
    char *nick = g_strdup(p->display_nick);
    char *addr = g_strdup(p->key_hex[0] != '\0' ? p->key_hex : "tox");
    char *vis = g_strdup(chan->visible_name);
    if (!p->in_channel) {
        insert_peer_into_channel(server, gnum, chan, p);
        chan = lookup_live_channel(server, gnum, chan);
        g = lookup_group(server, gnum);
        if (chan == NULL || g == NULL) {
            g_free(vis);
            g_free(addr);
            g_free(nick);
            server_unref(SERVER(server));
            return;
        }
        p = (Toxirssi_Peer *)g_hash_table_lookup(g->peers, GUINT_TO_POINTER(peer_id));
    }
    char *text = toxirssi_sanitize_text(message, length, true);
    char **lines = g_strsplit(text, "\n", -1);
    g_free(text);

    for (size_t i = 0; lines[i] != NULL; ++i) {
        if (i > 0 && lines[i][0] == '\0' && lines[i + 1] == NULL) {
            break;
        }
        if (type == TOX_MESSAGE_TYPE_ACTION) {
            const bool active = g->channel != NULL
                && window_item_is_active((WI_ITEM_REC *)g->channel);
            if (active) {
                printformat_module(MODULE_NAME, server, vis, MSGLEVEL_ACTIONS | MSGLEVEL_PUBLIC,
                    TOXTXT_ACTION_PUBLIC, nick, lines[i]);
            } else {
                printformat_module(MODULE_NAME, server, vis, MSGLEVEL_ACTIONS | MSGLEVEL_PUBLIC,
                    TOXTXT_ACTION_PUBLIC_CHANNEL, nick, vis, lines[i]);
            }
        } else {
            NICK_REC *nr = (p != NULL && g->channel != NULL && !g->channel->destroying)
                ? nicklist_find_unique(CHANNEL(g->channel), nick, p)
                : NULL;
            signal_emit("message public", 6, server, lines[i], nick, addr, vis, nr);
        }
        if (!toxirssi_server_alive(server)) {
            break;
        }
        g = (Toxirssi_Group *)g_hash_table_lookup(server->groups, GUINT_TO_POINTER(gnum));
        if (g == NULL) {
            break;
        }
        p = (Toxirssi_Peer *)g_hash_table_lookup(g->peers, GUINT_TO_POINTER(peer_id));
    }

    g_strfreev(lines);
    g_free(vis);
    g_free(addr);
    g_free(nick);
    server_unref(SERVER(server));
}

static void on_group_private_message(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number peer_id,
    Tox_Message_Type type, const uint8_t *message, size_t length,
    Tox_Group_Message_Id message_id, void *user_data)
{
    (void)tox;
    (void)type;
    (void)message_id;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    Toxirssi_Group *g = ensure_group_record(server, gnum);
    if (g == NULL) {
        return;
    }
    server_ref(SERVER(server));
    TOX_CHANNEL_REC *chan = ensure_group_channel(server, g, true);
    g = lookup_group(server, gnum);
    if (chan == NULL || g == NULL) {
        server_unref(SERVER(server));
        return;
    }
    Toxirssi_Peer *p = lookup_or_add_peer(server, g, peer_id);
    chan = lookup_live_channel(server, gnum, chan);
    if (p == NULL || chan == NULL) {
        server_unref(SERVER(server));
        return;
    }
    char kshort[9];
    g_snprintf(kshort, sizeof(kshort), "%.8s", p->key_hex[0] != '\0' ? p->key_hex : "unknown");
    char *vis = g_strdup(chan->visible_name);
    char *nick = g_strdup(p->display_nick);
    char *text = toxirssi_sanitize_text(message, length, false);
    printformat_module(MODULE_NAME, server, vis,
        MSGLEVEL_MSGS, TOXTXT_GROUP_PM, nick, kshort, text);
    g_free(text);
    g_free(nick);
    g_free(vis);
    server_unref(SERVER(server));
}

static void emit_peer_role_change(
    TOX_CHANNEL_REC *chan, Toxirssi_Peer *p, Tox_Group_Role role, const char *setter)
{
    if (p->is_self) {
        chan->chanop = role_is_chanop(role);
    }
    NICK_REC *nr = nicklist_find_unique(CHANNEL(chan), p->display_nick, p);
    if (nr != NULL) {
        apply_role_to_nick(nr, role);
        const char modestr[2] = {nr->prefixes[0] != '\0' ? nr->prefixes[0] : '+', '\0'};
        const char *typestr = nr->prefixes[0] != '\0' ? "+" : "-";
        signal_emit("nick mode changed", 5, chan, nr, setter, modestr, typestr);
    }
}

static void refresh_all_peer_roles(TOX_SERVER_REC *server, Tox_Group_Number gnum)
{
    Toxirssi_Group *g = lookup_group(server, gnum);
    if (g == NULL) {
        return;
    }
    GList *pids = g_hash_table_get_keys(g->peers);
    for (GList *it = pids; it != NULL; it = it->next) {
        g = lookup_group(server, gnum);
        if (g == NULL) {
            break;
        }
        const Tox_Group_Peer_Number pid = GPOINTER_TO_UINT(it->data);
        Toxirssi_Peer *p = (Toxirssi_Peer *)g_hash_table_lookup(g->peers, it->data);
        if (p == NULL) {
            continue;
        }
        const Tox_Group_Role new_role = read_peer_role(server->tox, gnum, pid, p->is_self);
        if (new_role == p->role) {
            continue;
        }
        p->role = new_role;
        if (p->in_channel && g->channel != NULL && !g->channel->destroying) {
            emit_peer_role_change(g->channel, p, new_role, "");
        }
    }
    g_list_free(pids);
}

void toxirssi_on_group_moderation(
    Tox *tox, Tox_Group_Number gnum, Tox_Group_Peer_Number source_id,
    Tox_Group_Peer_Number target_id, Tox_Group_Mod_Event mod_type, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server) || group_was_left_this_tick(server, gnum)) {
        return;
    }
    Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
        server->groups, GUINT_TO_POINTER(gnum));
    if (g == NULL) {
        return;
    }
    Toxirssi_Peer *src = (Toxirssi_Peer *)g_hash_table_lookup(
        g->peers, GUINT_TO_POINTER(source_id));
    Toxirssi_Peer *dst = (Toxirssi_Peer *)g_hash_table_lookup(
        g->peers, GUINT_TO_POINTER(target_id));

    Tox_Err_Group_Self_Query serr = TOX_ERR_GROUP_SELF_QUERY_OK;
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(server->tox, gnum, &serr);
    const bool is_self = (serr == TOX_ERR_GROUP_SELF_QUERY_OK && self_id == target_id)
        || (dst != NULL && dst->is_self);

    if (mod_type == TOX_GROUP_MOD_EVENT_KICK) {
        if (is_self) {
            char *by = g_strdup(
                (src != NULL && src->display_nick != NULL) ? src->display_nick : "a moderator");
            char *vis = g_strdup(g->visible_name);
            server_ref(SERVER(server));
            g_hash_table_add(server->left_groups_tick, GUINT_TO_POINTER(gnum));
            (void)tox_group_leave(server->tox, gnum, NULL, 0, NULL);
            TOX_CHANNEL_REC *chan = g->channel;
            g->channel = NULL;
            g_hash_table_remove(server->groups, GUINT_TO_POINTER(gnum));
            toxirssi_schedule_save(server);
            if (chan != NULL && !chan->destroying) {
                chan->kicked = TRUE;
                chan->left = TRUE;
                channel_destroy(CHANNEL(chan));
            }
            if (toxirssi_server_alive(server)) {
                reconcile_group_visible_names(server);
            }
            if (toxirssi_server_alive(server)) {
                toxirssi_notice(server, NULL, "You were kicked from %s by %s.", vis, by);
            }
            server_unref(SERVER(server));
            g_free(vis);
            g_free(by);
            return;
        }
        if (dst != NULL) {
            g_free(dst->kicker_name);
            g_free(dst->kicker_key);
            dst->kicker_name = g_strdup(
                (src != NULL && src->display_nick != NULL) ? src->display_nick : "moderator");
            dst->kicker_key = g_strdup(src != NULL ? src->key_hex : "");
        }
        return;
    }

    /* Toxcore sends UINT32_MAX when syncing the full mod or sanctions list. */
    if (target_id == UINT32_MAX) {
        server_ref(SERVER(server));
        refresh_all_peer_roles(server, gnum);
        server_unref(SERVER(server));
        return;
    }
    if (dst == NULL) {
        return;
    }
    Tox_Group_Role role = TOX_GROUP_ROLE_USER;
    if (mod_type == TOX_GROUP_MOD_EVENT_OBSERVER) {
        role = TOX_GROUP_ROLE_OBSERVER;
    } else if (mod_type == TOX_GROUP_MOD_EVENT_MODERATOR) {
        role = TOX_GROUP_ROLE_MODERATOR;
    }
    dst->role = role;
    if (dst->in_channel && g->channel != NULL && !g->channel->destroying) {
        server_ref(SERVER(server));
        TOX_CHANNEL_REC *chan = g->channel;
        char *dst_nick = g_strdup(dst->display_nick);
        char *src_nick = g_strdup(
            (src != NULL && src->display_nick != NULL) ? src->display_nick : "");
        if (is_self) {
            chan->chanop = role_is_chanop(role);
        }
        emit_peer_role_change(chan, dst, role, src_nick);
        chan = lookup_live_channel(server, gnum, chan);
        if (chan != NULL) {
            char *vis = g_strdup(chan->visible_name);
            toxirssi_notice(server, vis, "%s is now %s.", dst_nick, role_name(role));
            g_free(vis);
        }
        g_free(src_nick);
        g_free(dst_nick);
        server_unref(SERVER(server));
    }
}

void toxirssi_on_group_invite(
    Tox *tox, Tox_Friend_Number friend_number,
    const uint8_t *invite_data, size_t invite_data_length,
    const uint8_t *group_name, size_t group_name_length, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server) || invite_data == NULL || invite_data_length == 0) {
        return;
    }
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    if (!tox_friend_get_public_key(server->tox, friend_number, pk, NULL)) {
        return;
    }

    char *clean_name = toxirssi_sanitize_text(group_name, group_name_length, false);
    if (clean_name[0] == '\0') {
        g_free(clean_name);
        clean_name = g_strdup("Tox group");
    }

    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, server->group_invites);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        Toxirssi_Group_Invite *existing = (Toxirssi_Group_Invite *)val;
        if (existing->data_len == invite_data_length
            && memcmp(existing->friend_pk, pk, TOX_PUBLIC_KEY_SIZE) == 0
            && memcmp(existing->data, invite_data, invite_data_length) == 0) {
            g_free(existing->group_name);
            existing->group_name = clean_name;
            existing->received_at = time(NULL);
            return;
        }
    }

    if (g_hash_table_size(server->group_invites) >= TOXIRSSI_MAX_PENDING_INVITES) {
        g_free(clean_name);
        return;
    }

    Toxirssi_Group_Invite *inv = g_new0(Toxirssi_Group_Invite, 1);
    inv->id = server->next_invite_id++;
    if (server->next_invite_id == 0) {
        server->next_invite_id = 1;
    }
    memcpy(inv->friend_pk, pk, TOX_PUBLIC_KEY_SIZE);
    toxirssi_bytes_to_hex(pk, TOX_PUBLIC_KEY_SIZE, inv->friend_pk_hex);
    inv->group_name = clean_name;
    inv->data = (uint8_t *)g_malloc(invite_data_length);
    memcpy(inv->data, invite_data, invite_data_length);
    inv->data_len = invite_data_length;
    inv->received_at = time(NULL);
    const uint32_t inv_id = inv->id;
    char *name_copy = g_strdup(inv->group_name);
    g_hash_table_insert(server->group_invites, GUINT_TO_POINTER(inv_id), inv);

    server_ref(SERVER(server));
    const char *from = toxirssi_friend_label(server, friend_number);
    if (toxirssi_server_alive(server)) {
        toxirssi_notice(server, NULL,
            "Group invite #%u to '%s' from %s (/tox group accept %u or /tox group decline %u)",
            inv_id, name_copy, from, inv_id, inv_id);
    }
    server_unref(SERVER(server));
    g_free(name_copy);
}

void toxirssi_groups_register_callbacks(Tox *tox)
{
    tox_callback_group_self_join(tox, on_group_self_join);
    tox_callback_group_join_fail(tox, toxirssi_on_group_join_fail);
    tox_callback_group_peer_join(tox, toxirssi_on_group_peer_join);
    tox_callback_group_peer_exit(tox, toxirssi_on_group_peer_exit);
    tox_callback_group_peer_name(tox, on_group_peer_name);
    tox_callback_group_peer_status(tox, on_group_peer_status);
    tox_callback_group_topic(tox, toxirssi_on_group_topic);
    tox_callback_group_message(tox, toxirssi_on_group_message);
    tox_callback_group_private_message(tox, on_group_private_message);
    tox_callback_group_moderation(tox, toxirssi_on_group_moderation);
    tox_callback_group_invite(tox, toxirssi_on_group_invite);
}
