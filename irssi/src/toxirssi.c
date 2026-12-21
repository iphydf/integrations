/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxirssi.h"

#include <stdarg.h>
#include <string.h>
#include <unistd.h>

typedef struct Toxirssi_Dns_Req {
    TOX_SERVER_REC *server;
    GIOChannel *pipe[2];
    int tag;
    int pid;
    uint16_t udp_port;
    uint16_t tcp_port;
    uint8_t key[TOX_PUBLIC_KEY_SIZE];
    char *host;
    bool verbose;
} Toxirssi_Dns_Req;

void toxirssi_notice(void *server, const char *target, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    printformat_module(MODULE_NAME, server, target, MSGLEVEL_CLIENTNOTICE, TOXTXT_NOTICE, msg);
    g_free(msg);
}

void toxirssi_error(void *server, const char *target, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    printformat_module(MODULE_NAME, server, target, MSGLEVEL_CLIENTERROR, TOXTXT_ERROR, msg);
    g_free(msg);
}

void toxirssi_print_own_action(
    TOX_SERVER_REC *server, WI_ITEM_REC *item, const char *target, const char *msg)
{
    const bool active = item != NULL && window_item_is_active(item);
    const char *vis = (item != NULL && item->visible_name != NULL) ? item->visible_name : target;
    const int level = MSGLEVEL_ACTIONS | MSGLEVEL_NOHILIGHT | MSGLEVEL_NO_ACT;
    printformat_module(
        MODULE_NAME, server, vis, level,
        active ? TOXTXT_OWN_ACTION : TOXTXT_OWN_ACTION_TARGET,
        server->nick, msg, vis);
}

static void dns_req_close_pipes(Toxirssi_Dns_Req *req)
{
    for (int i = 0; i < 2; ++i) {
        if (req->pipe[i] != NULL) {
            g_io_channel_shutdown(req->pipe[i], TRUE, NULL);
            g_io_channel_unref(req->pipe[i]);
            req->pipe[i] = NULL;
        }
    }
}

static void dns_req_destroy(gpointer data)
{
    Toxirssi_Dns_Req *req = (Toxirssi_Dns_Req *)data;
    if (req->tag > 0) {
        g_source_remove((guint)req->tag);
        req->tag = -1;
    }
    if (req->pid > 0) {
        net_disconnect_nonblock(req->pid);
        req->pid = -1;
    }
    dns_req_close_pipes(req);
    g_free(req->host);
    g_free(req);
}

static void dns_read_cb(void *data, GIOChannel *source, int condition)
{
    (void)source;
    (void)condition;
    Toxirssi_Dns_Req *req = (Toxirssi_Dns_Req *)data;
    TOX_SERVER_REC *server = req->server;

    if (server != NULL && server->dns_queries != NULL) {
        g_hash_table_steal(server->dns_queries, req);
    }
    if (req->tag > 0) {
        g_source_remove((guint)req->tag);
        req->tag = -1;
    }
    /* The resolver child writes its result right before calling _exit(). */
    req->pid = -1;

    RESOLVED_IP_REC iprec;
    memset(&iprec, 0, sizeof(iprec));
    const int rc = net_gethostbyname_return(req->pipe[0], &iprec);
    dns_req_close_pipes(req);

    if (toxirssi_server_alive(server) && !server->proxy_active) {
        if (rc == 0 && iprec.error == 0) {
            /* Try both families so an unroutable IPv6 address does not skip IPv4. */
            bool added = false;
            char ip[MAX_IP_LEN];
            if (iprec.ip4.family != 0 && net_ip2host(&iprec.ip4, ip) == 0) {
                added = toxirssi_bootstrap_ip(
                    server->tox, ip, req->udp_port, req->tcp_port, req->key) || added;
            }
            if (server->ipv6_enabled && iprec.ip6.family != 0
                && net_ip2host(&iprec.ip6, ip) == 0) {
                added = toxirssi_bootstrap_ip(
                    server->tox, ip, req->udp_port, req->tcp_port, req->key) || added;
            }
            if (req->verbose) {
                if (added) {
                    toxirssi_notice(server, NULL, "Bootstrapping via %s:%u.",
                        req->host, (unsigned int)req->udp_port);
                } else {
                    toxirssi_error(server, NULL, "Could not bootstrap via %s:%u.",
                        req->host, (unsigned int)req->udp_port);
                }
            }
        } else if (req->verbose) {
            toxirssi_error(server, NULL, "DNS lookup failed for %s: %s",
                req->host, iprec.errorstr != NULL ? iprec.errorstr : "unknown error");
        }
    }

    g_free(iprec.errorstr);
    g_free(req->host);
    g_free(req);
}

bool toxirssi_bootstrap_host(
    TOX_SERVER_REC *server,
    const char *host,
    uint16_t udp_port,
    uint16_t tcp_port,
    const uint8_t key[TOX_PUBLIC_KEY_SIZE],
    bool verbose)
{
    if (!toxirssi_server_alive(server) || host == NULL || host[0] == '\0' || key == NULL) {
        return false;
    }
    if (g_hostname_is_ip_address(host)) {
        const bool ok = toxirssi_bootstrap_ip(server->tox, host, udp_port, tcp_port, key);
        if (verbose) {
            if (ok) {
                toxirssi_notice(server, NULL, "Bootstrapping via %s:%u.",
                    host, (unsigned int)udp_port);
            } else {
                toxirssi_error(server, NULL, "Could not bootstrap via %s:%u.",
                    host, (unsigned int)udp_port);
            }
        }
        return ok;
    }
    if (server->proxy_active) {
        if (verbose) {
            toxirssi_error(server, NULL,
                "Refusing local DNS lookup for '%s' while a proxy is active; use a numeric IP.",
                host);
        }
        return false;
    }
    if (server->dns_queries == NULL
        || g_hash_table_size(server->dns_queries) >= TOXIRSSI_MAX_DNS_QUERIES) {
        return false;
    }

    int fd[2];
    if (pipe(fd) != 0) {
        if (verbose) {
            toxirssi_error(server, NULL, "Could not start DNS lookup for %s.", host);
        }
        return false;
    }

    Toxirssi_Dns_Req *req = g_new0(Toxirssi_Dns_Req, 1);
    req->server = server;
    req->pipe[0] = i_io_channel_new(fd[0]);
    req->pipe[1] = i_io_channel_new(fd[1]);
    req->udp_port = udp_port;
    req->tcp_port = tcp_port;
    memcpy(req->key, key, TOX_PUBLIC_KEY_SIZE);
    req->host = g_strdup(host);
    req->verbose = verbose;
    req->pid = net_gethostbyname_nonblock(host, req->pipe[1], 0);
    /* Close our write end so the read watch sees EOF if the child exits early. */
    g_io_channel_shutdown(req->pipe[1], TRUE, NULL);
    g_io_channel_unref(req->pipe[1]);
    req->pipe[1] = NULL;
    req->tag = i_input_add(req->pipe[0], I_INPUT_READ, dns_read_cb, req);
    g_hash_table_add(server->dns_queries, req);
    return true;
}

static void toxirssi_bootstrap(TOX_SERVER_REC *server, bool verbose_custom)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    const char *host = settings_get_str("tox_bootstrap_host");
    const int port = settings_get_int("tox_bootstrap_port");
    const char *key_hex = settings_get_str("tox_bootstrap_key");

    if (host != NULL && host[0] != '\0') {
        char norm[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
        uint8_t key[TOX_PUBLIC_KEY_SIZE];
        if (port <= 0 || port > 65535) {
            if (verbose_custom) {
                toxirssi_error(server, NULL, "Invalid tox_bootstrap_port: %d.", port);
            }
        } else if (!toxirssi_normalize_hex_id(key_hex, norm, sizeof(norm))
            || !toxirssi_hex_to_bytes(norm, key, sizeof(key))) {
            if (verbose_custom) {
                toxirssi_error(server, NULL, "Invalid tox_bootstrap_key (expected 64 hex chars).");
            }
        } else {
            toxirssi_bootstrap_host(
                server, host, (uint16_t)port, (uint16_t)port, key, verbose_custom);
        }
    }

    if (!toxirssi_server_alive(server) || !settings_get_bool("tox_bootstrap_builtin")) {
        return;
    }
    const Toxirssi_Node *picked[4];
    const size_t n = toxirssi_bootstrap_pick(picked, G_N_ELEMENTS(picked), server->proxy_active);
    for (size_t i = 0; i < n; ++i) {
        uint8_t key[TOX_PUBLIC_KEY_SIZE];
        if (toxirssi_hex_to_bytes(picked[i]->pubkey_hex, key, sizeof(key))) {
            toxirssi_bootstrap_host(
                server, picked[i]->host, picked[i]->port, picked[i]->tcp_port, key, false);
        }
    }
}

static bool has_pending_left_group(const TOX_SERVER_REC *server)
{
    if (server->tox == NULL || server->left_groups_tick == NULL
        || g_hash_table_size(server->left_groups_tick) == 0) {
        return false;
    }
    GHashTableIter iter;
    gpointer key = NULL;
    g_hash_table_iter_init(&iter, server->left_groups_tick);
    while (g_hash_table_iter_next(&iter, &key, NULL)) {
        uint8_t cid[TOX_GROUP_CHAT_ID_SIZE];
        if (tox_group_get_chat_id(server->tox, GPOINTER_TO_UINT(key), cid, NULL)) {
            return true;
        }
    }
    return false;
}

bool toxirssi_save(TOX_SERVER_REC *server)
{
    if (server == NULL || server->tox == NULL || server->savedata_path == NULL) {
        return false;
    }
    server_ref(SERVER(server));
    /*
     * When we leave a disconnected group, toxcore marks it for deletion on the
     * next tox_iterate() instead of hiding it right away. Flush one tick so the
     * saved profile does not keep the left group.
     */
    if (!server->iterating && has_pending_left_group(server)) {
        if (server->closing) {
            server->iterating = true;
            tox_iterate(server->tox, server);
            server->iterating = false;
            if (server->left_groups_tick != NULL) {
                g_hash_table_remove_all(server->left_groups_tick);
            }
        } else {
            toxirssi_iterate_once(server);
        }
        if (server->tox == NULL || server->savedata_path == NULL) {
            server_unref(SERVER(server));
            return false;
        }
    }
    if (!toxirssi_savedata_save(server->tox, server->savedata_path, server->pass_key)) {
        server->save_dirty = true;
        toxirssi_error(server, NULL, "Failed to save Tox profile to %s.", server->savedata_path);
        server_unref(SERVER(server));
        return false;
    }
    server->save_dirty = server->iterating && has_pending_left_group(server);
    server_unref(SERVER(server));
    return true;
}

static gboolean save_timer_cb(gpointer data)
{
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)data;
    server->save_timer = 0;
    if (server->save_dirty && server->tox != NULL) {
        (void)toxirssi_save(server);
    }
    return FALSE;
}

void toxirssi_schedule_save(TOX_SERVER_REC *server)
{
    if (server == NULL || server->tox == NULL) {
        return;
    }
    server->save_dirty = true;
    if (server->closing || server->save_timer != 0) {
        return;
    }
    server->save_timer = g_timeout_add_seconds(5, save_timer_cb, server);
}

static void stop_timers(TOX_SERVER_REC *server)
{
    if (server->iterate_timer != 0) {
        g_source_remove(server->iterate_timer);
        server->iterate_timer = 0;
    }
    if (server->bootstrap_timer != 0) {
        g_source_remove(server->bootstrap_timer);
        server->bootstrap_timer = 0;
    }
    if (server->save_timer != 0) {
        g_source_remove(server->save_timer);
        server->save_timer = 0;
    }
}

static void kill_tox_if_idle(TOX_SERVER_REC *server)
{
    if (server->iterating) {
        return;
    }
    tox_kill(server->tox);
    server->tox = NULL;
    if (server->pass_key != NULL) {
        tox_pass_key_free(server->pass_key);
        server->pass_key = NULL;
    }
}

static void server_stop(TOX_SERVER_REC *server)
{
    if (server->closing) {
        kill_tox_if_idle(server);
        return;
    }
    server->closing = true;
    stop_timers(server);

    if (server->dns_queries != NULL) {
        g_hash_table_remove_all(server->dns_queries);
    }
    toxirssi_ft_cancel_all(server);

    if (server->save_dirty && server->tox != NULL) {
        (void)toxirssi_save(server);
    }
    kill_tox_if_idle(server);
}

static void server_destroy_data(TOX_SERVER_REC *server)
{
    server_stop(server);
    if (server->dns_queries != NULL) {
        g_hash_table_destroy(server->dns_queries);
        server->dns_queries = NULL;
    }
    toxirssi_ft_deinit_server(server);
    toxirssi_groups_deinit_server(server);
    toxirssi_friends_deinit_server(server);
    g_free(server->savedata_path);
    server->savedata_path = NULL;
    g_free(server->pending_error);
    server->pending_error = NULL;
    g_free(server->saved_status_msg);
    server->saved_status_msg = NULL;
    server->has_saved_status_msg = false;
}

void toxirssi_iterate_once(TOX_SERVER_REC *server)
{
    if (!toxirssi_server_alive(server) || server->iterating) {
        return;
    }
    server_ref(SERVER(server));
    server->iterating = true;
    tox_iterate(server->tox, server);
    server->iterating = false;
    if (server->left_groups_tick != NULL) {
        g_hash_table_remove_all(server->left_groups_tick);
    }
    if (server->closing) {
        if (server->save_dirty && server->tox != NULL) {
            (void)toxirssi_save(server);
        }
        kill_tox_if_idle(server);
    }
    server_unref(SERVER(server));
}

static gboolean iterate_timer_cb(gpointer data)
{
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)data;
    server->iterate_timer = 0;
    if (!toxirssi_server_alive(server)) {
        return FALSE;
    }
    server_ref(SERVER(server));
    toxirssi_iterate_once(server);
    if (toxirssi_server_alive(server) && server->iterate_timer == 0) {
        const uint32_t interval = tox_iteration_interval(server->tox);
        server->iterate_timer = g_timeout_add(
            interval > 0 ? (guint)interval : 20, iterate_timer_cb, server);
    }
    server_unref(SERVER(server));
    return FALSE;
}

static gboolean bootstrap_timer_cb(gpointer data)
{
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)data;
    if (!toxirssi_server_alive(server)) {
        server->bootstrap_timer = 0;
        return FALSE;
    }
    if (tox_self_get_connection_status(server->tox) == TOX_CONNECTION_NONE) {
        toxirssi_bootstrap(server, false);
    }
    return TRUE;
}

static void sync_connrec_nick(TOX_SERVER_REC *server)
{
    /*
     * Irssi's fe-common/irc/fe-events.c handles "event connected" without
     * checking IS_IRC_SERVER and calls irc_send_cmdv("WHOIS ...") if
     * server->nick differs from connrec->nick. Keep them equal.
     */
    if (server->connrec != NULL && server->nick != NULL) {
        g_free(server->connrec->nick);
        server->connrec->nick = g_strdup(server->nick);
    }
}

static void on_self_connection_status(Tox *tox, Tox_Connection status, void *user_data)
{
    (void)tox;
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)user_data;
    if (!toxirssi_server_alive(server)) {
        return;
    }
    const Tox_Connection prev = server->last_conn_status;
    server->last_conn_status = status;

    if (status != TOX_CONNECTION_NONE) {
        if (!server->ever_connected) {
            server->ever_connected = true;
            server->connected = TRUE;
            server->real_connect_time = time(NULL);
            sync_connrec_nick(server);
            toxirssi_friends_sync(server);
            if (!toxirssi_server_alive(server)) {
                return;
            }
            toxirssi_groups_sync(server, true);
            if (!toxirssi_server_alive(server)) {
                return;
            }
            signal_emit("event connected", 1, server);
            if (!toxirssi_server_alive(server)) {
                return;
            }
            toxirssi_schedule_save(server);
            toxirssi_notice(server, NULL, "Connected to Tox network (%s).",
                toxirssi_connection_name(status));
        } else if (prev == TOX_CONNECTION_NONE) {
            toxirssi_notice(server, NULL, "Reconnected to Tox network (%s).",
                toxirssi_connection_name(status));
        }
    } else if (prev != TOX_CONNECTION_NONE) {
        toxirssi_notice(server, NULL, "Disconnected from Tox network; reconnecting...");
    }
}

char *toxirssi_self_raw_name_dup(const TOX_SERVER_REC *server)
{
    if (server != NULL && server->tox != NULL) {
        const size_t size = tox_self_get_name_size(server->tox);
        if (size > 0) {
            uint8_t *buf = (uint8_t *)g_malloc(size);
            Tox_Err_Self_Get_Name err = TOX_ERR_SELF_GET_NAME_OK;
            if (tox_self_get_name(server->tox, buf, size, &err)
                && err == TOX_ERR_SELF_GET_NAME_OK) {
                char *clean = toxirssi_sanitize_text(buf, size, false);
                g_free(buf);
                if (clean[0] != '\0') {
                    const size_t len = strlen(clean);
                    if (len > TOX_MAX_NAME_LENGTH) {
                        clean[toxirssi_utf8_chunk_len(clean, len, TOX_MAX_NAME_LENGTH)] = '\0';
                    }
                    return clean;
                }
                g_free(clean);
            } else {
                g_free(buf);
            }
        }
    }
    const char *fb = (server != NULL && server->nick != NULL && server->nick[0] != '\0')
        ? server->nick
        : "tox";
    const size_t len = strlen(fb);
    return g_strndup(fb, toxirssi_utf8_chunk_len(fb, len, TOX_MAX_NAME_LENGTH));
}

char *toxirssi_self_status_msg_dup(const TOX_SERVER_REC *server)
{
    if (server != NULL && server->tox != NULL) {
        const size_t size = tox_self_get_status_message_size(server->tox);
        if (size > 0) {
            uint8_t *buf = (uint8_t *)g_malloc(size);
            Tox_Err_Self_Get_Status_Message err = TOX_ERR_SELF_GET_STATUS_MESSAGE_OK;
            if (tox_self_get_status_message(server->tox, buf, size, &err)
                && err == TOX_ERR_SELF_GET_STATUS_MESSAGE_OK) {
                char *clean = toxirssi_sanitize_text(buf, size, false);
                g_free(buf);
                return clean;
            }
            g_free(buf);
        }
    }
    return g_strdup("");
}

void toxirssi_set_self_nick(TOX_SERVER_REC *server, const char *name)
{
    if (!toxirssi_server_alive(server) || name == NULL) {
        return;
    }
    char *clean = toxirssi_sanitize_text((const uint8_t *)name, strlen(name), false);
    g_strstrip(clean);
    if (clean[0] == '\0') {
        g_free(clean);
        toxirssi_error(server, NULL, "Nickname cannot be empty.");
        return;
    }
    const size_t orig_len = strlen(clean);
    const size_t len = toxirssi_utf8_chunk_len(clean, orig_len, TOX_MAX_NAME_LENGTH);
    clean[len] = '\0';

    Tox_Err_Set_Info err = TOX_ERR_SET_INFO_OK;
    if (!tox_self_set_name(server->tox, (const uint8_t *)clean, len, &err)
        || err != TOX_ERR_SET_INFO_OK) {
        toxirssi_error(server, NULL, "Failed to change Tox nickname.");
        g_free(clean);
        return;
    }

    server_ref(SERVER(server));
    toxirssi_schedule_save(server);
    char *old_nick = g_strdup(server->nick != NULL ? server->nick : "");
    char *new_nick = toxirssi_sanitize_nick(clean, "tox");
    server_change_nick(SERVER(server), new_nick);
    if (toxirssi_server_alive(server)) {
        sync_connrec_nick(server);
        toxirssi_friends_reconcile(server);
    }
    if (toxirssi_server_alive(server)) {
        toxirssi_groups_on_self_nick_changed(server, clean);
    }
    if (toxirssi_server_alive(server) && strcmp(old_nick, new_nick) != 0) {
        printformat_module(MODULE_NAME, server, NULL, MSGLEVEL_NICKS,
            TOXTXT_YOUR_NICK_CHANGED, old_nick, new_nick);
    }
    if (toxirssi_server_alive(server) && strcmp(clean, new_nick) != 0) {
        toxirssi_notice(server, NULL, "Tox display name set to '%s' (irssi nick: %s).",
            clean, new_nick);
    }
    if (toxirssi_server_alive(server) && len < orig_len) {
        toxirssi_notice(server, NULL, "Nickname was truncated to %u bytes.",
            (unsigned int)TOX_MAX_NAME_LENGTH);
    }
    g_free(old_nick);
    g_free(new_nick);
    g_free(clean);
    server_unref(SERVER(server));
}

void toxirssi_set_self_status(
    TOX_SERVER_REC *server, Tox_User_Status status, bool update_msg, const char *msg)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    server_ref(SERVER(server));
    tox_self_set_status(server->tox, status);
    toxirssi_groups_on_self_status_changed(server, status);

    char *clean = NULL;
    bool msg_failed = false;
    if (update_msg) {
        const char *src = msg != NULL ? msg : "";
        clean = toxirssi_sanitize_text((const uint8_t *)src, strlen(src), false);
        const size_t len = toxirssi_utf8_chunk_len(
            clean, strlen(clean), TOX_MAX_STATUS_MESSAGE_LENGTH);
        clean[len] = '\0';
        Tox_Err_Set_Info err = TOX_ERR_SET_INFO_OK;
        if (!tox_self_set_status_message(
                server->tox, len > 0 ? (const uint8_t *)clean : NULL, len, &err)
            || err != TOX_ERR_SET_INFO_OK) {
            msg_failed = true;
        }
    }

    const unsigned int was_away = server->usermode_away;
    server->usermode_away = (status != TOX_USER_STATUS_NONE) ? 1 : 0;
    if (server->usermode_away) {
        if (update_msg) {
            g_free(server->away_reason);
            server->away_reason = g_strdup(clean[0] != '\0' ? clean : toxirssi_status_name(status));
        } else if (server->away_reason == NULL) {
            server->away_reason = g_strdup(toxirssi_status_name(status));
        }
    } else {
        g_free(server->away_reason);
        server->away_reason = NULL;
    }
    toxirssi_schedule_save(server);
    if (msg_failed) {
        toxirssi_error(server, NULL, "Failed to update Tox status message.");
    }
    if (toxirssi_server_alive(server) && was_away != server->usermode_away) {
        signal_emit("away mode changed", 1, server);
    }

    g_free(clean);
    server_unref(SERVER(server));
}

static int tox_isnickflag(SERVER_REC *server, char flag)
{
    (void)server;
    return flag == '@' || flag == '+' || flag == '%';
}

static int tox_ischannel(SERVER_REC *server, const char *data)
{
    (void)server;
    return data != NULL && data[0] == '#';
}

static const char *tox_get_nick_flags(SERVER_REC *server)
{
    (void)server;
    return "@%+";
}

static char **tox_split_message(SERVER_REC *server, const char *target, const char *msg)
{
    const size_t max_len = tox_ischannel(server, target)
        ? (size_t)tox_group_max_message_length()
        : (size_t)TOX_MAX_MESSAGE_LENGTH;
    return toxirssi_split_message(msg, max_len);
}

static void tox_send_message(
    SERVER_REC *server, const char *target, const char *msg, int target_type)
{
    TOX_SERVER_REC *ts = TOX_SERVER(server);
    if (ts == NULL) {
        return;
    }
    const bool from_sendmsg = ts->in_sendmsg;
    ts->in_sendmsg = false;
    server_ref(server);
    bool ok = false;
    if (target_type == SEND_TARGET_CHANNEL) {
        ok = toxirssi_group_send(ts, target, msg, TOX_MESSAGE_TYPE_NORMAL);
    } else {
        ok = toxirssi_friend_send(ts, target, msg, TOX_MESSAGE_TYPE_NORMAL);
    }
    if (from_sendmsg) {
        ts->last_send_failed = !ok;
    }
    server_unref(server);
}

static bool profile_already_open(const TOX_SERVER_REC *self, const char *path)
{
    GSList *lists[2] = {servers, lookup_servers};
    for (int i = 0; i < 2; ++i) {
        for (GSList *it = lists[i]; it != NULL; it = it->next) {
            const TOX_SERVER_REC *other = TOX_SERVER(it->data);
            if (other == NULL || other == self || other->closing || other->savedata_path == NULL) {
                continue;
            }
            if (toxirssi_savedata_same_file(other->savedata_path, path)) {
                return true;
            }
        }
    }
    return false;
}

static gboolean deferred_fail_cb(gpointer data)
{
    TOX_SERVER_REC *server = (TOX_SERVER_REC *)data;
    server->connect_tag = -1;
    char *msg = server->pending_error;
    server->pending_error = NULL;
    server_connect_failed(SERVER(server), msg);
    g_free(msg);
    return FALSE;
}

static void schedule_connect_failure(TOX_SERVER_REC *server, const char *msg, bool fatal)
{
    /*
     * Defer server_connect_failed() to an idle callback because irssi's
     * cmd_connect() reads server->rawlog right after server_connect() returns.
     */
    if (fatal) {
        server->no_reconnect = TRUE;
        server->connection_lost = FALSE;
    } else {
        server->connection_lost = TRUE;
    }
    server->closing = true;
    server->connect_time = time(NULL);
    g_free(server->pending_error);
    server->pending_error = g_strdup(msg);
    server->connect_pid = -1;
    lookup_servers = g_slist_append(lookup_servers, server);
    server->connect_tag = (int)g_idle_add(deferred_fail_cb, server);
}

static SERVER_REC *tox_server_init_connect(SERVER_CONNECT_REC *conn)
{
    TOX_SERVER_CONNECT_REC *tconn = TOX_SERVER_CONNECT(conn);
    g_return_val_if_fail(tconn != NULL, NULL);

    if (tconn->address == NULL || tconn->address[0] == '\0') {
        g_free(tconn->address);
        tconn->address = g_strdup("default");
    }
    if (tconn->nick == NULL || tconn->nick[0] == '\0') {
        g_free(tconn->nick);
        const char *cfg_nick = settings_get_str("nick");
        tconn->nick = g_strdup(
            (cfg_nick != NULL && cfg_nick[0] != '\0') ? cfg_nick : tconn->address);
    }

    TOX_SERVER_REC *server = g_new0(TOX_SERVER_REC, 1);
    server->chat_type = TOX_PROTOCOL;
    server->connrec = tconn;
    server_connect_ref(conn);

    server->channels_join = toxirssi_channels_join;
    server->isnickflag = tox_isnickflag;
    server->ischannel = tox_ischannel;
    server->get_nick_flags = tox_get_nick_flags;
    server->send_message = tox_send_message;
    server->split_message = tox_split_message;
    server->channel_find_func = toxirssi_channel_find;
    server->query_find_func = toxirssi_query_find;

    server_connect_init((SERVER_REC *)server);
    server->connect_pid = -1;
    server->readtag = -1;
    server->rawlog = rawlog_create();
    server->version = g_strdup_printf("toxcore %u.%u.%u",
        tox_version_major(), tox_version_minor(), tox_version_patch());

    server->dns_queries = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, dns_req_destroy, NULL);
    toxirssi_friends_init_server(server);
    toxirssi_groups_init_server(server);
    toxirssi_ft_init_server(server);
    return SERVER(server);
}

static void tox_server_connect(SERVER_REC *raw_server)
{
    TOX_SERVER_REC *server = TOX_SERVER(raw_server);
    g_return_if_fail(server != NULL);
    TOX_SERVER_CONNECT_REC *conn = server->connrec;

    if (conn->profile_file != NULL && conn->profile_file[0] != '\0') {
        server->savedata_path = convert_home(conn->profile_file);
    } else {
        server->savedata_path = toxirssi_savedata_path(get_irssi_dir(), conn->address);
    }
    if (server->savedata_path == NULL || server->savedata_path[0] == '\0') {
        schedule_connect_failure(server, "Invalid Tox profile name.", true);
        return;
    }
    if (profile_already_open(server, server->savedata_path)) {
        char *msg = g_strdup_printf("Tox profile is already open: %s", server->savedata_path);
        schedule_connect_failure(server, msg, true);
        g_free(msg);
        return;
    }

    Toxirssi_Proxy_Config proxy = {TOX_PROXY_TYPE_NONE, NULL, 0};
    if (!conn->no_proxy) {
        char *proxy_err = NULL;
        if (!toxirssi_proxy_resolve(
                settings_get_str("tox_proxy_type"),
                settings_get_str("tox_proxy_host"),
                settings_get_int("tox_proxy_port"),
                conn->proxy,
                conn->proxy_port,
                conn->proxy_string,
                conn->proxy_string_after,
                conn->proxy_password,
                &proxy,
                &proxy_err)) {
            schedule_connect_failure(server, proxy_err, true);
            g_free(proxy_err);
            return;
        }
    }

    uint8_t *savedata = NULL;
    size_t savedata_len = 0;
    const Toxirssi_Load_Status load_status = toxirssi_savedata_load(
        server->savedata_path, conn->password, &savedata, &savedata_len, &server->pass_key);
    if (load_status != TOXIRSSI_LOAD_OK && load_status != TOXIRSSI_LOAD_NOT_FOUND) {
        const char *msg = "Failed to read Tox profile.";
        if (load_status == TOXIRSSI_LOAD_EMPTY) {
            msg = "Tox profile file is empty; refusing to overwrite it.";
        } else if (load_status == TOXIRSSI_LOAD_NEEDS_PASSWORD) {
            msg = "Tox profile is encrypted; pass -password <pass>.";
        } else if (load_status == TOXIRSSI_LOAD_BAD_PASSWORD) {
            msg = "Wrong password or corrupt encrypted Tox profile.";
        }
        g_free(proxy.host);
        schedule_connect_failure(server, msg, true);
        return;
    }

    bool newly_encrypted = false;
    if (server->pass_key == NULL && conn->password != NULL && conn->password[0] != '\0') {
        if (load_status == TOXIRSSI_LOAD_OK && !conn->encrypt_existing) {
            toxirssi_memzero(savedata, savedata_len);
            g_free(savedata);
            g_free(proxy.host);
            schedule_connect_failure(server,
                "Tox profile is not encrypted; omit -password, or pass -encrypt to encrypt it.",
                true);
            return;
        }
        server->pass_key = toxirssi_savedata_derive_key(conn->password);
        if (server->pass_key == NULL) {
            toxirssi_memzero(savedata, savedata_len);
            g_free(savedata);
            g_free(proxy.host);
            schedule_connect_failure(server, "Failed to derive Tox encryption key.", true);
            return;
        }
        newly_encrypted = (load_status == TOXIRSSI_LOAD_OK);
    }

    struct Tox_Options *opts = tox_options_new(NULL);
    if (opts == NULL) {
        toxirssi_memzero(savedata, savedata_len);
        g_free(savedata);
        g_free(proxy.host);
        schedule_connect_failure(server, "Failed to allocate Tox options.", true);
        return;
    }

    bool ipv6 = settings_get_bool("tox_ipv6") != 0;
    if (conn->family == AF_INET) {
        ipv6 = false;
    } else if (conn->family == AF_INET6) {
        ipv6 = true;
    }
    server->ipv6_enabled = ipv6;
    server->proxy_active = (proxy.type != TOX_PROXY_TYPE_NONE);

    tox_options_set_ipv6_enabled(opts, ipv6);
    tox_options_set_udp_enabled(opts, !server->proxy_active && settings_get_bool("tox_udp") != 0);
    tox_options_set_local_discovery_enabled(
        opts, !server->proxy_active && settings_get_bool("tox_local_discovery") != 0);
    tox_options_set_experimental_groups_persistence(opts, true);
    if (server->proxy_active) {
        tox_options_set_proxy_type(opts, proxy.type);
        tox_options_set_proxy_host(opts, proxy.host);
        tox_options_set_proxy_port(opts, proxy.port);
    }
    if (load_status == TOXIRSSI_LOAD_OK) {
        tox_options_set_savedata_type(opts, TOX_SAVEDATA_TYPE_TOX_SAVE);
        tox_options_set_savedata_data(opts, savedata, savedata_len);
    }

    Tox_Err_New new_err = TOX_ERR_NEW_OK;
    server->tox = tox_new(opts, &new_err);
    tox_options_free(opts);
    g_free(proxy.host);
    toxirssi_memzero(savedata, savedata_len);
    g_free(savedata);

    if (server->tox == NULL || new_err != TOX_ERR_NEW_OK) {
        bool fatal = true;
        const char *msg = toxirssi_new_error_message(new_err, &fatal);
        if (server->pass_key != NULL) {
            tox_pass_key_free(server->pass_key);
            server->pass_key = NULL;
        }
        schedule_connect_failure(server, msg, fatal);
        return;
    }

    bool nick_initialized = false;
    if (tox_self_get_name_size(server->tox) == 0) {
        const char *init_nick = conn->nick != NULL ? conn->nick : conn->address;
        char *clean = toxirssi_sanitize_text(
            (const uint8_t *)init_nick, strlen(init_nick), false);
        g_strstrip(clean);
        if (clean[0] != '\0') {
            const size_t len = toxirssi_utf8_chunk_len(clean, strlen(clean), TOX_MAX_NAME_LENGTH);
            tox_self_set_name(server->tox, (const uint8_t *)clean, len, NULL);
            nick_initialized = true;
        }
        g_free(clean);
    }

    char *raw_name = toxirssi_self_raw_name_dup(server);
    g_free(server->nick);
    server->nick = toxirssi_sanitize_nick(raw_name, "tox");
    g_free(raw_name);
    sync_connrec_nick(server);

    if (load_status == TOXIRSSI_LOAD_NOT_FOUND || newly_encrypted) {
        if (!toxirssi_savedata_save(server->tox, server->savedata_path, server->pass_key)) {
            char *msg = g_strdup_printf(
                "Failed to save Tox profile to %s.", server->savedata_path);
            kill_tox_if_idle(server);
            schedule_connect_failure(server, msg, true);
            g_free(msg);
            return;
        }
    }

    tox_callback_self_connection_status(server->tox, on_self_connection_status);
    toxirssi_friends_register_callbacks(server->tox);
    toxirssi_groups_register_callbacks(server->tox);
    toxirssi_ft_register_callbacks(server->tox);

    toxirssi_friends_sync(server);
    toxirssi_groups_sync(server, false);

    server_ref(SERVER(server));
    server_connect_finished(SERVER(server));
    if (!toxirssi_server_alive(server)) {
        server_unref(SERVER(server));
        return;
    }

    /* Reconcile queries that Irssi reattached during "server connected". */
    toxirssi_friends_reconcile(server);
    if (!toxirssi_server_alive(server)) {
        server_unref(SERVER(server));
        return;
    }

    if (nick_initialized && load_status == TOXIRSSI_LOAD_OK && !newly_encrypted) {
        toxirssi_schedule_save(server);
    }
    if (newly_encrypted) {
        toxirssi_notice(server, NULL, "Encrypted existing Tox profile %s.", server->savedata_path);
    } else if (load_status == TOXIRSSI_LOAD_NOT_FOUND) {
        toxirssi_notice(server, NULL, "Created new Tox profile %s.", server->savedata_path);
    } else {
        toxirssi_notice(server, NULL, "Loaded Tox profile %s.", server->savedata_path);
    }
    if (!toxirssi_server_alive(server)) {
        server_unref(SERVER(server));
        return;
    }

    toxirssi_bootstrap(server, true);
    if (toxirssi_server_alive(server)) {
        const uint32_t interval = tox_iteration_interval(server->tox);
        server->iterate_timer = g_timeout_add(
            interval > 0 ? (guint)interval : 20, iterate_timer_cb, server);
        server->bootstrap_timer = g_timeout_add_seconds(30, bootstrap_timer_cb, server);
    }
    server_unref(SERVER(server));
}

TOX_SERVER_REC *toxirssi_connect_profile(
    const char *profile,
    const char *profile_file,
    const char *password,
    const char *nick,
    bool no_proxy,
    bool encrypt_existing)
{
    const char *name = (profile != NULL && profile[0] != '\0') ? profile : "default";
    /*
     * Build the connect record directly instead of calling server_create_conn_opt()
     * so a profile sharing a name with an IRC chatnet still opens a Tox profile.
     */
    TOX_SERVER_CONNECT_REC *tconn = g_new0(TOX_SERVER_CONNECT_REC, 1);
    tconn->type = module_get_uniq_id("SERVER CONNECT", 0);
    tconn->chat_type = TOX_PROTOCOL;
    server_connect_ref((SERVER_CONNECT_REC *)tconn);

    tconn->address = g_strdup(name);
    if (nick != NULL && nick[0] != '\0') {
        tconn->nick = g_strdup(nick);
    } else {
        const char *cfg_nick = settings_get_str("nick");
        tconn->nick = g_strdup((cfg_nick != NULL && cfg_nick[0] != '\0') ? cfg_nick : name);
    }
    tconn->username = g_strdup(settings_get_str("user_name"));
    tconn->realname = g_strdup(settings_get_str("real_name"));
    if (password != NULL && password[0] != '\0') {
        tconn->password = g_strdup(password);
    }
    if (profile_file != NULL && profile_file[0] != '\0') {
        tconn->profile_file = g_strdup(profile_file);
    }
    tconn->no_proxy = no_proxy;
    tconn->encrypt_existing = encrypt_existing;
    if (!no_proxy && settings_get_bool("use_proxy")) {
        tconn->proxy = g_strdup(settings_get_str("proxy_address"));
        tconn->proxy_port = settings_get_int("proxy_port");
        tconn->proxy_string = g_strdup(settings_get_str("proxy_string"));
        tconn->proxy_string_after = g_strdup(settings_get_str("proxy_string_after"));
        tconn->proxy_password = g_strdup(settings_get_str("proxy_password"));
    }

    SERVER_REC *server = server_connect((SERVER_CONNECT_REC *)tconn);
    server_connect_unref((SERVER_CONNECT_REC *)tconn);
    /* A script can disconnect the server while it connects. Then it's freed,
     * and in neither list. */
    if (g_slist_find(servers, server) == NULL && g_slist_find(lookup_servers, server) == NULL) {
        return NULL;
    }
    return TOX_SERVER(server);
}

TOX_SERVER_REC *toxirssi_pick_server(SERVER_REC *active)
{
    TOX_SERVER_REC *ts = TOX_SERVER(active);
    if (toxirssi_server_alive(ts)) {
        return ts;
    }
    TOX_SERVER_REC *found = NULL;
    for (GSList *it = servers; it != NULL; it = it->next) {
        TOX_SERVER_REC *cand = TOX_SERVER(it->data);
        if (!toxirssi_server_alive(cand)) {
            continue;
        }
        if (found != NULL) {
            return NULL;
        }
        found = cand;
    }
    return found;
}

static CHATNET_REC *create_chatnet(void)
{
    return g_new0(CHATNET_REC, 1);
}

static SERVER_SETUP_REC *create_server_setup(void)
{
    return g_new0(SERVER_SETUP_REC, 1);
}

static CHANNEL_SETUP_REC *create_channel_setup(void)
{
    return g_new0(CHANNEL_SETUP_REC, 1);
}

static SERVER_CONNECT_REC *create_server_connect(void)
{
    return (SERVER_CONNECT_REC *)g_new0(TOX_SERVER_CONNECT_REC, 1);
}

static void destroy_server_connect(SERVER_CONNECT_REC *conn)
{
    TOX_SERVER_CONNECT_REC *tconn = TOX_SERVER_CONNECT(conn);
    if (tconn != NULL) {
        if (tconn->password != NULL) {
            toxirssi_memzero(tconn->password, strlen(tconn->password));
        }
        if (tconn->proxy_password != NULL) {
            toxirssi_memzero(tconn->proxy_password, strlen(tconn->proxy_password));
        }
        g_free(tconn->profile_file);
        tconn->profile_file = NULL;
    }
}

static void sig_server_disconnected(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a0);
    if (server != NULL) {
        server_stop(server);
    }
}

static void sig_server_destroyed(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a0);
    if (server != NULL) {
        server_destroy_data(server);
    }
}

static void sig_server_connect_failed(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a0);
    if (server != NULL) {
        server_destroy_data(server);
    }
}

static void sig_server_connect_copy(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    SERVER_CONNECT_REC **dest_ptr = (SERVER_CONNECT_REC **)a0;
    TOX_SERVER_CONNECT_REC *src = TOX_SERVER_CONNECT((void *)a1);
    if (dest_ptr == NULL || src == NULL) {
        return;
    }
    TOX_SERVER_CONNECT_REC *dest = g_new0(TOX_SERVER_CONNECT_REC, 1);
    dest->chat_type = TOX_PROTOCOL;
    dest->profile_file = g_strdup(src->profile_file);
    dest->no_proxy = src->no_proxy;
    dest->encrypt_existing = src->encrypt_existing;
    *dest_ptr = (SERVER_CONNECT_REC *)dest;
}

static void sig_server_setup_fill_optlist(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_CONNECT_REC *conn = TOX_SERVER_CONNECT((void *)a0);
    GHashTable *optlist = (GHashTable *)a1;
    if (conn != NULL && optlist != NULL && g_hash_table_lookup(optlist, "noproxy") != NULL) {
        conn->no_proxy = true;
    }
}

static void sig_server_setup_fill_reconn(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_CONNECT_REC *conn = TOX_SERVER_CONNECT((void *)a0);
    const SERVER_SETUP_REC *sserver = (const SERVER_SETUP_REC *)a1;
    if (conn != NULL && sserver != NULL && sserver->no_proxy) {
        conn->no_proxy = true;
    }
}

static void sig_server_add_fill(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    /*
     * Irssi's fe-irc-server.c writes IRC_SERVER_SETUP_REC fields without
     * checking IS_IRC_SERVER_SETUP. Also, rec->type is not assigned until
     * server_setup_add() runs after this signal, so check chat_type directly.
     */
    SERVER_SETUP_REC *rec = (SERVER_SETUP_REC *)a0;
    GHashTable *optlist = (GHashTable *)a1;
    if (rec == NULL || rec->chat_type != TOX_PROTOCOL || optlist == NULL) {
        return;
    }
    const char *value = (const char *)g_hash_table_lookup(optlist, "network");
    if (value == NULL) {
        value = (const char *)g_hash_table_lookup(optlist, "toxnet");
    }
    if (value != NULL) {
        g_free(rec->chatnet);
        rec->chatnet = value[0] != '\0' ? g_strdup(value) : NULL;
    }
    signal_stop();
}

static void sig_session_save(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    /*
     * Irssi's session_save_server() dereferences server->handle on /UPGRADE.
     * Tox servers have no TCP sendbuffer, so save and disconnect them first.
     */
    GSList *copy = g_slist_copy(servers);
    for (GSList *it = copy; it != NULL; it = it->next) {
        if (g_slist_find(servers, it->data) == NULL) {
            continue;
        }
        TOX_SERVER_REC *server = TOX_SERVER(it->data);
        if (server != NULL) {
            server->no_reconnect = TRUE;
            server_disconnect(SERVER(server));
        }
    }
    g_slist_free(copy);
}

static void sig_channel_destroyed(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_CHANNEL_REC *channel = TOX_CHANNEL((void *)a0);
    if (channel != NULL) {
        toxirssi_groups_on_channel_destroyed(channel);
    }
}

static void sig_query_server_changed(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    QUERY_REC *query = QUERY((void *)a0);
    if (query != NULL) {
        TOX_SERVER_REC *server = TOX_SERVER(query->server);
        if (toxirssi_server_alive(server)) {
            toxirssi_friends_reconcile(server);
        }
    }
}

static void sig_sendmsg_begin(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a0);
    if (server != NULL) {
        server->in_sendmsg = true;
        server->last_send_failed = false;
    }
}

static void sig_sendmsg_end(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a0);
    if (server != NULL) {
        server->in_sendmsg = false;
    }
}

static void sig_own_msg_guard(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a0);
    if (server != NULL) {
        server->in_sendmsg = false;
        if (server->last_send_failed) {
            server->last_send_failed = false;
            signal_stop();
        }
    }
}

void tox_init(void)
{
    CHAT_PROTOCOL_REC rec;
    memset(&rec, 0, sizeof(rec));
    rec.name = TOX_PROTOCOL_NAME;
    rec.fullname = "Tox";
    rec.chatnet = "toxnet";
    rec.case_insensitive = TRUE;
    rec.create_chatnet = create_chatnet;
    rec.create_server_setup = create_server_setup;
    rec.create_channel_setup = create_channel_setup;
    rec.create_server_connect = create_server_connect;
    rec.destroy_server_connect = destroy_server_connect;
    rec.server_init_connect = tox_server_init_connect;
    rec.server_connect = tox_server_connect;
    rec.channel_create = toxirssi_channel_create;
    rec.query_create = toxirssi_query_create;
    chat_protocol_register(&rec);

    settings_add_bool("tox", "tox_udp", TRUE);
    settings_add_bool("tox", "tox_ipv6", TRUE);
    settings_add_bool("tox", "tox_local_discovery", TRUE);
    settings_add_bool("tox", "tox_bootstrap_builtin", TRUE);
    settings_add_str("tox", "tox_bootstrap_host", "");
    settings_add_int("tox", "tox_bootstrap_port", 33445);
    settings_add_str("tox", "tox_bootstrap_key", "");
    settings_add_str("tox", "tox_proxy_type", "none");
    settings_add_str("tox", "tox_proxy_host", "");
    settings_add_int("tox", "tox_proxy_port", 0);
    settings_add_str("tox", "tox_download_dir", "~/Downloads");
    settings_add_bool("tox", "tox_typing_notify", FALSE);
    settings_add_str("tox", "tox_default_request_message", "Hi, please add me on Tox.");

    theme_register(toxirssi_formats);

    signal_add_first("server disconnected", sig_server_disconnected);
    signal_add_last("server destroyed", sig_server_destroyed);
    signal_add_last("server connect failed", sig_server_connect_failed);
    signal_add("server connect copy", sig_server_connect_copy);
    signal_add("server setup fill optlist", sig_server_setup_fill_optlist);
    signal_add("server setup fill reconn", sig_server_setup_fill_reconn);
    signal_add_first("server add fill", sig_server_add_fill);
    signal_add_first("session save", sig_session_save);
    signal_add("channel destroyed", sig_channel_destroyed);
    signal_add("query server changed", sig_query_server_changed);
    signal_add_first("server sendmsg", sig_sendmsg_begin);
    signal_add_last("server sendmsg", sig_sendmsg_end);
    signal_add_first("message own_public", sig_own_msg_guard);
    signal_add_first("message own_private", sig_own_msg_guard);

    toxirssi_commands_init();
    module_register("tox", "core");
}

void tox_deinit(void)
{
    /*
     * Irssi purges reconnects before disconnecting servers on "chat protocol
     * deinit". Disable reconnect first so a pending disconnect cannot queue a
     * new reconnect record against the unregistered dummy protocol.
     */
    GSList *lists[2] = {servers, lookup_servers};
    for (int i = 0; i < 2; ++i) {
        for (GSList *it = lists[i]; it != NULL; it = it->next) {
            TOX_SERVER_REC *server = TOX_SERVER(it->data);
            if (server != NULL) {
                server->no_reconnect = TRUE;
            }
        }
    }

    CHAT_PROTOCOL_REC *proto = chat_protocol_find(TOX_PROTOCOL_NAME);
    if (proto != NULL) {
        signal_emit("chat protocol deinit", 1, proto);
    }

    toxirssi_commands_deinit();

    signal_remove("server disconnected", sig_server_disconnected);
    signal_remove("server destroyed", sig_server_destroyed);
    signal_remove("server connect failed", sig_server_connect_failed);
    signal_remove("server connect copy", sig_server_connect_copy);
    signal_remove("server setup fill optlist", sig_server_setup_fill_optlist);
    signal_remove("server setup fill reconn", sig_server_setup_fill_reconn);
    signal_remove("server add fill", sig_server_add_fill);
    signal_remove("session save", sig_session_save);
    signal_remove("channel destroyed", sig_channel_destroyed);
    signal_remove("query server changed", sig_query_server_changed);
    signal_remove("server sendmsg", sig_sendmsg_begin);
    signal_remove("server sendmsg", sig_sendmsg_end);
    signal_remove("message own_public", sig_own_msg_guard);
    signal_remove("message own_private", sig_own_msg_guard);

    theme_unregister();
    chat_protocol_unregister(TOX_PROTOCOL_NAME);
}

MODULE_ABICHECK(tox)
