/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxprpl.h"

#include "toxprpl_bootstrap.h"
#include "toxprpl_hex.h"
#include "toxprpl_savedata.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

typedef struct Toxprpl_Dns_Req {
    Toxprpl_Context *ctx;
    PurpleDnsQueryData *query;
    uint16_t udp_port;
    uint16_t tcp_port;
    uint8_t key[TOX_PUBLIC_KEY_SIZE];
} Toxprpl_Dns_Req;

static const char *toxprpl_list_icon(PurpleAccount *account, PurpleBuddy *buddy)
{
    (void)account;
    (void)buddy;
    return "tox";
}

const char *toxprpl_status_id_from_tox(Tox_User_Status status)
{
    switch (status) {
    case TOX_USER_STATUS_AWAY:
        return TOXPRPL_STATUS_AWAY;
    case TOX_USER_STATUS_BUSY:
        return TOXPRPL_STATUS_BUSY;
    case TOX_USER_STATUS_NONE:
    default:
        return TOXPRPL_STATUS_ONLINE;
    }
}

Tox_User_Status toxprpl_tox_status_from_purple(PurpleStatusPrimitive primitive)
{
    switch (primitive) {
    case PURPLE_STATUS_AWAY:
    case PURPLE_STATUS_EXTENDED_AWAY:
        return TOX_USER_STATUS_AWAY;
    case PURPLE_STATUS_UNAVAILABLE:
        return TOX_USER_STATUS_BUSY;
    case PURPLE_STATUS_AVAILABLE:
    default:
        return TOX_USER_STATUS_NONE;
    }
}

#define TOXPRPL_SAVE_DEBOUNCE_SECONDS 5

void toxprpl_save(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->tox == NULL || ctx->savedata_path == NULL) {
        return;
    }
    if (ctx->save_timer != 0) {
        purple_timeout_remove(ctx->save_timer);
        ctx->save_timer = 0;
    }
    ctx->save_dirty = false;
    if (!toxprpl_savedata_save(ctx->tox, ctx->savedata_path, ctx->pass_key)) {
        purple_debug_error(TOXPRPL_PLUGIN_ID, "failed to save profile to %s\n", ctx->savedata_path);
    }
}

static gboolean toxprpl_save_timer_cb(gpointer data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)data;
    if (ctx == NULL) {
        return FALSE;
    }
    ctx->save_timer = 0;
    if (!ctx->closing && ctx->save_dirty) {
        toxprpl_save(ctx);
    }
    return FALSE;
}

void toxprpl_schedule_save(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->tox == NULL || ctx->savedata_path == NULL || ctx->closing) {
        return;
    }
    ctx->save_dirty = true;
    if (ctx->save_timer == 0) {
        ctx->save_timer = purple_timeout_add_seconds(
            TOXPRPL_SAVE_DEBOUNCE_SECONDS, toxprpl_save_timer_cb, ctx);
    }
}

static GList *toxprpl_status_types(PurpleAccount *account)
{
    (void)account;
    GList *types = NULL;

    types = g_list_append(
        types,
        purple_status_type_new_with_attrs(
            PURPLE_STATUS_AVAILABLE, TOXPRPL_STATUS_ONLINE, "Online",
            TRUE, TRUE, FALSE,
            "message", "Status message", purple_value_new(PURPLE_TYPE_STRING),
            NULL));
    types = g_list_append(
        types,
        purple_status_type_new_with_attrs(
            PURPLE_STATUS_AWAY, TOXPRPL_STATUS_AWAY, "Away",
            TRUE, TRUE, FALSE,
            "message", "Status message", purple_value_new(PURPLE_TYPE_STRING),
            NULL));
    types = g_list_append(
        types,
        purple_status_type_new_with_attrs(
            PURPLE_STATUS_UNAVAILABLE, TOXPRPL_STATUS_BUSY, "Busy",
            TRUE, TRUE, FALSE,
            "message", "Status message", purple_value_new(PURPLE_TYPE_STRING),
            NULL));
    types = g_list_append(
        types,
        purple_status_type_new_full(
            PURPLE_STATUS_OFFLINE, TOXPRPL_STATUS_OFFLINE, "Offline",
            TRUE, TRUE, FALSE));

    return types;
}

/* libpurple compares chat nicks through this too, so only whole keys and Tox IDs
 * change: "e d" must not become someone's "Ed". */
static const char *toxprpl_normalize(const PurpleAccount *account, const char *who)
{
    (void)account;
    static char buf[TOXPRPL_ADDRESS_HEX_LEN + 1];
    if (!toxprpl_is_hex_id(who)) {
        return who;
    }
    const size_t len = strlen(who);
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (char)toupper((unsigned char)who[i]);
    }
    buf[len] = '\0';
    return buf;
}

static bool sockaddr_to_ip(const struct sockaddr *addr, size_t addrlen, char ip[INET6_ADDRSTRLEN])
{
    if (addr == NULL) {
        return false;
    }
    if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin;
        memcpy(&sin, addr, sizeof(sin));
        return inet_ntop(AF_INET, &sin.sin_addr, ip, INET6_ADDRSTRLEN) != NULL;
    }
    if (addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        memcpy(&sin6, addr, sizeof(sin6));
        return inet_ntop(AF_INET6, &sin6.sin6_addr, ip, INET6_ADDRSTRLEN) != NULL;
    }
    return false;
}

static void on_bootstrap_dns_resolved(GSList *hosts, gpointer data, const char *error_message)
{
    Toxprpl_Dns_Req *req = (Toxprpl_Dns_Req *)data;
    Toxprpl_Context *ctx = req != NULL ? req->ctx : NULL;
    if (ctx != NULL && ctx->dns_queries != NULL) {
        g_hash_table_steal(ctx->dns_queries, req);
    }

    bool applied = false;
    while (hosts != NULL) {
        const size_t addrlen = GPOINTER_TO_SIZE(hosts->data);
        hosts = g_slist_delete_link(hosts, hosts);
        if (hosts == NULL) {
            break;
        }
        struct sockaddr *addr = (struct sockaddr *)hosts->data;
        hosts = g_slist_delete_link(hosts, hosts);

        if (!applied && error_message == NULL && ctx != NULL && ctx->tox != NULL && !ctx->closing) {
            char ip[INET6_ADDRSTRLEN];
            if (sockaddr_to_ip(addr, addrlen, ip)) {
                applied = toxprpl_bootstrap_ip(ctx->tox, ip, req->udp_port, req->tcp_port, req->key);
            }
        }
        g_free(addr);
    }

    if (error_message != NULL) {
        purple_debug_warning(TOXPRPL_PLUGIN_ID, "bootstrap DNS failed: %s\n", error_message);
    }
    g_free(req);
}

static void toxprpl_bootstrap_host(
    Toxprpl_Context *ctx,
    const char *host,
    uint16_t udp_port,
    uint16_t tcp_port,
    const uint8_t key[TOX_PUBLIC_KEY_SIZE])
{
    if (ctx == NULL || ctx->tox == NULL || ctx->closing || host == NULL || host[0] == '\0') {
        return;
    }
    if (g_hostname_is_ip_address(host)) {
        toxprpl_bootstrap_ip(ctx->tox, host, udp_port, tcp_port, key);
        return;
    }
    const uint16_t query_port = udp_port != 0 ? udp_port : tcp_port;
    if (query_port == 0) {
        return;
    }

    Toxprpl_Dns_Req *req = g_new0(Toxprpl_Dns_Req, 1);
    req->ctx = ctx;
    req->udp_port = udp_port;
    req->tcp_port = tcp_port;
    memcpy(req->key, key, TOX_PUBLIC_KEY_SIZE);
    g_hash_table_add(ctx->dns_queries, req);

    PurpleDnsQueryData *query = purple_dnsquery_a_account(
        ctx->account, host, (int)query_port, on_bootstrap_dns_resolved, req);
    /* Guard against synchronous callback invocation that already freed `req`. */
    if (g_hash_table_contains(ctx->dns_queries, req)) {
        if (query != NULL) {
            req->query = query;
        } else {
            g_hash_table_remove(ctx->dns_queries, req);
        }
    }
}

static void toxprpl_cancel_all_dns(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->dns_queries == NULL) {
        return;
    }
    GList *reqs = g_hash_table_get_keys(ctx->dns_queries);
    for (GList *it = reqs; it != NULL; it = it->next) {
        Toxprpl_Dns_Req *req = (Toxprpl_Dns_Req *)it->data;
        if (!g_hash_table_contains(ctx->dns_queries, req)) {
            continue;
        }
        g_hash_table_steal(ctx->dns_queries, req);
        if (req->query != NULL) {
            purple_dnsquery_destroy(req->query);
        }
        g_free(req);
    }
    g_list_free(reqs);
}

static bool account_uses_proxy(PurpleAccount *account)
{
    PurpleProxyInfo *proxy = purple_proxy_get_setup(account);
    return proxy != NULL && purple_proxy_info_get_type(proxy) != PURPLE_PROXY_NONE;
}

static void toxprpl_bootstrap(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->tox == NULL || ctx->closing) {
        return;
    }
    const char *host = purple_account_get_string(ctx->account, TOXPRPL_OPT_BOOTSTRAP_HOST, "");
    const int port = purple_account_get_int(ctx->account, TOXPRPL_OPT_BOOTSTRAP_PORT, 33445);
    const char *key_hex = purple_account_get_string(ctx->account, TOXPRPL_OPT_BOOTSTRAP_KEY, "");

    /* Looking up a host name would go around the proxy. */
    const bool via_proxy = account_uses_proxy(ctx->account);
    if (host != NULL && host[0] != '\0' && via_proxy && !g_hostname_is_ip_address(host)) {
        purple_debug_warning(TOXPRPL_PLUGIN_ID, "not looking up the custom bootstrap host through a proxy\n");
    } else if (host != NULL && host[0] != '\0' && port > 0 && port <= 65535 && key_hex != NULL && key_hex[0] != '\0') {
        uint8_t key[TOX_PUBLIC_KEY_SIZE];
        if (toxprpl_hex_to_bytes(key_hex, key, sizeof(key))) {
            toxprpl_bootstrap_host(ctx, host, (uint16_t)port, (uint16_t)port, key);
        } else {
            purple_debug_warning(TOXPRPL_PLUGIN_ID, "custom bootstrap key is invalid\n");
        }
    }

    const Toxprpl_Node *picked[4];
    const size_t n = toxprpl_bootstrap_pick(picked, G_N_ELEMENTS(picked), via_proxy);
    for (size_t i = 0; i < n; ++i) {
        uint8_t key[TOX_PUBLIC_KEY_SIZE];
        if (toxprpl_hex_to_bytes(picked[i]->pubkey_hex, key, sizeof(key))) {
            toxprpl_bootstrap_host(ctx, picked[i]->host, picked[i]->port, picked[i]->tcp_port, key);
        }
    }
}

static gboolean toxprpl_bootstrap_retry_cb(gpointer data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)data;
    if (ctx == NULL || ctx->tox == NULL || ctx->closing) {
        return FALSE;
    }
    if (tox_self_get_connection_status(ctx->tox) == TOX_CONNECTION_NONE) {
        purple_debug_info(TOXPRPL_PLUGIN_ID, "still offline, re-bootstrapping\n");
        toxprpl_bootstrap(ctx);
    }
    return TRUE;
}

static gboolean toxprpl_iterate_cb(gpointer data)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)data;
    if (ctx == NULL || ctx->tox == NULL || ctx->closing) {
        return FALSE;
    }
    ctx->iterate_timer = 0;
    tox_iterate(ctx->tox, ctx);
    if (!ctx->closing && ctx->tox != NULL) {
        guint interval = (guint)tox_iteration_interval(ctx->tox);
        if (interval == 0 || (toxprpl_av_has_active_call(ctx) && interval > 20)) {
            interval = 20;
        }
        ctx->iterate_timer = purple_timeout_add(interval, toxprpl_iterate_cb, ctx);
    }
    return FALSE;
}

static void on_self_connection_status(Tox *tox, Tox_Connection status, void *user_data)
{
    (void)tox;
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->gc == NULL) {
        return;
    }
    if (status != TOX_CONNECTION_NONE) {
        if (!ctx->connected) {
            ctx->connected = true;
            purple_connection_set_state(ctx->gc, PURPLE_CONNECTED);
            toxprpl_sync_friends_on_login(ctx);
            toxprpl_sync_groups_on_login(ctx);
            toxprpl_schedule_save(ctx);
        }
        purple_debug_info(
            TOXPRPL_PLUGIN_ID, "connected to Tox network (%s)\n",
            status == TOX_CONNECTION_UDP ? "UDP" : "TCP");
    } else {
        purple_debug_info(TOXPRPL_PLUGIN_ID, "disconnected from Tox network\n");
    }
}

static void toxprpl_apply_status(Toxprpl_Context *ctx, PurpleStatus *status, bool save)
{
    if (ctx == NULL || ctx->tox == NULL || status == NULL) {
        return;
    }
    const PurpleStatusType *type = purple_status_get_type(status);
    const Tox_User_Status tox_status = toxprpl_tox_status_from_purple(purple_status_type_get_primitive(type));
    tox_self_set_status(ctx->tox, tox_status);

    const char *msg = purple_status_get_attr_string(status, "message");
    if (msg != NULL) {
        char *plain = purple_markup_strip_html(msg);
        size_t len = strlen(plain);
        if (len > TOX_MAX_STATUS_MESSAGE_LENGTH) {
            len = toxprpl_utf8_chunk_len(plain, len, TOX_MAX_STATUS_MESSAGE_LENGTH);
        }
        tox_self_set_status_message(ctx->tox, (const uint8_t *)plain, len, NULL);
        g_free(plain);
    }
    if (save) {
        toxprpl_schedule_save(ctx);
    }
}

static void toxprpl_set_status(PurpleAccount *account, PurpleStatus *status)
{
    PurpleConnection *gc = purple_account_get_connection(account);
    if (gc == NULL) {
        return;
    }
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    toxprpl_apply_status(ctx, status, true);
}

/* Set up the account's proxy. Return why toxcore can't use it, if it can't: we
 * don't connect without the proxy instead. */
static const char *toxprpl_configure_proxy(PurpleAccount *account, struct Tox_Options *opts)
{
    PurpleProxyInfo *proxy = purple_proxy_get_setup(account);
    if (proxy == NULL) {
        return NULL;
    }
    Tox_Proxy_Type type;
    switch (purple_proxy_info_get_type(proxy)) {
    case PURPLE_PROXY_NONE:
        return NULL;
    /* An HTTP proxy from the HTTP_PROXY variable. */
    case PURPLE_PROXY_USE_ENVVAR:
    case PURPLE_PROXY_HTTP:
        type = TOX_PROXY_TYPE_HTTP;
        break;
    case PURPLE_PROXY_SOCKS5:
    case PURPLE_PROXY_TOR:
        type = TOX_PROXY_TYPE_SOCKS5;
        break;
    default:
        return "Tox only works through HTTP and SOCKS5 proxies.";
    }
    const char *host = purple_proxy_info_get_host(proxy);
    const int port = purple_proxy_info_get_port(proxy);
    if (host == NULL || host[0] == '\0' || port <= 0 || port > 65535) {
        return "The proxy needs a host name and a port.";
    }
    tox_options_set_proxy_type(opts, type);
    tox_options_set_proxy_host(opts, host);
    tox_options_set_proxy_port(opts, (uint16_t)port);
    tox_options_set_udp_enabled(opts, false);
    return NULL;
}

/* Only a failure to get a port can go away when libpurple tries again. */
static PurpleConnectionError tox_new_error_reason(Tox_Err_New err)
{
    switch (err) {
    case TOX_ERR_NEW_PORT_ALLOC:
        return PURPLE_CONNECTION_ERROR_NETWORK_ERROR;
    case TOX_ERR_NEW_PROXY_BAD_TYPE:
    case TOX_ERR_NEW_PROXY_BAD_HOST:
    case TOX_ERR_NEW_PROXY_BAD_PORT:
    case TOX_ERR_NEW_PROXY_NOT_FOUND:
        return PURPLE_CONNECTION_ERROR_INVALID_SETTINGS;
    default:
        return PURPLE_CONNECTION_ERROR_OTHER_ERROR;
    }
}

static void toxprpl_login(PurpleAccount *account)
{
    PurpleConnection *gc = purple_account_get_connection(account);
    purple_connection_set_state(gc, PURPLE_CONNECTING);
    purple_connection_update_progress(gc, "Starting Tox...", 0, 2);

    Toxprpl_Context *ctx = g_new0(Toxprpl_Context, 1);
    ctx->account = account;
    ctx->gc = gc;
    ctx->all_xfers = g_hash_table_new(g_direct_hash, g_direct_equal);
    ctx->xfers = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
    ctx->auth_reqs = g_hash_table_new_full(g_direct_hash, g_direct_equal, g_free, NULL);
    ctx->dns_queries = g_hash_table_new_full(g_direct_hash, g_direct_equal, g_free, NULL);
    ctx->buddy_removals = g_hash_table_new(g_direct_hash, g_direct_equal);
    ctx->group_peers = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)g_hash_table_destroy);
    ctx->new_joins = g_hash_table_new(g_direct_hash, g_direct_equal);
    purple_connection_set_protocol_data(gc, ctx);

    ctx->savedata_path = toxprpl_savedata_path(purple_user_dir(), purple_account_get_username(account));
    if (ctx->savedata_path == NULL) {
        purple_connection_error_reason(gc, PURPLE_CONNECTION_ERROR_OTHER_ERROR, "Invalid Tox account name.");
        return;
    }

    uint8_t *savedata = NULL;
    size_t savedata_len = 0;
    const char *password = purple_account_get_password(account);
    const Toxprpl_Load_Status load_status = toxprpl_savedata_load(
        ctx->savedata_path, password, &savedata, &savedata_len, &ctx->pass_key);
    if (load_status == TOXPRPL_LOAD_NEEDS_PASSWORD || load_status == TOXPRPL_LOAD_BAD_PASSWORD) {
        purple_connection_error_reason(
            gc, PURPLE_CONNECTION_ERROR_AUTHENTICATION_FAILED,
            load_status == TOXPRPL_LOAD_NEEDS_PASSWORD
                ? "Encrypted Tox profile requires a password."
                : "Wrong password for encrypted Tox profile.");
        return;
    }
    if (load_status == TOXPRPL_LOAD_IO_ERROR) {
        purple_connection_error_reason(gc, PURPLE_CONNECTION_ERROR_OTHER_ERROR, "Could not read Tox savedata.");
        return;
    }
    bool newly_encrypted = false;
    if (ctx->pass_key == NULL && password != NULL && password[0] != '\0') {
        ctx->pass_key = toxprpl_savedata_derive_key(password);
        if (ctx->pass_key == NULL) {
            toxprpl_memzero(savedata, savedata_len);
            g_free(savedata);
            purple_connection_error_reason(
                gc, PURPLE_CONNECTION_ERROR_OTHER_ERROR, "Failed to derive Tox encryption key.");
            return;
        }
        newly_encrypted = true;
    }

    Tox_Err_Options_New opt_err = TOX_ERR_OPTIONS_NEW_OK;
    struct Tox_Options *opts = tox_options_new(&opt_err);
    if (opts == NULL || opt_err != TOX_ERR_OPTIONS_NEW_OK) {
        toxprpl_memzero(savedata, savedata_len);
        g_free(savedata);
        purple_connection_error_reason(gc, PURPLE_CONNECTION_ERROR_OTHER_ERROR, "Could not allocate Tox options.");
        return;
    }

    tox_options_set_udp_enabled(opts, purple_account_get_bool(account, TOXPRPL_OPT_UDP, TRUE));
    tox_options_set_ipv6_enabled(opts, purple_account_get_bool(account, TOXPRPL_OPT_IPV6, TRUE));
    tox_options_set_local_discovery_enabled(
        opts, purple_account_get_bool(account, TOXPRPL_OPT_LOCAL_DISCOVERY, TRUE));
    tox_options_set_experimental_groups_persistence(opts, true);
    const char *proxy_error = toxprpl_configure_proxy(account, opts);
    if (proxy_error != NULL) {
        tox_options_free(opts);
        toxprpl_memzero(savedata, savedata_len);
        g_free(savedata);
        purple_connection_error_reason(gc, PURPLE_CONNECTION_ERROR_INVALID_SETTINGS, proxy_error);
        return;
    }

    if (savedata != NULL && savedata_len > 0) {
        tox_options_set_savedata_type(opts, TOX_SAVEDATA_TYPE_TOX_SAVE);
        tox_options_set_savedata_data(opts, savedata, savedata_len);
    }

    Tox_Err_New new_err = TOX_ERR_NEW_OK;
    ctx->tox = tox_new(opts, &new_err);
    tox_options_free(opts);
    toxprpl_memzero(savedata, savedata_len);
    g_free(savedata);

    if (ctx->tox == NULL || new_err != TOX_ERR_NEW_OK) {
        char *msg = g_strdup_printf("Failed to create Tox instance: %s", tox_err_new_to_string(new_err));
        purple_connection_error_reason(gc, tox_new_error_reason(new_err), msg);
        g_free(msg);
        return;
    }

    /* Set initial nickname from account alias or username if the profile has none. */
    bool nick_initialized = false;
    if (tox_self_get_name_size(ctx->tox) == 0) {
        const char *nick = purple_account_get_alias(account);
        if (nick == NULL || nick[0] == '\0') {
            nick = purple_account_get_username(account);
        }
        if (nick != NULL && nick[0] != '\0') {
            size_t len = strlen(nick);
            if (len > TOX_MAX_NAME_LENGTH) {
                len = toxprpl_utf8_chunk_len(nick, len, TOX_MAX_NAME_LENGTH);
            }
            tox_self_set_name(ctx->tox, (const uint8_t *)nick, len, NULL);
            nick_initialized = true;
        }
    }

    tox_callback_self_connection_status(ctx->tox, on_self_connection_status);
    toxprpl_register_friend_callbacks(ctx->tox);
    toxprpl_register_group_callbacks(ctx->tox);
    toxprpl_register_file_callbacks(ctx->tox);
    toxprpl_av_init(ctx);

    toxprpl_apply_status(ctx, purple_account_get_active_status(account), false);
    if (load_status == TOXPRPL_LOAD_NOT_FOUND || newly_encrypted) {
        toxprpl_save(ctx);
    } else if (nick_initialized) {
        toxprpl_schedule_save(ctx);
    }

    purple_connection_update_progress(gc, "Connecting to Tox network...", 1, 2);
    toxprpl_bootstrap(ctx);

    ctx->iterate_timer = purple_timeout_add(
        (guint)tox_iteration_interval(ctx->tox), toxprpl_iterate_cb, ctx);
    ctx->bootstrap_timer = purple_timeout_add_seconds(30, toxprpl_bootstrap_retry_cb, ctx);
}

static void toxprpl_close(PurpleConnection *gc)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL) {
        return;
    }
    ctx->closing = true;
    if (ctx->iterate_timer != 0) {
        purple_timeout_remove(ctx->iterate_timer);
        ctx->iterate_timer = 0;
    }
    if (ctx->bootstrap_timer != 0) {
        purple_timeout_remove(ctx->bootstrap_timer);
        ctx->bootstrap_timer = 0;
    }
    if (ctx->save_timer != 0) {
        purple_timeout_remove(ctx->save_timer);
        ctx->save_timer = 0;
    }
    toxprpl_cancel_all_dns(ctx);
    toxprpl_cancel_buddy_removals(ctx);
    purple_request_close_with_handle(gc);
    purple_notify_close_with_handle(gc);
    purple_account_request_close_with_account(ctx->account);
    toxprpl_cancel_all_xfers(ctx);
    /* ToxAV must be closed before tox_kill. */
    toxprpl_av_close(ctx);

    toxprpl_save(ctx);
    tox_kill(ctx->tox);
    ctx->tox = NULL;
    tox_pass_key_free(ctx->pass_key);
    ctx->pass_key = NULL;

    if (ctx->auth_reqs != NULL) {
        g_hash_table_destroy(ctx->auth_reqs);
    }
    if (ctx->dns_queries != NULL) {
        g_hash_table_destroy(ctx->dns_queries);
    }
    if (ctx->buddy_removals != NULL) {
        g_hash_table_destroy(ctx->buddy_removals);
    }
    if (ctx->all_xfers != NULL) {
        g_hash_table_destroy(ctx->all_xfers);
    }
    if (ctx->xfers != NULL) {
        g_hash_table_destroy(ctx->xfers);
    }
    if (ctx->new_joins != NULL) {
        g_hash_table_destroy(ctx->new_joins);
    }
    if (ctx->group_peers != NULL) {
        g_hash_table_destroy(ctx->group_peers);
    }
    g_free(ctx->savedata_path);
    g_free(ctx);
    purple_connection_set_protocol_data(gc, NULL);
}

static void toxprpl_set_public_alias(
    PurpleConnection *gc,
    const char *alias,
    PurpleSetPublicAliasSuccessCallback success_cb,
    PurpleSetPublicAliasFailureCallback failure_cb)
{
    PurpleAccount *account = purple_connection_get_account(gc);
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        if (failure_cb != NULL) {
            failure_cb(account, "Not connected.");
        }
        return;
    }
    const char *name = alias != NULL ? alias : "";
    size_t len = strlen(name);
    if (len > TOX_MAX_NAME_LENGTH) {
        len = toxprpl_utf8_chunk_len(name, len, TOX_MAX_NAME_LENGTH);
    }
    Tox_Err_Set_Info err = TOX_ERR_SET_INFO_OK;
    if (!tox_self_set_name(ctx->tox, (const uint8_t *)name, len, &err) || err != TOX_ERR_SET_INFO_OK) {
        if (failure_cb != NULL) {
            failure_cb(account, "Failed to update Tox nickname.");
        }
        return;
    }
    toxprpl_schedule_save(ctx);
    if (success_cb != NULL) {
        success_cb(account, name);
    }
}

static void toxprpl_show_id_done(void *user_data, const char *value)
{
    (void)user_data;
    (void)value;
}

static void toxprpl_action_show_id(PurplePluginAction *action)
{
    PurpleConnection *gc = (PurpleConnection *)action->context;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        return;
    }
    uint8_t addr[TOX_ADDRESS_SIZE];
    tox_self_get_address(ctx->tox, addr);
    char hex[TOXPRPL_ADDRESS_HEX_LEN + 1];
    toxprpl_bytes_to_hex(addr, sizeof(addr), hex);

    /* libpurple needs an OK callback. Pidgin needs a cancel label, or the dialog
     * has no buttons. */
    purple_request_input(
        gc, "Tox ID", "Your Tox ID",
        "Share this 76-character Tox ID so others can add you.",
        hex, FALSE, FALSE, NULL,
        "OK", G_CALLBACK(toxprpl_show_id_done), "Close", NULL,
        ctx->account, NULL, NULL, NULL);
}

static void toxprpl_nospam_ok_cb(void *user_data, const char *value)
{
    Toxprpl_Context *ctx = (Toxprpl_Context *)user_data;
    if (ctx == NULL || ctx->tox == NULL || ctx->closing || value == NULL) {
        return;
    }
    uint8_t bytes[TOX_NOSPAM_SIZE];
    if (!toxprpl_hex_to_bytes(value, bytes, sizeof(bytes))) {
        purple_notify_error(ctx->gc, "Invalid nospam", "Nospam must be 8 hexadecimal characters.", NULL);
        return;
    }
    const uint32_t nospam = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16)
        | ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
    tox_self_set_nospam(ctx->tox, nospam);
    toxprpl_schedule_save(ctx);
}

static void toxprpl_action_change_nospam(PurplePluginAction *action)
{
    PurpleConnection *gc = (PurpleConnection *)action->context;
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL) {
        return;
    }
    const uint32_t cur = tox_self_get_nospam(ctx->tox);
    char hex[TOX_NOSPAM_SIZE * 2 + 1];
    snprintf(hex, sizeof(hex), "%08X", cur);

    purple_request_input(
        gc, "Change Nospam", "Enter 8-character hex nospam",
        "Changing nospam changes your Tox ID without affecting existing friends.",
        hex, FALSE, FALSE, NULL,
        "Save", G_CALLBACK(toxprpl_nospam_ok_cb),
        "Cancel", NULL,
        ctx->account, NULL, NULL, ctx);
}

static GList *toxprpl_actions(PurplePlugin *plugin, gpointer context)
{
    (void)plugin;
    (void)context;
    GList *list = NULL;
    list = g_list_append(list, purple_plugin_action_new("Show my Tox ID...", toxprpl_action_show_id));
    list = g_list_append(list, purple_plugin_action_new("Change nospam...", toxprpl_action_change_nospam));
    return list;
}

static PurplePluginProtocolInfo prpl_info = {
    .options = OPT_PROTO_PASSWORD_OPTIONAL | OPT_PROTO_CHAT_TOPIC | OPT_PROTO_UNIQUE_CHATNAME,
    .icon_spec = NO_BUDDY_ICONS,
    .list_icon = toxprpl_list_icon,
    .status_text = toxprpl_status_text,
    .tooltip_text = toxprpl_tooltip_text,
    .status_types = toxprpl_status_types,
    .chat_info = toxprpl_chat_info,
    .chat_info_defaults = toxprpl_chat_info_defaults,
    .login = toxprpl_login,
    .close = toxprpl_close,
    .send_im = toxprpl_send_im,
    .send_typing = toxprpl_send_typing,
    .get_info = toxprpl_get_info,
    .set_status = toxprpl_set_status,
    .add_buddy = toxprpl_add_buddy,
    .remove_buddy = toxprpl_remove_buddy,
    .join_chat = toxprpl_join_chat,
    .reject_chat = toxprpl_reject_chat,
    .get_chat_name = toxprpl_get_chat_name,
    .chat_invite = toxprpl_chat_invite,
    .chat_leave = toxprpl_chat_leave,
    .chat_send = toxprpl_chat_send,
    .normalize = toxprpl_normalize,
    .set_chat_topic = toxprpl_set_chat_topic,
    .roomlist_get_list = toxprpl_roomlist_get_list,
    .roomlist_cancel = toxprpl_roomlist_cancel,
    .can_receive_file = toxprpl_can_receive_file,
    .send_file = toxprpl_send_file,
    .new_xfer = toxprpl_new_xfer,
    .struct_size = sizeof(PurplePluginProtocolInfo),
    .set_public_alias = toxprpl_set_public_alias,
#ifdef TOXPRPL_ENABLE_AV
    .initiate_media = toxprpl_initiate_media,
    .get_media_caps = toxprpl_get_media_caps,
#endif
    .add_buddy_with_invite = toxprpl_add_buddy_with_invite,
};

PurplePluginProtocolInfo *toxprpl_get_protocol_info(void)
{
    return &prpl_info;
}

static gboolean toxprpl_load(PurplePlugin *plugin)
{
    toxprpl_av_plugin_load(plugin);
    toxprpl_register_chat_commands();
    return TRUE;
}

static gboolean toxprpl_unload(PurplePlugin *plugin)
{
    (void)plugin;
    toxprpl_unregister_chat_commands();
    toxprpl_av_plugin_unload();
    return TRUE;
}

static PurplePluginInfo info = {
    .magic = PURPLE_PLUGIN_MAGIC,
    .major_version = PURPLE_MAJOR_VERSION,
    .minor_version = PURPLE_MINOR_VERSION,
    .type = PURPLE_PLUGIN_PROTOCOL,
    .priority = PURPLE_PRIORITY_DEFAULT,
    .id = TOXPRPL_PLUGIN_ID,
    .name = "Tox",
    .version = TOXPRPL_VERSION,
    .summary = "Tox protocol plugin",
    .description = "Adds Tox peer-to-peer encrypted messaging to libpurple hosts.",
    .author = "The TokTok Team",
    .homepage = "https://toktok.ltd",
    .load = toxprpl_load,
    .unload = toxprpl_unload,
    .extra_info = &prpl_info,
    .actions = toxprpl_actions,
};

static void init_plugin(PurplePlugin *plugin)
{
    (void)plugin;
    prpl_info.protocol_options = g_list_append(
        prpl_info.protocol_options,
        purple_account_option_bool_new("Enable UDP", TOXPRPL_OPT_UDP, TRUE));
    prpl_info.protocol_options = g_list_append(
        prpl_info.protocol_options,
        purple_account_option_bool_new("Enable IPv6", TOXPRPL_OPT_IPV6, TRUE));
    prpl_info.protocol_options = g_list_append(
        prpl_info.protocol_options,
        purple_account_option_bool_new("Enable LAN discovery", TOXPRPL_OPT_LOCAL_DISCOVERY, TRUE));
    prpl_info.protocol_options = g_list_append(
        prpl_info.protocol_options,
        purple_account_option_string_new("Custom bootstrap host", TOXPRPL_OPT_BOOTSTRAP_HOST, ""));
    prpl_info.protocol_options = g_list_append(
        prpl_info.protocol_options,
        purple_account_option_int_new("Custom bootstrap port", TOXPRPL_OPT_BOOTSTRAP_PORT, 33445));
    prpl_info.protocol_options = g_list_append(
        prpl_info.protocol_options,
        purple_account_option_string_new("Custom bootstrap public key", TOXPRPL_OPT_BOOTSTRAP_KEY, ""));
}

PURPLE_INIT_PLUGIN(tox, init_plugin, info)
