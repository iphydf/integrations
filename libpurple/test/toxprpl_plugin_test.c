/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxprpl_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <glib.h>
#include <glib/gstdio.h>

#include <purple.h>

static int g_open_requests = 0;
static int g_closed_requests = 0;
static int g_open_auth_reqs = 0;
static int g_closed_auth_reqs = 0;
static int g_dns_started = 0;
static int g_dns_destroyed = 0;
static int g_dns_pending = 0;
static GCallback g_last_input_ok_cb = NULL;
static const char *g_last_input_cancel_text = NULL;
static int g_connection_errors = 0;
static PurpleConnectionError g_last_connection_error = PURPLE_CONNECTION_ERROR_OTHER_ERROR;

static guint glib_timeout_add(guint interval, GSourceFunc function, gpointer data)
{
    return g_timeout_add(interval, function, data);
}

static gboolean glib_source_remove(guint handle)
{
    return g_source_remove(handle);
}

static guint glib_input_add(int fd, PurpleInputCondition cond, PurpleInputFunction func, gpointer user_data)
{
    (void)fd;
    (void)cond;
    (void)func;
    (void)user_data;
    return 0;
}

static PurpleEventLoopUiOps eventloop_ops = {
    .timeout_add = glib_timeout_add,
    .timeout_remove = glib_source_remove,
    .input_add = glib_input_add,
    .input_remove = glib_source_remove,
};

static void *mock_request_input(
    const char *title, const char *primary, const char *secondary,
    const char *default_value, gboolean multiline, gboolean masked, gchar *hint,
    const char *ok_text, GCallback ok_cb, const char *cancel_text, GCallback cancel_cb,
    PurpleAccount *account, const char *who, PurpleConversation *conv, void *user_data)
{
    (void)title;
    (void)primary;
    (void)secondary;
    (void)default_value;
    (void)multiline;
    (void)masked;
    (void)hint;
    (void)ok_text;
    (void)cancel_cb;
    (void)account;
    (void)who;
    (void)conv;
    (void)user_data;
    g_last_input_ok_cb = ok_cb;
    g_last_input_cancel_text = cancel_text;
    ++g_open_requests;
    return g_new0(int, 1);
}

static void *mock_request_file(
    const char *title, const char *filename, gboolean savedialog,
    GCallback ok_cb, GCallback cancel_cb,
    PurpleAccount *account, const char *who, PurpleConversation *conv, void *user_data)
{
    (void)title;
    (void)filename;
    (void)savedialog;
    (void)ok_cb;
    (void)cancel_cb;
    (void)account;
    (void)who;
    (void)conv;
    (void)user_data;
    ++g_open_requests;
    return g_new0(int, 1);
}

static void mock_close_request(PurpleRequestType type, void *ui_handle)
{
    (void)type;
    if (ui_handle != NULL) {
        --g_open_requests;
        ++g_closed_requests;
        g_free(ui_handle);
    }
}

static PurpleRequestUiOps request_ops = {
    .request_input = mock_request_input,
    .request_file = mock_request_file,
    .close_request = mock_close_request,
};

static void *mock_request_authorize(
    PurpleAccount *account, const char *remote_user, const char *id,
    const char *alias, const char *message, gboolean on_list,
    PurpleAccountRequestAuthorizationCb authorize_cb,
    PurpleAccountRequestAuthorizationCb deny_cb, void *user_data)
{
    (void)account;
    (void)remote_user;
    (void)id;
    (void)alias;
    (void)message;
    (void)on_list;
    (void)authorize_cb;
    (void)deny_cb;
    (void)user_data;
    ++g_open_auth_reqs;
    return g_new0(int, 1);
}

static void mock_close_account_request(void *ui_handle)
{
    if (ui_handle != NULL) {
        --g_open_auth_reqs;
        ++g_closed_auth_reqs;
        g_free(ui_handle);
    }
}

static PurpleAccountUiOps account_ops = {
    .request_authorize = mock_request_authorize,
    .close_account_request = mock_close_account_request,
};

static gboolean mock_dns_resolve(
    PurpleDnsQueryData *query_data,
    PurpleDnsQueryResolvedCallback resolved_cb,
    PurpleDnsQueryFailedCallback failed_cb)
{
    (void)query_data;
    (void)resolved_cb;
    (void)failed_cb;
    ++g_dns_started;
    ++g_dns_pending;
    /* Keep the query pending so toxprpl_close exercises cancellation. */
    return TRUE;
}

static void mock_dns_destroy(PurpleDnsQueryData *query_data)
{
    (void)query_data;
    ++g_dns_destroyed;
    --g_dns_pending;
}

static PurpleDnsQueryUiOps dns_ops = {
    .resolve_host = mock_dns_resolve,
    .destroy = mock_dns_destroy,
};

static PurpleCoreUiOps core_ops = {0};

static void on_connection_error(PurpleConnection *gc, PurpleConnectionError err, const gchar *desc, void *data)
{
    (void)gc;
    (void)desc;
    (void)data;
    ++g_connection_errors;
    g_last_connection_error = err;
}

static void pump(void)
{
    while (g_main_context_iteration(NULL, FALSE)) {
    }
}

static PurpleAccount *connect_account(const char *name, PurpleProxyInfo *proxy)
{
    PurpleAccount *account = purple_account_new(name, "prpl-tox");
    CHECK(account != NULL);
    if (proxy != NULL) {
        purple_account_set_proxy_info(account, proxy);
    }
    purple_accounts_add(account);
    purple_account_set_status(account, "online", TRUE, NULL);
    purple_account_set_enabled(account, "toxprpl-plugin-test", TRUE);
    if (purple_account_get_connection(account) == NULL) {
        purple_account_connect(account);
    }
    pump();
    return account;
}

static PurpleProxyInfo *new_proxy(PurpleProxyType type, const char *host, int port)
{
    PurpleProxyInfo *proxy = purple_proxy_info_new();
    purple_proxy_info_set_type(proxy, type);
    purple_proxy_info_set_host(proxy, host);
    purple_proxy_info_set_port(proxy, port);
    return proxy;
}

static void disconnect_account(PurpleAccount *account)
{
    if (purple_account_get_connection(account) != NULL) {
        purple_account_disconnect(account);
    }
    pump();
    purple_accounts_delete(account);
}

static void test_proxy_settings(void)
{
    /* Proxies toxcore can't use refuse to connect rather than going direct. */
    g_connection_errors = 0;
    PurpleAccount *socks4 = connect_account("socks4", new_proxy(PURPLE_PROXY_SOCKS4, "127.0.0.1", 1080));
    CHECK(g_connection_errors == 1);
    CHECK(g_last_connection_error == PURPLE_CONNECTION_ERROR_INVALID_SETTINGS);
    disconnect_account(socks4);

    g_connection_errors = 0;
    PurpleAccount *no_host = connect_account("nohost", new_proxy(PURPLE_PROXY_SOCKS5, "", 1080));
    CHECK(g_connection_errors == 1);
    CHECK(g_last_connection_error == PURPLE_CONNECTION_ERROR_INVALID_SETTINGS);
    disconnect_account(no_host);

    /* Through a proxy, bootstrap host names aren't looked up locally. */
    g_connection_errors = 0;
    g_dns_started = 0;
    PurpleAccount *account = purple_account_new("socks5", "prpl-tox");
    purple_account_set_string(account, "bootstrap_host", "bootstrap.example.test");
    purple_account_set_int(account, "bootstrap_port", 33445);
    purple_account_set_string(
        account, "bootstrap_key",
        "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C");
    purple_account_set_proxy_info(account, new_proxy(PURPLE_PROXY_SOCKS5, "127.0.0.1", 1080));
    purple_accounts_add(account);
    purple_account_set_status(account, "online", TRUE, NULL);
    purple_account_set_enabled(account, "toxprpl-plugin-test", TRUE);
    if (purple_account_get_connection(account) == NULL) {
        purple_account_connect(account);
    }
    pump();
    CHECK(g_connection_errors == 0);
    CHECK(purple_account_get_connection(account) != NULL);
    CHECK(g_dns_started == 0);
    disconnect_account(account);

    /* A proxy from the environment is a proxy too. */
    g_setenv("HTTP_PROXY", "http://127.0.0.1:3128", TRUE);
    g_connection_errors = 0;
    g_dns_started = 0;
    PurpleAccount *env = connect_account("envproxy", new_proxy(PURPLE_PROXY_USE_ENVVAR, NULL, 0));
    CHECK(g_connection_errors == 0);
    CHECK(purple_account_get_connection(env) != NULL);
    CHECK(g_dns_started == 0);
    disconnect_account(env);
    g_unsetenv("HTTP_PROXY");
}

static void test_bad_savedata(void)
{
    char *dir = g_build_filename(purple_user_dir(), "tox", NULL);
    CHECK(g_mkdir_with_parents(dir, 0700) == 0);

    /* An empty profile is damaged, not missing: don't replace it with a new identity. */
    char *empty_path = g_build_filename(dir, "empty.tox", NULL);
    CHECK(g_file_set_contents(empty_path, "", 0, NULL));
    g_connection_errors = 0;
    PurpleAccount *empty = connect_account("empty", NULL);
    CHECK(g_connection_errors == 1);
    CHECK(purple_connection_error_is_fatal(g_last_connection_error));
    disconnect_account(empty);
    char *raw = NULL;
    gsize raw_len = 1;
    CHECK(g_file_get_contents(empty_path, &raw, &raw_len, NULL));
    CHECK(raw_len == 0);
    g_free(raw);

    /* A link to a profile that isn't there (e.g. an unmounted disk) is an error. */
    char *link_path = g_build_filename(dir, "dangling.tox", NULL);
    char *target = g_build_filename(purple_user_dir(), "unmounted", "dangling.tox", NULL);
    CHECK(symlink(target, link_path) == 0);
    g_connection_errors = 0;
    PurpleAccount *dangling = connect_account("dangling", NULL);
    CHECK(g_connection_errors == 1);
    CHECK(purple_connection_error_is_fatal(g_last_connection_error));
    disconnect_account(dangling);
    CHECK(g_file_test(link_path, G_FILE_TEST_IS_SYMLINK));
    CHECK(!g_file_test(target, G_FILE_TEST_EXISTS));

    /* A profile toxcore can't load won't load on a retry either. */
    char *garbage_path = g_build_filename(dir, "garbage.tox", NULL);
    CHECK(g_file_set_contents(garbage_path, "not a tox profile, just some text", -1, NULL));
    g_connection_errors = 0;
    PurpleAccount *garbage = connect_account("garbage", NULL);
    CHECK(g_connection_errors == 1);
    CHECK(purple_connection_error_is_fatal(g_last_connection_error));
    disconnect_account(garbage);

    g_free(garbage_path);
    g_free(target);
    g_free(link_path);
    g_free(empty_path);
    g_free(dir);
}

static guint roomlist_size(PurpleConnection *gc)
{
    PurplePluginProtocolInfo *prpl = PURPLE_PLUGIN_PROTOCOL_INFO(gc->prpl);
    PurpleRoomlist *rl = prpl->roomlist_get_list(gc);
    CHECK(rl != NULL);
    const guint size = g_list_length(rl->rooms);
    purple_roomlist_unref(rl);
    return size;
}

static void test_chat_rejoin_and_leave(void)
{
    PurpleAccount *account = connect_account("chatter", NULL);
    PurpleConnection *gc = purple_account_get_connection(account);
    CHECK(gc != NULL);
    PurplePluginProtocolInfo *prpl = PURPLE_PLUGIN_PROTOCOL_INFO(gc->prpl);

    GHashTable *comp = prpl->chat_info_defaults(gc, "room-a");
    prpl->join_chat(gc, comp);
    g_hash_table_destroy(comp);
    PurpleConversation *room_a = purple_find_chat(gc, 1);
    CHECK(room_a != NULL);
    CHECK(roomlist_size(gc) == 1);

    /* Pidgin and Finch rejoin an open chat from its conversation name. */
    GHashTable *rejoin = prpl->chat_info_defaults(gc, purple_conversation_get_name(room_a));
    prpl->join_chat(gc, rejoin);
    g_hash_table_destroy(rejoin);
    CHECK(roomlist_size(gc) == 1);
    CHECK(purple_find_chat(gc, 1) == room_a);

    /* A password toxcore can't take doesn't make an open group. */
    GHashTable *pw = prpl->chat_info_defaults(gc, "pw-room");
    g_hash_table_replace(pw, (gpointer)"password", g_strdup("0123456789012345678901234567890123"));
    prpl->join_chat(gc, pw);
    g_hash_table_destroy(pw);
    CHECK(roomlist_size(gc) == 1);

    /* /leave in a tab that already left doesn't touch the group now in its slot. */
    char *err = NULL;
    CHECK(purple_cmd_do_command(room_a, "leave", "leave", &err) == PURPLE_CMD_STATUS_OK);
    CHECK(purple_conv_chat_has_left(PURPLE_CONV_CHAT(room_a)));
    CHECK(roomlist_size(gc) == 0);
    /* Let tox_iterate delete the left group to free up the group number. */
    for (int i = 0; i < 100; ++i) {
        g_usleep(10000);
        pump();
    }
    GHashTable *comp_b = prpl->chat_info_defaults(gc, "room-b");
    prpl->join_chat(gc, comp_b);
    g_hash_table_destroy(comp_b);
    PurpleConversation *room_b = NULL;
    for (GList *it = purple_get_chats(); it != NULL; it = it->next) {
        PurpleConversation *conv = (PurpleConversation *)it->data;
        if (strcmp(purple_conversation_get_title(conv), "room-b") == 0) {
            room_b = conv;
        }
    }
    CHECK(room_b != NULL && room_b != room_a);
    CHECK(purple_conv_chat_get_id(PURPLE_CONV_CHAT(room_b)) == purple_conv_chat_get_id(PURPLE_CONV_CHAT(room_a)));
    CHECK(purple_cmd_do_command(room_a, "leave", "leave", &err) == PURPLE_CMD_STATUS_FAILED);
    g_free(err);
    CHECK(roomlist_size(gc) == 1);

    purple_conversation_destroy(room_a);
    disconnect_account(account);
}

static void remove_dir_recursive(const char *path)
{
    GDir *dir = g_dir_open(path, 0, NULL);
    if (dir != NULL) {
        const char *entry = NULL;
        while ((entry = g_dir_read_name(dir)) != NULL) {
            char *child = g_build_filename(path, entry, NULL);
            if (g_file_test(child, G_FILE_TEST_IS_DIR)) {
                remove_dir_recursive(child);
            } else {
                g_unlink(child);
            }
            g_free(child);
        }
        g_dir_close(dir);
    }
    g_rmdir(path);
}

static void test_account_lifecycle_and_close_cleanup(PurplePlugin *plugin)
{
    PurplePluginProtocolInfo *prpl = PURPLE_PLUGIN_PROTOCOL_INFO(plugin);
    PurpleAccount *account = purple_account_new("alice", "prpl-tox");
    CHECK(account != NULL);
    purple_account_set_password(account, "test-pass");
    purple_account_set_remember_password(account, TRUE);
    purple_account_set_string(account, "bootstrap_host", "bootstrap.example.test");
    purple_account_set_int(account, "bootstrap_port", 33445);
    purple_account_set_string(
        account, "bootstrap_key",
        "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C");
    purple_accounts_add(account);

    purple_account_set_status(account, "online", TRUE, NULL);
    purple_account_set_enabled(account, "toxprpl-plugin-test", TRUE);
    if (purple_account_get_connection(account) == NULL) {
        purple_account_connect(account);
    }

    PurpleConnection *gc = purple_account_get_connection(account);
    CHECK(gc != NULL);
    CHECK(purple_connection_get_protocol_data(gc) != NULL);

    /* Pump idle timeouts so libpurple dispatches purple_dnsquery_a_account. */
    while (g_main_context_iteration(NULL, FALSE)) {
    }

    /* Custom bootstrap hostname must have used libpurple async DNS. */
    CHECK(g_dns_started >= 1);
    CHECK(g_dns_pending == g_dns_started);

    /* Open the "Show my Tox ID..." dialog: libpurple needs an OK callback, and
     * Pidgin a cancel label, or there's no dialog or no buttons. */
    GList *actions = plugin->info->actions(plugin, gc);
    CHECK(g_list_length(actions) == 2);
    PurplePluginAction *id_action = (PurplePluginAction *)g_list_nth_data(actions, 0);
    id_action->context = gc;
    id_action->callback(id_action);
    CHECK(g_open_requests == 1);
    CHECK(g_last_input_ok_cb != NULL);
    CHECK(g_last_input_cancel_text != NULL);

    /* Open the "Change nospam..." input dialog. */
    PurplePluginAction *nospam_action = (PurplePluginAction *)g_list_nth_data(actions, 1);
    nospam_action->context = gc;
    nospam_action->callback(nospam_action);
    CHECK(g_open_requests == 2);
    for (GList *it = actions; it != NULL; it = it->next) {
        purple_plugin_action_free((PurplePluginAction *)it->data);
    }
    g_list_free(actions);

    /* Create a friend and open an outgoing file picker without picking a file. */
    const char *peer_pk = "1111111111111111111111111111111111111111111111111111111111111111";
    PurpleGroup *grp = purple_group_new("Friends");
    purple_blist_add_group(grp, NULL);
    PurpleBuddy *buddy = purple_buddy_new(account, peer_pk, NULL);
    purple_blist_add_buddy(buddy, NULL, grp, NULL);
    prpl->add_buddy(gc, buddy, grp);

    PurpleXfer *xfer = prpl->new_xfer(gc, peer_pk);
    CHECK(xfer != NULL);
    CHECK(xfer->data != NULL);
    purple_xfer_ref(xfer);
    purple_xfer_request(xfer);
    CHECK(g_open_requests == 3);

    /* Removing a buddy must cancel all transfers belonging to that friend. */
    const char *peer2_pk = "3333333333333333333333333333333333333333333333333333333333333333";
    PurpleBuddy *buddy2 = purple_buddy_new(account, peer2_pk, NULL);
    purple_blist_add_buddy(buddy2, NULL, grp, NULL);
    prpl->add_buddy(gc, buddy2, grp);
    PurpleXfer *xfer2 = prpl->new_xfer(gc, peer2_pk);
    CHECK(xfer2 != NULL);
    CHECK(xfer2->data != NULL);
    purple_xfer_ref(xfer2);
    prpl->remove_buddy(gc, buddy2, grp);
    CHECK(xfer2->data == NULL);
    CHECK(purple_xfer_get_status(xfer2) == PURPLE_XFER_STATUS_CANCEL_LOCAL);
    purple_xfer_unref(xfer2);

    /* Invalid buddy additions must be removed on an idle tick, not inside add_buddy. */
    PurpleBuddy *bad_buddy = purple_buddy_new(account, "not-a-tox-id", NULL);
    purple_blist_add_buddy(bad_buddy, NULL, grp, NULL);
    prpl->add_buddy(gc, bad_buddy, grp);
    CHECK(purple_find_buddy(account, "not-a-tox-id") == bad_buddy);
    while (g_main_context_iteration(NULL, FALSE)) {
    }
    CHECK(purple_find_buddy(account, "not-a-tox-id") == NULL);

    /* Create default (private) and explicit public chats. */
    GHashTable *priv_comp = prpl->chat_info_defaults(gc, "priv-room");
    prpl->join_chat(gc, priv_comp);
    g_hash_table_destroy(priv_comp);
    CHECK(purple_find_chat(gc, 1) != NULL);
    CHECK(prpl->chat_send(gc, 1, "hello", PURPLE_MESSAGE_SEND) > 0);

    GHashTable *pub_comp = prpl->chat_info_defaults(gc, "pub-room");
    g_hash_table_replace(pub_comp, (gpointer)"privacy", g_strdup("public"));
    prpl->join_chat(gc, pub_comp);
    g_hash_table_destroy(pub_comp);
    CHECK(purple_find_chat(gc, 2) != NULL);

    /* Closing a tab disconnects without deleting the group; roomlist can reconnect it. */
    PurpleConversation *pub_conv = purple_find_chat(gc, 2);
    CHECK(pub_conv != NULL);
    prpl->chat_leave(gc, 2);
    serv_got_chat_left(gc, 2);
    purple_conversation_destroy(pub_conv);
    CHECK(purple_find_chat(gc, 2) == NULL);

    PurpleRoomlist *rl = prpl->roomlist_get_list(gc);
    CHECK(rl != NULL);
    CHECK(!purple_roomlist_get_in_progress(rl));
    CHECK(g_list_length(rl->rooms) == 2);
    PurpleRoomlistRoom *pub_room = NULL;
    for (GList *it = rl->rooms; it != NULL; it = it->next) {
        PurpleRoomlistRoom *r = (PurpleRoomlistRoom *)it->data;
        if (strcmp(purple_roomlist_room_get_name(r), "pub-room") == 0) {
            pub_room = r;
            const char *st = (const char *)g_list_nth_data(purple_roomlist_room_get_fields(r), 0);
            CHECK(st != NULL && strcmp(st, "Disconnected") == 0);
        }
    }
    CHECK(pub_room != NULL);
    purple_roomlist_room_join(rl, pub_room);
    purple_roomlist_unref(rl);
    PurpleConversation *pub_rejoined = purple_find_chat(gc, 2);
    CHECK(pub_rejoined != NULL);

    /* /leave permanently leaves the group and removes it from saved groups. */
    char *cmd_err = NULL;
    CHECK(purple_cmd_do_command(pub_rejoined, "leave bye", "leave bye", &cmd_err)
        == PURPLE_CMD_STATUS_OK);
    CHECK(cmd_err == NULL);
    CHECK(purple_conv_chat_has_left(PURPLE_CONV_CHAT(pub_rejoined)));
    purple_conversation_destroy(pub_rejoined);
    CHECK(purple_find_chat(gc, 2) == NULL);

    PurpleRoomlist *rl2 = prpl->roomlist_get_list(gc);
    CHECK(rl2 != NULL);
    CHECK(g_list_length(rl2->rooms) == 1);
    purple_roomlist_unref(rl2);

    /* Disconnect the private group before logout so reconnect verifies it stays saved. */
    PurpleConversation *priv_conv = purple_find_chat(gc, 1);
    CHECK(priv_conv != NULL);
    prpl->chat_leave(gc, 1);
    serv_got_chat_left(gc, 1);
    purple_conversation_destroy(priv_conv);

    /* Accepting an invite when the inviter is no longer a friend must fail safely. */
    GHashTable *stale_invite = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_hash_table_insert(stale_invite, g_strdup("invite_data"), g_strdup("AABBCCDD"));
    g_hash_table_insert(
        stale_invite, g_strdup("invite_friend"),
        g_strdup("2222222222222222222222222222222222222222222222222222222222222222"));
    prpl->join_chat(gc, stale_invite);
    g_hash_table_destroy(stale_invite);
    CHECK(purple_find_chat(gc, 3) == NULL);

    /* Register a pending friend authorization request on this account. */
    void *auth_handle = purple_account_request_authorization(
        account, peer_pk, NULL, NULL, "hi", FALSE, NULL, NULL, NULL);
    CHECK(auth_handle != NULL);
    CHECK(g_open_auth_reqs == 1);

    /* Queue a deferred buddy removal that will still be pending at disconnect. */
    PurpleBuddy *bad_on_close = purple_buddy_new(account, "bad-before-close", NULL);
    purple_blist_add_buddy(bad_on_close, NULL, grp, NULL);
    prpl->add_buddy(gc, bad_on_close, grp);

    /* Disconnect: dialogs, auth requests, pending DNS, and pending xfer must close cleanly. */
    purple_account_disconnect(account);
    while (g_main_context_iteration(NULL, FALSE)) {
    }

    CHECK(g_open_requests == 0);
    CHECK(g_closed_requests >= 3);
    CHECK(g_open_auth_reqs == 0);
    CHECK(g_closed_auth_reqs == 1);
    CHECK(g_dns_pending == 0);
    CHECK(g_dns_destroyed == g_dns_started);
    CHECK(xfer->data == NULL);

    purple_xfer_unref(xfer);

    /* Reconnect with the same password to confirm encrypted savedata reloads cleanly. */
    g_dns_started = 0;
    g_dns_destroyed = 0;
    g_dns_pending = 0;
    purple_account_connect(account);
    gc = purple_account_get_connection(account);
    CHECK(gc != NULL);
    CHECK(purple_connection_get_protocol_data(gc) != NULL);
    while (g_main_context_iteration(NULL, FALSE)) {
    }
    CHECK(g_dns_started >= 1);

    /* Disconnected private group must survive reload, stay closed, and reconnect via roomlist. */
    CHECK(purple_find_chat(gc, 1) == NULL);
    PurpleRoomlist *rl3 = prpl->roomlist_get_list(gc);
    CHECK(rl3 != NULL);
    CHECK(g_list_length(rl3->rooms) == 1);
    PurpleRoomlistRoom *priv_room = (PurpleRoomlistRoom *)rl3->rooms->data;
    CHECK(strcmp(purple_roomlist_room_get_name(priv_room), "priv-room") == 0);
    const char *priv_st = (const char *)g_list_nth_data(purple_roomlist_room_get_fields(priv_room), 0);
    CHECK(priv_st != NULL && strcmp(priv_st, "Disconnected") == 0);
    purple_roomlist_room_join(rl3, priv_room);
    purple_roomlist_unref(rl3);
    CHECK(purple_find_chat(gc, 1) != NULL);

    purple_account_disconnect(account);
    CHECK(g_dns_pending == 0);
    CHECK(g_dns_destroyed == g_dns_started);

    purple_accounts_delete(account);

    /* Adding a password to an existing plaintext profile must encrypt it on disk at login. */
    PurpleAccount *plain_acc = purple_account_new("plain", "prpl-tox");
    CHECK(plain_acc != NULL);
    purple_accounts_add(plain_acc);
    purple_account_set_status(plain_acc, "online", TRUE, NULL);
    purple_account_set_enabled(plain_acc, "toxprpl-plugin-test", TRUE);
    if (purple_account_get_connection(plain_acc) == NULL) {
        purple_account_connect(plain_acc);
    }
    CHECK(purple_account_get_connection(plain_acc) != NULL);
    purple_account_disconnect(plain_acc);

    char *plain_path = g_build_filename(purple_user_dir(), "tox", "plain.tox", NULL);
    char *raw = NULL;
    gsize raw_len = 0;
    CHECK(g_file_get_contents(plain_path, &raw, &raw_len, NULL));
    CHECK(raw_len >= 8 && memcmp(raw, "toxEsave", 8) != 0);
    g_free(raw);

    purple_account_set_password(plain_acc, "upgrade-pass");
    purple_account_set_remember_password(plain_acc, TRUE);
    purple_account_connect(plain_acc);
    CHECK(purple_account_get_connection(plain_acc) != NULL);

    /* Must already be encrypted on disk before logout or the debounce timer. */
    raw = NULL;
    raw_len = 0;
    CHECK(g_file_get_contents(plain_path, &raw, &raw_len, NULL));
    CHECK(raw_len >= 8 && memcmp(raw, "toxEsave", 8) == 0);
    g_free(raw);
    g_free(plain_path);

    purple_account_disconnect(plain_acc);
    purple_accounts_delete(plain_acc);
}

int main(int argc, char **argv)
{
    CHECK(argc >= 2);
    const char *plugin_path = argv[1];

    char *tmpdir = g_dir_make_tmp("toxprpl-plugin-XXXXXX", NULL);
    CHECK(tmpdir != NULL);

    /* Expose only libtoxprpl.so in an isolated plugin directory, like Pidgin/Finch do. */
    char *plugindir = g_build_filename(tmpdir, "plugins", NULL);
    CHECK(g_mkdir_with_parents(plugindir, 0700) == 0);
    char *abs_plugin = g_canonicalize_filename(plugin_path, NULL);
    char *link_path = g_build_filename(plugindir, "libtoxprpl.so", NULL);
    CHECK(symlink(abs_plugin, link_path) == 0);
    g_free(abs_plugin);
    g_free(link_path);

    purple_util_set_user_dir(tmpdir);
    purple_core_set_ui_ops(&core_ops);
    purple_eventloop_set_ui_ops(&eventloop_ops);
    purple_request_set_ui_ops(&request_ops);
    purple_accounts_set_ui_ops(&account_ops);
    purple_dnsquery_set_ui_ops(&dns_ops);
    CHECK(purple_core_init("toxprpl-plugin-test"));
    purple_set_blist(purple_blist_new());

    purple_plugins_add_search_path(plugindir);
    purple_plugins_probe(G_MODULE_SUFFIX);
    g_free(plugindir);

    PurplePlugin *plugin = purple_find_prpl("prpl-tox");
    CHECK(plugin != NULL);
    CHECK(plugin->error == NULL);
    CHECK(plugin->info != NULL);
    CHECK(strcmp(plugin->info->id, "prpl-tox") == 0);
    CHECK(strcmp(plugin->info->name, "Tox") == 0);
    CHECK(plugin->info->type == PURPLE_PLUGIN_PROTOCOL);

    PurplePluginProtocolInfo *prpl = PURPLE_PLUGIN_PROTOCOL_INFO(plugin);
    CHECK(prpl != NULL);
    CHECK(g_list_length(prpl->protocol_options) == 6);
    CHECK(purple_plugins_find_with_id("prpl-tox") == plugin);

    purple_signal_connect(
        purple_connections_get_handle(), "connection-error", plugin,
        PURPLE_CALLBACK(on_connection_error), NULL);

    test_account_lifecycle_and_close_cleanup(plugin);
    test_proxy_settings();
    test_bad_savedata();
    test_chat_rejoin_and_leave();

    CHECK(purple_plugin_unload(plugin));

    purple_core_quit();

    remove_dir_recursive(tmpdir);
    g_free(tmpdir);

    printf("toxprpl_plugin_test: loaded, exercised, and unloaded %s cleanly\n", plugin_path);
    return 0;
}
