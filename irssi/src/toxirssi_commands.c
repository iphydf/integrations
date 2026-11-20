/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxirssi.h"

#include <string.h>

static TOX_SERVER_REC *require_tox_server(SERVER_REC *active)
{
    TOX_SERVER_REC *server = toxirssi_pick_server(active);
    if (server == NULL) {
        toxirssi_error(NULL, NULL,
            "No active Tox server (use /tox connect, or switch to a Tox window).");
    }
    return server;
}

static bool has_nonspace(const char *s)
{
    if (s == NULL) {
        return false;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (!g_ascii_isspace(*p)) {
            return true;
        }
    }
    return false;
}

static void print_tox_id(TOX_SERVER_REC *server)
{
    uint8_t addr[TOX_ADDRESS_SIZE];
    char addr_hex[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    tox_self_get_address(server->tox, addr);
    toxirssi_bytes_to_hex(addr, sizeof(addr), addr_hex);

    uint8_t dht[TOX_PUBLIC_KEY_SIZE];
    char dht_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    tox_self_get_dht_id(server->tox, dht);
    toxirssi_bytes_to_hex(dht, sizeof(dht), dht_hex);
    Tox_Err_Get_Port perr = TOX_ERR_GET_PORT_OK;
    const uint16_t port = tox_self_get_udp_port(server->tox, &perr);

    server_ref(SERVER(server));
    toxirssi_notice(server, NULL, "Tox ID: %s", addr_hex);
    if (toxirssi_server_alive(server)) {
        if (perr == TOX_ERR_GET_PORT_OK && port > 0) {
            toxirssi_notice(server, NULL, "DHT: %s (UDP port %u)", dht_hex, (unsigned int)port);
        } else {
            toxirssi_notice(server, NULL, "DHT: %s (TCP-only)", dht_hex);
        }
    }
    server_unref(SERVER(server));
}

static void print_help(void *server)
{
    static const char *const lines[] = {
        "Tox commands:",
        "  /tox connect [-file <path>] [-password <pass>] [-encrypt] [-nick <nick>] [-noproxy] [<profile>]",
        "  /tox disconnect | /tox save | /tox id | /tox nospam [<8-hex>]",
        "  /tox status [online|away|busy] [<message>] | /tox statusmsg [<message>]",
        "  /tox bootstrap <host> <port> <64-hex-key>",
        "  /tox friends | /tox add <tox-id|pubkey> [<message>] | /tox remove <friend>",
        "  /tox requests | /tox accept <id|pubkey> | /tox decline <id|pubkey>",
        "  /tox group list | /tox group create [-public] [-password <pass>] <name>",
        "  /tox group join <chat-id> [<password>] | /tox group leave [<group|*> [<reason>]]",
        "  /tox group invite <friend> [<group>]",
        "  /tox group invites | /tox group accept <id> [<password>] | /tox group decline <id>",
        "  /tox file list | /tox file send <friend> <path>",
        "  /tox file accept <id> [<path>] | /tox file cancel|pause|resume <id>",
        "Standard commands: /msg /query /me /nick /away /join /part [-leave] /topic /invite /kick /whois /names /list",
    };
    SERVER_REC *s = SERVER(server);
    if (s != NULL) {
        server_ref(s);
    }
    for (size_t i = 0; i < G_N_ELEMENTS(lines); ++i) {
        if (s != NULL && s->disconnected) {
            break;
        }
        toxirssi_notice(s, NULL, "%s", lines[i]);
    }
    if (s != NULL) {
        server_unref(s);
    }
}

/* --- /tox subcommands --- */

static void cmd_tox(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    const char *data = (const char *)a0;
    if (!has_nonspace(data)) {
        print_help((void *)a1);
        return;
    }
    command_runsub("tox", data, (void *)a1, (void *)a2);
}

static void cmd_tox_help(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    print_help((void *)a1);
}

static void cmd_tox_connect(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    const char *data = (const char *)a0;
    GHashTable *optlist = NULL;
    char *profile = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params(data, &free_arg, 1 | PARAM_FLAG_OPTIONS,
            "tox connect", &optlist, &profile)) {
        return;
    }
    const char *file = (const char *)g_hash_table_lookup(optlist, "file");
    const char *pass = (const char *)g_hash_table_lookup(optlist, "password");
    const char *nick = (const char *)g_hash_table_lookup(optlist, "nick");
    const bool no_proxy = g_hash_table_lookup(optlist, "noproxy") != NULL;
    const bool encrypt_existing = g_hash_table_lookup(optlist, "encrypt") != NULL;

    if (toxirssi_connect_profile(profile, file, pass, nick, no_proxy, encrypt_existing) == NULL) {
        toxirssi_error(NULL, NULL, "Could not start Tox connection.");
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_disconnect(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        server->no_reconnect = TRUE;
        server_disconnect(SERVER(server));
    }
}

static void cmd_tox_save(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL && toxirssi_save(server)) {
        toxirssi_notice(server, NULL, "Saved Tox profile to %s.", server->savedata_path);
    }
}

static void cmd_tox_id(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        print_tox_id(server);
    }
}

static void cmd_tox_nospam(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *arg = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 1, &arg)) {
        return;
    }
    if (arg[0] == '\0') {
        toxirssi_notice(server, NULL, "Nospam: %08X", tox_self_get_nospam(server->tox));
        cmd_params_free(free_arg);
        return;
    }
    uint8_t bytes[4];
    if (!toxirssi_hex_to_bytes(arg, bytes, sizeof(bytes))) {
        toxirssi_error(server, NULL, "Nospam must be 8 hexadecimal characters.");
        cmd_params_free(free_arg);
        return;
    }
    const uint32_t nospam = ((uint32_t)bytes[0] << 24)
        | ((uint32_t)bytes[1] << 16)
        | ((uint32_t)bytes[2] << 8)
        | (uint32_t)bytes[3];
    tox_self_set_nospam(server->tox, nospam);
    toxirssi_schedule_save(server);
    server_ref(SERVER(server));
    toxirssi_notice(server, NULL, "Nospam set to %08X.", nospam);
    if (toxirssi_server_alive(server)) {
        print_tox_id(server);
    }
    server_unref(SERVER(server));
    cmd_params_free(free_arg);
}

static void clear_saved_status_msg(TOX_SERVER_REC *server)
{
    g_free(server->saved_status_msg);
    server->saved_status_msg = NULL;
    server->has_saved_status_msg = false;
}

static void cmd_tox_status(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *state_str = NULL;
    char *msg = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 2 | PARAM_FLAG_GETREST, &state_str, &msg)) {
        return;
    }
    if (state_str[0] == '\0') {
        const Tox_User_Status st = tox_self_get_status(server->tox);
        const Tox_Connection conn = tox_self_get_connection_status(server->tox);
        char *smsg = toxirssi_self_status_msg_dup(server);
        toxirssi_notice(server, NULL, "Status: %s (network: %s)%s%s",
            toxirssi_status_name(st), toxirssi_connection_name(conn),
            smsg[0] != '\0' ? " - " : "", smsg);
        g_free(smsg);
        cmd_params_free(free_arg);
        return;
    }

    Tox_User_Status st = TOX_USER_STATUS_NONE;
    if (!toxirssi_parse_status(state_str, &st)) {
        toxirssi_error(server, NULL, "Unknown status '%s' (expected online, away, or busy).",
            state_str);
        cmd_params_free(free_arg);
        return;
    }
    const bool update_msg = (msg != NULL && msg[0] != '\0');
    if (update_msg || st == TOX_USER_STATUS_NONE) {
        clear_saved_status_msg(server);
    }
    server_ref(SERVER(server));
    toxirssi_set_self_status(server, st, update_msg, msg);
    if (toxirssi_server_alive(server)) {
        toxirssi_notice(server, NULL, "Status set to %s.", toxirssi_status_name(st));
    }
    server_unref(SERVER(server));
    cmd_params_free(free_arg);
}

static void cmd_tox_statusmsg(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    const char *data = (const char *)a0;
    const Tox_User_Status st = tox_self_get_status(server->tox);
    const char *msg = has_nonspace(data) ? data : "";
    clear_saved_status_msg(server);
    server_ref(SERVER(server));
    toxirssi_set_self_status(server, st, true, msg);
    if (toxirssi_server_alive(server)) {
        if (msg[0] == '\0') {
            toxirssi_notice(server, NULL, "Status message cleared.");
        } else {
            toxirssi_notice(server, NULL, "Status message updated.");
        }
    }
    server_unref(SERVER(server));
}

static void cmd_tox_bootstrap(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *host = NULL;
    char *port_str = NULL;
    char *key_str = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 3, &host, &port_str, &key_str)) {
        return;
    }
    uint32_t port = 0;
    char norm[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    uint8_t key[TOX_PUBLIC_KEY_SIZE];
    if (host[0] == '\0' || !toxirssi_parse_u32(port_str, &port) || port == 0 || port > 65535
        || !toxirssi_normalize_hex_id(key_str, norm, sizeof(norm))
        || !toxirssi_hex_to_bytes(norm, key, sizeof(key))) {
        toxirssi_error(server, NULL, "Usage: /tox bootstrap <host> <port> <64-hex-key>");
        cmd_params_free(free_arg);
        return;
    }
    (void)toxirssi_bootstrap_host(server, host, (uint16_t)port, (uint16_t)port, key, true);
    cmd_params_free(free_arg);
}

static void cmd_tox_friends(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        toxirssi_friends_print_list(server);
    }
}

static void cmd_tox_add(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *id = NULL;
    char *msg = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 2 | PARAM_FLAG_GETREST, &id, &msg)) {
        return;
    }
    if (id[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox add <tox-id|pubkey> [<message>]");
    } else {
        (void)toxirssi_friend_add(server, id, msg);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_remove(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *spec = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 1, &spec)) {
        return;
    }
    if (spec[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox remove <friend>");
    } else {
        (void)toxirssi_friend_remove(server, spec);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_requests(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        toxirssi_friend_requests_print(server);
    }
}

static void cmd_tox_accept(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *spec = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 1, &spec)) {
        return;
    }
    if (spec[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox accept <id|pubkey>");
    } else {
        (void)toxirssi_friend_accept(server, spec);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_decline(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *spec = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 1, &spec)) {
        return;
    }
    if (spec[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox decline <id|pubkey>");
    } else {
        (void)toxirssi_friend_decline(server, spec);
    }
    cmd_params_free(free_arg);
}

/* --- /tox group subcommands --- */

static void cmd_tox_group(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    const char *data = (const char *)a0;
    if (!has_nonspace(data)) {
        TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
        if (server != NULL) {
            toxirssi_groups_print_list(server);
        }
        return;
    }
    command_runsub("tox group", data, (void *)a1, (void *)a2);
}

static void cmd_tox_group_list(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        toxirssi_groups_print_list(server);
    }
}

static void cmd_tox_group_create(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    GHashTable *optlist = NULL;
    char *name = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            1 | PARAM_FLAG_OPTIONS | PARAM_FLAG_GETREST | PARAM_FLAG_STRIP_TRAILING_WS,
            "tox group create", &optlist, &name)) {
        return;
    }
    const Tox_Group_Privacy_State priv = g_hash_table_lookup(optlist, "public") != NULL
        ? TOX_GROUP_PRIVACY_STATE_PUBLIC
        : TOX_GROUP_PRIVACY_STATE_PRIVATE;
    const char *pass = (const char *)g_hash_table_lookup(optlist, "password");
    if (name[0] == '\0') {
        toxirssi_error(server, NULL,
            "Usage: /tox group create [-public] [-password <pass>] <name>");
    } else {
        (void)toxirssi_group_create(server, name, priv, pass);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_group_join(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *spec = NULL;
    char *pass = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 2 | PARAM_FLAG_GETREST, &spec, &pass)) {
        return;
    }
    if (spec[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox group join <chat-id> [<password>]");
    } else {
        (void)toxirssi_group_join(server, spec, pass, false);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_group_leave(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    WI_ITEM_REC *item = (WI_ITEM_REC *)a2;
    char *first = NULL;
    char *rest = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 2 | PARAM_FLAG_GETREST, &first, &rest)) {
        return;
    }
    Toxirssi_Group *g = NULL;
    if (first[0] != '\0') {
        g = toxirssi_group_resolve(server, first, item);
        if (g == NULL) {
            toxirssi_error(server, NULL,
                "Unknown or ambiguous Tox group '%s' (use #name, chat ID, or * for the current group).",
                first);
        }
    } else {
        g = toxirssi_group_resolve(server, NULL, item);
        if (g == NULL) {
            toxirssi_error(server, NULL, "No matching Tox group to leave.");
        }
    }
    if (g != NULL) {
        (void)toxirssi_group_leave(server, g, rest);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_group_invite(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *friend_spec = NULL;
    char *group_spec = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 2, &friend_spec, &group_spec)) {
        return;
    }
    if (friend_spec[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox group invite <friend> [<group>]");
    } else {
        Toxirssi_Group *g = toxirssi_group_resolve(server, group_spec, (WI_ITEM_REC *)a2);
        if (g == NULL) {
            toxirssi_error(server, NULL, "No matching Tox group.");
        } else {
            (void)toxirssi_group_invite(server, g, friend_spec);
        }
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_group_invites(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        toxirssi_group_invites_print(server);
    }
}

static void cmd_tox_group_accept(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *id_str = NULL;
    char *pass = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 2 | PARAM_FLAG_GETREST, &id_str, &pass)) {
        return;
    }
    uint32_t id = 0;
    if (!toxirssi_parse_u32(id_str, &id) || id == 0) {
        toxirssi_error(server, NULL, "Usage: /tox group accept <id> [<password>]");
    } else {
        (void)toxirssi_group_accept_invite(server, id, pass);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_group_decline(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *id_str = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 1, &id_str)) {
        return;
    }
    uint32_t id = 0;
    if (!toxirssi_parse_u32(id_str, &id) || id == 0) {
        toxirssi_error(server, NULL, "Usage: /tox group decline <id>");
    } else {
        (void)toxirssi_group_decline_invite(server, id);
    }
    cmd_params_free(free_arg);
}

/* --- /tox file subcommands --- */

static void cmd_tox_file(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    const char *data = (const char *)a0;
    if (!has_nonspace(data)) {
        TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
        if (server != NULL) {
            toxirssi_ft_print_list(server);
        }
        return;
    }
    command_runsub("tox file", data, (void *)a1, (void *)a2);
}

static void cmd_tox_file_list(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server != NULL) {
        toxirssi_ft_print_list(server);
    }
}

static void cmd_tox_file_send(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *friend_spec = NULL;
    char *path = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            2 | PARAM_FLAG_GETREST | PARAM_FLAG_STRIP_TRAILING_WS, &friend_spec, &path)) {
        return;
    }
    if (friend_spec[0] == '\0' || path[0] == '\0') {
        toxirssi_error(server, NULL, "Usage: /tox file send <friend> <path>");
    } else {
        (void)toxirssi_ft_send(server, friend_spec, path);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_file_accept(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = require_tox_server((SERVER_REC *)a1);
    if (server == NULL) {
        return;
    }
    char *id_str = NULL;
    char *path = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            2 | PARAM_FLAG_GETREST | PARAM_FLAG_STRIP_TRAILING_WS, &id_str, &path)) {
        return;
    }
    uint32_t id = 0;
    if (!toxirssi_parse_u32(id_str, &id) || id == 0) {
        toxirssi_error(server, NULL, "Usage: /tox file accept <id> [<path>]");
    } else {
        (void)toxirssi_ft_accept(server, id, path);
    }
    cmd_params_free(free_arg);
}

static void run_file_id_cmd(
    const char *data, SERVER_REC *active, const char *usage,
    bool (*fn)(TOX_SERVER_REC *, uint32_t))
{
    TOX_SERVER_REC *server = require_tox_server(active);
    if (server == NULL) {
        return;
    }
    char *id_str = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params(data, &free_arg, 1, &id_str)) {
        return;
    }
    uint32_t id = 0;
    if (!toxirssi_parse_u32(id_str, &id) || id == 0) {
        toxirssi_error(server, NULL, "Usage: %s", usage);
    } else {
        (void)fn(server, id);
    }
    cmd_params_free(free_arg);
}

static void cmd_tox_file_cancel(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    run_file_id_cmd((const char *)a0, (SERVER_REC *)a1,
        "/tox file cancel <id>", toxirssi_ft_cancel);
}

static void cmd_tox_file_pause(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    run_file_id_cmd((const char *)a0, (SERVER_REC *)a1,
        "/tox file pause <id>", toxirssi_ft_pause);
}

static void cmd_tox_file_resume(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    run_file_id_cmd((const char *)a0, (SERVER_REC *)a1,
        "/tox file resume <id>", toxirssi_ft_resume);
}

/* --- Protocol-bound standard irssi commands --- */

static void cmd_me(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    WI_ITEM_REC *item = (WI_ITEM_REC *)a2;
    if (item == NULL || item->chat_type != TOX_PROTOCOL || item->server != (SERVER_REC *)server) {
        cmd_return_error(CMDERR_NOT_JOINED);
    }
    const char *data = (const char *)a0;
    if (!has_nonspace(data)) {
        cmd_return_error(CMDERR_NOT_ENOUGH_PARAMS);
    }
    const bool is_chan = IS_CHANNEL(item);
    char *display_target = g_strdup(window_item_get_target(item));
    const QUERY_REC *q = IS_QUERY(item) ? QUERY(item) : NULL;
    char *send_target = (q != NULL && q->address != NULL && q->address[0] != '\0')
        ? g_strdup(q->address)
        : g_strdup(display_target);
    const size_t max_len = is_chan
        ? (size_t)tox_group_max_message_length()
        : (size_t)TOX_MAX_MESSAGE_LENGTH;
    char **chunks = toxirssi_split_message(data, max_len);
    server_ref(SERVER(server));
    for (size_t i = 0; chunks[i] != NULL && toxirssi_server_alive(server); ++i) {
        const bool ok = is_chan
            ? toxirssi_group_send(server, send_target, chunks[i], TOX_MESSAGE_TYPE_ACTION)
            : toxirssi_friend_send(server, send_target, chunks[i], TOX_MESSAGE_TYPE_ACTION);
        if (!ok || !toxirssi_server_alive(server)) {
            break;
        }
        GSList *items = is_chan ? server->channels : server->queries;
        WI_ITEM_REC *live_item = g_slist_find(items, item) != NULL ? item : NULL;
        toxirssi_print_own_action(server, live_item, display_target, chunks[i]);
    }
    server_unref(SERVER(server));
    g_strfreev(chunks);
    g_free(send_target);
    g_free(display_target);
    signal_stop();
}

static void cmd_nick(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    const char *data = (const char *)a0;
    if (!has_nonspace(data)) {
        toxirssi_notice(server, NULL, "Your nick is %s.", server->nick);
    } else {
        toxirssi_set_self_nick(server, data);
    }
    signal_stop();
}

static void apply_away(TOX_SERVER_REC *server, const char *reason)
{
    if (!toxirssi_server_alive(server)) {
        return;
    }
    server_ref(SERVER(server));
    if (reason != NULL && reason[0] != '\0') {
        if (!server->has_saved_status_msg) {
            server->saved_status_msg = toxirssi_self_status_msg_dup(server);
            server->has_saved_status_msg = true;
        }
        toxirssi_set_self_status(server, TOX_USER_STATUS_AWAY, true, reason);
        if (toxirssi_server_alive(server)) {
            toxirssi_notice(server, NULL, "You are now away: %s", reason);
        }
    } else if (server->usermode_away
        || tox_self_get_status(server->tox) != TOX_USER_STATUS_NONE) {
        const bool restore = server->has_saved_status_msg;
        char *saved = server->saved_status_msg;
        server->saved_status_msg = NULL;
        server->has_saved_status_msg = false;
        toxirssi_set_self_status(server, TOX_USER_STATUS_NONE, restore, saved);
        g_free(saved);
        if (toxirssi_server_alive(server)) {
            toxirssi_notice(server, NULL, "You are no longer marked away.");
        }
    }
    server_unref(SERVER(server));
}

static void cmd_away(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    GHashTable *optlist = NULL;
    char *reason = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            1 | PARAM_FLAG_OPTIONS | PARAM_FLAG_GETREST, "away", &optlist, &reason)) {
        return;
    }
    if (g_hash_table_lookup(optlist, "one") != NULL) {
        TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
        if (server != NULL) {
            apply_away(server, reason);
        }
    } else {
        GSList *copy = g_slist_copy(servers);
        for (GSList *it = copy; it != NULL; it = it->next) {
            if (g_slist_find(servers, it->data) == NULL) {
                continue;
            }
            TOX_SERVER_REC *server = TOX_SERVER(it->data);
            if (server != NULL) {
                apply_away(server, reason);
            }
        }
        g_slist_free(copy);
    }
    cmd_params_free(free_arg);
}

static void cmd_part(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    WI_ITEM_REC *item = (WI_ITEM_REC *)a2;
    GHashTable *optlist = NULL;
    char *channame = NULL;
    char *msg = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            2 | PARAM_FLAG_OPTCHAN | PARAM_FLAG_OPTIONS | PARAM_FLAG_GETREST,
            item, "part", &optlist, &channame, &msg)) {
        return;
    }
    const bool leave = g_hash_table_lookup(optlist, "leave") != NULL;
    Toxirssi_Group *g = toxirssi_group_resolve(server, channame, item);
    if (g == NULL) {
        cmd_param_error(CMDERR_CHAN_NOT_FOUND);
    }
    if (leave) {
        (void)toxirssi_group_leave(server, g, msg);
    } else {
        toxirssi_group_close_channel(server, g);
    }
    cmd_params_free(free_arg);
    signal_stop();
}

static void cmd_topic(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    WI_ITEM_REC *item = (WI_ITEM_REC *)a2;
    GHashTable *optlist = NULL;
    char *channame = NULL;
    char *topic = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            2 | PARAM_FLAG_OPTCHAN | PARAM_FLAG_OPTIONS | PARAM_FLAG_GETREST,
            item, "topic", &optlist, &channame, &topic)) {
        return;
    }
    Toxirssi_Group *g = toxirssi_group_resolve(server, channame, item);
    if (g == NULL) {
        cmd_param_error(CMDERR_CHAN_NOT_FOUND);
    }
    if (g_hash_table_lookup(optlist, "delete") != NULL) {
        (void)toxirssi_group_set_topic(server, g, "");
    } else if (topic[0] != '\0') {
        (void)toxirssi_group_set_topic(server, g, topic);
    } else {
        toxirssi_group_print_topic(server, g);
    }
    cmd_params_free(free_arg);
    signal_stop();
}

static void cmd_invite(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    cmd_tox_group_invite(a0, a1, a2, a3, a4, a5);
    signal_stop();
}

static void cmd_kick(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    WI_ITEM_REC *item = (WI_ITEM_REC *)a2;
    char *channame = NULL;
    char *nick = NULL;
    char *reason = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg,
            3 | PARAM_FLAG_OPTCHAN | PARAM_FLAG_GETREST, item, &channame, &nick, &reason)) {
        return;
    }
    if (nick[0] == '\0') {
        cmd_param_error(CMDERR_NOT_ENOUGH_PARAMS);
    }
    Toxirssi_Group *g = toxirssi_group_resolve(server, channame, item);
    if (g == NULL) {
        cmd_param_error(CMDERR_CHAN_NOT_FOUND);
    }
    (void)toxirssi_group_kick(server, g, nick);
    cmd_params_free(free_arg);
    signal_stop();
}

static void cmd_whois(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    WI_ITEM_REC *item = (WI_ITEM_REC *)a2;
    char *spec = NULL;
    void *free_arg = NULL;
    if (!cmd_get_params((const char *)a0, &free_arg, 1, &spec)) {
        return;
    }
    const char *target = spec;
    if (target[0] == '\0' && IS_QUERY(item)) {
        target = item->name;
    }
    if (target[0] == '\0') {
        cmd_param_error(CMDERR_NOT_ENOUGH_PARAMS);
    }
    bool found = false;
    Toxirssi_Group *g = toxirssi_group_resolve(server, NULL, item);
    if (g != NULL) {
        found = toxirssi_group_print_peer_whois(server, g, target);
    }
    if (!found) {
        found = toxirssi_friend_print_whois(server, target);
    }
    if (!found) {
        toxirssi_error(server, NULL, "No Tox friend or peer named '%s'.", target);
    }
    cmd_params_free(free_arg);
    signal_stop();
}

static void cmd_list(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    TOX_SERVER_REC *server = TOX_SERVER((void *)a1);
    if (server == NULL) {
        return;
    }
    if (!toxirssi_server_alive(server)) {
        cmd_return_error(CMDERR_NOT_CONNECTED);
    }
    toxirssi_groups_print_list(server);
    signal_stop();
}

typedef struct Cmd_Binding {
    const char *name;
    SIGNAL_FUNC func;
    bool proto;
    bool first;
} Cmd_Binding;

static const Cmd_Binding k_bindings[] = {
    {"tox", cmd_tox, false, false},
    {"tox help", cmd_tox_help, false, false},
    {"tox connect", cmd_tox_connect, false, false},
    {"tox disconnect", cmd_tox_disconnect, false, false},
    {"tox save", cmd_tox_save, false, false},
    {"tox id", cmd_tox_id, false, false},
    {"tox nospam", cmd_tox_nospam, false, false},
    {"tox status", cmd_tox_status, false, false},
    {"tox statusmsg", cmd_tox_statusmsg, false, false},
    {"tox bootstrap", cmd_tox_bootstrap, false, false},
    {"tox friends", cmd_tox_friends, false, false},
    {"tox add", cmd_tox_add, false, false},
    {"tox remove", cmd_tox_remove, false, false},
    {"tox requests", cmd_tox_requests, false, false},
    {"tox accept", cmd_tox_accept, false, false},
    {"tox decline", cmd_tox_decline, false, false},
    {"tox group", cmd_tox_group, false, false},
    {"tox group list", cmd_tox_group_list, false, false},
    {"tox group create", cmd_tox_group_create, false, false},
    {"tox group join", cmd_tox_group_join, false, false},
    {"tox group leave", cmd_tox_group_leave, false, false},
    {"tox group invite", cmd_tox_group_invite, false, false},
    {"tox group invites", cmd_tox_group_invites, false, false},
    {"tox group accept", cmd_tox_group_accept, false, false},
    {"tox group decline", cmd_tox_group_decline, false, false},
    {"tox file", cmd_tox_file, false, false},
    {"tox file list", cmd_tox_file_list, false, false},
    {"tox file send", cmd_tox_file_send, false, false},
    {"tox file accept", cmd_tox_file_accept, false, false},
    {"tox file cancel", cmd_tox_file_cancel, false, false},
    {"tox file pause", cmd_tox_file_pause, false, false},
    {"tox file resume", cmd_tox_file_resume, false, false},

    {"me", cmd_me, true, false},
    {"nick", cmd_nick, true, true},
    {"away", cmd_away, true, false},
    {"part", cmd_part, true, false},
    {"topic", cmd_topic, true, true},
    {"invite", cmd_invite, true, false},
    {"kick", cmd_kick, true, false},
    {"whois", cmd_whois, true, false},
    {"list", cmd_list, true, false},
};

void toxirssi_commands_init(void)
{
    const int proto = TOX_PROTOCOL;
    for (size_t i = 0; i < G_N_ELEMENTS(k_bindings); ++i) {
        const Cmd_Binding *b = &k_bindings[i];
        const int prio = b->first ? SIGNAL_PRIORITY_HIGH : SIGNAL_PRIORITY_DEFAULT;
        command_bind_full(
            MODULE_NAME, prio, b->name, b->proto ? proto : -1,
            b->proto ? NULL : "Tox", b->func, NULL);
    }

    command_set_options("tox connect", "+file +password encrypt +nick noproxy");
    command_set_options("tox group create", "public +password");
    command_set_options("part", "leave");
    command_set_options("topic", "delete");
    command_set_options("away", "one");
    command_set_options("connect", "+toxnet");
    command_set_options("server add", "+toxnet");
    command_set_options("server modify", "+toxnet");
}

void toxirssi_commands_deinit(void)
{
    for (size_t i = 0; i < G_N_ELEMENTS(k_bindings); ++i) {
        command_unbind(k_bindings[i].name, k_bindings[i].func);
    }
}
