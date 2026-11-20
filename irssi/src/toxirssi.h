/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_H
#define TOXIRSSI_H

#ifndef MODULE_NAME
#define MODULE_NAME "tox"
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include <glib.h>

#include <irssi/src/common.h>
#include <irssi/src/core/channels.h>
#include <irssi/src/core/channels-setup.h>
#include <irssi/src/core/chat-protocols.h>
#include <irssi/src/core/chatnets.h>
#include <irssi/src/core/commands.h>
#include <irssi/src/core/levels.h>
#include <irssi/src/core/misc.h>
#include <irssi/src/core/modules.h>
#include <irssi/src/core/net-nonblock.h>
#include <irssi/src/core/network.h>
#include <irssi/src/core/nicklist.h>
#include <irssi/src/core/queries.h>
#include <irssi/src/core/rawlog.h>
#include <irssi/src/core/servers.h>
#include <irssi/src/core/servers-setup.h>
#include <irssi/src/core/settings.h>
#include <irssi/src/core/signals.h>
#include <irssi/src/core/window-item-def.h>
#include <irssi/src/fe-common/core/fe-queries.h>
#include <irssi/src/fe-common/core/fe-windows.h>
#include <irssi/src/fe-common/core/printtext.h>
#include <irssi/src/fe-common/core/themes.h>
#include <irssi/src/fe-common/core/window-items.h>

#include <tox/tox.h>
#include <tox/toxencryptsave.h>

#include "toxirssi_bootstrap.h"
#include "toxirssi_formats.h"
#include "toxirssi_hex.h"
#include "toxirssi_names.h"
#include "toxirssi_savedata.h"

#define TOX_PROTOCOL_NAME "TOX"
#define TOX_PROTOCOL (chat_protocol_lookup(TOX_PROTOCOL_NAME))
#define TOXIRSSI_VERSION "0.1.0"

#define TOXIRSSI_MAX_PENDING_REQUESTS 256
#define TOXIRSSI_MAX_PENDING_INVITES 256
#define TOXIRSSI_MAX_PENDING_XFERS 128
#define TOXIRSSI_MAX_DNS_QUERIES 16

typedef struct _TOX_SERVER_CONNECT_REC TOX_SERVER_CONNECT_REC;
typedef struct _TOX_SERVER_REC TOX_SERVER_REC;
typedef struct _TOX_CHANNEL_REC TOX_CHANNEL_REC;

struct _TOX_SERVER_CONNECT_REC {
#include <irssi/src/core/server-connect-rec.h>
    char *profile_file;
    bool no_proxy;
    bool encrypt_existing;
};

#define STRUCT_SERVER_CONNECT_REC TOX_SERVER_CONNECT_REC
struct _TOX_SERVER_REC {
#include <irssi/src/core/server-rec.h>
    Tox *tox;
    Tox_Pass_Key *pass_key;
    char *savedata_path;
    char *pending_error;
    char *saved_status_msg;

    guint iterate_timer;
    guint bootstrap_timer;
    guint save_timer;

    bool save_dirty;
    bool closing;
    bool iterating;
    bool proxy_active;
    bool ipv6_enabled;
    bool ever_connected;
    bool has_saved_status_msg;
    bool in_sendmsg;
    bool last_send_failed;
    Tox_Connection last_conn_status;

    GHashTable *dns_queries; /* Toxirssi_Dns_Req * set (owns). */
    GHashTable *friends; /* GUINT_TO_POINTER(friend_number) -> Toxirssi_Friend * (owns). */
    GHashTable *friend_reqs; /* GUINT_TO_POINTER(id) -> Toxirssi_Friend_Req * (owns). */
    uint32_t next_friend_req_id;

    GHashTable *groups; /* GUINT_TO_POINTER(group_number) -> Toxirssi_Group * (owns). */
    GHashTable *group_invites; /* GUINT_TO_POINTER(id) -> Toxirssi_Group_Invite * (owns). */
    GHashTable *left_groups_tick; /* GUINT_TO_POINTER(group_number) set, cleared per tick. */
    uint32_t next_invite_id;

    GHashTable *xfers_by_id; /* GUINT_TO_POINTER(id) -> Toxirssi_Xfer * (owns). */
    GHashTable *xfers_by_key; /* uint64_t * -> Toxirssi_Xfer * (non-owning). */
    uint32_t next_xfer_id;
};

#define STRUCT_SERVER_REC TOX_SERVER_REC
struct _TOX_CHANNEL_REC {
#include <irssi/src/core/channel-rec.h>
    Tox_Group_Number group_number;
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    char chat_id_hex[TOXIRSSI_CHAT_ID_HEX_LEN + 1];
};

#define TOX_SERVER(s) \
    PROTO_CHECK_CAST(SERVER(s), TOX_SERVER_REC, chat_type, TOX_PROTOCOL_NAME)
#define IS_TOX_SERVER(s) (TOX_SERVER(s) != NULL)

#define TOX_SERVER_CONNECT(c) \
    PROTO_CHECK_CAST(SERVER_CONNECT(c), TOX_SERVER_CONNECT_REC, chat_type, TOX_PROTOCOL_NAME)
#define IS_TOX_SERVER_CONNECT(c) (TOX_SERVER_CONNECT(c) != NULL)

#define TOX_SERVER_SETUP(s) \
    PROTO_CHECK_CAST(SERVER_SETUP(s), SERVER_SETUP_REC, chat_type, TOX_PROTOCOL_NAME)
#define IS_TOX_SERVER_SETUP(s) (TOX_SERVER_SETUP(s) != NULL)

#define TOX_CHANNEL(c) \
    PROTO_CHECK_CAST(CHANNEL(c), TOX_CHANNEL_REC, chat_type, TOX_PROTOCOL_NAME)
#define IS_TOX_CHANNEL(c) (TOX_CHANNEL(c) != NULL)

typedef struct Toxirssi_Friend {
    Tox_Friend_Number friend_number;
    uint8_t pubkey[TOX_PUBLIC_KEY_SIZE];
    char pubkey_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char *raw_name;
    char *display_nick;
    char *status_message;
    Tox_Connection connection;
    Tox_User_Status user_status;
    bool typing;
} Toxirssi_Friend;

typedef struct Toxirssi_Friend_Req {
    uint32_t id;
    uint8_t pubkey[TOX_PUBLIC_KEY_SIZE];
    char pubkey_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char *message;
    time_t received_at;
} Toxirssi_Friend_Req;

typedef struct Toxirssi_Peer {
    Tox_Group_Peer_Number peer_id;
    char key_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char *raw_name;
    char *display_nick;
    Tox_Group_Role role;
    Tox_User_Status status;
    bool is_self;
    bool in_channel;
    char *kicker_name;
    char *kicker_key;
} Toxirssi_Peer;

typedef struct Toxirssi_Group {
    Tox_Group_Number group_number;
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    char chat_id_hex[TOXIRSSI_CHAT_ID_HEX_LEN + 1];
    char *chan_name; /* "#<64-hex>" */
    char *raw_name;
    char *visible_name; /* "#<disambiguated>" */
    TOX_CHANNEL_REC *channel;
    GHashTable *peers; /* GUINT_TO_POINTER(peer_id) -> Toxirssi_Peer * (owns). */
    bool closed_by_user;
    bool joined; /* Set on local create or self_join; cleared on join_fail or rejoin. */
} Toxirssi_Group;

typedef struct Toxirssi_Group_Invite {
    uint32_t id;
    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
    char friend_pk_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char *group_name;
    uint8_t *data;
    size_t data_len;
    time_t received_at;
} Toxirssi_Group_Invite;

typedef enum Toxirssi_Xfer_Dir {
    TOXIRSSI_XFER_SEND,
    TOXIRSSI_XFER_RECV,
} Toxirssi_Xfer_Dir;

typedef enum Toxirssi_Xfer_State {
    TOXIRSSI_XFER_PENDING,
    TOXIRSSI_XFER_ACTIVE,
    TOXIRSSI_XFER_PAUSED,
    TOXIRSSI_XFER_WAITING_RESUME,
} Toxirssi_Xfer_State;

typedef struct Toxirssi_Xfer {
    uint32_t id;
    Toxirssi_Xfer_Dir dir;
    Toxirssi_Xfer_State state;
    Tox_Friend_Number friend_number;
    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
    Tox_File_Number file_number;
    uint64_t key;
    bool in_key_map;
    uint8_t file_id[TOX_FILE_ID_SIZE];
    bool has_file_id;
    bool tox_active;
    bool paused_by_us;
    bool paused_by_peer;
    bool resumed_offer;
    uint64_t file_size;
    uint64_t transferred;
    char *filename;
    char *local_path;
    FILE *fp;
    int last_progress_bucket;
} Toxirssi_Xfer;

static inline bool toxirssi_server_alive(const TOX_SERVER_REC *server)
{
    return server != NULL && server->tox != NULL && !server->closing && !server->disconnected;
}

/* Module entry points (toxirssi.c). */
G_MODULE_EXPORT void tox_init(void);
G_MODULE_EXPORT void tox_deinit(void);
G_MODULE_EXPORT void tox_abicheck(int *version);

/* Core server helpers (toxirssi.c). */
void toxirssi_notice(void *server, const char *target, const char *fmt, ...) G_GNUC_PRINTF(3, 4);
void toxirssi_error(void *server, const char *target, const char *fmt, ...) G_GNUC_PRINTF(3, 4);
bool toxirssi_save(TOX_SERVER_REC *server);
void toxirssi_schedule_save(TOX_SERVER_REC *server);
bool toxirssi_bootstrap_host(
    TOX_SERVER_REC *server,
    const char *host,
    uint16_t udp_port,
    uint16_t tcp_port,
    const uint8_t key[TOX_PUBLIC_KEY_SIZE],
    bool verbose);
void toxirssi_set_self_nick(TOX_SERVER_REC *server, const char *name);
void toxirssi_set_self_status(
    TOX_SERVER_REC *server, Tox_User_Status status, bool update_msg, const char *msg);
char *toxirssi_self_raw_name_dup(const TOX_SERVER_REC *server);
char *toxirssi_self_status_msg_dup(const TOX_SERVER_REC *server);
void toxirssi_iterate_once(TOX_SERVER_REC *server);
TOX_SERVER_REC *toxirssi_connect_profile(
    const char *profile,
    const char *profile_file,
    const char *password,
    const char *nick,
    bool no_proxy,
    bool encrypt_existing);
TOX_SERVER_REC *toxirssi_pick_server(SERVER_REC *active);
void toxirssi_print_own_action(
    TOX_SERVER_REC *server, WI_ITEM_REC *item, const char *target, const char *msg);

/* Friends (toxirssi_friends.c). */
void toxirssi_friends_init_server(TOX_SERVER_REC *server);
void toxirssi_friends_deinit_server(TOX_SERVER_REC *server);
void toxirssi_friends_register_callbacks(Tox *tox);
void toxirssi_friends_sync(TOX_SERVER_REC *server);
void toxirssi_friends_reconcile(TOX_SERVER_REC *server);
Toxirssi_Friend *toxirssi_friend_get(TOX_SERVER_REC *server, Tox_Friend_Number num);
Toxirssi_Friend *toxirssi_friend_resolve(
    TOX_SERVER_REC *server, const char *spec, bool *ambiguous_out);
const char *toxirssi_friend_label(TOX_SERVER_REC *server, Tox_Friend_Number num);
QUERY_REC *toxirssi_query_create(const char *server_tag, const char *nick, int automatic);
QUERY_REC *toxirssi_query_find(SERVER_REC *server, const char *nick);
bool toxirssi_friend_add(TOX_SERVER_REC *server, const char *id_str, const char *message);
bool toxirssi_friend_remove(TOX_SERVER_REC *server, const char *spec);
bool toxirssi_friend_accept(TOX_SERVER_REC *server, const char *spec);
bool toxirssi_friend_decline(TOX_SERVER_REC *server, const char *spec);
void toxirssi_friends_print_list(TOX_SERVER_REC *server);
void toxirssi_friend_requests_print(TOX_SERVER_REC *server);
bool toxirssi_friend_send(
    TOX_SERVER_REC *server, const char *target, const char *msg, Tox_Message_Type type);
bool toxirssi_friend_print_whois(TOX_SERVER_REC *server, const char *spec);
void toxirssi_on_friend_request(
    Tox *tox, const uint8_t *public_key, const uint8_t *message, size_t length, void *user_data);

/* Groups (toxirssi_groups.c). */
void toxirssi_groups_init_server(TOX_SERVER_REC *server);
void toxirssi_groups_deinit_server(TOX_SERVER_REC *server);
void toxirssi_groups_register_callbacks(Tox *tox);
void toxirssi_groups_sync(TOX_SERVER_REC *server, bool open_connected);
void toxirssi_groups_on_channel_destroyed(TOX_CHANNEL_REC *channel);
void toxirssi_groups_on_self_nick_changed(TOX_SERVER_REC *server, const char *raw_name);
void toxirssi_groups_on_self_status_changed(TOX_SERVER_REC *server, Tox_User_Status status);
void toxirssi_groups_drop_invites_for_friend(
    TOX_SERVER_REC *server, const uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE]);
CHANNEL_REC *toxirssi_channel_create(
    SERVER_REC *server, const char *name, const char *visible_name, int automatic);
CHANNEL_REC *toxirssi_channel_find(SERVER_REC *server, const char *name);
void toxirssi_channels_join(SERVER_REC *server, const char *data, int automatic);
Toxirssi_Group *toxirssi_group_resolve(
    TOX_SERVER_REC *server, const char *spec, WI_ITEM_REC *item);
bool toxirssi_group_create(
    TOX_SERVER_REC *server,
    const char *name,
    Tox_Group_Privacy_State privacy,
    const char *password);
bool toxirssi_group_join(
    TOX_SERVER_REC *server, const char *spec, const char *password, bool automatic);
void toxirssi_group_close_channel(TOX_SERVER_REC *server, Toxirssi_Group *group);
bool toxirssi_group_leave(TOX_SERVER_REC *server, Toxirssi_Group *group, const char *part_msg);
bool toxirssi_group_set_topic(TOX_SERVER_REC *server, Toxirssi_Group *group, const char *topic);
void toxirssi_group_print_topic(TOX_SERVER_REC *server, Toxirssi_Group *group);
bool toxirssi_group_invite(
    TOX_SERVER_REC *server, Toxirssi_Group *group, const char *friend_spec);
bool toxirssi_group_accept_invite(TOX_SERVER_REC *server, uint32_t id, const char *password);
bool toxirssi_group_decline_invite(TOX_SERVER_REC *server, uint32_t id);
bool toxirssi_group_kick(TOX_SERVER_REC *server, Toxirssi_Group *group, const char *peer_spec);
bool toxirssi_group_send(
    TOX_SERVER_REC *server, const char *target, const char *msg, Tox_Message_Type type);
void toxirssi_groups_print_list(TOX_SERVER_REC *server);
void toxirssi_group_invites_print(TOX_SERVER_REC *server);
bool toxirssi_group_print_peer_whois(
    TOX_SERVER_REC *server, Toxirssi_Group *group, const char *spec);

/* Exposed group callbacks for direct unit tests. */
void toxirssi_on_group_join_fail(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Join_Fail fail_type, void *user_data);
void toxirssi_on_group_peer_join(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id, void *user_data);
void toxirssi_on_group_peer_exit(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    Tox_Group_Exit_Type exit_type, const uint8_t *name, size_t name_length,
    const uint8_t *part_message, size_t part_message_length, void *user_data);
void toxirssi_on_group_topic(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    const uint8_t *topic, size_t length, void *user_data);
void toxirssi_on_group_message(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    Tox_Message_Type type, const uint8_t *message, size_t length,
    Tox_Group_Message_Id message_id, void *user_data);
void toxirssi_on_group_moderation(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number source_id,
    Tox_Group_Peer_Number target_id, Tox_Group_Mod_Event mod_type, void *user_data);
void toxirssi_on_group_invite(
    Tox *tox, Tox_Friend_Number friend_number,
    const uint8_t *invite_data, size_t invite_data_length,
    const uint8_t *group_name, size_t group_name_length, void *user_data);

/* File transfers (toxirssi_ft.c). */
void toxirssi_ft_init_server(TOX_SERVER_REC *server);
void toxirssi_ft_deinit_server(TOX_SERVER_REC *server);
void toxirssi_ft_register_callbacks(Tox *tox);
void toxirssi_ft_on_friend_offline(TOX_SERVER_REC *server, Tox_Friend_Number friend_number);
void toxirssi_ft_on_friend_online(TOX_SERVER_REC *server, Tox_Friend_Number friend_number);
void toxirssi_ft_cancel_friend(TOX_SERVER_REC *server, Tox_Friend_Number friend_number);
void toxirssi_ft_cancel_all(TOX_SERVER_REC *server);
uint32_t toxirssi_ft_send(TOX_SERVER_REC *server, const char *friend_spec, const char *path);
bool toxirssi_ft_accept(TOX_SERVER_REC *server, uint32_t id, const char *dest_path);
bool toxirssi_ft_cancel(TOX_SERVER_REC *server, uint32_t id);
bool toxirssi_ft_pause(TOX_SERVER_REC *server, uint32_t id);
bool toxirssi_ft_resume(TOX_SERVER_REC *server, uint32_t id);
void toxirssi_ft_print_list(TOX_SERVER_REC *server);

/* Exposed file-transfer callbacks for direct unit tests. */
void toxirssi_on_file_recv(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number, uint32_t kind,
    uint64_t file_size, const uint8_t *filename, size_t filename_length, void *user_data);
void toxirssi_on_file_recv_chunk(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, const uint8_t *data, size_t length, void *user_data);
void toxirssi_on_file_recv_control(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    Tox_File_Control control, void *user_data);

/* Commands (toxirssi_commands.c). */
void toxirssi_commands_init(void);
void toxirssi_commands_deinit(void);

#endif /* TOXIRSSI_H */
