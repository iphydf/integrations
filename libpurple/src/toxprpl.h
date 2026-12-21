/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXPRPL_H
#define TOXPRPL_H

#include <stdbool.h>
#include <stdint.h>

#include <glib.h>

#include <purple.h>

#include <tox/tox.h>
#include <tox/toxencryptsave.h>

#define TOXPRPL_PLUGIN_ID "prpl-tox"
#define TOXPRPL_VERSION "0.1.0"

#define TOXPRPL_STATUS_ONLINE "online"
#define TOXPRPL_STATUS_AWAY "away"
#define TOXPRPL_STATUS_BUSY "busy"
#define TOXPRPL_STATUS_OFFLINE "offline"

#define TOXPRPL_OPT_UDP "udp_enabled"
#define TOXPRPL_OPT_IPV6 "ipv6_enabled"
#define TOXPRPL_OPT_LOCAL_DISCOVERY "local_discovery"
#define TOXPRPL_OPT_BOOTSTRAP_HOST "bootstrap_host"
#define TOXPRPL_OPT_BOOTSTRAP_PORT "bootstrap_port"
#define TOXPRPL_OPT_BOOTSTRAP_KEY "bootstrap_key"
#define TOXPRPL_OPT_DEFAULT_GROUP "Friends"

/* The most friend requests waiting for an answer at once. */
#define TOXPRPL_MAX_PENDING_REQUESTS 256

typedef struct Toxprpl_Av Toxprpl_Av;

typedef struct Toxprpl_Context {
    PurpleAccount *account;
    PurpleConnection *gc;
    Tox *tox;
    Toxprpl_Av *av;
    Tox_Pass_Key *pass_key;
    char *savedata_path;
    guint iterate_timer;
    guint bootstrap_timer;
    guint save_timer;
    bool connected;
    bool closing;
    bool save_dirty;
    /* Set of all PurpleXfer * owned by this connection (including pending pickers). */
    GHashTable *all_xfers;
    /* Key: uint64_t ((uint64_t)friend_num << 32 | file_num) -> PurpleXfer * */
    GHashTable *xfers;
    /* Set of pending Toxprpl_Auth_Req * callbacks for incoming friend requests. */
    GHashTable *auth_reqs;
    /* Set of in-flight Toxprpl_Dns_Req * async DNS queries. */
    GHashTable *dns_queries;
    /* Set of deferred Toxprpl_Buddy_Removal * timers for rejected buddy additions. */
    GHashTable *buddy_removals;
    /* Key: GUINT_TO_POINTER(group_num) -> GHashTable (peer_id -> Toxprpl_Peer *) */
    GHashTable *group_peers;
    /* Set of GUINT_TO_POINTER(group_num) joined in this session and not yet connected. */
    GHashTable *new_joins;
} Toxprpl_Context;

typedef struct Toxprpl_Xfer_Data {
    Toxprpl_Context *ctx;
    Tox_Friend_Number friend_number;
    Tox_File_Number file_number;
    uint64_t key;
    uint64_t file_size;
    uint64_t received_offset;
    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
    uint8_t file_id[TOX_FILE_ID_SIZE];
    bool has_friend_pk;
    bool has_file_id;
    bool tox_active;
    bool in_xfers_map;
    bool waiting_resume;
} Toxprpl_Xfer_Data;

typedef struct Toxprpl_Peer_Entry {
    uint32_t peer_id;
    const char *raw_name;
    const char *key_hex;
    char *display_name;
} Toxprpl_Peer_Entry;

/** Persist Tox savedata for `ctx` to disk immediately using the cached pass key. */
void toxprpl_save(Toxprpl_Context *ctx);

/** Mark savedata dirty and schedule a coalesced save on a timer. */
void toxprpl_schedule_save(Toxprpl_Context *ctx);

/** Map a Tox user status to a libpurple status ID. */
const char *toxprpl_status_id_from_tox(Tox_User_Status status);

/** Map a libpurple status primitive to a Tox user status. */
Tox_User_Status toxprpl_tox_status_from_purple(PurpleStatusPrimitive primitive);

/** Look up a friend number by 64-hex public key. Returns UINT32_MAX if not found. */
Tox_Friend_Number toxprpl_find_friend(const Toxprpl_Context *ctx, const char *who);

/* Friends (toxprpl_friends.c) */
void toxprpl_register_friend_callbacks(Tox *tox);
void toxprpl_sync_friends_on_login(Toxprpl_Context *ctx);
void toxprpl_add_buddy_with_invite(
    PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group, const char *message);
void toxprpl_add_buddy(PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group);
void toxprpl_remove_buddy(PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group);
void toxprpl_cancel_buddy_removals(Toxprpl_Context *ctx);
int toxprpl_send_im(
    PurpleConnection *gc, const char *who, const char *message, PurpleMessageFlags flags);
unsigned int toxprpl_send_typing(
    PurpleConnection *gc, const char *name, PurpleTypingState state);
void toxprpl_get_info(PurpleConnection *gc, const char *who);
char *toxprpl_status_text(PurpleBuddy *buddy);
void toxprpl_tooltip_text(PurpleBuddy *buddy, PurpleNotifyUserInfo *user_info, gboolean full);

/* Group chats (toxprpl_chat.c) */
void toxprpl_register_group_callbacks(Tox *tox);
void toxprpl_register_chat_commands(void);
void toxprpl_unregister_chat_commands(void);
void toxprpl_sync_groups_on_login(Toxprpl_Context *ctx);
void toxprpl_reconcile_peer_names(Toxprpl_Peer_Entry *entries, size_t count);
bool toxprpl_parse_group_privacy(const char *value, Tox_Group_Privacy_State *out);
const char *toxprpl_group_join_fail_message(Tox_Group_Join_Fail fail_type);
GList *toxprpl_chat_info(PurpleConnection *gc);
GHashTable *toxprpl_chat_info_defaults(PurpleConnection *gc, const char *chat_name);
char *toxprpl_get_chat_name(GHashTable *components);
void toxprpl_join_chat(PurpleConnection *gc, GHashTable *components);
void toxprpl_reject_chat(PurpleConnection *gc, GHashTable *components);
void toxprpl_chat_leave(PurpleConnection *gc, int id);
int toxprpl_chat_send(
    PurpleConnection *gc, int id, const char *message, PurpleMessageFlags flags);
void toxprpl_chat_invite(PurpleConnection *gc, int id, const char *message, const char *who);
void toxprpl_set_chat_topic(PurpleConnection *gc, int id, const char *topic);
PurpleRoomlist *toxprpl_roomlist_get_list(PurpleConnection *gc);
void toxprpl_roomlist_cancel(PurpleRoomlist *list);

/* File transfers */
void toxprpl_register_file_callbacks(Tox *tox);
gboolean toxprpl_can_receive_file(PurpleConnection *gc, const char *who);
void toxprpl_send_file(PurpleConnection *gc, const char *who, const char *filename);
PurpleXfer *toxprpl_new_xfer(PurpleConnection *gc, const char *who);
PurpleXfer *toxprpl_new_xfer_for_ctx(Toxprpl_Context *ctx, const char *who);
void toxprpl_on_friend_offline(Toxprpl_Context *ctx, Tox_Friend_Number friend_number);
void toxprpl_on_friend_online(Toxprpl_Context *ctx, Tox_Friend_Number friend_number);
void toxprpl_cancel_friend_xfers(Toxprpl_Context *ctx, Tox_Friend_Number friend_number);
void toxprpl_cancel_all_xfers(Toxprpl_Context *ctx);
bool toxprpl_xfer_seek(FILE *fp, uint64_t position);

/* Audio and video calls (toxprpl_av.c) */
void toxprpl_av_plugin_load(PurplePlugin *plugin);
void toxprpl_av_plugin_unload(void);
void toxprpl_av_init(Toxprpl_Context *ctx);
void toxprpl_av_close(Toxprpl_Context *ctx);
bool toxprpl_av_has_active_call(const Toxprpl_Context *ctx);
void toxprpl_av_on_friend_connection(
    Toxprpl_Context *ctx, Tox_Friend_Number friend_number, bool online);
void toxprpl_av_cancel_friend(Toxprpl_Context *ctx, Tox_Friend_Number friend_number);
PurpleMediaCaps toxprpl_get_media_caps(PurpleAccount *account, const char *who);
gboolean toxprpl_initiate_media(
    PurpleAccount *account, const char *who, PurpleMediaSessionType type);
#ifdef TOXPRPL_ENABLE_AV
bool toxprpl_av_copy_plane(
    uint8_t *dst, size_t dst_stride,
    const uint8_t *src, int32_t src_stride,
    size_t width, size_t height);
#endif

/* Test hooks for inspecting the protocol descriptor and group callbacks directly. */
PurplePluginProtocolInfo *toxprpl_get_protocol_info(void);
void toxprpl_on_friend_request(
    Tox *tox, const Tox_Public_Key public_key, const uint8_t *message, size_t length,
    void *user_data);
void toxprpl_on_file_recv_chunk(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, const uint8_t *data, size_t length, void *user_data);
void toxprpl_on_group_peer_join(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id, void *user_data);
void toxprpl_on_group_peer_name(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    const uint8_t *name, size_t length, void *user_data);
void toxprpl_on_group_topic(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    const uint8_t *topic, size_t length, void *user_data);
void toxprpl_on_group_moderation(
    Tox *tox, Tox_Group_Number group_number,
    Tox_Group_Peer_Number source_peer_id, Tox_Group_Peer_Number target_peer_id,
    Tox_Group_Mod_Event mod_type, void *user_data);
void toxprpl_on_group_peer_exit(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    Tox_Group_Exit_Type exit_type, const uint8_t *name, size_t name_length,
    const uint8_t *part_message, size_t part_message_length, void *user_data);
void toxprpl_on_group_message(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_id,
    Tox_Message_Type type, const uint8_t *message, size_t length,
    Tox_Group_Message_Id message_id, void *user_data);
void toxprpl_on_group_join_fail(
    Tox *tox, Tox_Group_Number group_number, Tox_Group_Join_Fail fail_type, void *user_data);

#endif /* TOXPRPL_H */
