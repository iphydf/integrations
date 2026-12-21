/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxprpl.h"
#include "toxprpl_bootstrap.h"
#include "toxprpl_check.h"
#include "toxprpl_hex.h"
#include "toxprpl_savedata.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include <glib.h>
#include <glib/gstdio.h>

#include <tox/tox.h>

static void test_hex_and_address(void)
{
    const uint8_t sample[4] = {0x00, 0xAB, 0xCD, 0xFF};
    char hex[9];
    toxprpl_bytes_to_hex(sample, sizeof(sample), hex);
    CHECK(strcmp(hex, "00ABCDFF") == 0);

    uint8_t decoded[4];
    CHECK(toxprpl_hex_to_bytes("00abcdff", decoded, sizeof(decoded)));
    CHECK(memcmp(sample, decoded, sizeof(sample)) == 0);
    CHECK(!toxprpl_hex_to_bytes("00abcd", decoded, sizeof(decoded)));

    toxprpl_memzero(NULL, 4);
    toxprpl_memzero(decoded, 0);
    CHECK(memcmp(sample, decoded, sizeof(sample)) == 0);
    toxprpl_memzero(decoded, sizeof(decoded));
    const uint8_t zeros[4] = {0, 0, 0, 0};
    CHECK(memcmp(zeros, decoded, sizeof(zeros)) == 0);
    CHECK(!toxprpl_hex_to_bytes("00abcdzz", decoded, sizeof(decoded)));

    char norm[TOXPRPL_ADDRESS_HEX_LEN + 1];
    CHECK(toxprpl_normalize_hex_id("  00ab cdff\n", norm, sizeof(norm)));
    CHECK(strcmp(norm, "00ABCDFF") == 0);
    CHECK(!toxprpl_normalize_hex_id("not-hex!", norm, sizeof(norm)));

    /* Validate checksum on a real Tox instance address. */
    Tox *tox = tox_new(NULL, NULL);
    CHECK(tox != NULL);
    uint8_t addr[TOX_ADDRESS_SIZE];
    tox_self_get_address(tox, addr);
    char addr_hex[TOXPRPL_ADDRESS_HEX_LEN + 1];
    toxprpl_bytes_to_hex(addr, sizeof(addr), addr_hex);
    CHECK(toxprpl_address_is_valid(addr_hex));

    /* Flip a character in the checksum: must fail. */
    addr_hex[TOXPRPL_ADDRESS_HEX_LEN - 1] = (addr_hex[TOXPRPL_ADDRESS_HEX_LEN - 1] == '0') ? '1' : '0';
    CHECK(!toxprpl_address_is_valid(addr_hex));
    tox_kill(tox);
}

static void test_utf8_chunking(void)
{
    const char *ascii = "hello world";
    CHECK(toxprpl_utf8_chunk_len(ascii, strlen(ascii), 5) == 5);
    CHECK(toxprpl_utf8_chunk_len(ascii, strlen(ascii), 64) == strlen(ascii));

    /* "a" (1 byte) + U+1F600 grinning face (4 bytes: F0 9F 98 80) + "b" (1 byte). */
    const char utf8[] = "a\xF0\x9F\x98\x80" "b";
    CHECK(toxprpl_utf8_chunk_len(utf8, sizeof(utf8) - 1, 3) == 1);
    CHECK(toxprpl_utf8_chunk_len(utf8, sizeof(utf8) - 1, 4) == 1);
    CHECK(toxprpl_utf8_chunk_len(utf8, sizeof(utf8) - 1, 5) == 5);
    CHECK(toxprpl_utf8_chunk_len(utf8, sizeof(utf8) - 1, 6) == 6);
}

static void test_utf8_and_filename_sanitization(void)
{
    /* Invalid UTF-8 bytes and embedded NULs must become valid UTF-8. */
    const uint8_t raw[] = {'h', 'i', 0x00, 0xFF, 0xFE, 0xF0, 0x9F, '!'};
    char *clean = toxprpl_utf8_sanitize(raw, sizeof(raw));
    CHECK(clean != NULL);
    CHECK(g_utf8_validate(clean, -1, NULL));
    CHECK(strstr(clean, "hi") != NULL);
    CHECK(strstr(clean, "!") != NULL);
    g_free(clean);

    char *empty = toxprpl_utf8_sanitize(NULL, 0);
    CHECK(strcmp(empty, "") == 0);
    g_free(empty);

    /* File names must lose POSIX/Windows path components and control chars. */
    struct {
        const char *input;
        const char *expected;
    } cases[] = {
        {"/etc/passwd", "passwd"},
        {"../../.bashrc", ".bashrc"},
        {"..\\..\\evil.exe", "evil.exe"},
        {"dir/sub\\photo.png", "photo.png"},
        {"foo/bar/", "bar"},
        {".", "file.bin"},
        {"..", "file.bin"},
        {"/", "file.bin"},
        {"///", "file.bin"},
        {"\\", "file.bin"},
        {"foo/..", "file.bin"},
        {"plain.txt", "plain.txt"},
    };
    for (size_t i = 0; i < G_N_ELEMENTS(cases); ++i) {
        char *got = toxprpl_sanitize_filename((const uint8_t *)cases[i].input, strlen(cases[i].input));
        CHECK(strcmp(got, cases[i].expected) == 0);
        g_free(got);
    }

    const uint8_t nasty_name[] = {'.', '.', '/', 0xFF, 'a', '\n', '\r', 'b', '.', 't', 'x', 't'};
    char *safe = toxprpl_sanitize_filename(nasty_name, sizeof(nasty_name));
    CHECK(g_utf8_validate(safe, -1, NULL));
    CHECK(strchr(safe, '/') == NULL);
    CHECK(strchr(safe, '\\') == NULL);
    CHECK(strchr(safe, '\n') == NULL);
    CHECK(strchr(safe, '\r') == NULL);
    CHECK(strstr(safe, "a__b.txt") != NULL);
    g_free(safe);
}

static void test_savedata_roundtrip(void)
{
    char *tmpdir = g_dir_make_tmp("toxprpl-test-XXXXXX", NULL);
    CHECK(tmpdir != NULL);

    char *path = toxprpl_savedata_path(tmpdir, "../alice/profile");
    CHECK(path != NULL);
    CHECK(strstr(path, "%2E.%2Falice%2Fprofile.tox") != NULL);

    /* Distinct account names must never map to the same profile path. */
    char *p_space = toxprpl_savedata_path(tmpdir, "a b");
    char *p_under = toxprpl_savedata_path(tmpdir, "a_b");
    char *p_dot = toxprpl_savedata_path(tmpdir, ".");
    char *p_dotdot = toxprpl_savedata_path(tmpdir, "..");
    char *p_def = toxprpl_savedata_path(tmpdir, "default");
    char *p_pct = toxprpl_savedata_path(tmpdir, "%20");
    char *p_sp = toxprpl_savedata_path(tmpdir, " ");
    CHECK(strcmp(p_space, p_under) != 0);
    CHECK(strstr(p_space, "a%20b.tox") != NULL);
    CHECK(strstr(p_under, "a_b.tox") != NULL);
    CHECK(strcmp(p_dot, p_dotdot) != 0);
    CHECK(strcmp(p_dot, p_def) != 0);
    CHECK(strcmp(p_dotdot, p_def) != 0);
    CHECK(strcmp(p_pct, p_sp) != 0);
    g_free(p_space);
    g_free(p_under);
    g_free(p_dot);
    g_free(p_dotdot);
    g_free(p_def);
    g_free(p_pct);
    g_free(p_sp);

    uint8_t *loaded = NULL;
    size_t loaded_len = 0;
    Tox_Pass_Key *loaded_key = NULL;
    CHECK(toxprpl_savedata_load(path, NULL, &loaded, &loaded_len, &loaded_key) == TOXPRPL_LOAD_NOT_FOUND);
    CHECK(loaded_key == NULL);

    Tox *orig = tox_new(NULL, NULL);
    CHECK(orig != NULL);
    const char *nick = "Alice";
    CHECK(tox_self_set_name(orig, (const uint8_t *)nick, strlen(nick), NULL));

    uint8_t orig_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(orig, orig_pk);

    /* Plaintext save and reload. */
    CHECK(toxprpl_savedata_save(orig, path, NULL));
    CHECK(toxprpl_savedata_load(path, NULL, &loaded, &loaded_len, &loaded_key) == TOXPRPL_LOAD_OK);
    CHECK(loaded != NULL && loaded_len > 0);
    CHECK(loaded_key == NULL);

    struct Tox_Options *opts = tox_options_new(NULL);
    tox_options_set_savedata_type(opts, TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts, loaded, loaded_len);
    Tox *reloaded = tox_new(opts, NULL);
    CHECK(reloaded != NULL);
    uint8_t reloaded_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(reloaded, reloaded_pk);
    CHECK(memcmp(orig_pk, reloaded_pk, sizeof(orig_pk)) == 0);
    CHECK(tox_self_get_name_size(reloaded) == strlen(nick));
    tox_kill(reloaded);
    tox_options_free(opts);
    g_free(loaded);

    /* Encrypted save using a derived pass key, then reload and reuse returned key. */
    Tox_Pass_Key *derived = toxprpl_savedata_derive_key("s3cr3t");
    CHECK(derived != NULL);
    CHECK(toxprpl_savedata_save(orig, path, derived));
    tox_pass_key_free(derived);

    CHECK(toxprpl_savedata_load(path, NULL, &loaded, &loaded_len, &loaded_key) == TOXPRPL_LOAD_NEEDS_PASSWORD);
    CHECK(loaded_key == NULL);
    CHECK(toxprpl_savedata_load(path, "wrong", &loaded, &loaded_len, &loaded_key) == TOXPRPL_LOAD_BAD_PASSWORD);
    CHECK(loaded_key == NULL);
    CHECK(toxprpl_savedata_load(path, "s3cr3t", &loaded, &loaded_len, &loaded_key) == TOXPRPL_LOAD_OK);
    CHECK(loaded != NULL && loaded_len > 0);
    CHECK(loaded_key != NULL);
    g_free(loaded);

    /* Save again with the cached key (no scrypt), then reload and verify update. */
    const char *nick2 = "Alice2";
    CHECK(tox_self_set_name(orig, (const uint8_t *)nick2, strlen(nick2), NULL));
    CHECK(toxprpl_savedata_save(orig, path, loaded_key));
    tox_pass_key_free(loaded_key);

    CHECK(toxprpl_savedata_load(path, "s3cr3t", &loaded, &loaded_len, NULL) == TOXPRPL_LOAD_OK);
    CHECK(loaded != NULL && loaded_len > 0);

    opts = tox_options_new(NULL);
    tox_options_set_savedata_type(opts, TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts, loaded, loaded_len);
    reloaded = tox_new(opts, NULL);
    CHECK(reloaded != NULL);
    tox_self_get_public_key(reloaded, reloaded_pk);
    CHECK(memcmp(orig_pk, reloaded_pk, sizeof(orig_pk)) == 0);
    CHECK(tox_self_get_name_size(reloaded) == strlen(nick2));
    tox_kill(reloaded);
    tox_options_free(opts);
    toxprpl_memzero(loaded, loaded_len);
    g_free(loaded);

    char *toxdir = g_path_get_dirname(path);
#ifndef _WIN32
    /* Save through a symlink. It should update the target and keep the link. */
    char *realdir = g_build_filename(tmpdir, "real", NULL);
    CHECK(g_mkdir_with_parents(realdir, 0700) == 0);
    char *real_path = g_build_filename(realdir, "profile.tox", NULL);
    CHECK(toxprpl_savedata_save(orig, real_path, NULL));
    char *link_path = g_build_filename(toxdir, "linked.tox", NULL);
    CHECK(symlink(real_path, link_path) == 0);

    const char *nick3 = "Alice33";
    CHECK(tox_self_set_name(orig, (const uint8_t *)nick3, strlen(nick3), NULL));
    CHECK(toxprpl_savedata_save(orig, link_path, NULL));
    CHECK(g_file_test(link_path, G_FILE_TEST_IS_SYMLINK));
    char *link_target = g_file_read_link(link_path, NULL);
    CHECK(g_strcmp0(link_target, real_path) == 0);
    g_free(link_target);

    CHECK(toxprpl_savedata_load(real_path, NULL, &loaded, &loaded_len, NULL) == TOXPRPL_LOAD_OK);
    opts = tox_options_new(NULL);
    tox_options_set_savedata_type(opts, TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts, loaded, loaded_len);
    reloaded = tox_new(opts, NULL);
    CHECK(reloaded != NULL);
    CHECK(tox_self_get_name_size(reloaded) == strlen(nick3));
    tox_kill(reloaded);
    tox_options_free(opts);
    toxprpl_memzero(loaded, loaded_len);
    g_free(loaded);

    /* Saving through a dangling symlink must fail without replacing the link. */
    char *missing_path = g_build_filename(realdir, "missing.tox", NULL);
    char *dangling_path = g_build_filename(toxdir, "dangling.tox", NULL);
    CHECK(symlink(missing_path, dangling_path) == 0);
    CHECK(!toxprpl_savedata_save(orig, dangling_path, NULL));
    CHECK(g_file_test(dangling_path, G_FILE_TEST_IS_SYMLINK));
    CHECK(!g_file_test(missing_path, G_FILE_TEST_EXISTS));

    g_unlink(dangling_path);
    g_unlink(link_path);
    g_unlink(real_path);
    g_rmdir(realdir);
    g_free(dangling_path);
    g_free(missing_path);
    g_free(link_path);
    g_free(real_path);
    g_free(realdir);
#endif

    tox_kill(orig);
    g_unlink(path);
    g_rmdir(toxdir);
    g_rmdir(tmpdir);
    g_free(toxdir);
    g_free(path);
    g_free(tmpdir);
}

static void test_builtin_bootstrap_nodes(void)
{
    size_t count = 0;
    const Toxprpl_Node *nodes = toxprpl_builtin_nodes(&count);
    CHECK(nodes != NULL && count >= 10);
    for (size_t i = 0; i < count; ++i) {
        uint8_t key[TOX_PUBLIC_KEY_SIZE];
        CHECK(nodes[i].host != NULL && nodes[i].host[0] != '\0');
        CHECK(nodes[i].port > 0);
        CHECK(toxprpl_hex_to_bytes(nodes[i].pubkey_hex, key, sizeof(key)));
    }

    const Toxprpl_Node *picked[4];
    const size_t n = toxprpl_bootstrap_pick(picked, 4, true);
    CHECK(n == 4);
    for (size_t i = 0; i < n; ++i) {
        CHECK(g_hostname_is_ip_address(picked[i]->host));
    }

    Tox *tox = tox_new(NULL, NULL);
    CHECK(tox != NULL);
    uint8_t key[TOX_PUBLIC_KEY_SIZE];
    CHECK(toxprpl_hex_to_bytes(nodes[0].pubkey_hex, key, sizeof(key)));
    /* Hostnames must be rejected so toxprpl_bootstrap_ip never invokes blocking DNS. */
    CHECK(!toxprpl_bootstrap_ip(tox, "tox1.mf-net.eu", 33445, 33445, key));
    CHECK(toxprpl_bootstrap_ip(tox, "127.0.0.1", 33445, 0, key));
    tox_kill(tox);
}

static void assert_all_distinct_casefold(const Toxprpl_Peer_Entry *entries, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        CHECK(entries[i].display_name != NULL && entries[i].display_name[0] != '\0');
        char *fi = g_utf8_casefold(entries[i].display_name, -1);
        for (size_t j = i + 1; j < count; ++j) {
            char *fj = g_utf8_casefold(entries[j].display_name, -1);
            CHECK(strcmp(fi, fj) != 0);
            g_free(fj);
        }
        g_free(fi);
    }
}

static void test_group_peer_names_and_privacy(void)
{
    /* Distinct names stay undecorated. */
    Toxprpl_Peer_Entry distinct[] = {
        {1, "Alice", "11111111AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", NULL},
        {2, "Bob", "22222222BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", NULL},
    };
    toxprpl_reconcile_peer_names(distinct, G_N_ELEMENTS(distinct));
    CHECK(strcmp(distinct[0].display_name, "Alice") == 0);
    CHECK(strcmp(distinct[1].display_name, "Bob") == 0);
    g_free(distinct[0].display_name);
    g_free(distinct[1].display_name);

    /* Case-insensitive clash gets 8-hex key suffix on both members. */
    Toxprpl_Peer_Entry clash[] = {
        {1, "Alice", "11111111AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", NULL},
        {2, "alice", "22222222BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", NULL},
    };
    toxprpl_reconcile_peer_names(clash, G_N_ELEMENTS(clash));
    CHECK(strcmp(clash[0].display_name, "Alice [11111111]") == 0);
    CHECK(strcmp(clash[1].display_name, "alice [22222222]") == 0);
    g_free(clash[0].display_name);
    g_free(clash[1].display_name);

    /* A peer copying the suffixed name of another peer gets disambiguated. */
    Toxprpl_Peer_Entry spoof[] = {
        {1, "Alice", "11111111AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", NULL},
        {2, "Alice [11111111]", "DEADBEEF00000000000000000000000000000000000000000000000000000000", NULL},
        {3, "Alice", "22222222BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", NULL},
    };
    toxprpl_reconcile_peer_names(spoof, G_N_ELEMENTS(spoof));
    assert_all_distinct_casefold(spoof, G_N_ELEMENTS(spoof));
    for (size_t i = 0; i < G_N_ELEMENTS(spoof); ++i) {
        g_free(spoof[i].display_name);
    }

    /* Identical 8-hex prefix escalates to 16-hex prefix. */
    Toxprpl_Peer_Entry prefix[] = {
        {1, "Alice", "11111111AAAAAAAABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", NULL},
        {2, "Alice", "11111111CCCCCCCCDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD", NULL},
    };
    toxprpl_reconcile_peer_names(prefix, G_N_ELEMENTS(prefix));
    CHECK(strcmp(prefix[0].display_name, "Alice [11111111AAAAAAAA]") == 0);
    CHECK(strcmp(prefix[1].display_name, "Alice [11111111CCCCCCCC]") == 0);
    g_free(prefix[0].display_name);
    g_free(prefix[1].display_name);

    /* Privacy parser defaults to private and accepts public explicitly. */
    Tox_Group_Privacy_State state = TOX_GROUP_PRIVACY_STATE_PUBLIC;
    CHECK(toxprpl_parse_group_privacy(NULL, &state));
    CHECK(state == TOX_GROUP_PRIVACY_STATE_PRIVATE);
    CHECK(toxprpl_parse_group_privacy("", &state));
    CHECK(state == TOX_GROUP_PRIVACY_STATE_PRIVATE);
    CHECK(toxprpl_parse_group_privacy("  PRIVATE ", &state));
    CHECK(state == TOX_GROUP_PRIVACY_STATE_PRIVATE);
    CHECK(toxprpl_parse_group_privacy("public", &state));
    CHECK(state == TOX_GROUP_PRIVACY_STATE_PUBLIC);
    CHECK(toxprpl_parse_group_privacy(" PUBLIC ", &state));
    CHECK(state == TOX_GROUP_PRIVACY_STATE_PUBLIC);
    CHECK(!toxprpl_parse_group_privacy("secret", &state));

    CHECK(strcmp(toxprpl_group_join_fail_message(TOX_GROUP_JOIN_FAIL_PEER_LIMIT), "Group is full.") == 0);
    CHECK(strcmp(toxprpl_group_join_fail_message(TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD), "Invalid group password.") == 0);
    CHECK(strcmp(toxprpl_group_join_fail_message(TOX_GROUP_JOIN_FAIL_UNKNOWN), "Could not reach group.") == 0);
}

static void test_protocol_info(void)
{
    PurplePluginProtocolInfo *prpl = toxprpl_get_protocol_info();
    CHECK(prpl != NULL);
    CHECK(prpl->struct_size == sizeof(PurplePluginProtocolInfo));
    CHECK(strcmp(prpl->list_icon(NULL, NULL), "tox") == 0);
    CHECK(prpl->login != NULL);
    CHECK(prpl->close != NULL);
    CHECK(prpl->send_im != NULL);
    CHECK(prpl->add_buddy != NULL);
    CHECK(prpl->add_buddy_with_invite != NULL);
    CHECK(prpl->remove_buddy != NULL);
    CHECK(prpl->join_chat != NULL);
    CHECK(prpl->chat_send != NULL);
    CHECK(prpl->chat_leave != NULL);
    CHECK(prpl->send_file != NULL);
    CHECK(prpl->new_xfer != NULL);
#ifdef TOXPRPL_ENABLE_AV
    CHECK(prpl->initiate_media != NULL);
    CHECK(prpl->get_media_caps != NULL);
#else
    CHECK(prpl->initiate_media == NULL);
    CHECK(prpl->get_media_caps == NULL);
#endif

    CHECK(strcmp(toxprpl_status_id_from_tox(TOX_USER_STATUS_NONE), TOXPRPL_STATUS_ONLINE) == 0);
    CHECK(strcmp(toxprpl_status_id_from_tox(TOX_USER_STATUS_AWAY), TOXPRPL_STATUS_AWAY) == 0);
    CHECK(strcmp(toxprpl_status_id_from_tox(TOX_USER_STATUS_BUSY), TOXPRPL_STATUS_BUSY) == 0);
    CHECK(toxprpl_tox_status_from_purple(PURPLE_STATUS_AVAILABLE) == TOX_USER_STATUS_NONE);
    CHECK(toxprpl_tox_status_from_purple(PURPLE_STATUS_AWAY) == TOX_USER_STATUS_AWAY);
    CHECK(toxprpl_tox_status_from_purple(PURPLE_STATUS_UNAVAILABLE) == TOX_USER_STATUS_BUSY);

    GList *statuses = prpl->status_types(NULL);
    CHECK(g_list_length(statuses) == 4);
    g_list_free_full(statuses, (GDestroyNotify)purple_status_type_destroy);

    GList *chat_entries = prpl->chat_info(NULL);
    CHECK(g_list_length(chat_entries) == 4);
    g_list_free_full(chat_entries, g_free);

    GHashTable *defaults = prpl->chat_info_defaults(NULL, "dev-chat");
    char *name = prpl->get_chat_name(defaults);
    CHECK(strcmp(name, "dev-chat") == 0);
    CHECK(strcmp((const char *)g_hash_table_lookup(defaults, "privacy"), "private") == 0);
    g_free(name);
    g_hash_table_destroy(defaults);

    /* Only a whole key or Tox ID changes, because chat nicks go through this too. */
    const char *key = "aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd";
    CHECK(strcmp(prpl->normalize(NULL, key),
        "AABBCCDDAABBCCDDAABBCCDDAABBCCDDAABBCCDDAABBCCDDAABBCCDDAABBCCDD") == 0);
    CHECK(strcmp(prpl->normalize(NULL, "  aabbccdd  "), "  aabbccdd  ") == 0);
    CHECK(strcmp(prpl->normalize(NULL, "e d"), "e d") == 0);
}

static void test_xfer_seek_large_offset(void)
{
    char *tmpdir = g_dir_make_tmp("toxprpl-seek-XXXXXX", NULL);
    CHECK(tmpdir != NULL);
    char *path = g_build_filename(tmpdir, "sparse.bin", NULL);
    FILE *fp = g_fopen(path, "w+b");
    CHECK(fp != NULL);

    CHECK(!toxprpl_xfer_seek(NULL, 0));
    CHECK(!toxprpl_xfer_seek(fp, UINT64_MAX));

    /* Offset above 2 GiB (32-bit signed long limit) on a sparse file. */
    const uint64_t offset = (uint64_t)3ULL * 1024ULL * 1024ULL * 1024ULL + 12345ULL;
    const uint8_t marker[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    CHECK(toxprpl_xfer_seek(fp, offset));
    CHECK(fwrite(marker, 1, sizeof(marker), fp) == sizeof(marker));
    CHECK(fflush(fp) == 0);

    CHECK(toxprpl_xfer_seek(fp, 0));
    uint8_t got[4] = {0};
    CHECK(toxprpl_xfer_seek(fp, offset));
    CHECK(fread(got, 1, sizeof(got), fp) == sizeof(got));
    CHECK(memcmp(got, marker, sizeof(marker)) == 0);

    fclose(fp);
    g_unlink(path);
    g_rmdir(tmpdir);
    g_free(path);
    g_free(tmpdir);
}

typedef struct Test_Bob_State {
    bool got_cancel;
    Tox_File_Number cancelled_file;
    const uint8_t *payload;
    size_t payload_len;
    size_t stop_after;
    bool record_first_pos;
    uint64_t first_pos;
    /* Receive state for testing outgoing resume. */
    uint8_t *recv_buf;
    size_t recv_len;
    uint64_t recv_offset;
    uint64_t recv_pause_at;
    uint8_t recv_file_id[TOX_FILE_ID_SIZE];
    bool has_recv_file_id;
    Tox_File_Number recv_fnum;
    bool recv_active;
    bool resumed_same_id;
    bool recv_done;
} Test_Bob_State;

static void on_bob_file_control(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    Tox_File_Control control, void *user_data)
{
    (void)tox;
    (void)friend_number;
    Test_Bob_State *st = (Test_Bob_State *)user_data;
    if (control == TOX_FILE_CONTROL_CANCEL) {
        st->got_cancel = true;
        st->cancelled_file = file_number;
    }
}

static void on_bob_chunk_request(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, size_t length, void *user_data)
{
    Test_Bob_State *st = (Test_Bob_State *)user_data;
    if (length == 0) {
        return;
    }
    if (st->stop_after > 0 && position >= st->stop_after) {
        return;
    }
    if (st->record_first_pos) {
        st->first_pos = position;
        st->record_first_pos = false;
    }
    CHECK(st->payload != NULL && position + length <= st->payload_len);
    CHECK(tox_file_send_chunk(
        tox, friend_number, file_number, position, st->payload + position, length, NULL));
}

static void on_bob_file_recv(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint32_t kind, uint64_t file_size, const uint8_t *filename, size_t filename_length,
    void *user_data)
{
    (void)kind;
    (void)filename;
    (void)filename_length;
    Test_Bob_State *st = (Test_Bob_State *)user_data;
    uint8_t fid[TOX_FILE_ID_SIZE];
    CHECK(tox_file_get_file_id(tox, friend_number, file_number, fid, NULL));
    CHECK(file_size == st->recv_len);
    st->recv_fnum = file_number;
    st->recv_active = true;
    if (st->has_recv_file_id) {
        CHECK(memcmp(st->recv_file_id, fid, TOX_FILE_ID_SIZE) == 0);
        st->resumed_same_id = true;
        if (st->recv_offset > 0) {
            CHECK(tox_file_seek(tox, friend_number, file_number, st->recv_offset, NULL));
        }
    } else {
        memcpy(st->recv_file_id, fid, TOX_FILE_ID_SIZE);
        st->has_recv_file_id = true;
    }
    CHECK(tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_RESUME, NULL));
}

static void on_bob_file_recv_chunk(
    Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
    uint64_t position, const uint8_t *data, size_t length, void *user_data)
{
    (void)tox;
    (void)friend_number;
    (void)file_number;
    Test_Bob_State *st = (Test_Bob_State *)user_data;
    if (length == 0) {
        st->recv_done = true;
        st->recv_active = false;
        return;
    }
    CHECK(st->recv_buf != NULL && position + length <= st->recv_len);
    memcpy(st->recv_buf + position, data, length);
    if (position <= st->recv_offset && position + length > st->recv_offset) {
        st->recv_offset = position + length;
    }
    if (st->recv_pause_at > 0 && st->recv_offset >= st->recv_pause_at) {
        st->recv_pause_at = 0;
        (void)tox_file_control(tox, friend_number, file_number, TOX_FILE_CONTROL_PAUSE, NULL);
    }
}

typedef struct Test_Pending_Action {
    PurpleRequestActionCb cancel_cb;
    void *user_data;
    bool open;
} Test_Pending_Action;

static Test_Pending_Action g_pending_action = {0};

static guint test_timeout_add(guint interval, GSourceFunc function, gpointer data)
{
    return g_timeout_add(interval, function, data);
}

static gboolean test_source_remove(guint handle)
{
    return g_source_remove(handle);
}

static guint test_input_add(int fd, PurpleInputCondition cond, PurpleInputFunction func, gpointer user_data)
{
    (void)fd;
    (void)cond;
    (void)func;
    (void)user_data;
    return 0;
}

static PurpleEventLoopUiOps test_eventloop_ops = {
    .timeout_add = test_timeout_add,
    .timeout_remove = test_source_remove,
    .input_add = test_input_add,
    .input_remove = test_source_remove,
};

static void *test_request_action(
    const char *title, const char *primary, const char *secondary, int default_action,
    PurpleAccount *account, const char *who, PurpleConversation *conv,
    void *user_data, size_t action_count, va_list actions)
{
    (void)title;
    (void)primary;
    (void)secondary;
    (void)default_action;
    (void)account;
    (void)who;
    (void)conv;
    g_pending_action.cancel_cb = NULL;
    g_pending_action.user_data = user_data;
    g_pending_action.open = true;
    for (size_t i = 0; i < action_count; ++i) {
        const char *label = va_arg(actions, const char *);
        GCallback cb = va_arg(actions, GCallback);
        (void)label;
        if (i == 1) {
            g_pending_action.cancel_cb = (PurpleRequestActionCb)cb;
        }
    }
    return &g_pending_action;
}

static void test_close_request(PurpleRequestType type, void *ui_handle)
{
    (void)type;
    if (ui_handle == &g_pending_action) {
        g_pending_action.open = false;
        g_pending_action.cancel_cb = NULL;
        g_pending_action.user_data = NULL;
    }
}

static PurpleRequestUiOps test_request_ops = {
    .request_action = test_request_action,
    .close_request = test_close_request,
};

static int g_conv_write_count = 0;
static char g_last_conv_msg[256] = {0};
static char g_last_conv_alias[128] = {0};
static PurpleMessageFlags g_last_conv_flags = 0;

static void test_write_conv(
    PurpleConversation *conv, const char *name, const char *alias,
    const char *message, PurpleMessageFlags flags, time_t mtime)
{
    (void)conv;
    (void)name;
    (void)mtime;
    ++g_conv_write_count;
    snprintf(g_last_conv_msg, sizeof(g_last_conv_msg), "%s", message != NULL ? message : "");
    snprintf(g_last_conv_alias, sizeof(g_last_conv_alias), "%s", alias != NULL ? alias : "");
    g_last_conv_flags = flags;
}

static gssize test_ui_write(PurpleXfer *xfer, const guchar *buffer, gssize size)
{
    (void)xfer;
    (void)buffer;
    return size;
}

/* A host that writes received files itself instead of libpurple. */
static PurpleXferUiOps test_xfer_ui_write_ops = {
    .ui_write = test_ui_write,
};

static PurpleConversationUiOps test_conv_ops = {
    .write_conv = test_write_conv,
};

static int g_auth_prompts = 0;

static void *test_request_authorize(
    PurpleAccount *account, const char *remote_user, const char *id, const char *alias,
    const char *message, gboolean on_list, PurpleAccountRequestAuthorizationCb authorize_cb,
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
    ++g_auth_prompts;
    return &g_auth_prompts;
}

static void test_close_account_request(void *ui_handle)
{
    (void)ui_handle;
}

static PurpleAccountUiOps test_account_ops = {
    .request_authorize = test_request_authorize,
    .close_account_request = test_close_account_request,
};

static PurpleCoreUiOps test_core_ops = {0};

#define TEST_INVITES 2
static uint8_t *g_invites[TEST_INVITES] = {NULL};
static size_t g_invite_lengths[TEST_INVITES] = {0};
static size_t g_invite_count = 0;

static bool test_group_listed(const Tox *tox, Tox_Group_Number group_number)
{
    const uint32_t count = tox_group_get_group_list_size(tox);
    Tox_Group_Number *list = g_new(Tox_Group_Number, count > 0 ? count : 1);
    tox_group_get_group_list(tox, list);
    bool listed = false;
    for (uint32_t i = 0; i < count; ++i) {
        listed = listed || list[i] == group_number;
    }
    g_free(list);
    return listed;
}

static void test_on_group_invite(
    Tox *tox, Tox_Friend_Number friend_number, const uint8_t *invite_data, size_t invite_data_length,
    const uint8_t *group_name, size_t group_name_length, void *user_data)
{
    CHECK(g_invite_count < TEST_INVITES);
    g_invites[g_invite_count] = (uint8_t *)g_memdup2(invite_data, invite_data_length);
    g_invite_lengths[g_invite_count] = invite_data_length;
    ++g_invite_count;
}

extern gboolean purple_init_plugin(PurplePlugin *plugin);

static Tox *new_local_tox(void)
{
    struct Tox_Options *opts = tox_options_new(NULL);
    CHECK(opts != NULL);
    tox_options_set_udp_enabled(opts, true);
    tox_options_set_ipv6_enabled(opts, false);
    tox_options_set_local_discovery_enabled(opts, false);
    Tox *tox = tox_new(opts, NULL);
    tox_options_free(opts);
    CHECK(tox != NULL);
    return tox;
}

static void test_file_transfer_decline_and_remote_cancel(void)
{
    char *tmpdir = g_dir_make_tmp("toxprpl-ft-XXXXXX", NULL);
    CHECK(tmpdir != NULL);

    purple_util_set_user_dir(tmpdir);
    purple_core_set_ui_ops(&test_core_ops);
    purple_eventloop_set_ui_ops(&test_eventloop_ops);
    purple_request_set_ui_ops(&test_request_ops);
    purple_conversations_set_ui_ops(&test_conv_ops);
    CHECK(purple_core_init("toxprpl-ft-test"));
    purple_set_blist(purple_blist_new());

    PurplePlugin *tox_plugin = purple_plugin_new(TRUE, NULL);
    CHECK(purple_init_plugin(tox_plugin));
    purple_plugins_probe(G_MODULE_SUFFIX);
    CHECK(purple_find_prpl(TOXPRPL_PLUGIN_ID) == tox_plugin);

    Tox *alice = new_local_tox();
    Tox *bob = new_local_tox();

    uint8_t alice_dht[TOX_PUBLIC_KEY_SIZE];
    uint8_t bob_dht[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(alice, alice_dht);
    tox_self_get_dht_id(bob, bob_dht);
    const uint16_t alice_port = tox_self_get_udp_port(alice, NULL);
    const uint16_t bob_port = tox_self_get_udp_port(bob, NULL);
    CHECK(alice_port > 0 && bob_port > 0);
    CHECK(tox_bootstrap(bob, "127.0.0.1", alice_port, alice_dht, NULL));
    CHECK(tox_bootstrap(alice, "127.0.0.1", bob_port, bob_dht, NULL));

    uint8_t alice_pk[TOX_PUBLIC_KEY_SIZE];
    uint8_t bob_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(alice, alice_pk);
    tox_self_get_public_key(bob, bob_pk);
    CHECK(tox_friend_add_norequest(alice, bob_pk, NULL) == 0);
    CHECK(tox_friend_add_norequest(bob, alice_pk, NULL) == 0);

    PurpleAccount *account = purple_account_new("alice", TOXPRPL_PLUGIN_ID);
    CHECK(account != NULL);
    if (account->presence == NULL) {
        account->presence = purple_presence_new_for_account(account);
    }

    Toxprpl_Context ctx = {0};
    ctx.account = account;
    ctx.tox = alice;
    ctx.all_xfers = g_hash_table_new(g_direct_hash, g_direct_equal);
    ctx.xfers = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
    toxprpl_register_file_callbacks(alice);

    Test_Bob_State bob_state = {0};
    tox_callback_file_recv_control(bob, on_bob_file_control);
    tox_callback_file_chunk_request(bob, on_bob_chunk_request);
    tox_callback_file_recv(bob, on_bob_file_recv);
    tox_callback_file_recv_chunk(bob, on_bob_file_recv_chunk);

    /* Wait for direct loopback friend connection. */
    bool connected = false;
    for (int i = 0; i < 2000; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        if (tox_friend_get_connection_status(alice, 0, NULL) != TOX_CONNECTION_NONE
            && tox_friend_get_connection_status(bob, 0, NULL) != TOX_CONNECTION_NONE) {
            connected = true;
            break;
        }
        g_usleep(5000);
    }
    CHECK(connected);

    /* Case 1: declining an unaccepted incoming file must send TOX_FILE_CONTROL_CANCEL. */
    Tox_Err_File_Send serr = TOX_ERR_FILE_SEND_OK;
    const Tox_File_Number fnum1 = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, 1024, NULL, (const uint8_t *)"report.txt", 10, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);

    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    CHECK(g_hash_table_size(ctx.xfers) == 1);
    CHECK(g_pending_action.open && g_pending_action.cancel_cb != NULL);

    /* User clicks Cancel in the incoming transfer prompt. */
    g_pending_action.cancel_cb(g_pending_action.user_data, 1);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);

    for (int i = 0; i < 400 && !bob_state.got_cancel; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(bob_state.got_cancel);
    CHECK(bob_state.cancelled_file == fnum1);

    /* Case 2: sender cancels before receiver accepts (no extra ref held by UI). */
    const Tox_File_Number fnum2 = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, 2048, NULL, (const uint8_t *)"../../evil.bin", 14, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);

    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    CHECK(g_hash_table_size(ctx.xfers) == 1);

    /* Confirm filename was sanitized to basename on receipt. */
    GList *keys = g_hash_table_get_keys(ctx.all_xfers);
    PurpleXfer *incoming = (PurpleXfer *)keys->data;
    CHECK(strcmp(purple_xfer_get_filename(incoming), "evil.bin") == 0);
    g_list_free(keys);

    /* Sender cancels: receiver must clean up without touching a freed PurpleXfer. */
    Tox_Err_File_Control cerr = TOX_ERR_FILE_CONTROL_OK;
    CHECK(tox_file_control(bob, 0, fnum2, TOX_FILE_CONTROL_CANCEL, &cerr));
    CHECK(cerr == TOX_ERR_FILE_CONTROL_OK);

    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) > 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);

    /* Case 3: accepted receive calls purple_xfer_start and writes via dest_fp. */
    const char *payload = "hello via toxprpl file transfer!";
    bob_state.payload = (const uint8_t *)payload;
    bob_state.payload_len = strlen(payload);
    const Tox_File_Number fnum3 = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, bob_state.payload_len, NULL,
        (const uint8_t *)"hello.txt", 9, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);
    (void)fnum3;

    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);

    keys = g_hash_table_get_keys(ctx.all_xfers);
    incoming = (PurpleXfer *)keys->data;
    g_list_free(keys);

    char *recv_path = g_build_filename(tmpdir, "hello.txt", NULL);
    purple_xfer_ref(incoming);
    purple_xfer_request_accepted(incoming, recv_path);
    CHECK(purple_xfer_get_status(incoming) == PURPLE_XFER_STATUS_STARTED);
    CHECK(incoming->start_time > 0);
    CHECK(incoming->dest_fp != NULL);

    for (int i = 0; i < 400 && g_hash_table_size(ctx.all_xfers) > 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    CHECK(purple_xfer_is_completed(incoming));
    CHECK(incoming->dest_fp == NULL);
    purple_xfer_unref(incoming);

    char *received = NULL;
    gsize received_len = 0;
    CHECK(g_file_get_contents(recv_path, &received, &received_len, NULL));
    CHECK(received_len == strlen(payload));
    CHECK(memcmp(received, payload, received_len) == 0);
    g_free(received);
    g_unlink(recv_path);
    g_free(recv_path);

    /* Case 4: unaccepted offer cancels when the friend goes offline. */
    const Tox_File_Number fnum4 = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, 512, NULL, (const uint8_t *)"drop.bin", 8, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);

    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    keys = g_hash_table_get_keys(ctx.all_xfers);
    incoming = (PurpleXfer *)keys->data;
    g_list_free(keys);
    purple_xfer_ref(incoming);

    toxprpl_on_friend_offline(&ctx, 0);
    CHECK(purple_xfer_get_status(incoming) == PURPLE_XFER_STATUS_CANCEL_REMOTE);
    CHECK(incoming->data == NULL);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    purple_xfer_unref(incoming);
    CHECK(tox_file_control(bob, 0, fnum4, TOX_FILE_CONTROL_CANCEL, NULL));

    /* Case 5: started incoming transfer suspends on offline and resumes with tox_file_seek. */
    const size_t bulk_len = 256 * 1024;
    uint8_t *bulk = (uint8_t *)g_malloc(bulk_len);
    for (size_t i = 0; i < bulk_len; ++i) {
        bulk[i] = (uint8_t)((i * 31 + 7) & 0xFF);
    }
    uint8_t resume_fid[TOX_FILE_ID_SIZE];
    for (size_t i = 0; i < sizeof(resume_fid); ++i) {
        resume_fid[i] = (uint8_t)(0xA0 + i);
    }
    bob_state.payload = bulk;
    bob_state.payload_len = bulk_len;
    bob_state.stop_after = 16384;
    const Tox_File_Number fnum5 = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, bulk_len, resume_fid,
        (const uint8_t *)"resume.bin", 10, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);

    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    keys = g_hash_table_get_keys(ctx.all_xfers);
    incoming = (PurpleXfer *)keys->data;
    g_list_free(keys);

    char *resume_path = g_build_filename(tmpdir, "resume.bin", NULL);
    purple_xfer_ref(incoming);
    purple_xfer_request_accepted(incoming, resume_path);
    Toxprpl_Xfer_Data *xd_recv = (Toxprpl_Xfer_Data *)incoming->data;
    CHECK(xd_recv != NULL);

    for (int i = 0; i < 400 && xd_recv->received_offset < 16384; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    const uint64_t partial_offset = xd_recv->received_offset;
    CHECK(partial_offset >= 16384 && partial_offset < bulk_len);

    /* Simulate friend disconnect: xfer leaves ctx.xfers but stays open and waiting. */
    toxprpl_on_friend_offline(&ctx, 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    CHECK(xd_recv->waiting_resume);
    CHECK(purple_xfer_get_status(incoming) == PURPLE_XFER_STATUS_STARTED);

    CHECK(tox_file_control(bob, 0, fnum5, TOX_FILE_CONTROL_CANCEL, NULL));
    for (int i = 0; i < 20; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(2000);
    }

    /* Bob re-offers the same file_id: Alice seeks to partial_offset without prompting again. */
    g_pending_action.open = false;
    bob_state.stop_after = 0;
    bob_state.record_first_pos = true;
    bob_state.first_pos = 0;
    const Tox_File_Number fnum5b = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, bulk_len, resume_fid,
        (const uint8_t *)"resume.bin", 10, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);
    (void)fnum5b;

    for (int i = 0; i < 600 && g_hash_table_size(ctx.all_xfers) > 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(!g_pending_action.open);
    CHECK(!bob_state.record_first_pos);
    CHECK(bob_state.first_pos == partial_offset);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    CHECK(purple_xfer_is_completed(incoming));
    purple_xfer_unref(incoming);

    CHECK(g_file_get_contents(resume_path, &received, &received_len, NULL));
    CHECK(received_len == bulk_len);
    CHECK(memcmp(received, bulk, bulk_len) == 0);
    g_free(received);
    g_unlink(resume_path);
    g_free(resume_path);

    /* Case 6: started outgoing transfer suspends on offline and re-offers same file_id on online. */
    char *send_path = g_build_filename(tmpdir, "send.bin", NULL);
    CHECK(g_file_set_contents(send_path, (const char *)bulk, (gssize)bulk_len, NULL));
    char bob_pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    toxprpl_bytes_to_hex(bob_pk, sizeof(bob_pk), bob_pk_hex);

    bob_state.recv_buf = (uint8_t *)g_malloc0(bulk_len);
    bob_state.recv_len = bulk_len;
    bob_state.recv_offset = 0;
    bob_state.recv_pause_at = 16384;
    bob_state.has_recv_file_id = false;
    bob_state.resumed_same_id = false;
    bob_state.recv_done = false;

    PurpleXfer *outgoing = toxprpl_new_xfer_for_ctx(&ctx, bob_pk_hex);
    CHECK(outgoing != NULL);
    purple_xfer_ref(outgoing);
    purple_xfer_request_accepted(outgoing, send_path);
    CHECK(purple_xfer_get_status(outgoing) == PURPLE_XFER_STATUS_STARTED);
    Toxprpl_Xfer_Data *xd_send = (Toxprpl_Xfer_Data *)outgoing->data;
    CHECK(xd_send != NULL && xd_send->has_file_id);

    for (int i = 0; i < 400 && bob_state.recv_offset < 16384; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(bob_state.recv_offset >= 16384 && bob_state.recv_offset < bulk_len);

    /* Friend disconnects and drops the transfer slot on Bob. */
    toxprpl_on_friend_offline(&ctx, 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    CHECK(xd_send->waiting_resume);
    CHECK(tox_file_control(bob, 0, bob_state.recv_fnum, TOX_FILE_CONTROL_CANCEL, NULL));
    for (int i = 0; i < 20; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(2000);
    }

    /* Friend reconnects: Alice re-offers same file_id, Bob seeks and completes. */
    toxprpl_on_friend_online(&ctx, 0);
    CHECK(!xd_send->waiting_resume);
    CHECK(g_hash_table_size(ctx.xfers) == 1);

    for (int i = 0; i < 600 && (g_hash_table_size(ctx.all_xfers) > 0 || !bob_state.recv_done); ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(bob_state.resumed_same_id);
    CHECK(bob_state.recv_done);
    CHECK(purple_xfer_is_completed(outgoing));
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    CHECK(memcmp(bob_state.recv_buf, bulk, bulk_len) == 0);
    purple_xfer_unref(outgoing);

    /* Case 6b: libpurple frees a send it refuses (here, a missing file) without
     * calling the plugin, which must forget it. */
    char *missing_path = g_build_filename(tmpdir, "missing", "gone.bin", NULL);
    PurpleXfer *refused = toxprpl_new_xfer_for_ctx(&ctx, bob_pk_hex);
    CHECK(refused != NULL);
    purple_xfer_request_accepted(refused, missing_path);
    g_free(missing_path);
    toxprpl_on_friend_offline(&ctx, 0);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);

    /* Case 6c: a local file name that isn't UTF-8 is sent with a displayable name. */
    char *odd_path = g_build_filename(tmpdir, "odd-\xff.bin", NULL);
    CHECK(g_file_set_contents(odd_path, (const char *)bulk, (gssize)bulk_len, NULL));
    memset(bob_state.recv_buf, 0, bulk_len);
    bob_state.recv_offset = 0;
    bob_state.recv_pause_at = 0;
    bob_state.has_recv_file_id = false;
    bob_state.recv_done = false;
    PurpleXfer *odd = toxprpl_new_xfer_for_ctx(&ctx, bob_pk_hex);
    CHECK(odd != NULL);
    purple_xfer_ref(odd);
    purple_xfer_request_accepted(odd, odd_path);
    CHECK(purple_xfer_get_status(odd) == PURPLE_XFER_STATUS_STARTED);
    CHECK(purple_xfer_get_filename(odd) != NULL);
    CHECK(g_utf8_validate(purple_xfer_get_filename(odd), -1, NULL));
    for (int i = 0; i < 600 && (g_hash_table_size(ctx.all_xfers) > 0 || !bob_state.recv_done); ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(purple_xfer_is_completed(odd));
    CHECK(memcmp(bob_state.recv_buf, bulk, bulk_len) == 0);
    purple_xfer_unref(odd);
    g_unlink(odd_path);
    g_free(odd_path);

    /* Case 6d: a received file that can't be written out isn't complete. */
    bob_state.payload = (const uint8_t *)payload;
    bob_state.payload_len = strlen(payload);
    CHECK(tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, bob_state.payload_len, NULL,
        (const uint8_t *)"full.txt", 8, &serr) != UINT32_MAX);
    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    keys = g_hash_table_get_keys(ctx.all_xfers);
    incoming = (PurpleXfer *)keys->data;
    g_list_free(keys);
    purple_xfer_ref(incoming);
    purple_xfer_request_accepted(incoming, "/dev/full");
    CHECK(incoming->dest_fp != NULL);
    for (int i = 0; i < 400 && g_hash_table_size(ctx.all_xfers) > 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(!purple_xfer_is_completed(incoming));
    CHECK(purple_xfer_get_status(incoming) == PURPLE_XFER_STATUS_CANCEL_LOCAL);
    purple_xfer_unref(incoming);

    /* Case 6e: a host that writes files itself gives the plugin no file to write
     * to, so the transfer is cancelled instead of hanging. */
    purple_xfers_set_ui_ops(&test_xfer_ui_write_ops);
    CHECK(tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, bob_state.payload_len, NULL,
        (const uint8_t *)"ui.txt", 6, &serr) != UINT32_MAX);
    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    keys = g_hash_table_get_keys(ctx.all_xfers);
    incoming = (PurpleXfer *)keys->data;
    g_list_free(keys);
    purple_xfer_ref(incoming);
    char *ui_path = g_build_filename(tmpdir, "ui.txt", NULL);
    purple_xfer_request_accepted(incoming, ui_path);
    g_free(ui_path);
    CHECK(purple_xfer_get_status(incoming) == PURPLE_XFER_STATUS_CANCEL_LOCAL);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    purple_xfer_unref(incoming);
    purple_xfers_set_ui_ops(NULL);

    /* Case 6f: a sender can end a file early with a short chunk. The file isn't
     * complete then. */
    bob_state.payload = bulk;
    bob_state.payload_len = bulk_len;
    bob_state.stop_after = 16384;
    const Tox_File_Number fnum6f = tox_file_send(
        bob, 0, TOX_FILE_KIND_DATA, bulk_len, NULL, (const uint8_t *)"short.bin", 9, &serr);
    CHECK(serr == TOX_ERR_FILE_SEND_OK);
    for (int i = 0; i < 400 && g_hash_table_size(ctx.xfers) == 0; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_hash_table_size(ctx.all_xfers) == 1);
    keys = g_hash_table_get_keys(ctx.all_xfers);
    incoming = (PurpleXfer *)keys->data;
    g_list_free(keys);
    purple_xfer_ref(incoming);
    char *short_path = g_build_filename(tmpdir, "short.bin", NULL);
    purple_xfer_request_accepted(incoming, short_path);
    Toxprpl_Xfer_Data *xd_short = (Toxprpl_Xfer_Data *)incoming->data;
    CHECK(xd_short != NULL);
    for (int i = 0; i < 400 && xd_short->received_offset < 16384; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(xd_short->received_offset >= 16384 && xd_short->received_offset < bulk_len);
    toxprpl_on_file_recv_chunk(
        alice, xd_short->friend_number, xd_short->file_number,
        xd_short->received_offset, NULL, 0, &ctx);
    CHECK(!purple_xfer_is_completed(incoming));
    CHECK(purple_xfer_get_status(incoming) == PURPLE_XFER_STATUS_CANCEL_REMOTE);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    purple_xfer_unref(incoming);
    CHECK(tox_file_control(bob, 0, fnum6f, TOX_FILE_CONTROL_CANCEL, NULL));
    bob_state.stop_after = 0;
    g_unlink(short_path);
    g_free(short_path);

    /* Case 7: if a deleted friend slot is reused by another key, resume must refuse. */
    PurpleXfer *stale = toxprpl_new_xfer_for_ctx(&ctx, bob_pk_hex);
    CHECK(stale != NULL);
    purple_xfer_ref(stale);
    purple_xfer_request_accepted(stale, send_path);
    Toxprpl_Xfer_Data *xd_stale = (Toxprpl_Xfer_Data *)stale->data;
    CHECK(xd_stale != NULL && xd_stale->has_friend_pk);
    toxprpl_on_friend_offline(&ctx, 0);
    CHECK(xd_stale->waiting_resume);

    CHECK(tox_friend_delete(alice, 0, NULL));
    uint8_t carol_pk[TOX_PUBLIC_KEY_SIZE];
    memset(carol_pk, 0x42, sizeof(carol_pk));
    CHECK(tox_friend_add_norequest(alice, carol_pk, NULL) == 0);

    toxprpl_on_friend_online(&ctx, 0);
    CHECK(stale->data == NULL);
    CHECK(purple_xfer_get_status(stale) == PURPLE_XFER_STATUS_CANCEL_REMOTE);
    CHECK(g_hash_table_size(ctx.all_xfers) == 0);
    CHECK(g_hash_table_size(ctx.xfers) == 0);
    purple_xfer_unref(stale);

    /* Case 8: debounced saves coalesce on a timer and flush on immediate save. */
    char *debounced_path = g_build_filename(tmpdir, "debounced.tox", NULL);
    ctx.savedata_path = debounced_path;
    toxprpl_schedule_save(&ctx);
    CHECK(ctx.save_dirty);
    CHECK(ctx.save_timer != 0);
    const guint first_timer = ctx.save_timer;
    toxprpl_schedule_save(&ctx);
    CHECK(ctx.save_timer == first_timer);
    CHECK(!g_file_test(debounced_path, G_FILE_TEST_EXISTS));
    toxprpl_save(&ctx);
    CHECK(!ctx.save_dirty);
    CHECK(ctx.save_timer == 0);
    CHECK(g_file_test(debounced_path, G_FILE_TEST_EXISTS));
    g_unlink(debounced_path);
    g_free(debounced_path);
    ctx.savedata_path = NULL;

    /* Case 9: kicking another peer produces one chat notice, not two. */
    PurpleConnection fake_gc = {0};
    fake_gc.prpl = tox_plugin;
    fake_gc.account = account;
    fake_gc.proto_data = &ctx;
    account->gc = &fake_gc;
    ctx.gc = &fake_gc;
    ctx.group_peers = g_hash_table_new_full(
        g_direct_hash, g_direct_equal, NULL, (GDestroyNotify)g_hash_table_destroy);
    ctx.new_joins = g_hash_table_new(g_direct_hash, g_direct_equal);

    Tox_Err_Group_New gerr = TOX_ERR_GROUP_NEW_OK;
    const Tox_Group_Number gnum = tox_group_new(
        alice, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        (const uint8_t *)"kick-room", 9, (const uint8_t *)"Alice", 5, &gerr);
    CHECK(gerr == TOX_ERR_GROUP_NEW_OK);
    const Tox_Group_Peer_Number mod_id = 100;
    const Tox_Group_Peer_Number victim_id = 101;
    toxprpl_on_group_peer_join(alice, gnum, mod_id, &ctx);
    toxprpl_on_group_peer_name(alice, gnum, mod_id, (const uint8_t *)"Mod", 3, &ctx);
    toxprpl_on_group_peer_join(alice, gnum, victim_id, &ctx);
    toxprpl_on_group_peer_name(alice, gnum, victim_id, (const uint8_t *)"Victim", 6, &ctx);

    PurpleConversation *kick_conv = purple_find_chat(&fake_gc, (int)gnum + 1);
    CHECK(kick_conv != NULL);
    CHECK(purple_conv_chat_find_user(PURPLE_CONV_CHAT(kick_conv), "Victim"));

    g_conv_write_count = 0;
    g_last_conv_msg[0] = '\0';
    toxprpl_on_group_moderation(alice, gnum, mod_id, victim_id, TOX_GROUP_MOD_EVENT_KICK, &ctx);
    CHECK(g_conv_write_count == 0);

    toxprpl_on_group_peer_exit(
        alice, gnum, victim_id, TOX_GROUP_EXIT_TYPE_KICK,
        (const uint8_t *)"Victim", 6, NULL, 0, &ctx);
    CHECK(g_conv_write_count == 1);
    CHECK(strstr(g_last_conv_msg, "Kicked by Mod") != NULL);
    CHECK(!purple_conv_chat_find_user(PURPLE_CONV_CHAT(kick_conv), "Victim"));

    /* An exit from a peer we don't know doesn't remove a peer with that name. */
    const Tox_Group_Peer_Number named_id = 102;
    toxprpl_on_group_peer_join(alice, gnum, named_id, &ctx);
    toxprpl_on_group_peer_name(alice, gnum, named_id, (const uint8_t *)"Named", 5, &ctx);
    CHECK(purple_conv_chat_find_user(PURPLE_CONV_CHAT(kick_conv), "Named"));
    toxprpl_on_group_peer_exit(
        alice, gnum, 103, TOX_GROUP_EXIT_TYPE_QUIT, (const uint8_t *)"Named", 5, NULL, 0, &ctx);
    CHECK(purple_conv_chat_find_user(PURPLE_CONV_CHAT(kick_conv), "Named"));

    /* Peer ID 0 means an offline topic setter: keep author NULL and add no peer. */
    toxprpl_on_group_topic(alice, gnum, mod_id, (const uint8_t *)"by mod", 6, &ctx);
    CHECK(g_strcmp0(purple_conv_chat_get_topic(PURPLE_CONV_CHAT(kick_conv)), "by mod") == 0);
    CHECK(g_strcmp0(PURPLE_CONV_CHAT(kick_conv)->who, "Mod") == 0);
    GHashTable *kick_peers = (GHashTable *)g_hash_table_lookup(
        ctx.group_peers, GUINT_TO_POINTER(gnum));
    CHECK(kick_peers != NULL && !g_hash_table_contains(kick_peers, GUINT_TO_POINTER(0)));
    toxprpl_on_group_topic(alice, gnum, 0, (const uint8_t *)"offline topic", 13, &ctx);
    CHECK(g_strcmp0(purple_conv_chat_get_topic(PURPLE_CONV_CHAT(kick_conv)), "offline topic") == 0);
    CHECK(PURPLE_CONV_CHAT(kick_conv)->who == NULL);
    CHECK(!g_hash_table_contains(kick_peers, GUINT_TO_POINTER(0)));

    serv_got_chat_left(&fake_gc, (int)gnum + 1);
    purple_conversation_destroy(kick_conv);

    /* Case 10: a chat name that looks like our own name or a friend's key doesn't
     * make a peer us or that friend. */
    CHECK(tox_self_set_name(alice, (const uint8_t *)"Ed", 2, NULL));
    const char *trusted_pk = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    PurpleGroup *friends = purple_group_new("Friends");
    purple_blist_add_group(friends, NULL);
    PurpleBuddy *trusted = purple_buddy_new(account, trusted_pk, "Trusted");
    purple_blist_add_buddy(trusted, NULL, friends, NULL);

    GHashTable *name_comp = toxprpl_chat_info_defaults(&fake_gc, "name-room");
    toxprpl_join_chat(&fake_gc, name_comp);
    g_hash_table_destroy(name_comp);
    const uint32_t name_groups = tox_group_get_group_list_size(alice);
    CHECK(name_groups >= 1);
    Tox_Group_Number *name_list = g_new(Tox_Group_Number, name_groups);
    tox_group_get_group_list(alice, name_list);
    const Tox_Group_Number name_gnum = name_list[name_groups - 1];
    g_free(name_list);
    PurpleConversation *name_conv = purple_find_chat(&fake_gc, (int)name_gnum + 1);
    CHECK(name_conv != NULL);

    const Tox_Group_Peer_Number lookalike_id = 200;
    toxprpl_on_group_peer_join(alice, name_gnum, lookalike_id, &ctx);
    toxprpl_on_group_peer_name(alice, name_gnum, lookalike_id, (const uint8_t *)"e d", 3, &ctx);
    toxprpl_on_group_message(
        alice, name_gnum, lookalike_id, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"hi", 2, 0, &ctx);
    CHECK(strcmp(g_last_conv_msg, "hi") == 0);
    CHECK((g_last_conv_flags & PURPLE_MESSAGE_SEND) == 0);

    const Tox_Group_Peer_Number impostor_id = 201;
    toxprpl_on_group_peer_join(alice, name_gnum, impostor_id, &ctx);
    toxprpl_on_group_peer_name(
        alice, name_gnum, impostor_id, (const uint8_t *)trusted_pk, strlen(trusted_pk), &ctx);
    toxprpl_on_group_message(
        alice, name_gnum, impostor_id, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"trust me", 8, 0, &ctx);
    CHECK(strcmp(g_last_conv_msg, "trust me") == 0);
    CHECK(strcmp(g_last_conv_alias, "Trusted") != 0);
    CHECK(!purple_conv_chat_find_user(PURPLE_CONV_CHAT(name_conv), trusted_pk));

    /* Even when self is registered as peer ID 0, an offline topic must not blame us. */
    CHECK(tox_group_self_get_peer_id(alice, name_gnum, NULL) == 0);
    GHashTable *name_peers = (GHashTable *)g_hash_table_lookup(
        ctx.group_peers, GUINT_TO_POINTER(name_gnum));
    CHECK(name_peers != NULL && g_hash_table_contains(name_peers, GUINT_TO_POINTER(0)));
    toxprpl_on_group_topic(alice, name_gnum, 0, (const uint8_t *)"from gone peer", 14, &ctx);
    CHECK(g_strcmp0(purple_conv_chat_get_topic(PURPLE_CONV_CHAT(name_conv)), "from gone peer") == 0);
    CHECK(PURPLE_CONV_CHAT(name_conv)->who == NULL);

    serv_got_chat_left(&fake_gc, (int)name_gnum + 1);
    purple_conversation_destroy(name_conv);
    purple_blist_remove_buddy(trusted);

    /* Case 11: if a saved group refuses to reconnect, we keep it. If a group we
     * joined in this session refuses us, we leave it. */
    uint8_t saved_id[TOX_GROUP_CHAT_ID_SIZE];
    const Tox_Group_Number bob_saved = tox_group_new(
        bob, TOX_GROUP_PRIVACY_STATE_PUBLIC, (const uint8_t *)"saved", 5, (const uint8_t *)"Bob", 3, NULL);
    CHECK(tox_group_get_chat_id(bob, bob_saved, saved_id, NULL));
    Tox_Err_Group_Join jerr = TOX_ERR_GROUP_JOIN_OK;
    const Tox_Group_Number saved_gnum = tox_group_join(
        alice, saved_id, (const uint8_t *)"Ed", 2, NULL, 0, &jerr);
    CHECK(jerr == TOX_ERR_GROUP_JOIN_OK);
    toxprpl_on_group_join_fail(alice, saved_gnum, TOX_GROUP_JOIN_FAIL_PEER_LIMIT, &ctx);
    uint8_t got_id[TOX_GROUP_CHAT_ID_SIZE];
    CHECK(tox_group_get_chat_id(alice, saved_gnum, got_id, NULL));
    CHECK(memcmp(got_id, saved_id, sizeof(saved_id)) == 0);

    uint8_t new_id[TOX_GROUP_CHAT_ID_SIZE];
    const Tox_Group_Number bob_new = tox_group_new(
        bob, TOX_GROUP_PRIVACY_STATE_PUBLIC, (const uint8_t *)"new", 3, (const uint8_t *)"Bob", 3, NULL);
    CHECK(tox_group_get_chat_id(bob, bob_new, new_id, NULL));
    char new_id_hex[TOXPRPL_CHAT_ID_HEX_LEN + 1];
    toxprpl_bytes_to_hex(new_id, sizeof(new_id), new_id_hex);
    GHashTable *join_comp = toxprpl_chat_info_defaults(&fake_gc, new_id_hex);
    toxprpl_join_chat(&fake_gc, join_comp);
    g_hash_table_destroy(join_comp);
    const Tox_Group_Number new_gnum = tox_group_by_id(alice, new_id, NULL);
    CHECK(new_gnum != UINT32_MAX);
    toxprpl_on_group_join_fail(alice, new_gnum, TOX_GROUP_JOIN_FAIL_PEER_LIMIT, &ctx);
    CHECK(!tox_group_get_chat_id(alice, new_gnum, got_id, NULL));

    /* Case 11b: accepting another invite to a group we're in gives back that
     * group. That group isn't new, so we keep it when reconnecting fails. */
    tox_callback_file_recv(bob, NULL);
    tox_callback_file_recv_chunk(bob, NULL);
    const Tox_Friend_Number bob_again = tox_friend_add_norequest(alice, bob_pk, NULL);
    CHECK(bob_again != UINT32_MAX);
    for (int i = 0; i < 2000
         && (tox_friend_get_connection_status(bob, 0, NULL) == TOX_CONNECTION_NONE
             || tox_friend_get_connection_status(alice, bob_again, NULL) == TOX_CONNECTION_NONE); ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(tox_friend_get_connection_status(bob, 0, NULL) != TOX_CONNECTION_NONE);
    CHECK(tox_friend_get_connection_status(alice, bob_again, NULL) != TOX_CONNECTION_NONE);
    tox_callback_group_invite(alice, test_on_group_invite);
    const Tox_Group_Number bob_invited = tox_group_new(
        bob, TOX_GROUP_PRIVACY_STATE_PRIVATE, (const uint8_t *)"invited", 7, (const uint8_t *)"Bob", 3, NULL);
    uint8_t invited_id[TOX_GROUP_CHAT_ID_SIZE];
    CHECK(tox_group_get_chat_id(bob, bob_invited, invited_id, NULL));
    /* Both invites come before we accept either, as in two open invite prompts.
     * Toxcore drops invites to groups we're in. */
    for (size_t i = 0; i < TEST_INVITES; ++i) {
        CHECK(tox_group_invite_friend(bob, bob_invited, 0, NULL));
    }
    for (int i = 0; i < 400 && g_invite_count < TEST_INVITES; ++i) {
        tox_iterate(alice, &ctx);
        tox_iterate(bob, &bob_state);
        g_usleep(5000);
    }
    CHECK(g_invite_count == TEST_INVITES);
    GHashTable *invite_comp = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_hash_table_insert(invite_comp, g_strdup("invite_friend"), g_strdup(bob_pk_hex));
    Tox_Group_Number invited_gnum = UINT32_MAX;
    for (size_t round = 0; round < TEST_INVITES; ++round) {
        char *invite_hex = (char *)g_malloc(g_invite_lengths[round] * 2 + 1);
        toxprpl_bytes_to_hex(g_invites[round], g_invite_lengths[round], invite_hex);
        g_hash_table_insert(invite_comp, g_strdup("invite_data"), invite_hex);
        toxprpl_join_chat(&fake_gc, invite_comp);
        if (round == 0) {
            invited_gnum = tox_group_by_id(alice, invited_id, NULL);
            CHECK(invited_gnum != UINT32_MAX);
            CHECK(g_hash_table_contains(ctx.new_joins, GUINT_TO_POINTER(invited_gnum)));
            /* Wait until we join. Before that, toxcore leaves the group out of the list. */
            for (int i = 0; i < 2000 && !test_group_listed(alice, invited_gnum); ++i) {
                tox_iterate(alice, &ctx);
                tox_iterate(bob, &bob_state);
                g_usleep(5000);
            }
            CHECK(test_group_listed(alice, invited_gnum));
            /* As when we join: the group isn't new any more. */
            g_hash_table_remove(ctx.new_joins, GUINT_TO_POINTER(invited_gnum));
        } else {
            CHECK(tox_group_by_id(alice, invited_id, NULL) == invited_gnum);
            CHECK(!g_hash_table_contains(ctx.new_joins, GUINT_TO_POINTER(invited_gnum)));
        }
        g_free(g_invites[round]);
        g_invites[round] = NULL;
    }
    g_hash_table_destroy(invite_comp);
    toxprpl_on_group_join_fail(alice, invited_gnum, TOX_GROUP_JOIN_FAIL_PEER_LIMIT, &ctx);
    CHECK(tox_group_get_chat_id(alice, invited_gnum, got_id, NULL));
    tox_callback_group_invite(alice, NULL);

    /* Case 12: a proxy from the environment is a proxy. Tox doesn't use UDP then. */
    g_setenv("HTTP_PROXY", "http://127.0.0.1:3128", TRUE);
    PurpleAccount *env_account = purple_account_new("envproxy", TOXPRPL_PLUGIN_ID);
    PurpleProxyInfo *env_proxy = purple_proxy_info_new();
    purple_proxy_info_set_type(env_proxy, PURPLE_PROXY_USE_ENVVAR);
    purple_account_set_proxy_info(env_account, env_proxy);
    purple_accounts_add(env_account);
    purple_account_set_status(env_account, "online", TRUE, NULL);
    purple_account_set_enabled(env_account, "toxprpl-ft-test", TRUE);
    if (purple_account_get_connection(env_account) == NULL) {
        purple_account_connect(env_account);
    }
    PurpleConnection *env_gc = purple_account_get_connection(env_account);
    CHECK(env_gc != NULL);
    Toxprpl_Context *env_ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(env_gc);
    CHECK(env_ctx != NULL && env_ctx->tox != NULL);
    Tox_Err_Get_Port port_err = TOX_ERR_GET_PORT_OK;
    tox_self_get_udp_port(env_ctx->tox, &port_err);
    CHECK(port_err == TOX_ERR_GET_PORT_NOT_BOUND);
    purple_account_disconnect(env_account);
    purple_accounts_delete(env_account);
    g_unsetenv("HTTP_PROXY");

    /* Case 13: each key gets one authorization prompt, and there's a limit to how
     * many are open, so new keys can't flood the user with prompts. */
    purple_accounts_set_ui_ops(&test_account_ops);
    ctx.auth_reqs = g_hash_table_new_full(g_direct_hash, g_direct_equal, g_free, NULL);
    uint8_t requester[TOX_PUBLIC_KEY_SIZE] = {0};
    toxprpl_on_friend_request(alice, requester, (const uint8_t *)"hi", 2, &ctx);
    toxprpl_on_friend_request(alice, requester, (const uint8_t *)"hi", 2, &ctx);
    CHECK(g_auth_prompts == 1);
    CHECK(g_hash_table_size(ctx.auth_reqs) == 1);
    for (uint32_t i = 1; i < 1000; ++i) {
        memcpy(requester, &i, sizeof(i));
        toxprpl_on_friend_request(alice, requester, (const uint8_t *)"hi", 2, &ctx);
    }
    CHECK(g_auth_prompts < 1000);
    CHECK(g_hash_table_size(ctx.auth_reqs) == (guint)g_auth_prompts);
    purple_account_request_close_with_account(account);
    g_hash_table_destroy(ctx.auth_reqs);
    ctx.auth_reqs = NULL;
    purple_accounts_set_ui_ops(NULL);

    g_hash_table_destroy(ctx.group_peers);
    ctx.group_peers = NULL;
    g_hash_table_destroy(ctx.new_joins);
    ctx.new_joins = NULL;
    ctx.gc = NULL;
    account->gc = NULL;

    g_free(bob_state.recv_buf);
    g_unlink(send_path);
    g_free(send_path);
    g_free(bulk);

    g_hash_table_destroy(ctx.all_xfers);
    g_hash_table_destroy(ctx.xfers);
    purple_account_destroy(account);
    CHECK(purple_plugin_unload(tox_plugin));
    tox_kill(bob);
    tox_kill(alice);
    purple_core_quit();

    GDir *dir = g_dir_open(tmpdir, 0, NULL);
    if (dir != NULL) {
        const char *entry = NULL;
        while ((entry = g_dir_read_name(dir)) != NULL) {
            char *child = g_build_filename(tmpdir, entry, NULL);
            g_unlink(child);
            g_free(child);
        }
        g_dir_close(dir);
    }
    g_rmdir(tmpdir);
    g_free(tmpdir);
}

int main(void)
{
    test_hex_and_address();
    test_utf8_chunking();
    test_utf8_and_filename_sanitization();
    test_savedata_roundtrip();
    test_builtin_bootstrap_nodes();
    test_group_peer_names_and_privacy();
    test_protocol_info();
    test_xfer_seek_large_offset();
    test_file_transfer_decline_and_remote_cancel();
    printf("toxprpl_test: all tests passed\n");
    return 0;
}
