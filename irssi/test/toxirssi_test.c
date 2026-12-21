/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "irssi_stub.h"
#include "toxirssi.h"
#include "toxirssi_check.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <glib/gstdio.h>

static void rm_rf(const char *path)
{
    GDir *dir = g_dir_open(path, 0, NULL);
    if (dir != NULL) {
        const char *name = NULL;
        while ((name = g_dir_read_name(dir)) != NULL) {
            char *child = g_build_filename(path, name, NULL);
            struct stat st;
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                rm_rf(child);
            } else {
                g_unlink(child);
            }
            g_free(child);
        }
        g_dir_close(dir);
    }
    g_rmdir(path);
}

static void make_valid_address(
    const uint8_t pk[TOX_PUBLIC_KEY_SIZE], uint32_t nospam,
    char out[TOXIRSSI_ADDRESS_HEX_LEN + 1])
{
    uint8_t addr[TOX_ADDRESS_SIZE];
    memcpy(addr, pk, TOX_PUBLIC_KEY_SIZE);
    addr[32] = (uint8_t)(nospam >> 24);
    addr[33] = (uint8_t)(nospam >> 16);
    addr[34] = (uint8_t)(nospam >> 8);
    addr[35] = (uint8_t)nospam;
    addr[36] = 0;
    addr[37] = 0;
    for (size_t i = 0; i < 36; ++i) {
        addr[36 + (i % 2)] ^= addr[i];
    }
    toxirssi_bytes_to_hex(addr, sizeof(addr), out);
}

static void test_hex_and_sanitize(void)
{
    const uint8_t raw[4] = {0x00, 0xAB, 0xCD, 0xEF};
    char hex[9];
    toxirssi_bytes_to_hex(raw, sizeof(raw), hex);
    CHECK(strcmp(hex, "00ABCDEF") == 0);

    uint8_t dec[4] = {0};
    CHECK(toxirssi_hex_to_bytes("00abcdef", dec, sizeof(dec)));
    CHECK(memcmp(raw, dec, sizeof(raw)) == 0);
    CHECK(!toxirssi_hex_to_bytes("00abcde", dec, sizeof(dec)));
    CHECK(!toxirssi_hex_to_bytes("00abcdzz", dec, sizeof(dec)));
    CHECK(!toxirssi_hex_to_bytes("00", dec, SIZE_MAX));

    toxirssi_memzero(dec, sizeof(dec));
    CHECK(dec[0] == 0 && dec[1] == 0 && dec[2] == 0 && dec[3] == 0);

    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    memset(pk, 0x42, sizeof(pk));
    char addr[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    make_valid_address(pk, 0x12345678u, addr);
    CHECK(toxirssi_address_is_valid(addr));
    addr[75] = (addr[75] == '0') ? '1' : '0';
    CHECK(!toxirssi_address_is_valid(addr));

    char norm[16];
    CHECK(toxirssi_normalize_hex_id("  a b\tc\nd ", norm, sizeof(norm)));
    CHECK(strcmp(norm, "ABCD") == 0);
    CHECK(!toxirssi_normalize_hex_id("   ", norm, sizeof(norm)));
    CHECK(!toxirssi_normalize_hex_id("abg", norm, sizeof(norm)));
    CHECK(!toxirssi_normalize_hex_id("0123456789ABCDEF", norm, sizeof(norm)));

    /* Multi-byte UTF-8: "a" (1) + "é" (2) + "€" (3) = 6 bytes. */
    const char *u = "a\xC3\xA9\xE2\x82\xAC";
    CHECK(toxirssi_utf8_chunk_len(u, 6, 2) == 1);
    CHECK(toxirssi_utf8_chunk_len(u, 6, 3) == 3);
    CHECK(toxirssi_utf8_chunk_len(u, 6, 5) == 3);
    char **parts = toxirssi_split_message(u, 3);
    CHECK(g_strcmp0(parts[0], "a\xC3\xA9") == 0);
    CHECK(g_strcmp0(parts[1], "\xE2\x82\xAC") == 0);
    CHECK(parts[2] == NULL);
    g_strfreev(parts);
    parts = toxirssi_split_message("", 10);
    CHECK(parts[0] == NULL);
    g_strfreev(parts);

    const uint8_t dirty[] =
        "hi\x04\x1b[31m\r\n\t\xC2\x9B\xE2\x80\xAE\xD8\x9C\xE2\x80\x8E\xE2\x80\x8Fok\x00\xFF";
    char *s1 = toxirssi_sanitize_text(dirty, sizeof(dirty) - 1, true);
    CHECK(g_utf8_validate(s1, -1, NULL));
    CHECK(strchr(s1, '\x04') == NULL && strchr(s1, '\x1b') == NULL && strchr(s1, '\r') == NULL);
    CHECK(strchr(s1, '\n') != NULL);
    CHECK(strstr(s1, "\xC2\x9B") == NULL && strstr(s1, "\xE2\x80\xAE") == NULL);
    CHECK(strstr(s1, "\xD8\x9C") == NULL && strstr(s1, "\xE2\x80\x8E") == NULL
        && strstr(s1, "\xE2\x80\x8F") == NULL);
    g_free(s1);

    char *s2 = toxirssi_sanitize_text((const uint8_t *)"a\r\nb", 4, false);
    CHECK(strchr(s2, '\n') == NULL && strchr(s2, '\r') == NULL);
    g_free(s2);

    char *n = toxirssi_sanitize_nick("  Alice  Smith! ", "fb");
    CHECK(strcmp(n, "Alice_Smith") == 0);
    g_free(n);
    n = toxirssi_sanitize_nick("#chan", "fb");
    CHECK(strcmp(n, "_#chan") == 0);
    g_free(n);
    n = toxirssi_sanitize_nick("-opt", "fb");
    CHECK(strcmp(n, "_-opt") == 0);
    g_free(n);
    n = toxirssi_sanitize_nick("=dcc", "fb");
    CHECK(strcmp(n, "_=dcc") == 0);
    g_free(n);
    n = toxirssi_sanitize_nick("   \x1b  ", "fb");
    CHECK(strcmp(n, "fb") == 0);
    g_free(n);

    char long_raw[200];
    memset(long_raw, 'x', sizeof(long_raw) - 1);
    long_raw[sizeof(long_raw) - 1] = '\0';
    n = toxirssi_sanitize_nick(long_raw, "fb");
    CHECK(strlen(n) == TOX_MAX_NAME_LENGTH);
    g_free(n);

    char *fn = toxirssi_sanitize_filename((const uint8_t *)"../../etc/passwd", 16);
    CHECK(strcmp(fn, "passwd") == 0);
    g_free(fn);
    fn = toxirssi_sanitize_filename((const uint8_t *)"C:..\\foo\\bar.txt", 16);
    CHECK(strcmp(fn, "bar.txt") == 0);
    g_free(fn);
    fn = toxirssi_sanitize_filename((const uint8_t *)"C:drive.txt", 11);
    CHECK(strcmp(fn, "drive.txt") == 0);
    g_free(fn);
    fn = toxirssi_sanitize_filename((const uint8_t *)"..", 2);
    CHECK(strcmp(fn, "file.bin") == 0);
    g_free(fn);
    fn = toxirssi_sanitize_filename((const uint8_t *)"bad\xFF\x01.bin", 9);
    CHECK(g_utf8_validate(fn, -1, NULL) && strchr(fn, '\x01') == NULL);
    g_free(fn);
}

static void assert_all_unique(const Toxirssi_Name_Entry *entries, size_t count)
{
    GHashTable *seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    for (size_t i = 0; i < count; ++i) {
        CHECK(entries[i].display_name != NULL);
        CHECK(strchr(entries[i].display_name, ' ') == NULL);
        char *f = g_utf8_casefold(entries[i].display_name, -1);
        CHECK(!g_hash_table_contains(seen, f));
        g_hash_table_add(seen, f);
    }
    g_hash_table_destroy(seen);
}

static void test_names_reconcile(void)
{
    /* Check a chain of 10 colliding peer names. */
    enum { N = 10 };
    char keys[N][65];
    char *raws[N];
    Toxirssi_Name_Entry entries[N];
    memset(entries, 0, sizeof(entries));
    for (int i = 0; i < N; ++i) {
        uint8_t b[32];
        memset(b, (uint8_t)(i + 1), sizeof(b));
        toxirssi_bytes_to_hex(b, sizeof(b), keys[i]);
    }
    raws[0] = g_strdup("A");
    raws[1] = g_strdup("a");
    GString *chain = g_string_new("A");
    g_string_append_printf(chain, "[%.8s]", keys[0]);
    for (int i = 2; i < N; ++i) {
        raws[i] = g_strdup(chain->str);
        g_string_append_printf(chain, "[%.8s]", keys[i]);
    }
    g_string_free(chain, TRUE);
    for (int i = 0; i < N; ++i) {
        entries[i].raw_name = raws[i];
        entries[i].key_hex = keys[i];
        entries[i].id = (uint32_t)i;
    }
    toxirssi_reconcile_names(entries, N, NULL, 0);
    assert_all_unique(entries, N);
    for (int i = 0; i < N; ++i) {
        g_free(entries[i].display_name);
        g_free(raws[i]);
    }

    /* Duplicate keys and duplicate IDs hit the deterministic numeric fallback. */
    Toxirssi_Name_Entry dup[3] = {
        {"Bob", keys[0], 7, false, NULL},
        {"bob", keys[0], 7, false, NULL},
        {"BOB", keys[0], 7, false, NULL},
    };
    toxirssi_reconcile_names(dup, 3, NULL, 0);
    assert_all_unique(dup, 3);
    for (int i = 0; i < 3; ++i) {
        g_free(dup[i].display_name);
    }

    /* Reserved name blocks non-self while allowing allow_reserved. */
    const char *res[1] = {"Alice"};
    Toxirssi_Name_Entry r[2] = {
        {"alice", keys[0], 1, false, NULL},
        {"Carol", keys[1], 2, false, NULL},
    };
    toxirssi_reconcile_names(r, 2, res, 1);
    CHECK(g_ascii_strcasecmp(r[0].display_name, "Alice") != 0);
    CHECK(strcmp(r[1].display_name, "Carol") == 0);
    g_free(r[0].display_name);
    g_free(r[1].display_name);

    Tox_User_Status st = TOX_USER_STATUS_NONE;
    CHECK(toxirssi_parse_status("BUSY", &st) && st == TOX_USER_STATUS_BUSY);
    CHECK(!toxirssi_parse_status("invisible", &st));

    char *sz = toxirssi_format_size(UINT64_MAX);
    CHECK(strstr(sz, "streaming") != NULL);
    g_free(sz);

    uint32_t v = 0;
    CHECK(toxirssi_parse_u32("42", &v) && v == 42);
    CHECK(!toxirssi_parse_u32("-1", &v));
    CHECK(!toxirssi_parse_u32("42x", &v));
    CHECK(!toxirssi_parse_u32("999999999999", &v));

    bool fatal = false;
    (void)toxirssi_new_error_message(TOX_ERR_NEW_LOAD_BAD_FORMAT, &fatal);
    CHECK(fatal);
    (void)toxirssi_new_error_message(TOX_ERR_NEW_PORT_ALLOC, &fatal);
    CHECK(!fatal);
}

static void test_bootstrap_and_proxy(void)
{
    size_t count = 0;
    const Toxirssi_Node *nodes = toxirssi_builtin_nodes(&count);
    CHECK(nodes != NULL && count == 18);

    const Toxirssi_Node *picked[18];
    const size_t n = toxirssi_bootstrap_pick(picked, 18, true);
    CHECK(n > 0 && n < 18);
    for (size_t i = 0; i < n; ++i) {
        CHECK(g_hostname_is_ip_address(picked[i]->host));
    }

    Toxirssi_Proxy_Config cfg;
    char *err = NULL;
    CHECK(toxirssi_proxy_resolve("none", "", 0, NULL, 0, NULL, NULL, NULL, &cfg, &err));
    CHECK(cfg.type == TOX_PROXY_TYPE_NONE && err == NULL);

    CHECK(toxirssi_proxy_resolve(
        "socks5", "127.0.0.1", 9050, NULL, 0, NULL, NULL, NULL, &cfg, &err));
    CHECK(cfg.type == TOX_PROXY_TYPE_SOCKS5 && cfg.port == 9050);
    g_free(cfg.host);

    CHECK(!toxirssi_proxy_resolve(
        "socks4", "127.0.0.1", 1080, NULL, 0, NULL, NULL, NULL, &cfg, &err));
    CHECK(err != NULL);
    g_free(err);

    CHECK(!toxirssi_proxy_resolve("socks5", "", 9050, NULL, 0, NULL, NULL, NULL, &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve("http", "127.0.0.1", 0, NULL, 0, NULL, NULL, NULL, &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve(
        "http", "127.0.0.1", 70000, NULL, 0, NULL, NULL, NULL, &cfg, &err));
    g_free(err);

    /* Irssi use_proxy fallback and fail-closed checks. */
    CHECK(toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "CONNECT %s:%d", "", "", &cfg, &err));
    CHECK(cfg.type == TOX_PROXY_TYPE_HTTP && cfg.port == 8080);
    g_free(cfg.host);

    CHECK(toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "CONNECT %s %d", "", "", &cfg, &err));
    g_free(cfg.host);

    CHECK(toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "  connect %s:%d http/1.1 ", "", "", &cfg, &err));
    g_free(cfg.host);

    CHECK(!toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "CONNECT %s:%d", "Host: x", "", &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080,
        "CONNECT %s:%d HTTP/1.1\r\nProxy-Authorization: Basic eA==", "", "", &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "CONNECT %s:%d\n", "", "", &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "CONNECT %s:%d extra", "", "", &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "CONNECT %s:%d", "", "secret", &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve(
        "none", "", 0, "127.0.0.1", 8080, "SOCKS %s", "", "", &cfg, &err));
    g_free(err);

    CHECK(!toxirssi_proxy_resolve("none", "", 0, "", 8080, "CONNECT %s:%d", "", "", &cfg, &err));
    g_free(err);
}

static void test_savedata(const char *tmpdir)
{
    char *p = toxirssi_savedata_path(tmpdir, "../evil");
    CHECK(strstr(p, "..") == NULL && strstr(p, "%2E") != NULL && strstr(p, "%2F") != NULL);
    g_free(p);

    uint8_t *data = NULL;
    size_t len = 0;
    Tox_Pass_Key *key = NULL;

    char *missing = g_build_filename(tmpdir, "missing.tox", NULL);
    CHECK(toxirssi_savedata_load(missing, NULL, &data, &len, &key) == TOXIRSSI_LOAD_NOT_FOUND);

    /* Dangling symlink must NOT look like NOT_FOUND and must NOT be overwritten. */
    char *dangling = g_build_filename(tmpdir, "dangling.tox", NULL);
    CHECK(symlink(missing, dangling) == 0);
    CHECK(toxirssi_savedata_load(dangling, NULL, &data, &len, &key) == TOXIRSSI_LOAD_IO_ERROR);

    /* 0-byte file must return EMPTY. */
    char *empty = g_build_filename(tmpdir, "empty.tox", NULL);
    CHECK(g_file_set_contents(empty, "", 0, NULL));
    CHECK(toxirssi_savedata_load(empty, NULL, &data, &len, &key) == TOXIRSSI_LOAD_EMPTY);

    /* Opening a FIFO should fail with IO_ERROR and not block. */
    char *fifo = g_build_filename(tmpdir, "pipe.tox", NULL);
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(toxirssi_savedata_load(fifo, NULL, &data, &len, &key) == TOXIRSSI_LOAD_IO_ERROR);
    g_free(fifo);

    struct Tox_Options *opts = tox_options_new(NULL);
    tox_options_set_udp_enabled(opts, false);
    tox_options_set_ipv6_enabled(opts, false);
    Tox *tox = tox_new(opts, NULL);
    tox_options_free(opts);
    CHECK(tox != NULL);

    CHECK(!toxirssi_savedata_save(tox, dangling, NULL));
    struct stat st;
    CHECK(lstat(dangling, &st) == 0 && S_ISLNK(st.st_mode));

    /* Plaintext save/load and mode 0600. */
    char *plain = g_build_filename(tmpdir, "plain.tox", NULL);
    CHECK(toxirssi_savedata_save(tox, plain, NULL));
    CHECK(stat(plain, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(toxirssi_savedata_load(plain, NULL, &data, &len, &key) == TOXIRSSI_LOAD_OK);
    CHECK(len > 0 && key == NULL);
    toxirssi_memzero(data, len);
    g_free(data);

    /* Valid symlink stays a symlink on save. */
    char *linkp = g_build_filename(tmpdir, "link.tox", NULL);
    CHECK(symlink(plain, linkp) == 0);
    CHECK(toxirssi_savedata_same_file(plain, linkp));
    CHECK(toxirssi_savedata_save(tox, linkp, NULL));
    CHECK(lstat(linkp, &st) == 0 && S_ISLNK(st.st_mode));

    /* Encrypted save/load. */
    char *enc = g_build_filename(tmpdir, "enc.tox", NULL);
    Tox_Pass_Key *wkey = toxirssi_savedata_derive_key("pw123");
    CHECK(wkey != NULL);
    CHECK(toxirssi_savedata_save(tox, enc, wkey));
    tox_pass_key_free(wkey);

    CHECK(toxirssi_savedata_load(enc, NULL, &data, &len, &key) == TOXIRSSI_LOAD_NEEDS_PASSWORD);
    CHECK(toxirssi_savedata_load(enc, "wrong", &data, &len, &key) == TOXIRSSI_LOAD_BAD_PASSWORD);
    CHECK(toxirssi_savedata_load(enc, "pw123", &data, &len, &key) == TOXIRSSI_LOAD_OK);
    CHECK(len > 0 && key != NULL);
    tox_pass_key_free(key);
    toxirssi_memzero(data, len);
    g_free(data);

    tox_kill(tox);
    g_free(enc);
    g_free(linkp);
    g_free(plain);
    g_free(empty);
    g_free(dangling);
    g_free(missing);
}

static void sig_disconnect_on_connect(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    server_disconnect((SERVER_REC *)a0);
}

static void test_server_lifecycle_and_guards(const char *tmpdir)
{
    int abi = 0;
    tox_abicheck(&abi);
    CHECK(abi == IRSSI_ABI_VERSION);
    CHECK(stub_has_cmd_option("server modify", "toxnet"));
    CHECK(stub_has_cmd_option("tox connect", "encrypt"));

    stub_set_bool("tox_bootstrap_builtin", false);
    stub_set_bool("tox_local_discovery", false);
    stub_set_bool("tox_ipv6", false);
    stub_set_bool("tox_udp", true);

    /* Bad proxy fails closed via deferred idle callback with no_reconnect = TRUE. */
    stub_set_str("tox_proxy_type", "socks4");
    TOX_SERVER_REC *bad = toxirssi_connect_profile("badproxy", NULL, NULL, "A", false, false);
    CHECK(bad != NULL && bad->rawlog != NULL && bad->tox == NULL && bad->connect_time > 0);
    stub_pump_main();
    CHECK(stub_last_connect_failed_no_reconnect);
    CHECK(strstr(stub_last_connect_failed_msg, "socks4") != NULL);
    char *bad_path = toxirssi_savedata_path(tmpdir, "badproxy");
    CHECK(!g_file_test(bad_path, G_FILE_TEST_EXISTS));
    g_free(bad_path);

    /* Cancelling a deferred failure before idle fires does not leak or crash. */
    bad = toxirssi_connect_profile("badproxy2", NULL, NULL, "A", false, false);
    server_disconnect(SERVER(bad));
    stub_pump_main();
    stub_set_str("tox_proxy_type", "none");

    /* 0-byte and corrupt profiles fail fatally and are not overwritten. */
    char *empty_path = toxirssi_savedata_path(tmpdir, "zero");
    char *tox_dir = g_path_get_dirname(empty_path);
    CHECK(g_mkdir_with_parents(tox_dir, 0700) == 0);
    g_free(tox_dir);
    CHECK(g_file_set_contents(empty_path, "", 0, NULL));
    (void)toxirssi_connect_profile("zero", NULL, NULL, "A", false, false);
    stub_pump_main();
    CHECK(stub_last_connect_failed_no_reconnect);
    struct stat st;
    CHECK(stat(empty_path, &st) == 0 && st.st_size == 0);
    g_free(empty_path);

    char *corrupt_path = toxirssi_savedata_path(tmpdir, "corrupt");
    CHECK(g_file_set_contents(corrupt_path, "not a tox save", 14, NULL));
    (void)toxirssi_connect_profile("corrupt", NULL, NULL, "A", false, false);
    stub_pump_main();
    CHECK(stub_last_connect_failed_no_reconnect);
    g_free(corrupt_path);

    /* Proxy-active server disables UDP and blocks all hostname DNS lookups. */
    stub_dns_calls = 0;
    stub_set_str("tox_proxy_type", "socks5");
    stub_set_str("tox_proxy_host", "127.0.0.1");
    stub_set_int("tox_proxy_port", 9050);
    stub_set_str("tox_bootstrap_host", "node.example.invalid");
    stub_set_str("tox_bootstrap_key",
        "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C");
    stub_set_bool("tox_bootstrap_builtin", true);
    TOX_SERVER_REC *px = toxirssi_connect_profile("proxied", NULL, NULL, "Px", false, false);
    CHECK(toxirssi_server_alive(px) && px->proxy_active);
    CHECK(stub_dns_calls == 0);
    Tox_Err_Get_Port perr = TOX_ERR_GET_PORT_OK;
    (void)tox_self_get_udp_port(px->tox, &perr);
    CHECK(perr != TOX_ERR_GET_PORT_OK);
    uint8_t dummy_key[TOX_PUBLIC_KEY_SIZE];
    memset(dummy_key, 0x11, sizeof(dummy_key));
    CHECK(!toxirssi_bootstrap_host(px, "other.example.invalid", 33445, 33445, dummy_key, true));
    CHECK(stub_dns_calls == 0);
    server_disconnect(SERVER(px));

    stub_set_str("tox_proxy_type", "none");
    stub_set_str("tox_bootstrap_host", "");
    stub_set_str("tox_bootstrap_key", "");
    stub_set_bool("tox_bootstrap_builtin", false);

    /* Non-proxy DNS: dual-stack reply queries both IPv4 and IPv6, and disconnect cancels. */
    stub_set_bool("tox_ipv6", true);
    TOX_SERVER_REC *s = toxirssi_connect_profile("life", NULL, NULL, "SavedAlice", false, false);
    CHECK(toxirssi_server_alive(s));
    CHECK(strcmp(s->get_nick_flags(SERVER(s)), "@%+") == 0);
    stub_dns_auto_reply = true;
    stub_dns_ip2host_calls = 0;
    CHECK(toxirssi_bootstrap_host(s, "dual.example.invalid", 33445, 0, dummy_key, true));
    stub_pump_main();
    CHECK(stub_dns_ip2host_calls == 2);
    stub_dns_auto_reply = false;
    stub_clear_events();
    CHECK(toxirssi_bootstrap_host(s, "eof.example.invalid", 33445, 0, dummy_key, true));
    stub_dns_drop_all();
    stub_pump_main();
    CHECK(g_hash_table_size(s->dns_queries) == 0);
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "DNS lookup failed"));
    stub_dns_cancelled = 0;
    CHECK(toxirssi_bootstrap_host(s, "slow.example.invalid", 33445, 0, dummy_key, false));

    /* Duplicate open profile is rejected. */
    (void)toxirssi_connect_profile("life", NULL, NULL, "Dup", false, false);
    stub_pump_main();
    CHECK(stub_last_connect_failed_no_reconnect);
    CHECK(strstr(stub_last_connect_failed_msg, "already open") != NULL);

    /* A script can disconnect while we connect. Then the server is gone, and
     * connecting must not use it. */
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "server connected", sig_disconnect_on_connect, NULL);
    CHECK(toxirssi_connect_profile("scripted", NULL, NULL, "Brief", false, false) == NULL);
    signal_remove_full("server connected", sig_disconnect_on_connect, NULL);

    /* save_dirty stays true when save fails. */
    char *orig_path = s->savedata_path;
    s->savedata_path = g_build_filename(orig_path, "impossible.tox", NULL);
    s->save_dirty = true;
    CHECK(!toxirssi_save(s));
    CHECK(s->save_dirty);
    g_free(s->savedata_path);
    s->savedata_path = orig_path;
    CHECK(toxirssi_save(s));
    CHECK(!s->save_dirty);

    /* server connect copy & server add fill (with rec->type == 0). */
    s->connrec->profile_file = g_strdup("/tmp/custom.tox");
    s->connrec->no_proxy = true;
    s->connrec->encrypt_existing = true;
    SERVER_CONNECT_REC *copied = NULL;
    signal_emit("server connect copy", 2, &copied, s->connrec);
    CHECK(copied != NULL && copied->chat_type == TOX_PROTOCOL);
    TOX_SERVER_CONNECT_REC *tcopied = (TOX_SERVER_CONNECT_REC *)copied;
    CHECK(g_strcmp0(tcopied->profile_file, "/tmp/custom.tox") == 0
        && tcopied->no_proxy && tcopied->encrypt_existing);
    copied->type = module_get_uniq_id("SERVER CONNECT", 0);
    tcopied->no_proxy = false;
    SERVER_SETUP_REC reconn_setup;
    memset(&reconn_setup, 0, sizeof(reconn_setup));
    reconn_setup.no_proxy = 1;
    signal_emit("server setup fill reconn", 2, copied, &reconn_setup);
    CHECK(tcopied->no_proxy);
    tcopied->password = g_strdup("secret");
    tcopied->proxy_password = g_strdup("psecret");
    CHAT_PROTOCOL_REC *proto = chat_protocol_find(TOX_PROTOCOL_NAME);
    proto->destroy_server_connect(copied);
    CHECK(memcmp(tcopied->password, "\0\0\0\0\0\0", 6) == 0);
    CHECK(memcmp(tcopied->proxy_password, "\0\0\0\0\0\0\0", 7) == 0);
    server_connect_ref(copied);
    server_connect_unref(copied);

    SERVER_SETUP_REC setup;
    memset(&setup, 0, sizeof(setup));
    setup.chat_type = TOX_PROTOCOL; /* type intentionally 0, like fe-server.c */
    GHashTable *add_opts = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(add_opts, (gpointer)"toxnet", (gpointer)"mytox");
    signal_emit("server add fill", 3, &setup, add_opts, GINT_TO_POINTER(1));
    CHECK(stub_last_signal_stopped);
    CHECK(g_strcmp0(setup.chatnet, "mytox") == 0);
    g_free(setup.chatnet);
    g_hash_table_destroy(add_opts);

    /* Status & statusmsg set/clear, /away, and /tox nospam. */
    signal_emit("command tox nospam", 3, "CAFEBABE", s, NULL);
    CHECK(tox_self_get_nospam(s->tox) == 0xCAFEBABEu);
    signal_emit("command tox status", 3, "busy working", s, NULL);
    CHECK(tox_self_get_status(s->tox) == TOX_USER_STATUS_BUSY);
    CHECK(tox_self_get_status_message_size(s->tox) == 7);
    signal_emit("command tox statusmsg", 3, "", s, NULL);
    CHECK(tox_self_get_status_message_size(s->tox) == 0);
    signal_emit("command away", 3, "lunch", s, NULL);
    CHECK(s->usermode_away && tox_self_get_status(s->tox) == TOX_USER_STATUS_AWAY);
    signal_emit("command away", 3, "", s, NULL);
    CHECK(!s->usermode_away && tox_self_get_status(s->tox) == TOX_USER_STATUS_NONE);
    CHECK(tox_self_get_status_message_size(s->tox) == 0);

    /* /away preserves and restores a non-empty status message unless overridden. */
    signal_emit("command tox statusmsg", 3, "hacking", s, NULL);
    signal_emit("command away", 3, "lunch", s, NULL);
    signal_emit("command away", 3, "dinner", s, NULL);
    signal_emit("command away", 3, "", s, NULL);
    char *smsg = toxirssi_self_status_msg_dup(s);
    CHECK(strcmp(smsg, "hacking") == 0);
    g_free(smsg);
    signal_emit("command away", 3, "lunch", s, NULL);
    signal_emit("command tox statusmsg", 3, "custom", s, NULL);
    signal_emit("command away", 3, "", s, NULL);
    smsg = toxirssi_self_status_msg_dup(s);
    CHECK(strcmp(smsg, "custom") == 0);
    g_free(smsg);
    signal_emit("command tox status", 3, "away", s, NULL);
    signal_emit("command away", 3, "", s, NULL);
    smsg = toxirssi_self_status_msg_dup(s);
    CHECK(strcmp(smsg, "custom") == 0);
    g_free(smsg);

    /* Friend add: SET_NEW_NOSPAM, ALREADY_SENT, own key, bad checksum, request dedup/accept. */
    uint8_t own_addr[TOX_ADDRESS_SIZE];
    char own_hex[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    tox_self_get_address(s->tox, own_addr);
    toxirssi_bytes_to_hex(own_addr, sizeof(own_addr), own_hex);
    CHECK(!toxirssi_friend_add(s, own_hex, "hi"));

    uint8_t fpk[TOX_PUBLIC_KEY_SIZE];
    memset(fpk, 0x55, sizeof(fpk));
    char fa1[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    char fa2[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    make_valid_address(fpk, 1, fa1);
    make_valid_address(fpk, 2, fa2);
    CHECK(toxirssi_friend_add(s, fa1, "hello"));
    toxirssi_on_friend_request(s->tox, fpk, (const uint8_t *)"dup1", 4, s);
    CHECK(g_hash_table_size(s->friend_reqs) == 1);
    CHECK(toxirssi_friend_add(s, fa1, "hello")); /* ALREADY_SENT */
    CHECK(g_hash_table_size(s->friend_reqs) == 0);
    toxirssi_on_friend_request(s->tox, fpk, (const uint8_t *)"dup2", 4, s);
    CHECK(g_hash_table_size(s->friend_reqs) == 1);
    CHECK(toxirssi_friend_add(s, fa2, "hello")); /* SET_NEW_NOSPAM */
    CHECK(g_hash_table_size(s->friend_reqs) == 0);
    CHECK(g_hash_table_size(s->friends) == 1);
    CHECK(toxirssi_friend_resolve(s, "bad\xFFnick", NULL) == NULL);

    uint8_t rpk[TOX_PUBLIC_KEY_SIZE];
    memset(rpk, 0x66, sizeof(rpk));
    toxirssi_on_friend_request(s->tox, rpk, (const uint8_t *)"one", 3, s);
    toxirssi_on_friend_request(s->tox, rpk, (const uint8_t *)"two", 3, s);
    CHECK(g_hash_table_size(s->friend_reqs) == 1);
    CHECK(toxirssi_friend_accept(s, "3"));
    CHECK(g_hash_table_size(s->friend_reqs) == 0 && g_hash_table_size(s->friends) == 2);

    /* Only a failed send through "server sendmsg" suppresses message own_private. */
    s->send_message(SERVER(s), "nobody", "hi", SEND_TARGET_NICK);
    CHECK(!s->last_send_failed);
    signal_emit("message own_private", 4, s, "hi", "nobody", "nobody");
    CHECK(!stub_last_signal_stopped);

    signal_emit("server sendmsg", 4, s, "nobody", "hi", GINT_TO_POINTER(SEND_TARGET_NICK));
    CHECK(s->last_send_failed && !s->in_sendmsg);
    signal_emit("message own_private", 4, s, "hi", "nobody", "nobody");
    CHECK(stub_last_signal_stopped && !s->last_send_failed);

    /* session save disconnects cleanly and cancels pending DNS. */
    signal_emit("session save", 1, NULL);
    CHECK(servers == NULL);
    CHECK(stub_dns_cancelled == 1);

    /* Reloading with a different connrec nick syncs connrec->nick to saved nick. */
    stub_set_bool("tox_ipv6", false);
    s = toxirssi_connect_profile("life", NULL, NULL, "OtherNick", false, false);
    CHECK(toxirssi_server_alive(s));
    CHECK(strcmp(s->nick, "SavedAlice") == 0);
    CHECK(strcmp(s->connrec->nick, "SavedAlice") == 0);
    server_disconnect(SERVER(s));

    /* Plaintext profile refuses -password unless -encrypt is also passed. */
    char *life_path = toxirssi_savedata_path(tmpdir, "life");
    (void)toxirssi_connect_profile("life", NULL, "pw123", NULL, false, false);
    stub_pump_main();
    CHECK(stub_last_connect_failed_no_reconnect);
    CHECK(strstr(stub_last_connect_failed_msg, "-encrypt") != NULL);
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    Tox_Pass_Key *lkey = NULL;
    CHECK(toxirssi_savedata_load(life_path, NULL, &raw, &raw_len, &lkey) == TOXIRSSI_LOAD_OK);
    CHECK(lkey == NULL);
    toxirssi_memzero(raw, raw_len);
    g_free(raw);

    signal_emit("command tox connect", 3, "-password pw123 -encrypt life", NULL, NULL);
    CHECK(servers != NULL);
    s = TOX_SERVER(servers->data);
    CHECK(toxirssi_server_alive(s) && s->pass_key != NULL);
    server_disconnect(SERVER(s));
    CHECK(toxirssi_savedata_load(life_path, NULL, &raw, &raw_len, &lkey)
        == TOXIRSSI_LOAD_NEEDS_PASSWORD);
    g_free(life_path);
}

static void test_stale_queries(void)
{
    TOX_SERVER_REC *s = toxirssi_connect_profile("sq", NULL, NULL, "Me", false, false);
    CHECK(toxirssi_server_alive(s));

    uint8_t pk_a[TOX_PUBLIC_KEY_SIZE], pk_b[TOX_PUBLIC_KEY_SIZE], pk_c[TOX_PUBLIC_KEY_SIZE];
    memset(pk_a, 0x11, sizeof(pk_a));
    memset(pk_b, 0x22, sizeof(pk_b));
    memset(pk_c, 0x33, sizeof(pk_c));
    char hex_a[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char hex_b[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char hex_c[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    toxirssi_bytes_to_hex(pk_a, sizeof(pk_a), hex_a);
    toxirssi_bytes_to_hex(pk_b, sizeof(pk_b), hex_b);
    toxirssi_bytes_to_hex(pk_c, sizeof(pk_c), hex_c);

    CHECK(toxirssi_friend_add(s, hex_a, NULL));
    Toxirssi_Friend *fa = toxirssi_friend_resolve(s, hex_a, NULL);
    g_free(fa->raw_name);
    fa->raw_name = g_strdup("Bob");
    toxirssi_friends_reconcile(s);
    CHECK(strcmp(fa->display_nick, "Bob") == 0);

    QUERY_REC *q_a = toxirssi_query_create(s->tag, "Bob", FALSE);
    CHECK(q_a != NULL && g_strcmp0(q_a->address, hex_a) == 0);

    /* Removing friend A leaves q_a open and reserves "Bob" against friend B. */
    CHECK(toxirssi_friend_remove(s, hex_a));
    CHECK(toxirssi_friend_add(s, hex_b, NULL));
    Toxirssi_Friend *fb = toxirssi_friend_resolve(s, hex_b, NULL);
    g_free(fb->raw_name);
    fb->raw_name = g_strdup("Bob");
    toxirssi_friends_reconcile(s);
    CHECK(g_ascii_strcasecmp(fb->display_nick, "Bob") != 0);
    CHECK(g_str_has_prefix(fb->display_nick, "Bob["));
    CHECK(toxirssi_query_find(SERVER(s), fb->display_nick) == NULL);
    CHECK(toxirssi_query_find(SERVER(s), hex_b) == NULL);
    CHECK(toxirssi_query_find(SERVER(s), "Bob") == q_a);

    stub_clear_events();
    CHECK(!toxirssi_friend_send(s, "Bob", "secret", TOX_MESSAGE_TYPE_NORMAL));
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "Unknown Tox friend 'Bob'"));

    /* In a stale query, /me should target the pinned key instead of another friend. */
    stub_clear_events();
    signal_emit("command me", 3, "waves", s, q_a);
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, hex_a));

    /* Stale query named after an 8-hex prefix of friend B cannot misroute to B. */
    query_change_nick(q_a, "22222222");
    CHECK(toxirssi_query_find(SERVER(s), "22222222") == NULL);
    stub_clear_events();
    CHECK(!toxirssi_friend_send(s, "22222222", "secret", TOX_MESSAGE_TYPE_NORMAL));
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "different public key"));

    /* Reattaching a stale query triggers reconciliation and moves friend B aside. */
    query_change_server(q_a, NULL);
    query_change_nick(q_a, "Carol");
    g_free(fb->raw_name);
    fb->raw_name = g_strdup("Carol");
    toxirssi_friends_reconcile(s);
    CHECK(strcmp(fb->display_nick, "Carol") == 0);
    query_change_server(q_a, SERVER(s));
    CHECK(g_ascii_strcasecmp(fb->display_nick, "Carol") != 0);

    /* A 64-hex lookup miss must not fall through to a friend with that nick. */
    g_free(fb->display_nick);
    fb->display_nick = g_strdup(hex_c);
    CHECK(toxirssi_friend_resolve(s, hex_c, NULL) == NULL);

    /* Re-add friend A and verify B cannot adopt the 64-hex key or 76-hex Tox ID of A. */
    CHECK(toxirssi_friend_add(s, hex_a, NULL));
    fa = toxirssi_friend_resolve(s, hex_a, NULL);
    g_free(fa->raw_name);
    fa->raw_name = g_strdup("Alice");
    g_free(fb->raw_name);
    fb->raw_name = g_strdup(hex_a);
    toxirssi_friends_reconcile(s);
    CHECK(toxirssi_friend_resolve(s, fb->display_nick, NULL) == fb);
    CHECK(toxirssi_query_find(SERVER(s), fb->display_nick) == NULL);
    CHECK(toxirssi_friend_resolve(s, hex_a, NULL) == fa);

    char addr_a[TOXIRSSI_ADDRESS_HEX_LEN + 1];
    make_valid_address(pk_a, 0x01020304u, addr_a);
    g_free(fb->raw_name);
    fb->raw_name = g_strdup(addr_a);
    toxirssi_friends_reconcile(s);
    CHECK(toxirssi_friend_resolve(s, fb->display_nick, NULL) == fb);
    CHECK(toxirssi_query_find(SERVER(s), fb->display_nick) == NULL);
    CHECK(toxirssi_friend_resolve(s, addr_a, NULL) == fa);

    /* An unknown 64-hex friend name should also get a suffix so replies stay pinned to B. */
    g_free(fb->raw_name);
    fb->raw_name = g_strdup(hex_c);
    toxirssi_friends_reconcile(s);
    CHECK(toxirssi_friend_resolve(s, hex_c, NULL) == NULL);
    CHECK(g_ascii_strcasecmp(fb->display_nick, hex_c) != 0);
    CHECK(toxirssi_friend_resolve(s, fb->display_nick, NULL) == fb);
    QUERY_REC *q_b = toxirssi_query_create(s->tag, fb->display_nick, TRUE);
    CHECK(q_b != NULL && g_strcmp0(q_b->address, hex_b) == 0);
    query_destroy(q_b);

    query_destroy(q_a);
    server_disconnect(SERVER(s));
}

typedef enum Print_Hook_Action {
    HOOK_NONE,
    HOOK_REMOVE_FRIEND,
    HOOK_DECLINE_REQ,
    HOOK_LEAVE_GROUP,
    HOOK_DECLINE_INVITE,
    HOOK_DISCONNECT,
} Print_Hook_Action;

static TOX_SERVER_REC *g_print_hook_server = NULL;
static Print_Hook_Action g_print_hook_action = HOOK_NONE;
static const char *g_print_hook_arg = NULL;
static uint32_t g_print_hook_id = 0;

static void hook_mutate_on_print(void *server, const char *target, int formatnum, const char *a0)
{
    (void)target;
    (void)formatnum;
    (void)a0;
    if (server != g_print_hook_server || g_print_hook_action == HOOK_NONE) {
        return;
    }
    const Print_Hook_Action action = g_print_hook_action;
    g_print_hook_action = HOOK_NONE;
    TOX_SERVER_REC *s = g_print_hook_server;
    switch (action) {
    case HOOK_REMOVE_FRIEND:
        (void)toxirssi_friend_remove(s, g_print_hook_arg);
        break;
    case HOOK_DECLINE_REQ:
        (void)toxirssi_friend_decline(s, g_print_hook_arg);
        break;
    case HOOK_LEAVE_GROUP: {
        Toxirssi_Group *g = toxirssi_group_resolve(s, g_print_hook_arg, NULL);
        if (g != NULL) {
            (void)toxirssi_group_leave(s, g, "bye");
        }
        break;
    }
    case HOOK_DECLINE_INVITE:
        (void)toxirssi_group_decline_invite(s, g_print_hook_id);
        break;
    case HOOK_DISCONNECT:
        server_disconnect(SERVER(s));
        break;
    case HOOK_NONE:
        break;
    }
}

static void arm_print_hook(
    TOX_SERVER_REC *s, Print_Hook_Action action, const char *arg, uint32_t id)
{
    g_print_hook_server = s;
    g_print_hook_action = action;
    g_print_hook_arg = arg;
    g_print_hook_id = id;
    stub_print_hook = hook_mutate_on_print;
}

static void test_print_reentrancy(void)
{
    TOX_SERVER_REC *s = toxirssi_connect_profile("pr", NULL, NULL, "Me", false, false);
    CHECK(toxirssi_server_alive(s));

    uint8_t pk1[TOX_PUBLIC_KEY_SIZE], pk2[TOX_PUBLIC_KEY_SIZE];
    uint8_t pk3[TOX_PUBLIC_KEY_SIZE], pk4[TOX_PUBLIC_KEY_SIZE];
    memset(pk1, 0x11, sizeof(pk1));
    memset(pk2, 0x22, sizeof(pk2));
    memset(pk3, 0x33, sizeof(pk3));
    memset(pk4, 0x44, sizeof(pk4));
    char hex1[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    char hex2[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    toxirssi_bytes_to_hex(pk1, sizeof(pk1), hex1);
    toxirssi_bytes_to_hex(pk2, sizeof(pk2), hex2);

    /* Remove a friend during /tox friends and /whois. */
    CHECK(toxirssi_friend_add(s, hex1, NULL));
    CHECK(toxirssi_friend_add(s, hex2, NULL));
    arm_print_hook(s, HOOK_REMOVE_FRIEND, hex1, 0);
    toxirssi_friends_print_list(s);
    CHECK(g_print_hook_action == HOOK_NONE);

    arm_print_hook(s, HOOK_REMOVE_FRIEND, hex2, 0);
    CHECK(toxirssi_friend_print_whois(s, hex2));
    CHECK(g_print_hook_action == HOOK_NONE);

    /* Decline the second request while printing the first. */
    toxirssi_on_friend_request(s->tox, pk3, (const uint8_t *)"r1", 2, s);
    toxirssi_on_friend_request(s->tox, pk4, (const uint8_t *)"r2", 2, s);
    arm_print_hook(s, HOOK_DECLINE_REQ, "2", 0);
    toxirssi_friend_requests_print(s);
    CHECK(g_print_hook_action == HOOK_NONE);

    /* Leave a group during /tox group list and peer /whois. */
    CHECK(toxirssi_group_create(s, "Alpha", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    CHECK(toxirssi_group_create(s, "Beta", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    arm_print_hook(s, HOOK_LEAVE_GROUP, "#Alpha", 0);
    toxirssi_groups_print_list(s);
    CHECK(g_print_hook_action == HOOK_NONE);

    Toxirssi_Group *beta = toxirssi_group_resolve(s, "#Beta", NULL);
    CHECK(beta != NULL);
    arm_print_hook(s, HOOK_LEAVE_GROUP, "#Beta", 0);
    CHECK(toxirssi_group_print_peer_whois(s, beta, "Me"));
    CHECK(g_print_hook_action == HOOK_NONE);

    /* Decline the second group invite while printing the first. */
    CHECK(toxirssi_friend_add(s, hex1, NULL));
    const uint8_t inv1[4] = {1, 2, 3, 4};
    const uint8_t inv2[4] = {5, 6, 7, 8};
    toxirssi_on_group_invite(s->tox, 0, inv1, sizeof(inv1), (const uint8_t *)"One", 3, s);
    toxirssi_on_group_invite(s->tox, 0, inv2, sizeof(inv2), (const uint8_t *)"Two", 3, s);
    arm_print_hook(s, HOOK_DECLINE_INVITE, NULL, 2);
    toxirssi_group_invites_print(s);
    CHECK(g_print_hook_action == HOOK_NONE);

    /* Disconnect during multi-channel /join, /tox id, /tox nospam, and /tox help. */
    arm_print_hook(s, HOOK_DISCONNECT, NULL, 0);
    toxirssi_channels_join(SERVER(s), "#bad1,#bad2", FALSE);
    CHECK(g_print_hook_action == HOOK_NONE && g_slist_find(servers, s) == NULL);

    s = toxirssi_connect_profile("pr", NULL, NULL, "Me", false, false);
    CHECK(toxirssi_server_alive(s));
    arm_print_hook(s, HOOK_DISCONNECT, NULL, 0);
    signal_emit("command tox id", 3, "", s, NULL);
    CHECK(g_print_hook_action == HOOK_NONE && g_slist_find(servers, s) == NULL);

    s = toxirssi_connect_profile("pr", NULL, NULL, "Me", false, false);
    CHECK(toxirssi_server_alive(s));
    arm_print_hook(s, HOOK_DISCONNECT, NULL, 0);
    signal_emit("command tox nospam", 3, "DEADBEEF", s, NULL);
    CHECK(g_print_hook_action == HOOK_NONE && g_slist_find(servers, s) == NULL);

    s = toxirssi_connect_profile("pr", NULL, NULL, "Me", false, false);
    CHECK(toxirssi_server_alive(s));
    arm_print_hook(s, HOOK_DISCONNECT, NULL, 0);
    signal_emit("command tox help", 3, "", s, NULL);
    CHECK(g_print_hook_action == HOOK_NONE && g_slist_find(servers, s) == NULL);

    stub_print_hook = NULL;
    g_print_hook_server = NULL;
}

static bool g_destroy_on_join_fired = false;
static bool g_sync_after_destroy = false;
static TOX_SERVER_REC *g_leave_on_part_server = NULL;
static Tox_Group_Number g_leave_on_part_gnum = UINT32_MAX;

static void sig_destroy_on_join(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    g_destroy_on_join_fired = true;
    channel_destroy((CHANNEL_REC *)a0);
}

static void sig_watch_sync(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    g_sync_after_destroy = true;
}

static void sig_leave_on_part(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    if (a0 == g_leave_on_part_server) {
        Toxirssi_Group *g = (Toxirssi_Group *)g_hash_table_lookup(
            g_leave_on_part_server->groups, GUINT_TO_POINTER(g_leave_on_part_gnum));
        if (g != NULL) {
            (void)toxirssi_group_leave(g_leave_on_part_server, g, "bye");
        }
    }
}

static void test_group_guards(void)
{
    TOX_SERVER_REC *s = toxirssi_connect_profile("grp", NULL, NULL, "Founder", false, false);
    CHECK(toxirssi_server_alive(s));

    /* Reject >32-byte password without creating a passwordless group. */
    const char *pw33 = "012345678901234567890123456789012";
    const char *pw32 = "01234567890123456789012345678901";
    CHECK(!toxirssi_group_create(s, "Secret", TOX_GROUP_PRIVACY_STATE_PUBLIC, pw33));
    CHECK(tox_group_get_group_list_size(s->tox) == 0);
    CHECK(!toxirssi_group_create(s, "", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    char long_name[64];
    memset(long_name, 'g', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    CHECK(!toxirssi_group_create(s, long_name, TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    CHECK(tox_group_get_group_list_size(s->tox) == 0);

    /* /join on an unknown name never creates a group. */
    CHECK(!toxirssi_group_join(s, "#General", NULL, false));
    CHECK(tox_group_get_group_list_size(s->tox) == 0);

    /* Two groups with the same name get distinct visible_names and canonical #chat_id names. */
    CHECK(toxirssi_group_create(s, "General", TOX_GROUP_PRIVACY_STATE_PRIVATE, pw32));
    CHECK(toxirssi_group_create(s, "General", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    CHECK(g_hash_table_size(s->groups) == 2);
    Toxirssi_Group *g0 = (Toxirssi_Group *)g_hash_table_lookup(s->groups, GUINT_TO_POINTER(0));
    Toxirssi_Group *g1 = (Toxirssi_Group *)g_hash_table_lookup(s->groups, GUINT_TO_POINTER(1));
    CHECK(g0 != NULL && g1 != NULL);
    CHECK(g_ascii_strcasecmp(g0->visible_name, g1->visible_name) != 0);
    char *jd = g0->channel->get_join_data(CHANNEL(g0->channel));
    CHECK(strcmp(jd, g0->chan_name) == 0 && strlen(jd) == 65);
    g_free(jd);

    CHECK(g0->joined && g0->channel->joined && g0->channel->synced);
    CHECK(g1->joined && g1->channel->joined && g1->channel->synced);
    stub_clear_events();
    toxirssi_groups_print_list(s);
    CHECK(stub_has_format_containing(s, TOXTXT_NOTICE, "[connected, private]"));

    /* Join failure preserves the saved group and clears its joined state. */
    toxirssi_on_group_join_fail(s->tox, g0->group_number, TOX_GROUP_JOIN_FAIL_PEER_LIMIT, s);
    CHECK(tox_group_get_group_list_size(s->tox) == 2);
    CHECK(!g0->joined && !g0->channel->joined && !g0->channel->synced);

    /* Unknown peer exit with self's name does not drop self from nicklist. */
    CHECK(g0->channel->ownnick != NULL);
    toxirssi_on_group_peer_exit(
        s->tox, g0->group_number, 9999, TOX_GROUP_EXIT_TYPE_QUIT,
        (const uint8_t *)"Founder", 7, NULL, 0, s);
    CHECK(g0->channel->ownnick != NULL);

    /* Topic with peer_id 0 keeps topic_by NULL and topic_time 0 and adds no phantom peer. */
    const guint peers_before = g_hash_table_size(g0->peers);
    toxirssi_on_group_topic(s->tox, g0->group_number, 0, (const uint8_t *)"hello", 5, s);
    CHECK(g_strcmp0(g0->channel->topic, "hello") == 0);
    CHECK(g0->channel->topic_by == NULL && g0->channel->topic_time == 0);
    CHECK(g_hash_table_size(g0->peers) == peers_before);

    /* Overlong topic rejected. */
    char long_topic[600];
    memset(long_topic, 't', sizeof(long_topic) - 1);
    long_topic[sizeof(long_topic) - 1] = '\0';
    CHECK(!toxirssi_group_set_topic(s, g0, long_topic));

    /* /part closes the window without leaving; /join reopens without duplicating. */
    char *g0_cid = g_strdup(g0->chan_name);
    signal_emit("command part", 3, "", s, g0->channel);
    CHECK(g0->channel == NULL && tox_group_get_group_list_size(s->tox) == 2);
    CHECK(toxirssi_group_join(s, g0_cid, NULL, false));
    CHECK(g0->channel != NULL && !g0->channel->joined && tox_group_get_group_list_size(s->tox) == 2);
    g_free(g0_cid);

    char *g1_cid = g_strdup(g1->chan_name);
    signal_emit("command part", 3, "", s, g1->channel);
    CHECK(g1->channel == NULL && g1->joined);
    CHECK(toxirssi_group_join(s, g1_cid, NULL, false));
    CHECK(g1->channel != NULL && g1->joined && g1->channel->joined && g1->channel->synced);
    g_free(g1_cid);

    /* Stale group record (wrong chat_id for same slot) cannot leave the real group. */
    Toxirssi_Group stale;
    memset(&stale, 0, sizeof(stale));
    stale.group_number = g0->group_number;
    memset(stale.chat_id, 0xEE, sizeof(stale.chat_id));
    CHECK(!toxirssi_group_leave(s, &stale, "bye"));
    CHECK(tox_group_get_group_list_size(s->tox) == 2);

    /* /tox group leave without # must never fall back to leaving the active group. */
    stub_clear_events();
    signal_emit("command tox group leave", 3, "OtherGroup", s, g0->channel);
    CHECK(g_hash_table_size(s->groups) == 2);
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "Unknown or ambiguous Tox group"));
    signal_emit("command tox group leave", 3, "deadbeef", s, g0->channel);
    CHECK(g_hash_table_size(s->groups) == 2);
    CHECK(!toxirssi_group_print_peer_whois(s, g0, "bad\xFF"));

    /* Full mod-list sync (target_id == UINT32_MAX) refreshes stale peer roles. */
    const Tox_Group_Peer_Number self_id = tox_group_self_get_peer_id(
        s->tox, g0->group_number, NULL);
    Toxirssi_Peer *self_p = (Toxirssi_Peer *)g_hash_table_lookup(
        g0->peers, GUINT_TO_POINTER(self_id));
    CHECK(self_p != NULL && self_p->role == TOX_GROUP_ROLE_FOUNDER);
    self_p->role = TOX_GROUP_ROLE_OBSERVER;
    g0->channel->chanop = 0;
    g0->channel->ownnick->op = 0;
    stub_clear_events();
    toxirssi_on_group_moderation(
        s->tox, g0->group_number, UINT32_MAX, UINT32_MAX, TOX_GROUP_MOD_EVENT_MODERATOR, s);
    CHECK(self_p->role == TOX_GROUP_ROLE_FOUNDER);
    CHECK(g0->channel->chanop == 1 && g0->channel->ownnick->op == 1);
    CHECK(stub_has_signal(s, "nick mode changed", "Founder", "@"));

    /* Repeated invites with the same friend and payload should update the existing entry. */
    uint8_t ipk[TOX_PUBLIC_KEY_SIZE];
    memset(ipk, 0x44, sizeof(ipk));
    char ipk_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    toxirssi_bytes_to_hex(ipk, sizeof(ipk), ipk_hex);
    CHECK(toxirssi_friend_add(s, ipk_hex, NULL));
    const uint8_t inv_a[4] = {1, 2, 3, 4};
    const uint8_t inv_b[4] = {1, 2, 3, 5};
    toxirssi_on_group_invite(s->tox, 0, inv_a, sizeof(inv_a), (const uint8_t *)"Old", 3, s);
    toxirssi_on_group_invite(s->tox, 0, inv_a, sizeof(inv_a), (const uint8_t *)"New", 3, s);
    CHECK(g_hash_table_size(s->group_invites) == 1);
    Toxirssi_Group_Invite *inv1 = (Toxirssi_Group_Invite *)g_hash_table_lookup(
        s->group_invites, GUINT_TO_POINTER(1));
    CHECK(inv1 != NULL && strcmp(inv1->group_name, "New") == 0);
    toxirssi_on_group_invite(s->tox, 0, inv_b, sizeof(inv_b), (const uint8_t *)"Two", 3, s);
    CHECK(g_hash_table_size(s->group_invites) == 2);

    /* Leaving blocks buffered messages in the same tick from reopening a ghost channel. */
    const Tox_Group_Number left_num = g0->group_number;
    CHECK(toxirssi_group_leave(s, g0, "bye"));
    CHECK(g_hash_table_contains(s->left_groups_tick, GUINT_TO_POINTER(left_num)));
    toxirssi_on_group_message(
        s->tox, left_num, 1, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"ghost", 5, 1, s);
    CHECK(g_hash_table_lookup(s->groups, GUINT_TO_POINTER(left_num)) == NULL);
    toxirssi_iterate_once(s);
    CHECK(!g_hash_table_contains(s->left_groups_tick, GUINT_TO_POINTER(left_num)));

    /* /tox group leave * <reason> and bare /tox group leave both leave the active group. */
    signal_emit("command tox group leave", 3, "* bye", s, g1->channel);
    CHECK(g_hash_table_size(s->groups) == 0);
    CHECK(toxirssi_group_create(s, "Temp", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    Toxirssi_Group *gt = toxirssi_group_resolve(s, "#Temp", NULL);
    CHECK(gt != NULL && gt->channel != NULL && gt->joined && gt->channel->joined);
    /* Disconnecting reports disconnected; rejoining moves back to connecting until self_join. */
    CHECK(tox_group_disconnect(s->tox, gt->group_number, NULL));
    stub_clear_events();
    toxirssi_groups_print_list(s);
    CHECK(stub_has_format_containing(s, TOXTXT_NOTICE, "#Temp [disconnected, private]"));
    g_sync_after_destroy = false;
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "channel sync", sig_watch_sync, NULL);
    CHECK(toxirssi_group_join(s, gt->chan_name, NULL, false));
    signal_remove_full("channel sync", sig_watch_sync, NULL);
    CHECK(!g_sync_after_destroy);
    gt = toxirssi_group_resolve(s, "#Temp", NULL);
    CHECK(gt != NULL && gt->channel != NULL);
    CHECK(!gt->joined && !gt->channel->joined && !gt->channel->synced);
    stub_clear_events();
    toxirssi_groups_print_list(s);
    CHECK(stub_has_format_containing(s, TOXTXT_NOTICE, "#Temp [connecting, private]"));
    signal_emit("command tox group leave", 3, "", s, gt->channel);
    CHECK(g_hash_table_size(s->groups) == 0);

    /* Destroying a channel inside "channel joined" must not UAF or emit "channel sync". */
    g_destroy_on_join_fired = false;
    g_sync_after_destroy = false;
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "channel joined", sig_destroy_on_join, NULL);
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "channel sync", sig_watch_sync, NULL);
    CHECK(toxirssi_group_create(s, "Ephemeral", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    signal_remove_full("channel joined", sig_destroy_on_join, NULL);
    signal_remove_full("channel sync", sig_watch_sync, NULL);
    CHECK(g_destroy_on_join_fired && !g_sync_after_destroy);
    Toxirssi_Group *ge = toxirssi_group_resolve(s, "#Ephemeral", NULL);
    CHECK(ge != NULL && ge->channel == NULL);

    /* Leaving a group inside "message part" must not UAF. */
    CHECK(toxirssi_group_create(s, "PartRoom", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    Toxirssi_Group *gp = toxirssi_group_resolve(s, "#PartRoom", NULL);
    CHECK(gp != NULL);
    const Tox_Group_Number gp_num = gp->group_number;
    toxirssi_on_group_peer_join(s->tox, gp_num, 42, s);
    CHECK(g_hash_table_lookup(gp->peers, GUINT_TO_POINTER(42)) != NULL);
    g_leave_on_part_server = s;
    g_leave_on_part_gnum = gp_num;
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "message part", sig_leave_on_part, NULL);
    toxirssi_on_group_peer_exit(
        s->tox, gp_num, 42, TOX_GROUP_EXIT_TYPE_QUIT, NULL, 0, NULL, 0, s);
    signal_remove_full("message part", sig_leave_on_part, NULL);
    g_leave_on_part_server = NULL;
    CHECK(g_hash_table_lookup(s->groups, GUINT_TO_POINTER(gp_num)) == NULL);

    server_disconnect(SERVER(s));
}

static TOX_SERVER_REC *g_cancel_xfer_server = NULL;
static uint32_t g_cancel_xfer_id = 0;

static void hook_cancel_xfer(void *server, const char *target, int formatnum, const char *a0)
{
    (void)target;
    (void)formatnum;
    (void)a0;
    if (server == g_cancel_xfer_server && g_cancel_xfer_id != 0) {
        const uint32_t id = g_cancel_xfer_id;
        g_cancel_xfer_id = 0;
        (void)toxirssi_ft_cancel(g_cancel_xfer_server, id);
    }
}

static void test_ft_guards(const char *tmpdir)
{
    TOX_SERVER_REC *s = toxirssi_connect_profile("ft", NULL, NULL, "Ft", false, false);
    CHECK(toxirssi_server_alive(s));

    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    memset(pk, 0x77, sizeof(pk));
    char pk_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    toxirssi_bytes_to_hex(pk, sizeof(pk), pk_hex);
    CHECK(toxirssi_friend_add(s, pk_hex, NULL));

    /* Missing file, ../ path, directory, and FIFO leave nothing tracked. */
    CHECK(toxirssi_ft_send(s, pk_hex, "/nonexistent/path.bin") == 0);
    CHECK(toxirssi_ft_send(s, pk_hex, "../nonexistent.bin") == 0);
    CHECK(toxirssi_ft_send(s, pk_hex, tmpdir) == 0);
    char *fifo = g_build_filename(tmpdir, "send.fifo", NULL);
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(toxirssi_ft_send(s, pk_hex, fifo) == 0);
    g_free(fifo);
    CHECK(g_hash_table_size(s->xfers_by_id) == 0 && g_hash_table_size(s->xfers_by_key) == 0);

    /* Avatar rejected; traversal filename sanitized. */
    toxirssi_on_file_recv(s->tox, 0, 100, TOX_FILE_KIND_AVATAR, 10, (const uint8_t *)"a", 1, s);
    CHECK(g_hash_table_size(s->xfers_by_id) == 0);

    toxirssi_on_file_recv(
        s->tox, 0, 101, TOX_FILE_KIND_DATA, 10, (const uint8_t *)"../../evil.txt", 14, s);
    Toxirssi_Xfer *x = (Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(1));
    CHECK(x != NULL && strcmp(x->filename, "evil.txt") == 0);

    /* Explicit accept refuses to overwrite an existing file. */
    char *existing = g_build_filename(tmpdir, "keep.txt", NULL);
    CHECK(g_file_set_contents(existing, "keep", 4, NULL));
    CHECK(!toxirssi_ft_accept(s, 1, existing));
    g_free(existing);

    /* Short-file EOF reports an error instead of success. */
    char *part = g_build_filename(tmpdir, "part.bin", NULL);
    x->fp = fopen(part, "wb");
    CHECK(x->fp != NULL);
    x->local_path = g_strdup(part);
    x->state = TOXIRSSI_XFER_ACTIVE;
    stub_clear_events();
    toxirssi_on_file_recv_chunk(s->tox, 0, 101, 0, (const uint8_t *)"abc", 3, s);
    toxirssi_on_file_recv_chunk(s->tox, 0, 101, 3, NULL, 0, s);
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "ended early"));
    CHECK(!stub_has_format_containing(s, TOXTXT_NOTICE, "saved to"));
    CHECK(g_hash_table_size(s->xfers_by_id) == 0);
    g_free(part);

    /* Out-of-order chunk cancels cleanly. */
    toxirssi_on_file_recv(s->tox, 0, 102, TOX_FILE_KIND_DATA, 10, (const uint8_t *)"o.bin", 5, s);
    x = (Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(2));
    char *ooo = g_build_filename(tmpdir, "ooo.bin", NULL);
    x->fp = fopen(ooo, "wb");
    x->local_path = g_strdup(ooo);
    x->state = TOXIRSSI_XFER_ACTIVE;
    toxirssi_on_file_recv_chunk(s->tox, 0, 102, 5, (const uint8_t *)"abc", 3, s);
    CHECK(g_hash_table_size(s->xfers_by_id) == 0);
    g_free(ooo);

    /* Streaming transfer is NOT resumable; fixed-size with file_id IS resumable. */
    toxirssi_on_file_recv(
        s->tox, 0, 103, TOX_FILE_KIND_DATA, UINT64_MAX, (const uint8_t *)"stream", 6, s);
    Toxirssi_Xfer *xs = (Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(3));
    xs->fp = tmpfile();
    xs->has_file_id = true;
    xs->state = TOXIRSSI_XFER_ACTIVE;

    toxirssi_on_file_recv(
        s->tox, 0, 104, TOX_FILE_KIND_DATA, 100, (const uint8_t *)"fixed", 5, s);
    Toxirssi_Xfer *xf = (Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(4));
    xf->fp = tmpfile();
    xf->has_file_id = true;
    xf->state = TOXIRSSI_XFER_ACTIVE;
    xf->transferred = 40;

    /* Send with final chunk in flight and re-offered send stay resumable; fresh pending does not. */
    Toxirssi_Xfer *x_tail = g_new0(Toxirssi_Xfer, 1);
    x_tail->id = 50;
    x_tail->dir = TOXIRSSI_XFER_SEND;
    x_tail->state = TOXIRSSI_XFER_ACTIVE;
    x_tail->has_file_id = true;
    x_tail->file_size = 100;
    x_tail->transferred = 100;
    x_tail->filename = g_strdup("tail.bin");
    x_tail->fp = tmpfile();
    g_hash_table_insert(s->xfers_by_id, GUINT_TO_POINTER(50), x_tail);

    Toxirssi_Xfer *x_reoff = g_new0(Toxirssi_Xfer, 1);
    x_reoff->id = 51;
    x_reoff->dir = TOXIRSSI_XFER_SEND;
    x_reoff->state = TOXIRSSI_XFER_PENDING;
    x_reoff->resumed_offer = true;
    x_reoff->has_file_id = true;
    x_reoff->file_size = 100;
    x_reoff->transferred = 20;
    x_reoff->filename = g_strdup("reoff.bin");
    x_reoff->fp = tmpfile();
    g_hash_table_insert(s->xfers_by_id, GUINT_TO_POINTER(51), x_reoff);

    Toxirssi_Xfer *x_fresh = g_new0(Toxirssi_Xfer, 1);
    x_fresh->id = 52;
    x_fresh->dir = TOXIRSSI_XFER_SEND;
    x_fresh->state = TOXIRSSI_XFER_PENDING;
    x_fresh->has_file_id = true;
    x_fresh->file_size = 100;
    x_fresh->filename = g_strdup("fresh.bin");
    x_fresh->fp = tmpfile();
    g_hash_table_insert(s->xfers_by_id, GUINT_TO_POINTER(52), x_fresh);

    toxirssi_ft_on_friend_offline(s, 0);
    CHECK(g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(3)) == NULL);
    xf = (Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(4));
    CHECK(xf != NULL && xf->state == TOXIRSSI_XFER_WAITING_RESUME);
    CHECK(((Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(50)))->state
        == TOXIRSSI_XFER_WAITING_RESUME);
    CHECK(((Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(51)))->state
        == TOXIRSSI_XFER_WAITING_RESUME);
    CHECK(g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(52)) == NULL);

    /* A second offline event keeps WAITING_RESUME without repeating the notice. */
    stub_clear_events();
    toxirssi_ft_on_friend_offline(s, 0);
    CHECK(g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(4)) != NULL);
    CHECK(!stub_has_format_containing(s, TOXTXT_NOTICE, "waiting for peer to reconnect"));

    /* Local and peer pause bits are tracked independently. */
    toxirssi_on_file_recv(s->tox, 0, 105, TOX_FILE_KIND_DATA, 100, (const uint8_t *)"p.bin", 5, s);
    Toxirssi_Xfer *xp = (Toxirssi_Xfer *)g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(5));
    CHECK(xp != NULL);
    xp->fp = tmpfile();
    xp->has_file_id = true;
    xp->state = TOXIRSSI_XFER_PAUSED;
    xp->paused_by_us = true;
    toxirssi_on_file_recv_control(s->tox, 0, 105, TOX_FILE_CONTROL_PAUSE, s);
    CHECK(xp->state == TOXIRSSI_XFER_PAUSED && xp->paused_by_us && xp->paused_by_peer);
    toxirssi_on_file_recv_control(s->tox, 0, 105, TOX_FILE_CONTROL_RESUME, s);
    CHECK(xp->state == TOXIRSSI_XFER_PAUSED && xp->paused_by_us && !xp->paused_by_peer);
    stub_clear_events();
    CHECK(!toxirssi_ft_pause(s, 5));
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "already paused"));

    xp->paused_by_us = false;
    xp->paused_by_peer = true;
    stub_clear_events();
    CHECK(!toxirssi_ft_resume(s, 5));
    CHECK(stub_has_format_containing(s, TOXTXT_ERROR, "paused by the peer"));

    /* toxirssi_friends_sync forwards a missed online-to-offline transition. */
    xp->paused_by_peer = false;
    xp->state = TOXIRSSI_XFER_ACTIVE;
    toxirssi_friend_get(s, 0)->connection = TOX_CONNECTION_UDP;
    toxirssi_friends_sync(s);
    CHECK(xp->state == TOXIRSSI_XFER_WAITING_RESUME);

    /* Cancelling a transfer from a print hook must not UAF. */
    toxirssi_on_file_recv(s->tox, 0, 106, TOX_FILE_KIND_DATA, 10, (const uint8_t *)"c.bin", 5, s);
    g_cancel_xfer_server = s;
    g_cancel_xfer_id = 6;
    stub_print_hook = hook_cancel_xfer;
    toxirssi_on_file_recv_control(s->tox, 0, 106, TOX_FILE_CONTROL_CANCEL, s);
    CHECK(g_cancel_xfer_id == 0 && g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(6)) == NULL);

    g_cancel_xfer_id = 50;
    toxirssi_ft_print_list(s);
    CHECK(g_cancel_xfer_id == 0
        && g_hash_table_lookup(s->xfers_by_id, GUINT_TO_POINTER(50)) == NULL);
    stub_print_hook = NULL;
    g_cancel_xfer_server = NULL;

    server_disconnect(SERVER(s));
}

static TOX_SERVER_REC *g_disconnect_target = NULL;
static bool g_reentrant_fired = false;
static bool g_left_tick_seen_during_iterate = false;

static void sig_disconnect_on_bye(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    if (a0 == g_disconnect_target && g_strcmp0((const char *)a1, "bye-now") == 0) {
        g_left_tick_seen_during_iterate = g_hash_table_contains(
            g_disconnect_target->left_groups_tick, GUINT_TO_POINTER(99999));
        g_reentrant_fired = true;
        server_disconnect((SERVER_REC *)a0);
    }
}

static void step_pair(TOX_SERVER_REC *a, TOX_SERVER_REC *b)
{
    if (a != NULL && g_slist_find(servers, a) != NULL) {
        toxirssi_iterate_once(a);
    }
    if (b != NULL && g_slist_find(servers, b) != NULL) {
        toxirssi_iterate_once(b);
    }
    g_usleep(10000);
}

static void test_loopback_two_peers(const char *tmpdir)
{
    stub_set_bool("tox_bootstrap_builtin", false);
    stub_set_bool("tox_local_discovery", false);
    stub_set_bool("tox_ipv6", false);
    stub_set_bool("tox_udp", true);

    char *dl_dir = g_build_filename(tmpdir, "dl", NULL);
    stub_set_str("tox_download_dir", dl_dir);

    TOX_SERVER_REC *alice = toxirssi_connect_profile("alice", NULL, NULL, "Alice", false, false);
    TOX_SERVER_REC *bob = toxirssi_connect_profile("bob", NULL, NULL, "Bob", false, false);
    CHECK(toxirssi_server_alive(alice) && toxirssi_server_alive(bob));

    uint8_t a_dht[TOX_PUBLIC_KEY_SIZE], b_dht[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(alice->tox, a_dht);
    tox_self_get_dht_id(bob->tox, b_dht);
    const uint16_t a_port = tox_self_get_udp_port(alice->tox, NULL);
    const uint16_t b_port = tox_self_get_udp_port(bob->tox, NULL);
    CHECK(toxirssi_bootstrap_host(alice, "127.0.0.1", b_port, 0, b_dht, false));
    CHECK(toxirssi_bootstrap_host(bob, "127.0.0.1", a_port, 0, a_dht, false));

    uint8_t a_pk[TOX_PUBLIC_KEY_SIZE], b_pk[TOX_PUBLIC_KEY_SIZE];
    char a_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1], b_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    tox_self_get_public_key(alice->tox, a_pk);
    tox_self_get_public_key(bob->tox, b_pk);
    toxirssi_bytes_to_hex(a_pk, sizeof(a_pk), a_hex);
    toxirssi_bytes_to_hex(b_pk, sizeof(b_pk), b_hex);
    CHECK(toxirssi_friend_add(alice, b_hex, NULL));
    CHECK(toxirssi_friend_add(bob, a_hex, NULL));

    for (int i = 0; i < 2000; ++i) {
        step_pair(alice, bob);
        Toxirssi_Friend *ab = toxirssi_friend_get(alice, 0);
        Toxirssi_Friend *ba = toxirssi_friend_get(bob, 0);
        if (alice->connected && bob->connected
            && ab != NULL && ab->connection != TOX_CONNECTION_NONE
            && ba != NULL && ba->connection != TOX_CONNECTION_NONE
            && g_strcmp0(ab->display_nick, "Bob") == 0
            && g_strcmp0(ba->display_nick, "Alice") == 0) {
            break;
        }
    }
    CHECK(alice->connected && bob->connected);
    CHECK(g_strcmp0(toxirssi_friend_get(alice, 0)->display_nick, "Bob") == 0);

    /* Direct message (multi-line) and /me action. */
    stub_clear_events();
    CHECK(toxirssi_friend_send(alice, "Bob", "hello\nworld", TOX_MESSAGE_TYPE_NORMAL));
    CHECK(toxirssi_friend_send(alice, "Bob", "waves", TOX_MESSAGE_TYPE_ACTION));
    for (int i = 0; i < 500; ++i) {
        step_pair(alice, bob);
        if (stub_has_signal(bob, "message private", "hello", "Alice")
            && stub_has_signal(bob, "message private", "world", "Alice")
            && stub_has_format_containing(bob, TOXTXT_ACTION_PRIVATE_QUERY, "waves")) {
            break;
        }
    }
    CHECK(stub_has_signal(bob, "message private", "hello", "Alice"));
    CHECK(stub_has_signal(bob, "message private", "world", "Alice"));
    CHECK(stub_has_format_containing(bob, TOXTXT_ACTION_PRIVATE_QUERY, "waves"));

    /* Friend renaming to our own nick is disambiguated (avoids irssi bouncer-echo bug). */
    toxirssi_set_self_nick(bob, "Alice");
    for (int i = 0; i < 500; ++i) {
        step_pair(alice, bob);
        if (g_strcmp0(toxirssi_friend_get(alice, 0)->raw_name, "Alice") == 0) {
            break;
        }
    }
    Toxirssi_Friend *ab = toxirssi_friend_get(alice, 0);
    CHECK(g_strcmp0(ab->raw_name, "Alice") == 0);
    CHECK(g_ascii_strcasecmp(ab->display_nick, "Alice") != 0);
    CHECK(g_str_has_prefix(ab->display_nick, "Alice["));

    /* Group create, invite, accept, message, and topic. */
    CHECK(toxirssi_group_create(alice, "Lounge", TOX_GROUP_PRIVACY_STATE_PRIVATE, NULL));
    Toxirssi_Group *ag = toxirssi_group_resolve(alice, "#Lounge", NULL);
    CHECK(ag != NULL && ag->joined && ag->channel != NULL
        && ag->channel->joined && ag->channel->synced);
    CHECK(toxirssi_group_invite(alice, ag, b_hex));
    for (int i = 0; i < 1000 && g_hash_table_size(bob->group_invites) == 0; ++i) {
        step_pair(alice, bob);
    }
    CHECK(g_hash_table_size(bob->group_invites) == 1);
    Toxirssi_Group_Invite *binv = (Toxirssi_Group_Invite *)g_hash_table_lookup(
        bob->group_invites, GUINT_TO_POINTER(1));
    CHECK(binv != NULL);
    const size_t saved_inv_len = binv->data_len;
    uint8_t *saved_inv = (uint8_t *)g_malloc(saved_inv_len);
    memcpy(saved_inv, binv->data, saved_inv_len);
    g_sync_after_destroy = false;
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "channel sync", sig_watch_sync, NULL);
    CHECK(toxirssi_group_accept_invite(bob, 1, NULL));
    CHECK(!g_sync_after_destroy);
    Toxirssi_Group *bg_pending = toxirssi_group_resolve(bob, ag->chat_id_hex, NULL);
    CHECK(bg_pending != NULL && !bg_pending->joined);
    CHECK(bg_pending->channel != NULL
        && !bg_pending->channel->joined && !bg_pending->channel->synced);
    stub_clear_events();
    toxirssi_groups_print_list(bob);
    CHECK(stub_has_format_containing(bob, TOXTXT_NOTICE, "[connecting, "));
    for (int i = 0; i < 1500; ++i) {
        step_pair(alice, bob);
        Toxirssi_Group *bg = toxirssi_group_resolve(bob, ag->chat_id_hex, NULL);
        if (bg != NULL && bg->joined && g_strcmp0(bg->visible_name, "#Lounge") == 0
            && g_hash_table_size(ag->peers) == 2 && g_hash_table_size(bg->peers) == 2) {
            break;
        }
    }
    signal_remove_full("channel sync", sig_watch_sync, NULL);
    Toxirssi_Group *bg = toxirssi_group_resolve(bob, ag->chat_id_hex, NULL);
    CHECK(bg != NULL && bg->joined && g_strcmp0(bg->visible_name, "#Lounge") == 0);
    CHECK(bg->channel != NULL && bg->channel->joined && bg->channel->synced);
    CHECK(g_sync_after_destroy);
    CHECK(g_hash_table_size(ag->peers) == 2 && g_hash_table_size(bg->peers) == 2);
    stub_clear_events();
    toxirssi_groups_print_list(bob);
    CHECK(stub_has_format_containing(bob, TOXTXT_NOTICE, "#Lounge [connected, private]"));

    stub_clear_events();
    CHECK(toxirssi_group_send(alice, ag->chan_name, "welcome all", TOX_MESSAGE_TYPE_NORMAL));
    CHECK(toxirssi_group_set_topic(alice, ag, "topic one"));
    for (int i = 0; i < 1000; ++i) {
        step_pair(alice, bob);
        if (stub_has_signal(bob, "message public", "welcome all", NULL)
            && bg->channel != NULL && g_strcmp0(bg->channel->topic, "topic one") == 0) {
            break;
        }
    }
    CHECK(stub_has_signal(bob, "message public", "welcome all", NULL));
    CHECK(g_strcmp0(bg->channel->topic, "topic one") == 0);

    /* Accepting a second invite for an already-joined group drops the duplicate slot. */
    stub_clear_events();
    toxirssi_on_group_invite(
        bob->tox, 0, saved_inv, saved_inv_len, (const uint8_t *)"Lounge", 6, bob);
    g_free(saved_inv);
    CHECK(toxirssi_group_accept_invite(bob, 2, NULL));
    CHECK(g_hash_table_size(bob->groups) == 1);
    CHECK(stub_has_format_containing(bob, TOXTXT_NOTICE, "Already in group #Lounge."));

    /* Reused peer ID with a different public key replaces the stale peer and nicklist host. */
    Toxirssi_Peer *bob_peer = NULL;
    GHashTableIter piter;
    gpointer pval = NULL;
    g_hash_table_iter_init(&piter, ag->peers);
    while (g_hash_table_iter_next(&piter, NULL, &pval)) {
        Toxirssi_Peer *cand = (Toxirssi_Peer *)pval;
        if (!cand->is_self) {
            bob_peer = cand;
            break;
        }
    }
    CHECK(bob_peer != NULL);
    const Tox_Group_Peer_Number bob_pid = bob_peer->peer_id;
    char real_bob_key[TOXIRSSI_PUBLIC_KEY_HEX_LEN + 1];
    memcpy(real_bob_key, bob_peer->key_hex, sizeof(real_bob_key));
    memset(bob_peer->key_hex, 'A', TOXIRSSI_PUBLIC_KEY_HEX_LEN);
    bob_peer->key_hex[TOXIRSSI_PUBLIC_KEY_HEX_LEN] = '\0';
    if (strcmp(bob_peer->key_hex, real_bob_key) == 0) {
        bob_peer->key_hex[0] = 'B';
    }
    bob_peer->kicker_name = g_strdup("stale");
    toxirssi_on_group_peer_join(alice->tox, ag->group_number, bob_pid, alice);
    bob_peer = (Toxirssi_Peer *)g_hash_table_lookup(ag->peers, GUINT_TO_POINTER(bob_pid));
    CHECK(bob_peer != NULL && strcmp(bob_peer->key_hex, real_bob_key) == 0);
    CHECK(bob_peer->kicker_name == NULL && g_hash_table_size(ag->channel->nicks) == 2);
    NICK_REC *bob_nr = nicklist_find_unique(CHANNEL(ag->channel), bob_peer->display_nick, bob_peer);
    CHECK(bob_nr != NULL && g_strcmp0(bob_nr->host, real_bob_key) == 0);

    /* Kicking removes the peer immediately on Alice and prints the notice to status (NULL). */
    char *bob_group_nick = g_strdup(bob_peer->display_nick);
    stub_clear_events();
    CHECK(toxirssi_group_kick(alice, ag, bob_group_nick));
    CHECK(g_hash_table_size(ag->peers) == 1 && g_hash_table_size(ag->channel->nicks) == 1);
    CHECK(stub_has_signal(alice, "message kick", bob_group_nick, "Alice"));
    g_free(bob_group_nick);
    for (int i = 0; i < 1000 && g_hash_table_size(bob->groups) > 0; ++i) {
        step_pair(alice, bob);
    }
    CHECK(g_hash_table_size(bob->groups) == 0);
    bool kick_notice_in_status = false;
    const GPtrArray *evs = stub_events();
    for (guint i = 0; i < evs->len; ++i) {
        const Stub_Event *e = (const Stub_Event *)g_ptr_array_index(evs, i);
        if (e->server == bob && e->formatnum == TOXTXT_NOTICE && e->a0 != NULL
            && strstr(e->a0, "You were kicked from #Lounge") != NULL && e->target == NULL) {
            kick_notice_in_status = true;
        }
    }
    CHECK(kick_notice_in_status);

    /* File transfer with a non-UTF-8 local filename and 4096-byte payload. */
    char *src_path = g_build_filename(tmpdir, "note-\xFF.bin", NULL);
    uint8_t payload[4096];
    for (size_t i = 0; i < sizeof(payload); ++i) {
        payload[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    }
    CHECK(g_file_set_contents(src_path, (const char *)payload, sizeof(payload), NULL));
    CHECK(toxirssi_ft_send(alice, b_hex, src_path) != 0);
    for (int i = 0; i < 1000 && g_hash_table_size(bob->xfers_by_id) == 0; ++i) {
        step_pair(alice, bob);
    }
    Toxirssi_Xfer *bx = (Toxirssi_Xfer *)g_hash_table_lookup(
        bob->xfers_by_id, GUINT_TO_POINTER(1));
    CHECK(bx != NULL && g_utf8_validate(bx->filename, -1, NULL));
    char *dst_path = g_build_filename(tmpdir, "received.bin", NULL);
    CHECK(toxirssi_ft_accept(bob, 1, dst_path));
    for (int i = 0; i < 1500; ++i) {
        step_pair(alice, bob);
        if (g_hash_table_size(bob->xfers_by_id) == 0
            && g_hash_table_size(alice->xfers_by_id) == 0) {
            break;
        }
    }
    CHECK(g_hash_table_size(bob->xfers_by_id) == 0);
    char *got = NULL;
    gsize got_len = 0;
    CHECK(g_file_get_contents(dst_path, &got, &got_len, NULL));
    CHECK(got_len == sizeof(payload) && memcmp(got, payload, sizeof(payload)) == 0);
    g_free(got);
    g_free(dst_path);

    /* Locally paused download stays paused when re-offered until /tox file resume. */
    const uint32_t ax2_id = toxirssi_ft_send(alice, b_hex, src_path);
    CHECK(ax2_id != 0);
    Toxirssi_Xfer *ax2 = (Toxirssi_Xfer *)g_hash_table_lookup(
        alice->xfers_by_id, GUINT_TO_POINTER(ax2_id));
    CHECK(ax2 != NULL && ax2->has_file_id);
    char *res_path = g_build_filename(tmpdir, "resumed.bin", NULL);
    Toxirssi_Xfer *bres = g_new0(Toxirssi_Xfer, 1);
    bres->id = 99;
    bres->dir = TOXIRSSI_XFER_RECV;
    bres->state = TOXIRSSI_XFER_WAITING_RESUME;
    bres->friend_number = 0;
    memcpy(bres->friend_pk, a_pk, TOX_PUBLIC_KEY_SIZE);
    memcpy(bres->file_id, ax2->file_id, TOX_FILE_ID_SIZE);
    bres->has_file_id = true;
    bres->paused_by_us = true;
    bres->file_size = sizeof(payload);
    bres->transferred = 10;
    bres->filename = g_strdup("resumed.bin");
    bres->local_path = g_strdup(res_path);
    bres->fp = fopen(res_path, "wb");
    CHECK(bres->fp != NULL && fwrite(payload, 1, 10, bres->fp) == 10);
    g_hash_table_insert(bob->xfers_by_id, GUINT_TO_POINTER(99), bres);

    stub_clear_events();
    for (int i = 0; i < 1000; ++i) {
        bres = (Toxirssi_Xfer *)g_hash_table_lookup(bob->xfers_by_id, GUINT_TO_POINTER(99));
        if (bres == NULL || bres->tox_active) {
            break;
        }
        step_pair(alice, bob);
    }
    CHECK(bres != NULL && bres->tox_active
        && bres->state == TOXIRSSI_XFER_PAUSED && bres->paused_by_us);
    CHECK(stub_has_format_containing(bob, TOXTXT_NOTICE, "still paused"));
    for (int i = 0; i < 5; ++i) {
        step_pair(alice, bob);
    }
    CHECK(ax2->state == TOXIRSSI_XFER_PENDING && bres->transferred == 10);
    CHECK(toxirssi_ft_resume(bob, 99));
    for (int i = 0; i < 1500; ++i) {
        step_pair(alice, bob);
        if (g_hash_table_size(bob->xfers_by_id) == 0
            && g_hash_table_size(alice->xfers_by_id) == 0) {
            break;
        }
    }
    CHECK(g_hash_table_size(bob->xfers_by_id) == 0);
    CHECK(g_file_get_contents(res_path, &got, &got_len, NULL));
    CHECK(got_len == sizeof(payload) && memcmp(got, payload, sizeof(payload)) == 0);
    g_free(got);
    g_free(res_path);
    g_free(src_path);

    /* Re-entrant server_disconnect() inside tox_iterate() must not UAF or crash. */
    g_disconnect_target = bob;
    g_reentrant_fired = false;
    g_left_tick_seen_during_iterate = false;
    signal_add_full("test", SIGNAL_PRIORITY_DEFAULT, "message private",
        sig_disconnect_on_bye, NULL);
    CHECK(toxirssi_friend_send(alice, b_hex, "bye-now", TOX_MESSAGE_TYPE_NORMAL));
    for (int i = 0; i < 500 && !g_reentrant_fired; ++i) {
        g_hash_table_add(bob->left_groups_tick, GUINT_TO_POINTER(99999));
        step_pair(alice, bob);
    }
    CHECK(g_reentrant_fired && g_left_tick_seen_during_iterate);
    CHECK(g_slist_find(servers, bob) == NULL);
    signal_remove_full("message private", sig_disconnect_on_bye, NULL);
    g_disconnect_target = NULL;

    server_disconnect(SERVER(alice));
    g_free(dl_dir);
}

int main(void)
{
    char *tmpdir = g_dir_make_tmp("toxirssi-test-XXXXXX", NULL);
    CHECK(tmpdir != NULL);

    test_hex_and_sanitize();
    test_names_reconcile();
    test_bootstrap_and_proxy();
    test_savedata(tmpdir);

    stub_init(tmpdir);
    tox_init();
    CHECK(stub_module_registered && stub_theme_registered);

    test_server_lifecycle_and_guards(tmpdir);
    test_stale_queries();
    test_print_reentrancy();
    test_group_guards();
    test_ft_guards(tmpdir);
    test_loopback_two_peers(tmpdir);

    /* tox_deinit must disable reconnect on both live and pending lookup servers. */
    TOX_SERVER_REC *live = toxirssi_connect_profile("deinit-live", NULL, NULL, "L", false, false);
    CHECK(toxirssi_server_alive(live));
    live->connection_lost = TRUE;
    live->no_reconnect = FALSE;
    stub_set_str("tox_proxy_type", "socks4");
    TOX_SERVER_REC *pend = toxirssi_connect_profile("deinit-pend", NULL, NULL, "P", false, false);
    CHECK(pend != NULL && g_slist_find(lookup_servers, pend) != NULL);
    pend->connection_lost = TRUE;
    pend->no_reconnect = FALSE;
    stub_set_str("tox_proxy_type", "none");
    stub_last_disconnected_no_reconnect = false;
    stub_last_connect_failed_no_reconnect = false;

    tox_deinit();
    CHECK(stub_last_disconnected_no_reconnect && stub_last_connect_failed_no_reconnect);
    CHECK(!stub_theme_registered);
    CHECK(servers == NULL && lookup_servers == NULL);
    stub_pump_main();
    stub_deinit();

    rm_rf(tmpdir);
    g_free(tmpdir);
    printf("toxirssi_test: all checks passed\n");
    return 0;
}
