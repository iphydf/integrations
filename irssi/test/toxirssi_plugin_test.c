/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _XOPEN_SOURCE 700

#include "toxirssi_check.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <glib.h>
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

static bool write_all(int fd, const char *s)
{
    size_t rem = strlen(s);
    while (rem > 0) {
        const ssize_t n = write(fd, s, rem);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        s += n;
        rem -= (size_t)n;
    }
    return true;
}

static void drain_pty(int master, GString *out, int timeout_ms)
{
    struct pollfd pfd = {master, POLLIN, 0};
    const int rc = poll(&pfd, 1, timeout_ms);
    if (rc <= 0) {
        return;
    }
    char buf[4096];
    for (;;) {
        const ssize_t n = read(master, buf, sizeof(buf));
        if (n > 0) {
            g_string_append_len(out, buf, (gssize)n);
        } else {
            break;
        }
    }
}

static size_t count_substr(const char *haystack, const char *needle)
{
    size_t count = 0;
    const size_t nlen = strlen(needle);
    const char *p = haystack;
    while ((p = strstr(p, needle)) != NULL) {
        ++count;
        p += nlen;
    }
    return count;
}

static bool wait_for_log_count(
    int master, pid_t pid, GString *pty_out, const char *log_path,
    const char *needle, size_t min_count, int timeout_ms)
{
    const gint64 deadline = g_get_monotonic_time() + (gint64)timeout_ms * 1000;
    while (g_get_monotonic_time() < deadline) {
        drain_pty(master, pty_out, 50);
        char *log = NULL;
        if (g_file_get_contents(log_path, &log, NULL, NULL)) {
            const bool found = count_substr(log, needle) >= min_count;
            g_free(log);
            if (found) {
                return true;
            }
        }
        int status = 0;
        if (waitpid(pid, &status, WNOHANG) == pid) {
            fprintf(stderr, "irssi exited early (status=%d) waiting for '%s'\n", status, needle);
            return false;
        }
    }
    return false;
}

static bool wait_for_log(
    int master, pid_t pid, GString *pty_out, const char *log_path,
    const char *needle, int timeout_ms)
{
    return wait_for_log_count(master, pid, pty_out, log_path, needle, 1, timeout_ms);
}

static bool parse_last_dht(const char *log_path, char dht_out[65], unsigned *port_out)
{
    char *log = NULL;
    if (!g_file_get_contents(log_path, &log, NULL, NULL)) {
        return false;
    }
    const char *last = NULL;
    const char *p = log;
    while ((p = strstr(p, "DHT: ")) != NULL) {
        last = p;
        p += 5;
    }
    bool ok = false;
    if (last != NULL && sscanf(last, "DHT: %64[0-9A-Fa-f] (UDP port %u)", dht_out, port_out) == 2
        && strlen(dht_out) == 64 && *port_out > 0 && *port_out <= 65535) {
        ok = true;
    }
    g_free(log);
    return ok;
}

static void send_cmd(int master, const char *cmd)
{
    char *line = g_strdup_printf("%s\r", cmd);
    CHECK(write_all(master, line));
    g_free(line);
}

static void require_in_log(const char *log, const char *pty, const char *needle)
{
    if (strstr(log, needle) == NULL) {
        fprintf(stderr, "Missing expected log text: '%s'\n--- LOG ---\n%s\n--- PTY ---\n%s\n",
            needle, log, pty);
        abort();
    }
}

static void forbid_in_text(const char *label, const char *text, const char *needle)
{
    if (strstr(text, needle) != NULL) {
        fprintf(stderr, "Unexpected %s text: '%s'\n--- %s ---\n%s\n", label, needle, label, text);
        abort();
    }
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <irssi-bin> <libtox.so>\n", argv[0]);
        return 2;
    }
    const char *irssi_bin = argv[1];
    const char *plugin_src = argv[2];

    char *tmpdir = g_dir_make_tmp("toxirssi-pty-XXXXXX", NULL);
    CHECK(tmpdir != NULL);
    char *moddir = g_build_filename(tmpdir, "modules", NULL);
    char *toxdir = g_build_filename(tmpdir, "tox", NULL);
    CHECK(g_mkdir_with_parents(moddir, 0700) == 0);
    CHECK(g_mkdir_with_parents(toxdir, 0700) == 0);

    /* Symlink libtox.so into <home>/modules so `/load tox` finds it and keeps $ORIGIN RPATH. */
    char *so_real = realpath(plugin_src, NULL);
    CHECK(so_real != NULL);
    char *so_dst = g_build_filename(moddir, "libtox.so", NULL);
    CHECK(symlink(so_real, so_dst) == 0);
    free(so_real);

    /* Pre-create an empty profile to verify it is never overwritten. */
    char *empty_path = g_build_filename(toxdir, "empty.tox", NULL);
    CHECK(g_file_set_contents(empty_path, "", 0, NULL));

    char *log_path = g_build_filename(tmpdir, "irssi.log", NULL);
    char *cfg_path = g_build_filename(tmpdir, "config", NULL);
    const char *cfg =
        "chatnets = { toxnet = { type = \"TOX\"; }; };\n"
        "settings = {\n"
        "  core = { real_name = \"Test\"; user_name = \"test\"; nick = \"testnick\"; };\n"
        "  \"fe-text\" = { paste_detect_time = \"0\"; };\n"
        "};\n";
    CHECK(g_file_set_contents(cfg_path, cfg, -1, NULL));

    char *startup_path = g_build_filename(tmpdir, "startup", NULL);
    char *startup = g_strdup_printf(
        "SET write_buffer_size 0\n"
        "SET paste_detect_time 0\n"
        "LOG OPEN %s ALL\n"
        "ECHO __READY__\n",
        log_path);
    CHECK(g_file_set_contents(startup_path, startup, -1, NULL));
    g_free(startup);

    const int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0);
    CHECK(grantpt(master) == 0);
    CHECK(unlockpt(master) == 0);
    const char *slave_name = ptsname(master);
    CHECK(slave_name != NULL);
    char *slave_copy = g_strdup(slave_name);

    struct winsize ws = {40, 160, 0, 0};
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(master);
        if (setsid() < 0) {
            _exit(120);
        }
        const int slave = open(slave_copy, O_RDWR);
        if (slave < 0) {
            _exit(121);
        }
#ifdef TIOCSCTTY
        (void)ioctl(slave, TIOCSCTTY, 0);
#endif
        (void)ioctl(slave, TIOCSWINSZ, &ws);
        dup2(slave, STDIN_FILENO);
        dup2(slave, STDOUT_FILENO);
        dup2(slave, STDERR_FILENO);
        if (slave > STDERR_FILENO) {
            close(slave);
        }
        setenv("TERM", "xterm", 1);
        setenv("HOME", tmpdir, 1);
        unsetenv("TMUX");
        char *home_arg = g_strdup_printf("--home=%s", tmpdir);
        char *const args[] = {(char *)irssi_bin, home_arg, (char *)"--noconnect", NULL};
        execv(irssi_bin, args);
        _exit(127);
    }
    g_free(slave_copy);

    const int flags = fcntl(master, F_GETFL, 0);
    (void)fcntl(master, F_SETFL, flags | O_NONBLOCK);

    GString *pty_out = g_string_new(NULL);
    if (!wait_for_log(master, pid, pty_out, log_path, "Irssi v", 10000)) {
        fprintf(stderr, "Timed out waiting for irssi startup.\nPTY:\n%s\n", pty_out->str);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return 1;
    }

    static const char *const cmds[] = {
        "/load tox",
        "/set tox_bootstrap_builtin OFF",
        "/set tox_local_discovery OFF",
        "/set tox_ipv6 OFF",
        "/server add -toxnet toxnet -nocap savedprof",
        "/server modify -toxnet toxnet savedprof",
        "/set tox_proxy_type socks4",
        "/tox connect badproxy",
        "/set tox_proxy_type none",
        "/tox connect empty",
        "/tox connect -nick Alice alice",
        "/tox id",
        "/tox nospam 1234ABCD",
        "/tox status busy coding",
        "/tox status",
        "/tox statusmsg",
        "/nick Alice2",
        "/nick",
        "/away brb",
        "/away",
        "/tox group create -password 012345678901234567890123456789012 TooLong",
        "/tox group create -password secret Lounge",
        "/tox group leave NonExistent",
        "/topic Hello %R%n world",
        "/topic",
        "/list",
        "/part",
        "/tox group list",
        "/tox group leave #Lounge bye",
        "/tox group create Saved",
        "/tox save",
        "/tox disconnect",
        "/tox connect -password nope alice",
        "/tox connect -nick DifferentNick alice",
        "/tox status",
        "/tox group list",
        "/tox id",
        "/echo __ALICE_READY__",
    };
    for (size_t i = 0; i < G_N_ELEMENTS(cmds); ++i) {
        send_cmd(master, cmds[i]);
        drain_pty(master, pty_out, 30);
    }

    /* Wait for deferred connect-failure idle callbacks and the reloaded alice ID. */
    bool done = wait_for_log(master, pid, pty_out, log_path, "__ALICE_READY__", 15000)
        && wait_for_log(master, pid, pty_out, log_path, "Unsupported tox_proxy_type 'socks4'", 5000)
        && wait_for_log(master, pid, pty_out, log_path, "Tox profile file is empty", 5000)
        && wait_for_log(master, pid, pty_out, log_path, "Tox profile is not encrypted", 5000);

    /* Bootstrap a second profile against alice so real Irssi runs "event connected" and /names. */
    char alice_dht[65] = {0};
    unsigned alice_port = 0;
    if (done && parse_last_dht(log_path, alice_dht, &alice_port)) {
        send_cmd(master, "/tox connect -nick Bob bob");
        send_cmd(master, "/window server bob");
        char *bs_cmd = g_strdup_printf("/tox bootstrap 127.0.0.1 %u %s", alice_port, alice_dht);
        send_cmd(master, bs_cmd);
        g_free(bs_cmd);
        done = wait_for_log_count(
            master, pid, pty_out, log_path, "Connected to Tox network (", 2, 15000);
        if (done) {
            send_cmd(master, "/nick");
            send_cmd(master, "/tox group create Room");
            send_cmd(master, "/names");
            send_cmd(master, "/part -leave");
            send_cmd(master, "/unload tox");
            send_cmd(master, "/echo __DONE__");
            done = wait_for_log(master, pid, pty_out, log_path, "__DONE__", 15000);
        }
    } else {
        done = false;
    }
    if (done) {
        char *close_cmd = g_strdup_printf("/log close %s", log_path);
        send_cmd(master, close_cmd);
        g_free(close_cmd);
        send_cmd(master, "/quit");
    } else {
        kill(pid, SIGKILL);
    }

    int status = 0;
    const gint64 exit_deadline = g_get_monotonic_time() + 10 * 1000 * 1000;
    bool exited = false;
    while (g_get_monotonic_time() < exit_deadline) {
        drain_pty(master, pty_out, 50);
        if (waitpid(pid, &status, WNOHANG) == pid) {
            exited = true;
            break;
        }
    }
    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    close(master);

    char *log = NULL;
    CHECK(g_file_get_contents(log_path, &log, NULL, NULL));
    if (!done || !exited || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "irssi run failed (done=%d exited=%d status=%d)\n--- LOG ---\n%s\n--- PTY ---\n%s\n",
            done, exited, status, log, pty_out->str);
        return 1;
    }

    require_in_log(log, pty_out->str, "Loaded module tox/core");
    require_in_log(log, pty_out->str, "Unsupported tox_proxy_type 'socks4'");
    require_in_log(log, pty_out->str, "Tox profile file is empty");
    require_in_log(log, pty_out->str, "Created new Tox profile");
    require_in_log(log, pty_out->str, "Tox ID: ");
    require_in_log(log, pty_out->str, "Nospam set to 1234ABCD.");
    require_in_log(log, pty_out->str, "Status: busy");
    require_in_log(log, pty_out->str, "Status message cleared.");
    require_in_log(log, pty_out->str, "Alice2");
    require_in_log(log, pty_out->str, "Your nick is Alice2.");
    require_in_log(log, pty_out->str, "You are now away: brb");
    require_in_log(log, pty_out->str, "You are no longer marked away.");
    require_in_log(log, pty_out->str, "Group password is too long (33 bytes; max 32).");
    require_in_log(log, pty_out->str, "Created private group #Lounge");
    require_in_log(log, pty_out->str, "Unknown or ambiguous Tox group 'NonExistent'");
    require_in_log(log, pty_out->str, "Hello %R%n world");
    require_in_log(log, pty_out->str, "Closed #Lounge (still a member");
    require_in_log(log, pty_out->str, "#Lounge [connected, private, closed]");
    require_in_log(log, pty_out->str, "Left group #Lounge.");
    require_in_log(log, pty_out->str, "Tox profile is not encrypted");
    require_in_log(log, pty_out->str, "Loaded Tox profile");
    require_in_log(log, pty_out->str, "#Saved [connecting, private, closed]");
    CHECK(count_substr(log, "Join to #Saved was synced") == 1);
    require_in_log(log, pty_out->str, "Connected to Tox network (");
    require_in_log(log, pty_out->str, "Your nick is Bob.");
    CHECK(count_substr(log, "[Users #Room]") >= 2);
    require_in_log(log, pty_out->str, "Left group #Room.");
    require_in_log(log, pty_out->str, "Unloaded module tox");

    forbid_in_text("log", log, "Error loading module");
    forbid_in_text("log", log, "Unknown command");
    forbid_in_text("log", log, "Not connected to server");
    forbid_in_text("log", log, "GLib-CRITICAL");
    forbid_in_text("log", log, "GLib-WARNING");
    forbid_in_text("pty", pty_out->str, "GLib-CRITICAL");
    forbid_in_text("pty", pty_out->str, "GLib-WARNING");

    /* Verify profile files on disk. */
    char *alice_path = g_build_filename(toxdir, "alice.tox", NULL);
    char *bad_path = g_build_filename(toxdir, "badproxy.tox", NULL);
    struct stat st;
    CHECK(stat(alice_path, &st) == 0 && st.st_size > 0 && (st.st_mode & 0777) == 0600);
    CHECK(!g_file_test(bad_path, G_FILE_TEST_EXISTS));
    CHECK(stat(empty_path, &st) == 0 && st.st_size == 0);

    g_free(alice_path);
    g_free(bad_path);
    g_free(log);
    g_string_free(pty_out, TRUE);
    g_free(startup_path);
    g_free(cfg_path);
    g_free(log_path);
    g_free(empty_path);
    g_free(so_dst);
    g_free(toxdir);
    g_free(moddir);
    rm_rf(tmpdir);
    g_free(tmpdir);
    printf("toxirssi_plugin_test: all checks passed\n");
    return 0;
}
