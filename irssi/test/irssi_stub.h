/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef IRSSI_STUB_H
#define IRSSI_STUB_H

#include <stdbool.h>
#include <stddef.h>

#include <glib.h>

typedef struct Stub_Event {
    char *kind; /* Signal name or "fmt:<formatnum>". */
    void *server;
    char *target;
    char *a0;
    char *a1;
    char *a2;
    int level;
    int formatnum;
    bool stopped;
} Stub_Event;

typedef void (*Stub_Print_Hook)(
    void *server, const char *target, int formatnum, const char *a0);

extern int stub_dns_calls;
extern int stub_dns_cancelled;
extern int stub_dns_ip2host_calls;
extern bool stub_dns_auto_reply;
extern bool stub_last_signal_stopped;
extern bool stub_module_registered;
extern bool stub_theme_registered;
extern bool stub_last_connect_failed_no_reconnect;
extern bool stub_last_disconnected_no_reconnect;
extern char *stub_last_connect_failed_msg;
extern Stub_Print_Hook stub_print_hook;

void stub_init(const char *irssi_dir);
void stub_deinit(void);
void stub_set_str(const char *key, const char *val);
void stub_set_int(const char *key, int val);
void stub_set_bool(const char *key, bool val);
void stub_clear_events(void);
const GPtrArray *stub_events(void);
bool stub_has_format_containing(void *server, int formatnum, const char *needle);
bool stub_has_signal(void *server, const char *kind, const char *a0_needle, const char *a1_needle);
bool stub_has_cmd_option(const char *cmd, const char *opt);
void stub_dns_drop_all(void);
void stub_pump_main(void);

#endif /* IRSSI_STUB_H */
