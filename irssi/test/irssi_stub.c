/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "irssi_stub.h"

#include "toxirssi.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

GSList *servers = NULL;
GSList *lookup_servers = NULL;
GSList *channels = NULL;
GSList *queries = NULL;
GSList *chat_protocols = NULL;
WINDOW_REC *active_win = NULL;

int stub_dns_calls = 0;
int stub_dns_cancelled = 0;
int stub_dns_ip2host_calls = 0;
bool stub_dns_auto_reply = false;
bool stub_last_signal_stopped = false;
bool stub_module_registered = false;
bool stub_theme_registered = false;
bool stub_last_connect_failed_no_reconnect = false;
bool stub_last_disconnected_no_reconnect = false;
char *stub_last_connect_failed_msg = NULL;
Stub_Print_Hook stub_print_hook = NULL;

static char *g_irssi_dir = NULL;
static GHashTable *g_uniq_ids = NULL;
static int g_next_uniq_id = 1;
static GHashTable *g_str_settings = NULL;
static GHashTable *g_int_settings = NULL;
static GHashTable *g_bool_settings = NULL;
static GHashTable *g_signals = NULL; /* char * -> GSList<Sig_Entry *> */
static GHashTable *g_cmd_opts = NULL; /* char * -> GHashTable<char *, gpointer(bool takes_arg)> */
static GHashTable *g_formats = NULL; /* char * -> FORMAT_REC * */
static GHashTable *g_dns_fds = NULL; /* GINT_TO_POINTER(pid) -> GINT_TO_POINTER(fd) */
static GPtrArray *g_events = NULL;
static bool g_stop_stack[32];
static int g_stop_depth = 0;
static int g_next_dns_pid = 40000;
static int g_next_tag_num = 1;
static MODULE_FILE_REC g_dummy_module;

typedef struct Sig_Entry {
    int priority;
    SIGNAL_FUNC func;
    void *user_data;
} Sig_Entry;

typedef struct Input_Wrap {
    GInputFunction func;
    void *data;
} Input_Wrap;

typedef struct Param_Alloc {
    GPtrArray *ptrs;
    GHashTable *opts;
} Param_Alloc;

static void stub_event_free(gpointer data)
{
    Stub_Event *e = (Stub_Event *)data;
    g_free(e->kind);
    g_free(e->target);
    g_free(e->a0);
    g_free(e->a1);
    g_free(e->a2);
    g_free(e);
}

static void record_event(
    const char *kind, void *server, const char *target,
    const char *a0, const char *a1, const char *a2,
    int level, int formatnum, bool stopped)
{
    if (g_events == NULL) {
        return;
    }
    Stub_Event *e = g_new0(Stub_Event, 1);
    e->kind = g_strdup(kind);
    e->server = server;
    e->target = g_strdup(target);
    e->a0 = g_strdup(a0);
    e->a1 = g_strdup(a1);
    e->a2 = g_strdup(a2);
    e->level = level;
    e->formatnum = formatnum;
    e->stopped = stopped;
    g_ptr_array_add(g_events, e);
}

static void sig_list_free(gpointer data)
{
    g_slist_free_full((GSList *)data, g_free);
}

static void proto_free(gpointer data)
{
    CHAT_PROTOCOL_REC *rec = (CHAT_PROTOCOL_REC *)data;
    g_free(rec->name);
    g_free(rec);
}

static void close_fd_val(gpointer data)
{
    const int fd = GPOINTER_TO_INT(data);
    if (fd >= 0) {
        close(fd);
    }
}

static void stub_sig_server_sendmsg(
    const void *a0, const void *a1, const void *a2,
    const void *a3, const void *a4, const void *a5)
{
    SERVER_REC *server = (SERVER_REC *)a0;
    if (server != NULL && server->send_message != NULL) {
        server->send_message(
            server, (const char *)a1, (const char *)a2, GPOINTER_TO_INT(a3));
    }
}

void stub_init(const char *irssi_dir)
{
    g_irssi_dir = g_strdup(irssi_dir);
    g_uniq_ids = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_str_settings = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_int_settings = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_bool_settings = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_signals = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, sig_list_free);
    g_cmd_opts = g_hash_table_new_full(
        g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_hash_table_destroy);
    g_formats = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_dns_fds = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, close_fd_val);
    g_events = g_ptr_array_new_with_free_func(stub_event_free);
    signal_add_full("core", SIGNAL_PRIORITY_DEFAULT, "server sendmsg",
        stub_sig_server_sendmsg, NULL);

    stub_set_str("nick", "tester");
    stub_set_str("user_name", "tester");
    stub_set_str("real_name", "Tester");
    stub_set_bool("use_proxy", false);
    stub_set_str("proxy_address", "");
    stub_set_int("proxy_port", 0);
    stub_set_str("proxy_string", "CONNECT %s:%d");
    stub_set_str("proxy_string_after", "");
    stub_set_str("proxy_password", "");

    stub_dns_calls = 0;
    stub_dns_cancelled = 0;
    stub_dns_ip2host_calls = 0;
    stub_dns_auto_reply = false;
    stub_last_signal_stopped = false;
    stub_module_registered = false;
    stub_theme_registered = false;
    stub_last_connect_failed_no_reconnect = false;
    stub_last_disconnected_no_reconnect = false;
    g_free(stub_last_connect_failed_msg);
    stub_last_connect_failed_msg = NULL;
    stub_print_hook = NULL;
}

void stub_deinit(void)
{
    while (queries != NULL) {
        query_destroy((QUERY_REC *)queries->data);
    }
    while (channels != NULL) {
        channel_destroy((CHANNEL_REC *)channels->data);
    }
    g_slist_free_full(chat_protocols, proto_free);
    chat_protocols = NULL;
    g_ptr_array_free(g_events, TRUE);
    g_events = NULL;
    g_hash_table_destroy(g_dns_fds);
    g_dns_fds = NULL;
    g_hash_table_destroy(g_formats);
    g_formats = NULL;
    g_hash_table_destroy(g_cmd_opts);
    g_cmd_opts = NULL;
    g_hash_table_destroy(g_signals);
    g_signals = NULL;
    g_hash_table_destroy(g_bool_settings);
    g_bool_settings = NULL;
    g_hash_table_destroy(g_int_settings);
    g_int_settings = NULL;
    g_hash_table_destroy(g_str_settings);
    g_str_settings = NULL;
    g_hash_table_destroy(g_uniq_ids);
    g_uniq_ids = NULL;
    g_free(g_irssi_dir);
    g_irssi_dir = NULL;
    g_free(stub_last_connect_failed_msg);
    stub_last_connect_failed_msg = NULL;
    stub_print_hook = NULL;
}

void stub_set_str(const char *key, const char *val)
{
    g_hash_table_replace(g_str_settings, g_strdup(key), g_strdup(val != NULL ? val : ""));
}

void stub_set_int(const char *key, int val)
{
    g_hash_table_replace(g_int_settings, g_strdup(key), GINT_TO_POINTER(val));
}

void stub_set_bool(const char *key, bool val)
{
    g_hash_table_replace(g_bool_settings, g_strdup(key), GINT_TO_POINTER(val ? 1 : 0));
}

void stub_clear_events(void)
{
    if (g_events != NULL) {
        g_ptr_array_set_size(g_events, 0);
    }
}

const GPtrArray *stub_events(void)
{
    return g_events;
}

bool stub_has_format_containing(void *server, int formatnum, const char *needle)
{
    for (guint i = 0; i < g_events->len; ++i) {
        const Stub_Event *e = (const Stub_Event *)g_ptr_array_index(g_events, i);
        if (e->formatnum != formatnum) {
            continue;
        }
        if (server != NULL && e->server != server) {
            continue;
        }
        if (needle == NULL
            || (e->a0 != NULL && strstr(e->a0, needle) != NULL)
            || (e->a1 != NULL && strstr(e->a1, needle) != NULL)
            || (e->a2 != NULL && strstr(e->a2, needle) != NULL)) {
            return true;
        }
    }
    return false;
}

bool stub_has_signal(void *server, const char *kind, const char *a0_needle, const char *a1_needle)
{
    for (guint i = 0; i < g_events->len; ++i) {
        const Stub_Event *e = (const Stub_Event *)g_ptr_array_index(g_events, i);
        if (e->formatnum >= 0 || g_strcmp0(e->kind, kind) != 0) {
            continue;
        }
        if (server != NULL && e->server != server) {
            continue;
        }
        if (a0_needle != NULL && (e->a0 == NULL || strstr(e->a0, a0_needle) == NULL)) {
            continue;
        }
        if (a1_needle != NULL && (e->a1 == NULL || strstr(e->a1, a1_needle) == NULL)) {
            continue;
        }
        return true;
    }
    return false;
}

bool stub_has_cmd_option(const char *cmd, const char *opt)
{
    GHashTable *tbl = (GHashTable *)g_hash_table_lookup(g_cmd_opts, cmd);
    return tbl != NULL && g_hash_table_contains(tbl, opt);
}

void stub_dns_drop_all(void)
{
    if (g_dns_fds != NULL) {
        g_hash_table_remove_all(g_dns_fds);
    }
}

void stub_pump_main(void)
{
    for (int i = 0; i < 64 && g_main_context_pending(NULL); ++i) {
        g_main_context_iteration(NULL, FALSE);
    }
}

/* --- Module & protocol stubs --- */

int module_get_uniq_id_str(const char *module, const char *id)
{
    char *key = g_strdup_printf("%s:%s", module, id);
    gpointer cur = g_hash_table_lookup(g_uniq_ids, key);
    if (cur != NULL) {
        g_free(key);
        return GPOINTER_TO_INT(cur);
    }
    const int val = g_next_uniq_id++;
    g_hash_table_insert(g_uniq_ids, key, GINT_TO_POINTER(val));
    return val;
}

int module_get_uniq_id(const char *module, int id)
{
    char buf[32];
    g_snprintf(buf, sizeof(buf), "%d", id);
    return module_get_uniq_id_str(module, buf);
}

void *module_check_cast(void *object, int type_pos, const char *id)
{
    if (object == NULL) {
        return NULL;
    }
    const int want = module_get_uniq_id(id, 0);
    return G_STRUCT_MEMBER(int, object, type_pos) == want ? object : NULL;
}

void *module_check_cast_module(void *object, int type_pos, const char *module, const char *id)
{
    if (object == NULL) {
        return NULL;
    }
    const int want = module_get_uniq_id_str(module, id);
    return G_STRUCT_MEMBER(int, object, type_pos) == want ? object : NULL;
}

MODULE_FILE_REC *module_register_full(
    const char *name, const char *submodule, const char *defined_module_name)
{
    if (g_strcmp0(name, "tox") == 0 && g_strcmp0(submodule, "core") == 0) {
        stub_module_registered = true;
    }
    return &g_dummy_module;
}

void *chat_protocol_check_cast(void *object, int type_pos, const char *id)
{
    if (object == NULL) {
        return NULL;
    }
    return chat_protocol_lookup(id) == G_STRUCT_MEMBER(int, object, type_pos) ? object : NULL;
}

CHAT_PROTOCOL_REC *chat_protocol_find(const char *name)
{
    for (GSList *it = chat_protocols; it != NULL; it = it->next) {
        CHAT_PROTOCOL_REC *rec = (CHAT_PROTOCOL_REC *)it->data;
        if (g_ascii_strcasecmp(rec->name, name) == 0) {
            return rec;
        }
    }
    return NULL;
}

CHAT_PROTOCOL_REC *chat_protocol_find_id(int id)
{
    for (GSList *it = chat_protocols; it != NULL; it = it->next) {
        CHAT_PROTOCOL_REC *rec = (CHAT_PROTOCOL_REC *)it->data;
        if (rec->id == id) {
            return rec;
        }
    }
    return NULL;
}

int chat_protocol_lookup(const char *name)
{
    CHAT_PROTOCOL_REC *rec = chat_protocol_find(name);
    return rec != NULL ? rec->id : -1;
}

CHAT_PROTOCOL_REC *chat_protocol_register(CHAT_PROTOCOL_REC *rec)
{
    CHAT_PROTOCOL_REC *newrec = chat_protocol_find(rec->name);
    if (newrec == NULL) {
        newrec = g_new0(CHAT_PROTOCOL_REC, 1);
        chat_protocols = g_slist_append(chat_protocols, newrec);
    } else {
        g_free(newrec->name);
    }
    memcpy(newrec, rec, sizeof(*newrec));
    newrec->id = module_get_uniq_id_str("PROTOCOL", rec->name);
    newrec->name = g_strdup(rec->name);
    return newrec;
}

void chat_protocol_unregister(const char *name)
{
    CHAT_PROTOCOL_REC *rec = chat_protocol_find(name);
    if (rec != NULL) {
        chat_protocols = g_slist_remove(chat_protocols, rec);
        proto_free(rec);
    }
}

/* --- Settings stubs --- */

void settings_add_str_module(const char *m, const char *s, const char *key, const char *def)
{
    if (!g_hash_table_contains(g_str_settings, key)) {
        stub_set_str(key, def);
    }
}

void settings_add_int_module(const char *m, const char *s, const char *key, int def)
{
    if (!g_hash_table_contains(g_int_settings, key)) {
        stub_set_int(key, def);
    }
}

void settings_add_bool_module(const char *m, const char *s, const char *key, int def)
{
    if (!g_hash_table_contains(g_bool_settings, key)) {
        stub_set_bool(key, def != 0);
    }
}

const char *settings_get_str(const char *key)
{
    const char *v = (const char *)g_hash_table_lookup(g_str_settings, key);
    return v != NULL ? v : "";
}

int settings_get_int(const char *key)
{
    return GPOINTER_TO_INT(g_hash_table_lookup(g_int_settings, key));
}

int settings_get_bool(const char *key)
{
    return GPOINTER_TO_INT(g_hash_table_lookup(g_bool_settings, key));
}

/* --- Signal stubs --- */

static gint compare_sig(gconstpointer a, gconstpointer b)
{
    const Sig_Entry *sa = (const Sig_Entry *)a;
    const Sig_Entry *sb = (const Sig_Entry *)b;
    return sa->priority < sb->priority ? -1 : (sa->priority > sb->priority ? 1 : 0);
}

void signal_add_full(
    const char *module, int priority, const char *signal, SIGNAL_FUNC func, void *user_data)
{
    Sig_Entry *e = g_new0(Sig_Entry, 1);
    e->priority = priority;
    e->func = func;
    e->user_data = user_data;
    gpointer orig_key = NULL;
    gpointer val = NULL;
    GSList *list = NULL;
    if (g_hash_table_lookup_extended(g_signals, signal, &orig_key, &val)) {
        list = (GSList *)val;
        g_hash_table_steal(g_signals, signal);
    } else {
        orig_key = g_strdup(signal);
    }
    list = g_slist_insert_sorted(list, e, compare_sig);
    g_hash_table_insert(g_signals, orig_key, list);
}

void signal_remove_full(const char *signal, SIGNAL_FUNC func, void *user_data)
{
    gpointer orig_key = NULL;
    gpointer val = NULL;
    if (!g_hash_table_lookup_extended(g_signals, signal, &orig_key, &val)) {
        return;
    }
    GSList *list = (GSList *)val;
    for (GSList *it = list; it != NULL; it = it->next) {
        Sig_Entry *e = (Sig_Entry *)it->data;
        if (e->func == func && e->user_data == user_data) {
            list = g_slist_delete_link(list, it);
            g_free(e);
            break;
        }
    }
    g_hash_table_steal(g_signals, signal);
    if (list != NULL) {
        g_hash_table_insert(g_signals, orig_key, list);
    } else {
        g_free(orig_key);
    }
}

void signal_stop(void)
{
    if (g_stop_depth > 0) {
        g_stop_stack[g_stop_depth - 1] = true;
    }
}

int signal_emit(const char *signal, int params, ...)
{
    const void *args[6] = {NULL, NULL, NULL, NULL, NULL, NULL};
    va_list ap;
    va_start(ap, params);
    for (int i = 0; i < params && i < 6; ++i) {
        args[i] = va_arg(ap, const void *);
    }
    va_end(ap);

    if (strcmp(signal, "chat protocol deinit") == 0 && args[0] != NULL) {
        const CHAT_PROTOCOL_REC *proto = (const CHAT_PROTOCOL_REC *)args[0];
        GSList *lists[2] = {g_slist_copy(servers), g_slist_copy(lookup_servers)};
        for (int i = 0; i < 2; ++i) {
            for (GSList *it = lists[i]; it != NULL; it = it->next) {
                SERVER_REC *s = (SERVER_REC *)it->data;
                if (s->chat_type == proto->id) {
                    server_disconnect(s);
                }
            }
            g_slist_free(lists[i]);
        }
    }

    const int depth = g_stop_depth++;
    g_stop_stack[depth] = false;

    GSList *list = (GSList *)g_hash_table_lookup(g_signals, signal);
    GSList *funcs = NULL;
    for (GSList *it = list; it != NULL; it = it->next) {
        funcs = g_slist_append(funcs, ((Sig_Entry *)it->data)->func);
    }
    int emitted = 0;
    for (GSList *it = funcs; it != NULL && !g_stop_stack[depth]; it = it->next) {
        SIGNAL_FUNC fn = (SIGNAL_FUNC)it->data;
        fn(args[0], args[1], args[2], args[3], args[4], args[5]);
        emitted = 1;
    }
    g_slist_free(funcs);

    const bool stopped = g_stop_stack[depth];
    --g_stop_depth;
    stub_last_signal_stopped = stopped;

    if (strcmp(signal, "message private") == 0) {
        record_event(signal, (void *)args[0], (const char *)args[2],
            (const char *)args[1], (const char *)args[2], (const char *)args[3], 0, -1, stopped);
    } else if (strcmp(signal, "message public") == 0) {
        record_event(signal, (void *)args[0], (const char *)args[4],
            (const char *)args[1], (const char *)args[2], (const char *)args[4], 0, -1, stopped);
    } else if (strcmp(signal, "message topic") == 0) {
        record_event(signal, (void *)args[0], (const char *)args[1],
            (const char *)args[2], (const char *)args[3], NULL, 0, -1, stopped);
    } else if (strcmp(signal, "message join") == 0 || strcmp(signal, "message part") == 0
        || strcmp(signal, "message kick") == 0) {
        record_event(signal, (void *)args[0], (const char *)args[1],
            (const char *)args[2], (const char *)args[3], NULL, 0, -1, stopped);
    } else if (strcmp(signal, "event connected") == 0 || strcmp(signal, "away mode changed") == 0) {
        record_event(signal, (void *)args[0], NULL, NULL, NULL, NULL, 0, -1, stopped);
    } else if (strcmp(signal, "message own_private") == 0
        || strcmp(signal, "message own_public") == 0) {
        record_event(signal, (void *)args[0], (const char *)args[2],
            (const char *)args[1], (const char *)args[2], NULL, 0, -1, stopped);
    } else if (strcmp(signal, "nick mode changed") == 0 && args[0] != NULL && args[1] != NULL) {
        const CHANNEL_REC *c = (const CHANNEL_REC *)args[0];
        const NICK_REC *n = (const NICK_REC *)args[1];
        record_event(signal, c->server, c->visible_name,
            n->nick, (const char *)args[3], (const char *)args[4], 0, -1, stopped);
    }
    return emitted;
}

/* --- Command stubs --- */

void command_bind_full(
    const char *module, int priority, const char *cmd, int protocol,
    const char *category, SIGNAL_FUNC func, void *user_data)
{
    if (func == NULL) {
        return;
    }
    char *sig = g_strconcat("command ", cmd, NULL);
    signal_add_full(module, priority, sig, func, user_data);
    g_free(sig);
}

void command_unbind_full(const char *cmd, SIGNAL_FUNC func, void *user_data)
{
    char *sig = g_strconcat("command ", cmd, NULL);
    signal_remove_full(sig, func, user_data);
    g_free(sig);
}

void command_set_options_module(const char *module, const char *cmd, const char *options)
{
    GHashTable *tbl = (GHashTable *)g_hash_table_lookup(g_cmd_opts, cmd);
    if (tbl == NULL) {
        tbl = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        g_hash_table_insert(g_cmd_opts, g_strdup(cmd), tbl);
    }
    char **parts = g_strsplit(options, " ", -1);
    for (size_t i = 0; parts[i] != NULL; ++i) {
        const char *p = parts[i];
        if (p[0] == '\0') {
            continue;
        }
        bool takes_arg = false;
        if (p[0] == '+' || p[0] == '-') {
            takes_arg = true;
            ++p;
        } else if (p[0] == '!' || p[0] == '@') {
            ++p;
        }
        g_hash_table_replace(tbl, g_strdup(p), GINT_TO_POINTER(takes_arg ? 1 : 0));
    }
    g_strfreev(parts);
}

void command_runsub(const char *cmd, const char *data, void *server, void *item)
{
    while (*data != '\0' && g_ascii_isspace(*data)) {
        ++data;
    }
    const char *end = data;
    while (*end != '\0' && !g_ascii_isspace(*end)) {
        ++end;
    }
    char *sub = g_ascii_strdown(data, (gssize)(end - data));
    while (*end != '\0' && g_ascii_isspace(*end)) {
        ++end;
    }
    char *sig = g_strdup_printf("command %s %s", cmd, sub);
    signal_emit(sig, 3, end, server, item);
    g_free(sig);
    g_free(sub);
}

static char *next_token(const char **pp)
{
    const char *p = *pp;
    while (*p != '\0' && g_ascii_isspace(*p)) {
        ++p;
    }
    const char *start = p;
    while (*p != '\0' && !g_ascii_isspace(*p)) {
        ++p;
    }
    char *tok = g_strndup(start, (gsize)(p - start));
    while (*p != '\0' && g_ascii_isspace(*p)) {
        ++p;
    }
    *pp = p;
    return tok;
}

int cmd_get_params(const char *data, gpointer *free_me, int count, ...)
{
    Param_Alloc *alloc = g_new0(Param_Alloc, 1);
    alloc->ptrs = g_ptr_array_new_with_free_func(g_free);
    *free_me = alloc;

    va_list ap;
    va_start(ap, count);

    WI_ITEM_REC *item = NULL;
    if (count & PARAM_FLAG_OPTCHAN) {
        item = va_arg(ap, WI_ITEM_REC *);
    }

    const char *p = data != NULL ? data : "";
    if (count & PARAM_FLAG_OPTIONS) {
        const char *cmd = va_arg(ap, const char *);
        GHashTable **opt_out = va_arg(ap, GHashTable **);
        GHashTable *spec = (GHashTable *)g_hash_table_lookup(g_cmd_opts, cmd);
        alloc->opts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        *opt_out = alloc->opts;

        while (*p != '\0') {
            while (*p != '\0' && g_ascii_isspace(*p)) {
                ++p;
            }
            if (*p != '-' || p[1] == '\0') {
                break;
            }
            char *tok = next_token(&p);
            const char *name = tok + 1;
            const bool takes_arg = spec != NULL
                && GPOINTER_TO_INT(g_hash_table_lookup(spec, name)) != 0;
            char *val = takes_arg ? next_token(&p) : g_strdup("");
            g_hash_table_replace(alloc->opts, g_strdup(name), val);
            g_free(tok);
        }
    }

    const int n = PARAM_WITHOUT_FLAGS(count);
    for (int i = 0; i < n; ++i) {
        char **out = va_arg(ap, char **);
        char *val = NULL;
        if (i == 0 && (count & PARAM_FLAG_OPTCHAN)) {
            while (*p != '\0' && g_ascii_isspace(*p)) {
                ++p;
            }
            if (*p == '#' || (*p == '*' && (p[1] == '\0' || g_ascii_isspace(p[1])))) {
                val = next_token(&p);
            } else {
                val = g_strdup(IS_CHANNEL(item) ? item->name : "");
            }
        } else if (i == n - 1 && (count & PARAM_FLAG_GETREST)) {
            while (*p != '\0' && g_ascii_isspace(*p)) {
                ++p;
            }
            val = g_strdup(p);
            if (count & PARAM_FLAG_STRIP_TRAILING_WS) {
                g_strchomp(val);
            }
            p += strlen(p);
        } else {
            val = next_token(&p);
        }
        g_ptr_array_add(alloc->ptrs, val);
        *out = val;
    }
    va_end(ap);
    return TRUE;
}

void cmd_params_free(void *free_me)
{
    Param_Alloc *alloc = (Param_Alloc *)free_me;
    if (alloc == NULL) {
        return;
    }
    if (alloc->opts != NULL) {
        g_hash_table_destroy(alloc->opts);
    }
    g_ptr_array_free(alloc->ptrs, TRUE);
    g_free(alloc);
}

/* --- Server stubs --- */

RAWLOG_REC *rawlog_create(void)
{
    return g_new0(RAWLOG_REC, 1);
}

void rawlog_destroy(RAWLOG_REC *rawlog)
{
    g_free(rawlog);
}

void server_connect_ref(SERVER_CONNECT_REC *conn)
{
    conn->refcount++;
}

void server_connect_unref(SERVER_CONNECT_REC *conn)
{
    if (--conn->refcount > 0) {
        return;
    }
    CHAT_PROTOCOL_REC *proto = chat_protocol_find_id(conn->chat_type);
    if (proto != NULL && proto->destroy_server_connect != NULL) {
        proto->destroy_server_connect(conn);
    }
    g_free(conn->proxy);
    g_free(conn->proxy_string);
    g_free(conn->proxy_string_after);
    g_free(conn->proxy_password);
    g_free(conn->tag);
    g_free(conn->address);
    g_free(conn->chatnet);
    g_free(conn->password);
    g_free(conn->nick);
    g_free(conn->username);
    g_free(conn->realname);
    conn->type = 0;
    g_free(conn);
}

void server_connect_init(SERVER_REC *server)
{
    g_return_if_fail(server != NULL);
    MODULE_DATA_INIT(server);
    server->type = module_get_uniq_id("SERVER", 0);
    server_ref(server);
    server->nick = g_strdup(server->connrec->nick);
    server->tag = g_strdup_printf("%s-%d", server->connrec->address, g_next_tag_num++);
    server->connect_tag = -1;
}

SERVER_REC *server_connect(SERVER_CONNECT_REC *conn)
{
    CHAT_PROTOCOL_REC *proto = chat_protocol_find_id(conn->chat_type);
    SERVER_REC *server = proto->server_init_connect(conn);
    proto->server_connect(server);
    return server;
}

void server_connect_finished(SERVER_REC *server)
{
    server->connect_time = time(NULL);
    servers = g_slist_append(servers, server);
    signal_emit("server connected", 1, server);
}

void server_connect_failed(SERVER_REC *server, const char *msg)
{
    lookup_servers = g_slist_remove(lookup_servers, server);
    stub_last_connect_failed_no_reconnect = (server->no_reconnect != 0);
    g_free(stub_last_connect_failed_msg);
    stub_last_connect_failed_msg = g_strdup(msg);
    signal_emit("server connect failed", 2, server, msg);
    if (server->connect_tag != -1) {
        g_source_remove((guint)server->connect_tag);
        server->connect_tag = -1;
    }
    server_unref(server);
}

void server_disconnect(SERVER_REC *server)
{
    if (server->disconnected) {
        return;
    }
    if (server->connect_tag != -1) {
        if (server->connect_pid != -1) {
            net_disconnect_nonblock(server->connect_pid);
        }
        server_connect_failed(server, NULL);
        return;
    }
    servers = g_slist_remove(servers, server);
    server->disconnected = TRUE;
    stub_last_disconnected_no_reconnect = (server->no_reconnect != 0);
    signal_emit("server disconnected", 1, server);
    server_unref(server);
}

void server_ref(SERVER_REC *server)
{
    server->refcount++;
}

int server_unref(SERVER_REC *server)
{
    if (--server->refcount > 0) {
        return TRUE;
    }
    while (server->channels != NULL) {
        channel_destroy((CHANNEL_REC *)server->channels->data);
    }
    while (server->queries != NULL) {
        query_change_server((QUERY_REC *)server->queries->data, NULL);
    }
    if (server->disconnected) {
        signal_emit("server destroyed", 1, server);
    }
    MODULE_DATA_DEINIT(server);
    server_connect_unref(server->connrec);
    if (server->rawlog != NULL) {
        rawlog_destroy(server->rawlog);
    }
    g_free(server->version);
    g_free(server->away_reason);
    g_free(server->nick);
    g_free(server->tag);
    server->type = 0;
    g_free(server);
    return FALSE;
}

SERVER_REC *server_find_tag(const char *tag)
{
    for (GSList *it = servers; it != NULL; it = it->next) {
        SERVER_REC *s = (SERVER_REC *)it->data;
        if (g_ascii_strcasecmp(s->tag, tag) == 0) {
            return s;
        }
    }
    return NULL;
}

void server_change_nick(SERVER_REC *server, const char *nick)
{
    g_free(server->nick);
    server->nick = g_strdup(nick);
    signal_emit("server nick changed", 1, server);
}

/* --- Channel, query, and nicklist stubs --- */

static char *stub_get_join_data(CHANNEL_REC *channel)
{
    return g_strdup(channel->name);
}

static const char *stub_item_get_target(WI_ITEM_REC *item)
{
    return item->name;
}

static void stub_channel_destroy_wi(WI_ITEM_REC *item)
{
    channel_destroy((CHANNEL_REC *)item);
}

static void stub_query_destroy_wi(WI_ITEM_REC *item)
{
    query_destroy((QUERY_REC *)item);
}

static void free_nick_rec(NICK_REC *n)
{
    g_free(n->nick);
    g_free(n->host);
    g_free(n->realname);
    g_free(n->account);
    g_free(n);
}

void channel_init(
    CHANNEL_REC *channel, SERVER_REC *server,
    const char *name, const char *visible_name, int automatic)
{
    MODULE_DATA_INIT(channel);
    channel->type = module_get_uniq_id_str("WINDOW ITEM TYPE", "CHANNEL");
    channel->destroy = stub_channel_destroy_wi;
    channel->get_target = stub_item_get_target;
    channel->get_join_data = stub_get_join_data;
    channel->chat_type = server->chat_type;
    channel->server = server;
    channel->name = g_strdup(name);
    channel->visible_name = g_strdup(visible_name != NULL ? visible_name : name);
    channel->mode = g_strdup("");
    channel->nicks = g_hash_table_new(g_str_hash, g_str_equal);
    channels = g_slist_append(channels, channel);
    server->channels = g_slist_append(server->channels, channel);
    signal_emit("channel created", 2, channel, GINT_TO_POINTER(automatic));
}

void channel_destroy(CHANNEL_REC *channel)
{
    if (channel->destroying) {
        return;
    }
    channel->destroying = TRUE;
    channels = g_slist_remove(channels, channel);
    channel->server->channels = g_slist_remove(channel->server->channels, channel);
    signal_emit("channel destroyed", 1, channel);
    if (channel->nicks != NULL) {
        GList *vals = g_hash_table_get_values(channel->nicks);
        g_hash_table_destroy(channel->nicks);
        channel->nicks = NULL;
        for (GList *it = vals; it != NULL; it = it->next) {
            NICK_REC *n = (NICK_REC *)it->data;
            while (n != NULL) {
                NICK_REC *next = n->next;
                free_nick_rec(n);
                n = next;
            }
        }
        g_list_free(vals);
    }
    MODULE_DATA_DEINIT(channel);
    g_free(channel->topic);
    g_free(channel->topic_by);
    g_free(channel->mode);
    g_free(channel->name);
    g_free(channel->visible_name);
    channel->type = 0;
    g_free(channel);
}

void channel_change_visible_name(CHANNEL_REC *channel, const char *name)
{
    g_free(channel->visible_name);
    channel->visible_name = g_strdup(name);
}

void query_init(QUERY_REC *query, int automatic)
{
    MODULE_DATA_INIT(query);
    query->type = module_get_uniq_id_str("WINDOW ITEM TYPE", "QUERY");
    query->destroy = stub_query_destroy_wi;
    query->get_target = stub_item_get_target;
    query->visible_name = g_strdup(query->name);
    queries = g_slist_append(queries, query);
    if (query->server_tag != NULL) {
        query->server = server_find_tag(query->server_tag);
        if (query->server != NULL) {
            query->server->queries = g_slist_append(query->server->queries, query);
        }
    }
    signal_emit("query created", 2, query, GINT_TO_POINTER(automatic));
}

void query_destroy(QUERY_REC *query)
{
    if (query->destroying) {
        return;
    }
    query->destroying = TRUE;
    queries = g_slist_remove(queries, query);
    if (query->server != NULL) {
        query->server->queries = g_slist_remove(query->server->queries, query);
    }
    MODULE_DATA_DEINIT(query);
    g_free(query->server_tag);
    g_free(query->address);
    g_free(query->visible_name);
    g_free(query->name);
    query->type = 0;
    g_free(query);
}

void query_change_nick(QUERY_REC *query, const char *nick)
{
    g_free(query->name);
    query->name = g_strdup(nick);
    g_free(query->visible_name);
    query->visible_name = g_strdup(nick);
}

void query_change_address(QUERY_REC *query, const char *address)
{
    g_free(query->address);
    query->address = g_strdup(address);
}

void query_change_server(QUERY_REC *query, SERVER_REC *server)
{
    if (query->server != NULL) {
        query->server->queries = g_slist_remove(query->server->queries, query);
    }
    query->server = server;
    if (server != NULL) {
        server->queries = g_slist_append(server->queries, query);
    }
    signal_emit("query server changed", 1, query);
}

QUERY_REC *privmsg_get_query(SERVER_REC *server, const char *nick, int own, int level)
{
    QUERY_REC *q = server->query_find_func != NULL
        ? server->query_find_func(server, nick)
        : NULL;
    if (q == NULL) {
        CHAT_PROTOCOL_REC *proto = chat_protocol_find_id(server->chat_type);
        q = proto->query_create(server->tag, nick, TRUE);
    }
    return q;
}

static void nick_hash_add(CHANNEL_REC *channel, NICK_REC *nick)
{
    nick->next = NULL;
    NICK_REC *head = (NICK_REC *)g_hash_table_lookup(channel->nicks, nick->nick);
    if (head == NULL) {
        g_hash_table_insert(channel->nicks, nick->nick, nick);
    } else {
        while (head->next != NULL) {
            head = head->next;
        }
        head->next = nick;
    }
}

static void nick_hash_remove(CHANNEL_REC *channel, NICK_REC *nick)
{
    NICK_REC *head = (NICK_REC *)g_hash_table_lookup(channel->nicks, nick->nick);
    if (head == NULL) {
        return;
    }
    NICK_REC *newhead = head;
    if (head == nick) {
        newhead = nick->next;
    } else {
        while (head->next != NULL && head->next != nick) {
            head = head->next;
        }
        if (head->next == nick) {
            head->next = nick->next;
        }
    }
    g_hash_table_remove(channel->nicks, nick->nick);
    if (newhead != NULL) {
        g_hash_table_insert(channel->nicks, newhead->nick, newhead);
    }
}

void nicklist_insert(CHANNEL_REC *channel, NICK_REC *nick)
{
    nick->type = module_get_uniq_id("NICK", 0);
    nick->chat_type = channel->chat_type;
    nick_hash_add(channel, nick);
}

void nicklist_remove(CHANNEL_REC *channel, NICK_REC *nick)
{
    nick_hash_remove(channel, nick);
    if (channel->ownnick == nick) {
        channel->ownnick = NULL;
    }
    free_nick_rec(nick);
}

NICK_REC *nicklist_find_unique(CHANNEL_REC *channel, const char *nick, void *id)
{
    GHashTableIter iter;
    gpointer val = NULL;
    g_hash_table_iter_init(&iter, channel->nicks);
    while (g_hash_table_iter_next(&iter, NULL, &val)) {
        for (NICK_REC *n = (NICK_REC *)val; n != NULL; n = n->next) {
            if (n->unique_id == id) {
                return n;
            }
        }
    }
    return NULL;
}

void nicklist_rename_unique(
    SERVER_REC *server, void *old_id, const char *old_nick, void *new_id, const char *new_nick)
{
    for (GSList *it = server->channels; it != NULL; it = it->next) {
        CHANNEL_REC *c = (CHANNEL_REC *)it->data;
        NICK_REC *n = nicklist_find_unique(c, old_nick, old_id);
        if (n != NULL) {
            nick_hash_remove(c, n);
            n->unique_id = new_id;
            g_free(n->nick);
            n->nick = g_strdup(new_nick);
            nick_hash_add(c, n);
        }
    }
}

void nicklist_set_host(CHANNEL_REC *channel, NICK_REC *nick, const char *host)
{
    (void)channel;
    g_free(nick->host);
    nick->host = g_strdup(host);
}

void nicklist_set_own(CHANNEL_REC *channel, NICK_REC *nick)
{
    channel->ownnick = nick;
}

/* --- Window & theme stubs --- */

int window_item_is_active(WI_ITEM_REC *item)
{
    return item != NULL ? TRUE : FALSE;
}

void window_set_active(WINDOW_REC *window)
{
    active_win = window;
}

void window_item_set_active(WINDOW_REC *window, WI_ITEM_REC *item)
{
    (void)window;
    (void)item;
}

void theme_register_module(const char *module, FORMAT_REC *formats)
{
    g_hash_table_replace(g_formats, g_strdup(module), formats);
    stub_theme_registered = true;
}

void theme_unregister_module(const char *module)
{
    g_hash_table_remove(g_formats, module);
    stub_theme_registered = false;
}

void printformat_module(
    const char *module, void *server, const char *target, int level, int formatnum, ...)
{
    if (server != NULL) {
        g_return_if_fail(IS_SERVER(server));
    }
    FORMAT_REC *fmts = (FORMAT_REC *)g_hash_table_lookup(g_formats, module);
    const int nparams = fmts != NULL ? fmts[formatnum].params : 0;
    const char *args[3] = {NULL, NULL, NULL};
    va_list ap;
    va_start(ap, formatnum);
    for (int i = 0; i < nparams && i < 3; ++i) {
        args[i] = va_arg(ap, const char *);
    }
    va_end(ap);
    char kind[32];
    g_snprintf(kind, sizeof(kind), "fmt:%d", formatnum);
    record_event(kind, server, target, args[0], args[1], args[2], level, formatnum, false);
    if (stub_print_hook != NULL) {
        stub_print_hook(server, target, formatnum, args[0]);
    }
}

/* --- Path & non-blocking DNS stubs --- */

const char *get_irssi_dir(void)
{
    return g_irssi_dir;
}

char *convert_home(const char *path)
{
    if (path != NULL && path[0] == '~' && (path[1] == '/' || path[1] == '\0')) {
        return g_strconcat(g_irssi_dir, path + 1, NULL);
    }
    return g_strdup(path);
}

GIOChannel *i_io_channel_new(int handle)
{
    GIOChannel *ch = g_io_channel_unix_new(handle);
    g_io_channel_set_encoding(ch, NULL, NULL);
    g_io_channel_set_buffered(ch, FALSE);
    return ch;
}

static gboolean io_watch_cb(GIOChannel *source, GIOCondition cond, gpointer user_data)
{
    (void)cond;
    Input_Wrap *w = (Input_Wrap *)user_data;
    w->func(w->data, source, I_INPUT_READ);
    return FALSE;
}

int i_input_add(GIOChannel *source, int condition, GInputFunction function, void *data)
{
    (void)condition;
    Input_Wrap *w = g_new0(Input_Wrap, 1);
    w->func = function;
    w->data = data;
    return (int)g_io_add_watch_full(
        source, G_PRIORITY_DEFAULT, (GIOCondition)(G_IO_IN | G_IO_HUP | G_IO_ERR),
        io_watch_cb, w, g_free);
}

int net_gethostbyname_nonblock(const char *addr, GIOChannel *pipe_ch, int reverse_lookup)
{
    ++stub_dns_calls;
    if (stub_dns_auto_reply) {
        RESOLVED_IP_REC rec;
        memset(&rec, 0, sizeof(rec));
        rec.ip4.family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &rec.ip4.ip);
        rec.ip6.family = AF_INET6;
        inet_pton(AF_INET6, "::1", &rec.ip6.ip);
        const int fd = g_io_channel_unix_get_fd(pipe_ch);
        const ssize_t n = write(fd, &rec, sizeof(rec));
        (void)n;
        return 0;
    }
    const int pid = g_next_dns_pid++;
    const int dup_fd = dup(g_io_channel_unix_get_fd(pipe_ch));
    if (dup_fd >= 0 && g_dns_fds != NULL) {
        g_hash_table_insert(g_dns_fds, GINT_TO_POINTER(pid), GINT_TO_POINTER(dup_fd));
    } else if (dup_fd >= 0) {
        close(dup_fd);
    }
    return pid;
}

int net_gethostbyname_return(GIOChannel *pipe_ch, RESOLVED_IP_REC *rec)
{
    const int fd = g_io_channel_unix_get_fd(pipe_ch);
    const ssize_t n = read(fd, rec, sizeof(*rec));
    if (n != (ssize_t)sizeof(*rec)) {
        rec->error = -1;
        rec->errorstr = g_strdup("short read");
        return -1;
    }
    rec->errorstr = NULL;
    return 0;
}

void net_disconnect_nonblock(int pid)
{
    if (pid > 0) {
        if (g_dns_fds != NULL) {
            g_hash_table_remove(g_dns_fds, GINT_TO_POINTER(pid));
        }
        ++stub_dns_cancelled;
    }
}

int net_ip2host(IPADDR *ip, char *host)
{
    ++stub_dns_ip2host_calls;
    if (ip->family == AF_INET) {
        return inet_ntop(AF_INET, &ip->ip, host, MAX_IP_LEN) != NULL ? 0 : -1;
    }
    if (ip->family == AF_INET6) {
        return inet_ntop(AF_INET6, &ip->ip, host, MAX_IP_LEN) != NULL ? 0 : -1;
    }
    return -1;
}
