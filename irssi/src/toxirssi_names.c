/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxirssi_names.h"

#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include <glib.h>

static char *format_candidate(const Toxirssi_Name_Entry *entry, int level)
{
    const char *base = (entry->raw_name != NULL && entry->raw_name[0] != '\0')
        ? entry->raw_name
        : "user";
    if (level <= 0) {
        return g_strdup(base);
    }
    const size_t key_len = entry->key_hex != NULL ? strlen(entry->key_hex) : 0;
    if (key_len > 0) {
        if (level == 1) {
            const size_t n = key_len < 8 ? key_len : 8;
            return g_strdup_printf("%s[%.*s]", base, (int)n, entry->key_hex);
        }
        if (level == 2) {
            const size_t n = key_len < 16 ? key_len : 16;
            return g_strdup_printf("%s[%.*s]", base, (int)n, entry->key_hex);
        }
        if (level == 3) {
            return g_strdup_printf("%s[%s]", base, entry->key_hex);
        }
        const size_t n = key_len < 8 ? key_len : 8;
        return g_strdup_printf("%s[%.*s-%u]", base, (int)n, entry->key_hex, entry->id);
    }
    return g_strdup_printf("%s[%u]", base, entry->id);
}

typedef struct Order_Key {
    uint32_t id;
    size_t index;
} Order_Key;

static int compare_order(const void *a, const void *b)
{
    const Order_Key *ka = (const Order_Key *)a;
    const Order_Key *kb = (const Order_Key *)b;
    if (ka->id < kb->id) {
        return -1;
    }
    if (ka->id > kb->id) {
        return 1;
    }
    return ka->index < kb->index ? -1 : (ka->index > kb->index ? 1 : 0);
}

static bool is_reserved_hit(
    const Toxirssi_Name_Entry *entry, GHashTable *reserved_set, const char *folded)
{
    return !entry->allow_reserved && reserved_set != NULL
        && g_hash_table_contains(reserved_set, folded);
}

void toxirssi_reconcile_names(
    Toxirssi_Name_Entry *entries,
    size_t count,
    const char *const *reserved,
    size_t reserved_count)
{
    if (entries == NULL || count == 0) {
        return;
    }

    GHashTable *reserved_set = NULL;
    if (reserved != NULL && reserved_count > 0) {
        reserved_set = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        for (size_t i = 0; i < reserved_count; ++i) {
            if (reserved[i] != NULL && reserved[i][0] != '\0') {
                g_hash_table_add(reserved_set, g_utf8_casefold(reserved[i], -1));
            }
        }
    }

    int *levels = g_new0(int, count);
    char **candidates = g_new0(char *, count);
    char **folded = g_new0(char *, count);
    bool *dirty = g_new(bool, count);
    for (size_t i = 0; i < count; ++i) {
        dirty[i] = true;
    }

    /* Each entry bumps at most 4 times, so this loop always ends in <= 4 * count + 1 steps. */
    bool still_colliding = false;
    for (;;) {
        GHashTable *counts = g_hash_table_new(g_str_hash, g_str_equal);
        for (size_t i = 0; i < count; ++i) {
            if (dirty[i]) {
                g_free(candidates[i]);
                g_free(folded[i]);
                candidates[i] = format_candidate(&entries[i], levels[i]);
                folded[i] = g_utf8_casefold(candidates[i], -1);
                dirty[i] = false;
            }
            const gpointer cur = g_hash_table_lookup(counts, folded[i]);
            g_hash_table_insert(counts, folded[i], GINT_TO_POINTER(GPOINTER_TO_INT(cur) + 1));
        }

        bool collided = false;
        bool bumped = false;
        for (size_t i = 0; i < count; ++i) {
            const int n = GPOINTER_TO_INT(g_hash_table_lookup(counts, folded[i]));
            if (n > 1 || is_reserved_hit(&entries[i], reserved_set, folded[i])) {
                collided = true;
                if (levels[i] < 4) {
                    levels[i] += 1;
                    dirty[i] = true;
                    bumped = true;
                }
            }
        }
        g_hash_table_destroy(counts);
        if (!collided) {
            still_colliding = false;
            break;
        }
        if (!bumped) {
            still_colliding = true;
            break;
        }
    }

    if (still_colliding) {
        /* Resolve any leftover level-4 collisions (e.g. duplicate IDs or keys) in ID order. */
        GHashTable *counts = g_hash_table_new(g_str_hash, g_str_equal);
        for (size_t i = 0; i < count; ++i) {
            const gpointer cur = g_hash_table_lookup(counts, folded[i]);
            g_hash_table_insert(counts, folded[i], GINT_TO_POINTER(GPOINTER_TO_INT(cur) + 1));
        }

        GHashTable *used = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        bool *needs_fix = g_new0(bool, count);
        for (size_t i = 0; i < count; ++i) {
            const int n = GPOINTER_TO_INT(g_hash_table_lookup(counts, folded[i]));
            if (n == 1 && !is_reserved_hit(&entries[i], reserved_set, folded[i])) {
                g_hash_table_add(used, g_strdup(folded[i]));
            } else {
                needs_fix[i] = true;
            }
        }
        g_hash_table_destroy(counts);

        Order_Key *order = g_new(Order_Key, count);
        for (size_t i = 0; i < count; ++i) {
            order[i].id = entries[i].id;
            order[i].index = i;
        }
        qsort(order, count, sizeof(Order_Key), compare_order);

        for (size_t k = 0; k < count; ++k) {
            const size_t i = order[k].index;
            if (!needs_fix[i]) {
                continue;
            }
            if (!g_hash_table_contains(used, folded[i])
                && !is_reserved_hit(&entries[i], reserved_set, folded[i])) {
                g_hash_table_add(used, g_strdup(folded[i]));
                continue;
            }
            for (unsigned int suffix = 2;; ++suffix) {
                char *cand = g_strdup_printf("%s-%u", candidates[i], suffix);
                char *cf = g_utf8_casefold(cand, -1);
                if (!g_hash_table_contains(used, cf)
                    && !is_reserved_hit(&entries[i], reserved_set, cf)) {
                    g_free(candidates[i]);
                    g_free(folded[i]);
                    candidates[i] = cand;
                    folded[i] = cf;
                    g_hash_table_add(used, g_strdup(cf));
                    break;
                }
                g_free(cand);
                g_free(cf);
            }
        }

        g_free(order);
        g_free(needs_fix);
        g_hash_table_destroy(used);
    }

    for (size_t i = 0; i < count; ++i) {
        entries[i].display_name = candidates[i];
        g_free(folded[i]);
    }
    g_free(dirty);
    g_free(candidates);
    g_free(folded);
    g_free(levels);
    if (reserved_set != NULL) {
        g_hash_table_destroy(reserved_set);
    }
}

bool toxirssi_parse_status(const char *str, Tox_User_Status *out)
{
    if (str == NULL || out == NULL) {
        return false;
    }
    if (g_ascii_strcasecmp(str, "online") == 0 || g_ascii_strcasecmp(str, "none") == 0) {
        *out = TOX_USER_STATUS_NONE;
        return true;
    }
    if (g_ascii_strcasecmp(str, "away") == 0) {
        *out = TOX_USER_STATUS_AWAY;
        return true;
    }
    if (g_ascii_strcasecmp(str, "busy") == 0) {
        *out = TOX_USER_STATUS_BUSY;
        return true;
    }
    return false;
}

const char *toxirssi_status_name(Tox_User_Status status)
{
    switch (status) {
    case TOX_USER_STATUS_NONE:
        return "online";
    case TOX_USER_STATUS_AWAY:
        return "away";
    case TOX_USER_STATUS_BUSY:
        return "busy";
    }
    return "unknown";
}

const char *toxirssi_connection_name(Tox_Connection conn)
{
    switch (conn) {
    case TOX_CONNECTION_NONE:
        return "offline";
    case TOX_CONNECTION_TCP:
        return "TCP";
    case TOX_CONNECTION_UDP:
        return "UDP";
    }
    return "unknown";
}

const char *toxirssi_group_join_fail_message(Tox_Group_Join_Fail fail_type)
{
    switch (fail_type) {
    case TOX_GROUP_JOIN_FAIL_PEER_LIMIT:
        return "Group peer limit reached.";
    case TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD:
        return "Invalid group password.";
    case TOX_GROUP_JOIN_FAIL_UNKNOWN:
        return "Failed to join group (unknown error).";
    }
    return "Failed to join group.";
}

const char *toxirssi_new_error_message(Tox_Err_New err, bool *fatal_out)
{
    bool fatal = true;
    const char *msg = "Failed to create Tox instance.";
    switch (err) {
    case TOX_ERR_NEW_OK:
        fatal = false;
        msg = "OK";
        break;
    case TOX_ERR_NEW_NULL:
        msg = "Failed to create Tox instance (null argument).";
        break;
    case TOX_ERR_NEW_MALLOC:
        msg = "Failed to create Tox instance (out of memory).";
        break;
    case TOX_ERR_NEW_PORT_ALLOC:
        fatal = false;
        msg = "Could not bind a UDP/TCP port for Tox.";
        break;
    case TOX_ERR_NEW_PROXY_BAD_TYPE:
        msg = "Invalid Tox proxy type.";
        break;
    case TOX_ERR_NEW_PROXY_BAD_HOST:
        msg = "Invalid Tox proxy host.";
        break;
    case TOX_ERR_NEW_PROXY_BAD_PORT:
        msg = "Invalid Tox proxy port.";
        break;
    case TOX_ERR_NEW_PROXY_NOT_FOUND:
        fatal = false;
        msg = "Could not resolve Tox proxy host.";
        break;
    case TOX_ERR_NEW_LOAD_ENCRYPTED:
        msg = "Tox profile is encrypted; supply a password.";
        break;
    case TOX_ERR_NEW_LOAD_BAD_FORMAT:
        msg = "Tox profile is corrupt or has an unsupported format.";
        break;
    }
    if (fatal_out != NULL) {
        *fatal_out = fatal;
    }
    return msg;
}

char *toxirssi_format_size(uint64_t size)
{
    if (size == UINT64_MAX) {
        return g_strdup("unknown (streaming)");
    }
    static const char *const units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    if (size < 1024) {
        return g_strdup_printf("%" PRIu64 " B", size);
    }
    double val = (double)size;
    size_t idx = 0;
    while (val >= 1024.0 && idx + 1 < G_N_ELEMENTS(units)) {
        val /= 1024.0;
        ++idx;
    }
    return g_strdup_printf("%.2f %s", val, units[idx]);
}

bool toxirssi_parse_u32(const char *str, uint32_t *out)
{
    if (str == NULL || str[0] == '\0' || out == NULL || !g_ascii_isdigit(str[0])) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    const unsigned long val = strtoul(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0' || val > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)val;
    return true;
}
