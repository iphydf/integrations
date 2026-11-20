/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxirssi.h"
#include "toxirssi_formats.h"

FORMAT_REC toxirssi_formats[] = {
    {MODULE_NAME, "Tox", 0, {0}},

    {NULL, "Tox", 0, {0}},

    {"tox_notice", "{hilight [tox]} $0", 1, {0}},
    {"tox_error", "{error [tox] $0}", 1, {0}},
    {"tox_own_action", "{ownaction $0}$1", 3, {0, 0, 0}},
    {"tox_own_action_target", "{ownaction_target $0 $2}$1", 3, {0, 0, 0}},
    {"tox_action_public", "{pubaction $0}$1", 2, {0, 0}},
    {"tox_action_public_channel", "{pubaction $0{msgchannel $1}}$2", 3, {0, 0, 0}},
    {"tox_action_private", "{pvtaction $0}$2", 3, {0, 0, 0}},
    {"tox_action_private_query", "{pvtaction_query $0}$2", 3, {0, 0, 0}},
    {"tox_nick_changed", "{channick $0} is now known as {channick_hilight $1}", 2, {0, 0}},
    {"tox_your_nick_changed", "You're now known as {nick $1}", 2, {0, 0}},
    {"tox_topic_set_unknown", "Topic for {channel $0} is now: $1", 2, {0, 0}},
    {"tox_topic_unset_unknown", "Topic unset on {channel $0}", 1, {0}},
    {"tox_group_pm", "[PM from {nick $0} ($1)] $2", 3, {0, 0, 0}},

    {NULL, NULL, 0, {0}},
};
