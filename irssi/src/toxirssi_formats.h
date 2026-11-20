/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_FORMATS_H
#define TOXIRSSI_FORMATS_H

#include <irssi/src/common.h>
#include <irssi/src/fe-common/core/formats.h>

enum {
    TOXTXT_MODULE_NAME,

    TOXTXT_FILL_1,

    TOXTXT_NOTICE,
    TOXTXT_ERROR,
    TOXTXT_OWN_ACTION,
    TOXTXT_OWN_ACTION_TARGET,
    TOXTXT_ACTION_PUBLIC,
    TOXTXT_ACTION_PUBLIC_CHANNEL,
    TOXTXT_ACTION_PRIVATE,
    TOXTXT_ACTION_PRIVATE_QUERY,
    TOXTXT_NICK_CHANGED,
    TOXTXT_YOUR_NICK_CHANGED,
    TOXTXT_TOPIC_SET_UNKNOWN,
    TOXTXT_TOPIC_UNSET_UNKNOWN,
    TOXTXT_GROUP_PM,
};

extern FORMAT_REC toxirssi_formats[];

#endif /* TOXIRSSI_FORMATS_H */
