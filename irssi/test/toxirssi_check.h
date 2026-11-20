/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXIRSSI_CHECK_H
#define TOXIRSSI_CHECK_H

#include <stdio.h>
#include <stdlib.h>

/* Always evaluates `expr`, even when compiled with -DNDEBUG. */
#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                     \
                __FILE__, __LINE__, #expr);                                    \
            abort();                                                           \
        }                                                                      \
    } while (0)

#endif /* TOXIRSSI_CHECK_H */
