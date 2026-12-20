/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#ifndef TOXPRPL_FS_H
#define TOXPRPL_FS_H

#include <stdbool.h>

#include <glib.h>
#include <gmodule.h>
#include <gst/gst.h>

#define TOXPRPL_FS_CONFERENCE_NAME "fstoxconference"
#define TOXPRPL_FS_TRANSMITTER_NAME "tox"
#define TOXPRPL_FS_PARAM_ENDPOINT "endpoint"

#define TOXPRPL_FS_AUDIO_RATE 48000
#define TOXPRPL_FS_VIDEO_MAX_WIDTH 1280
#define TOXPRPL_FS_VIDEO_MAX_HEIGHT 720
#define TOXPRPL_FS_VIDEO_MAX_FPS 30

typedef struct Toxprpl_Fs_Endpoint Toxprpl_Fs_Endpoint;

/**
 * Called on a GStreamer streaming thread with a captured audio or video sample.
 * The caller keeps ownership of `sample`; ref it if you need it after return.
 */
typedef void (*Toxprpl_Fs_Sample_Cb)(GstSample *sample, void *user_data);

/**
 * Register the in-process `fstoxconference` GStreamer element.
 *
 * If `module` is non-NULL, we mark it resident once the static GTypes are
 * registered so unloading the plugin can't leave dangling type pointers.
 */
bool toxprpl_fs_register(GModule *module);

/** Create a refcounted endpoint bridging one Farstream stream to ToxAV. */
Toxprpl_Fs_Endpoint *toxprpl_fs_endpoint_new(
    Toxprpl_Fs_Sample_Cb on_sample, void *user_data, GDestroyNotify destroy_data);

Toxprpl_Fs_Endpoint *toxprpl_fs_endpoint_ref(Toxprpl_Fs_Endpoint *ep);
void toxprpl_fs_endpoint_unref(Toxprpl_Fs_Endpoint *ep);

/** Disconnect `ep` from the Farstream session and stream (main thread). */
void toxprpl_fs_endpoint_detach(Toxprpl_Fs_Endpoint *ep);

/**
 * Push a received frame into the stream appsrc (main thread).
 * This takes ownership of `buffer` on both success and failure.
 */
bool toxprpl_fs_endpoint_push(
    Toxprpl_Fs_Endpoint *ep, GstBuffer *buffer, GstCaps *caps);

#endif /* TOXPRPL_FS_H */
