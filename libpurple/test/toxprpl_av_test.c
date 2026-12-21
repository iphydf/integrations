/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#define _POSIX_C_SOURCE 200809L

#include "toxprpl.h"
#include "toxprpl_check.h"
#include "toxprpl_hex.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <glib.h>
#include <glib/gstdio.h>
#include <gst/app/gstappsink.h>
#include <gst/gst.h>
#include <gst/video/video.h>
#include <media-gst.h>
#include <tox/tox.h>
#include <tox/toxav.h>

gboolean purple_init_plugin(PurplePlugin *plugin);

/* This width (322) isn't a multiple of 4. It pads Y to 324 and U/V to 164. */
#define TEST_VIDEO_W 322
#define TEST_VIDEO_H 240
#define TEST_VIDEO_W2 240
#define TEST_VIDEO_H2 160
#define TEST_AUDIO_RATE 48000
#define TEST_AUDIO_SAMPLES 960
#define TEST_TIMEOUT_MS 15000

static void test_copy_plane(void)
{
    const uint8_t packed[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t out[16];
    memset(out, 0xEE, sizeof(out));
    CHECK(toxprpl_av_copy_plane(out, 4, packed, 4, 4, 2));
    CHECK(memcmp(out, packed, 8) == 0);

    /* 3x3 image with 8-byte source stride and 4-byte destination stride. */
    const uint8_t padded[24] = {
        10, 11, 12, 0, 0, 0, 0, 0,
        20, 21, 22, 0, 0, 0, 0, 0,
        30, 31, 32, 0, 0, 0, 0, 0,
    };
    memset(out, 0xEE, sizeof(out));
    CHECK(toxprpl_av_copy_plane(out, 4, padded, 8, 3, 3));
    CHECK(out[0] == 10 && out[1] == 11 && out[2] == 12 && out[3] == 0xEE);
    CHECK(out[4] == 20 && out[5] == 21 && out[6] == 22 && out[7] == 0xEE);
    CHECK(out[8] == 30 && out[9] == 31 && out[10] == 32 && out[11] == 0xEE);

    /* Negative stride flips rows bottom-up. */
    memset(out, 0xEE, sizeof(out));
    CHECK(toxprpl_av_copy_plane(out, 4, padded, -8, 3, 3));
    CHECK(out[0] == 30 && out[1] == 31 && out[2] == 32);
    CHECK(out[4] == 20 && out[5] == 21 && out[6] == 22);
    CHECK(out[8] == 10 && out[9] == 11 && out[10] == 12);

    /* INT32_MIN must not trigger signed overflow when negated. */
    memset(out, 0xEE, sizeof(out));
    CHECK(toxprpl_av_copy_plane(out, 4, packed, INT32_MIN, 4, 1));
    CHECK(memcmp(out, packed, 4) == 0);
    CHECK(!toxprpl_av_copy_plane(out, 4, packed, INT32_MIN, 4, SIZE_MAX));

    /* Reject invalid pointers, dimensions, and short strides. */
    CHECK(!toxprpl_av_copy_plane(NULL, 4, packed, 4, 4, 1));
    CHECK(!toxprpl_av_copy_plane(out, 4, NULL, 4, 4, 1));
    CHECK(!toxprpl_av_copy_plane(out, 4, packed, 4, 0, 1));
    CHECK(!toxprpl_av_copy_plane(out, 4, packed, 4, 4, 0));
    CHECK(!toxprpl_av_copy_plane(out, 3, packed, 4, 4, 1));
    CHECK(!toxprpl_av_copy_plane(out, 4, packed, 3, 4, 1));
    CHECK(!toxprpl_av_copy_plane(out, 4, packed, -3, 4, 1));
}

typedef struct Alice_Ui {
    PurpleMedia *media;
    int init_count;
    int end_count;
    int remote_accept_count;
    int error_count;
    bool saw_audio_new;
    bool saw_video_new;
    bool saw_audio_connected;
    bool saw_video_connected;
    int caps_w;
    int caps_h;

    gint recv_audio_buffers;
    gint recv_audio_nonzero;
    gint preview_video_frames;
    gint recv_video_frames;
    gint recv_video_w;
    gint recv_video_h;
    gint recv_video_luma;
} Alice_Ui;

typedef struct Bob_Peer {
    Tox *tox;
    ToxAV *av;
    int incoming_calls;
    bool incoming_audio;
    bool incoming_video;
    uint32_t last_state;
    int state_events;
    int finished_count;
    int error_count;
    int recv_audio_frames;
    int recv_audio_nonzero;
    int recv_video_frames;
    uint16_t recv_video_w;
    uint16_t recv_video_h;
} Bob_Peer;

static Alice_Ui g_ui;

static void reset_ui_counters(void)
{
    CHECK(g_ui.media == NULL);
    memset(&g_ui, 0, sizeof(g_ui));
}

static void reset_bob_counters(Bob_Peer *bob)
{
    Tox *tox = bob->tox;
    ToxAV *av = bob->av;
    memset(bob, 0, sizeof(*bob));
    bob->tox = tox;
    bob->av = av;
}

static guint glib_timeout_add(guint interval, GSourceFunc function, gpointer data)
{
    return g_timeout_add(interval, function, data);
}

static gboolean glib_source_remove(guint handle)
{
    return g_source_remove(handle);
}

static guint glib_input_add(
    int fd, PurpleInputCondition cond, PurpleInputFunction func, gpointer user_data)
{
    return 0;
}

static PurpleEventLoopUiOps eventloop_ops = {
    .timeout_add = glib_timeout_add,
    .timeout_remove = glib_source_remove,
    .input_add = glib_input_add,
    .input_remove = glib_source_remove,
};

static PurpleCoreUiOps core_ops = {0};

static GstElement *make_audio_src(
    PurpleMedia *media, const gchar *session_id, const gchar *participant)
{
    /* 44.1 kHz with 512-sample buffers exercises resampling and 20 ms framing. */
    GstElement *bin = gst_bin_new(NULL);
    GstElement *src = gst_element_factory_make("audiotestsrc", NULL);
    GstElement *filter = gst_element_factory_make("capsfilter", NULL);
    CHECK(bin != NULL && src != NULL && filter != NULL);
    g_object_set(
        src,
        "is-live", TRUE,
        "wave", 0,
        "freq", 440.0,
        "volume", 0.5,
        "samplesperbuffer", 512,
        NULL);
    GstCaps *caps = gst_caps_from_string("audio/x-raw, format=S16LE, rate=44100, channels=1");
    g_object_set(filter, "caps", caps, NULL);
    gst_caps_unref(caps);
    gst_bin_add_many(GST_BIN(bin), src, filter, NULL);
    CHECK(gst_element_link(src, filter));
    GstPad *pad = gst_element_get_static_pad(filter, "src");
    CHECK(gst_element_add_pad(bin, gst_ghost_pad_new("src", pad)));
    gst_object_unref(pad);
    return bin;
}

/* This source isn't live, like Pidgin's Test Sound. The appsink paces it and the
 * send queue stays full. */
static GstElement *make_paced_audio_src(
    PurpleMedia *media, const gchar *session_id, const gchar *participant)
{
    GstElement *src = gst_element_factory_make("audiotestsrc", NULL);
    CHECK(src != NULL);
    g_object_set(src, "is-live", FALSE, "wave", 0, "freq", 440.0, NULL);
    return src;
}

static GstElement *make_video_src(
    PurpleMedia *media, const gchar *session_id, const gchar *participant)
{
    /* RGB at 30 fps exercises videoconvert and widened prpl_video_caps. */
    GstElement *bin = gst_bin_new(NULL);
    GstElement *src = gst_element_factory_make("videotestsrc", NULL);
    GstElement *filter = gst_element_factory_make("capsfilter", NULL);
    CHECK(bin != NULL && src != NULL && filter != NULL);
    g_object_set(src, "is-live", TRUE, "pattern", 0, NULL);
    GstCaps *caps = gst_caps_new_simple(
        "video/x-raw",
        "format", G_TYPE_STRING, "RGB",
        "width", G_TYPE_INT, TEST_VIDEO_W,
        "height", G_TYPE_INT, TEST_VIDEO_H,
        "framerate", GST_TYPE_FRACTION, 30, 1,
        NULL);
    g_object_set(filter, "caps", caps, NULL);
    gst_caps_unref(caps);
    gst_bin_add_many(GST_BIN(bin), src, filter, NULL);
    CHECK(gst_element_link(src, filter));
    GstPad *pad = gst_element_get_static_pad(filter, "src");
    CHECK(gst_element_add_pad(bin, gst_ghost_pad_new("src", pad)));
    gst_object_unref(pad);
    return bin;
}

static GstFlowReturn on_ui_audio_sample(GstAppSink *sink, gpointer user_data)
{
    GstSample *sample = gst_app_sink_pull_sample(sink);
    if (sample == NULL) {
        return GST_FLOW_OK;
    }
    GstBuffer *buf = gst_sample_get_buffer(sample);
    GstMapInfo map;
    if (buf != NULL && gst_buffer_map(buf, &map, GST_MAP_READ)) {
        bool nonzero = false;
        const size_t count = map.size / sizeof(int16_t);
        for (size_t i = 0; i < count; ++i) {
            int16_t s = 0;
            memcpy(&s, map.data + i * sizeof(int16_t), sizeof(s));
            if (s > 100 || s < -100) {
                nonzero = true;
                break;
            }
        }
        gst_buffer_unmap(buf, &map);
        g_atomic_int_inc(&g_ui.recv_audio_buffers);
        if (nonzero) {
            g_atomic_int_inc(&g_ui.recv_audio_nonzero);
        }
    }
    gst_sample_unref(sample);
    return GST_FLOW_OK;
}

static GstElement *make_audio_sink(
    PurpleMedia *media, const gchar *session_id, const gchar *participant)
{
    GstElement *sink = gst_element_factory_make("appsink", NULL);
    CHECK(sink != NULL);
    g_object_set(sink, "sync", FALSE, "async", FALSE, "enable-last-sample", FALSE, NULL);
    GstCaps *caps = gst_caps_from_string("audio/x-raw, format=S16LE");
    gst_app_sink_set_caps(GST_APP_SINK(sink), caps);
    gst_caps_unref(caps);
    GstAppSinkCallbacks cbs = {.new_sample = on_ui_audio_sample};
    gst_app_sink_set_callbacks(GST_APP_SINK(sink), &cbs, NULL, NULL);
    return sink;
}

static GstFlowReturn on_ui_video_sample(GstAppSink *sink, gpointer user_data)
{
    const bool is_remote = GPOINTER_TO_INT(user_data) != 0;
    GstSample *sample = gst_app_sink_pull_sample(sink);
    if (sample == NULL) {
        return GST_FLOW_OK;
    }
    if (!is_remote) {
        g_atomic_int_inc(&g_ui.preview_video_frames);
        gst_sample_unref(sample);
        return GST_FLOW_OK;
    }

    GstCaps *caps = gst_sample_get_caps(sample);
    GstBuffer *buf = gst_sample_get_buffer(sample);
    GstVideoInfo info;
    if (caps != NULL && buf != NULL && gst_video_info_from_caps(&info, caps)) {
        GstVideoFrame frame;
        if (gst_video_frame_map(&frame, &info, buf, GST_MAP_READ)) {
            const uint8_t *y = (const uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 0);
            const gint stride = GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 0);
            const int w = GST_VIDEO_INFO_WIDTH(&info);
            const int h = GST_VIDEO_INFO_HEIGHT(&info);
            const uint8_t mid = y[(h / 2) * stride + (w / 2)];
            gst_video_frame_unmap(&frame);
            g_atomic_int_set(&g_ui.recv_video_w, w);
            g_atomic_int_set(&g_ui.recv_video_h, h);
            g_atomic_int_set(&g_ui.recv_video_luma, (gint)mid);
            g_atomic_int_inc(&g_ui.recv_video_frames);
        }
    }
    gst_sample_unref(sample);
    return GST_FLOW_OK;
}

static GstElement *make_video_sink(
    PurpleMedia *media, const gchar *session_id, const gchar *participant)
{
    GstElement *sink = gst_element_factory_make("appsink", NULL);
    CHECK(sink != NULL);
    g_object_set(sink, "sync", FALSE, "async", FALSE, "enable-last-sample", FALSE, NULL);
    GstCaps *caps = gst_caps_from_string("video/x-raw, format=I420");
    gst_app_sink_set_caps(GST_APP_SINK(sink), caps);
    gst_caps_unref(caps);
    GstAppSinkCallbacks cbs = {.new_sample = on_ui_video_sample};
    gst_app_sink_set_callbacks(
        GST_APP_SINK(sink), &cbs, GINT_TO_POINTER(participant != NULL ? 1 : 0), NULL);
    return sink;
}

static void register_test_elements(PurpleMediaManager *mgr)
{
    PurpleMediaElementInfo *asrc = g_object_new(
        PURPLE_TYPE_MEDIA_ELEMENT_INFO,
        "id", "testaudiosrc",
        "name", "Test Audio Source",
        "type", PURPLE_MEDIA_ELEMENT_AUDIO | PURPLE_MEDIA_ELEMENT_SRC
            | PURPLE_MEDIA_ELEMENT_ONE_SRC | PURPLE_MEDIA_ELEMENT_UNIQUE,
        "create-cb", make_audio_src,
        NULL);
    PurpleMediaElementInfo *asink = g_object_new(
        PURPLE_TYPE_MEDIA_ELEMENT_INFO,
        "id", "testaudiosink",
        "name", "Test Audio Sink",
        "type", PURPLE_MEDIA_ELEMENT_AUDIO | PURPLE_MEDIA_ELEMENT_SINK
            | PURPLE_MEDIA_ELEMENT_ONE_SINK,
        "create-cb", make_audio_sink,
        NULL);
    PurpleMediaElementInfo *vsrc = g_object_new(
        PURPLE_TYPE_MEDIA_ELEMENT_INFO,
        "id", "testvideosrc",
        "name", "Test Video Source",
        "type", PURPLE_MEDIA_ELEMENT_VIDEO | PURPLE_MEDIA_ELEMENT_SRC
            | PURPLE_MEDIA_ELEMENT_ONE_SRC | PURPLE_MEDIA_ELEMENT_UNIQUE,
        "create-cb", make_video_src,
        NULL);
    PurpleMediaElementInfo *vsink = g_object_new(
        PURPLE_TYPE_MEDIA_ELEMENT_INFO,
        "id", "testvideosink",
        "name", "Test Video Sink",
        "type", PURPLE_MEDIA_ELEMENT_VIDEO | PURPLE_MEDIA_ELEMENT_SINK
            | PURPLE_MEDIA_ELEMENT_ONE_SINK,
        "create-cb", make_video_sink,
        NULL);
    PurpleMediaElementInfo *paced = g_object_new(
        PURPLE_TYPE_MEDIA_ELEMENT_INFO,
        "id", "pacedaudiosrc",
        "name", "Paced Audio Source",
        "type", PURPLE_MEDIA_ELEMENT_AUDIO | PURPLE_MEDIA_ELEMENT_SRC
            | PURPLE_MEDIA_ELEMENT_ONE_SRC | PURPLE_MEDIA_ELEMENT_UNIQUE,
        "create-cb", make_paced_audio_src,
        NULL);
    CHECK(purple_media_manager_register_element(mgr, paced));
    CHECK(purple_media_manager_set_active_element(mgr, asrc));
    CHECK(purple_media_manager_set_active_element(mgr, asink));
    CHECK(purple_media_manager_set_active_element(mgr, vsrc));
    CHECK(purple_media_manager_set_active_element(mgr, vsink));
}

static void on_ui_state_changed(
    PurpleMedia *media, PurpleMediaState state, gchar *sid, gchar *name, gpointer data)
{
    if (state == PURPLE_MEDIA_STATE_NEW && sid != NULL && name != NULL) {
        if (strcmp(sid, "audio") == 0) {
            g_ui.saw_audio_new = true;
        } else if (strcmp(sid, "video") == 0) {
            g_ui.saw_video_new = true;
            purple_media_set_output_window(media, sid, NULL, 1);
            purple_media_set_output_window(media, sid, name, 2);
        }
    } else if (state == PURPLE_MEDIA_STATE_CONNECTED && sid != NULL && name != NULL) {
        if (strcmp(sid, "audio") == 0) {
            g_ui.saw_audio_connected = true;
        } else if (strcmp(sid, "video") == 0) {
            g_ui.saw_video_connected = true;
        }
    } else if (state == PURPLE_MEDIA_STATE_END && sid == NULL && name == NULL) {
        ++g_ui.end_count;
        if (g_ui.media == media) {
            g_signal_handlers_disconnect_by_data(media, &g_ui);
            purple_media_remove_output_windows(media);
            g_object_unref(media);
            g_ui.media = NULL;
        }
    }
}

static void on_ui_stream_info(
    PurpleMedia *media, PurpleMediaInfoType type, gchar *sid, gchar *name,
    gboolean local, gpointer data)
{
    if (type == PURPLE_MEDIA_INFO_ACCEPT && !local && sid == NULL && name == NULL) {
        ++g_ui.remote_accept_count;
    }
}

static void on_ui_error(PurpleMedia *media, const gchar *msg, gpointer data)
{
    fprintf(stderr, "media error: %s\n", msg);
    ++g_ui.error_count;
}

static void on_ui_video_caps(
    PurpleMedia *media, gchar *sid, gchar *participant, GstCaps *caps, gpointer data)
{
    if (participant == NULL || !gst_caps_is_fixed(caps)) {
        return;
    }
    const GstStructure *s = gst_caps_get_structure(caps, 0);
    gst_structure_get_int(s, "width", &g_ui.caps_w);
    gst_structure_get_int(s, "height", &g_ui.caps_h);
}

static gboolean on_init_media(
    PurpleMediaManager *mgr, PurpleMedia *media, PurpleAccount *account,
    gchar *remote_user, gpointer data)
{
    CHECK(g_ui.media == NULL);
    g_ui.media = g_object_ref(media);
    ++g_ui.init_count;
    g_signal_connect(media, "state-changed", G_CALLBACK(on_ui_state_changed), &g_ui);
    g_signal_connect(media, "stream-info", G_CALLBACK(on_ui_stream_info), &g_ui);
    g_signal_connect(media, "error", G_CALLBACK(on_ui_error), &g_ui);
    g_signal_connect(media, "video-caps", G_CALLBACK(on_ui_video_caps), &g_ui);
    return TRUE;
}

static void on_bob_call(
    ToxAV *av, Tox_Friend_Number fn, bool audio, bool video, void *user_data)
{
    Bob_Peer *bob = (Bob_Peer *)user_data;
    ++bob->incoming_calls;
    bob->incoming_audio = audio;
    bob->incoming_video = video;
}

static void on_bob_call_state(
    ToxAV *av, Tox_Friend_Number fn, uint32_t state, void *user_data)
{
    Bob_Peer *bob = (Bob_Peer *)user_data;
    bob->last_state = state;
    ++bob->state_events;
    if ((state & TOXAV_FRIEND_CALL_STATE_FINISHED) != 0) {
        ++bob->finished_count;
    }
    if ((state & TOXAV_FRIEND_CALL_STATE_ERROR) != 0) {
        ++bob->error_count;
    }
}

static void on_bob_audio(
    ToxAV *av, Tox_Friend_Number fn, const int16_t *pcm, size_t sample_count,
    Toxav_Channels channels, Toxav_Sampling_Rate rate, void *user_data)
{
    Bob_Peer *bob = (Bob_Peer *)user_data;
    ++bob->recv_audio_frames;
    const size_t total = sample_count * (size_t)channels;
    for (size_t i = 0; i < total; ++i) {
        if (pcm[i] > 100 || pcm[i] < -100) {
            ++bob->recv_audio_nonzero;
            break;
        }
    }
}

static void on_bob_video(
    ToxAV *av, Tox_Friend_Number fn, Toxav_Width w, Toxav_Height h,
    const uint8_t *y, const uint8_t *u, const uint8_t *v,
    int32_t ystride, int32_t ustride, int32_t vstride, void *user_data)
{
    Bob_Peer *bob = (Bob_Peer *)user_data;
    bob->recv_video_w = w;
    bob->recv_video_h = h;
    ++bob->recv_video_frames;
}

static void bob_send_audio(Bob_Peer *bob)
{
    int16_t pcm[TEST_AUDIO_SAMPLES];
    for (size_t i = 0; i < TEST_AUDIO_SAMPLES; ++i) {
        pcm[i] = ((i / 32) % 2 == 0) ? 4000 : -4000;
    }
    toxav_audio_send_frame(bob->av, 0, pcm, TEST_AUDIO_SAMPLES, 1, TEST_AUDIO_RATE, NULL);
}

static void bob_send_video(Bob_Peer *bob, uint16_t w, uint16_t h, uint8_t luma)
{
    const size_t y_size = (size_t)w * (size_t)h;
    const size_t c_size = (size_t)(w / 2) * (size_t)(h / 2);
    uint8_t *y = (uint8_t *)g_malloc(y_size);
    uint8_t *u = (uint8_t *)g_malloc(c_size);
    uint8_t *v = (uint8_t *)g_malloc(c_size);
    memset(y, luma, y_size);
    memset(u, 100, c_size);
    memset(v, 150, c_size);
    toxav_video_send_frame(bob->av, 0, w, h, y, u, v, NULL);
    g_free(y);
    g_free(u);
    g_free(v);
}

typedef struct Caps_Change {
    int count;
    int new_caps;
    int old_caps;
} Caps_Change;

static void on_buddy_caps_changed(
    PurpleBuddy *buddy, int new_caps, int old_caps, void *data)
{
    (void)buddy;
    Caps_Change *state = (Caps_Change *)data;
    ++state->count;
    state->new_caps = new_caps;
    state->old_caps = old_caps;
}

static void pump_once(Toxprpl_Context *alice_ctx, Bob_Peer *bob)
{
    while (g_main_context_iteration(NULL, FALSE)) {
    }
    tox_iterate(alice_ctx->tox, alice_ctx);
    if (bob->tox != NULL) {
        tox_iterate(bob->tox, NULL);
    }
    if (bob->av != NULL) {
        toxav_iterate(bob->av);
    }
    while (g_main_context_iteration(NULL, FALSE)) {
    }
    g_usleep(10 * 1000);
}

/* Abort if the test is still stuck in a call that doesn't return. */
static gpointer abort_unless_done(gpointer data)
{
    g_usleep(TEST_TIMEOUT_MS * 1000);
    if (g_atomic_int_get((gint *)data) == 0) {
        fprintf(stderr, "TIMEOUT: still blocked\n");
        abort();
    }
    return NULL;
}

#define WAIT_UNTIL(ctx, bob, cond)                                            \
    do {                                                                      \
        const gint64 deadline_ = g_get_monotonic_time() + TEST_TIMEOUT_MS * 1000; \
        while (!(cond)) {                                                     \
            if (g_get_monotonic_time() > deadline_) {                         \
                fprintf(stderr, "TIMEOUT at %s:%d: %s\n",                     \
                    __FILE__, __LINE__, #cond);                               \
                abort();                                                      \
            }                                                                 \
            pump_once((ctx), (bob));                                          \
        }                                                                     \
    } while (0)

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

static void remove_dir_recursive(const char *path)
{
    GDir *dir = g_dir_open(path, 0, NULL);
    if (dir == NULL) {
        g_unlink(path);
        return;
    }
    const char *name = NULL;
    while ((name = g_dir_read_name(dir)) != NULL) {
        char *child = g_build_filename(path, name, NULL);
        if (g_file_test(child, G_FILE_TEST_IS_DIR)
            && !g_file_test(child, G_FILE_TEST_IS_SYMLINK)) {
            remove_dir_recursive(child);
        } else {
            g_unlink(child);
        }
        g_free(child);
    }
    g_dir_close(dir);
    g_rmdir(path);
}

static void test_av_loopback(const char *gst_plugin_sample)
{
    char *tmpdir = g_dir_make_tmp("toxprpl-av-XXXXXX", NULL);
    CHECK(tmpdir != NULL);

    if (gst_plugin_sample != NULL) {
        /* Keep the runfiles directory path without resolving symlinks. */
        char *dir = g_path_get_dirname(gst_plugin_sample);
        if (!g_path_is_absolute(dir)) {
            char *cwd = g_get_current_dir();
            char *abs_dir = g_build_filename(cwd, dir, NULL);
            g_free(cwd);
            g_free(dir);
            dir = abs_dir;
        }
        g_setenv("GST_PLUGIN_PATH_1_0", dir, TRUE);
        g_setenv("GST_PLUGIN_SYSTEM_PATH_1_0", "", TRUE);
        g_free(dir);
    }
    char *registry = g_build_filename(tmpdir, "gst-registry.bin", NULL);
    g_setenv("GST_REGISTRY_1_0", registry, TRUE);
    g_setenv("GST_REGISTRY_FORK", "no", TRUE);
    g_free(registry);

    purple_util_set_user_dir(tmpdir);
    purple_core_set_ui_ops(&core_ops);
    purple_eventloop_set_ui_ops(&eventloop_ops);
    CHECK(purple_core_init("toxprpl-av-test"));
    purple_set_blist(purple_blist_new());

    /* Replace any system-installed prpl-tox loaded by purple_core_init. */
    PurplePlugin *installed = purple_find_prpl(TOXPRPL_PLUGIN_ID);
    if (installed != NULL) {
        purple_plugin_destroy(installed);
    }
    PurplePlugin *tox_plugin = purple_plugin_new(TRUE, NULL);
    CHECK(purple_init_plugin(tox_plugin));
    purple_plugins_probe("toxprpl-no-such-ext");
    CHECK(purple_find_prpl(TOXPRPL_PLUGIN_ID) == tox_plugin);

    PurpleMediaManager *mgr = purple_media_manager_get();
    CHECK(mgr != NULL);
    register_test_elements(mgr);
    g_signal_connect(mgr, "init-media", G_CALLBACK(on_init_media), NULL);

    Tox *alice = new_local_tox();
    Bob_Peer bob = {0};
    bob.tox = new_local_tox();
    bob.av = toxav_new(bob.tox, NULL);
    CHECK(bob.av != NULL);
    toxav_callback_call(bob.av, on_bob_call, &bob);
    toxav_callback_call_state(bob.av, on_bob_call_state, &bob);
    toxav_callback_audio_receive_frame(bob.av, on_bob_audio, &bob);
    toxav_callback_video_receive_frame(bob.av, on_bob_video, &bob);

    uint8_t alice_dht[TOX_PUBLIC_KEY_SIZE];
    uint8_t bob_dht[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(alice, alice_dht);
    tox_self_get_dht_id(bob.tox, bob_dht);
    CHECK(tox_bootstrap(bob.tox, "127.0.0.1", tox_self_get_udp_port(alice, NULL), alice_dht, NULL));
    CHECK(tox_bootstrap(alice, "127.0.0.1", tox_self_get_udp_port(bob.tox, NULL), bob_dht, NULL));

    uint8_t alice_pk[TOX_PUBLIC_KEY_SIZE];
    uint8_t bob_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(alice, alice_pk);
    tox_self_get_public_key(bob.tox, bob_pk);
    CHECK(tox_friend_add_norequest(alice, bob_pk, NULL) == 0);
    CHECK(tox_friend_add_norequest(bob.tox, alice_pk, NULL) == 0);

    char bob_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    toxprpl_bytes_to_hex(bob_pk, sizeof(bob_pk), bob_hex);

    PurpleAccount *account = purple_account_new("alice", TOXPRPL_PLUGIN_ID);
    PurpleConnection gc = {0};
    gc.prpl = tox_plugin;
    gc.account = account;
    gc.state = PURPLE_CONNECTED;
    account->gc = &gc;

    Toxprpl_Context ctx = {0};
    ctx.account = account;
    ctx.gc = &gc;
    ctx.tox = alice;
    ctx.connected = true;
    ctx.all_xfers = g_hash_table_new(g_direct_hash, g_direct_equal);
    ctx.xfers = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
    purple_connection_set_protocol_data(&gc, &ctx);

    PurpleGroup *group = purple_group_new(TOXPRPL_OPT_DEFAULT_GROUP);
    purple_blist_add_group(group, NULL);
    PurpleBuddy *buddy = purple_buddy_new(account, bob_hex, "Bob");
    purple_blist_add_buddy(buddy, NULL, group, NULL);

    toxprpl_register_friend_callbacks(alice);
    toxprpl_av_init(&ctx);
    CHECK(ctx.av != NULL);

    const PurpleMediaCaps all_caps =
        PURPLE_MEDIA_CAPS_AUDIO | PURPLE_MEDIA_CAPS_VIDEO | PURPLE_MEDIA_CAPS_AUDIO_VIDEO;

    /* Case 1: Offline friend has no caps and can't be called. */
    purple_media_manager_set_ui_caps(mgr, all_caps);
    CHECK(purple_prpl_get_media_caps(account, bob_hex) == PURPLE_MEDIA_CAPS_NONE);
    CHECK(!purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));

    /* Switch to no UI caps before connecting to test headless rejection. */
    purple_media_manager_set_ui_caps(mgr, PURPLE_MEDIA_CAPS_NONE);
    WAIT_UNTIL(&ctx, &bob,
        tox_friend_get_connection_status(alice, 0, NULL) != TOX_CONNECTION_NONE
        && tox_friend_get_connection_status(bob.tox, 0, NULL) != TOX_CONNECTION_NONE);

    CHECK(purple_prpl_get_media_caps(account, bob_hex) == PURPLE_MEDIA_CAPS_NONE);
    CHECK(!purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));
    CHECK(toxav_call(bob.av, 0, 48, 500, NULL));
    WAIT_UNTIL(&ctx, &bob, bob.finished_count == 1);
    CHECK(g_ui.init_count == 0);
    CHECK(!toxprpl_av_has_active_call(&ctx));

    /* Case 2: Enabling UI caps updates buddy media caps. */
    purple_media_manager_set_ui_caps(mgr, all_caps);
    toxprpl_av_on_friend_connection(&ctx, 0, true);
    CHECK(purple_prpl_get_media_caps(account, bob_hex) == all_caps);
    CHECK(purple_buddy_get_media_caps(buddy) == all_caps);

    /* Case 3: Outgoing audio/video call, media flow, resize, controls, hangup. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    CHECK(purple_prpl_initiate_media(
        account, bob_hex, PURPLE_MEDIA_AUDIO | PURPLE_MEDIA_VIDEO));
    CHECK(g_ui.media != NULL);
    CHECK(g_ui.saw_audio_new && g_ui.saw_video_new);
    CHECK(purple_media_codecs_ready(g_ui.media, NULL));
    /* Duplicate call to the same friend is refused. */
    CHECK(!purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));

    WAIT_UNTIL(&ctx, &bob, bob.incoming_calls == 1);
    CHECK(bob.incoming_audio && bob.incoming_video);
    CHECK(toxav_answer(bob.av, 0, 48, 500, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.remote_accept_count == 1);

    gint64 last_send = 0;
    const gint64 media_deadline = g_get_monotonic_time() + TEST_TIMEOUT_MS * 1000;
    while (!(bob.recv_audio_nonzero >= 3
             && bob.recv_video_frames >= 2
             && g_atomic_int_get(&g_ui.recv_audio_nonzero) >= 3
             && g_atomic_int_get(&g_ui.preview_video_frames) >= 1
             && g_atomic_int_get(&g_ui.recv_video_frames) >= 2
             && g_ui.saw_audio_connected
             && g_ui.saw_video_connected)) {
        const gint64 now = g_get_monotonic_time();
        if (now > media_deadline) {
            fprintf(
                stderr,
                "TIMEOUT waiting for A/V: bob_a=%d/%d bob_v=%d ui_a=%d/%d prev=%d ui_v=%d "
                "conn=%d/%d\n",
                bob.recv_audio_nonzero, bob.recv_audio_frames, bob.recv_video_frames,
                g_atomic_int_get(&g_ui.recv_audio_nonzero),
                g_atomic_int_get(&g_ui.recv_audio_buffers),
                g_atomic_int_get(&g_ui.preview_video_frames),
                g_atomic_int_get(&g_ui.recv_video_frames),
                g_ui.saw_audio_connected, g_ui.saw_video_connected);
            abort();
        }
        if (now - last_send >= 20 * 1000) {
            bob_send_audio(&bob);
            bob_send_video(&bob, TEST_VIDEO_W, TEST_VIDEO_H, 200);
            last_send = now;
        }
        pump_once(&ctx, &bob);
    }
    CHECK(bob.recv_video_w == TEST_VIDEO_W && bob.recv_video_h == TEST_VIDEO_H);
    CHECK(g_atomic_int_get(&g_ui.recv_video_w) == TEST_VIDEO_W);
    CHECK(g_atomic_int_get(&g_ui.recv_video_h) == TEST_VIDEO_H);
    CHECK(g_atomic_int_get(&g_ui.recv_video_luma) >= 170
          && g_atomic_int_get(&g_ui.recv_video_luma) <= 230);
    CHECK(g_ui.caps_w == TEST_VIDEO_W && g_ui.caps_h == TEST_VIDEO_H);

    /* Dynamic video resolution change from the peer. */
    const gint64 resize_deadline = g_get_monotonic_time() + TEST_TIMEOUT_MS * 1000;
    while (!(g_atomic_int_get(&g_ui.recv_video_w) == TEST_VIDEO_W2
             && g_atomic_int_get(&g_ui.recv_video_h) == TEST_VIDEO_H2)) {
        const gint64 now = g_get_monotonic_time();
        CHECK(now <= resize_deadline);
        if (now - last_send >= 30 * 1000) {
            bob_send_video(&bob, TEST_VIDEO_W2, TEST_VIDEO_H2, 80);
            last_send = now;
        }
        pump_once(&ctx, &bob);
    }
    CHECK(g_atomic_int_get(&g_ui.recv_video_luma) >= 50
          && g_atomic_int_get(&g_ui.recv_video_luma) <= 110);

    /* Volume controls go through PurpleMediaBackendFs2. */
    purple_media_set_input_volume(g_ui.media, NULL, 20.0);
    purple_media_set_output_volume(g_ui.media, NULL, NULL, 20.0);

    /* Mute and unmute audio. */
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_MUTE, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob,
        (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_A) == 0
        && (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_V) != 0);
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_UNMUTE, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob,
        (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_A) != 0
        && (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_V) != 0);

    /* Pause and unpause video. */
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_PAUSE, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob,
        (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_V) == 0
        && (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_A) != 0);
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_UNPAUSE, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob,
        (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_V) != 0);

    /* Hold, pause video while held, then unhold: video pause must wait for resume. */
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_HOLD, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob, bob.last_state == TOXAV_FRIEND_CALL_STATE_NONE);
    const int events_on_hold = bob.state_events;
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_PAUSE, NULL, NULL, TRUE);
    for (int i = 0; i < 10; ++i) {
        pump_once(&ctx, &bob);
    }
    CHECK(bob.state_events == events_on_hold);
    CHECK(bob.last_state == TOXAV_FRIEND_CALL_STATE_NONE);

    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_UNHOLD, NULL, NULL, TRUE);
    const uint32_t expected_after_unhold =
        TOXAV_FRIEND_CALL_STATE_ACCEPTING_A | TOXAV_FRIEND_CALL_STATE_ACCEPTING_V
        | TOXAV_FRIEND_CALL_STATE_SENDING_A;
    WAIT_UNTIL(&ctx, &bob, bob.last_state == expected_after_unhold);
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_UNPAUSE, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob,
        (bob.last_state & TOXAV_FRIEND_CALL_STATE_SENDING_V) != 0);

    CHECK(g_ui.error_count == 0);
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_HANGUP, NULL, NULL, TRUE);
    CHECK(g_ui.end_count == 1 && g_ui.media == NULL);
    WAIT_UNTIL(&ctx, &bob, bob.finished_count == 1);
    CHECK(!toxprpl_av_has_active_call(&ctx));

    /* Case 4: Incoming A/V call rejected per session, matching pidgin_media_reject_cb. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    CHECK(toxav_call(bob.av, 0, 48, 500, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.media != NULL && g_ui.saw_audio_new && g_ui.saw_video_new);
    {
        PurpleMedia *media = g_ui.media;
        GList *iter = purple_media_get_session_ids(media);
        CHECK(g_list_length(iter) == 2);
        for (; iter != NULL; iter = g_list_delete_link(iter, iter)) {
            const gchar *sid = (const gchar *)iter->data;
            if (!purple_media_accepted(media, sid, NULL)) {
                purple_media_stream_info(media, PURPLE_MEDIA_INFO_REJECT, sid, NULL, TRUE);
            }
        }
    }
    CHECK(g_ui.end_count == 1 && g_ui.media == NULL);
    WAIT_UNTIL(&ctx, &bob, bob.finished_count == 1);
    CHECK(!toxprpl_av_has_active_call(&ctx));

    /* Case 5: Incoming video-only call accepted, bidirectional video, remote hangup. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    CHECK(toxav_call(bob.av, 0, 0, 500, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.media != NULL && g_ui.saw_video_new);
    CHECK(!g_ui.saw_audio_new);
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_ACCEPT, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob,
        bob.last_state == (TOXAV_FRIEND_CALL_STATE_SENDING_V | TOXAV_FRIEND_CALL_STATE_ACCEPTING_V));

    last_send = 0;
    const gint64 video_deadline = g_get_monotonic_time() + TEST_TIMEOUT_MS * 1000;
    while (!(bob.recv_video_frames >= 1 && g_atomic_int_get(&g_ui.recv_video_frames) >= 1)) {
        const gint64 now = g_get_monotonic_time();
        CHECK(now <= video_deadline);
        if (now - last_send >= 30 * 1000) {
            bob_send_video(&bob, 160, 120, 140);
            last_send = now;
        }
        pump_once(&ctx, &bob);
    }
    CHECK(toxav_call_control(bob.av, 0, TOXAV_CALL_CONTROL_CANCEL, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.end_count == 1 && g_ui.media == NULL);
    CHECK(!toxprpl_av_has_active_call(&ctx));

    /* Case 6: Incoming audio-only call cancelled by the caller while ringing. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    CHECK(toxav_call(bob.av, 0, 48, 0, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.media != NULL && g_ui.saw_audio_new);
    CHECK(!g_ui.saw_video_new);
    CHECK(toxav_call_control(bob.av, 0, TOXAV_CALL_CONTROL_CANCEL, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.end_count == 1 && g_ui.media == NULL);
    CHECK(!toxprpl_av_has_active_call(&ctx));

    /* Case 7: Close mid-call. This ends PurpleMedia and tells the peer. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    CHECK(purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));
    WAIT_UNTIL(&ctx, &bob, bob.incoming_calls == 1);
    CHECK(toxav_answer(bob.av, 0, 48, 0, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.remote_accept_count == 1);
    toxprpl_av_close(&ctx);
    CHECK(ctx.av == NULL);
    CHECK(g_ui.end_count == 1 && g_ui.media == NULL);
    WAIT_UNTIL(&ctx, &bob, bob.finished_count == 1);

    /* Case 7b: Hang up while the pipeline is paused and the send queue is full. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    toxprpl_av_init(&ctx);
    CHECK(ctx.av != NULL);
    PurpleMediaElementInfo *live_src = purple_media_manager_get_active_element(
        mgr, PURPLE_MEDIA_ELEMENT_AUDIO | PURPLE_MEDIA_ELEMENT_SRC);
    CHECK(live_src != NULL);
    CHECK(purple_media_manager_set_active_element(
        mgr, purple_media_manager_get_element_info(mgr, "pacedaudiosrc")));
    CHECK(purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));
    WAIT_UNTIL(&ctx, &bob, bob.incoming_calls == 1);
    CHECK(toxav_answer(bob.av, 0, 48, 0, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.remote_accept_count == 1 && bob.recv_audio_frames >= 3);
    GstElement *media_pipeline = purple_media_manager_get_pipeline(mgr);
    CHECK(media_pipeline != NULL);
    gst_element_set_state(media_pipeline, GST_STATE_PAUSED);
    for (int i = 0; i < 20; ++i) {
        pump_once(&ctx, &bob);
    }
    static gint hung_up = 0;
    g_thread_unref(g_thread_new("hangup-watchdog", abort_unless_done, &hung_up));
    purple_media_stream_info(g_ui.media, PURPLE_MEDIA_INFO_HANGUP, NULL, NULL, TRUE);
    WAIT_UNTIL(&ctx, &bob, g_ui.end_count == 1 && g_ui.media == NULL);
    g_atomic_int_set(&hung_up, 1);
    gst_element_set_state(media_pipeline, GST_STATE_PLAYING);
    WAIT_UNTIL(&ctx, &bob, bob.finished_count == 1);
    CHECK(purple_media_manager_set_active_element(mgr, live_src));

    /* Case 8: Friend disconnect ends an active call and clears buddy media caps. */
    reset_ui_counters();
    reset_bob_counters(&bob);
    toxprpl_av_init(&ctx);
    CHECK(ctx.av != NULL);
    CHECK(purple_buddy_get_media_caps(buddy) == all_caps);
    CHECK(purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));
    WAIT_UNTIL(&ctx, &bob, bob.incoming_calls == 1);
    CHECK(toxav_answer(bob.av, 0, 48, 0, NULL));
    WAIT_UNTIL(&ctx, &bob, g_ui.remote_accept_count == 1);

    Caps_Change caps_change = {0};
    purple_signal_connect(
        purple_blist_get_handle(), "buddy-caps-changed", &caps_change,
        PURPLE_CALLBACK(on_buddy_caps_changed), &caps_change);
    toxav_kill(bob.av);
    bob.av = NULL;
    tox_kill(bob.tox);
    bob.tox = NULL;
    WAIT_UNTIL(&ctx, &bob,
        tox_friend_get_connection_status(alice, 0, NULL) == TOX_CONNECTION_NONE
        && purple_buddy_get_media_caps(buddy) == PURPLE_MEDIA_CAPS_NONE);
    purple_signals_disconnect_by_handle(&caps_change);

    CHECK(g_ui.end_count == 1 && g_ui.media == NULL);
    CHECK(!toxprpl_av_has_active_call(&ctx));
    CHECK(caps_change.count == 1);
    CHECK(caps_change.old_caps == (int)all_caps);
    CHECK(caps_change.new_caps == (int)PURPLE_MEDIA_CAPS_NONE);
    CHECK(purple_prpl_get_media_caps(account, bob_hex) == PURPLE_MEDIA_CAPS_NONE);
    CHECK(!purple_prpl_initiate_media(account, bob_hex, PURPLE_MEDIA_AUDIO));
    toxprpl_av_close(&ctx);
    CHECK(ctx.av == NULL);

    /* Drain any queued GStreamer/GLib idle callbacks before tearing down. */
    for (int i = 0; i < 5; ++i) {
        while (g_main_context_iteration(NULL, FALSE)) {
        }
        g_usleep(5 * 1000);
    }

    GstElement *pipeline = purple_media_manager_get_pipeline(mgr);
    if (pipeline != NULL) {
        gst_element_set_state(pipeline, GST_STATE_NULL);
    }

    purple_blist_remove_buddy(buddy);
    account->gc = NULL;
    ctx.gc = NULL;
    g_hash_table_destroy(ctx.all_xfers);
    g_hash_table_destroy(ctx.xfers);
    purple_account_destroy(account);
    CHECK(purple_plugin_unload(tox_plugin));
    tox_kill(alice);
    purple_core_quit();

    remove_dir_recursive(tmpdir);
    g_free(tmpdir);
}

int main(int argc, char **argv)
{
    test_copy_plane();
    test_av_loopback(argc >= 2 ? argv[1] : NULL);
    printf("toxprpl_av_test: all tests passed\n");
    return 0;
}
