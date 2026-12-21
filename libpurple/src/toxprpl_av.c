/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxprpl.h"

#include <string.h>

#ifndef TOXPRPL_ENABLE_AV

void toxprpl_av_plugin_load(PurplePlugin *plugin)
{
    (void)plugin;
}

void toxprpl_av_plugin_unload(void)
{
}

void toxprpl_av_init(Toxprpl_Context *ctx)
{
    (void)ctx;
}

void toxprpl_av_close(Toxprpl_Context *ctx)
{
    (void)ctx;
}

bool toxprpl_av_has_active_call(const Toxprpl_Context *ctx)
{
    (void)ctx;
    return false;
}

void toxprpl_av_on_friend_connection(
    Toxprpl_Context *ctx, Tox_Friend_Number friend_number, bool online)
{
    (void)ctx;
    (void)friend_number;
    (void)online;
}

void toxprpl_av_cancel_friend(Toxprpl_Context *ctx, Tox_Friend_Number friend_number)
{
    (void)ctx;
    (void)friend_number;
}

PurpleMediaCaps toxprpl_get_media_caps(PurpleAccount *account, const char *who)
{
    (void)account;
    (void)who;
    return PURPLE_MEDIA_CAPS_NONE;
}

gboolean toxprpl_initiate_media(
    PurpleAccount *account, const char *who, PurpleMediaSessionType type)
{
    (void)account;
    (void)who;
    (void)type;
    return FALSE;
}

#else /* TOXPRPL_ENABLE_AV */

#include "toxprpl_fs.h"
#include "toxprpl_hex.h"

#include <gst/audio/audio.h>
#include <gst/video/video.h>
#include <media-gst.h>
#include <tox/toxav.h>

#define TOXPRPL_AV_SESSION_AUDIO "audio"
#define TOXPRPL_AV_SESSION_VIDEO "video"

#define TOXPRPL_AV_AUDIO_BIT_RATE 48U
#define TOXPRPL_AV_AUDIO_MIN_BIT_RATE 16U
#define TOXPRPL_AV_VIDEO_BIT_RATE 1500U
#define TOXPRPL_AV_VIDEO_MIN_BIT_RATE 100U

#define TOXPRPL_AV_AUDIO_FRAME_MS 20U
#define TOXPRPL_AV_AUDIO_FRAME_SAMPLES \
    ((TOXPRPL_FS_AUDIO_RATE * TOXPRPL_AV_AUDIO_FRAME_MS) / 1000U)
#define TOXPRPL_AV_MAX_QUEUED_AUDIO_FRAMES 10U
#define TOXPRPL_AV_MAX_RECV_AUDIO_SAMPLES 48000U
#define TOXPRPL_AV_MAX_VIDEO_DIM 4096U

#define TOXPRPL_AV_MIN_ITER_MS 5U
#define TOXPRPL_AV_MAX_ITER_MS 50U
#define TOXPRPL_AV_CANCEL_RETRY_MS 20U

/* Default video caps built into libpurple (mediamanager.c). */
#define TOXPRPL_AV_PURPLE_DEFAULT_VIDEO_CAPS \
    "video/x-raw, width=[250,352], height=[200,288], framerate=[1/1,20/1]"
#define TOXPRPL_AV_VIDEO_CAPS \
    "video/x-raw, width=[320,1280], height=[240,720], framerate=[1/1,60/1]"

typedef struct Toxprpl_Call Toxprpl_Call;

/*
 * All ToxAV calls stay on the GLib main thread (the Tox thread). Running them
 * on a worker thread races with tox_iterate without thread safety, and can
 * deadlock on tox_lock vs the ToxAV mutex when thread safety is turned on.
 * GStreamer streaming threads only push samples into this bounded queue.
 */
typedef struct Toxprpl_Send_Queue {
    gint ref_count;
    GMutex lock;
    Toxprpl_Call *call;
    bool can_send_audio;
    bool can_send_video;
    uint8_t audio_channels;
    GByteArray *audio_pcm;
    GstSample *pending_video;
    guint drain_source_id;
} Toxprpl_Send_Queue;

struct Toxprpl_Call {
    Toxprpl_Av *av;
    Tox_Friend_Number friend_number;
    char peer_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    PurpleMedia *media;
    unsigned int streams_added;

    Toxprpl_Send_Queue *queue;
    Toxprpl_Fs_Endpoint *audio_ep;
    Toxprpl_Fs_Endpoint *video_ep;

    uint32_t recv_audio_rate;
    uint8_t recv_audio_channels;
    GstCaps *recv_audio_caps;

    uint16_t recv_video_width;
    uint16_t recv_video_height;
    GstCaps *recv_video_caps;

    uint8_t *video_pack_buf;
    size_t video_pack_cap;

    uint32_t audio_bit_rate;
    uint32_t video_bit_rate;
    uint32_t applied_audio_br;
    uint32_t applied_video_br;
    uint32_t peer_state;

    guint sync_timer;

    bool initiator;
    bool has_audio;
    bool has_video;
    bool peer_initial_audio;
    bool peer_initial_video;
    bool active;
    bool pending_answer;
    bool local_muted;
    bool local_video_paused;
    bool local_hold;
    bool tox_held;
    bool tox_audio_muted;
    bool tox_video_hidden;
    bool tox_ended;
    bool ending;
};

struct Toxprpl_Av {
    Toxprpl_Context *ctx;
    ToxAV *toxav;
    /* Key: GUINT_TO_POINTER(friend_number) -> Toxprpl_Call * */
    GHashTable *calls;
    /* Set of GUINT_TO_POINTER(friend_number) waiting for a deferred CANCEL. */
    GHashTable *pending_cancels;
    guint cancel_timer;
    guint iterate_timer;
    unsigned int in_callback;
    bool closing;
};

static GModule *g_plugin_module = NULL;

static void av_schedule_iterate(Toxprpl_Av *av, bool immediate);
static void av_request_cancel(Toxprpl_Av *av, Tox_Friend_Number friend_number);
static void call_finish(Toxprpl_Call *call, bool end_media, bool cancel_tox);
static void call_sync_controls(Toxprpl_Call *call);
static void call_schedule_sync(Toxprpl_Call *call);
static gboolean drain_send_queue_cb(gpointer data);

bool toxprpl_av_copy_plane(
    uint8_t *dst, size_t dst_stride,
    const uint8_t *src, int32_t src_stride,
    size_t width, size_t height)
{
    if (dst == NULL || src == NULL || width == 0 || height == 0 || dst_stride < width) {
        return false;
    }
    /* Widen before negating so INT32_MIN doesn't overflow. */
    const int64_t wide = (int64_t)src_stride;
    const uint64_t abs_stride = (uint64_t)(wide < 0 ? -wide : wide);
    if (abs_stride < width || abs_stride > SIZE_MAX / height) {
        return false;
    }
    const size_t step = (size_t)abs_stride;
    for (size_t row = 0; row < height; ++row) {
        const size_t src_row = wide < 0 ? (height - 1 - row) : row;
        memcpy(dst + row * dst_stride, src + src_row * step, width);
    }
    return true;
}

static bool friend_pubkey_hex(
    const Tox *tox, Tox_Friend_Number friend_number,
    char out[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1])
{
    uint8_t pk[TOX_PUBLIC_KEY_SIZE];
    Tox_Err_Friend_Get_Public_Key err = TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK;
    if (!tox_friend_get_public_key(tox, friend_number, pk, &err)
        || err != TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK) {
        return false;
    }
    toxprpl_bytes_to_hex(pk, sizeof(pk), out);
    return true;
}

static bool friend_is_online(const Tox *tox, Tox_Friend_Number friend_number)
{
    Tox_Err_Friend_Query err = TOX_ERR_FRIEND_QUERY_OK;
    const Tox_Connection conn = tox_friend_get_connection_status(tox, friend_number, &err);
    return err == TOX_ERR_FRIEND_QUERY_OK && conn != TOX_CONNECTION_NONE;
}

/* --- Send queue --- */

static Toxprpl_Send_Queue *send_queue_new(Toxprpl_Call *call)
{
    Toxprpl_Send_Queue *q = g_new0(Toxprpl_Send_Queue, 1);
    q->ref_count = 1;
    g_mutex_init(&q->lock);
    q->call = call;
    q->audio_pcm = g_byte_array_new();
    return q;
}

static Toxprpl_Send_Queue *send_queue_ref(Toxprpl_Send_Queue *q)
{
    g_atomic_int_inc(&q->ref_count);
    return q;
}

static void send_queue_unref(gpointer data)
{
    Toxprpl_Send_Queue *q = (Toxprpl_Send_Queue *)data;
    if (q == NULL) {
        return;
    }
    if (g_atomic_int_dec_and_test(&q->ref_count)) {
        if (q->pending_video != NULL) {
            gst_sample_unref(q->pending_video);
        }
        g_byte_array_free(q->audio_pcm, TRUE);
        g_mutex_clear(&q->lock);
        g_free(q);
    }
}

static void send_queue_detach(Toxprpl_Send_Queue *q)
{
    if (q == NULL) {
        return;
    }
    g_mutex_lock(&q->lock);
    q->call = NULL;
    q->can_send_audio = false;
    q->can_send_video = false;
    g_byte_array_set_size(q->audio_pcm, 0);
    GstSample *video = q->pending_video;
    q->pending_video = NULL;
    const guint source_id = q->drain_source_id;
    q->drain_source_id = 0;
    g_mutex_unlock(&q->lock);

    if (video != NULL) {
        gst_sample_unref(video);
    }
    if (source_id != 0) {
        g_source_remove(source_id);
    }
}

/* The caller must hold q->lock. */
static void send_queue_schedule_locked(Toxprpl_Send_Queue *q)
{
    if (q->drain_source_id == 0 && q->call != NULL) {
        q->drain_source_id = g_idle_add_full(
            G_PRIORITY_DEFAULT, drain_send_queue_cb, send_queue_ref(q), send_queue_unref);
    }
}

static void on_captured_audio(GstSample *sample, void *user_data)
{
    Toxprpl_Send_Queue *q = (Toxprpl_Send_Queue *)user_data;
    GstCaps *caps = gst_sample_get_caps(sample);
    GstBuffer *buf = gst_sample_get_buffer(sample);
    if (caps == NULL || buf == NULL) {
        return;
    }

    GstAudioInfo info;
    if (!gst_audio_info_from_caps(&info, caps)) {
        return;
    }
    const int rate = GST_AUDIO_INFO_RATE(&info);
    const int channels = GST_AUDIO_INFO_CHANNELS(&info);
    if (rate != TOXPRPL_FS_AUDIO_RATE || (channels != 1 && channels != 2)) {
        return;
    }

    g_mutex_lock(&q->lock);
    const bool want = q->can_send_audio && q->call != NULL;
    g_mutex_unlock(&q->lock);
    if (!want) {
        return;
    }

    GstMapInfo map;
    if (!gst_buffer_map(buf, &map, GST_MAP_READ)) {
        return;
    }

    const size_t sample_bytes = (size_t)channels * sizeof(int16_t);
    const size_t usable = map.size - (map.size % sample_bytes);
    const size_t frame_bytes = TOXPRPL_AV_AUDIO_FRAME_SAMPLES * sample_bytes;
    const size_t max_bytes = TOXPRPL_AV_MAX_QUEUED_AUDIO_FRAMES * frame_bytes;

    if (usable > 0) {
        g_mutex_lock(&q->lock);
        if (q->can_send_audio && q->call != NULL) {
            if (q->audio_channels != (uint8_t)channels) {
                g_byte_array_set_size(q->audio_pcm, 0);
                q->audio_channels = (uint8_t)channels;
            }
            const uint8_t *src = map.data;
            size_t len = usable;
            if (len > max_bytes) {
                src += len - max_bytes;
                len = max_bytes;
                g_byte_array_set_size(q->audio_pcm, 0);
            }
            g_byte_array_append(q->audio_pcm, src, (guint)len);
            if (q->audio_pcm->len > max_bytes) {
                const size_t excess = q->audio_pcm->len - max_bytes;
                const size_t drop = ((excess + frame_bytes - 1) / frame_bytes) * frame_bytes;
                g_byte_array_remove_range(
                    q->audio_pcm, 0, (guint)(drop < q->audio_pcm->len ? drop : q->audio_pcm->len));
            }
            if (q->audio_pcm->len >= frame_bytes) {
                send_queue_schedule_locked(q);
            }
        }
        g_mutex_unlock(&q->lock);
    }

    gst_buffer_unmap(buf, &map);
}

static void on_captured_video(GstSample *sample, void *user_data)
{
    Toxprpl_Send_Queue *q = (Toxprpl_Send_Queue *)user_data;
    GstSample *old = NULL;

    g_mutex_lock(&q->lock);
    if (q->can_send_video && q->call != NULL) {
        old = q->pending_video;
        q->pending_video = gst_sample_ref(sample);
        send_queue_schedule_locked(q);
    }
    g_mutex_unlock(&q->lock);

    if (old != NULL) {
        gst_sample_unref(old);
    }
}

static void call_send_video_sample(Toxprpl_Call *call, GstSample *sample)
{
    GstCaps *caps = gst_sample_get_caps(sample);
    GstBuffer *buf = gst_sample_get_buffer(sample);
    if (caps == NULL || buf == NULL) {
        return;
    }

    GstVideoInfo info;
    if (!gst_video_info_from_caps(&info, caps)
        || GST_VIDEO_INFO_FORMAT(&info) != GST_VIDEO_FORMAT_I420) {
        return;
    }
    const int w_int = GST_VIDEO_INFO_WIDTH(&info);
    const int h_int = GST_VIDEO_INFO_HEIGHT(&info);
    if (w_int < 2 || h_int < 2
        || (unsigned int)w_int > TOXPRPL_AV_MAX_VIDEO_DIM
        || (unsigned int)h_int > TOXPRPL_AV_MAX_VIDEO_DIM) {
        return;
    }

    GstVideoFrame frame;
    if (!gst_video_frame_map(&frame, &info, buf, GST_MAP_READ)) {
        return;
    }

    const size_t width = (size_t)w_int;
    const size_t height = (size_t)h_int;
    const size_t cw = width / 2;
    const size_t ch = height / 2;

    const uint8_t *y = (const uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 0);
    const uint8_t *u = (const uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 1);
    const uint8_t *v = (const uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 2);
    const gint y_stride = GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 0);
    const gint u_stride = GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 1);
    const gint v_stride = GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 2);

    /* GStreamer pads I420 rows to 4 bytes, while toxav_video_send_frame wants packed planes. */
    if (y_stride != (gint)width || u_stride != (gint)cw || v_stride != (gint)cw) {
        const size_t y_size = width * height;
        const size_t c_size = cw * ch;
        const size_t needed = y_size + 2 * c_size;
        if (needed > call->video_pack_cap) {
            call->video_pack_buf = (uint8_t *)g_realloc(call->video_pack_buf, needed);
            call->video_pack_cap = needed;
        }
        uint8_t *py = call->video_pack_buf;
        uint8_t *pu = py + y_size;
        uint8_t *pv = pu + c_size;
        if (!toxprpl_av_copy_plane(py, width, y, y_stride, width, height)
            || !toxprpl_av_copy_plane(pu, cw, u, u_stride, cw, ch)
            || !toxprpl_av_copy_plane(pv, cw, v, v_stride, cw, ch)) {
            gst_video_frame_unmap(&frame);
            return;
        }
        y = py;
        u = pu;
        v = pv;
    }

    Toxav_Err_Send_Frame err = TOXAV_ERR_SEND_FRAME_OK;
    if (!toxav_video_send_frame(
            call->av->toxav, call->friend_number,
            (uint16_t)width, (uint16_t)height, y, u, v, &err)
        && err != TOXAV_ERR_SEND_FRAME_PAYLOAD_TYPE_DISABLED
        && err != TOXAV_ERR_SEND_FRAME_SYNC) {
        purple_debug_warning(
            TOXPRPL_PLUGIN_ID, "video send failed: %s\n", toxav_err_send_frame_to_string(err));
    }

    gst_video_frame_unmap(&frame);
}

static size_t audio_frame_bytes(uint8_t channels)
{
    return TOXPRPL_AV_AUDIO_FRAME_SAMPLES * (size_t)channels * sizeof(int16_t);
}

/* The caller must hold q->lock. */
static size_t send_queue_audio_frames_locked(const Toxprpl_Send_Queue *q)
{
    if (q->call == NULL || !q->can_send_audio
        || (q->audio_channels != 1 && q->audio_channels != 2)) {
        return 0;
    }
    return q->audio_pcm->len / audio_frame_bytes(q->audio_channels);
}

/* The caller must hold q->lock. */
static bool send_queue_has_video_locked(const Toxprpl_Send_Queue *q)
{
    return q->call != NULL && q->can_send_video && q->pending_video != NULL;
}

static gboolean drain_send_queue_cb(gpointer data)
{
    Toxprpl_Send_Queue *q = (Toxprpl_Send_Queue *)data;
    int16_t pcm[TOXPRPL_AV_AUDIO_FRAME_SAMPLES * 2];

    /* Send only the frames queued now. Capture can queue frames faster than we
     * encode them, and the main loop must get to run in between. */
    g_mutex_lock(&q->lock);
    size_t audio_left = send_queue_audio_frames_locked(q);
    bool video_left = send_queue_has_video_locked(q);
    g_mutex_unlock(&q->lock);

    for (;;) {
        uint8_t channels = 0;
        bool have_audio = false;
        GstSample *video = NULL;
        Toxprpl_Call *call = NULL;

        g_mutex_lock(&q->lock);
        call = q->call;
        if (audio_left > 0 && send_queue_audio_frames_locked(q) > 0) {
            const size_t frame_bytes = audio_frame_bytes(q->audio_channels);
            memcpy(pcm, q->audio_pcm->data, frame_bytes);
            g_byte_array_remove_range(q->audio_pcm, 0, (guint)frame_bytes);
            channels = q->audio_channels;
            have_audio = true;
            --audio_left;
        }
        if (!have_audio && video_left && send_queue_has_video_locked(q)) {
            video = q->pending_video;
            q->pending_video = NULL;
            video_left = false;
        }
        if (!have_audio && video == NULL) {
            if (send_queue_audio_frames_locked(q) > 0 || send_queue_has_video_locked(q)) {
                /* More came while we sent. Send it in the next run. */
                g_mutex_unlock(&q->lock);
                return G_SOURCE_CONTINUE;
            }
            q->drain_source_id = 0;
            g_mutex_unlock(&q->lock);
            return G_SOURCE_REMOVE;
        }
        g_mutex_unlock(&q->lock);

        if (call->ending || call->tox_ended || call->av->closing) {
            if (video != NULL) {
                gst_sample_unref(video);
            }
            continue;
        }

        if (have_audio) {
            Toxav_Err_Send_Frame err = TOXAV_ERR_SEND_FRAME_OK;
            if (!toxav_audio_send_frame(
                    call->av->toxav, call->friend_number, pcm,
                    TOXPRPL_AV_AUDIO_FRAME_SAMPLES, channels, TOXPRPL_FS_AUDIO_RATE, &err)
                && err != TOXAV_ERR_SEND_FRAME_PAYLOAD_TYPE_DISABLED
                && err != TOXAV_ERR_SEND_FRAME_SYNC) {
                purple_debug_warning(
                    TOXPRPL_PLUGIN_ID, "audio send failed: %s\n",
                    toxav_err_send_frame_to_string(err));
            }
        } else if (video != NULL) {
            call_send_video_sample(call, video);
            gst_sample_unref(video);
        }
    }
}

static void call_update_send_flags(Toxprpl_Call *call)
{
    if (call->queue == NULL) {
        return;
    }
    const bool live = call->active && !call->ending && !call->tox_ended
        && !call->local_hold && !call->tox_held;
    const bool send_audio = live && call->has_audio && !call->local_muted
        && call->applied_audio_br > 0
        && (call->peer_state & TOXAV_FRIEND_CALL_STATE_ACCEPTING_A) != 0;
    const bool send_video = live && call->has_video && !call->local_video_paused
        && call->applied_video_br > 0
        && (call->peer_state & TOXAV_FRIEND_CALL_STATE_ACCEPTING_V) != 0;

    GstSample *dropped = NULL;
    g_mutex_lock(&call->queue->lock);
    call->queue->can_send_audio = send_audio;
    call->queue->can_send_video = send_video;
    if (!send_audio) {
        g_byte_array_set_size(call->queue->audio_pcm, 0);
    }
    if (!send_video && call->queue->pending_video != NULL) {
        dropped = call->queue->pending_video;
        call->queue->pending_video = NULL;
    }
    g_mutex_unlock(&call->queue->lock);

    if (dropped != NULL) {
        gst_sample_unref(dropped);
    }
}

/* --- Deferred cancels and ToxAV iteration --- */

static gboolean av_cancel_timer_cb(gpointer data)
{
    Toxprpl_Av *av = (Toxprpl_Av *)data;
    av->cancel_timer = 0;
    if (av->closing || av->toxav == NULL) {
        return FALSE;
    }

    bool retry = false;
    bool need_iterate = false;
    GList *keys = g_hash_table_get_keys(av->pending_cancels);
    for (GList *it = keys; it != NULL; it = it->next) {
        const Tox_Friend_Number fn = (Tox_Friend_Number)GPOINTER_TO_UINT(it->data);
        if (!friend_is_online(av->ctx->tox, fn)) {
            g_hash_table_remove(av->pending_cancels, it->data);
            need_iterate = true;
            continue;
        }
        Toxav_Err_Call_Control err = TOXAV_ERR_CALL_CONTROL_OK;
        if (toxav_call_control(av->toxav, fn, TOXAV_CALL_CONTROL_CANCEL, &err)
            || err != TOXAV_ERR_CALL_CONTROL_SYNC) {
            g_hash_table_remove(av->pending_cancels, it->data);
        } else {
            retry = true;
        }
    }
    g_list_free(keys);

    if (need_iterate && av->in_callback == 0) {
        /* msi_hangup can't send to an offline friend; toxav_iterate times the call out. */
        toxav_iterate(av->toxav);
    }
    if (retry && !av->closing && av->cancel_timer == 0) {
        av->cancel_timer = purple_timeout_add(
            TOXPRPL_AV_CANCEL_RETRY_MS, av_cancel_timer_cb, av);
    }
    return FALSE;
}

static void av_queue_cancel(Toxprpl_Av *av, Tox_Friend_Number friend_number, guint delay_ms)
{
    g_hash_table_add(av->pending_cancels, GUINT_TO_POINTER(friend_number));
    if (av->cancel_timer == 0 && !av->closing) {
        av->cancel_timer = purple_timeout_add(delay_ms, av_cancel_timer_cb, av);
    }
}

static void av_request_cancel(Toxprpl_Av *av, Tox_Friend_Number friend_number)
{
    if (av == NULL || av->toxav == NULL) {
        return;
    }
    /* Hanging up from inside a ToxAV callback is undefined behaviour. */
    if (av->in_callback > 0) {
        av_queue_cancel(av, friend_number, 0);
        return;
    }
    if (!friend_is_online(av->ctx->tox, friend_number)) {
        g_hash_table_remove(av->pending_cancels, GUINT_TO_POINTER(friend_number));
        if (!av->closing) {
            toxav_iterate(av->toxav);
        }
        return;
    }
    Toxav_Err_Call_Control err = TOXAV_ERR_CALL_CONTROL_OK;
    if (toxav_call_control(av->toxav, friend_number, TOXAV_CALL_CONTROL_CANCEL, &err)) {
        g_hash_table_remove(av->pending_cancels, GUINT_TO_POINTER(friend_number));
        return;
    }
    if (err == TOXAV_ERR_CALL_CONTROL_SYNC && !av->closing) {
        av_queue_cancel(av, friend_number, TOXPRPL_AV_CANCEL_RETRY_MS);
    }
}

static gboolean av_iterate_cb(gpointer data)
{
    Toxprpl_Av *av = (Toxprpl_Av *)data;
    av->iterate_timer = 0;
    if (av->closing || av->toxav == NULL || g_hash_table_size(av->calls) == 0) {
        return FALSE;
    }
    toxav_iterate(av->toxav);
    if (!av->closing && av->toxav != NULL && g_hash_table_size(av->calls) > 0) {
        av_schedule_iterate(av, false);
    }
    return FALSE;
}

static void av_schedule_iterate(Toxprpl_Av *av, bool immediate)
{
    if (av == NULL || av->closing || av->toxav == NULL) {
        return;
    }
    if (g_hash_table_size(av->calls) == 0) {
        if (av->iterate_timer != 0) {
            purple_timeout_remove(av->iterate_timer);
            av->iterate_timer = 0;
        }
        return;
    }
    if (immediate && av->iterate_timer != 0) {
        purple_timeout_remove(av->iterate_timer);
        av->iterate_timer = 0;
    }
    if (av->iterate_timer != 0) {
        return;
    }
    guint interval = TOXPRPL_AV_MIN_ITER_MS;
    if (!immediate) {
        const uint32_t want = toxav_iteration_interval(av->toxav);
        interval = CLAMP(want, TOXPRPL_AV_MIN_ITER_MS, TOXPRPL_AV_MAX_ITER_MS);
    }
    av->iterate_timer = purple_timeout_add(interval, av_iterate_cb, av);
}

/* --- Call lifecycle --- */

static void on_media_state_changed(
    PurpleMedia *media, PurpleMediaState state, gchar *sid, gchar *name, gpointer user_data);
static void on_media_stream_info(
    PurpleMedia *media, PurpleMediaInfoType type, gchar *sid, gchar *name,
    gboolean local, gpointer user_data);

static void call_detach_endpoint(Toxprpl_Fs_Endpoint **slot)
{
    if (*slot != NULL) {
        toxprpl_fs_endpoint_detach(*slot);
        toxprpl_fs_endpoint_unref(*slot);
        *slot = NULL;
    }
}

static void call_finish(Toxprpl_Call *call, bool end_media, bool cancel_tox)
{
    if (call == NULL || call->ending) {
        return;
    }
    call->ending = true;
    Toxprpl_Av *av = call->av;
    const Tox_Friend_Number fn = call->friend_number;
    const bool do_cancel = cancel_tox && !call->tox_ended;
    call->tox_ended = true;

    if (call->sync_timer != 0) {
        purple_timeout_remove(call->sync_timer);
        call->sync_timer = 0;
    }
    if (av != NULL && av->calls != NULL
        && g_hash_table_lookup(av->calls, GUINT_TO_POINTER(fn)) == call) {
        g_hash_table_remove(av->calls, GUINT_TO_POINTER(fn));
    }

    send_queue_detach(call->queue);
    call_detach_endpoint(&call->audio_ep);
    call_detach_endpoint(&call->video_ep);

    PurpleMedia *media = call->media;
    const unsigned int streams_added = call->streams_added;
    call->media = NULL;
    if (media != NULL) {
        g_signal_handlers_disconnect_by_data(media, call);
        purple_media_set_prpl_data(media, NULL);
    }

    if (do_cancel) {
        av_request_cancel(av, fn);
    }

    if (end_media && media != NULL) {
        if (streams_added > 0) {
            purple_media_end(media, NULL, NULL);
        } else {
            /* purple_media_end is a no-op before the first session is added. */
            g_signal_emit_by_name(media, "state-changed", PURPLE_MEDIA_STATE_END, NULL, NULL);
            g_object_unref(media);
        }
    }

    send_queue_unref(call->queue);
    gst_clear_caps(&call->recv_audio_caps);
    gst_clear_caps(&call->recv_video_caps);
    g_free(call->video_pack_buf);
    g_free(call);

    if (av != NULL && !av->closing) {
        av_schedule_iterate(av, false);
    }
}

static gboolean call_sync_timer_cb(gpointer data)
{
    Toxprpl_Call *call = (Toxprpl_Call *)data;
    call->sync_timer = 0;
    call_sync_controls(call);
    return FALSE;
}

static void call_schedule_sync_after(Toxprpl_Call *call, guint delay_ms)
{
    if (call->ending || call->tox_ended || call->av->closing || call->sync_timer != 0) {
        return;
    }
    call->sync_timer = purple_timeout_add(delay_ms, call_sync_timer_cb, call);
}

static void call_schedule_sync(Toxprpl_Call *call)
{
    call_schedule_sync_after(call, 0);
}

/* Returns true only if the call is still alive and now active. */
static bool call_answer_now(Toxprpl_Call *call)
{
    Toxprpl_Av *av = call->av;
    call->pending_answer = false;
    const uint32_t abr = (call->has_audio && !call->local_muted) ? call->audio_bit_rate : 0;
    const uint32_t vbr = (call->has_video && !call->local_video_paused) ? call->video_bit_rate : 0;

    Toxav_Err_Answer err = TOXAV_ERR_ANSWER_OK;
    if (!toxav_answer(av->toxav, call->friend_number, abr, vbr, &err)) {
        if (err == TOXAV_ERR_ANSWER_SYNC) {
            call->pending_answer = true;
            call_schedule_sync_after(call, TOXPRPL_AV_CANCEL_RETRY_MS);
            return false;
        }
        if (call->media != NULL) {
            purple_media_error(
                call->media, "Could not answer Tox call: %s", toxav_err_answer_to_string(err));
        }
        call_finish(call, true, err != TOXAV_ERR_ANSWER_FRIEND_NOT_CALLING);
        return false;
    }

    call->active = true;
    call->applied_audio_br = abr;
    call->applied_video_br = vbr;
    /* ToxAV doesn't emit call_state on the callee when toxav_answer succeeds. */
    call->peer_state = TOXAV_FRIEND_CALL_STATE_ACCEPTING_A | TOXAV_FRIEND_CALL_STATE_ACCEPTING_V;
    if (call->peer_initial_audio) {
        call->peer_state |= TOXAV_FRIEND_CALL_STATE_SENDING_A;
    }
    if (call->peer_initial_video) {
        call->peer_state |= TOXAV_FRIEND_CALL_STATE_SENDING_V;
    }
    av_schedule_iterate(av, true);
    return true;
}

static void call_sync_controls(Toxprpl_Call *call)
{
    if (call == NULL || call->ending || call->tox_ended || call->av->closing) {
        return;
    }
    Toxprpl_Av *av = call->av;
    if (av->in_callback > 0) {
        call_schedule_sync(call);
        return;
    }
    if (call->pending_answer && !call->active) {
        if (!call_answer_now(call)) {
            return;
        }
    }
    if (!call->active) {
        call_update_send_flags(call);
        return;
    }

    const Tox_Friend_Number fn = call->friend_number;
    if (call->local_hold && !call->tox_held) {
        Toxav_Err_Call_Control err = TOXAV_ERR_CALL_CONTROL_OK;
        if (toxav_call_control(av->toxav, fn, TOXAV_CALL_CONTROL_PAUSE, &err)) {
            call->tox_held = true;
        }
        call_update_send_flags(call);
        return;
    }
    if (!call->local_hold && call->tox_held) {
        Toxav_Err_Call_Control err = TOXAV_ERR_CALL_CONTROL_OK;
        if (!toxav_call_control(av->toxav, fn, TOXAV_CALL_CONTROL_RESUME, &err)) {
            call_update_send_flags(call);
            return;
        }
        call->tox_held = false;
    }
    /* Don't change bit rates while held; ToxAV XORs capability bits against 0. */
    if (call->tox_held) {
        call_update_send_flags(call);
        return;
    }

    if (!call->has_audio && !call->tox_audio_muted) {
        if (toxav_call_control(av->toxav, fn, TOXAV_CALL_CONTROL_MUTE_AUDIO, NULL)) {
            call->tox_audio_muted = true;
        }
    }
    if (!call->has_video && !call->tox_video_hidden) {
        if (toxav_call_control(av->toxav, fn, TOXAV_CALL_CONTROL_HIDE_VIDEO, NULL)) {
            call->tox_video_hidden = true;
        }
    }

    const uint32_t want_abr = (call->has_audio && !call->local_muted) ? call->audio_bit_rate : 0;
    if (want_abr != call->applied_audio_br) {
        if (toxav_audio_set_bit_rate(av->toxav, fn, want_abr, NULL)) {
            call->applied_audio_br = want_abr;
        }
    }

    const uint32_t want_vbr =
        (call->has_video && !call->local_video_paused) ? call->video_bit_rate : 0;
    if (want_vbr != call->applied_video_br) {
        if (toxav_video_set_bit_rate(av->toxav, fn, want_vbr, NULL)) {
            call->applied_video_br = want_vbr;
        }
    }

    call_update_send_flags(call);
}

static void on_media_state_changed(
    PurpleMedia *media, PurpleMediaState state, gchar *sid, gchar *name, gpointer user_data)
{
    (void)media;
    Toxprpl_Call *call = (Toxprpl_Call *)user_data;
    if (call == NULL || call->ending || state != PURPLE_MEDIA_STATE_END) {
        return;
    }

    if (sid != NULL && name == NULL) {
        if (strcmp(sid, TOXPRPL_AV_SESSION_AUDIO) == 0) {
            call->has_audio = false;
            call_detach_endpoint(&call->audio_ep);
        } else if (strcmp(sid, TOXPRPL_AV_SESSION_VIDEO) == 0) {
            call->has_video = false;
            call_detach_endpoint(&call->video_ep);
        }
        call_update_send_flags(call);
        /* Defer this so a full hangup or a per-session reject in Pidgin only sends CANCEL. */
        if (call->active && (call->has_audio || call->has_video)) {
            call_schedule_sync(call);
        }
    } else if (sid == NULL && name == NULL) {
        call_finish(call, false, true);
    }
}

static void on_media_stream_info(
    PurpleMedia *media, PurpleMediaInfoType type, gchar *sid, gchar *name,
    gboolean local, gpointer user_data)
{
    (void)media;
    Toxprpl_Call *call = (Toxprpl_Call *)user_data;
    if (call == NULL || call->ending || !local) {
        return;
    }

    switch (type) {
    case PURPLE_MEDIA_INFO_ACCEPT:
        if (!call->initiator && !call->active && !call->pending_answer
            && sid == NULL && name == NULL) {
            call->pending_answer = true;
            call_sync_controls(call);
        }
        break;
    case PURPLE_MEDIA_INFO_MUTE:
    case PURPLE_MEDIA_INFO_UNMUTE:
        if (sid == NULL || strcmp(sid, TOXPRPL_AV_SESSION_AUDIO) == 0) {
            call->local_muted = (type == PURPLE_MEDIA_INFO_MUTE);
            call_sync_controls(call);
        }
        break;
    case PURPLE_MEDIA_INFO_PAUSE:
    case PURPLE_MEDIA_INFO_UNPAUSE:
        if (sid == NULL || strcmp(sid, TOXPRPL_AV_SESSION_VIDEO) == 0) {
            call->local_video_paused = (type == PURPLE_MEDIA_INFO_PAUSE);
            call_sync_controls(call);
        }
        break;
    case PURPLE_MEDIA_INFO_HOLD:
    case PURPLE_MEDIA_INFO_UNHOLD:
        call->local_hold = (type == PURPLE_MEDIA_INFO_HOLD);
        call_sync_controls(call);
        break;
    case PURPLE_MEDIA_INFO_HANGUP:
    case PURPLE_MEDIA_INFO_REJECT:
        /* purple_media_stream_info calls purple_media_end next; clean up on END. */
        break;
    }
}

/*
 * libpurple only has one global video caps setting, so widening it also affects
 * other protocols in the same session (e.g. XMPP Jingle). This is deliberate.
 * The default 20 fps cap rejects 30 fps webcams when there is no videorate.
 */
static void widen_default_video_caps(PurpleMediaManager *manager)
{
    GstCaps *current = purple_media_manager_get_video_caps(manager);
    GstCaps *fallback = gst_caps_from_string(TOXPRPL_AV_PURPLE_DEFAULT_VIDEO_CAPS);
    if (current != NULL && fallback != NULL && gst_caps_is_equal(current, fallback)) {
        GstCaps *wider = gst_caps_from_string(TOXPRPL_AV_VIDEO_CAPS);
        if (wider != NULL) {
            purple_media_manager_set_video_caps(manager, wider);
        }
    }
    gst_clear_caps(&fallback);
}

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static bool call_add_stream(
    Toxprpl_Call *call, const char *sess_id, PurpleMediaSessionType type,
    Toxprpl_Fs_Sample_Cb cb, Toxprpl_Fs_Endpoint **out_ep)
{
    Toxprpl_Av *av = call->av;
    const Tox_Friend_Number fn = call->friend_number;
    Toxprpl_Fs_Endpoint *ep = toxprpl_fs_endpoint_new(
        cb, send_queue_ref(call->queue), send_queue_unref);
    /* Store before adding so a synchronous END handler during add_stream cleans it up. */
    *out_ep = ep;
    GParameter param = {
        .name = TOXPRPL_FS_PARAM_ENDPOINT,
        .value = G_VALUE_INIT,
    };
    g_value_init(&param.value, G_TYPE_POINTER);
    g_value_set_pointer(&param.value, ep);

    const gboolean ok = purple_media_add_stream(
        call->media, sess_id, call->peer_hex, type,
        call->initiator ? TRUE : FALSE,
        TOXPRPL_FS_TRANSMITTER_NAME, 1, &param);
    if (g_hash_table_lookup(av->calls, GUINT_TO_POINTER(fn)) != call) {
        return true;
    }
    if (!ok) {
        call_detach_endpoint(out_ep);
        return false;
    }
    ++call->streams_added;
    return true;
}
G_GNUC_END_IGNORE_DEPRECATIONS

static Toxprpl_Call *call_create(
    Toxprpl_Av *av,
    PurpleMediaManager *manager,
    Tox_Friend_Number friend_number,
    bool initiator,
    bool want_audio,
    bool want_video,
    bool peer_audio,
    bool peer_video)
{
    char peer_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    if (!friend_pubkey_hex(av->ctx->tox, friend_number, peer_hex)) {
        return NULL;
    }
    if (!toxprpl_fs_register(g_plugin_module)) {
        purple_debug_error(TOXPRPL_PLUGIN_ID, "could not register %s\n", TOXPRPL_FS_CONFERENCE_NAME);
        return NULL;
    }
    if (want_video) {
        widen_default_video_caps(manager);
    }

    PurpleMedia *media = purple_media_manager_create_media(
        manager, av->ctx->account, TOXPRPL_FS_CONFERENCE_NAME,
        peer_hex, initiator ? TRUE : FALSE);
    if (media == NULL) {
        return NULL;
    }

    Toxprpl_Call *call = g_new0(Toxprpl_Call, 1);
    call->av = av;
    call->friend_number = friend_number;
    memcpy(call->peer_hex, peer_hex, sizeof(peer_hex));
    call->media = media;
    call->queue = send_queue_new(call);
    call->audio_bit_rate = TOXPRPL_AV_AUDIO_BIT_RATE;
    call->video_bit_rate = TOXPRPL_AV_VIDEO_BIT_RATE;
    call->initiator = initiator;
    call->has_audio = want_audio;
    call->has_video = want_video;
    call->peer_initial_audio = peer_audio;
    call->peer_initial_video = peer_video;

    g_hash_table_insert(av->calls, GUINT_TO_POINTER(friend_number), call);
    purple_media_set_prpl_data(media, call);
    g_signal_connect(media, "state-changed", G_CALLBACK(on_media_state_changed), call);
    g_signal_connect(media, "stream-info", G_CALLBACK(on_media_stream_info), call);

    if (want_audio && !call_add_stream(
            call, TOXPRPL_AV_SESSION_AUDIO, PURPLE_MEDIA_AUDIO,
            on_captured_audio, &call->audio_ep)) {
        purple_media_error(media, "Could not start audio stream.");
        call_finish(call, true, false);
        return NULL;
    }
    if (g_hash_table_lookup(av->calls, GUINT_TO_POINTER(friend_number)) != call) {
        return NULL;
    }
    if (want_video && !call_add_stream(
            call, TOXPRPL_AV_SESSION_VIDEO, PURPLE_MEDIA_VIDEO,
            on_captured_video, &call->video_ep)) {
        purple_media_error(media, "Could not start video stream.");
        call_finish(call, true, false);
        return NULL;
    }
    if (g_hash_table_lookup(av->calls, GUINT_TO_POINTER(friend_number)) != call) {
        return NULL;
    }
    return call;
}

/* --- ToxAV callbacks --- */

static void on_toxav_call(
    ToxAV *toxav, Tox_Friend_Number friend_number,
    bool audio_enabled, bool video_enabled, void *user_data)
{
    (void)toxav;
    Toxprpl_Av *av = (Toxprpl_Av *)user_data;
    if (av == NULL || av->closing || av->ctx->closing) {
        return;
    }

    ++av->in_callback;
    g_hash_table_remove(av->pending_cancels, GUINT_TO_POINTER(friend_number));

    if (g_hash_table_contains(av->calls, GUINT_TO_POINTER(friend_number))) {
        purple_debug_warning(
            TOXPRPL_PLUGIN_ID, "ignoring duplicate incoming call from friend %u\n", friend_number);
        --av->in_callback;
        return;
    }

    PurpleMediaManager *manager = purple_media_manager_get();
    const PurpleMediaCaps ui_caps =
        manager != NULL ? purple_media_manager_get_ui_caps(manager) : PURPLE_MEDIA_CAPS_NONE;
    const bool ui_audio = (ui_caps & (PURPLE_MEDIA_CAPS_AUDIO | PURPLE_MEDIA_CAPS_AUDIO_VIDEO)) != 0;
    const bool ui_video = (ui_caps & (PURPLE_MEDIA_CAPS_VIDEO | PURPLE_MEDIA_CAPS_AUDIO_VIDEO)) != 0;
    bool want_audio = audio_enabled && ui_audio;
    bool want_video = video_enabled && ui_video;
    if (want_audio && want_video && (ui_caps & PURPLE_MEDIA_CAPS_AUDIO_VIDEO) == 0) {
        want_video = false;
    }

    if (!want_audio && !want_video) {
        av_request_cancel(av, friend_number);
        --av->in_callback;
        return;
    }

    Toxprpl_Call *call = call_create(
        av, manager, friend_number, false, want_audio, want_video, audio_enabled, video_enabled);
    if (call == NULL) {
        av_request_cancel(av, friend_number);
    } else {
        av_schedule_iterate(av, true);
    }
    --av->in_callback;
}

static void on_toxav_call_state(
    ToxAV *toxav, Tox_Friend_Number friend_number, uint32_t state, void *user_data)
{
    (void)toxav;
    Toxprpl_Av *av = (Toxprpl_Av *)user_data;
    if (av == NULL || av->closing) {
        return;
    }

    ++av->in_callback;
    const bool is_error = (state & TOXAV_FRIEND_CALL_STATE_ERROR) != 0;
    const bool is_finished = (state & TOXAV_FRIEND_CALL_STATE_FINISHED) != 0;
    if (is_error || is_finished) {
        g_hash_table_remove(av->pending_cancels, GUINT_TO_POINTER(friend_number));
    }

    Toxprpl_Call *call = (Toxprpl_Call *)g_hash_table_lookup(
        av->calls, GUINT_TO_POINTER(friend_number));
    if (call == NULL || call->ending) {
        --av->in_callback;
        return;
    }

    if (is_error || is_finished) {
        call->tox_ended = true;
        if (is_error && call->media != NULL) {
            purple_media_error(call->media, "The call ended due to an error.");
        }
        call_finish(call, true, false);
        --av->in_callback;
        return;
    }

    call->peer_state = state;
    if (!call->active) {
        call->active = true;
        if (call->media != NULL) {
            purple_media_stream_info(
                call->media, PURPLE_MEDIA_INFO_ACCEPT, NULL, NULL, FALSE);
        }
        if (g_hash_table_lookup(av->calls, GUINT_TO_POINTER(friend_number)) == call) {
            call_update_send_flags(call);
            call_schedule_sync(call);
            av_schedule_iterate(av, true);
        }
    } else {
        call_update_send_flags(call);
    }
    --av->in_callback;
}

static void on_toxav_audio_bit_rate(
    ToxAV *toxav, Tox_Friend_Number friend_number, Toxav_Bit_Rate bit_rate, void *user_data)
{
    (void)toxav;
    Toxprpl_Av *av = (Toxprpl_Av *)user_data;
    if (av == NULL || av->closing) {
        return;
    }
    Toxprpl_Call *call = (Toxprpl_Call *)g_hash_table_lookup(
        av->calls, GUINT_TO_POINTER(friend_number));
    if (call == NULL || call->ending) {
        return;
    }
    call->audio_bit_rate = CLAMP(
        bit_rate, TOXPRPL_AV_AUDIO_MIN_BIT_RATE, TOXPRPL_AV_AUDIO_BIT_RATE);
    if (call->active && !call->local_muted && !call->local_hold) {
        call_schedule_sync(call);
    }
}

static void on_toxav_video_bit_rate(
    ToxAV *toxav, Tox_Friend_Number friend_number, Toxav_Bit_Rate bit_rate, void *user_data)
{
    (void)toxav;
    Toxprpl_Av *av = (Toxprpl_Av *)user_data;
    if (av == NULL || av->closing) {
        return;
    }
    Toxprpl_Call *call = (Toxprpl_Call *)g_hash_table_lookup(
        av->calls, GUINT_TO_POINTER(friend_number));
    if (call == NULL || call->ending) {
        return;
    }
    call->video_bit_rate = CLAMP(
        bit_rate, TOXPRPL_AV_VIDEO_MIN_BIT_RATE, TOXPRPL_AV_VIDEO_BIT_RATE);
    if (call->active && !call->local_video_paused && !call->local_hold) {
        call_schedule_sync(call);
    }
}

static void on_toxav_audio_receive_frame(
    ToxAV *toxav, Tox_Friend_Number friend_number,
    const int16_t *pcm, size_t sample_count,
    Toxav_Channels channels, Toxav_Sampling_Rate sampling_rate, void *user_data)
{
    (void)toxav;
    Toxprpl_Av *av = (Toxprpl_Av *)user_data;
    if (av == NULL || av->closing || pcm == NULL || sample_count == 0
        || sample_count > TOXPRPL_AV_MAX_RECV_AUDIO_SAMPLES
        || (channels != 1 && channels != 2)
        || sampling_rate < 8000 || sampling_rate > 192000) {
        return;
    }

    Toxprpl_Call *call = (Toxprpl_Call *)g_hash_table_lookup(
        av->calls, GUINT_TO_POINTER(friend_number));
    if (call == NULL || call->ending || !call->active || call->local_hold
        || call->audio_ep == NULL) {
        return;
    }

    if (call->recv_audio_caps == NULL
        || call->recv_audio_rate != sampling_rate
        || call->recv_audio_channels != channels) {
        GstAudioInfo info;
        gst_audio_info_init(&info);
        const GstAudioFormat fmt =
            G_BYTE_ORDER == G_LITTLE_ENDIAN ? GST_AUDIO_FORMAT_S16LE : GST_AUDIO_FORMAT_S16BE;
        gst_audio_info_set_format(&info, fmt, (gint)sampling_rate, (gint)channels, NULL);
        GstCaps *caps = gst_audio_info_to_caps(&info);
        if (caps == NULL) {
            return;
        }
        gst_clear_caps(&call->recv_audio_caps);
        call->recv_audio_caps = caps;
        call->recv_audio_rate = sampling_rate;
        call->recv_audio_channels = channels;
    }

    const size_t nbytes = sample_count * (size_t)channels * sizeof(int16_t);
    GstBuffer *buf = gst_buffer_new_allocate(NULL, nbytes, NULL);
    if (buf == NULL) {
        return;
    }
    gst_buffer_fill(buf, 0, pcm, nbytes);
    GST_BUFFER_DURATION(buf) = gst_util_uint64_scale_int(
        (guint64)sample_count, GST_SECOND, (gint)sampling_rate);

    ++av->in_callback;
    toxprpl_fs_endpoint_push(call->audio_ep, buf, call->recv_audio_caps);
    --av->in_callback;
}

static void on_toxav_video_receive_frame(
    ToxAV *toxav, Tox_Friend_Number friend_number,
    Toxav_Width width, Toxav_Height height,
    const uint8_t *y, const uint8_t *u, const uint8_t *v,
    int32_t ystride, int32_t ustride, int32_t vstride, void *user_data)
{
    (void)toxav;
    Toxprpl_Av *av = (Toxprpl_Av *)user_data;
    if (av == NULL || av->closing || y == NULL || u == NULL || v == NULL
        || width == 0 || height == 0
        || width > TOXPRPL_AV_MAX_VIDEO_DIM || height > TOXPRPL_AV_MAX_VIDEO_DIM) {
        return;
    }

    Toxprpl_Call *call = (Toxprpl_Call *)g_hash_table_lookup(
        av->calls, GUINT_TO_POINTER(friend_number));
    if (call == NULL || call->ending || !call->active || call->local_hold
        || call->video_ep == NULL) {
        return;
    }

    GstVideoInfo info;
    if (!gst_video_info_set_format(&info, GST_VIDEO_FORMAT_I420, width, height)) {
        return;
    }
    if (call->recv_video_caps == NULL
        || call->recv_video_width != width
        || call->recv_video_height != height) {
        GstCaps *caps = gst_video_info_to_caps(&info);
        if (caps == NULL) {
            return;
        }
        gst_clear_caps(&call->recv_video_caps);
        call->recv_video_caps = caps;
        call->recv_video_width = width;
        call->recv_video_height = height;
    }

    GstBuffer *buf = gst_buffer_new_allocate(NULL, GST_VIDEO_INFO_SIZE(&info), NULL);
    if (buf == NULL) {
        return;
    }
    GstVideoFrame frame;
    if (!gst_video_frame_map(&frame, &info, buf, GST_MAP_WRITE)) {
        gst_buffer_unref(buf);
        return;
    }

    const size_t cw = ((size_t)width + 1) / 2;
    const size_t ch = ((size_t)height + 1) / 2;
    const bool ok = toxprpl_av_copy_plane(
            (uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 0),
            (size_t)GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 0),
            y, ystride, width, height)
        && toxprpl_av_copy_plane(
            (uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 1),
            (size_t)GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 1),
            u, ustride, cw, ch)
        && toxprpl_av_copy_plane(
            (uint8_t *)GST_VIDEO_FRAME_PLANE_DATA(&frame, 2),
            (size_t)GST_VIDEO_FRAME_PLANE_STRIDE(&frame, 2),
            v, vstride, cw, ch);
    gst_video_frame_unmap(&frame);
    if (!ok) {
        gst_buffer_unref(buf);
        return;
    }

    ++av->in_callback;
    toxprpl_fs_endpoint_push(call->video_ep, buf, call->recv_video_caps);
    --av->in_callback;
}

/* --- Public plugin hooks --- */

void toxprpl_av_plugin_load(PurplePlugin *plugin)
{
    g_plugin_module = plugin != NULL ? (GModule *)plugin->handle : NULL;
}

void toxprpl_av_plugin_unload(void)
{
    g_plugin_module = NULL;
}

void toxprpl_av_init(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->tox == NULL || ctx->av != NULL) {
        return;
    }
    if (purple_media_manager_get_type() == G_TYPE_NONE) {
        return;
    }

    Toxav_Err_New err = TOXAV_ERR_NEW_OK;
    ToxAV *toxav = toxav_new(ctx->tox, &err);
    if (toxav == NULL || err != TOXAV_ERR_NEW_OK) {
        purple_debug_warning(
            TOXPRPL_PLUGIN_ID, "could not start ToxAV: %s\n", toxav_err_new_to_string(err));
        return;
    }

    Toxprpl_Av *av = g_new0(Toxprpl_Av, 1);
    av->ctx = ctx;
    av->toxav = toxav;
    av->calls = g_hash_table_new(g_direct_hash, g_direct_equal);
    av->pending_cancels = g_hash_table_new(g_direct_hash, g_direct_equal);
    ctx->av = av;

    toxav_callback_call(toxav, on_toxav_call, av);
    toxav_callback_call_state(toxav, on_toxav_call_state, av);
    toxav_callback_audio_bit_rate(toxav, on_toxav_audio_bit_rate, av);
    toxav_callback_video_bit_rate(toxav, on_toxav_video_bit_rate, av);
    toxav_callback_audio_receive_frame(toxav, on_toxav_audio_receive_frame, av);
    toxav_callback_video_receive_frame(toxav, on_toxav_video_receive_frame, av);
}

void toxprpl_av_close(Toxprpl_Context *ctx)
{
    if (ctx == NULL || ctx->av == NULL) {
        return;
    }
    Toxprpl_Av *av = ctx->av;
    ctx->av = NULL;
    av->closing = true;

    if (av->iterate_timer != 0) {
        purple_timeout_remove(av->iterate_timer);
        av->iterate_timer = 0;
    }
    if (av->cancel_timer != 0) {
        purple_timeout_remove(av->cancel_timer);
        av->cancel_timer = 0;
    }

    GList *calls = g_hash_table_get_values(av->calls);
    for (GList *it = calls; it != NULL; it = it->next) {
        call_finish((Toxprpl_Call *)it->data, true, true);
    }
    g_list_free(calls);

    GList *pending = g_hash_table_get_keys(av->pending_cancels);
    for (GList *it = pending; it != NULL; it = it->next) {
        const Tox_Friend_Number fn = (Tox_Friend_Number)GPOINTER_TO_UINT(it->data);
        if (friend_is_online(ctx->tox, fn)) {
            toxav_call_control(av->toxav, fn, TOXAV_CALL_CONTROL_CANCEL, NULL);
        }
    }
    g_list_free(pending);

    toxav_callback_call(av->toxav, NULL, NULL);
    toxav_callback_call_state(av->toxav, NULL, NULL);
    toxav_callback_audio_bit_rate(av->toxav, NULL, NULL);
    toxav_callback_video_bit_rate(av->toxav, NULL, NULL);
    toxav_callback_audio_receive_frame(av->toxav, NULL, NULL);
    toxav_callback_video_receive_frame(av->toxav, NULL, NULL);
    toxav_kill(av->toxav);
    av->toxav = NULL;

    g_hash_table_destroy(av->pending_cancels);
    g_hash_table_destroy(av->calls);
    g_free(av);
}

bool toxprpl_av_has_active_call(const Toxprpl_Context *ctx)
{
    return ctx != NULL && ctx->av != NULL && g_hash_table_size(ctx->av->calls) > 0;
}

void toxprpl_av_on_friend_connection(
    Toxprpl_Context *ctx, Tox_Friend_Number friend_number, bool online)
{
    if (ctx == NULL || ctx->av == NULL || ctx->closing) {
        return;
    }
    if (!online) {
        toxprpl_av_cancel_friend(ctx, friend_number);
    }
    char pk_hex[TOXPRPL_PUBLIC_KEY_HEX_LEN + 1];
    if (friend_pubkey_hex(ctx->tox, friend_number, pk_hex)) {
        purple_prpl_got_media_caps(ctx->account, pk_hex);
    }
}

void toxprpl_av_cancel_friend(Toxprpl_Context *ctx, Tox_Friend_Number friend_number)
{
    if (ctx == NULL || ctx->av == NULL) {
        return;
    }
    Toxprpl_Av *av = ctx->av;
    Toxprpl_Call *call = (Toxprpl_Call *)g_hash_table_lookup(
        av->calls, GUINT_TO_POINTER(friend_number));
    if (call != NULL) {
        call_finish(call, true, true);
    } else if (g_hash_table_remove(av->pending_cancels, GUINT_TO_POINTER(friend_number))) {
        av_request_cancel(av, friend_number);
    }
}

PurpleMediaCaps toxprpl_get_media_caps(PurpleAccount *account, const char *who)
{
    if (account == NULL || who == NULL) {
        return PURPLE_MEDIA_CAPS_NONE;
    }
    PurpleConnection *gc = purple_account_get_connection(account);
    if (gc == NULL) {
        return PURPLE_MEDIA_CAPS_NONE;
    }
    const Toxprpl_Context *ctx = (const Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || ctx->av == NULL || ctx->closing) {
        return PURPLE_MEDIA_CAPS_NONE;
    }
    const Tox_Friend_Number fn = toxprpl_find_friend(ctx, who);
    if (fn == UINT32_MAX || !friend_is_online(ctx->tox, fn)) {
        return PURPLE_MEDIA_CAPS_NONE;
    }
    PurpleMediaManager *manager = purple_media_manager_get();
    if (manager == NULL) {
        return PURPLE_MEDIA_CAPS_NONE;
    }
    const PurpleMediaCaps supported =
        PURPLE_MEDIA_CAPS_AUDIO | PURPLE_MEDIA_CAPS_VIDEO | PURPLE_MEDIA_CAPS_AUDIO_VIDEO;
    return (PurpleMediaCaps)(purple_media_manager_get_ui_caps(manager) & supported);
}

gboolean toxprpl_initiate_media(
    PurpleAccount *account, const char *who, PurpleMediaSessionType type)
{
    if (account == NULL || who == NULL) {
        return FALSE;
    }
    PurpleConnection *gc = purple_account_get_connection(account);
    if (gc == NULL) {
        return FALSE;
    }
    Toxprpl_Context *ctx = (Toxprpl_Context *)purple_connection_get_protocol_data(gc);
    if (ctx == NULL || ctx->tox == NULL || ctx->av == NULL || ctx->closing) {
        return FALSE;
    }
    Toxprpl_Av *av = ctx->av;
    const Tox_Friend_Number fn = toxprpl_find_friend(ctx, who);
    if (fn == UINT32_MAX || !friend_is_online(ctx->tox, fn)) {
        return FALSE;
    }
    if (g_hash_table_contains(av->calls, GUINT_TO_POINTER(fn))) {
        return FALSE;
    }
    if (g_hash_table_contains(av->pending_cancels, GUINT_TO_POINTER(fn))) {
        av_request_cancel(av, fn);
        if (g_hash_table_contains(av->pending_cancels, GUINT_TO_POINTER(fn))) {
            return FALSE;
        }
    }

    const bool want_audio = (type & PURPLE_MEDIA_AUDIO) != 0;
    const bool want_video = (type & PURPLE_MEDIA_VIDEO) != 0;
    if (!want_audio && !want_video) {
        return FALSE;
    }

    PurpleMediaManager *manager = purple_media_manager_get();
    if (manager == NULL) {
        return FALSE;
    }
    const PurpleMediaCaps ui_caps = purple_media_manager_get_ui_caps(manager);
    if (want_audio && want_video && (ui_caps & PURPLE_MEDIA_CAPS_AUDIO_VIDEO) == 0) {
        return FALSE;
    }
    if (want_audio && !want_video && (ui_caps & PURPLE_MEDIA_CAPS_AUDIO) == 0) {
        return FALSE;
    }
    if (want_video && !want_audio && (ui_caps & PURPLE_MEDIA_CAPS_VIDEO) == 0) {
        return FALSE;
    }

    Toxprpl_Call *call = call_create(
        av, manager, fn, true, want_audio, want_video, false, false);
    if (call == NULL) {
        return FALSE;
    }

    const uint32_t abr = want_audio ? call->audio_bit_rate : 0;
    const uint32_t vbr = want_video ? call->video_bit_rate : 0;
    Toxav_Err_Call err = TOXAV_ERR_CALL_OK;
    if (!toxav_call(av->toxav, fn, abr, vbr, &err)) {
        purple_media_error(
            call->media, "Could not start Tox call: %s", toxav_err_call_to_string(err));
        call_finish(call, true, false);
        return FALSE;
    }
    call->applied_audio_br = abr;
    call->applied_video_br = vbr;
    av_schedule_iterate(av, true);
    return TRUE;
}

#endif /* TOXPRPL_ENABLE_AV */
