/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxprpl_fs.h"

#include <string.h>

#include <farstream/fs-conference.h>
#include <gst/app/gstappsink.h>
#include <gst/app/gstappsrc.h>
#include <gst/audio/audio.h>

/* Keep audio timestamps contiguous across bursts, but snap back on real drift. */
#define TOXPRPL_FS_AUDIO_MAX_GAP (100 * GST_MSECOND)
#define TOXPRPL_FS_AUDIO_MAX_LEAD (200 * GST_MSECOND)
#define TOXPRPL_FS_AUDIO_MAX_BYTES (TOXPRPL_FS_AUDIO_RATE * 2 * 2)
#define TOXPRPL_FS_VIDEO_MAX_BYTES (8 * 1024 * 1024)

typedef struct ToxprplFsConference {
    FsConference parent;
    guint next_session_id;
} ToxprplFsConference;

typedef struct ToxprplFsConferenceClass {
    FsConferenceClass parent_class;
} ToxprplFsConferenceClass;

typedef struct ToxprplFsParticipant {
    FsParticipant parent;
} ToxprplFsParticipant;

typedef struct ToxprplFsParticipantClass {
    FsParticipantClass parent_class;
} ToxprplFsParticipantClass;

typedef struct ToxprplFsSession {
    FsSession parent;
    ToxprplFsConference *conference;
    FsMediaType media_type;
    guint id;
    guint tos;
    gint no_rtcp_timeout;
    GstElement *send_bin;
    GstPad *sink_pad;
    /* Guards endpoint and send_enabled against the appsink streaming thread. */
    GMutex lock;
    Toxprpl_Fs_Endpoint *endpoint;
    bool send_enabled;
    bool disposed;
} ToxprplFsSession;

typedef struct ToxprplFsSessionClass {
    FsSessionClass parent_class;
} ToxprplFsSessionClass;

typedef struct ToxprplFsStream {
    FsStream parent;
    ToxprplFsSession *session;
    FsParticipant *participant;
    FsStreamDirection direction;
    Toxprpl_Fs_Endpoint *endpoint;
    GstElement *recv_bin;
    GstElement *appsrc;
    GstPad *src_pad;
    GstClockTime next_audio_pts;
    bool disposed;
} ToxprplFsStream;

typedef struct ToxprplFsStreamClass {
    FsStreamClass parent_class;
} ToxprplFsStreamClass;

struct Toxprpl_Fs_Endpoint {
    gint ref_count;
    gint detached;
    Toxprpl_Fs_Sample_Cb on_sample;
    void *user_data;
    GDestroyNotify destroy_data;
    /* Weak refs let backend-fs2 dispose the stream before removing its sink. */
    GWeakRef session;
    GWeakRef stream;
};

GType toxprpl_fs_conference_get_type(void);
GType toxprpl_fs_participant_get_type(void);
GType toxprpl_fs_session_get_type(void);
GType toxprpl_fs_stream_get_type(void);

static FsCodec *make_codec(FsMediaType media_type)
{
    if (media_type == FS_MEDIA_TYPE_AUDIO) {
        return fs_codec_new(96, "OPUS", FS_MEDIA_TYPE_AUDIO, TOXPRPL_FS_AUDIO_RATE);
    }
    return fs_codec_new(97, "VP8", FS_MEDIA_TYPE_VIDEO, 90000);
}

static GList *make_codec_list(FsMediaType media_type)
{
    return g_list_prepend(NULL, make_codec(media_type));
}

static void session_set_endpoint(ToxprplFsSession *session, Toxprpl_Fs_Endpoint *ep)
{
    Toxprpl_Fs_Endpoint *old = NULL;
    g_mutex_lock(&session->lock);
    old = session->endpoint;
    session->endpoint = ep != NULL ? toxprpl_fs_endpoint_ref(ep) : NULL;
    g_mutex_unlock(&session->lock);
    if (old != NULL) {
        toxprpl_fs_endpoint_unref(old);
    }
}

static void session_clear_endpoint_if(ToxprplFsSession *session, Toxprpl_Fs_Endpoint *ep)
{
    Toxprpl_Fs_Endpoint *old = NULL;
    g_mutex_lock(&session->lock);
    if (session->endpoint == ep) {
        old = session->endpoint;
        session->endpoint = NULL;
    }
    g_mutex_unlock(&session->lock);
    if (old != NULL) {
        toxprpl_fs_endpoint_unref(old);
    }
}

static void session_set_send_enabled(ToxprplFsSession *session, bool enabled)
{
    if (session == NULL) {
        return;
    }
    g_mutex_lock(&session->lock);
    session->send_enabled = enabled;
    g_mutex_unlock(&session->lock);
}

/* --- Participant --- */

G_DEFINE_TYPE(ToxprplFsParticipant, toxprpl_fs_participant, FS_TYPE_PARTICIPANT)

static void toxprpl_fs_participant_class_init(ToxprplFsParticipantClass *klass)
{
    (void)klass;
}

static void toxprpl_fs_participant_init(ToxprplFsParticipant *self)
{
    (void)self;
}

/* --- Stream --- */

enum {
    STREAM_PROP_0,
    STREAM_PROP_DIRECTION,
    STREAM_PROP_PARTICIPANT,
    STREAM_PROP_SESSION,
    STREAM_PROP_REMOTE_CODECS,
    STREAM_PROP_NEGOTIATED_CODECS,
    STREAM_PROP_CURRENT_RECV_CODECS,
    STREAM_PROP_REQUIRE_ENCRYPTION,
};

G_DEFINE_TYPE(ToxprplFsStream, toxprpl_fs_stream, FS_TYPE_STREAM)

static void toxprpl_fs_stream_get_property(
    GObject *object, guint prop_id, GValue *value, GParamSpec *pspec)
{
    ToxprplFsStream *self = (ToxprplFsStream *)object;
    switch (prop_id) {
    case STREAM_PROP_DIRECTION:
        g_value_set_flags(value, self->direction);
        break;
    case STREAM_PROP_PARTICIPANT:
        g_value_set_object(value, self->participant);
        break;
    case STREAM_PROP_SESSION:
        g_value_set_object(value, self->session);
        break;
    case STREAM_PROP_REMOTE_CODECS:
    case STREAM_PROP_NEGOTIATED_CODECS:
    case STREAM_PROP_CURRENT_RECV_CODECS:
        if (self->session != NULL) {
            g_value_take_boxed(value, make_codec_list(self->session->media_type));
        } else {
            g_value_set_boxed(value, NULL);
        }
        break;
    case STREAM_PROP_REQUIRE_ENCRYPTION:
        /* ToxAV always encrypts media. */
        g_value_set_boolean(value, TRUE);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
        break;
    }
}

static void toxprpl_fs_stream_set_property(
    GObject *object, guint prop_id, const GValue *value, GParamSpec *pspec)
{
    ToxprplFsStream *self = (ToxprplFsStream *)object;
    switch (prop_id) {
    case STREAM_PROP_DIRECTION:
        self->direction = (FsStreamDirection)g_value_get_flags(value);
        session_set_send_enabled(self->session, (self->direction & FS_DIRECTION_SEND) != 0);
        break;
    case STREAM_PROP_PARTICIPANT:
        self->participant = FS_PARTICIPANT(g_value_dup_object(value));
        break;
    case STREAM_PROP_SESSION:
        self->session = (ToxprplFsSession *)g_value_dup_object(value);
        session_set_send_enabled(self->session, (self->direction & FS_DIRECTION_SEND) != 0);
        break;
    case STREAM_PROP_REQUIRE_ENCRYPTION:
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
        break;
    }
}

static gboolean toxprpl_fs_stream_accept_candidates(
    FsStream *stream, GList *candidates, GError **error)
{
    (void)stream;
    (void)candidates;
    (void)error;
    return TRUE;
}

static gboolean toxprpl_fs_stream_set_remote_codecs(
    FsStream *stream, GList *remote_codecs, GError **error)
{
    (void)stream;
    (void)remote_codecs;
    (void)error;
    return TRUE;
}

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
static gboolean toxprpl_fs_stream_set_transmitter(
    FsStream *stream,
    const gchar *transmitter,
    GParameter *params,
    guint n_params,
    GError **error)
{
    ToxprplFsStream *self = (ToxprplFsStream *)stream;
    if (g_strcmp0(transmitter, TOXPRPL_FS_TRANSMITTER_NAME) != 0) {
        g_set_error(
            error, FS_ERROR, FS_ERROR_INVALID_ARGUMENTS,
            "Unsupported transmitter: %s", transmitter != NULL ? transmitter : "(null)");
        return FALSE;
    }
    if (self->endpoint != NULL) {
        g_set_error(error, FS_ERROR, FS_ERROR_ALREADY_EXISTS, "Transmitter already set");
        return FALSE;
    }

    Toxprpl_Fs_Endpoint *ep = NULL;
    for (guint i = 0; i < n_params; ++i) {
        if (g_strcmp0(params[i].name, TOXPRPL_FS_PARAM_ENDPOINT) == 0
            && G_VALUE_HOLDS_POINTER(&params[i].value)) {
            ep = (Toxprpl_Fs_Endpoint *)g_value_get_pointer(&params[i].value);
            break;
        }
    }
    if (ep == NULL || self->session == NULL) {
        g_set_error(error, FS_ERROR, FS_ERROR_INVALID_ARGUMENTS, "Missing ToxAV endpoint");
        return FALSE;
    }

    /* Ignore controlling-mode and stun-ip from libpurple; Tox handles transport. */
    self->endpoint = toxprpl_fs_endpoint_ref(ep);
    g_weak_ref_set(&ep->session, self->session);
    g_weak_ref_set(&ep->stream, self);
    session_set_endpoint(self->session, ep);
    return TRUE;
}
G_GNUC_END_IGNORE_DEPRECATIONS

static void toxprpl_fs_stream_dispose(GObject *object)
{
    ToxprplFsStream *self = (ToxprplFsStream *)object;
    self->disposed = true;

    if (self->endpoint != NULL) {
        if (self->session != NULL) {
            session_clear_endpoint_if(self->session, self->endpoint);
        }
        toxprpl_fs_endpoint_unref(self->endpoint);
        self->endpoint = NULL;
    }

    ToxprplFsConference *conf = self->session != NULL ? self->session->conference : NULL;
    if (self->recv_bin != NULL) {
        gst_element_set_locked_state(self->recv_bin, TRUE);
        gst_element_set_state(self->recv_bin, GST_STATE_NULL);
    }
    if (self->src_pad != NULL) {
        gst_pad_set_active(self->src_pad, FALSE);
        if (conf != NULL && GST_PAD_PARENT(self->src_pad) == GST_ELEMENT(conf)) {
            gst_element_remove_pad(GST_ELEMENT(conf), self->src_pad);
        }
        gst_clear_object(&self->src_pad);
    }
    gst_clear_object(&self->appsrc);
    if (self->recv_bin != NULL) {
        if (conf != NULL && GST_ELEMENT_PARENT(self->recv_bin) == GST_ELEMENT(conf)) {
            gst_bin_remove(GST_BIN(conf), self->recv_bin);
        }
        gst_clear_object(&self->recv_bin);
    }

    g_clear_object(&self->participant);
    g_clear_object(&self->session);

    G_OBJECT_CLASS(toxprpl_fs_stream_parent_class)->dispose(object);
}

static void toxprpl_fs_stream_class_init(ToxprplFsStreamClass *klass)
{
    GObjectClass *gobject_class = G_OBJECT_CLASS(klass);
    FsStreamClass *stream_class = FS_STREAM_CLASS(klass);

    gobject_class->get_property = toxprpl_fs_stream_get_property;
    gobject_class->set_property = toxprpl_fs_stream_set_property;
    gobject_class->dispose = toxprpl_fs_stream_dispose;

    g_object_class_override_property(gobject_class, STREAM_PROP_DIRECTION, "direction");
    g_object_class_override_property(gobject_class, STREAM_PROP_PARTICIPANT, "participant");
    g_object_class_override_property(gobject_class, STREAM_PROP_SESSION, "session");
    g_object_class_override_property(gobject_class, STREAM_PROP_REMOTE_CODECS, "remote-codecs");
    g_object_class_override_property(
        gobject_class, STREAM_PROP_NEGOTIATED_CODECS, "negotiated-codecs");
    g_object_class_override_property(
        gobject_class, STREAM_PROP_CURRENT_RECV_CODECS, "current-recv-codecs");
    g_object_class_override_property(
        gobject_class, STREAM_PROP_REQUIRE_ENCRYPTION, "require-encryption");

    stream_class->add_remote_candidates = toxprpl_fs_stream_accept_candidates;
    stream_class->force_remote_candidates = toxprpl_fs_stream_accept_candidates;
    stream_class->set_remote_codecs = toxprpl_fs_stream_set_remote_codecs;
    stream_class->set_transmitter = toxprpl_fs_stream_set_transmitter;
}

static void toxprpl_fs_stream_init(ToxprplFsStream *self)
{
    self->next_audio_pts = GST_CLOCK_TIME_NONE;
}

static bool stream_ensure_recv(ToxprplFsStream *self, GstCaps *caps)
{
    if (self->appsrc != NULL) {
        return true;
    }
    if (self->session == NULL || self->session->conference == NULL) {
        return false;
    }
    ToxprplFsConference *conf = self->session->conference;
    const FsMediaType media_type = self->session->media_type;
    const bool is_audio = media_type == FS_MEDIA_TYPE_AUDIO;

    GstElement *bin = gst_bin_new(NULL);
    GstElement *appsrc = gst_element_factory_make("appsrc", NULL);
    if (bin == NULL || appsrc == NULL) {
        gst_clear_object(&appsrc);
        gst_clear_object(&bin);
        return false;
    }

    g_object_set(
        appsrc,
        "format", GST_FORMAT_TIME,
        "is-live", TRUE,
        "block", FALSE,
        "stream-type", GST_APP_STREAM_TYPE_STREAM,
        "do-timestamp", is_audio ? FALSE : TRUE,
        "max-bytes", (guint64)(is_audio ? TOXPRPL_FS_AUDIO_MAX_BYTES : TOXPRPL_FS_VIDEO_MAX_BYTES),
        NULL);
#if GST_CHECK_VERSION(1, 20, 0)
    gst_app_src_set_leaky_type(GST_APP_SRC(appsrc), GST_APP_LEAKY_TYPE_DOWNSTREAM);
#endif
    gst_app_src_set_caps(GST_APP_SRC(appsrc), caps);

    GstElement *tail = appsrc;
    if (is_audio) {
        GstElement *convert = gst_element_factory_make("audioconvert", NULL);
        GstElement *resample = gst_element_factory_make("audioresample", NULL);
        if (convert == NULL || resample == NULL) {
            gst_clear_object(&convert);
            gst_clear_object(&resample);
            gst_object_unref(appsrc);
            gst_object_unref(bin);
            return false;
        }
        gst_bin_add_many(GST_BIN(bin), appsrc, convert, resample, NULL);
        if (!gst_element_link_many(appsrc, convert, resample, NULL)) {
            gst_object_unref(bin);
            return false;
        }
        tail = resample;
    } else {
        gst_bin_add(GST_BIN(bin), appsrc);
    }

    GstPad *tail_src = gst_element_get_static_pad(tail, "src");
    GstPad *bin_src = gst_ghost_pad_new("src", tail_src);
    gst_object_unref(tail_src);
    gst_pad_set_active(bin_src, TRUE);
    if (!gst_element_add_pad(bin, bin_src)) {
        gst_object_unref(bin_src);
        gst_object_unref(bin);
        return false;
    }

    /* Hold the bin paused until backend-fs2 links the ghost pad in src-pad-added. */
    gst_element_set_locked_state(bin, TRUE);
    if (!gst_bin_add(GST_BIN(conf), bin)) {
        gst_object_unref(bin);
        return false;
    }

    char *pad_name = g_strdup_printf("src_%u", self->session->id);
    GstPad *ghost = gst_ghost_pad_new(pad_name, bin_src);
    g_free(pad_name);
    gst_pad_set_active(ghost, TRUE);
    if (!gst_element_add_pad(GST_ELEMENT(conf), ghost)) {
        gst_object_unref(ghost);
        gst_bin_remove(GST_BIN(conf), bin);
        return false;
    }

    self->recv_bin = gst_object_ref(bin);
    self->appsrc = gst_object_ref(appsrc);
    self->src_pad = gst_object_ref(ghost);

    FsCodec *codec = make_codec(media_type);
    fs_stream_emit_src_pad_added(FS_STREAM(self), ghost, codec);
    fs_codec_destroy(codec);

    gst_element_set_locked_state(bin, FALSE);
    gst_element_sync_state_with_parent(bin);
    return true;
}

static void stream_stamp_audio(ToxprplFsStream *self, GstBuffer *buffer)
{
    GstClockTime rt = 0;
    GstClock *clock = gst_element_get_clock(self->appsrc);
    if (clock != NULL) {
        const GstClockTime now = gst_clock_get_time(clock);
        const GstClockTime base = gst_element_get_base_time(self->appsrc);
        if (GST_CLOCK_TIME_IS_VALID(now) && GST_CLOCK_TIME_IS_VALID(base) && now >= base) {
            rt = now - base;
        }
        gst_object_unref(clock);
    }

    if (!GST_CLOCK_TIME_IS_VALID(self->next_audio_pts)
        || (rt > self->next_audio_pts && rt - self->next_audio_pts > TOXPRPL_FS_AUDIO_MAX_GAP)
        || (self->next_audio_pts > rt && self->next_audio_pts - rt > TOXPRPL_FS_AUDIO_MAX_LEAD)) {
        self->next_audio_pts = rt;
    }

    GST_BUFFER_PTS(buffer) = self->next_audio_pts;
    GST_BUFFER_DTS(buffer) = GST_CLOCK_TIME_NONE;
    if (GST_BUFFER_DURATION_IS_VALID(buffer)) {
        self->next_audio_pts += GST_BUFFER_DURATION(buffer);
    }
}

/* --- Session --- */

enum {
    SESSION_PROP_0,
    SESSION_PROP_CONFERENCE,
    SESSION_PROP_MEDIA_TYPE,
    SESSION_PROP_ID,
    SESSION_PROP_SINK_PAD,
    SESSION_PROP_CODEC_PREFERENCES,
    SESSION_PROP_CODECS,
    SESSION_PROP_CODECS_WITHOUT_CONFIG,
    SESSION_PROP_CURRENT_SEND_CODEC,
    SESSION_PROP_TOS,
    SESSION_PROP_ALLOWED_SINK_CAPS,
    SESSION_PROP_ALLOWED_SRC_CAPS,
    SESSION_PROP_NO_RTCP_TIMEOUT,
};

G_DEFINE_TYPE(ToxprplFsSession, toxprpl_fs_session, FS_TYPE_SESSION)

static GstFlowReturn on_appsink_new_sample(GstAppSink *sink, gpointer user_data)
{
    ToxprplFsSession *self = (ToxprplFsSession *)user_data;
    GstSample *sample = gst_app_sink_pull_sample(sink);
    if (sample == NULL) {
        return GST_FLOW_OK;
    }

    Toxprpl_Fs_Endpoint *ep = NULL;
    g_mutex_lock(&self->lock);
    if (self->send_enabled && self->endpoint != NULL) {
        ep = toxprpl_fs_endpoint_ref(self->endpoint);
    }
    g_mutex_unlock(&self->lock);

    if (ep != NULL) {
        if (g_atomic_int_get(&ep->detached) == 0 && ep->on_sample != NULL) {
            ep->on_sample(sample, ep->user_data);
        }
        toxprpl_fs_endpoint_unref(ep);
    }

    gst_sample_unref(sample);
    return GST_FLOW_OK;
}

static bool session_build_send_bin(ToxprplFsSession *self, GError **error)
{
    const bool is_audio = self->media_type == FS_MEDIA_TYPE_AUDIO;
    GstElement *bin = gst_bin_new(NULL);
    GstElement *queue = gst_element_factory_make("queue", NULL);
    GstElement *appsink = gst_element_factory_make("appsink", NULL);
    if (bin == NULL || queue == NULL || appsink == NULL) {
        gst_clear_object(&queue);
        gst_clear_object(&appsink);
        gst_clear_object(&bin);
        g_set_error(error, FS_ERROR, FS_ERROR_CONSTRUCTION, "Missing queue or appsink element");
        return false;
    }

    g_object_set(
        queue,
        "max-size-buffers", is_audio ? 8U : 2U,
        "max-size-bytes", 0U,
        "max-size-time", (guint64)0,
        NULL);
    /* sync=TRUE paces non-live sources (e.g. Pidgin Test Sound and Disabled video)
     * to the pipeline clock without stalling live capture. */
    g_object_set(
        appsink,
        "sync", TRUE,
        "async", FALSE,
        "drop", TRUE,
        "max-buffers", is_audio ? 8U : 1U,
        "emit-signals", FALSE,
        "enable-last-sample", FALSE,
        NULL);

    GstCaps *caps = NULL;
    if (is_audio) {
        GstElement *convert = gst_element_factory_make("audioconvert", NULL);
        GstElement *resample = gst_element_factory_make("audioresample", NULL);
        if (convert == NULL || resample == NULL) {
            gst_clear_object(&convert);
            gst_clear_object(&resample);
            gst_object_unref(queue);
            gst_object_unref(appsink);
            gst_object_unref(bin);
            g_set_error(
                error, FS_ERROR, FS_ERROR_CONSTRUCTION,
                "Missing audioconvert or audioresample element");
            return false;
        }
        caps = gst_caps_new_simple(
            "audio/x-raw",
            "format", G_TYPE_STRING, GST_AUDIO_NE(S16),
            "layout", G_TYPE_STRING, "interleaved",
            "rate", G_TYPE_INT, TOXPRPL_FS_AUDIO_RATE,
            "channels", GST_TYPE_INT_RANGE, 1, 2,
            NULL);
        gst_app_sink_set_caps(GST_APP_SINK(appsink), caps);
        gst_caps_unref(caps);

        gst_bin_add_many(GST_BIN(bin), queue, convert, resample, appsink, NULL);
        if (!gst_element_link_many(queue, convert, resample, appsink, NULL)) {
            gst_object_unref(bin);
            g_set_error(error, FS_ERROR, FS_ERROR_CONSTRUCTION, "Could not link audio send bin");
            return false;
        }
    } else {
        GstElement *prefer = gst_element_factory_make("capsfilter", NULL);
        GstElement *convert = gst_element_factory_make("videoconvert", NULL);
        GstElement *scale = gst_element_factory_make("videoscale", NULL);
        GstElement *rate = gst_element_factory_make("videorate", NULL);
        if (prefer == NULL || convert == NULL || scale == NULL || rate == NULL) {
            gst_clear_object(&prefer);
            gst_clear_object(&convert);
            gst_clear_object(&scale);
            gst_clear_object(&rate);
            gst_object_unref(queue);
            gst_object_unref(appsink);
            gst_object_unref(bin);
            g_set_error(
                error, FS_ERROR, FS_ERROR_CONSTRUCTION,
                "Missing capsfilter, videoconvert, videoscale, or videorate element");
            return false;
        }
        /* Prefer at least 320x240 before videoscale so the 80x60 preview window
         * in Pidgin doesn't shrink the source. Keep a range first so an
         * upstream videoscale won't force 16:9 cameras to a fixed size. */
        GstCaps *prefer_caps = gst_caps_from_string(
            "video/x-raw, width=[320, 4096], height=[240, 4096]; video/x-raw");
        g_object_set(prefer, "caps", prefer_caps, NULL);
        gst_caps_unref(prefer_caps);
        g_object_set(
            rate,
            "drop-only", TRUE,
            "skip-to-first", TRUE,
            "max-rate", TOXPRPL_FS_VIDEO_MAX_FPS,
            NULL);
        /* ToxAV doesn't carry pixel aspect ratio, so require square pixels. */
        caps = gst_caps_new_simple(
            "video/x-raw",
            "format", G_TYPE_STRING, "I420",
            "width", GST_TYPE_INT_RANGE, 16, TOXPRPL_FS_VIDEO_MAX_WIDTH,
            "height", GST_TYPE_INT_RANGE, 16, TOXPRPL_FS_VIDEO_MAX_HEIGHT,
            "pixel-aspect-ratio", GST_TYPE_FRACTION, 1, 1,
            NULL);
        gst_app_sink_set_caps(GST_APP_SINK(appsink), caps);
        gst_caps_unref(caps);

        gst_bin_add_many(GST_BIN(bin), queue, prefer, convert, scale, rate, appsink, NULL);
        if (!gst_element_link_many(queue, prefer, convert, scale, rate, appsink, NULL)) {
            gst_object_unref(bin);
            g_set_error(error, FS_ERROR, FS_ERROR_CONSTRUCTION, "Could not link video send bin");
            return false;
        }
    }

    GstAppSinkCallbacks callbacks = {
        .new_sample = on_appsink_new_sample,
    };
    gst_app_sink_set_callbacks(GST_APP_SINK(appsink), &callbacks, self, NULL);

    GstPad *queue_sink = gst_element_get_static_pad(queue, "sink");
    GstPad *bin_sink = gst_ghost_pad_new("sink", queue_sink);
    gst_object_unref(queue_sink);
    gst_pad_set_active(bin_sink, TRUE);
    if (!gst_element_add_pad(bin, bin_sink)) {
        gst_object_unref(bin_sink);
        gst_object_unref(bin);
        g_set_error(error, FS_ERROR, FS_ERROR_CONSTRUCTION, "Could not add send bin sink pad");
        return false;
    }

    if (!gst_bin_add(GST_BIN(self->conference), bin)) {
        gst_object_unref(bin);
        g_set_error(error, FS_ERROR, FS_ERROR_CONSTRUCTION, "Could not add send bin to conference");
        return false;
    }

    char *pad_name = g_strdup_printf("sink_%u", self->id);
    GstPad *ghost = gst_ghost_pad_new(pad_name, bin_sink);
    g_free(pad_name);
    gst_pad_set_active(ghost, TRUE);
    if (!gst_element_add_pad(GST_ELEMENT(self->conference), ghost)) {
        gst_object_unref(ghost);
        gst_bin_remove(GST_BIN(self->conference), bin);
        g_set_error(error, FS_ERROR, FS_ERROR_CONSTRUCTION, "Could not add conference sink pad");
        return false;
    }

    self->send_bin = gst_object_ref(bin);
    self->sink_pad = gst_object_ref(ghost);
    gst_element_sync_state_with_parent(bin);
    return true;
}

static void toxprpl_fs_session_get_property(
    GObject *object, guint prop_id, GValue *value, GParamSpec *pspec)
{
    ToxprplFsSession *self = (ToxprplFsSession *)object;
    switch (prop_id) {
    case SESSION_PROP_CONFERENCE:
        g_value_set_object(value, self->conference);
        break;
    case SESSION_PROP_MEDIA_TYPE:
        g_value_set_enum(value, (gint)self->media_type);
        break;
    case SESSION_PROP_ID:
        g_value_set_uint(value, self->id);
        break;
    case SESSION_PROP_SINK_PAD:
        g_value_set_object(value, self->sink_pad);
        break;
    case SESSION_PROP_CODEC_PREFERENCES:
        g_value_set_boxed(value, NULL);
        break;
    case SESSION_PROP_CODECS:
    case SESSION_PROP_CODECS_WITHOUT_CONFIG:
        g_value_take_boxed(value, make_codec_list(self->media_type));
        break;
    case SESSION_PROP_CURRENT_SEND_CODEC:
        g_value_take_boxed(value, make_codec(self->media_type));
        break;
    case SESSION_PROP_TOS:
        g_value_set_uint(value, self->tos);
        break;
    case SESSION_PROP_ALLOWED_SINK_CAPS:
    case SESSION_PROP_ALLOWED_SRC_CAPS:
        g_value_take_boxed(value, gst_caps_new_any());
        break;
    case SESSION_PROP_NO_RTCP_TIMEOUT:
        g_value_set_int(value, self->no_rtcp_timeout);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
        break;
    }
}

static void toxprpl_fs_session_set_property(
    GObject *object, guint prop_id, const GValue *value, GParamSpec *pspec)
{
    ToxprplFsSession *self = (ToxprplFsSession *)object;
    switch (prop_id) {
    case SESSION_PROP_CONFERENCE:
        self->conference = (ToxprplFsConference *)g_value_dup_object(value);
        break;
    case SESSION_PROP_MEDIA_TYPE:
        self->media_type = (FsMediaType)g_value_get_enum(value);
        break;
    case SESSION_PROP_ID:
        self->id = g_value_get_uint(value);
        break;
    case SESSION_PROP_TOS:
        self->tos = g_value_get_uint(value);
        break;
    case SESSION_PROP_NO_RTCP_TIMEOUT:
        self->no_rtcp_timeout = g_value_get_int(value);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
        break;
    }
}

static FsStream *toxprpl_fs_session_new_stream(
    FsSession *session,
    FsParticipant *participant,
    FsStreamDirection direction,
    GError **error)
{
    ToxprplFsSession *self = (ToxprplFsSession *)session;
    if (self->disposed) {
        g_set_error(error, FS_ERROR, FS_ERROR_DISPOSED, "Session is disposed");
        return NULL;
    }
    return FS_STREAM(g_object_new(
        toxprpl_fs_stream_get_type(),
        "session", self,
        "participant", participant,
        "direction", direction,
        NULL));
}

static gboolean toxprpl_fs_session_set_send_codec(
    FsSession *session, FsCodec *send_codec, GError **error)
{
    (void)session;
    (void)send_codec;
    (void)error;
    return TRUE;
}

static gboolean toxprpl_fs_session_set_codec_preferences(
    FsSession *session, GList *codec_preferences, GError **error)
{
    (void)session;
    (void)codec_preferences;
    (void)error;
    return TRUE;
}

static gchar **toxprpl_fs_session_list_transmitters(FsSession *session)
{
    (void)session;
    gchar **list = g_new0(gchar *, 2);
    list[0] = g_strdup(TOXPRPL_FS_TRANSMITTER_NAME);
    return list;
}

static void toxprpl_fs_session_dispose(GObject *object)
{
    ToxprplFsSession *self = (ToxprplFsSession *)object;
    self->disposed = true;

    session_set_send_enabled(self, false);
    session_set_endpoint(self, NULL);

    /* Stop the send bin before its sink pad. When the queue in the bin is full,
     * the thread pushing into it waits there and holds the stream lock of the pad.
     * Stopping the bin wakes that thread. */
    if (self->send_bin != NULL) {
        /* Setting NULL stops the appsink streaming thread before finalize runs. */
        gst_element_set_locked_state(self->send_bin, TRUE);
        gst_element_set_state(self->send_bin, GST_STATE_NULL);
    }
    if (self->sink_pad != NULL) {
        gst_pad_set_active(self->sink_pad, FALSE);
        if (self->conference != NULL
            && GST_PAD_PARENT(self->sink_pad) == GST_ELEMENT(self->conference)) {
            gst_element_remove_pad(GST_ELEMENT(self->conference), self->sink_pad);
        }
        gst_clear_object(&self->sink_pad);
    }
    if (self->send_bin != NULL) {
        if (self->conference != NULL
            && GST_ELEMENT_PARENT(self->send_bin) == GST_ELEMENT(self->conference)) {
            gst_bin_remove(GST_BIN(self->conference), self->send_bin);
        }
        gst_clear_object(&self->send_bin);
    }
    g_clear_object(&self->conference);

    G_OBJECT_CLASS(toxprpl_fs_session_parent_class)->dispose(object);
}

static void toxprpl_fs_session_finalize(GObject *object)
{
    ToxprplFsSession *self = (ToxprplFsSession *)object;
    g_mutex_clear(&self->lock);
    G_OBJECT_CLASS(toxprpl_fs_session_parent_class)->finalize(object);
}

static void toxprpl_fs_session_class_init(ToxprplFsSessionClass *klass)
{
    GObjectClass *gobject_class = G_OBJECT_CLASS(klass);
    FsSessionClass *session_class = FS_SESSION_CLASS(klass);

    gobject_class->get_property = toxprpl_fs_session_get_property;
    gobject_class->set_property = toxprpl_fs_session_set_property;
    gobject_class->dispose = toxprpl_fs_session_dispose;
    gobject_class->finalize = toxprpl_fs_session_finalize;

    g_object_class_override_property(gobject_class, SESSION_PROP_CONFERENCE, "conference");
    g_object_class_override_property(gobject_class, SESSION_PROP_MEDIA_TYPE, "media-type");
    g_object_class_override_property(gobject_class, SESSION_PROP_ID, "id");
    g_object_class_override_property(gobject_class, SESSION_PROP_SINK_PAD, "sink-pad");
    g_object_class_override_property(
        gobject_class, SESSION_PROP_CODEC_PREFERENCES, "codec-preferences");
    g_object_class_override_property(gobject_class, SESSION_PROP_CODECS, "codecs");
    g_object_class_override_property(
        gobject_class, SESSION_PROP_CODECS_WITHOUT_CONFIG, "codecs-without-config");
    g_object_class_override_property(
        gobject_class, SESSION_PROP_CURRENT_SEND_CODEC, "current-send-codec");
    g_object_class_override_property(gobject_class, SESSION_PROP_TOS, "tos");
    g_object_class_override_property(
        gobject_class, SESSION_PROP_ALLOWED_SINK_CAPS, "allowed-sink-caps");
    g_object_class_override_property(
        gobject_class, SESSION_PROP_ALLOWED_SRC_CAPS, "allowed-src-caps");

    /* libpurple sets this on every non-multicast session, assuming FsRtpSession. */
    g_object_class_install_property(
        gobject_class,
        SESSION_PROP_NO_RTCP_TIMEOUT,
        g_param_spec_int(
            "no-rtcp-timeout", "No RTCP timeout", "Unused; kept for libpurple compatibility",
            -1, G_MAXINT, 0, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS));

    session_class->new_stream = toxprpl_fs_session_new_stream;
    session_class->set_send_codec = toxprpl_fs_session_set_send_codec;
    session_class->set_codec_preferences = toxprpl_fs_session_set_codec_preferences;
    session_class->list_transmitters = toxprpl_fs_session_list_transmitters;
}

static void toxprpl_fs_session_init(ToxprplFsSession *self)
{
    g_mutex_init(&self->lock);
}

/* --- Conference --- */

static GstStaticPadTemplate sink_template = GST_STATIC_PAD_TEMPLATE(
    "sink_%u", GST_PAD_SINK, GST_PAD_SOMETIMES, GST_STATIC_CAPS_ANY);

static GstStaticPadTemplate src_template = GST_STATIC_PAD_TEMPLATE(
    "src_%u", GST_PAD_SRC, GST_PAD_SOMETIMES, GST_STATIC_CAPS_ANY);

G_DEFINE_TYPE(ToxprplFsConference, toxprpl_fs_conference, FS_TYPE_CONFERENCE)

static FsSession *toxprpl_fs_conference_new_session(
    FsConference *conference, FsMediaType media_type, GError **error)
{
    ToxprplFsConference *self = (ToxprplFsConference *)conference;
    if (media_type != FS_MEDIA_TYPE_AUDIO && media_type != FS_MEDIA_TYPE_VIDEO) {
        g_set_error(error, FS_ERROR, FS_ERROR_INVALID_ARGUMENTS, "Unsupported media type");
        return NULL;
    }

    const guint id = self->next_session_id++;
    ToxprplFsSession *session = (ToxprplFsSession *)g_object_new(
        toxprpl_fs_session_get_type(),
        "conference", self,
        "media-type", media_type,
        "id", id,
        NULL);
    if (!session_build_send_bin(session, error)) {
        g_object_unref(session);
        return NULL;
    }
    return FS_SESSION(session);
}

static FsParticipant *toxprpl_fs_conference_new_participant(
    FsConference *conference, GError **error)
{
    (void)conference;
    (void)error;
    return FS_PARTICIPANT(g_object_new(toxprpl_fs_participant_get_type(), NULL));
}

static void toxprpl_fs_conference_class_init(ToxprplFsConferenceClass *klass)
{
    GstElementClass *element_class = GST_ELEMENT_CLASS(klass);
    FsConferenceClass *conf_class = FS_CONFERENCE_CLASS(klass);

    gst_element_class_set_static_metadata(
        element_class,
        "Tox Farstream Conference",
        "Generic/Bin/Conference",
        "Bridges libpurple media streams to ToxAV",
        "The TokTok Team");
    gst_element_class_add_static_pad_template(element_class, &sink_template);
    gst_element_class_add_static_pad_template(element_class, &src_template);

    conf_class->new_session = toxprpl_fs_conference_new_session;
    conf_class->new_participant = toxprpl_fs_conference_new_participant;
}

static void toxprpl_fs_conference_init(ToxprplFsConference *self)
{
    self->next_session_id = 1;
}

/* --- Public endpoint API --- */

bool toxprpl_fs_register(GModule *module)
{
    static bool registered = false;
    if (registered) {
        return true;
    }
    if (!gst_is_initialized()) {
        GError *err = NULL;
        if (!gst_init_check(NULL, NULL, &err)) {
            g_clear_error(&err);
            return false;
        }
    }

    GstElementFactory *existing = gst_element_factory_find(TOXPRPL_FS_CONFERENCE_NAME);
    if (existing != NULL) {
        gst_object_unref(existing);
        registered = true;
        return true;
    }

    const GType conf_type = toxprpl_fs_conference_get_type();
    if (module != NULL) {
        g_module_make_resident(module);
    }
    if (!gst_element_register(NULL, TOXPRPL_FS_CONFERENCE_NAME, GST_RANK_NONE, conf_type)) {
        return false;
    }
    registered = true;
    return true;
}

Toxprpl_Fs_Endpoint *toxprpl_fs_endpoint_new(
    Toxprpl_Fs_Sample_Cb on_sample, void *user_data, GDestroyNotify destroy_data)
{
    Toxprpl_Fs_Endpoint *ep = g_new0(Toxprpl_Fs_Endpoint, 1);
    ep->ref_count = 1;
    ep->on_sample = on_sample;
    ep->user_data = user_data;
    ep->destroy_data = destroy_data;
    g_weak_ref_init(&ep->session, NULL);
    g_weak_ref_init(&ep->stream, NULL);
    return ep;
}

Toxprpl_Fs_Endpoint *toxprpl_fs_endpoint_ref(Toxprpl_Fs_Endpoint *ep)
{
    g_atomic_int_inc(&ep->ref_count);
    return ep;
}

void toxprpl_fs_endpoint_unref(Toxprpl_Fs_Endpoint *ep)
{
    if (ep == NULL) {
        return;
    }
    if (g_atomic_int_dec_and_test(&ep->ref_count)) {
        g_weak_ref_clear(&ep->stream);
        g_weak_ref_clear(&ep->session);
        if (ep->destroy_data != NULL) {
            ep->destroy_data(ep->user_data);
        }
        g_free(ep);
    }
}

void toxprpl_fs_endpoint_detach(Toxprpl_Fs_Endpoint *ep)
{
    if (ep == NULL) {
        return;
    }
    g_atomic_int_set(&ep->detached, 1);

    ToxprplFsSession *session = (ToxprplFsSession *)g_weak_ref_get(&ep->session);
    if (session != NULL) {
        session_clear_endpoint_if(session, ep);
        g_object_unref(session);
    }
    g_weak_ref_set(&ep->session, NULL);
    g_weak_ref_set(&ep->stream, NULL);
}

bool toxprpl_fs_endpoint_push(
    Toxprpl_Fs_Endpoint *ep, GstBuffer *buffer, GstCaps *caps)
{
    if (buffer == NULL) {
        return false;
    }
    if (ep == NULL || caps == NULL || g_atomic_int_get(&ep->detached) != 0) {
        gst_buffer_unref(buffer);
        return false;
    }

    ToxprplFsStream *stream = (ToxprplFsStream *)g_weak_ref_get(&ep->stream);
    if (stream == NULL) {
        gst_buffer_unref(buffer);
        return false;
    }
    if (stream->disposed || (stream->direction & FS_DIRECTION_RECV) == 0
        || !stream_ensure_recv(stream, caps)) {
        gst_buffer_unref(buffer);
        g_object_unref(stream);
        return false;
    }

    if (stream->session->media_type == FS_MEDIA_TYPE_AUDIO) {
        stream_stamp_audio(stream, buffer);
    }

    /* Pushing a GstSample keeps caps changes ordered with the exact frame. */
    GstSample *sample = gst_sample_new(buffer, caps, NULL, NULL);
    gst_buffer_unref(buffer);
    const GstFlowReturn ret = gst_app_src_push_sample(GST_APP_SRC(stream->appsrc), sample);
    gst_sample_unref(sample);
    g_object_unref(stream);
    return ret == GST_FLOW_OK;
}
