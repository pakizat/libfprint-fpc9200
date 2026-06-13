/*
 * Copyright (c) 2022 Fingerprint Cards AB <tech@fingerprints.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include "drivers_api.h"
#include "fpc.h"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <math.h>

#define FP_COMPONENT "fpcmoc"
#define MAX_ENROLL_SAMPLES (25)
#define CTRL_TIMEOUT (2000)
#define DATA_TIMEOUT (20000)

/* Usb port setting */
#define EP_IN_DEFAULT (1 | FPI_USB_ENDPOINT_IN)
#define EP_IN_FPC9200 (2 | FPI_USB_ENDPOINT_IN)
#define EP_IN_MAX_BUF_SIZE (2048)

static const guint8 fpc9200_default_psk[] = {
  0x04, 0x48, 0x4b, 0xb5, 0x2a, 0xb5, 0x7e, 0x46,
  0xa5, 0x97, 0x45, 0x00, 0x91, 0x5f, 0x4b, 0x98,
  0x4d, 0xe4, 0xd1, 0x16, 0x5d, 0x2e, 0x35, 0x9d,
  0x75, 0x45, 0x89, 0x60, 0x10, 0xe5, 0x0e, 0x13,
};

struct _FpiDeviceFpcMoc
{
  FpDevice      parent;
  FpiSsm       *task_ssm;
  FpiSsm       *cmd_ssm;
  gboolean      cmd_suspended;
  gint          enroll_stage;
  gint          immobile_stage;
  gint          max_enroll_stage;
  gint          max_immobile_stage;
  gint          max_stored_prints;
  guint         cmd_data_timeout;
  guint8        ep_in;
  guint         image_drain_remaining;
  guint         image_blocks_remaining;
  gsize         image_evt_len;
  guint8        image_evt_data[EP_IN_MAX_BUF_SIZE];
  SSL_CTX      *tls_ctx;
  SSL          *tls_ssl;
  BIO          *tls_rbio;
  BIO          *tls_wbio;
  GByteArray   *capture_plain;
  FpPrint      *enroll_print;
  guint8       *dbid;
  gboolean      do_cleanup;
  GCancellable *interrupt_cancellable;
  GByteArray   *multisample_buf;
  guint         multisample_count;
};

typedef struct
{
  gint mean;
  gint stddev;
  gint contrast;
  gint edge;
  gint dark_pct;
  gint bright_pct;
} Fpc9200ImageQuality;

typedef struct
{
  gint score;
  gint raw_score;
  gint center_score;
  gint edge_score;
  gint dx;
  gint dy;
  gint block_mean;
  gint block_median;
  gint block_min;
  gint block_top4;
  gint block_good_250;
  gint block_good_350;
  gint block_good_450;
  gint score_gap;
  gdouble quality_weight;
} Fpc9200MatchFeatures;

typedef enum
{
  FPC_9200_DECISION_REJECT,
  FPC_9200_DECISION_RETRY,
  FPC_9200_DECISION_ACCEPT,
} Fpc9200Decision;

G_DEFINE_TYPE (FpiDeviceFpcMoc, fpi_device_fpcmoc, FP_TYPE_DEVICE);

typedef void (*SynCmdMsgCallback) (FpiDeviceFpcMoc *self,
                                   void            *resp,
                                   GError          *error);

typedef struct
{
  FpcCmdType        cmdtype;
  guint8            request;
  guint16           value;
  guint16           index;
  guint8           *data;
  gsize             data_len;
  SynCmdMsgCallback callback;
} CommandData;

static const FpIdEntry id_table[] = {
  { .vid = 0x10A5,  .pid = 0xFFE0,  },
  { .vid = 0x10A5,  .pid = 0x9200,  },
  { .vid = 0x10A5,  .pid = 0xA305,  },
  { .vid = 0x10A5,  .pid = 0xA306,  },
  { .vid = 0x10A5,  .pid = 0xDA04,  },
  { .vid = 0x10A5,  .pid = 0xD805,  },
  { .vid = 0x10A5,  .pid = 0xD205,  },
  { .vid = 0x10A5,  .pid = 0x9524,  },
  { .vid = 0x10A5,  .pid = 0x9544,  },
  { .vid = 0x10A5,  .pid = 0xC844,  },
  { .vid = 0x10A5,  .pid = 0x9B24,  },
  /* terminating entry */
  { .vid = 0,  .pid = 0,  .driver_data = 0 },
};

static gboolean fpc_is_9200 (FpDevice *device);

static Fpc9200ImageQuality
fpc9200_raw_image_quality (const guint8 *image,
                           guint         width,
                           guint         height)
{
  Fpc9200ImageQuality q = {0};
  gint64 sum = 0;
  gint64 sum_sq = 0;
  gint64 edge_sum = 0;
  guint dark = 0;
  guint bright = 0;
  guint min_value = 255;
  guint max_value = 0;
  guint n = width * height;
  guint edge_n = 0;

  if (!image || width == 0 || height == 0)
    return q;

  for (guint y = 0; y < height; y++)
    {
      for (guint x = 0; x < width; x++)
        {
          guint value = image[y * width + x];

          sum += value;
          sum_sq += value * value;
          min_value = MIN (min_value, value);
          max_value = MAX (max_value, value);

          if (value <= 16)
            dark++;
          if (value >= 240)
            bright++;

          if (x > 0 && y > 0)
            {
              edge_sum += ABS ((gint) value - image[y * width + x - 1]);
              edge_sum += ABS ((gint) value - image[(y - 1) * width + x]);
              edge_n += 2;
            }
        }
    }

  q.mean = (gint) ((sum + n / 2) / n);
  q.contrast = (gint) (max_value - min_value);

  if (n > 0)
    {
      gdouble mean = (gdouble) sum / n;
      gdouble var = (gdouble) sum_sq / n - mean * mean;

      q.stddev = var > 0.0 ? (gint) sqrt (var) : 0;
    }

  if (edge_n > 0)
    q.edge = (gint) ((edge_sum + edge_n / 2) / edge_n);

  q.dark_pct = (gint) ((dark * 100 + n / 2) / n);
  q.bright_pct = (gint) ((bright * 100 + n / 2) / n);

  return q;
}

static guint32
fpc_normalize_evt_cmdid (guint32 cmdid)
{
  if (cmdid <= 0xff)
    return cmdid;

  return cmdid >> 24;
}

static gboolean
fpc_should_keep_waiting_for_arm (FpDevice    *device,
                                 CommandData *data,
                                 void        *evt_data)
{
  pfpc_cmd_response_t presp = evt_data;
  guint32 evt_cmdid;

  if (!data || !evt_data || data->request != FPC_CMD_ARM)
    return FALSE;

  evt_cmdid = fpc_normalize_evt_cmdid (presp->evt_hdr.cmdid);

  return evt_cmdid == FPC_EVT_ARM_RESULT ||
         evt_cmdid == FPC_EVT_FINGER_UP ||
         (fpc_is_9200 (device) && evt_cmdid != FPC_EVT_FINGER_DWN);
}

static guint8
fpc_get_ep_in (FpDevice *device)
{
  GUsbDevice *usb_dev = fpi_device_get_usb_device (device);

  if (g_usb_device_get_pid (usb_dev) == 0x9200)
    return EP_IN_FPC9200;

  return EP_IN_DEFAULT;
}

static gboolean
fpc_is_9200 (FpDevice *device)
{
  return g_usb_device_get_pid (fpi_device_get_usb_device (device)) == 0x9200;
}

static unsigned int
fpc9200_psk_cb (SSL                 *ssl,
                const char          *identity,
                unsigned char       *psk,
                unsigned int         max_psk_len)
{
  (void) ssl;

  fp_dbg ("FPC9200 TLS PSK identity: %s", identity ? identity : "(null)");

  if (!identity || g_strcmp0 (identity, "Disum PSK") != 0)
    return 0;

  if (max_psk_len < sizeof (fpc9200_default_psk))
    return 0;

  memcpy (psk, fpc9200_default_psk, sizeof (fpc9200_default_psk));
  return sizeof (fpc9200_default_psk);
}

static GError *
fpc_openssl_error (const char *context)
{
  unsigned long err = ERR_get_error ();
  g_autofree gchar *msg = NULL;

  if (err)
    msg = g_strdup_printf ("%s: %s", context, ERR_error_string (err, NULL));
  else
    msg = g_strdup (context);

  return fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL, "%s", msg);
}

static void
fpc9200_tls_clear (FpiDeviceFpcMoc *self)
{
  if (self->tls_ssl)
    {
      SSL_free (self->tls_ssl);
      self->tls_ssl = NULL;
      self->tls_rbio = NULL;
      self->tls_wbio = NULL;
    }

  if (self->tls_ctx)
    {
      SSL_CTX_free (self->tls_ctx);
      self->tls_ctx = NULL;
    }
}

static gboolean
fpc_sync_ctrl (FpDevice            *device,
               GUsbDeviceDirection direction,
               guint8              request,
               guint16             value,
               guint8             *buffer,
               gsize               len,
               gsize              *actual_length,
               GError            **error)
{
  g_autoptr(FpiUsbTransfer) transfer = fpi_usb_transfer_new (device);

  fpi_usb_transfer_fill_control (transfer,
                                 direction,
                                 G_USB_DEVICE_REQUEST_TYPE_VENDOR,
                                 G_USB_DEVICE_RECIPIENT_DEVICE,
                                 request,
                                 value,
                                 0,
                                 len);

  if (buffer && len && direction == G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE)
    memcpy (transfer->buffer, buffer, len);

  if (!fpi_usb_transfer_submit_sync (transfer, CTRL_TIMEOUT, error))
    return FALSE;

  if (buffer && len && direction == G_USB_DEVICE_DIRECTION_DEVICE_TO_HOST)
    memcpy (buffer, transfer->buffer, transfer->actual_length);

  if (actual_length)
    *actual_length = transfer->actual_length;

  fp_dbg ("sync ctrl %s request=0x%x value=0x%x len=%zu actual=%zd",
          direction == G_USB_DEVICE_DIRECTION_DEVICE_TO_HOST ? "IN" : "OUT",
          request,
          value,
          len,
          transfer->actual_length);

  return TRUE;
}

static gboolean
fpc_sync_bulk_in (FpDevice  *device,
                  guint8    *buffer,
                  gsize      len,
                  gsize     *actual_length,
                  GError   **error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  g_autoptr(FpiUsbTransfer) transfer = fpi_usb_transfer_new (device);

  fpi_usb_transfer_fill_bulk (transfer, self->ep_in, len);

  if (!fpi_usb_transfer_submit_sync (transfer, DATA_TIMEOUT, error))
    return FALSE;

  memcpy (buffer, transfer->buffer, transfer->actual_length);

  if (actual_length)
    *actual_length = transfer->actual_length;

  fp_dbg ("sync bulk IN ep=0x%x actual=%zd", self->ep_in, transfer->actual_length);
  return TRUE;
}

static gboolean
fpc9200_read_tls_event_sync (FpDevice  *device,
                             guint8    *out,
                             gsize      out_len,
                             gsize     *actual_length,
                             GError   **error)
{
  guint8 buf[EP_IN_MAX_BUF_SIZE] = {0};
  gsize actual = 0;
  guint32 evt_len;
  gsize payload_len;
  gsize got;

  if (!fpc_sync_bulk_in (device, buf, sizeof (buf), &actual, error))
    return FALSE;

  if (actual < sizeof (evt_hdr_t))
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "Short TLS event (%zu bytes)",
                   actual);
      return FALSE;
    }

  evt_len = GUINT32_FROM_BE (((pfpc_cmd_response_t) buf)->evt_hdr.length);
  payload_len = evt_len - sizeof (evt_hdr_t);
  got = actual - sizeof (evt_hdr_t);

  if (fpc_normalize_evt_cmdid (((pfpc_cmd_response_t) buf)->evt_hdr.cmdid) != FPC_CMD_TLS_INIT ||
      evt_len < sizeof (evt_hdr_t) ||
      payload_len > out_len ||
      got > payload_len)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "Invalid TLS event cmd=0x%x evt_len=%u actual=%zu",
                   ((pfpc_cmd_response_t) buf)->evt_hdr.cmdid,
                   evt_len,
                   actual);
      return FALSE;
    }

  memcpy (out, buf + sizeof (evt_hdr_t), got);

  while (got < payload_len)
    {
      if (!fpc_sync_bulk_in (device, buf, sizeof (buf), &actual, error))
        return FALSE;

      if (got + actual > payload_len)
        {
          g_set_error (error,
                       G_IO_ERROR,
                       G_IO_ERROR_INVALID_DATA,
                       "TLS event continuation too long got=%zu actual=%zu payload=%zu",
                       got,
                       actual,
                       payload_len);
          return FALSE;
        }

      memcpy (out + got, buf, actual);
      got += actual;
    }

  *actual_length = payload_len;
  fp_dbg ("Read TLS event payload len=%zu", payload_len);
  return TRUE;
}

static gboolean
fpc9200_tls_flush_sync (FpiDeviceFpcMoc *self,
                        GError        **error)
{
  guint8 out[2048];

  while (BIO_pending (self->tls_wbio) > 0)
    {
      int len = BIO_read (self->tls_wbio, out, sizeof (out));

      if (len <= 0)
        break;

      if (!fpc_sync_ctrl (FP_DEVICE (self),
                          G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE,
                          FPC_CMD_TLS_DATA,
                          1,
                          out,
                          len,
                          NULL,
                          error))
        return FALSE;
    }

  return TRUE;
}

static void
fpc9200_tls_consume_payload (FpiDeviceFpcMoc *self,
                             const guint8    *payload,
                             gsize            payload_len)
{
  guint8 decrypted[EP_IN_MAX_BUF_SIZE] = {0};

  if (!self->tls_ssl || payload_len == 0)
    return;

  if (BIO_write (self->tls_rbio, payload, payload_len) != (int) payload_len)
    {
      fp_warn ("Failed to feed 10a5:9200 TLS application data");
      return;
    }

  while (TRUE)
    {
      int n = SSL_read (self->tls_ssl, decrypted, sizeof (decrypted));

      if (n > 0)
        {
          g_autoptr(GString) prefix = g_string_new (NULL);
          int dump_len = MIN (n, 32);

          for (int i = 0; i < dump_len; i++)
            g_string_append_printf (prefix, "%02x", decrypted[i]);

          fp_dbg ("10a5:9200 decrypted TLS payload len=%d prefix=%s",
                  n,
                  prefix->str);
          if (self->capture_plain)
            g_byte_array_append (self->capture_plain, decrypted, n);
          continue;
        }

      switch (SSL_get_error (self->tls_ssl, n))
        {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
          return;

        default:
          fp_warn ("Failed to decrypt 10a5:9200 TLS payload");
          return;
        }
    }
}

static void
fpc9200_complete_get_img (FpiDeviceFpcMoc *self,
                          CommandData     *data,
                          FpiSsm          *cmd_ssm)
{
  fpc_cmd_response_t evt_data = {0};

  evt_data.evt_hdr.cmdid = FPC_EVT_IMG;
  evt_data.evt_hdr.length = GUINT32_TO_BE (sizeof (evt_hdr_t));
  evt_data.evt_hdr.status = 0;

  if (data->callback)
    data->callback (self, (guint8 *) &evt_data, NULL);

  self->image_evt_len = 0;
  self->image_blocks_remaining = 0;
  self->image_drain_remaining = 0;
  fpi_ssm_mark_completed (cmd_ssm);
}

static gboolean
fpc9200_tls_init_sync (FpiDeviceFpcMoc *self,
                       GError        **error)
{
  guint8 tls_key[1000] = {0};
  guint8 tls_payload[EP_IN_MAX_BUF_SIZE] = {0};
  gsize actual = 0;

  fp_dbg ("Starting 10a5:9200 TLS initialization");
  fpc9200_tls_clear (self);
  OPENSSL_init_ssl (0, NULL);

  if (!fpc_sync_ctrl (FP_DEVICE (self),
                      G_USB_DEVICE_DIRECTION_DEVICE_TO_HOST,
                      FPC_CMD_GET_TLS_KEY,
                      0,
                      tls_key,
                      sizeof (tls_key),
                      &actual,
                      error))
    return FALSE;

  fp_dbg ("GET_TLS_KEY returned %zu bytes", actual);

  if (!fpc_sync_ctrl (FP_DEVICE (self),
                      G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE,
                      FPC_CMD_TLS_INIT,
                      1,
                      NULL,
                      0,
                      NULL,
                      error))
    return FALSE;

  self->tls_ctx = SSL_CTX_new (TLS_server_method ());
  if (!self->tls_ctx)
    {
      g_propagate_error (error, fpc_openssl_error ("Failed to create TLS context"));
      return FALSE;
    }

  SSL_CTX_set_min_proto_version (self->tls_ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version (self->tls_ctx, TLS1_2_VERSION);

  if (SSL_CTX_set_cipher_list (self->tls_ctx, "PSK-AES128-CBC-SHA256") != 1)
    {
      g_propagate_error (error, fpc_openssl_error ("Failed to set TLS cipher"));
      return FALSE;
    }

  SSL_CTX_set_psk_server_callback (self->tls_ctx, fpc9200_psk_cb);

  self->tls_ssl = SSL_new (self->tls_ctx);
  if (!self->tls_ssl)
    {
      g_propagate_error (error, fpc_openssl_error ("Failed to create TLS session"));
      return FALSE;
    }

  self->tls_rbio = BIO_new (BIO_s_mem ());
  self->tls_wbio = BIO_new (BIO_s_mem ());
  SSL_set_bio (self->tls_ssl, self->tls_rbio, self->tls_wbio);
  SSL_set_accept_state (self->tls_ssl);

  for (guint i = 0; i < 20; i++)
    {
      int ret = SSL_do_handshake (self->tls_ssl);
      int ssl_error = SSL_get_error (self->tls_ssl, ret);

      fp_dbg ("TLS handshake iter=%u ret=%d err=%d state=%s",
              i,
              ret,
              ssl_error,
              SSL_state_string_long (self->tls_ssl));

      if (!fpc9200_tls_flush_sync (self, error))
        return FALSE;

      if (ret == 1)
        {
          fp_dbg ("10a5:9200 TLS handshake completed");
          return TRUE;
        }

      if (ssl_error != SSL_ERROR_WANT_READ &&
          ssl_error != SSL_ERROR_WANT_WRITE)
        {
          g_propagate_error (error, fpc_openssl_error ("TLS handshake failed"));
          return FALSE;
        }

      if (!fpc9200_read_tls_event_sync (FP_DEVICE (self),
                                        tls_payload,
                                        sizeof (tls_payload),
                                        &actual,
                                        error))
        return FALSE;

      if (BIO_write (self->tls_rbio, tls_payload, actual) != (int) actual)
        {
          g_propagate_error (error, fpc_openssl_error ("Failed to feed TLS data"));
          return FALSE;
        }
    }

  g_set_error (error,
               G_IO_ERROR,
               G_IO_ERROR_TIMED_OUT,
               "Timed out during 10a5:9200 TLS handshake");
  return FALSE;
}


static void
fpc_suspend_resume_cb (FpiUsbTransfer *transfer,
                       FpDevice       *device,
                       gpointer        user_data,
                       GError         *error)
{
  int ssm_state = fpi_ssm_get_cur_state (transfer->ssm);

  fp_dbg ("%s current ssm state: %d", G_STRFUNC, ssm_state);

  if (ssm_state == FPC_CMD_SUSPENDED)
    {
      if (error)
        fpi_ssm_mark_failed (transfer->ssm, error);

      fpi_device_suspend_complete (device, error);
      /* The resume handler continues to the next state! */
    }
  else if (ssm_state == FPC_CMD_RESUME)
    {
      if (error)
        fpi_ssm_mark_failed (transfer->ssm, error);
      else
        fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_GET_DATA);

      fpi_device_resume_complete (device, error);
    }
}

static void
fpc_cmd_receive_cb (FpiUsbTransfer *transfer,
                    FpDevice       *device,
                    gpointer        user_data,
                    GError         *error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  CommandData *data = user_data;
  int ssm_state = 0;

  if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED) && (self->cmd_suspended))
    {
      g_error_free (error);
      fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_SUSPENDED);
      return;
    }

  if (error)
    {
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (data == NULL)
    {
      fpi_ssm_mark_failed (transfer->ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
      return;
    }

  ssm_state = fpi_ssm_get_cur_state (transfer->ssm);
  fp_dbg ("%s current ssm request: 0x%x state: %d cmdtype: %d actual_length: %ld",
          G_STRFUNC,
          data->request,
          ssm_state,
          data->cmdtype,
          transfer->actual_length);

  /* clean cmd_ssm except capture command for suspend/resume case */
  if (ssm_state != FPC_CMD_SEND || data->request != FPC_CMD_ARM)
    self->cmd_ssm = NULL;

  if (data->cmdtype == FPC_CMDTYPE_TO_DEVICE)
    {
      /* It should not receive any data. */
      if (data->callback)
        data->callback (self, NULL, NULL);

      fpi_ssm_mark_completed (transfer->ssm);
      return;
    }
  else if (data->cmdtype == FPC_CMDTYPE_TO_DEVICE_EVTDATA)
    {
      if (ssm_state == FPC_CMD_SEND)
        {
          fpi_ssm_next_state (transfer->ssm);
          return;
        }

      if (ssm_state == FPC_CMD_GET_DATA)
        {
          fpc_cmd_response_t evt_data = {0};
          guint32 evt_len = 0;
          fp_dbg ("%s recv evt data length: %ld", G_STRFUNC, transfer->actual_length);
          if (transfer->actual_length == 0)
            {
              fp_err ("%s Expect data but actual_length = 0", G_STRFUNC);
              fpi_ssm_mark_failed (transfer->ssm,
                                   fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
              return;
            }

          if (data->request == FPC_CMD_GET_IMG && self->image_drain_remaining > 0)
            {
              if (fpc_is_9200 (device))
                fpc9200_tls_consume_payload (self,
                                             transfer->buffer,
                                             transfer->actual_length);

              self->image_drain_remaining = (transfer->actual_length >= self->image_drain_remaining) ?
                                            0 :
                                            self->image_drain_remaining - transfer->actual_length;

              if (self->image_drain_remaining > 0)
                {
                  fp_dbg ("%s draining GET_IMG payload, %u bytes remaining",
                          G_STRFUNC,
                          self->image_drain_remaining);
                  fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_GET_DATA);
                  return;
                }

              fp_dbg ("%s completed GET_IMG payload drain", G_STRFUNC);
              if (self->image_blocks_remaining > 1)
                {
                  self->image_blocks_remaining--;
                  fp_dbg ("%s waiting for next GET_IMG block, %u blocks remaining",
                          G_STRFUNC,
                          self->image_blocks_remaining);
                  fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_GET_DATA);
                  return;
                }

              if (fpc_is_9200 (device))
                {
                  fpc9200_complete_get_img (self, data, transfer->ssm);
                  return;
                }

              memcpy (&evt_data, self->image_evt_data, self->image_evt_len);

              if (data->callback)
                data->callback (self, (guint8 *) &evt_data, NULL);

              self->image_evt_len = 0;
              self->image_blocks_remaining = 0;
              fpi_ssm_mark_completed (transfer->ssm);
              return;
            }

          memcpy (&evt_data, transfer->buffer, transfer->actual_length);

          if (data->request == FPC_CMD_GET_IMG &&
              transfer->actual_length >= sizeof (evt_hdr_t))
            {
              evt_len = GUINT32_FROM_BE (((pfpc_cmd_response_t) transfer->buffer)->evt_hdr.length);

              if (fpc_is_9200 (device))
                fpc9200_tls_consume_payload (self,
                                             transfer->buffer + sizeof (evt_hdr_t),
                                             transfer->actual_length - sizeof (evt_hdr_t));

              if (evt_len > transfer->actual_length)
                {
                  if (self->image_evt_len == 0)
                    {
                      self->image_evt_len = MIN ((gsize) transfer->actual_length,
                                                 sizeof (self->image_evt_data));
                      memcpy (self->image_evt_data, transfer->buffer, self->image_evt_len);
                    }
                  self->image_drain_remaining = evt_len - transfer->actual_length;
                  fp_dbg ("%s draining GET_IMG payload length %u, %u bytes remaining",
                          G_STRFUNC,
                          evt_len,
                          self->image_drain_remaining);
                  fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_GET_DATA);
                  return;
                }

              if (self->image_blocks_remaining > 1)
                {
                  self->image_blocks_remaining--;
                  fp_dbg ("%s waiting for next GET_IMG block, %u blocks remaining",
                          G_STRFUNC,
                          self->image_blocks_remaining);
                  fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_GET_DATA);
                  return;
                }

              if (fpc_is_9200 (device))
                {
                  fpc9200_complete_get_img (self, data, transfer->ssm);
                  return;
                }
            }

          if (data->callback)
            data->callback (self, (guint8 *) &evt_data, NULL);

          if (fpc_should_keep_waiting_for_arm (device, data, &evt_data))
            {
              fp_dbg ("%s keep waiting for ARM completion event", G_STRFUNC);
              fpi_ssm_jump_to_state (transfer->ssm, FPC_CMD_GET_DATA);
              return;
            }

          fpi_ssm_mark_completed (transfer->ssm);
          return;
        }
    }
  else if (data->cmdtype == FPC_CMDTYPE_FROM_DEVICE)
    {
      if (transfer->actual_length == 0)
        {
          fp_err ("%s Expect data but actual_length = 0", G_STRFUNC);
          fpi_ssm_mark_failed (transfer->ssm,
                               fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
          return;
        }

      if (data->callback)
        data->callback (self, transfer->buffer, NULL);

      fpi_ssm_mark_completed (transfer->ssm);
      return;
    }
  else
    {
      fp_err ("%s incorrect cmdtype (%x) ", G_STRFUNC, data->cmdtype);
      fpi_ssm_mark_failed (transfer->ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return;
    }

  /* should not run here... */
  fpi_ssm_mark_failed (transfer->ssm,
                       fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
}

static void
fpc_send_ctrl_cmd (FpDevice *dev)
{
  FpiUsbTransfer *transfer = NULL;
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);
  CommandData *cmd_data = fpi_ssm_get_data (self->cmd_ssm);
  FpcCmdType cmdtype = FPC_CMDTYPE_UNKNOWN;

  if (!cmd_data)
    {
      fp_err ("%s No cmd_data is set ", G_STRFUNC);
      fpi_ssm_mark_failed (self->cmd_ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
    }

  cmdtype = cmd_data->cmdtype;

  if ((cmdtype != FPC_CMDTYPE_FROM_DEVICE) && cmd_data->data_len &&
      (cmd_data->data == NULL))
    {
      fp_err ("%s data buffer is null but len is not! ", G_STRFUNC);
      fpi_ssm_mark_failed (self->cmd_ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
    }

  if (cmdtype == FPC_CMDTYPE_UNKNOWN)
    {
      fp_err ("%s unknown cmd type ", G_STRFUNC);
      fpi_ssm_mark_failed (self->cmd_ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
    }

  fp_dbg ("%s SEND CMD: request=0x%x value=0x%x index=0x%x type=%d data_len=%zu",
          G_STRFUNC,
          cmd_data->request,
          cmd_data->value,
          cmd_data->index,
          cmdtype,
          cmd_data->data_len);

  if (cmd_data->request == FPC_CMD_GET_IMG)
    {
      self->image_drain_remaining = 0;
      self->image_blocks_remaining = fpc_is_9200 (dev) ? 11 : 1;
      self->image_evt_len = 0;

      if (fpc_is_9200 (dev))
        {
          if (!self->capture_plain)
            self->capture_plain = g_byte_array_new ();
          else
            g_byte_array_set_size (self->capture_plain, 0);
        }
    }

  transfer = fpi_usb_transfer_new (dev);
  fpi_usb_transfer_fill_control (transfer,
                                 ((cmdtype == FPC_CMDTYPE_FROM_DEVICE) ?
                                  (G_USB_DEVICE_DIRECTION_DEVICE_TO_HOST) :
                                  (G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE)),
                                 G_USB_DEVICE_REQUEST_TYPE_VENDOR,
                                 G_USB_DEVICE_RECIPIENT_DEVICE,
                                 cmd_data->request,
                                 cmd_data->value,
                                 cmd_data->index,
                                 cmd_data->data_len);

  transfer->ssm = self->cmd_ssm;
  if (cmdtype != FPC_CMDTYPE_FROM_DEVICE &&
      cmd_data->data != NULL &&
      cmd_data->data_len != 0)
    memcpy (transfer->buffer, cmd_data->data, cmd_data->data_len);

  fpi_usb_transfer_submit (transfer, CTRL_TIMEOUT, NULL,
                           fpc_cmd_receive_cb,
                           fpi_ssm_get_data (transfer->ssm));
}

static void
fpc_cmd_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);
  CommandData *data = fpi_ssm_get_data (ssm);

  self->cmd_ssm = NULL;
  /* Notify about the SSM failure from here instead. */
  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      if (data->callback)
        data->callback (self, NULL, error);
    }
}

static void
fpc_cmd_run_state (FpiSsm   *ssm,
                   FpDevice *dev)
{
  FpiUsbTransfer *transfer = NULL;
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case FPC_CMD_SEND:
      fpc_send_ctrl_cmd (dev);
      break;

    case FPC_CMD_GET_DATA:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_bulk (transfer, self->ep_in, EP_IN_MAX_BUF_SIZE);
      fpi_usb_transfer_submit (transfer,
                               self->cmd_data_timeout,
                               self->interrupt_cancellable,
                               fpc_cmd_receive_cb,
                               fpi_ssm_get_data (ssm));
      break;

    case FPC_CMD_SUSPENDED:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_control (transfer,
                                     G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE,
                                     G_USB_DEVICE_REQUEST_TYPE_VENDOR,
                                     G_USB_DEVICE_RECIPIENT_DEVICE,
                                     FPC_CMD_INDICATE_S_STATE,
                                     FPC_HOST_MS_SX,
                                     0,
                                     0);

      fpi_usb_transfer_submit (transfer, CTRL_TIMEOUT, NULL,
                               fpc_suspend_resume_cb, NULL);
      break;

    case FPC_CMD_RESUME:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_control (transfer,
                                     G_USB_DEVICE_DIRECTION_HOST_TO_DEVICE,
                                     G_USB_DEVICE_REQUEST_TYPE_VENDOR,
                                     G_USB_DEVICE_RECIPIENT_DEVICE,
                                     FPC_CMD_INDICATE_S_STATE,
                                     FPC_HOST_MS_S0,
                                     0,
                                     0);

      fpi_usb_transfer_submit (transfer, CTRL_TIMEOUT, NULL,
                               fpc_suspend_resume_cb, NULL);
      break;
    }

}

static void
fpc_sensor_cmd (FpiDeviceFpcMoc *self,
                gboolean         wait_data_delay,
                CommandData     *cmd_data)
{
  CommandData *data = NULL;

  g_return_if_fail (cmd_data);
  g_return_if_fail (cmd_data->cmdtype != FPC_CMDTYPE_UNKNOWN);

  data = g_memdup2 (cmd_data, sizeof (CommandData));

  g_clear_object (&self->interrupt_cancellable);

  if (wait_data_delay)
    {
      self->cmd_data_timeout = 0;
      self->interrupt_cancellable = g_cancellable_new ();
    }
  else
    {
      self->cmd_data_timeout = DATA_TIMEOUT;
    }

  g_assert (self->cmd_ssm == NULL);
  self->cmd_ssm = fpi_ssm_new (FP_DEVICE (self),
                               fpc_cmd_run_state,
                               FPC_CMD_NUM_STATES);

  fpi_ssm_set_data (self->cmd_ssm, data, g_free);
  fpi_ssm_start (self->cmd_ssm, fpc_cmd_ssm_done);
}

static void
fpc_dev_release_interface (FpiDeviceFpcMoc *self,
                           GError          *error)
{
  g_autoptr(GError) release_error = NULL;

  /* Release usb interface */
  g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (self)),
                                  0, 0, &release_error);
  /* Retain passed error if set, otherwise propagate error from release. */
  if (error)
    {
      fpi_device_close_complete (FP_DEVICE (self), error);
      return;
    }

  /* Notify close complete */
  fpi_device_close_complete (FP_DEVICE (self), g_steal_pointer (&release_error));
}

static gboolean
check_data (void *data, GError **error)
{
  if (*error != NULL)
    return FALSE;

  if (data == NULL)
    {
      g_propagate_error (error,
                         fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return FALSE;
    }

  return TRUE;
}

/* Restart an SSM from a given state (for retrying without full re-init) */
static void
fpc_ssm_restart (FpiSsm *ssm, int state)
{
  fpi_ssm_jump_to_state (ssm, state);
}

static void
fpc_evt_cb (FpiDeviceFpcMoc *self,
            void            *data,
            GError          *error)
{
  pfpc_cmd_response_t presp = NULL;
  guint32 evt_cmdid = 0;

  if (!check_data (data, &error))
    {
      /* During enroll multi-sample ARM, timeout means no finger yet.
       * Re-send ARM instead of failing, so user has time to place finger. */
      if (self->task_ssm &&
          (fpi_ssm_get_cur_state (self->task_ssm) == FPC_ENROLL_CAPTURE) &&
          g_error_matches (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT))
        {
          fp_dbg ("10a5:9200 enroll ARM timeout, re-sending ARM for next sample...");
          fpc_ssm_restart (self->task_ssm, FPC_ENROLL_CAPTURE);
          return;
        }

      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  presp = (pfpc_cmd_response_t) data;
  evt_cmdid = fpc_normalize_evt_cmdid (presp->evt_hdr.cmdid);

  switch (evt_cmdid)
    {
    case FPC_EVT_FID_DATA:
      fp_dbg ("%s Enum Fids: status = %d, NumFids = %d", G_STRFUNC,
              presp->evt_enum_fids.status, presp->evt_enum_fids.num_ids);
      if (presp->evt_enum_fids.status || (presp->evt_enum_fids.num_ids > FPC_TEMPLATES_MAX))
        {
          fpi_ssm_mark_failed (self->task_ssm,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                         "Get Fids failed"));
          return;
        }
      break;

    case FPC_EVT_INIT_RESULT:
      fp_dbg ("%s INIT: status=%d, Sensor = %d, HWID = 0x%04X, WxH = %d x %d", G_STRFUNC,
              presp->evt_inited.hdr.status, presp->evt_inited.sensor,
              presp->evt_inited.hw_id, presp->evt_inited.img_w, presp->evt_inited.img_h);

      fp_dbg ("%s INIT: FW version: %s", G_STRFUNC, (gchar *) presp->evt_inited.fw_version);
      break;

    case FPC_EVT_ARM_RESULT:
      fp_dbg ("%s ARM result event received (status=%d), continue waiting",
              G_STRFUNC, presp->evt_hdr.status);
      return;

    case FPC_EVT_FINGER_DWN:
      fp_dbg ("%s Got finger down event (%d)", G_STRFUNC, presp->evt_hdr.status);
      fpi_device_report_finger_status_changes (FP_DEVICE (self),
                                               FP_FINGER_STATUS_PRESENT,
                                               FP_FINGER_STATUS_NONE);
      if (presp->evt_hdr.status != 0)
        {
          /* Redo the current task state if capture failed */
          fpi_ssm_jump_to_state (self->task_ssm, fpi_ssm_get_cur_state (self->task_ssm));
          return;
        }
      break;

    case FPC_EVT_FINGER_UP:
      fp_dbg ("%s Got finger up event (%d)", G_STRFUNC, presp->evt_hdr.status);
      fpi_device_report_finger_status_changes (FP_DEVICE (self),
                                               FP_FINGER_STATUS_NONE,
                                               FP_FINGER_STATUS_PRESENT);
      if (self->task_ssm &&
          (fpi_ssm_get_cur_state (self->task_ssm) == FPC_ENROLL_CAPTURE ||
           fpi_ssm_get_cur_state (self->task_ssm) == FPC_VERIFY_CAPTURE))
        return;

      break;

    case FPC_EVT_IMG:
      fp_dbg ("%s Got capture event", G_STRFUNC);
      fpi_device_report_finger_status_changes (FP_DEVICE (self),
                                               FP_FINGER_STATUS_NONE,
                                               FP_FINGER_STATUS_PRESENT);
      break;

    case FPC_EVT_REFRESH_SENSOR:
      fp_dbg ("%s Refresh sensor event (%d)", G_STRFUNC, presp->evt_hdr.status);
      break;

    default:
      if (fpc_is_9200 (FP_DEVICE (self)) &&
          self->task_ssm &&
          (fpi_ssm_get_cur_state (self->task_ssm) == FPC_ENROLL_CAPTURE ||
           fpi_ssm_get_cur_state (self->task_ssm) == FPC_VERIFY_CAPTURE))
        {
          fp_dbg ("%s Ignoring 10a5:9200 ARM-side event raw=0x%x parsed=0x%x",
                  G_STRFUNC,
                  presp->evt_hdr.cmdid,
                  evt_cmdid);
          return;
        }

      fpi_ssm_mark_failed (self->task_ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                     "Unknown Evt raw=0x%x parsed=0x%x!",
                                                     presp->evt_hdr.cmdid, evt_cmdid));
      return;
    }

  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_do_abort_cb (FpiDeviceFpcMoc *self,
                 void            *data,
                 GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fp_dbg ("%s Do abort for reasons", G_STRFUNC);
  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_do_cleanup_cb (FpiDeviceFpcMoc *self,
                   void            *data,
                   GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fp_dbg ("%s Do cleanup for reasons", G_STRFUNC);
  self->do_cleanup = FALSE;
  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_template_delete_cb (FpiDeviceFpcMoc *self,
                        void            *resp,
                        GError          *error)
{
  FpDevice *device = FP_DEVICE (self);

  fpi_device_delete_complete (device, error);
}

static gboolean
parse_print_data (GVariant      *data,
                  guint8        *finger,
                  const guint8 **user_id,
                  gsize         *user_id_len)
{
  g_autoptr(GVariant) user_id_var = NULL;

  g_return_val_if_fail (data, FALSE);
  g_return_val_if_fail (finger, FALSE);
  g_return_val_if_fail (user_id, FALSE);
  g_return_val_if_fail (user_id_len, FALSE);

  *user_id = NULL;
  *user_id_len = 0;
  *finger = FPC_SUBTYPE_NOINFORMATION;

  if (!g_variant_check_format_string (data, "(y@ay)", FALSE))
    return FALSE;

  g_variant_get (data,
                 "(y@ay)",
                 finger,
                 &user_id_var);

  *user_id = g_variant_get_fixed_array (user_id_var, user_id_len, 1);

  if (*user_id_len == 0 || *user_id_len > SECURITY_MAX_SID_SIZE)
    return FALSE;

  if (*user_id_len <= 0 || *user_id[0] == '\0' || *user_id[0] == ' ')
    return FALSE;

  if (*finger != FPC_SUBTYPE_RESERVED)
    return FALSE;

  return TRUE;
}

/******************************************************************************
 *
 *  fpc_template_xxx Function
 *
 *****************************************************************************/
static FpPrint *
fpc_print_from_data (FpiDeviceFpcMoc *self, fpc_fid_data_t *fid_data)
{
  FpPrint *print = NULL;
  GVariant *data;
  GVariant *uid;
  g_autofree gchar *userid = NULL;

  userid = g_strndup ((gchar *) fid_data->identity, fid_data->identity_size);
  print = fp_print_new (FP_DEVICE (self));

  uid = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                   fid_data->identity,
                                   fid_data->identity_size,
                                   1);

  data = g_variant_new ("(y@ay)",
                        fid_data->subfactor,
                        uid);

  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);
  g_object_set (print, "fpi-data", data, NULL);
  g_object_set (print, "description", userid, NULL);
  fpi_print_fill_from_user_id (print, userid);

  return print;
}

static void
fpc_template_list_cb (FpiDeviceFpcMoc *self,
                      void            *data,
                      GError          *error)
{
  g_autoptr(GPtrArray) list_result = NULL;
  FpDevice *device = FP_DEVICE (self);
  pfpc_cmd_response_t presp = NULL;

  if (error)
    {
      fpi_device_list_complete (FP_DEVICE (self), NULL, error);
      return;
    }

  if (data == NULL)
    {
      fpi_device_list_complete (FP_DEVICE (self),
                                NULL,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                          "Data is null"));
      return;
    }

  presp = (pfpc_cmd_response_t) data;
  if (fpc_normalize_evt_cmdid (presp->evt_hdr.cmdid) != FPC_EVT_FID_DATA)
    {
      fpi_device_list_complete (FP_DEVICE (self),
                                NULL,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                          "Recv evt is incorrect: 0x%x",
                                                          presp->evt_hdr.cmdid));
      return;
    }

  if (presp->evt_enum_fids.num_ids > FPC_TEMPLATES_MAX)
    {
      fpi_device_list_complete (FP_DEVICE (self),
                                NULL,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_FULL,
                                                          "Database is full"));
      return;
    }

  list_result = g_ptr_array_new_with_free_func (g_object_unref);

  if (presp->evt_enum_fids.num_ids == 0)
    {
      fp_info ("Database is empty");
      fpi_device_list_complete (device,
                                g_steal_pointer (&list_result),
                                NULL);
      return;
    }

  for (int n = 0; n < presp->evt_enum_fids.num_ids; n++)
    {
      FpPrint *print = NULL;
      fpc_fid_data_t *fid_data = &presp->evt_enum_fids.fid_data[n];

      if ((fid_data->subfactor != FPC_SUBTYPE_RESERVED) &&
          (fid_data->identity_type != FPC_IDENTITY_TYPE_RESERVED))
        {
          fp_info ("Incompatible template found (0x%x, 0x%x)",
                   fid_data->subfactor, fid_data->identity_type);
          continue;
        }

      print = fpc_print_from_data (self, fid_data);

      g_ptr_array_add (list_result, g_object_ref_sink (print));
    }

  fp_info ("Query templates complete!");
  fpi_device_list_complete (device,
                            g_steal_pointer (&list_result),
                            NULL);
}

/******************************************************************************
 *
 *  fpc_enroll_xxxx Function
 *
 *****************************************************************************/

static void
fpc_enroll_create_cb (FpiDeviceFpcMoc *self,
                      void            *data,
                      GError          *error)
{
  FPC_BEGIN_ENROL *presp = NULL;

  if (!check_data (data, &error))
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  presp = (FPC_BEGIN_ENROL *) data;
  if (presp->status != 0)
    {
      error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                        "End Enroll failed: %d",
                                        presp->status);
    }

  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }
  else
    {
      self->do_cleanup = TRUE;
      fpi_ssm_next_state (self->task_ssm);
    }
}

static void
fpc_enroll_update_cb (FpiDeviceFpcMoc *self,
                      void            *data,
                      GError          *error)
{
  FPC_ENROL *presp = NULL;

  if (!check_data (data, &error))
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  presp = (FPC_ENROL *) data;
  fp_dbg ("Enrol Update status: %d, remaining: %d", presp->status, presp->remaining);
  switch (presp->status)
    {
    case FPC_ENROL_STATUS_FAILED_COULD_NOT_COMPLETE:
      error = fpi_device_error_new (FP_DEVICE_ERROR_GENERAL);
      break;

    case FPC_ENROL_STATUS_FAILED_ALREADY_ENROLED:
      error = fpi_device_error_new (FP_DEVICE_ERROR_DATA_DUPLICATE);
      break;

    case FPC_ENROL_STATUS_COMPLETED:
      self->enroll_stage++;
      fpi_device_enroll_progress (FP_DEVICE (self), self->enroll_stage, NULL, NULL);
      fpi_ssm_jump_to_state (self->task_ssm, FPC_ENROLL_COMPLETE);
      return;

    case FPC_ENROL_STATUS_IMAGE_TOO_SIMILAR:
      fp_dbg ("Sample overlapping ratio is too High");
      /* here should tips remove finger and try again */
      if (self->max_immobile_stage)
        {
          self->immobile_stage++;
          if (self->immobile_stage > self->max_immobile_stage)
            {
              fp_dbg ("Skip similar handle due to customer enrollment %d(%d)",
                      self->immobile_stage, self->max_immobile_stage);
              /* Skip too similar handle, treat as normal enroll progress. */
              self->enroll_stage++;
              fpi_device_enroll_progress (FP_DEVICE (self), self->enroll_stage, NULL, NULL);
              /* Used for customer enrollment scheme */
              if (self->enroll_stage >= (self->max_enroll_stage - self->max_immobile_stage))
                {
                  fpi_ssm_jump_to_state (self->task_ssm, FPC_ENROLL_COMPLETE);
                  return;
                }
              break;
            }
        }
      fpi_device_enroll_progress (FP_DEVICE (self),
                                  self->enroll_stage,
                                  NULL,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
      break;

    case FPC_ENROL_STATUS_PROGRESS:
      self->enroll_stage++;
      fpi_device_enroll_progress (FP_DEVICE (self), self->enroll_stage, NULL, NULL);
      /* Used for customer enrollment scheme */
      if (self->enroll_stage >= (self->max_enroll_stage - self->max_immobile_stage))
        {
          fpi_ssm_jump_to_state (self->task_ssm, FPC_ENROLL_COMPLETE);
          return;
        }
      break;

    case FPC_ENROL_STATUS_IMAGE_LOW_COVERAGE:
      fpi_device_enroll_progress (FP_DEVICE (self),
                                  self->enroll_stage,
                                  NULL,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
      break;

    case FPC_ENROL_STATUS_IMAGE_LOW_QUALITY:
      fpi_device_enroll_progress (FP_DEVICE (self),
                                  self->enroll_stage,
                                  NULL,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_TOO_SHORT));
      break;

    default:
      fp_err ("%s Unknown result code: %d ", G_STRFUNC, presp->status);
      error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                        "Enroll failed: %d",
                                        presp->status);
      break;
    }

  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }
  else
    {
      fpi_ssm_jump_to_state (self->task_ssm, FPC_ENROLL_CAPTURE);
    }
}

static void
fpc_enroll_complete_cb (FpiDeviceFpcMoc *self,
                        void            *data,
                        GError          *error)
{
  FPC_END_ENROL *presp = NULL;

  self->do_cleanup = FALSE;

  if (check_data (data, &error))
    {
      presp = (FPC_END_ENROL *) data;
      if (presp->status != 0)
        {
          error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                            "End Enroll failed: %d",
                                            presp->status);
        }
      else
        {
          fp_dbg ("Enrol End status: %d, fid: 0x%x",
                  presp->status, presp->fid);
        }
    }

  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }
  else
    {
      fpi_ssm_next_state (self->task_ssm);
    }
}

static void
fpc_enroll_check_duplicate_cb (FpiDeviceFpcMoc *self,
                               void            *data,
                               GError          *error)
{
  FPC_IDENTIFY *presp = NULL;

  if (check_data (data, &error))
    {
      presp = (FPC_IDENTIFY *) data;
      if ((presp->status == 0) && (presp->subfactor == FPC_SUBTYPE_RESERVED) &&
          (presp->identity_type == FPC_IDENTITY_TYPE_RESERVED) &&
          (presp->identity_size <= SECURITY_MAX_SID_SIZE))
        {
          fp_info ("%s Got a duplicated template", G_STRFUNC);
          error = fpi_device_error_new (FP_DEVICE_ERROR_DATA_DUPLICATE);
        }
    }

  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }
  else
    {
      fpi_ssm_next_state (self->task_ssm);
    }

}

static void
fpc_enroll_bindid_cb (FpiDeviceFpcMoc *self,
                      void            *data,
                      GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_enroll_commit_cb (FpiDeviceFpcMoc *self,
                      void            *data,
                      GError          *error)
{
  gint32 *result = NULL;

  if (check_data (data, &error))
    {
      result = (gint32 *) data;
      if (*result != 0)
        {
          error = fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_FULL,
                                            "Save DB failed: %d",
                                            *result);
        }
    }

  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }
  else
    {
      fpi_ssm_mark_completed (self->task_ssm);
    }
}


static void
fpc_next_state_cb (FpiDeviceFpcMoc *self,
                   void            *data,
                   GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fp_dbg ("%s completed, jumping to next task state", G_STRFUNC);
  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_enroll_9200_kpi_cb (FpiDeviceFpcMoc *self,
                        void            *data,
                        GError          *error)
{
  if (!check_data (data, &error))
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fp_dbg ("%s received KPI data for 10a5:9200 sample %d",
          G_STRFUNC,
          self->enroll_stage + 1);
  fpi_ssm_next_state (self->task_ssm);
}

static const guint8 *
fpc9200_capture_image_data (FpiDeviceFpcMoc *self,
                            gsize          *image_len,
                            GError        **error)
{
  const guint image_offset = sizeof (evt_hdr_t) + 12;
  const guint len = 112 * 88;

  if (!self->capture_plain || self->capture_plain->len < image_offset + len)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "10a5:9200 capture too short: %u bytes",
                   self->capture_plain ? self->capture_plain->len : 0);
      return NULL;
    }

  *image_len = len;
  return self->capture_plain->data + image_offset;
}

static GVariant *
fpc9200_raw_template_variant_new (const guint8 *image_data,
                                  guint         image_count)
{
  g_autoptr(GByteArray) out = NULL;
  guint16 width = GUINT16_TO_LE (112);
  guint16 height = GUINT16_TO_LE (88);
  guint16 count = GUINT16_TO_LE (image_count);
  guint32 image_size = GUINT32_TO_LE (FPC_9200_IMAGE_SIZE);
  guint8 header[FPC_9200_RAW_TEMPLATE_HEADER_LEN] = {0};

  out = g_byte_array_sized_new (FPC_9200_RAW_TEMPLATE_HEADER_LEN +
                                image_count * FPC_9200_IMAGE_SIZE);

  memcpy (header, FPC_9200_RAW_TEMPLATE_MAGIC, 4);
  header[4] = FPC_9200_RAW_TEMPLATE_VERSION;
  header[5] = FPC_9200_RAW_TEMPLATE_HEADER_LEN;
  memcpy (header + 6, &width, sizeof (width));
  memcpy (header + 8, &height, sizeof (height));
  memcpy (header + 10, &count, sizeof (count));
  memcpy (header + 12, &image_size, sizeof (image_size));

  g_byte_array_append (out, header, sizeof (header));
  g_byte_array_append (out, image_data, image_count * FPC_9200_IMAGE_SIZE);

  return g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                    out->data,
                                    out->len,
                                    1);
}

static gboolean
fpc9200_raw_template_parse (const guint8  *data,
                            gsize          len,
                            guint         *template_count,
                            const guint8 **template_data,
                            GError       **error)
{
  guint16 width;
  guint16 height;
  guint16 count;
  guint32 image_size;

  if (len == FPC_9200_IMAGE_SIZE)
    {
      *template_count = 1;
      *template_data = data;
      return TRUE;
    }

  if (len < FPC_9200_RAW_TEMPLATE_HEADER_LEN ||
      memcmp (data, FPC_9200_RAW_TEMPLATE_MAGIC, 4) != 0)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "Invalid 10a5:9200 RAW template length %zu",
                   len);
      return FALSE;
    }

  if (data[4] != FPC_9200_RAW_TEMPLATE_VERSION ||
      data[5] != FPC_9200_RAW_TEMPLATE_HEADER_LEN)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "Unsupported 10a5:9200 RAW template version/header %u/%u",
                   data[4], data[5]);
      return FALSE;
    }

  memcpy (&width, data + 6, sizeof (width));
  memcpy (&height, data + 8, sizeof (height));
  memcpy (&count, data + 10, sizeof (count));
  memcpy (&image_size, data + 12, sizeof (image_size));

  width = GUINT16_FROM_LE (width);
  height = GUINT16_FROM_LE (height);
  count = GUINT16_FROM_LE (count);
  image_size = GUINT32_FROM_LE (image_size);

  if (width != 112 ||
      height != 88 ||
      count == 0 ||
      image_size != FPC_9200_IMAGE_SIZE ||
      len != FPC_9200_RAW_TEMPLATE_HEADER_LEN + count * FPC_9200_IMAGE_SIZE)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "Invalid 10a5:9200 RAW template metadata width=%u height=%u count=%u size=%u len=%zu",
                   width, height, count, image_size, len);
      return FALSE;
    }

  *template_count = count;
  *template_data = data + FPC_9200_RAW_TEMPLATE_HEADER_LEN;
  return TRUE;
}

static GVariant *
fpc9200_raw_template_merge_variant_new (const guint8 *old_images,
                                        guint         old_count,
                                        const guint8 *new_images,
                                        guint         new_count)
{
  g_autoptr(GByteArray) merged = NULL;
  guint keep_old = 0;
  guint total;

  if (new_count > FPC_9200_RAW_TEMPLATE_MAX_COUNT)
    {
      new_images += (new_count - FPC_9200_RAW_TEMPLATE_MAX_COUNT) * FPC_9200_IMAGE_SIZE;
      new_count = FPC_9200_RAW_TEMPLATE_MAX_COUNT;
    }

  if (old_images && old_count > 0 &&
      new_count < FPC_9200_RAW_TEMPLATE_MAX_COUNT)
    keep_old = MIN (old_count, FPC_9200_RAW_TEMPLATE_MAX_COUNT - new_count);

  if (old_images && old_count > keep_old)
    old_images += (old_count - keep_old) * FPC_9200_IMAGE_SIZE;

  total = keep_old + new_count;
  merged = g_byte_array_sized_new (total * FPC_9200_IMAGE_SIZE);

  if (keep_old > 0)
    g_byte_array_append (merged, old_images, keep_old * FPC_9200_IMAGE_SIZE);

  if (new_count > 0)
    g_byte_array_append (merged, new_images, new_count * FPC_9200_IMAGE_SIZE);

  return fpc9200_raw_template_variant_new (merged->data, total);
}

static void
fpc9200_multisample_reset (FpiDeviceFpcMoc *self)
{
  if (!self->multisample_buf)
    self->multisample_buf = g_byte_array_new ();
  g_byte_array_set_size (self->multisample_buf, 0);
  self->multisample_count = 0;
}

static void
fpc9200_multisample_add (FpiDeviceFpcMoc *self, GError **error)
{
  const guint8 *image_data;
  gsize image_len = 0;
  Fpc9200ImageQuality q;

  image_data = fpc9200_capture_image_data (self, &image_len, error);
  if (!image_data)
    return;

  if (image_len != FPC_9200_IMAGE_SIZE)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   "10a5:9200 image size mismatch: %zu != %u",
                   image_len, FPC_9200_IMAGE_SIZE);
      return;
    }

  q = fpc9200_raw_image_quality (image_data, 112, 88);
  fp_info ("10a5:9200 enroll sample quality[%u]: mean=%d stddev=%d contrast=%d edge=%d dark=%d%% bright=%d%%",
           self->multisample_count + 1,
           q.mean,
           q.stddev,
           q.contrast,
           q.edge,
           q.dark_pct,
           q.bright_pct);

  g_byte_array_append (self->multisample_buf, image_data, image_len);
  self->multisample_count++;
  fp_dbg ("10a5:9200 multisample: added frame %d (%zu bytes)",
          self->multisample_count, image_len);

  /* Clear capture buffer after successful extraction for next sample. */
  g_byte_array_set_size (self->capture_plain, 0);
}

static gboolean
fpc9200_multisample_fuse (FpiDeviceFpcMoc *self, FpPrint *print,
                          GError **error)
{
  const guint img_size = FPC_9200_IMAGE_SIZE;
  g_autoptr(GVariant) old_fpi_data = NULL;
  const guint8 *old_data = NULL;
  const guint8 *old_images = NULL;
  gsize old_len = 0;
  guint old_count = 0;
  FpiPrintType print_type;

  if (self->multisample_count == 0)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "No 10a5:9200 RAW samples captured");
      return FALSE;
    }

  if (self->multisample_buf->len != self->multisample_count * img_size)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "10a5:9200 RAW sample buffer size mismatch: %u != %u",
                   self->multisample_buf->len,
                   self->multisample_count * img_size);
      return FALSE;
    }

  g_object_get (print, "fpi-data", &old_fpi_data, NULL);
  if (old_fpi_data)
    {
      old_data = g_variant_get_fixed_array (old_fpi_data, &old_len, 1);
      if (!fpc9200_raw_template_parse (old_data, old_len,
                                       &old_count, &old_images, error))
        {
          fp_warn ("10a5:9200 ignoring invalid existing RAW template during update: %s",
                   error && *error ? (*error)->message : "unknown error");
          g_clear_error (error);
          old_count = 0;
          old_images = NULL;
        }
    }

  g_object_get (print, "fpi-type", &print_type, NULL);
  if (print_type == FPI_PRINT_UNDEFINED)
    fpi_print_set_type (print, FPI_PRINT_RAW);
  else if (print_type != FPI_PRINT_RAW)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   G_IO_ERROR_INVALID_DATA,
                   "10a5:9200 update template has unexpected print type %d",
                   print_type);
      return FALSE;
    }

  g_object_set (print, "fpi-data",
                fpc9200_raw_template_merge_variant_new (old_images,
                                                        old_count,
                                                        self->multisample_buf->data,
                                                        self->multisample_count),
                NULL);

  fp_info ("10a5:9200 saved RAW template set with %u old + %u new sample(s), max %u",
           old_count,
           self->multisample_count,
           FPC_9200_RAW_TEMPLATE_MAX_COUNT);

  return TRUE;
}

static gdouble
fpc9200_quality_weight (const Fpc9200ImageQuality *q)
{
  gdouble w;

  /* Stddev weight: low stddev means blurry image */
  w = (gdouble) q->stddev / FPC_9200_RAW_QUALITY_STDDEV_NORM;
  w = CLAMP (w, FPC_9200_RAW_QUALITY_WEIGHT_MIN, FPC_9200_RAW_QUALITY_WEIGHT_MAX);

  /* Contrast weight: low contrast means weak features */
  gdouble c = (gdouble) q->contrast / FPC_9200_RAW_QUALITY_CONTRAST_NORM;
  c = CLAMP (c, FPC_9200_RAW_QUALITY_WEIGHT_MIN, FPC_9200_RAW_QUALITY_WEIGHT_MAX);
  w *= c;

  /* Dark pixel penalty: too dark means insufficient pressure */
  gdouble d = 1.0 - (gdouble) q->dark_pct / FPC_9200_RAW_QUALITY_DARK_NORM;
  d = CLAMP (d, FPC_9200_RAW_QUALITY_WEIGHT_MIN, FPC_9200_RAW_QUALITY_WEIGHT_MAX);
  w *= d;

  /* Bright pixel penalty: too bright means excessive pressure */
  gdouble b = 1.0 - (gdouble) q->bright_pct / FPC_9200_RAW_QUALITY_BRIGHT_NORM;
  b = CLAMP (b, FPC_9200_RAW_QUALITY_WEIGHT_MIN, FPC_9200_RAW_QUALITY_WEIGHT_MAX);
  w *= b;

  return w;
}

static gint
fpc9200_raw_match_score (const guint8 *templ,
                         const guint8 *probe,
                         guint         width,
                         guint         height,
                         gint         *best_dx,
                         gint         *best_dy,
                         gint         *raw_score)
{
  gint best = G_MININT;
  gint raw_best = G_MININT;

  if (best_dx)
    *best_dx = 0;
  if (best_dy)
    *best_dy = 0;
  if (raw_score)
    *raw_score = 0;

  for (gint dy = -FPC_9200_RAW_SEARCH_RADIUS; dy <= FPC_9200_RAW_SEARCH_RADIUS; dy++)
    {
      for (gint dx = -FPC_9200_RAW_SEARCH_RADIUS; dx <= FPC_9200_RAW_SEARCH_RADIUS; dx++)
        {
          gint64 sum_a = 0, sum_b = 0;
          gint64 sum_aa = 0, sum_bb = 0, sum_ab = 0;
          gint n = 0;

          for (guint y = FPC_9200_RAW_EDGE_MARGIN; y < height - FPC_9200_RAW_EDGE_MARGIN; y++)
            {
              gint yy = (gint) y + dy;

              if (yy < FPC_9200_RAW_EDGE_MARGIN ||
                  yy >= (gint) height - FPC_9200_RAW_EDGE_MARGIN)
                continue;

              for (guint x = FPC_9200_RAW_EDGE_MARGIN; x < width - FPC_9200_RAW_EDGE_MARGIN; x++)
                {
                  gint xx = (gint) x + dx;
                  gint a;
                  gint b;

                  if (xx < FPC_9200_RAW_EDGE_MARGIN ||
                      xx >= (gint) width - FPC_9200_RAW_EDGE_MARGIN)
                    continue;

                  a = templ[y * width + x];
                  b = probe[yy * width + xx];
                  sum_a += a;
                  sum_b += b;
                  sum_aa += a * a;
                  sum_bb += b * b;
                  sum_ab += a * b;
                  n++;
                }
            }

          if (n > 0)
            {
              gdouble cov = sum_ab - ((gdouble) sum_a * sum_b / n);
              gdouble var_a = sum_aa - ((gdouble) sum_a * sum_a / n);
              gdouble var_b = sum_bb - ((gdouble) sum_b * sum_b / n);

              if (var_a > 1.0 && var_b > 1.0)
                {
                  gint raw = (gint) (1000.0 * cov / sqrt (var_a * var_b));
                  gint offset = ABS (dx) + ABS (dy);
                  gint score = raw - offset * FPC_9200_RAW_OFFSET_PENALTY;

                  if (score > best)
                    {
                      best = score;
                      raw_best = raw;
                      if (best_dx)
                        *best_dx = dx;
                      if (best_dy)
                        *best_dy = dy;
                    }
                }
            }
        }
    }

  if (raw_score)
    *raw_score = raw_best == G_MININT ? 0 : raw_best;

  return best == G_MININT ? 0 : best;
}

static gint
fpc9200_raw_region_score (const guint8 *templ,
                          const guint8 *probe,
                          guint         width,
                          guint         height,
                          guint         x0,
                          guint         y0,
                          guint         x1,
                          guint         y1,
                          gint          dx,
                          gint          dy)
{
  gint64 sum_a = 0, sum_b = 0;
  gint64 sum_aa = 0, sum_bb = 0, sum_ab = 0;
  gint n = 0;

  for (guint y = y0; y < y1; y++)
    {
      gint yy = (gint) y + dy;

      if (yy < FPC_9200_RAW_EDGE_MARGIN ||
          yy >= (gint) height - FPC_9200_RAW_EDGE_MARGIN)
        continue;

      for (guint x = x0; x < x1; x++)
        {
          gint xx = (gint) x + dx;
          gint a;
          gint b;

          if (xx < FPC_9200_RAW_EDGE_MARGIN ||
              xx >= (gint) width - FPC_9200_RAW_EDGE_MARGIN)
            continue;

          a = templ[y * width + x];
          b = probe[yy * width + xx];
          sum_a += a;
          sum_b += b;
          sum_aa += a * a;
          sum_bb += b * b;
          sum_ab += a * b;
          n++;
        }
    }

  if (n < 100)
    return 0;

  gdouble cov = sum_ab - ((gdouble) sum_a * sum_b / n);
  gdouble var_a = sum_aa - ((gdouble) sum_a * sum_a / n);
  gdouble var_b = sum_bb - ((gdouble) sum_b * sum_b / n);

  if (var_a <= 1.0 || var_b <= 1.0)
    return 0;

  return (gint) (1000.0 * cov / sqrt (var_a * var_b));
}

static gint
fpc9200_gradient_mag (const guint8 *image,
                      guint         width,
                      guint         x,
                      guint         y)
{
  gint gx = image[y * width + (x + 1)] - image[y * width + (x - 1)];
  gint gy = image[(y + 1) * width + x] - image[(y - 1) * width + x];

  return ABS (gx) + ABS (gy);
}

static gint
fpc9200_raw_edge_score (const guint8 *templ,
                        const guint8 *probe,
                        guint         width,
                        guint         height,
                        gint          dx,
                        gint          dy)
{
  gint64 sum_a = 0, sum_b = 0;
  gint64 sum_aa = 0, sum_bb = 0, sum_ab = 0;
  gint n = 0;

  for (guint y = FPC_9200_RAW_EDGE_MARGIN + 1; y < height - FPC_9200_RAW_EDGE_MARGIN - 1; y++)
    {
      gint yy = (gint) y + dy;

      if (yy < FPC_9200_RAW_EDGE_MARGIN + 1 ||
          yy >= (gint) height - FPC_9200_RAW_EDGE_MARGIN - 1)
        continue;

      for (guint x = FPC_9200_RAW_EDGE_MARGIN + 1; x < width - FPC_9200_RAW_EDGE_MARGIN - 1; x++)
        {
          gint xx = (gint) x + dx;
          gint a;
          gint b;

          if (xx < FPC_9200_RAW_EDGE_MARGIN + 1 ||
              xx >= (gint) width - FPC_9200_RAW_EDGE_MARGIN - 1)
            continue;

          a = fpc9200_gradient_mag (templ, width, x, y);
          b = fpc9200_gradient_mag (probe, width, xx, yy);
          sum_a += a;
          sum_b += b;
          sum_aa += a * a;
          sum_bb += b * b;
          sum_ab += a * b;
          n++;
        }
    }

  if (n < 100)
    return 0;

  gdouble cov = sum_ab - ((gdouble) sum_a * sum_b / n);
  gdouble var_a = sum_aa - ((gdouble) sum_a * sum_a / n);
  gdouble var_b = sum_bb - ((gdouble) sum_b * sum_b / n);

  if (var_a <= 1.0 || var_b <= 1.0)
    return 0;

  return (gint) (1000.0 * cov / sqrt (var_a * var_b));
}

static void
fpc9200_sort_desc_16 (gint scores[16])
{
  for (guint i = 1; i < 16; i++)
    {
      gint key = scores[i];
      gint j = i - 1;

      while (j >= 0 && scores[j] < key)
        {
          scores[j + 1] = scores[j];
          j--;
        }

      scores[j + 1] = key;
    }
}

static void
fpc9200_raw_block_features (const guint8        *templ,
                            const guint8        *probe,
                            guint                width,
                            guint                height,
                            gint                 dx,
                            gint                 dy,
                            Fpc9200MatchFeatures *features)
{
  gint scores[16] = {0};
  gint sorted[16] = {0};
  gint sum = 0;
  guint count = 0;

  for (guint by = 0; by < 4; by++)
    {
      for (guint bx = 0; bx < 4; bx++)
        {
          guint x0 = FPC_9200_RAW_EDGE_MARGIN + bx * 24;
          guint x1 = FPC_9200_RAW_EDGE_MARGIN + (bx + 1) * 24;
          guint y0 = FPC_9200_RAW_EDGE_MARGIN + by * 18;
          guint y1 = FPC_9200_RAW_EDGE_MARGIN + (by + 1) * 18;
          gint score = fpc9200_raw_region_score (templ, probe, width, height,
                                                 x0, y0, x1, y1, dx, dy);

          scores[count] = score;
          sorted[count] = score;
          sum += score;
          count++;
        }
    }

  fpc9200_sort_desc_16 (sorted);

  features->block_mean = (gint) round ((gdouble) sum / 16.0);
  features->block_median = (gint) round (((gdouble) sorted[7] + sorted[8]) / 2.0);
  features->block_min = sorted[15];
  features->block_top4 = (gint) round (((gdouble) sorted[0] + sorted[1] + sorted[2] + sorted[3]) / 4.0);
  features->block_good_250 = 0;
  features->block_good_350 = 0;
  features->block_good_450 = 0;

  for (guint i = 0; i < 16; i++)
    {
      if (scores[i] >= 250)
        features->block_good_250++;
      if (scores[i] >= 350)
        features->block_good_350++;
      if (scores[i] >= 450)
        features->block_good_450++;
    }
}

static Fpc9200Decision
fpc9200_raw_decide_v2 (const Fpc9200MatchFeatures *f,
                       const gchar               **reason)
{
  gboolean strong_global;
  gboolean strong_blocks;
  gboolean strong_edge;
  gboolean clear_aligned;
  gboolean medium_global;
  gboolean medium_blocks;

  if (f->quality_weight < FPC_9200_RAW_MIN_QUALITY_WEIGHT)
    {
      *reason = "low-quality";
      return FPC_9200_DECISION_RETRY;
    }

  strong_global = f->score >= FPC_9200_RAW_ACCEPT_SCORE &&
                  f->raw_score >= FPC_9200_RAW_ACCEPT_RAW &&
                  f->center_score >= FPC_9200_RAW_ACCEPT_CENTER;
  strong_blocks = f->block_mean >= FPC_9200_RAW_ACCEPT_BLOCK_MEAN &&
                  f->block_good_250 >= FPC_9200_RAW_ACCEPT_BLOCK_GOOD;
  strong_edge = f->edge_score >= FPC_9200_RAW_ACCEPT_EDGE;

  if (strong_global && strong_blocks &&
      (strong_edge || f->score_gap >= FPC_9200_RAW_ACCEPT_GAP))
    {
      *reason = "strong-global-block";
      return FPC_9200_DECISION_ACCEPT;
    }

  clear_aligned = f->raw_score >= FPC_9200_RAW_CLEAR_RAW &&
                  f->center_score >= FPC_9200_RAW_CLEAR_CENTER &&
                  f->edge_score >= FPC_9200_RAW_CLEAR_EDGE &&
                  f->block_mean >= FPC_9200_RAW_CLEAR_BLOCK_MEAN;

  if (clear_aligned)
    {
      *reason = "clear-aligned";
      return FPC_9200_DECISION_ACCEPT;
    }

  medium_global = f->score >= FPC_9200_RAW_MEDIUM_SCORE &&
                  f->raw_score >= FPC_9200_RAW_MEDIUM_RAW &&
                  f->center_score >= FPC_9200_RAW_MEDIUM_CENTER;
  medium_blocks = f->block_mean >= FPC_9200_RAW_MEDIUM_BLOCK_MEAN &&
                  f->block_good_250 >= FPC_9200_RAW_MEDIUM_BLOCK_GOOD;

  if (medium_global && medium_blocks && f->edge_score >= FPC_9200_RAW_MEDIUM_EDGE)
    {
      *reason = "medium-match";
      return FPC_9200_DECISION_RETRY;
    }

  if (f->score >= FPC_9200_RAW_RETRY_SCORE ||
      f->center_score >= FPC_9200_RAW_RETRY_CENTER ||
      f->raw_score >= FPC_9200_RAW_RETRY_RAW)
    {
      *reason = "ambiguous";
      return FPC_9200_DECISION_RETRY;
    }

  *reason = "below-threshold";
  return FPC_9200_DECISION_REJECT;
}

static void
fpc_enroll_9200_end_capture_cb (FpiDeviceFpcMoc *self,
                                void            *data,
                                GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fp_dbg ("10a5:9200 enroll sample %d captured, saving to buffer",
          self->enroll_stage + 1);

  if (!self->capture_plain || self->capture_plain->len < FPC_9200_IMAGE_SIZE)
    {
      fp_err ("10a5:9200 no capture data for sample %d", self->enroll_stage + 1);
      fpi_ssm_mark_failed (self->task_ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                     "No capture data"));
      return;
    }

  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_enroll_9200_set_s0_cb (FpiDeviceFpcMoc *self,
                           void            *data,
                           GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  g_usleep (500000);
  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_enroll_9200_abort_cb (FpiDeviceFpcMoc *self,
                          void            *data,
                          GError          *error)
{
  if (error)
    {
      fp_warn ("10a5:9200 abort after sample %d failed: %s",
               self->enroll_stage, error->message);
    }
  else
    {
      fp_dbg ("10a5:9200 abort after sample %d ok", self->enroll_stage);
    }

  g_usleep (500000);
  /* Jump back to CAPTURE to restart ARM for next sample.
   * Device is still in valid state, no need for full re-init. */
  self->do_cleanup = FALSE;
  fpi_ssm_jump_to_state (self->task_ssm, FPC_ENROLL_CAPTURE);
}

static void
fpc_enroll_9200_collect_cb (FpiDeviceFpcMoc *self,
                            void            *data,
                            GError          *error)
{
  FpDevice *device = FP_DEVICE (self);

  if (error)
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fpc9200_multisample_add (self, &error);
  if (error)
    {
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  self->enroll_stage++;
  fpi_device_enroll_progress (device, self->enroll_stage, NULL, NULL);

  if (self->enroll_stage < FPC_9200_ENROLL_SAMPLES)
    {
      static const char *positions[] = {
        "center (1/7)",
        "center-slightly right (2/7)",
        "center-slightly left (3/7)",
        "upper area (4/7)",
        "lower area (5/7)",
        "left area (6/7)",
        "right area (7/7)"
      };
      fp_info ("10a5:9200 enroll: sample %d/%d captured, position: %s",
              self->enroll_stage, FPC_9200_ENROLL_SAMPLES,
              positions[self->enroll_stage % FPC_9200_ENROLL_SAMPLES]);
      fp_info ("10a5:9200 enroll: please lift finger and place again at %s",
              positions[self->enroll_stage % FPC_9200_ENROLL_SAMPLES]);

      /* Re-send ARM within the same TLS session for next sample.
       * Do NOT send ABORT — it causes the device to disconnect from USB. */
      fpi_ssm_jump_to_state (self->task_ssm, FPC_ENROLL_CAPTURE);
      return;
    }

  fp_info ("10a5:9200 enroll: all %d samples captured, fusing multi-position template...",
          FPC_9200_ENROLL_SAMPLES);
  fpi_ssm_next_state (self->task_ssm);
}

static void
fpc_enroll_9200_fuse_cb (FpiDeviceFpcMoc *self,
                         void            *data,
                         GError          *error)
{
  FpPrint *print = NULL;
  FpDevice *device = FP_DEVICE (self);

  if (error)
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fpi_device_get_enroll_data (device, &print);

  if (!fpc9200_multisample_fuse (self, print, &error))
    {
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fp_info ("10a5:9200 fused multi-position template from %d samples (3 center + 4 edge), enroll completed",
           FPC_9200_ENROLL_SAMPLES);
  fpi_ssm_mark_completed (self->task_ssm);
}

static void
fpc_enroll_sm_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  CommandData cmd_data = {0};
  gsize recv_data_len = 0;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case FPC_ENROLL_ENUM:
      if (fpc_is_9200 (device))
        {
          fp_dbg ("Skipping initial ENUM for 10a5:9200 enroll");
          fpi_ssm_next_state (ssm);
          break;
        }

      {
        FPC_FID_DATA pquery_data = {0};
        gsize query_data_len = 0;
        guint32 wildcard_value = FPC_IDENTITY_WILDCARD;
        query_data_len = sizeof (FPC_FID_DATA);
        pquery_data.identity_type = FPC_IDENTITY_TYPE_WILDCARD;
        pquery_data.reserved = 16;
        pquery_data.identity_size = sizeof (wildcard_value);
        pquery_data.subfactor = (guint32) FPC_SUBTYPE_ANY;
        memcpy (&pquery_data.data[0],
                &wildcard_value, pquery_data.identity_size);

        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
        cmd_data.request = FPC_CMD_ENUM;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = (guint8 *) &pquery_data;
        cmd_data.data_len = query_data_len;
        cmd_data.callback = fpc_evt_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_CREATE:
      if (fpc_is_9200 (device))
        {
          fp_dbg ("Skipping legacy BEGIN_ENROL for 10a5:9200 enroll");
          fpi_ssm_next_state (ssm);
          break;
        }

      {
        recv_data_len = sizeof (FPC_BEGIN_ENROL);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_BEGIN_ENROL;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_enroll_create_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_SET_S0:
      {
        fp_dbg ("Forcing host power state S0 before enroll ARM");

        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
        cmd_data.request = FPC_CMD_INDICATE_S_STATE;
        cmd_data.value = FPC_HOST_MS_S0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = 0;
        cmd_data.callback = fpc_enroll_9200_set_s0_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_REFRESH_SENSOR:
      if (fpc_is_9200 (device))
        {
          fp_dbg ("Refreshing sensor for 10a5:9200 enroll");
          cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
          cmd_data.request = FPC_CMD_REFRESH_SENSOR;
          cmd_data.value = 0x0;
          cmd_data.index = 0x0;
          cmd_data.data = NULL;
          cmd_data.data_len = 0;
          cmd_data.callback = fpc_evt_cb;

          fpc_sensor_cmd (self, FALSE, &cmd_data);
          break;
        }

      fpi_ssm_next_state (ssm);
      break;

    case FPC_ENROLL_CAPTURE:
      {
        guint32 capture_id = fpc_is_9200 (device) ? g_random_int () : FPC_CAPTUREID_RESERVED;

        if (fpc_is_9200 (device))
          {
            fp_dbg ("Using random capture id 0x%08x for 10a5:9200 enroll ARM",
                    capture_id);
            /* After END_CAPTURE, the device needs time to re-arm.
             * Skip delay for the first sample (enroll_stage == 0). */
            if (self->enroll_stage > 0)
              g_usleep (300000);
          }

        fpi_device_report_finger_status_changes (device,
                                                 FP_FINGER_STATUS_NEEDED,
                                                 FP_FINGER_STATUS_NONE);
        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
        cmd_data.request = FPC_CMD_ARM;
        cmd_data.value = 0x1;
        cmd_data.index = 0x0;
        cmd_data.data = (guint8 *) &capture_id;
        cmd_data.data_len = sizeof (guint32);
        cmd_data.callback = fpc_evt_cb;

        fpc_sensor_cmd (self, TRUE, &cmd_data);
      }
      break;

    case FPC_ENROLL_GET_IMG:
      {
        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
        cmd_data.request = FPC_CMD_GET_IMG;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = 0;
        cmd_data.callback = fpc_evt_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_UPDATE:
      if (fpc_is_9200 (device))
        {
          recv_data_len = 28;
          fp_dbg ("Reading KPI for 10a5:9200 enroll sample");

          cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
          cmd_data.request = FPC_CMD_GET_KPI;
          cmd_data.value = 0x0;
          cmd_data.index = 0x0;
          cmd_data.data = NULL;
          cmd_data.data_len = recv_data_len;
          cmd_data.callback = fpc_enroll_9200_kpi_cb;

          fpc_sensor_cmd (self, FALSE, &cmd_data);
          break;
        }

      {
        recv_data_len = sizeof (FPC_ENROL);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_ENROL;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_enroll_update_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_END_CAPTURE:
      if (fpc_is_9200 (device))
        {
          /* Skip END_CAPTURE — sending it causes the device to enter a
           * low-power/disconnected state. Instead, go directly to COLLECT
           * to save the captured data, then back to CAPTURE for next sample. */
          fp_dbg ("10a5:9200 skipping END_CAPTURE to keep device active");
          fpi_ssm_jump_to_state (ssm, FPC_ENROLL_COLLECT);
          break;
        }

      fpi_ssm_next_state (ssm);
      break;

    case FPC_ENROLL_COLLECT:
      if (fpc_is_9200 (device))
        {
          fpc_enroll_9200_collect_cb (self, NULL, NULL);
          break;
        }
      fpi_ssm_next_state (ssm);
      break;

    case FPC_ENROLL_COMPLETE:
      if (fpc_is_9200 (device))
        {
          fpc_enroll_9200_fuse_cb (self, NULL, NULL);
          break;
        }

      {
        recv_data_len = sizeof (FPC_END_ENROL);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_END_ENROL;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_enroll_complete_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_CHECK_DUPLICATE:
      {
        recv_data_len = sizeof (FPC_IDENTIFY);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_IDENTIFY;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_enroll_check_duplicate_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_BINDID:
      {
        FPC_FID_DATA data = {0};
        gsize data_len = 0;
        FpPrint *print = NULL;
        GVariant *fpi_data = NULL;
        GVariant *uid = NULL;
        guint finger = FPC_SUBTYPE_RESERVED;
        g_autofree gchar *user_id = NULL;
        gssize user_id_len;
        g_autofree guint8 *payload = NULL;

        fpi_device_get_enroll_data (device, &print);

        user_id = fpi_print_generate_user_id (print);

        user_id_len = strlen (user_id);
        user_id_len = MIN (SECURITY_MAX_SID_SIZE, user_id_len);

        uid = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                         user_id,
                                         user_id_len,
                                         1);
        fpi_data = g_variant_new ("(y@ay)",
                                  finger,
                                  uid);

        fpi_print_set_type (print, FPI_PRINT_RAW);
        fpi_print_set_device_stored (print, TRUE);
        g_object_set (print, "fpi-data", fpi_data, NULL);
        g_object_set (print, "description", user_id, NULL);

        fp_dbg ("user_id: %s, finger: 0x%x", user_id, finger);

        data_len = sizeof (FPC_FID_DATA);
        data.identity_type = FPC_IDENTITY_TYPE_RESERVED;
        data.reserved = 16;
        data.identity_size = user_id_len;
        data.subfactor = (guint32) finger;
        memcpy (&data.data[0],
                user_id, user_id_len);

        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
        cmd_data.request = FPC_CMD_BIND_IDENTITY;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = (guint8 *) &data;
        cmd_data.data_len = data_len;
        cmd_data.callback = fpc_enroll_bindid_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_COMMIT:
      {
        recv_data_len = sizeof (gint32);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_STORE_DB;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_enroll_commit_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_DICARD:
      {
        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
        cmd_data.request = FPC_CMD_ABORT;
        cmd_data.value = 0x1;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = 0;
        cmd_data.callback = fpc_do_abort_cb;
        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_ENROLL_CLEANUP:
      {
        if (self->do_cleanup == TRUE)
          {
            recv_data_len = sizeof (FPC_END_ENROL);
            cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
            cmd_data.request = FPC_CMD_END_ENROL;
            cmd_data.value = 0x0;
            cmd_data.index = 0x0;
            cmd_data.data = NULL;
            cmd_data.data_len = recv_data_len;
            cmd_data.callback = fpc_do_cleanup_cb;
            fpc_sensor_cmd (self, FALSE, &cmd_data);
          }
        else
          {
            fpi_ssm_next_state (self->task_ssm);
          }
      }
      break;
    }
}

static void
fpc_enroll_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);
  FpPrint *print = NULL;

  fp_info ("Enrollment complete!");

  if (error)
    {
      fpi_device_enroll_complete (dev, NULL, g_steal_pointer (&error));
      self->task_ssm = NULL;
      return;
    }

  fpi_device_get_enroll_data (FP_DEVICE (self), &print);
  fpi_device_enroll_complete (FP_DEVICE (self), g_object_ref (print), NULL);
  self->task_ssm = NULL;
}

/******************************************************************************
 *
 *  fpc_verify_xxx function
 *
 *****************************************************************************/

static void
fpc_verify_cb (FpiDeviceFpcMoc *self,
               void            *data,
               GError          *error)
{
  g_autoptr(GPtrArray) templates = NULL;
  FpDevice *device = FP_DEVICE (self);
  gboolean found = FALSE;
  FpiDeviceAction current_action;
  FPC_IDENTIFY *presp = NULL;

  if (!check_data (data, &error))
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  presp = (FPC_IDENTIFY *) data;
  current_action = fpi_device_get_current_action (device);

  g_assert (current_action == FPI_DEVICE_ACTION_VERIFY ||
            current_action == FPI_DEVICE_ACTION_IDENTIFY);

  if ((presp->status == 0) && (presp->subfactor == FPC_SUBTYPE_RESERVED) &&
      (presp->identity_type == FPC_IDENTITY_TYPE_RESERVED) &&
      (presp->identity_size <= SECURITY_MAX_SID_SIZE))
    {
      FpPrint *match = NULL;
      FpPrint *print = NULL;
      gint cnt = 0;
      fpc_fid_data_t fid_data = {0};

      fid_data.subfactor = presp->subfactor;
      fid_data.identity_type = presp->identity_type;
      fid_data.identity_size = presp->identity_size;
      memcpy (fid_data.identity,  &presp->data[0],
              fid_data.identity_size);

      match = fpc_print_from_data (self, &fid_data);

      if (current_action == FPI_DEVICE_ACTION_VERIFY)
        {
          templates = g_ptr_array_sized_new (1);
          fpi_device_get_verify_data (device, &print);
          g_ptr_array_add (templates, print);
        }
      else
        {
          fpi_device_get_identify_data (device, &templates);
          g_ptr_array_ref (templates);
        }

      for (cnt = 0; cnt < templates->len; cnt++)
        {
          print = g_ptr_array_index (templates, cnt);

          if (fp_print_equal (print, match))
            {
              found = TRUE;
              break;
            }
        }

      if (found)
        {
          if (current_action == FPI_DEVICE_ACTION_VERIFY)
            fpi_device_verify_report (device, FPI_MATCH_SUCCESS, match, error);
          else
            fpi_device_identify_report (device, print, match, error);

          fpi_ssm_mark_completed (self->task_ssm);
          return;
        }
    }

  if (!found)
    {
      if (current_action == FPI_DEVICE_ACTION_VERIFY)
        fpi_device_verify_report (device, FPI_MATCH_FAIL, NULL, error);
      else
        fpi_device_identify_report (device, NULL, NULL, error);
    }

  /* This is the last state for verify/identify */
  fpi_ssm_mark_completed (self->task_ssm);
}

static void
fpc9200_verify_raw_match_cb (FpiDeviceFpcMoc *self,
                             void            *data,
                             GError          *error)
{
  FpDevice *device = FP_DEVICE (self);
  FpiDeviceAction current_action;
  FpPrint *template = NULL;
  FpPrint *scanned = NULL;
  g_autoptr(GVariant) fpi_data = NULL;
  const guint8 *templ_data = NULL;
  const guint8 *templ_images = NULL;
  gsize templ_len = 0;
  guint templ_count = 0;
  const guint8 *probe_data = NULL;
  gsize probe_len = 0;
  gint best_score = G_MININT;
  gint best_raw_score = 0;
  gint best_center_score = 0;
  gint second_score = G_MININT;
  gint best_dx = 0;
  gint best_dy = 0;
  guint best_index = 0;
  gdouble probe_quality_weight = 0.0;
  Fpc9200MatchFeatures best_features = {0};
  const gchar *decision_reason = "unset";
  Fpc9200Decision decision = FPC_9200_DECISION_REJECT;
  const guint width = 112;
  const guint height = 88;
  Fpc9200ImageQuality probe_quality;
  FpiMatchResult result = FPI_MATCH_FAIL;

  if (error)
    {
      fp_err ("%s error: %s", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  current_action = fpi_device_get_current_action (device);

  /* Get stored template (enrolled RAW print) */
  if (current_action == FPI_DEVICE_ACTION_VERIFY)
    {
      fpi_device_get_verify_data (device, &template);
    }
  else
    {
      /* For identify, we'd need to iterate templates; for now only verify */
      fp_dbg ("Identify not yet supported for 10a5:9200 RAW path");
      fpi_device_identify_report (device, NULL, NULL, NULL);
      fpi_ssm_mark_completed (self->task_ssm);
      return;
    }

  g_object_get (template, "fpi-data", &fpi_data, NULL);
  if (fpi_data)
    {
      templ_data = g_variant_get_fixed_array (fpi_data, &templ_len, 1);
    }

  if (!templ_data ||
      !fpc9200_raw_template_parse (templ_data, templ_len,
                                   &templ_count, &templ_images, &error))
    {
      fpi_ssm_mark_failed (self->task_ssm,
                           error ? error :
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                     "Invalid RAW template data"));
      return;
    }

  /* Get probe image from current capture */
  probe_data = fpc9200_capture_image_data (self, &probe_len, &error);
  if (!probe_data)
    {
      if (error)
        fpi_ssm_mark_failed (self->task_ssm, error);
      else
        fpi_ssm_mark_failed (self->task_ssm,
                             fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                       "Failed to get probe image data"));
      return;
    }

  if (probe_len != width * height)
    {
      fp_err ("Probe size mismatch: probe=%zu expected=%u",
              probe_len, width * height);
      fpi_ssm_mark_failed (self->task_ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                     "Image size mismatch"));
      return;
    }

  probe_quality = fpc9200_raw_image_quality (probe_data, width, height);
  fp_info ("10a5:9200 probe quality: mean=%d stddev=%d contrast=%d edge=%d dark=%d%% bright=%d%%",
           probe_quality.mean,
           probe_quality.stddev,
           probe_quality.contrast,
           probe_quality.edge,
           probe_quality.dark_pct,
           probe_quality.bright_pct);
  probe_quality_weight = fpc9200_quality_weight (&probe_quality);

  for (guint i = 0; i < templ_count; i++)
    {
      Fpc9200MatchFeatures features = {0};
      const guint8 *candidate = templ_images + i * FPC_9200_IMAGE_SIZE;
      Fpc9200ImageQuality template_quality;

      features.score = fpc9200_raw_match_score (candidate, probe_data, width, height,
                                                &features.dx, &features.dy,
                                                &features.raw_score);
      features.center_score = fpc9200_raw_region_score (candidate, probe_data, width, height,
                                                        width / 4, height / 4,
                                                        (width * 3) / 4, (height * 3) / 4,
                                                        features.dx, features.dy);
      features.edge_score = fpc9200_raw_edge_score (candidate, probe_data, width, height,
                                                    features.dx, features.dy);
      fpc9200_raw_block_features (candidate, probe_data, width, height,
                                  features.dx, features.dy, &features);
      features.quality_weight = probe_quality_weight;

      template_quality = fpc9200_raw_image_quality (candidate, width, height);

      fp_dbg ("10a5:9200 RAW template[%u/%u] score=%d raw=%d center=%d edge=%d block_mean=%d block_good=%d offset=%d,%d quality(mean=%d stddev=%d contrast=%d edge=%d dark=%d%% bright=%d%%)",
              i + 1, templ_count,
              features.score,
              features.raw_score,
              features.center_score,
              features.edge_score,
              features.block_mean,
              features.block_good_250,
              features.dx,
              features.dy,
              template_quality.mean,
              template_quality.stddev,
              template_quality.contrast,
              template_quality.edge,
              template_quality.dark_pct,
              template_quality.bright_pct);

      if (features.score > best_score)
        {
          second_score = best_score;
          best_features = features;
          best_score = features.score;
          best_raw_score = features.raw_score;
          best_center_score = features.center_score;
          best_dx = features.dx;
          best_dy = features.dy;
          best_index = i;
        }
      else if (features.score > second_score)
        {
          second_score = features.score;
        }
    }

  if (best_score == G_MININT)
    best_score = 0;
  if (second_score == G_MININT)
    second_score = 0;
  best_features.score_gap = best_score - second_score;
  decision = fpc9200_raw_decide_v2 (&best_features, &decision_reason);

  /* Log score for threshold calibration */
  fp_info ("10a5:9200 RAW v2 decision=%s reason=%s score=%d raw=%d center=%d edge=%d block_mean=%d block_good=%d gap=%d quality=%.3f (legacy thresholds score=%d center=%d, template %u/%u, offset %d,%d, radius %d, penalty %d)",
           decision == FPC_9200_DECISION_ACCEPT ? "ACCEPT" :
           decision == FPC_9200_DECISION_RETRY ? "RETRY" : "REJECT",
           decision_reason,
           best_score,
           best_raw_score,
           best_center_score,
           best_features.edge_score,
           best_features.block_mean,
           best_features.block_good_250,
           best_features.score_gap,
           best_features.quality_weight,
           FPC_9200_RAW_MATCH_THRESHOLD,
           FPC_9200_RAW_CENTER_THRESHOLD,
           best_index + 1,
           templ_count,
           best_dx,
           best_dy,
           FPC_9200_RAW_SEARCH_RADIUS,
           FPC_9200_RAW_OFFSET_PENALTY);

  if (decision == FPC_9200_DECISION_ACCEPT)
    result = FPI_MATCH_SUCCESS;

  scanned = fp_print_new (device);
  fpi_print_set_type (scanned, FPI_PRINT_RAW);
  g_object_set (scanned, "fpi-data",
                fpc9200_raw_template_variant_new (probe_data, 1), NULL);

  fpi_device_verify_report (device, result, scanned, NULL);
  fpi_ssm_mark_completed (self->task_ssm);
}

static void
fpc_verify_sm_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  CommandData cmd_data = {0};

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case FPC_VERIFY_SET_S0:
      {
        fp_dbg ("Forcing host power state S0 before verify ARM");

        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
        cmd_data.request = FPC_CMD_INDICATE_S_STATE;
        cmd_data.value = FPC_HOST_MS_S0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = 0;
        cmd_data.callback = fpc_next_state_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_VERIFY_REFRESH_SENSOR:
      if (fpc_is_9200 (device))
        {
          fp_dbg ("Refreshing sensor for 10a5:9200 verify");
          cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
          cmd_data.request = FPC_CMD_REFRESH_SENSOR;
          cmd_data.value = 0x0;
          cmd_data.index = 0x0;
          cmd_data.data = NULL;
          cmd_data.data_len = 0;
          cmd_data.callback = fpc_evt_cb;

          fpc_sensor_cmd (self, FALSE, &cmd_data);
          break;
        }

      fpi_ssm_next_state (ssm);
      break;

    case FPC_VERIFY_CAPTURE:
      {
        guint32 capture_id = fpc_is_9200 (device) ? g_random_int () : FPC_CAPTUREID_RESERVED;

        if (fpc_is_9200 (device))
          fp_dbg ("Using random capture id 0x%08x for 10a5:9200 verify ARM",
                  capture_id);

        fpi_device_report_finger_status_changes (device,
                                                 FP_FINGER_STATUS_NEEDED,
                                                 FP_FINGER_STATUS_NONE);
        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
        cmd_data.request = FPC_CMD_ARM;
        cmd_data.value = 0x1;
        cmd_data.index = 0x0;
        cmd_data.data = (guint8 *) &capture_id;
        cmd_data.data_len = sizeof (guint32);
        cmd_data.callback = fpc_evt_cb;

        fpc_sensor_cmd (self, TRUE, &cmd_data);
      }
      break;

    case FPC_VERIFY_GET_IMG:
      {
        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
        cmd_data.request = FPC_CMD_GET_IMG;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = 0;
        cmd_data.callback = fpc_evt_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_VERIFY_IDENTIFY:
      if (fpc_is_9200 (device))
        {
          /* For 9200, capture data is already in self->capture_plain from GET_IMG drain.
           * Directly invoke RAW match callback (simulating command completion). */
          fp_dbg ("10a5:9200 verify: invoking RAW match on captured image");
          fpc9200_verify_raw_match_cb (self, NULL, NULL);
          break;
        }

      {
        gsize recv_data_len = sizeof (FPC_IDENTIFY);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_IDENTIFY;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_verify_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;

    case FPC_VERIFY_CANCEL:
      {
        cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
        cmd_data.request = FPC_CMD_ABORT;
        cmd_data.value = 0x1;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = 0;
        cmd_data.callback = fpc_do_abort_cb;
        fpc_sensor_cmd (self, FALSE, &cmd_data);

      }
      break;
    }
}

static void
fpc_verify_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);

  fp_info ("Verify_identify complete!");

  if (error && error->domain == FP_DEVICE_RETRY)
    {
      if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_VERIFY)
        fpi_device_verify_report (dev, FPI_MATCH_ERROR, NULL, g_steal_pointer (&error));
      else
        fpi_device_identify_report (dev, NULL, NULL, g_steal_pointer (&error));
    }

  if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_VERIFY)
    fpi_device_verify_complete (dev, g_steal_pointer (&error));
  else
    fpi_device_identify_complete (dev, g_steal_pointer (&error));

  self->task_ssm = NULL;
}

/******************************************************************************
 *
 *  fpc_init_xxx function
 *
 *****************************************************************************/
static void
fpc_clear_storage_cb (FpiDeviceFpcMoc *self,
                      void            *resp,
                      GError          *error)
{
  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  fpi_ssm_next_state (self->task_ssm);

}

static void
fpc_clear_sm_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  CommandData cmd_data = {0};
  FPC_DB_OP data = {0};
  gsize data_len = 0;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case FPC_CLEAR_DELETE_DB:
      {
        if (self->dbid)
          {
            data_len = sizeof (FPC_DB_OP);
            data.database_id_size = FPC_DB_ID_LEN;
            data.reserved = 8;
            memcpy (&data.data[0], self->dbid, FPC_DB_ID_LEN);
            cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
            cmd_data.request = FPC_CMD_DELETE_DB;
            cmd_data.value = 0x0;
            cmd_data.index = 0x0;
            cmd_data.data = (guint8 *) &data;
            cmd_data.data_len = data_len;
            cmd_data.callback = fpc_clear_storage_cb;
            fpc_sensor_cmd (self, FALSE, &cmd_data);
          }
        else
          {
            fpi_ssm_mark_failed (self->task_ssm,
                                 fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                           "No DBID found"));
          }

      }
      break;

    case FPC_CLEAR_CREATE_DB:
      {
        if (self->dbid)
          {
            data_len = sizeof (FPC_DB_OP);
            data.database_id_size = FPC_DB_ID_LEN;
            data.reserved = 8;
            memcpy (&data.data[0], self->dbid, FPC_DB_ID_LEN);
            cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
            cmd_data.request = FPC_CMD_LOAD_DB;
            cmd_data.value = 0x1;
            cmd_data.index = 0x0;
            cmd_data.data = (guint8 *) &data;
            cmd_data.data_len = data_len;
            cmd_data.callback = fpc_clear_storage_cb;
            fpc_sensor_cmd (self, FALSE, &cmd_data);
          }
        else
          {
            fpi_ssm_mark_failed (self->task_ssm,
                                 fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                           "No DBID found"));
          }
      }
      break;
    }
}

static void
fpc_clear_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);

  fp_info ("Clear Storage complete!");

  fpi_device_clear_storage_complete (dev, g_steal_pointer (&error));
  self->task_ssm = NULL;
}

/******************************************************************************
 *
 *  fpc_init_xxx function
 *
 *****************************************************************************/

static void
fpc_init_load_db_cb (FpiDeviceFpcMoc *self,
                     void            *data,
                     GError          *error)
{
  FPC_LOAD_DB *presp = NULL;

  if (error)
    {
      fp_err ("%s error: %s ", G_STRFUNC, error->message);
      fpi_ssm_mark_failed (self->task_ssm, error);
      return;
    }

  if (data == NULL)
    {
      fpi_ssm_mark_failed (self->task_ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return;
    }
  presp = (FPC_LOAD_DB *) data;
  if (presp->status)
    {
      fp_err ("%s Load DB failed: %d - Expect to create a new one", G_STRFUNC, presp->status);
      fpi_ssm_next_state (self->task_ssm);
      return;
    }

  g_clear_pointer (&self->dbid, g_free);
  self->dbid = g_memdup2 (presp->data, FPC_DB_ID_LEN);
  if (self->dbid == NULL)
    {
      fpi_ssm_mark_failed (self->task_ssm, fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
      return;
    }

  fp_dbg ("%s got dbid size: %d", G_STRFUNC, presp->database_id_size);
  fp_dbg ("%s dbid: 0x%02x%02x%02x%02x-%02x%02x-%02x%02x-" \
          "%02x%02x-%02x%02x%02x%02x%02x%02x",
          G_STRFUNC,
          presp->data[0], presp->data[1],
          presp->data[2], presp->data[3],
          presp->data[4], presp->data[5],
          presp->data[6], presp->data[7],
          presp->data[8], presp->data[9],
          presp->data[10], presp->data[11],
          presp->data[12], presp->data[13],
          presp->data[14], presp->data[15]);
  fpi_ssm_mark_completed (self->task_ssm);
}

static void
fpc_init_sm_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  guint32 session_id = FPC_SESSIONID_RESERVED;
  CommandData cmd_data = {0};

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case FPC_INIT_SET_S0:
      if (!fpc_is_9200 (device))
        {
          fpi_ssm_next_state (ssm);
          break;
        }

      cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
      cmd_data.request = FPC_CMD_INDICATE_S_STATE;
      cmd_data.value = FPC_HOST_MS_S0;
      cmd_data.index = 0x0;
      cmd_data.data = NULL;
      cmd_data.data_len = 0;
      cmd_data.callback = fpc_next_state_cb;

      fpc_sensor_cmd (self, FALSE, &cmd_data);
      break;

    case FPC_INIT:
      if (fpc_is_9200 (device))
        session_id = 0x0f4b1e32;

      cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
      cmd_data.request = FPC_CMD_INIT;
      cmd_data.value = 0x1;
      cmd_data.index = 0x0;
      cmd_data.data = (guint8 *) &session_id;
      cmd_data.data_len = sizeof (session_id);
      cmd_data.callback = fpc_evt_cb;

      fpc_sensor_cmd (self, FALSE, &cmd_data);
      break;

    case FPC_INIT_TLS:
      if (!fpc_is_9200 (device))
        {
          fpi_ssm_next_state (ssm);
          break;
        }

      {
        g_autoptr(GError) error = NULL;

        if (!fpc9200_tls_init_sync (self, &error))
          {
            fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
            break;
          }

        fpi_ssm_next_state (ssm);
      }
      break;

    case FPC_INIT_LOAD_DB:
      {
        gsize recv_data_len = sizeof (FPC_LOAD_DB);
        cmd_data.cmdtype = FPC_CMDTYPE_FROM_DEVICE;
        cmd_data.request = FPC_CMD_LOAD_DB;
        cmd_data.value = 0x0;
        cmd_data.index = 0x0;
        cmd_data.data = NULL;
        cmd_data.data_len = recv_data_len;
        cmd_data.callback = fpc_init_load_db_cb;

        fpc_sensor_cmd (self, FALSE, &cmd_data);
      }
      break;
    }
}

static void
fpc_init_ssm_done (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (dev);

  fpi_device_open_complete (dev, g_steal_pointer (&error));
  self->task_ssm = NULL;
}

/******************************************************************************
 *
 *  Interface Function
 *
 *****************************************************************************/

static void
fpc_dev_probe (FpDevice *device)
{
  GUsbDevice *usb_dev;
  GError *error = NULL;
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  g_autofree gchar *product = NULL;
  gint product_id = 0;

  fp_dbg ("%s enter --> ", G_STRFUNC);

  /* Claim usb interface */
  usb_dev = fpi_device_get_usb_device (device);
  if (!g_usb_device_open (usb_dev, &error))
    {
      fp_dbg ("%s g_usb_device_open failed %s", G_STRFUNC, error->message);
      fpi_device_probe_complete (device, NULL, NULL, error);
      return;
    }

  if (!g_usb_device_reset (usb_dev, &error))
    {
      fp_dbg ("%s g_usb_device_reset failed %s", G_STRFUNC, error->message);
      g_usb_device_close (usb_dev, NULL);
      fpi_device_probe_complete (device, NULL, NULL, error);
      return;
    }

  if (!g_usb_device_claim_interface (usb_dev, 0, 0, &error))
    {
      fp_dbg ("%s g_usb_device_claim_interface failed %s", G_STRFUNC, error->message);
      g_usb_device_close (usb_dev, NULL);
      fpi_device_probe_complete (device, NULL, NULL, error);
      return;
    }

  product = g_usb_device_get_string_descriptor (usb_dev,
                                                g_usb_device_get_product_index (usb_dev),
                                                &error);
  if (product)
    fp_dbg ("Device name: %s", product);

  if (error)
    {
      fp_dbg ("%s g_usb_device_get_string_descriptor failed %s", G_STRFUNC, error->message);
      g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (device)),
                                      0, 0, NULL);
      g_usb_device_close (usb_dev, NULL);
      fpi_device_probe_complete (device, NULL, NULL, error);
      return;
    }

  product_id = g_usb_device_get_pid (usb_dev);
  self->ep_in = fpc_get_ep_in (device);
  fp_dbg ("Using bulk IN endpoint 0x%02x for product 0x%04x",
          self->ep_in, product_id);
  if (product_id == 0x9200)
    {
      fp_dbg ("Disabling identify duplicate check path for 10a5:9200");
      fpi_device_update_features (device,
                                  FP_DEVICE_FEATURE_DUPLICATES_CHECK |
                                  FP_DEVICE_FEATURE_IDENTIFY |
                                  FP_DEVICE_FEATURE_UPDATE_PRINT,
                                  FP_DEVICE_FEATURE_UPDATE_PRINT);
    }

  /* Reserved for customer enroll scheme */
  self->max_immobile_stage = 0;   /* By default is not customer enrollment */
  switch (product_id)
    {
    case 0xFFE0:
    case 0xA305:
    case 0xA306:
    case 0xD805:
    case 0xDA04:
    case 0xD205:
    case 0x9524:
    case 0x9544:
    case 0xC844:
      self->max_enroll_stage = MAX_ENROLL_SAMPLES;
      break;

    case 0x9200:
      self->max_enroll_stage = FPC_9200_ENROLL_SAMPLES;
      break;

    default:
      fp_warn ("Device %x is not supported", product_id);
      self->max_enroll_stage = MAX_ENROLL_SAMPLES;
      break;
    }
  fpi_device_set_nr_enroll_stages (device, self->max_enroll_stage);
  g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (device)),
                                  0, 0, NULL);
  g_usb_device_close (usb_dev, NULL);
  fpi_device_probe_complete (device, NULL, product, error);
}

static void
fpc_dev_open (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  GError *error = NULL;

  fp_dbg ("%s enter -->", G_STRFUNC);
  self->ep_in = fpc_get_ep_in (device);
  fp_dbg ("Using bulk IN endpoint 0x%02x", self->ep_in);

  if (!g_usb_device_reset (fpi_device_get_usb_device (device), &error))
    {
      fpi_device_open_complete (FP_DEVICE (self), error);
      return;
    }

  /* Claim usb interface */
  if (!g_usb_device_claim_interface (fpi_device_get_usb_device (device), 0, 0, &error))
    {
      fpi_device_open_complete (FP_DEVICE (self), error);
      return;
    }

  self->task_ssm = fpi_ssm_new (device, fpc_init_sm_run_state,
                                FPC_INIT_NUM_STATES);

  fpi_ssm_start (self->task_ssm, fpc_init_ssm_done);
}

static void
fpc_dev_close (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);

  fp_dbg ("%s enter -->", G_STRFUNC);
  g_clear_pointer (&self->dbid, g_free);
  g_clear_pointer (&self->capture_plain, g_byte_array_unref);
  g_clear_pointer (&self->multisample_buf, g_byte_array_unref);
  self->multisample_count = 0;
  fpc9200_tls_clear (self);
  g_cancellable_cancel (self->interrupt_cancellable);
  g_clear_object (&self->interrupt_cancellable);
  fpc_dev_release_interface (self, NULL);
}

static void
fpc_dev_verify_identify (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);

  fp_dbg ("%s enter -->", G_STRFUNC);
  self->task_ssm = fpi_ssm_new_full (device, fpc_verify_sm_run_state,
                                     FPC_VERIFY_NUM_STATES,
                                     FPC_VERIFY_CANCEL,
                                     "verify_identify");

  fpi_ssm_start (self->task_ssm, fpc_verify_ssm_done);
}

static void
fpc_dev_enroll (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);

  fp_dbg ("%s enter -->", G_STRFUNC);

  self->enroll_stage = 0;
  self->immobile_stage = 0;
  fpc9200_multisample_reset (self);
  self->task_ssm = fpi_ssm_new_full (device, fpc_enroll_sm_run_state,
                                     FPC_ENROLL_NUM_STATES,
                                     FPC_ENROLL_DICARD,
                                     "enroll");

  fpi_ssm_start (self->task_ssm, fpc_enroll_ssm_done);
}

static void
fpc_dev_template_list (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  CommandData cmd_data = {0};
  FPC_FID_DATA pquery_data = {0};
  gsize query_data_len = 0;
  guint32 wildcard_value = FPC_IDENTITY_WILDCARD;

  fp_dbg ("%s enter -->", G_STRFUNC);

  query_data_len = sizeof (FPC_FID_DATA);
  pquery_data.identity_type = FPC_IDENTITY_TYPE_WILDCARD;
  pquery_data.reserved = 16;
  pquery_data.identity_size = sizeof (wildcard_value);
  pquery_data.subfactor = (guint32) FPC_SUBTYPE_ANY;
  memcpy (&pquery_data.data[0],
          &wildcard_value, pquery_data.identity_size);

  cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE_EVTDATA;
  cmd_data.request = FPC_CMD_ENUM;
  cmd_data.value = 0x0;
  cmd_data.index = 0x0;
  cmd_data.data = (guint8 *) &pquery_data;
  cmd_data.data_len = query_data_len;
  cmd_data.callback = fpc_template_list_cb;

  fpc_sensor_cmd (self, FALSE, &cmd_data);
}

static void
fpc_dev_suspend (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  FpiDeviceAction action = fpi_device_get_current_action (device);

  fp_dbg ("%s enter -->", G_STRFUNC);

  if (action != FPI_DEVICE_ACTION_VERIFY && action != FPI_DEVICE_ACTION_IDENTIFY)
    {
      fpi_device_suspend_complete (device, fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
      return;
    }

  g_assert (self->cmd_ssm);
  g_assert (fpi_ssm_get_cur_state (self->cmd_ssm) == FPC_CMD_GET_DATA);
  self->cmd_suspended = TRUE;
  g_cancellable_cancel (self->interrupt_cancellable);
}

static void
fpc_dev_resume (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  FpiDeviceAction action = fpi_device_get_current_action (device);

  fp_dbg ("%s enter -->", G_STRFUNC);

  if (action != FPI_DEVICE_ACTION_VERIFY && action != FPI_DEVICE_ACTION_IDENTIFY)
    {
      g_assert_not_reached ();
      fpi_device_resume_complete (device, fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
      return;
    }

  g_assert (self->cmd_ssm);
  g_assert (self->cmd_suspended);
  g_assert (fpi_ssm_get_cur_state (self->cmd_ssm) == FPC_CMD_SUSPENDED);
  self->cmd_suspended = FALSE;

  g_clear_object (&self->interrupt_cancellable);
  self->interrupt_cancellable = g_cancellable_new ();
  fpi_ssm_jump_to_state (self->cmd_ssm, FPC_CMD_RESUME);
}

static void
fpc_dev_cancel (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);

  fp_dbg ("%s enter -->", G_STRFUNC);
  g_cancellable_cancel (self->interrupt_cancellable);
}

static void
fpc_dev_template_delete (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);
  CommandData cmd_data = {0};
  FpPrint *print = NULL;

  g_autoptr(GVariant) fpi_data = NULL;
  FPC_FID_DATA data = {0};
  gsize data_len = 0;
  guint8 finger = FPC_SUBTYPE_NOINFORMATION;
  const guint8 *user_id;
  gsize user_id_len = 0;

  fp_dbg ("%s enter -->", G_STRFUNC);

  fpi_device_get_delete_data (device, &print);

  if (fpc_is_9200 (device))
    {
      fp_info ("10a5:9200 delete: local RAW template only, skipping device storage delete");
      fpi_device_delete_complete (device, NULL);
      return;
    }

  g_object_get (print, "fpi-data", &fpi_data, NULL);

  if (!parse_print_data (fpi_data, &finger, &user_id, &user_id_len))
    {
      fpi_device_delete_complete (device,
                                  fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return;
    }

  data_len = sizeof (FPC_FID_DATA);
  data.identity_type = FPC_IDENTITY_TYPE_RESERVED;
  data.reserved = 16;
  data.identity_size = user_id_len;
  data.subfactor = (guint32) finger;
  memcpy (&data.data[0], user_id, user_id_len);
  cmd_data.cmdtype = FPC_CMDTYPE_TO_DEVICE;
  cmd_data.request = FPC_CMD_DELETE_TEMPLATE;
  cmd_data.value = 0x0;
  cmd_data.index = 0x0;
  cmd_data.data = (guint8 *) &data;
  cmd_data.data_len = data_len;
  cmd_data.callback = fpc_template_delete_cb;

  fpc_sensor_cmd (self, FALSE, &cmd_data);
  fp_dbg ("%s exit <--", G_STRFUNC);
}

static void
fpc_dev_clear_storage (FpDevice *device)
{
  FpiDeviceFpcMoc *self = FPI_DEVICE_FPCMOC (device);

  fp_dbg ("%s enter -->", G_STRFUNC);
  self->task_ssm = fpi_ssm_new_full (device, fpc_clear_sm_run_state,
                                     FPC_CLEAR_NUM_STATES,
                                     FPC_CLEAR_NUM_STATES,
                                     "Clear storage");

  fpi_ssm_start (self->task_ssm, fpc_clear_ssm_done);
}

static void
fpi_device_fpcmoc_init (FpiDeviceFpcMoc *self)
{
  fp_dbg ("%s enter -->", G_STRFUNC);
  self->ep_in = EP_IN_DEFAULT;
  G_DEBUG_HERE ();
}

static void
fpi_device_fpcmoc_class_init (FpiDeviceFpcMocClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id =               FP_COMPONENT;
  dev_class->full_name =        "FPC MOC Fingerprint Sensor";
  dev_class->type =             FP_DEVICE_TYPE_USB;
  dev_class->scan_type =        FP_SCAN_TYPE_PRESS;
  dev_class->id_table =         id_table;
  dev_class->nr_enroll_stages = MAX_ENROLL_SAMPLES;
  dev_class->temp_hot_seconds = -1;

  dev_class->open   =           fpc_dev_open;
  dev_class->close  =           fpc_dev_close;
  dev_class->probe  =           fpc_dev_probe;
  dev_class->enroll =           fpc_dev_enroll;
  dev_class->delete =           fpc_dev_template_delete;
  dev_class->list   =           fpc_dev_template_list;
  dev_class->verify   =         fpc_dev_verify_identify;
  dev_class->identify =         fpc_dev_verify_identify;
  dev_class->suspend =          fpc_dev_suspend;
  dev_class->resume =           fpc_dev_resume;
  dev_class->clear_storage =    fpc_dev_clear_storage;
  dev_class->cancel =           fpc_dev_cancel;

  fpi_device_class_auto_initialize_features (dev_class);
  dev_class->features |= FP_DEVICE_FEATURE_DUPLICATES_CHECK;
}
