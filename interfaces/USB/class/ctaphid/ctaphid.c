// SPDX-License-Identifier: Apache-2.0
#include <firmware-version.h>
#include <ctap.h>
#include <ctaphid.h>
#include <device-config.h>
#include <device.h>
#include <nfc.h>
#include <rand.h>
#include <usb_device.h>
#include <usbd_ctaphid.h>
#if ENABLE_IFACE_CCID
#include <ccid.h>
#endif

#define CTAPHID_RX_QUEUE_SIZE 8
#define CTAPHID_RX_QUEUE_HIGH_WATER 8
#define CTAP_CMD_MAKE_CREDENTIAL 0x01
#define CTAP2_ERR_KEEPALIVE_CANCEL 0x2d

#ifndef __DMB
#if defined(__arm__) || defined(__thumb__)
#define __DMB() __asm volatile("dmb 0xF" ::: "memory")
#else
#define __DMB() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#endif
#endif

typedef struct {
  CTAPHID_FRAME frame;
  uint32_t received_tick;
} CTAPHID_RxEntry;

_Static_assert(CTAPHID_RX_QUEUE_HIGH_WATER <= CTAPHID_RX_QUEUE_SIZE, "CTAPHID RX high-water exceeds queue size");

// Eight queued reports plus one main-loop work item absorb USB bursts without
// moving report storage onto the call stack.
#if defined(PLATFORM_NFC_EXCLUSIVE_USB) && ENABLE_NFC
// This product selects NFC or USB at boot and resets before changing modes.
// The USB RX queue is inaccessible while NFC owns the same storage.
static union {
  CTAPHID_RxEntry usb[CTAPHID_RX_QUEUE_SIZE];
  nfc_frame_storage_t nfc;
} rx_storage;
#define rx_queue rx_storage.usb
_Static_assert(sizeof(rx_storage.nfc) <= sizeof(rx_storage.usb), "NFC frames exceed the USB workspace");
nfc_frame_storage_t *nfc_frame_storage(void) { return &rx_storage.nfc; }
#else
static CTAPHID_RxEntry rx_queue[CTAPHID_RX_QUEUE_SIZE];
#endif
static CTAPHID_RxEntry rx_entry;
static CTAPHID_FRAME tx_frame;
static CTAPHID_Channel channel;
static uint8_t rx_session_owned;
static volatile uint8_t rx_head;
static volatile uint8_t rx_tail;
static CAPDU apdu_cmd;
static RAPDU apdu_resp;
static uint8_t (*callback_send_report)(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len);

typedef struct {
  uint8_t active;
  uint8_t finishing;
  uint8_t first;
  uint8_t seq;
  uint32_t cid;
  uint8_t cmd;
  size_t len;
  size_t offset;
  CTAPHID_TxSource source;
} CTAPHID_TxStream;

static CTAPHID_TxStream tx_stream;

typedef struct {
  const uint8_t *data;
  size_t offset;
} CTAPHID_MemSource;

static CTAPHID_MemSource tx_mem_source;
static size_t tx_pke_source_offset;

static const uint16_t ISIZE = sizeof(tx_frame.init.data);
static const uint16_t CSIZE = sizeof(tx_frame.cont.data);

static void CTAPHID_MarkCancelPending(uint32_t cid) {
  if (channel.executing && channel.cid == cid) {
    channel.cancel_pending = 1;
  }
}

static int CTAPHID_PKESourceRead(void *ctx, uint8_t *out, size_t max_len, size_t *written);
static int CTAPHID_APDUResponseRead(void *ctx, uint8_t *out, size_t max_len, size_t *written);
static void CTAPHID_SendErrorResponse(uint32_t cid, uint8_t code);
static uint8_t CTAPHID_SendCancelResponseIfNeeded(void);
static void CTAPHID_Execute_Init(void);
static void CTAPHID_Execute_Msg(void);
static void CTAPHID_Execute_Cbor(void);

static void CTAPHID_ReleasePKERequestStorage(void *ctx) {
  UNUSED(ctx);
  if (!channel.use_pke_buffer) return;
  pke_buffer_clear();
  pke_buffer_release(PKE_BUFFER_OWNER_CTAP);
  channel.use_pke_buffer = 0;
}

static void CTAPHID_ResetRxStorage(void) {
  CTAPHID_ReleasePKERequestStorage(NULL);
  if (rx_session_owned) {
    rx_session_owned = 0;
    device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  }
  channel.ready = 0;
  channel.cancel_pending = 0;
  channel.cancel_response_sent = 0;
}

static void CTAPHID_PKERequestSourceClose(void *ctx) {
  (void)ctx;
  CTAPHID_ResetRxStorage();
}

static uint8_t CTAPHID_RxCount(void) {
  const uint8_t head = rx_head;
  __DMB();
  return (uint8_t)(head - rx_tail);
}

uint8_t CTAPHID_RxCanAccept(void) { return CTAPHID_RxCount() < CTAPHID_RX_QUEUE_HIGH_WATER; }

static uint8_t CTAPHID_QueueRxFrame(const CTAPHID_FRAME *frame, uint32_t received_tick) {
  const uint8_t head = rx_head;
  if ((uint8_t)(head - rx_tail) >= CTAPHID_RX_QUEUE_SIZE) {
    ERR_MSG("overrun\n");
    return 0;
  }
  CTAPHID_RxEntry *entry = &rx_queue[head % CTAPHID_RX_QUEUE_SIZE];
  memcpy(&entry->frame, frame, sizeof(entry->frame));
  entry->received_tick = received_tick;
  __DMB();
  rx_head = (uint8_t)(head + 1);
  return 1;
}

static uint8_t CTAPHID_PeekRxEntry(CTAPHID_RxEntry *entry) {
  const uint8_t tail = rx_tail;
  if (tail == rx_head) return 0;
  __DMB();
  memcpy(entry, &rx_queue[tail % CTAPHID_RX_QUEUE_SIZE], sizeof(*entry));
  return 1;
}

static void CTAPHID_PopRxEntry(void) {
  const uint8_t tail = rx_tail;
  __DMB();
  rx_tail = (uint8_t)(tail + 1);
}

static uint8_t CTAPHID_TickAfter(uint32_t tick, uint32_t deadline) {
  return (int32_t)(tick - deadline) > 0;
}

static void CTAPHID_TimeoutCurrentTransaction(void) {
  const uint32_t cid = channel.cid;
  DBG_MSG("CTAP Timeout\n");
  CTAPHID_ResetRxStorage();
  channel.state = CTAPHID_IDLE;
  CTAPHID_SendErrorResponse(cid, ERR_MSG_TIMEOUT);
}

static uint8_t CTAPHID_DispatchComplete(uint8_t wait_for_user) {
  if (wait_for_user && channel.cancel_pending) {
    return LOOP_CANCEL;
  }
  if (channel.executing) return LOOP_SUCCESS;
  if (!channel.ready || channel.state != CTAPHID_BUSY) return LOOP_SUCCESS;

  uint8_t ret = LOOP_SUCCESS;
  channel.executing = 1;
  channel.expire = UINT32_MAX;
  const uint8_t cmd = channel.cmd;
  if ((cmd == CTAPHID_MSG || cmd == CTAPHID_CBOR) && !device_config_is_webauthn_enabled()) {
    CTAPHID_SendErrorResponse(channel.cid, ERR_INVALID_CMD);
    goto dispatch_done;
  }
  if (wait_for_user && (cmd == CTAPHID_MSG || cmd == CTAPHID_CBOR || cmd == CTAPHID_INIT || cmd == CTAPHID_PING)) {
    CTAPHID_SendErrorResponse(channel.cid, ERR_CHANNEL_BUSY);
    goto dispatch_done;
  }

  switch (cmd) {
  case CTAPHID_MSG:
    if (channel.bcnt_total < 4)
      CTAPHID_SendErrorResponse(channel.cid, ERR_INVALID_LEN);
    else
      CTAPHID_Execute_Msg();
    break;
  case CTAPHID_CBOR:
    if (channel.bcnt_total == 0)
      CTAPHID_SendErrorResponse(channel.cid, ERR_INVALID_LEN);
    else
      CTAPHID_Execute_Cbor();
    break;
  case CTAPHID_INIT:
    CTAPHID_Execute_Init();
    break;
  case CTAPHID_PING:
    if (channel.use_pke_buffer) {
      tx_pke_source_offset = 0;
      CTAPHID_TxSource source = {
          .total_len = channel.bcnt_total,
          .read = CTAPHID_PKESourceRead,
          .close = CTAPHID_PKERequestSourceClose,
          .ctx = &tx_pke_source_offset,
      };
      if (CTAPHID_SendStreamSource(channel.cid, channel.cmd, &source) != 0)
        CTAPHID_SendErrorResponse(channel.cid, ERR_OTHER);
    } else {
      CTAPHID_SendResponseAuto(channel.cid, channel.cmd, channel.data, channel.bcnt_total);
    }
    break;
  case CTAPHID_WINK:
    if (!wait_for_user) ctap_wink();
    CTAPHID_SendResponseAuto(channel.cid, channel.cmd, channel.data, 0);
    break;
  case CTAPHID_CANCEL:
    // A matching CANCEL during execution is consumed before dispatch. Ignore
    // idle/late duplicates instead of cancelling an unrelated subsequent call.
    break;
  default:
    DBG_MSG("Invalid CMD 0x%x\n", (int)channel.cmd);
    CTAPHID_SendErrorResponse(channel.cid, ERR_INVALID_CMD);
    break;
  }

dispatch_done:
  channel.executing = 0;
  if (!(cmd == CTAPHID_PING && CTAPHID_TxBusy())) CTAPHID_ResetRxStorage();
  channel.state = CTAPHID_IDLE;
  return ret;
}

uint8_t CTAPHID_Init(uint8_t (*send_report)(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len)) {
  CTAPHID_ResetRxStorage();
  callback_send_report = send_report;
  channel.state = CTAPHID_IDLE;
  channel.executing = 0;
  rx_head = 0;
  rx_tail = 0;
  CTAPHID_TxReset();
  return 0;
}

uint8_t CTAPHID_OutEvent(uint8_t *data) {
  CTAPHID_FRAME frame;
  memcpy(&frame, data, sizeof(frame));
  return CTAPHID_QueueRxFrame(&frame, device_get_tick());
}

static uint8_t CTAPHID_SendFrame(void) {
  if (!callback_send_report) return 1;
  return callback_send_report(&usb_device, (uint8_t *)&tx_frame, sizeof(CTAPHID_FRAME));
}

static __attribute__((noinline)) void CTAPHID_InitFrame(uint32_t cid, uint8_t cmd, uint16_t len) {
  memset(&tx_frame, 0, sizeof(tx_frame));
  tx_frame.cid = cid;
  tx_frame.type = TYPE_INIT;
  tx_frame.init.cmd = cmd;
  tx_frame.init.bcnth = (uint8_t)(len >> 8);
  tx_frame.init.bcntl = (uint8_t)len;
}

static uint8_t CTAPHID_SendByteFrame(uint32_t cid, uint8_t cmd, uint8_t value) {
  CTAPHID_InitFrame(cid, cmd, 1);
  tx_frame.init.data[0] = value;
  return CTAPHID_SendFrame();
}

static int CTAPHID_SendResponse(uint32_t cid, uint8_t cmd, const uint8_t *data, uint16_t len) {
  uint16_t off = 0;
  size_t copied;
  uint8_t seq = 0;

  if (len != 0 && !data) return -1;
  if (USBD_CTAPHID_WaitIdle() != USBD_OK) return -1;

  CTAPHID_InitFrame(cid, cmd, len);

  copied = MIN(len, ISIZE);
  if (copied != 0) memcpy(tx_frame.init.data, data, copied);
  if (CTAPHID_SendFrame() != 0) return -1;
  off += copied;

  while (len > off) {
    memset(&tx_frame.cont, 0, sizeof(tx_frame.cont));
    tx_frame.cont.seq = (uint8_t)seq++;
    copied = MIN(len - off, CSIZE);
    memcpy(tx_frame.cont.data, data + off, copied);
    if (CTAPHID_SendFrame() != 0) return -1;
    off += copied;
  }
  return 0;
}

uint8_t CTAPHID_TxBusy(void) { return tx_stream.active; }

// Ownership boundary: while a TX stream is active the applet session belongs
// to the stream and is released here when the stream is torn down. Inline
// (non-streaming) responses never set tx_stream.active and must release the
// session at their own call site.
void CTAPHID_TxReset(void) {
  const uint8_t had_stream = tx_stream.active;
  if (tx_stream.active && tx_stream.source.close) tx_stream.source.close(tx_stream.source.ctx);
  memset(&tx_stream, 0, sizeof(tx_stream));
  memset(&tx_mem_source, 0, sizeof(tx_mem_source));
  tx_pke_source_offset = 0;
  if (had_stream) device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
}

static int CTAPHID_CloseRejectedSource(const CTAPHID_TxSource *source) {
  if (source && source->close) source->close(source->ctx);
  return -1;
}

static int CTAPHID_APDUResponseRead(void *ctx, uint8_t *out, size_t max_len, size_t *written) {
  const APDU_RESPONSE_SOURCE_VIEW *source = (const APDU_RESPONSE_SOURCE_VIEW *)ctx;
  const size_t stream_offset = tx_stream.offset;
  const size_t remaining = source->total_len - source->offset;
  size_t copied = stream_offset < remaining ? MIN(remaining - stream_offset, max_len) : 0;
  if (copied != 0) {
    const int ret = source->read(source->ctx, source->offset + (uint32_t)stream_offset, out, (uint16_t)copied);
    if (ret < 0 || (size_t)ret != copied) return -1;
  }
  if (stream_offset + copied == remaining && copied < max_len) out[copied++] = HI(source->sw);
  if (copied < max_len) out[copied++] = LO(source->sw);
  *written = copied;
  return copied == max_len ? 0 : -1;
}

static int CTAPHID_MemSourceRead(void *ctx, uint8_t *out, size_t max_len, size_t *written) {
  CTAPHID_MemSource *source = (CTAPHID_MemSource *)ctx;
  size_t copied = MIN(tx_stream.len - tx_stream.offset, max_len);
  if (copied != 0) memcpy(out, source->data + source->offset, copied);
  source->offset += copied;
  *written = copied;
  return 0;
}

int CTAPHID_AcquireSharedBuffer(uint8_t **buf, size_t *len) {
  if (acquire_apdu_buffer(BUFFER_OWNER_CTAPHID) != 0) return -1;
  if (buf) *buf = shared_io_buffer;
  if (len) *len = APDU_BUFFER_SIZE;
  return 0;
}

void CTAPHID_ReleaseSharedBuffer(void) { release_apdu_buffer(BUFFER_OWNER_CTAPHID); }

void CTAPHID_CloseSharedBufferSource(void *ctx) {
  (void)ctx;
  CTAPHID_ReleaseSharedBuffer();
}

static void CTAPHID_CloseAPDUResponse(void *ctx) {
  apdu_response_source_clear();
  CTAPHID_CloseSharedBufferSource(ctx);
}

static int CTAPHID_TxFillFrame(void) {
  size_t remaining = tx_stream.len - tx_stream.offset;
  size_t copied;
  uint8_t *payload;
  size_t payload_size;

  if (tx_stream.first) {
    CTAPHID_InitFrame(tx_stream.cid, tx_stream.cmd, (uint16_t)tx_stream.len);
    payload = tx_frame.init.data;
    payload_size = ISIZE;
    tx_stream.first = 0;
  } else {
    memset(&tx_frame, 0, sizeof(tx_frame));
    tx_frame.cid = tx_stream.cid;
    tx_frame.cont.seq = tx_stream.seq++;
    payload = tx_frame.cont.data;
    payload_size = CSIZE;
  }

  copied = 0;
  if (remaining != 0) {
    const size_t want = MIN(remaining, payload_size);
    if (!tx_stream.source.read) return -1;
    if (tx_stream.source.read(tx_stream.source.ctx, payload, want, &copied) != 0) return -1;
    if (copied != want) return -1;
  }

  tx_stream.offset += copied;
  if (tx_stream.offset == tx_stream.len) tx_stream.finishing = 1;
  return 0;
}

static int CTAPHID_TxPump(void) {
  if (!tx_stream.active || tx_stream.finishing) return 0;
  if (CTAPHID_TxFillFrame() != 0) {
    CTAPHID_TxReset();
    return -1;
  }
  uint8_t sent_final_frame = tx_stream.finishing;
  if (CTAPHID_SendFrame() != 0) {
    CTAPHID_TxReset();
    return -1;
  }
  if (sent_final_frame && tx_stream.active) CTAPHID_TxReset();
  return 0;
}

int CTAPHID_SendStreamSource(uint32_t cid, uint8_t cmd, const CTAPHID_TxSource *source) {
  if (!source) {
    DBG_MSG("CTAPHID source stream missing source\n");
    return -1;
  }
  if (tx_stream.active) {
    DBG_MSG("CTAPHID source stream busy active=%u finishing=%u offset=%zu len=%zu\n", tx_stream.active,
            tx_stream.finishing, tx_stream.offset, tx_stream.len);
    if (!tx_stream.finishing) return CTAPHID_CloseRejectedSource(source);
    CTAPHID_TxReset();
  }
  if (source->total_len > UINT16_MAX) {
    DBG_MSG("CTAPHID source stream len exceeds u16: %zu\n", source->total_len);
    return CTAPHID_CloseRejectedSource(source);
  }
  if (source->total_len > (size_t)ISIZE + 128u * (size_t)CSIZE) {
    DBG_MSG("CTAPHID source stream len exceeds HID seq window: %zu\n", source->total_len);
    return CTAPHID_CloseRejectedSource(source);
  }
  if (source->total_len != 0 && source->read == NULL) {
    DBG_MSG("CTAPHID source stream missing reader len=%zu\n", source->total_len);
    return CTAPHID_CloseRejectedSource(source);
  }
  if (USBD_CTAPHID_WaitIdle() != USBD_OK) {
    DBG_MSG("CTAPHID source stream wait idle timeout len=%zu\n", source->total_len);
    return CTAPHID_CloseRejectedSource(source);
  }

  tx_stream.active = 1;
  tx_stream.finishing = 0;
  tx_stream.first = 1;
  tx_stream.seq = 0;
  tx_stream.cid = cid;
  tx_stream.cmd = cmd;
  tx_stream.len = source->total_len;
  tx_stream.offset = 0;
  tx_stream.source = *source;

  while (tx_stream.active) {
    device_applet_session_touch(DEVICE_APPLET_SESSION_CTAPHID);
    if (CTAPHID_TxPump() != 0) return -1;
  }
  return 0;
}

int CTAPHID_SendStreamResponse(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len) {
  if (len != 0 && data == NULL) return -1;
  tx_mem_source.data = data;
  tx_mem_source.offset = 0;
  CTAPHID_TxSource source = {
      .total_len = len,
      .read = CTAPHID_MemSourceRead,
      .close = NULL,
      .ctx = &tx_mem_source,
  };
  return CTAPHID_SendStreamSource(cid, cmd, &source);
}

int CTAPHID_SendResponseAuto(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len) {
  if (len > UINT16_MAX) return -1;
  if (len <= CTAPHID_STREAM_THRESHOLD) {
    return CTAPHID_SendResponse(cid, cmd, data, (uint16_t)len);
  }
  return CTAPHID_SendStreamResponse(cid, cmd, data, len);
}

static int CTAPHID_SendSourceResponseAuto(uint32_t cid, uint8_t cmd, CTAPHID_TxSource *source) {
  if (!source) return -1;
  if (source->total_len <= CTAPHID_STREAM_THRESHOLD) {
    uint8_t *resp_buf = channel.data;
    size_t copied = 0;
    if (source->total_len != 0 &&
        (!source->read || source->read(source->ctx, resp_buf, source->total_len, &copied) != 0 ||
         copied != source->total_len)) {
      if (source->close) source->close(source->ctx);
      return -1;
    }
    int ret = CTAPHID_SendResponse(cid, cmd, resp_buf, (uint16_t)source->total_len);
    if (source->close) source->close(source->ctx);
    return ret;
  }
  if (CTAPHID_SendStreamSource(cid, cmd, source) != 0) return -1;
  return 0;
}

static int CTAPHID_PKESourceRead(void *ctx, uint8_t *out, size_t max_len, size_t *written) {
  size_t *offset = (size_t *)ctx;
  size_t copied = MIN(tx_stream.len - tx_stream.offset, max_len);
  if (copied != 0 && pke_buffer_read(*offset, out, copied) < 0) return -1;
  *offset += copied;
  *written = copied;
  return 0;
}

static uint8_t CTAPHID_SendCancelResponseIfNeeded(void) {
  if (!channel.cancel_pending) return 0;
  if (channel.cancel_response_sent) return 1;
  if (USBD_CTAPHID_WaitIdle() != USBD_OK) return 0;

  if (CTAPHID_SendByteFrame(channel.cid, CTAPHID_CBOR, CTAP2_ERR_KEEPALIVE_CANCEL) == 0) {
    channel.cancel_response_sent = 1;
    return 1;
  }
  return 0;
}

static uint8_t CTAPHID_SendCancelResponseWithRetries(void) {
  uint32_t start = device_get_tick();
  do {
    if (CTAPHID_SendCancelResponseIfNeeded()) return 1;
    device_delay(1);
  } while ((uint32_t)(device_get_tick() - start) < 500);
  return CTAPHID_SendCancelResponseIfNeeded();
}

static int CTAPHID_RequestRead(void *ctx, size_t offset, uint8_t *buf, size_t len) {
  UNUSED(ctx);
  if (channel.cancel_pending) CTAPHID_SendCancelResponseIfNeeded();
  if (offset > channel.bcnt_total || len > channel.bcnt_total - offset) return -1;
  // Large HID requests remain in PKE only long enough for CTAP parsing. The
  // CTAP handler must materialize any raw bytes it needs before this source is
  // closed and PKE can be reused by crypto.
  if (channel.use_pke_buffer) return pke_buffer_read(offset, buf, len);
  memcpy(buf, channel.data + offset, len);
  return 0;
}

static int CTAPHID_RequestCancelled(void *ctx) {
  UNUSED(ctx);
  if (channel.cancel_pending) CTAPHID_SendCancelResponseIfNeeded();
  return channel.cancel_pending != 0;
}

static uint8_t *CTAPHID_GetRequestBuffer(ctap_req_src_t *req_src) {
  if (!channel.use_pke_buffer) return channel.data;

  *req_src = (ctap_req_src_t){
      .read = CTAPHID_RequestRead,
      .cancelled = CTAPHID_RequestCancelled,
      .close = CTAPHID_ReleasePKERequestStorage,
      .ctx = NULL,
      .base_offset = 0,
      .len = channel.bcnt_total,
  };
  return NULL;
}

static int CTAPHID_ReadPreparedRequest(const uint8_t *req, const ctap_req_src_t *req_src, size_t offset, uint8_t *buf,
                                       size_t len) {
  if (req) {
    memcpy(buf, req + offset, len);
    return 0;
  }
  return req_src->read(req_src->ctx, req_src->base_offset + offset, buf, len);
}

static void CTAPHID_ClosePreparedRequest(void) {
  // Source-backed requests own HID RX PKE staging; inline channel.data requests
  // are released by the normal RX reset path after command execution.
  if (channel.use_pke_buffer) CTAPHID_ReleasePKERequestStorage(NULL);
}

static void CTAPHID_PayloadSource(const ctap_req_src_t *req_src, size_t offset, size_t len,
                                  ctap_req_src_t *payload_src) {
  // CTAPHID MSG wraps an APDU header around CTAP payload bytes. Keep the source
  // window scoped to LC so APDU handlers cannot read the stack header copy.
  *payload_src = *req_src;
  payload_src->base_offset += offset;
  payload_src->len = len;
}

void CTAPHID_TxContinue(void) {
  if (!tx_stream.active) return;
  device_applet_session_touch(DEVICE_APPLET_SESSION_CTAPHID);
  if (tx_stream.finishing) {
    CTAPHID_TxReset();
    return;
  }
  CTAPHID_TxPump();
}

static void CTAPHID_SendErrorResponse(uint32_t cid, uint8_t code) {
  DBG_MSG("error code 0x%x\n", (int)code);
  CTAPHID_SendByteFrame(cid, CTAPHID_ERROR, code);
}

static void CTAPHID_Execute_Init(void) {
  if (device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID && apdu_response_source_active()) {
    apdu_response_source_clear();
    device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  }
  CTAPHID_INIT_RESP *resp = (CTAPHID_INIT_RESP *)channel.data;
  uint32_t resp_cid;
  if (channel.cid == CID_BROADCAST)
    random_buffer((uint8_t *)&resp_cid, 4);
  else
    resp_cid = channel.cid;
  resp->cid = resp_cid;
  resp->versionInterface = CTAPHID_IF_VERSION; // Interface version
  resp->versionMajor = CANOKEY_CTAPHID_DEVICE_VERSION_0;                      // Major version number
  resp->versionMinor = CANOKEY_CTAPHID_DEVICE_VERSION_1;                      // Minor version number
  resp->versionBuild = CANOKEY_CTAPHID_DEVICE_VERSION_2;                      // Build version number
  resp->capFlags = CAPABILITY_CBOR;            // Capabilities flags
  CTAPHID_SendResponseAuto(channel.cid, channel.cmd, (uint8_t *)resp, sizeof(CTAPHID_INIT_RESP));
}

static void CTAPHID_Execute_Msg(void) {
  if (channel.bcnt_total < 7) {
    CTAPHID_SendErrorResponse(channel.cid, ERR_INVALID_LEN);
    return;
  }

  if (acquire_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID) != 0) {
    CTAPHID_SendErrorResponse(channel.cid, ERR_CHANNEL_BUSY);
    return;
  }
  rx_session_owned = 0; // The command now owns the session through response completion.
  ctap_req_src_t req_src;
  uint8_t *req = CTAPHID_GetRequestBuffer(&req_src);
  uint8_t error_code = ERR_OTHER;
  CAPDU *capdu = &apdu_cmd;
  RAPDU *rapdu = &apdu_resp;
  uint8_t req_head[7];
  if (CTAPHID_ReadPreparedRequest(req, &req_src, 0, req_head, sizeof(req_head)) < 0) {
    goto request_error;
  }
  CLA = req_head[0];
  INS = req_head[1];
  P1 = req_head[2];
  P2 = req_head[3];
  LC = ((uint16_t)req_head[5] << 8) | req_head[6];
  if (LC > channel.bcnt_total - 7) {
    error_code = ERR_INVALID_LEN;
    goto request_error;
  }
  const size_t le_len = channel.bcnt_total - 7 - LC;
  if (le_len == 2) {
    uint8_t le[2];
    if (CTAPHID_ReadPreparedRequest(req, &req_src, 7 + LC, le, sizeof(le)) < 0) {
      goto request_error;
    }
    LE = ((uint16_t)le[0] << 8) | le[1];
    if (LE == 0) LE = 0x10000;
  } else if (le_len == 0) {
    LE = 0x10000;
  } else {
    error_code = ERR_INVALID_LEN;
    goto request_error;
  }
  capdu->extended = 1;
  DATA = req ? req + 7 : req_head;
  RDATA = shared_io_buffer;
  if (req) {
    ctap_process_apdu_with_src(capdu, rapdu, CTAP_SRC_HID);
  } else {
    ctap_req_src_t payload_src;
    CTAPHID_PayloadSource(&req_src, 7, LC, &payload_src);
    ctap_process_apdu_source_with_src(capdu, &payload_src, rapdu, CTAP_SRC_HID);
  }
  CTAPHID_ClosePreparedRequest();
  const APDU_RESPONSE_SOURCE_VIEW *apdu_source = apdu_response_source_view();
  if (apdu_source && apdu_source->total_len - apdu_source->offset <= capdu->le) {
    CTAPHID_TxSource source = {
        .total_len = apdu_source->total_len - apdu_source->offset + 2,
        .read = CTAPHID_APDUResponseRead,
        .close = CTAPHID_CloseAPDUResponse,
        .ctx = (void *)apdu_source,
    };
    const int send_ret = CTAPHID_SendStreamSource(channel.cid, channel.cmd, &source);
    if (send_ret != 0) {
      device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
      CTAPHID_SendErrorResponse(channel.cid, ERR_OTHER);
      return;
    }
    return;
  }
  if (apdu_source && apdu_response_source_output(rapdu, capdu->le) != 0) {
    release_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID);
    CTAPHID_SendErrorResponse(channel.cid, ERR_OTHER);
    return;
  }
  const uint8_t response_pending = apdu_response_source_active();
  shared_io_buffer[LL] = HI(SW);
  shared_io_buffer[LL + 1] = LO(SW);
  const int send_ret = CTAPHID_SendResponse(channel.cid, channel.cmd, shared_io_buffer, LL + 2);
  CTAPHID_ReleaseSharedBuffer();
  if (send_ret != 0) {
    device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
    CTAPHID_SendErrorResponse(channel.cid, ERR_OTHER);
    return;
  }
  if (!response_pending) device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  return;

request_error:
  CTAPHID_ClosePreparedRequest();
  release_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID);
  CTAPHID_SendErrorResponse(channel.cid, error_code);
}

static void CTAPHID_Execute_Cbor(void) {
  if (apdu_response_source_active() || device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID) != 0) {
    CTAPHID_SendErrorResponse(channel.cid, ERR_CHANNEL_BUSY);
    return;
  }
  rx_session_owned = 0; // The command now owns the session through response completion.
  ctap_req_src_t req_src;
  uint8_t *req = CTAPHID_GetRequestBuffer(&req_src);
  uint8_t ctap_cmd = 0;
  if (CTAPHID_ReadPreparedRequest(req, &req_src, 0, &ctap_cmd, sizeof(ctap_cmd)) == 0 &&
      ctap_cmd == CTAP_CMD_MAKE_CREDENTIAL) {
    CTAPHID_SendKeepAlive(KEEPALIVE_STATUS_PROCESSING);
  }
  CTAPHID_TxSource source;
  int stream_ret;
  if (req) {
    stream_ret = ctap_process_cbor_stream_with_src(req, channel.bcnt_total, channel.data, sizeof(channel.data), &source,
                                                   CTAP_SRC_HID);
  } else {
    stream_ret =
        ctap_process_cbor_stream_source_with_src(&req_src, channel.data, sizeof(channel.data), &source, CTAP_SRC_HID);
  }
  CTAPHID_ClosePreparedRequest();
  if (channel.cancel_pending || channel.cancel_response_sent) {
    if (stream_ret > 0 && source.close) source.close(source.ctx);
    if (channel.cancel_response_sent || CTAPHID_SendCancelResponseWithRetries()) channel.cancel_pending = 0;
    if (!CTAPHID_TxBusy()) device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
    return;
  }
  // ctap_process_cbor_stream_(source_)with_src returns 1 on success or -1 on
  // failure; there is no zero return path.
  if (stream_ret > 0) {
    if (CTAPHID_SendSourceResponseAuto(channel.cid, CTAPHID_CBOR, &source) != 0) {
      device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
      CTAPHID_SendErrorResponse(channel.cid, ERR_OTHER);
      return;
    }
    if (!CTAPHID_TxBusy()) device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
    return;
  }
  device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  CTAPHID_SendErrorResponse(channel.cid, ERR_OTHER);
}

uint8_t CTAPHID_Loop(uint8_t wait_for_user) {
  uint8_t ret = LOOP_SUCCESS;
  uint8_t busy_budget = CTAPHID_RX_QUEUE_SIZE;
#if ENABLE_IFACE_CCID
  if (wait_for_user) CCID_ServicePresencePoll();
#endif
  USBD_CTAPHID_ServiceReceive();

  ret = CTAPHID_DispatchComplete(wait_for_user);
  if (ret != LOOP_SUCCESS) return ret;

  while (CTAPHID_PeekRxEntry(&rx_entry)) {
    CTAPHID_FRAME *rx_frame = &rx_entry.frame;
    // INIT/CANCEL command bytes include TYPE_INIT, so continuations cannot match.
    const uint8_t control_cmd = channel.executing && rx_frame->cid == channel.cid ? rx_frame->init.cmd : 0;
    const uint8_t is_cancel = control_cmd == CTAPHID_CANCEL && MSG_LEN(*rx_frame) == 0;

    // Refuse competitors without dispatching them or changing channel state.
    // Leaving them queued blocks CANCEL, and a full queue also NAKs later
    // cancellation packets. Bound this work so a flood cannot starve the applet.
    if (channel.executing && !is_cancel) {
      // Same-channel INIT resynchronizes the transaction. Leave its nonce in
      // the queue until the handler unwinds; never dispatch over live scratch.
      if (control_cmd == CTAPHID_INIT && MSG_LEN(*rx_frame) == 8) {
        channel.cancel_pending = 1;
        return wait_for_user ? LOOP_CANCEL : LOOP_SUCCESS;
      }
      if (busy_budget-- == 0) break;
      CTAPHID_PopRxEntry();
      // Continuations have no independent reply. If the host has stopped IN
      // reads, discard the refusal rather than overwrite active TX backing or
      // prevent cancellation. Normal contenders receive CHANNEL_BUSY.
      if (FRAME_TYPE(*rx_frame) == TYPE_INIT && !CTAPHID_TxBusy() && USBD_CTAPHID_IsIdle() == USBD_OK)
        CTAPHID_SendErrorResponse(rx_frame->cid, ERR_CHANNEL_BUSY);
      goto consume_frame;
    }
    if (!is_cancel && (CTAPHID_TxBusy() || channel.ready)) break;

    if (!channel.executing && channel.state == CTAPHID_BUSY &&
        CTAPHID_TickAfter(rx_entry.received_tick, channel.expire)) {
      CTAPHID_TimeoutCurrentTransaction();
    }
    CTAPHID_PopRxEntry();

    if (is_cancel) {
      CTAPHID_MarkCancelPending(rx_frame->cid);
      ret = CTAPHID_DispatchComplete(wait_for_user);
      goto consume_frame;
    }

    if (rx_frame->cid == 0 || (rx_frame->cid == CID_BROADCAST && rx_frame->init.cmd != CTAPHID_INIT)) {
      CTAPHID_SendErrorResponse(rx_frame->cid, ERR_INVALID_CID);
      goto consume_frame;
    }
    if (channel.state == CTAPHID_BUSY && rx_frame->cid != channel.cid) {
      CTAPHID_SendErrorResponse(rx_frame->cid, ERR_CHANNEL_BUSY);
      goto consume_frame;
    }

    channel.cid = rx_frame->cid;

    if (FRAME_TYPE(*rx_frame) == TYPE_INIT) {
      // The same CANCEL check at the top of this loop already handles a
      // matching cid; if it fell through, the cid-mismatch + state==BUSY
      // path above already produced ERR_CHANNEL_BUSY and consumed the frame.
      // DBG_MSG("CTAP init frame, cmd=0x%x\n", (int)frame.init.cmd);
      if (!wait_for_user && channel.state == CTAPHID_BUSY && rx_frame->init.cmd != CTAPHID_INIT) { // self abort is ok
        DBG_MSG("wait_for_user=%d, cmd=0x%x\n", (int)wait_for_user, (int)rx_frame->init.cmd);
        goto sequence_error;
      }
      channel.bcnt_total = (uint16_t)MSG_LEN(*rx_frame);
      if (channel.bcnt_total > MAX_CTAP_BUFSIZE) {
        DBG_MSG("bcnt_total=%hu exceeds MAX_CTAP_BUFSIZE\n", channel.bcnt_total);
        CTAPHID_SendErrorResponse(rx_frame->cid, ERR_INVALID_LEN);
        goto consume_frame;
      }
      CTAPHID_ResetRxStorage();
      channel.bcnt_current = 0;
      if (channel.bcnt_total > sizeof(channel.data)) {
        // Cross-transport cleanup clears PKE. Finish it before staging any
        // request bytes, and retain the session throughout fragmented RX.
        if (apdu_response_source_active() || device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID) != 0) {
          CTAPHID_SendErrorResponse(rx_frame->cid, ERR_CHANNEL_BUSY);
          goto consume_frame;
        }
        rx_session_owned = 1;
        if (pke_buffer_acquire(PKE_BUFFER_OWNER_CTAP) < 0) {
          CTAPHID_ResetRxStorage();
          CTAPHID_SendErrorResponse(rx_frame->cid, ERR_CHANNEL_BUSY);
          goto consume_frame;
        }
        channel.use_pke_buffer = 1;
      }
      channel.state = CTAPHID_BUSY;
      channel.cmd = rx_frame->init.cmd;
      channel.seq = 0;
    } else {
      // DBG_MSG("CTAP cont frame, state=%d cmd=0x%x seq=%d\n", (int)channel.state, (int)channel.cmd,
      // (int)FRAME_SEQ(frame));
      if (channel.state == CTAPHID_IDLE) goto consume_frame; // ignore spurious continuation packet
      if (FRAME_SEQ(*rx_frame) != channel.seq++) {
        DBG_MSG("seq=%d\n", (int)FRAME_SEQ(*rx_frame));
        goto sequence_error;
      }
    }
    const uint8_t initial = FRAME_TYPE(*rx_frame) == TYPE_INIT;
    const uint8_t *data = initial ? rx_frame->init.data : rx_frame->cont.data;
    const uint16_t copied = MIN(channel.bcnt_total - channel.bcnt_current, initial ? ISIZE : CSIZE);
    if (channel.use_pke_buffer) {
      device_applet_session_touch(DEVICE_APPLET_SESSION_CTAPHID);
      // All bytes are written before dispatch; aborted staging is cleared.
      if (pke_buffer_write(channel.bcnt_current, data, copied) < 0) goto storage_error;
    } else {
      memcpy(channel.data + channel.bcnt_current, data, copied);
    }
    channel.bcnt_current += copied;
    channel.expire = rx_entry.received_tick + CTAPHID_TRANS_TIMEOUT;
    channel.ready = (channel.bcnt_current == channel.bcnt_total);
    ret = CTAPHID_DispatchComplete(wait_for_user);
    goto consume_frame;

  sequence_error:
    CTAPHID_ResetRxStorage();
    channel.state = CTAPHID_IDLE;
    CTAPHID_SendErrorResponse(channel.cid, ERR_INVALID_SEQ);
    goto consume_frame;
  storage_error:
    CTAPHID_ResetRxStorage();
    channel.state = CTAPHID_IDLE;
    CTAPHID_SendErrorResponse(rx_frame->cid, ERR_OTHER);
  consume_frame:
    USBD_CTAPHID_ServiceReceive();
    if (ret != LOOP_SUCCESS) break;
  }
  if (ret == LOOP_SUCCESS && !channel.executing && channel.state == CTAPHID_BUSY &&
      CTAPHID_TickAfter(device_get_tick(), channel.expire)) {
    const uint8_t has_on_time_continuation =
        CTAPHID_PeekRxEntry(&rx_entry) && FRAME_TYPE(rx_entry.frame) == TYPE_CONT &&
        rx_entry.frame.cid == channel.cid && !CTAPHID_TickAfter(rx_entry.received_tick, channel.expire);
    if (!has_on_time_continuation) CTAPHID_TimeoutCurrentTransaction();
  }
  return ret;
}

void CTAPHID_SendKeepAlive(uint8_t status) {
  if (CTAPHID_TxBusy()) return;
  if (USBD_CTAPHID_IsIdle() != USBD_OK) return;
  CTAPHID_SendByteFrame(channel.cid, CTAPHID_KEEPALIVE, status);
}
