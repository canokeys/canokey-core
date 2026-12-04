// SPDX-License-Identifier: Apache-2.0
#include <admin.h>
#include <apdu.h>
#include <applets.h>
#include <common.h>
#include <ctap.h>
#include <device-config.h>
#include <device.h>
#include <pke.h>
#if ENABLE_APPLET_NDEF
#include <ndef.h>
#endif
#include <oath.h>
#include <openpgp.h>
#include <piv.h>
#include <stdbool.h>
#if ENABLE_IFACE_KBDHID
#include <kbdhid.h>
#endif

enum APPLET {
  APPLET_NULL,
  APPLET_PIV,
  APPLET_FIDO,
  APPLET_OATH,
  APPLET_ADMIN,
  APPLET_OPENPGP,
#if ENABLE_APPLET_NDEF
  APPLET_NDEF,
#endif
  APPLET_ENUM_END,
} current_applet;

static const uint8_t PIV_AID[] = {0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00};
#define PIV_AID_RIGHT_TRUNCATED_SIZE 9
#define PIV_AID_COMPAT_RID_SIZE 5
static const uint8_t OATH_AID[] = {0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01};
static const uint8_t ADMIN_AID[] = {0xF0, 0x00, 0x00, 0x00, 0x00};
static const uint8_t OPENPGP_AID[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};
#if ENABLE_APPLET_NDEF
static const uint8_t NDEF_AID[] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};
#endif

static const uint8_t *const AID[] = {
    [APPLET_NULL] = NULL,      [APPLET_PIV] = PIV_AID,    [APPLET_OATH] = OATH_AID,
    [APPLET_ADMIN] = ADMIN_AID, [APPLET_OPENPGP] = OPENPGP_AID,
#if ENABLE_APPLET_NDEF
    [APPLET_NDEF] = NDEF_AID,
#endif
};

static const uint8_t AID_Size[] = {
    [APPLET_NULL] = 0,
    [APPLET_PIV] = sizeof(PIV_AID),
    [APPLET_OATH] = sizeof(OATH_AID),
    [APPLET_ADMIN] = sizeof(ADMIN_AID),
    [APPLET_OPENPGP] = sizeof(OPENPGP_AID),
#if ENABLE_APPLET_NDEF
    [APPLET_NDEF] = sizeof(NDEF_AID),
#endif
};

static uint8_t aid_matches(uint8_t applet, const uint8_t *candidate, uint16_t len, apdu_transport_t transport) {
  if (applet == APPLET_FIDO) return ctap_apdu_matches_aid(candidate, len, transport);
  if (applet == APPLET_PIV) {
    // Keep the widely deployed RID-only selector in addition to the two forms in SP 800-73.
    if (len != PIV_AID_COMPAT_RID_SIZE && len != PIV_AID_RIGHT_TRUNCATED_SIZE && len != sizeof(PIV_AID)) return 0;
  } else if (len != AID_Size[applet]) {
    return 0;
  }
  return memcmp(candidate, AID[applet], len) == 0;
}

static volatile uint32_t buffer_owner;
static RAPDU_CHAINING rapdu_chaining;
static uint8_t response_tail[APDU_COMMAND_OVERHEAD];
static uint16_t response_tail_offset;
static uint16_t response_tail_len;
uint8_t *shared_io_buffer;
#if !ENABLE_IFACE_CCID
static uint8_t apdu_fallback_buffer[APDU_COMMAND_BUFFER_SIZE];
#endif

// The saved response tail is only valid across GET RESPONSE continuations of
// the response that produced it. Invalidate it when a new command starts; do
// NOT invalidate it based on `sent == 0` in apdu_output, because a command
// with Le absent sends a zero-length first chunk and leaves `sent` at 0 for
// the following GET RESPONSE.
static void response_tail_reset(void) {
  response_tail_offset = 0;
  response_tail_len = 0;
}

typedef struct {
  APDU_RESPONSE_SOURCE_VIEW view;
  APDU_RESPONSE_SOURCE_CLOSE close;
} APDU_RESPONSE_SOURCE;

static uint8_t applet_enabled_on_transport(enum APPLET applet, apdu_transport_t transport) {
  switch (applet) {
  case APPLET_OPENPGP:
    return transport == APDU_TRANSPORT_NFC ? device_config_is_openpgp_nfc_enabled()
                                           : device_config_is_openpgp_ccid_enabled();
  case APPLET_PIV:
    return transport == APDU_TRANSPORT_NFC ? device_config_is_piv_nfc_enabled() : device_config_is_piv_ccid_enabled();
  case APPLET_FIDO:
    return device_config_is_webauthn_enabled();
  default:
    return 1;
  }
}

static void rapdu_chaining_reset(void) {
  memset(&rapdu_chaining, 0, sizeof(rapdu_chaining));
  rapdu_chaining.rapdu.data = shared_io_buffer;
}

static void apdu_discard_response(RAPDU_CHAINING *chain) {
  // A new command abandons both pending response data and its saved tail.
  apdu_response_source_clear();
  response_tail_reset();
  chain->sent = 0;
  chain->rapdu.len = 0;
}

static bool apdu_response_pending(const RAPDU_CHAINING *chain) {
  return apdu_response_source_active() || chain->sent < chain->rapdu.len;
}

static void disabled_applet_response(RAPDU *rapdu) {
  current_applet = APPLET_NULL;
  apdu_response_source_clear();
  rapdu_chaining_reset();
  apdu_fido_chain_reset();
  LL = 0;
  SW = SW_FILE_NOT_FOUND;
}

static APDU_RESPONSE_SOURCE response_source;

#define APDU_RESPONSE_CHUNK_SIZE 250

#if ENABLE_IFACE_CCID
extern void ccid_init_apdu_buffer(void);
#endif

void apdu_selection_reset(void) { current_applet = APPLET_NULL; }

void init_apdu_buffer(void) {
#if !ENABLE_IFACE_CCID
  shared_io_buffer = apdu_fallback_buffer;
#endif
  apdu_response_source_clear();
  response_tail_reset();
  current_applet = APPLET_NULL;
#if ENABLE_IFACE_CCID
  ccid_init_apdu_buffer();
#endif
  rapdu_chaining_reset();
  ctap_apdu_init();
}

int build_capdu(CAPDU *capdu, const uint8_t *cmd, uint16_t len) {
  capdu->le = 0;
  capdu->lc = 0;
  capdu->extended = 0;
  capdu->pke_backed = 0;
  if (len < 4) return -1;
  memcpy(&capdu->cla, cmd, 4);
  if (len == 4) return 0; // Case 1
  uint32_t payload = cmd[4];
  uint16_t header = 5, trailer = 1;
  uint32_t le = 0x100;
  if (len == 5) { // Case 2S
    LE = payload ? payload : le;
    return 0;
  }
  if (!payload) {
    if (len < 7) return -1;
    capdu->extended = 1;
    payload = ((uint16_t)cmd[5] << 8) | cmd[6];
    header = 7;
    trailer = 2;
    le = 0x10000;
    if (len == 7) { // Case 2E
      LE = payload ? payload : le;
      return 0;
    }
  }
  if (!payload || payload > APDU_INCOMING_DATA_SIZE) return -1;
  const uint32_t end = header + payload;
  if (len != end) { // Case 4S/4E; Case 3S/3E use the default Le
    if (len != end + trailer) return -1;
    uint32_t encoded_le = cmd[end];
    if (trailer == 2) encoded_le = (encoded_le << 8) | cmd[end + 1];
    if (encoded_le) le = encoded_le;
  }
  LC = payload;
  LE = le;
  memmove(DATA, cmd + header, LC);
  return 0;
}

int apdu_input(CAPDU_CHAINING *ex, const CAPDU *sh) {
restart:
  if (!ex->in_chaining) {
    ex->capdu.cla = sh->cla & 0xEF;
    ex->capdu.ins = sh->ins;
    ex->capdu.p1 = sh->p1;
    ex->capdu.p2 = sh->p2;
    ex->capdu.lc = 0;
    ex->capdu.extended = sh->extended;
    ex->capdu.pke_backed = 0;
  } else if (ex->capdu.cla != (sh->cla & 0xEF) || ex->capdu.ins != sh->ins || ex->capdu.p1 != sh->p1 ||
             ex->capdu.p2 != sh->p2) {
    ex->in_chaining = 0;
    goto restart;
  }
  ex->in_chaining = 1;
  if (ex->capdu.lc + sh->lc > APDU_INCOMING_DATA_SIZE) return APDU_CHAINING_OVERFLOW;
  memcpy(ex->capdu.data + ex->capdu.lc, sh->data, sh->lc);
  ex->capdu.lc += sh->lc;

  if (sh->cla & 0x10) // not last block
    return APDU_CHAINING_NOT_LAST_BLOCK;
  else {
    ex->in_chaining = 0;
    ex->capdu.le = sh->le;
    return APDU_CHAINING_LAST_BLOCK;
  }
}

void apdu_rapdu_chain_reset(void) { rapdu_chaining_reset(); }

static int apdu_output_from_source(RAPDU *sh) {
  uint32_t remaining = response_source.view.total_len - response_source.view.offset;
  uint16_t to_send = (uint16_t)MIN(remaining, sh->len);

  // The caller writes SW to sh->data + sh->len after we return, which
  // overwrites bytes that the response source may still need (e.g. the
  // tail of the auth_data in the first chunk of an MC streaming response).
  // Restore any bytes saved on the previous call.
  if (response_tail_len != 0 && response_source.view.offset == response_tail_offset) {
    memcpy(sh->data + response_tail_offset, response_tail, response_tail_len);
    response_tail_len = 0;
  }

  int read = response_source.view.read(response_source.view.ctx, response_source.view.offset, sh->data, to_send);
  if (read < 0 || read > to_send || (read == 0 && remaining != 0)) {
    ERR_MSG("source read failed sent=%lu read=%d\n", (unsigned long)response_source.view.offset, read);
    apdu_response_source_clear();
    sh->len = 0;
    sh->sw = SW_UNABLE_TO_PROCESS;
    return -1;
  }

  // Save the two bytes at the end of this chunk so that the SW byte
  // write by the caller does not corrupt response source data.
  if (sh->data == shared_io_buffer && remaining > (uint32_t)read) {
    const uint16_t tail_len = 2;
    memcpy(response_tail, sh->data + read, tail_len);
    response_tail_offset = (uint16_t)read;
    response_tail_len = tail_len;
  }

  sh->len = (uint16_t)read;
  response_source.view.offset += (uint16_t)read;
  remaining = response_source.view.total_len - response_source.view.offset;
  if (remaining != 0) {
    sh->sw = remaining > 0xFF ? 0x61FF : 0x6100 + remaining;
  } else {
    sh->sw = response_source.view.sw;
    apdu_response_source_clear();
  }
  return 0;
}

int apdu_output(RAPDU_CHAINING *ex, RAPDU *sh) {
  if (apdu_response_source_active()) return apdu_output_from_source(sh);

  uint16_t to_send = ex->rapdu.len - ex->sent;
  if (to_send > sh->len) to_send = sh->len;
  if (response_tail_len != 0 && ex->sent == response_tail_offset) {
    // Restore the pending prefix before moving an aliased response chunk.
    // The previous SW trailer or incoming GET RESPONSE may have overwritten it.
    memcpy(ex->rapdu.data + response_tail_offset, response_tail, response_tail_len);
    response_tail_len = 0;
  }
  memmove(sh->data, ex->rapdu.data + ex->sent, to_send);
  sh->len = to_send;
  ex->sent += to_send;
  if (ex->sent < ex->rapdu.len) {
    if (ex->rapdu.data == sh->data) {
      response_tail_len = MIN(ex->rapdu.len - ex->sent, sizeof(response_tail));
      memcpy(response_tail, ex->rapdu.data + ex->sent, response_tail_len);
      response_tail_offset = ex->sent;
    }
    if (ex->rapdu.len - ex->sent > 0xFF)
      sh->sw = 0x61FF;
    else
      sh->sw = 0x6100 + (ex->rapdu.len - ex->sent);
  } else {
    sh->sw = ex->rapdu.sw;
    response_tail_reset();
  }
  return 0;
}

uint8_t apdu_is_get_response(const CAPDU *capdu) {
  return (capdu->cla == 0x00 || capdu->cla == 0x80) && capdu->ins == 0xC0;
}

int apdu_process_streaming_message(RAPDU_CHAINING *rapdu_chaining, CAPDU *capdu, RAPDU *rapdu, uint8_t is_get_response,
                                   uint16_t le_limit, APDU_MESSAGE_HANDLER handler) {
  const uint16_t response_le = (uint16_t)MIN(capdu->le, le_limit);
  if (!handler) return -1;

  if (is_get_response) {
    if (!apdu_response_pending(rapdu_chaining)) {
      rapdu->len = 0;
      rapdu->sw = SW_COMMAND_NOT_ALLOWED;
      return 0;
    }
  } else {
    apdu_discard_response(rapdu_chaining);
    handler(capdu, &rapdu_chaining->rapdu);
  }
  rapdu->len = response_le;
  apdu_output(rapdu_chaining, rapdu);
  return 0;
}

void apdu_response_source_set(uint32_t total_len, uint16_t sw, APDU_RESPONSE_SOURCE_READ read,
                              APDU_RESPONSE_SOURCE_CLOSE close, void *ctx) {
  apdu_response_source_clear();
  response_source.view.total_len = total_len;
  response_source.view.offset = 0;
  response_source.view.sw = sw;
  response_source.view.read = read;
  response_source.close = close;
  response_source.view.ctx = ctx;
}

void apdu_response_source_clear(void) {
  if (response_source.view.read && response_source.close) response_source.close(response_source.view.ctx);
  memset(&response_source, 0, sizeof(response_source));
}

int apdu_response_source_active(void) { return response_source.view.read != NULL; }

const APDU_RESPONSE_SOURCE_VIEW *apdu_response_source_view(void) {
  return response_source.view.read ? &response_source.view : NULL;
}

int apdu_response_source_read_memory(void *ctx, uint32_t offset, uint8_t *buf, uint16_t len) {
  memcpy(buf, (const uint8_t *)ctx + offset, len);
  return len;
}

int apdu_response_source_read_pke(void *ctx, uint32_t offset, uint8_t *buf, uint16_t len) {
  UNUSED(ctx);
  return pke_buffer_read(offset, buf, len) < 0 ? -1 : len;
}

int apdu_response_source_output(RAPDU *rapdu, uint32_t le) {
  rapdu->len = (uint16_t)MIN(le, APDU_RESPONSE_CHUNK_SIZE);
  return apdu_output(&rapdu_chaining, rapdu);
}

int apdu_session_can_preempt(void) {
  if (buffer_owner != BUFFER_OWNER_NONE) return 0;
  // Continuations retain their backing even after a transport response ends.
  if (apdu_response_pending(&rapdu_chaining) || !openpgp_session_can_yield() || !piv_session_can_yield()) return 0;
  if (ctap_apdu_chain_pending()) return 0;
  return 1;
}

int acquire_apdu_interface(uint8_t session_owner, uint8_t buffer_owner) {
  if (device_applet_session_acquire((device_applet_session_owner_t)session_owner) != 0) return -1;
  if (acquire_apdu_buffer(buffer_owner) != 0) {
    device_applet_session_release((device_applet_session_owner_t)session_owner);
    return -1;
  }
  device_applet_session_touch((device_applet_session_owner_t)session_owner);
  return 0;
}

void release_apdu_interface(uint8_t session_owner, uint8_t buffer_owner) {
  release_apdu_buffer(buffer_owner);
  device_applet_session_release((device_applet_session_owner_t)session_owner);
}

// Rejected USB probes must not inherit a prior private FIDO selection.
static void reject_usb_fido_select(apdu_transport_t transport) {
  if ((transport == APDU_TRANSPORT_CCID || transport == APDU_TRANSPORT_WEBUSB) && current_applet == APPLET_FIDO) {
    ctap_deselect();
    apdu_fido_chain_reset();
    current_applet = APPLET_NULL;
  }
}

int apdu_request_read_pke(void *ctx, size_t offset, uint8_t *buf, size_t len) {
  UNUSED(ctx);
  return pke_buffer_read(offset, buf, len);
}

int apdu_fido_selected(void) { return current_applet == APPLET_FIDO && device_config_is_webauthn_enabled(); }

static bool select_applet(const CAPDU *capdu, RAPDU *rapdu, apdu_transport_t transport) {
  LL = 0;
  if (P2 != 0x00) {
    reject_usb_fido_select(transport);
    SW = SW_WRONG_P1P2;
    return false;
  }

  for (enum APPLET applet = APPLET_NULL + 1; applet != APPLET_ENUM_END; ++applet) {
    if (!aid_matches(applet, DATA, LC, transport)) continue;
    if (!applet_enabled_on_transport(applet, transport)) {
      reject_usb_fido_select(transport);
      disabled_applet_response(rapdu);
      DBG_MSG("applet disabled: %d\n", applet);
      return false;
    }
#if ENABLE_APPLET_NDEF
    if (applet == APPLET_NDEF && !device_config_is_ndef_enabled()) {
      reject_usb_fido_select(transport);
      SW = SW_FILE_NOT_FOUND;
      DBG_MSG("NDEF is disabled\n");
      return false;
    }
#endif
    if (applet != current_applet) {
      if (current_applet == APPLET_FIDO) ctap_deselect();
      applets_poweroff();
      apdu_fido_chain_reset();
    }
    current_applet = applet;
    DBG_MSG("applet selected: %d\n", applet);
    return true;
  }

  reject_usb_fido_select(transport);
  SW = SW_FILE_NOT_FOUND;
  return false;
}

// These applets own their command and response chaining after selection.
static bool process_streaming_applet(CAPDU *capdu, RAPDU *rapdu, apdu_transport_t transport) {
  if ((current_applet == APPLET_PIV || current_applet == APPLET_OPENPGP) &&
      !applet_enabled_on_transport(current_applet, transport)) {
    disabled_applet_response(rapdu);
    return true;
  }
  switch (current_applet) {
  case APPLET_PIV:
    piv_process_apdu_message(&rapdu_chaining, capdu, rapdu);
    return true;
  case APPLET_OPENPGP:
    openpgp_process_apdu_message(&rapdu_chaining, capdu, rapdu);
    return true;
#if ENABLE_APPLET_NDEF
  case APPLET_NDEF:
    ndef_process_apdu_message(&rapdu_chaining, capdu, rapdu);
    return true;
#endif
  default:
    return false;
  }
}

static void send_apdu_response(RAPDU *rapdu, uint32_t le) {
  LL = MIN(le, apdu_response_source_active() ? APDU_RESPONSE_CHUNK_SIZE : APDU_BUFFER_SIZE);
  apdu_output(&rapdu_chaining, rapdu);
}

static void process_apdu_impl(CAPDU *capdu, RAPDU *rapdu, apdu_transport_t transport,
                              const apdu_request_source_t *source) {
  // Only an explicitly selected FIDO applet may consume a source-backed CTAP request.
  if (source && (current_applet != APPLET_FIDO || CLA != 0x80 || INS != CTAP_INS_MSG)) {
    disabled_applet_response(rapdu);
    return;
  }
#if ENABLE_IFACE_KBDHID
  if (device_config_is_pass_enabled() && CLA == 0xFF && INS == 0xEE && P1 == 0xFF && P2 == 0xEE) {
    KBDHID_Eject();
    LL = 0;
    SW = SW_NO_ERROR;
    return;
  }
#endif
  // Route SELECT by DF name here so even a rejected P2 reaches selection handling.
  const bool selecting = CLA == 0x00 && INS == 0xA4 && P1 == 0x04;
  if (!selecting && process_streaming_applet(capdu, rapdu, transport)) return;

  if (apdu_is_get_response(capdu)) {
    LE = MIN(LE, APDU_BUFFER_SIZE);
    if (apdu_response_pending(&rapdu_chaining)) {
      send_apdu_response(rapdu, LE);
    } else {
      LL = 0;
      SW = SW_COMMAND_NOT_ALLOWED;
    }
    return;
  }

  apdu_discard_response(&rapdu_chaining);
  LE = MIN(LE, APDU_BUFFER_SIZE);
  if (selecting && !select_applet(capdu, rapdu, transport)) return;

  switch (current_applet) {
  case APPLET_OPENPGP:
    openpgp_process_apdu(capdu, &rapdu_chaining.rapdu);
    send_apdu_response(rapdu, LE);
    return;
  case APPLET_PIV:
    piv_process_apdu(capdu, &rapdu_chaining.rapdu);
    send_apdu_response(rapdu, LE);
    return;
  case APPLET_FIDO:
    if (selecting) {
      ctap_apdu_select(&rapdu_chaining.rapdu, transport);
    } else {
      if (!apdu_fido_selected()) {
        disabled_applet_response(rapdu);
        return;
      }
      if (!ctap_apdu_process(capdu, rapdu, &rapdu_chaining.rapdu, transport, source)) return;
    }
    send_apdu_response(rapdu, LE);
    apdu_fido_chain_reset();
    return;
  case APPLET_OATH:
    oath_process_apdu(capdu, rapdu);
    return;
  case APPLET_ADMIN:
    admin_process_apdu(capdu, rapdu);
    return;
#if ENABLE_APPLET_NDEF
  case APPLET_NDEF:
    ndef_process_apdu(capdu, rapdu);
    return;
#endif
  default:
    LL = 0;
    SW = SW_FILE_NOT_FOUND;
  }
}

void process_apdu_source_from(CAPDU *capdu, RAPDU *rapdu, apdu_transport_t transport,
                              const apdu_request_source_t *source) {
  process_apdu_impl(capdu, rapdu, transport, source);
  // CTAP may already have released input before crypto. This final close also
  // covers pre-dispatch rejection; transport close callbacks are idempotent.
  if (source && source->close) source->close(source->ctx);
}

void process_apdu_from(CAPDU *capdu, RAPDU *rapdu, apdu_transport_t transport) {
  process_apdu_source_from(capdu, rapdu, transport, NULL);
}

void process_apdu(CAPDU *capdu, RAPDU *rapdu) { process_apdu_from(capdu, rapdu, APDU_TRANSPORT_CCID); }

int acquire_apdu_buffer(uint8_t owner) {
  /* USB descriptors are unrelated to the APDU conversation: unlike its next
   * command, they must not overwrite backing retained between response chunks.
   * Descriptor callbacks run in USB IRQ context, so the main-loop response
   * state cannot advance between this check and the buffer reservation. */
  if (owner == BUFFER_OWNER_USBD && apdu_response_pending(&rapdu_chaining)) return -1;
  device_atomic_compare_and_swap(&buffer_owner, BUFFER_OWNER_NONE, owner);
  return buffer_owner == owner ? 0 : -1;
}

int release_apdu_buffer(uint8_t owner) {
  device_atomic_compare_and_swap(&buffer_owner, owner, BUFFER_OWNER_NONE);
  return buffer_owner == BUFFER_OWNER_NONE ? 0 : -1;
}
