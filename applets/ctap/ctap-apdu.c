// SPDX-License-Identifier: Apache-2.0
#include "ctap-errors.h"
#include "ctap-internal.h"
#include "u2f.h"
#include <ctap.h>
#include <device.h>
#include <pke.h>

static const uint8_t FIDO_AID[] = {0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01};
// Private USB management AID, outside existing applet prefixes even on older firmware.
static const uint8_t FIDO_USB_AID[] = {0xF0, 0x43, 0x41, 0x4E, 0x4F, 0x46, 0x49, 0x44};

static CAPDU_CHAINING fido_capdu_chaining;
static uint8_t fido_capdu_pke_owner;

#if ENABLE_NFC
#define NFCCTAP_CONTROL_INS 0x12
#define NFCCTAP_CONTROL_END_MSG 0x01
#endif

bool ctap_apdu_matches_aid(const uint8_t *aid, uint16_t len, apdu_transport_t transport) {
  if (transport == APDU_TRANSPORT_CCID || transport == APDU_TRANSPORT_WEBUSB) {
    return len == sizeof(FIDO_USB_AID) && memcmp(aid, FIDO_USB_AID, len) == 0;
  }
  return len == sizeof(FIDO_AID) && memcmp(aid, FIDO_AID, len) == 0;
}

void ctap_apdu_select(RAPDU *rapdu, apdu_transport_t transport) {
  if (transport == APDU_TRANSPORT_NFC && !ctap_config_always_uv_enabled()) {
    u2f_select(rapdu);
    return;
  }
  // Retain the CTAP2 version marker for the private USB management AID.
  static const uint8_t version[] = "FIDO_2_0";
  memcpy(rapdu->data, version, sizeof(version) - 1);
  rapdu->len = sizeof(version) - 1;
  rapdu->sw = SW_NO_ERROR;
}

void ctap_apdu_init(void) {
  // An in-progress request owns its staging buffer across APDU buffer setup.
  if (!fido_capdu_chaining.in_chaining) {
    memset(&fido_capdu_chaining, 0, sizeof(fido_capdu_chaining));
    fido_capdu_pke_owner = 0;
  }
  if (!fido_capdu_pke_owner) fido_capdu_chaining.capdu.data = shared_io_buffer;
}

bool ctap_apdu_chain_pending(void) {
  return fido_capdu_chaining.in_chaining || fido_capdu_pke_owner;
}

static void fido_capdu_release_request(void *ctx) {
  UNUSED(ctx);
  if (!fido_capdu_pke_owner) return;
  fido_capdu_pke_owner = 0;
  pke_buffer_clear();
  pke_buffer_release(PKE_BUFFER_OWNER_CTAP);
}

void apdu_fido_chain_reset(void) {
  fido_capdu_release_request(NULL);
  memset(&fido_capdu_chaining, 0, sizeof(fido_capdu_chaining));
  fido_capdu_chaining.capdu.data = shared_io_buffer;
}

static int fido_apdu_input(const CAPDU *sh) {
  CAPDU *cmd = &fido_capdu_chaining.capdu;
  // Compare the complete command header with only the chaining bit masked.
  uint32_t previous_header, incoming_header;
  memcpy(&previous_header, &cmd->cla, sizeof(previous_header));
  memcpy(&incoming_header, &sh->cla, sizeof(incoming_header));
  incoming_header &= htobe32(0xEFFFFFFFu);
  if (fido_capdu_chaining.in_chaining && previous_header != incoming_header) apdu_fido_chain_reset();
  if (!fido_capdu_chaining.in_chaining) {
    *cmd = *sh;
    cmd->cla &= 0xEF;
    cmd->lc = 0;
    cmd->data = shared_io_buffer;
  }
  const uint32_t new_len = (uint32_t)cmd->lc + sh->lc;
  if (new_len > CTAP_MAX_REQUEST_SIZE) return APDU_CHAINING_OVERFLOW;
  // This helper is entered only for command chaining. Stage the very first
  // fragment: receiving the next APDU will overwrite the shared input buffer.
  if (!fido_capdu_pke_owner) {
    if (pke_buffer_acquire(PKE_BUFFER_OWNER_CTAP) < 0) return APDU_CHAINING_ERROR;
    fido_capdu_pke_owner = 1;
  }
  if (pke_buffer_write(cmd->lc, sh->data, sh->lc) < 0) return APDU_CHAINING_ERROR;
  cmd->lc = (uint16_t)new_len;
  fido_capdu_chaining.in_chaining = (sh->cla & 0x10) != 0;
  if (fido_capdu_chaining.in_chaining) return APDU_CHAINING_NOT_LAST_BLOCK;
  cmd->le = sh->le;
  return APDU_CHAINING_LAST_BLOCK;
}

bool ctap_apdu_process(CAPDU *capdu, RAPDU *rapdu, RAPDU *reply, apdu_transport_t transport,
                       const apdu_request_source_t *source) {
#if ENABLE_NFC
  if (transport == APDU_TRANSPORT_NFC) {
    if (CLA == 0x80 && INS == NFCCTAP_CONTROL_INS) {
      LL = 0;
      if (P1 != NFCCTAP_CONTROL_END_MSG || P2 != 0x00) {
        SW = SW_WRONG_P1P2;
      } else if (LC != 0) {
        SW = SW_WRONG_LENGTH;
      } else {
        ctap_deselect();
        apdu_fido_chain_reset();
        apdu_selection_reset();
        SW = SW_NO_ERROR;
      }
      return false;
    }
    // NFC append_rx applies these checks before staging a large request in PKE.
    if ((CLA & 0xEF) == 0x80 && INS == CTAP_INS_MSG) {
      if ((P1 & 0x7F) || P2) {
        apdu_fido_chain_reset();
        LL = 0;
        SW = SW_WRONG_P1P2;
        return false;
      }
      // A standalone extended APDU starts a new request even when it fits inline.
      if (capdu->extended) apdu_fido_chain_reset();
    }
  }
#endif
#ifdef TESTMODE_INS_HOOKS
  if (CLA == 0x00 && INS == 0xEE && LC == 0x04 && memcmp(DATA, "\x12\x56\xAB\xF0", 4) == 0) {
    DBG_MSG("MAGIC REBOOT command received!\r\n");
    testmode_set_initial_ticks(0);
    testmode_set_initial_ticks(device_get_tick());
    ctap_schedule_runtime_reset();
    ctap_install(0);
    SW = SW_NO_ERROR;
    LL = 0;
    return false;
  }
  if (CLA == 0x00 && INS == 0xEF) {
    testmode_inject_error(P1, P2, LC, DATA);
    SW = SW_NO_ERROR;
    LL = 0;
    return false;
  }
#endif
  if ((CLA & 0xEF) == 0x80 && ((CLA & 0x10) != 0 || fido_capdu_chaining.in_chaining)) {
    const int chaining = fido_apdu_input(capdu);
    if (chaining != APDU_CHAINING_LAST_BLOCK) {
      LL = 0;
      if (chaining == APDU_CHAINING_NOT_LAST_BLOCK) {
        SW = SW_NO_ERROR;
      } else {
        apdu_fido_chain_reset();
        SW = chaining == APDU_CHAINING_OVERFLOW ? SW_WRONG_LENGTH : SW_UNABLE_TO_PROCESS;
#if ENABLE_NFC
        if (chaining == APDU_CHAINING_OVERFLOW && transport == APDU_TRANSPORT_NFC) {
          RDATA[0] = CTAP2_ERR_REQUEST_TOO_LARGE;
          LL = 1;
          SW = SW_NO_ERROR;
        }
#endif
      }
      return false;
    }
    capdu = &fido_capdu_chaining.capdu;
  }

  if (CLA == 0x00 && transport != APDU_TRANSPORT_NFC) {
    LL = 0;
    SW = SW_INS_NOT_SUPPORTED;
    return false;
  }

  const apdu_request_source_t chained_source = {
      .read = apdu_request_read_pke, .close = fido_capdu_release_request, .len = LC};
  if (!source && fido_capdu_pke_owner) source = &chained_source;
  if (source)
    ctap_process_apdu_source_with_src(capdu, source, reply, CTAP_SRC_CCID);
  else
    ctap_process_apdu_with_src(capdu, reply, CTAP_SRC_CCID);
  return true;
}
