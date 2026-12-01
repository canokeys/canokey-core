// SPDX-License-Identifier: Apache-2.0
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <cmocka.h>
#include <cbor.h>

#include <admin.h>
#include <applets.h>
#include <applet-scratch.h>
#include <apdu.h>
#include <bd/lfs_filebd.h>
#include <canokey-core-git-rev.h>
#include <ccid.h>
#include <ctap.h>
#include <ctaphid.h>
#include <device-config.h>
#include <device.h>
#include <fs.h>
#include <lfs.h>
#include <ndef.h>
#include <oath.h>
#include <openpgp.h>
#include <platform-config.h>
#include <pke.h>
#include "../applets/ctap/secret.h"
#include "../applets/ctap/cose-key.h"
#include "../applets/ctap/ctap-errors.h"
#include "../applets/ctap/ctap-parser.h"
#include "../applets/ctap/ctap-internal.h"
#include <ecc.h>
#include <hmac.h>
#include <sha.h>
#include <string.h>
#include <usb_device.h>
#include <usbd_ctaphid.h>
#include <usbd_canokey.h>
#include <webusb.h>
#include <usbd_ccid.h>
#include <usbd_kbdhid.h>
#include <usbd_ctlreq.h>
#include <usbd_desc.h>

#include <ctap-parser.h>

#define CTAP_LARGE_BLOBS 0x0C
#define LB_FILE "ctap_lb"

#include "../virt-card/usb-dummy.h"

extern ccid_bulkin_data_t bulkin_data;
int virt_card_config_page_open(const char *lfs_root, bool reset);

// One-shot read failure injection for the CTAP capacity-cache tests.
static bool bd_read_fails;
static int bd_read_fail_count;
static const struct lfs_config *test_apdu_fs_cfg;

static int test_bd_read(const struct lfs_config *cfg, lfs_block_t block, lfs_off_t off, void *buffer, lfs_size_t size) {
  if (bd_read_fails || bd_read_fail_count > 0) {
    if (bd_read_fail_count > 0) --bd_read_fail_count;
    return LFS_ERR_IO;
  }
  return lfs_filebd_read(cfg, block, off, buffer, size);
}

static void encode_sm2_config(uint8_t wire[CTAP_SM2_CONFIG_WIRE_SIZE], const CTAP_sm2_attr *attr) {
  const uint32_t words[2] = {htobe32((uint32_t)attr->curve_id), htobe32((uint32_t)attr->algo_id)};
  memcpy(wire, words, CTAP_SM2_CONFIG_WIRE_SIZE);
}

static const void *find_bytes(const void *haystack, size_t haystack_len, const void *needle, size_t needle_len) {
  const uint8_t *h = haystack;
  const uint8_t *n = needle;

  if (needle_len == 0) return haystack;
  if (haystack_len < needle_len) return NULL;
  for (size_t i = 0; i <= haystack_len - needle_len; ++i) {
    if (memcmp(h + i, n, needle_len) == 0) return h + i;
  }
  return NULL;
}

static void put_cbor_text(uint8_t **p, const char *text) {
  size_t len = strlen(text);

  if (len < 24) {
    *(*p)++ = 0x60 | (uint8_t)len;
  } else {
    assert_true(len <= UINT8_MAX);
    *(*p)++ = 0x78;
    *(*p)++ = (uint8_t)len;
  }
  memcpy(*p, text, len);
  *p += len;
}

static void put_cbor_bytes(uint8_t **p, const uint8_t *buf, size_t len) {
  if (len < 24) {
    *(*p)++ = 0x40 | (uint8_t)len;
  } else {
    assert_true(len <= UINT8_MAX);
    *(*p)++ = 0x58;
    *(*p)++ = (uint8_t)len;
  }
  memcpy(*p, buf, len);
  *p += len;
}

static void put_cbor_int(uint8_t **p, int32_t value) {
  uint8_t major = value < 0 ? 0x20 : 0x00;
  uint64_t encoded = value < 0 ? (uint64_t)(-1 - (int64_t)value) : (uint64_t)value;

  if (encoded < 24) {
    *(*p)++ = major | (uint8_t)encoded;
  } else if (encoded <= UINT8_MAX) {
    *(*p)++ = major | 24;
    *(*p)++ = (uint8_t)encoded;
  } else {
    assert_true(encoded <= UINT16_MAX);
    *(*p)++ = major | 25;
    *(*p)++ = (uint8_t)(encoded >> 8);
    *(*p)++ = (uint8_t)encoded;
  }
}

static size_t build_hmac_secret_mc_make_credential(uint8_t *req, bool include_hmac_secret, int32_t alg_type,
                                                   const uint8_t *key_agreement, const uint8_t *salt_enc,
                                                   const uint8_t *salt_auth) {
  uint8_t *p = req;
  uint8_t zero32[32] = {0};
  uint8_t default_key_agreement[64] = {0};
  uint8_t default_salt_enc[64] = {0};
  uint8_t default_salt_auth[16] = {0};
  const uint8_t user_id[] = {1};

  if (!key_agreement) key_agreement = default_key_agreement;
  if (!salt_enc) salt_enc = default_salt_enc;
  if (!salt_auth) salt_auth = default_salt_auth;

  *p++ = CTAP_MAKE_CREDENTIAL;
  *p++ = include_hmac_secret ? 0xA6 : 0xA5;
  *p++ = 0x01;
  put_cbor_bytes(&p, zero32, 32);
  *p++ = 0x02;
  *p++ = 0xA1;
  put_cbor_text(&p, "id");
  put_cbor_text(&p, "example.com");
  *p++ = 0x03;
  *p++ = 0xA1;
  put_cbor_text(&p, "id");
  put_cbor_bytes(&p, user_id, sizeof(user_id));
  *p++ = 0x04;
  *p++ = 0x81;
  *p++ = 0xA2;
  put_cbor_text(&p, "alg");
  put_cbor_int(&p, alg_type);
  put_cbor_text(&p, "type");
  put_cbor_text(&p, "public-key");
  *p++ = 0x06;
  *p++ = include_hmac_secret ? 0xA2 : 0xA1;
  if (include_hmac_secret) {
    put_cbor_text(&p, "hmac-secret");
    *p++ = 0xF5;
  }
  put_cbor_text(&p, "hmac-secret-mc");
  *p++ = 0xA3;
  *p++ = 0x01;
  *p++ = 0xA5;
  *p++ = 0x01;
  *p++ = COSE_KEY_KTY_EC2;
  *p++ = 0x03;
  *p++ = 0x38;
  *p++ = 24;
  *p++ = 0x20;
  *p++ = COSE_KEY_CRV_P256;
  *p++ = 0x21;
  put_cbor_bytes(&p, key_agreement, 32);
  *p++ = 0x22;
  put_cbor_bytes(&p, key_agreement + 32, 32);
  *p++ = 0x02;
  put_cbor_bytes(&p, salt_enc, 64);
  *p++ = 0x03;
  put_cbor_bytes(&p, salt_auth, 16);
  *p++ = 0x07;
  *p++ = 0xA0;

  return (size_t)(p - req);
}

static size_t build_third_party_payment_make_credential(uint8_t *req, bool rk, bool third_party_payment) {
  uint8_t *p = req;
  uint8_t zero32[32] = {0};
  const uint8_t user_id[] = {1};

  *p++ = CTAP_MAKE_CREDENTIAL;
  *p++ = 0xA6;
  *p++ = 0x01;
  put_cbor_bytes(&p, zero32, 32);
  *p++ = 0x02;
  *p++ = 0xA1;
  put_cbor_text(&p, "id");
  put_cbor_text(&p, "pay.example");
  *p++ = 0x03;
  *p++ = 0xA1;
  put_cbor_text(&p, "id");
  put_cbor_bytes(&p, user_id, sizeof(user_id));
  *p++ = 0x04;
  *p++ = 0x81;
  *p++ = 0xA2;
  put_cbor_text(&p, "alg");
  put_cbor_int(&p, COSE_ALG_ES256);
  put_cbor_text(&p, "type");
  put_cbor_text(&p, "public-key");
  *p++ = 0x06;
  *p++ = 0xA1;
  put_cbor_text(&p, "thirdPartyPayment");
  *p++ = third_party_payment ? 0xF5 : 0xF4;
  *p++ = 0x07;
  *p++ = 0xA1;
  put_cbor_text(&p, "rk");
  *p++ = rk ? 0xF5 : 0xF4;

  return (size_t)(p - req);
}

static size_t build_third_party_payment_get_assertion(uint8_t *req, const credential_id *cid) {
  uint8_t *p = req;
  uint8_t zero32[32] = {0};

  *p++ = CTAP_GET_ASSERTION;
  *p++ = 0xA5;
  *p++ = 0x01;
  put_cbor_text(&p, "pay.example");
  *p++ = 0x02;
  put_cbor_bytes(&p, zero32, 32);
  *p++ = 0x03;
  *p++ = 0x81;
  *p++ = 0xA2;
  put_cbor_text(&p, "id");
  put_cbor_bytes(&p, (const uint8_t *)cid, sizeof(*cid));
  put_cbor_text(&p, "type");
  put_cbor_text(&p, "public-key");
  *p++ = 0x04;
  *p++ = 0xA1;
  put_cbor_text(&p, "thirdPartyPayment");
  *p++ = 0xF5;
  *p++ = 0x05;
  *p++ = 0xA1;
  put_cbor_text(&p, "up");
  *p++ = 0xF4;

  return (size_t)(p - req);
}

static size_t build_enumerate_credentials_pin_message(uint8_t *msg, const uint8_t *rp_id_hash, bool metadata_only) {
  uint8_t *p = msg;

  *p++ = CM_CMD_ENUMERATE_CREDENTIALS_BEGIN;
  *p++ = metadata_only ? 0xA2 : 0xA1;
  *p++ = CM_PARAM_RP_ID_HASH;
  put_cbor_bytes(&p, rp_id_hash, SHA256_DIGEST_LENGTH);
  if (metadata_only) {
    put_cbor_int(&p, CM_PARAM_VENDOR_METADATA_ONLY);
    *p++ = 0xF5;
  }

  return (size_t)(p - msg);
}

static size_t build_third_party_payment_credential_management(uint8_t *req, const uint8_t *rp_id_hash,
                                                              const uint8_t *pin_auth, bool metadata_only) {
  uint8_t *p = req;

  *p++ = CTAP_CREDENTIAL_MANAGEMENT;
  *p++ = 0xA4;
  *p++ = CM_REQ_SUB_COMMAND;
  *p++ = CM_CMD_ENUMERATE_CREDENTIALS_BEGIN;
  *p++ = CM_REQ_SUB_COMMAND_PARAMS;
  *p++ = metadata_only ? 0xA2 : 0xA1;
  *p++ = CM_PARAM_RP_ID_HASH;
  put_cbor_bytes(&p, rp_id_hash, SHA256_DIGEST_LENGTH);
  if (metadata_only) {
    put_cbor_int(&p, CM_PARAM_VENDOR_METADATA_ONLY);
    *p++ = 0xF5;
  }
  *p++ = CM_REQ_PIN_UV_AUTH_PROTOCOL;
  *p++ = 0x01;
  *p++ = CM_REQ_PIN_UV_AUTH_PARAM;
  put_cbor_bytes(&p, pin_auth, PIN_AUTH_SIZE_P1);

  return (size_t)(p - req);
}

static size_t build_credential_management_get_next(uint8_t *req) {
  uint8_t *p = req;

  *p++ = CTAP_CREDENTIAL_MANAGEMENT;
  *p++ = 0xA1;
  *p++ = CM_REQ_SUB_COMMAND;
  *p++ = CM_CMD_ENUMERATE_CREDENTIALS_GET_NEXT_CREDENTIAL;
  return (size_t)(p - req);
}

static int read_tx_source_all(CTAPHID_TxSource *source, uint8_t *out, size_t out_len, size_t *written) {
  size_t total = 0;

  while (total < source->total_len) {
    size_t chunk_written = 0;
    size_t chunk = MIN(out_len - total, source->total_len - total);
    if (chunk == 0) return -1;
    if (source->read(source->ctx, out + total, chunk, &chunk_written) != 0) return -1;
    if (chunk_written == 0) return -1;
    total += chunk_written;
  }
  *written = total;
  return 0;
}

enum { HID_CAPTURE_MAX_FRAMES = 64 };
static CTAPHID_FRAME hid_capture[HID_CAPTURE_MAX_FRAMES];
static size_t hid_capture_count;
static uint8_t inject_cancel_on_send;
static uint8_t cancel_enqueue_result;
static uint8_t cancel_loop_result;

static uint8_t capture_hid_report(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len) {
  (void)pdev;
  if (len != sizeof(CTAPHID_FRAME) || hid_capture_count >= sizeof(hid_capture) / sizeof(hid_capture[0])) return 1;
  memcpy(&hid_capture[hid_capture_count++], report, sizeof(CTAPHID_FRAME));
  return 0;
}

static uint8_t capture_hid_report_and_cancel(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len) {
  uint8_t ret = capture_hid_report(pdev, report, len);
  if (ret != 0 || !inject_cancel_on_send) return ret;

  inject_cancel_on_send = 0;
  CTAPHID_FRAME cancel = {0};
  cancel.cid = ((CTAPHID_FRAME *)report)->cid;
  cancel.init.cmd = CTAPHID_CANCEL;
  cancel_enqueue_result = CTAPHID_OutEvent((uint8_t *)&cancel);
  cancel_loop_result = CTAPHID_Loop(1);
  return 0;
}

static void reset_hid_capture(void) {
  hid_capture_count = 0;
  memset(hid_capture, 0, sizeof(hid_capture));
}

static void set_test_tick(uint32_t tick) {
  testmode_set_initial_ticks(0);
  const uint32_t absolute_tick = device_get_tick();
  testmode_set_initial_ticks(absolute_tick - tick);
}

static CTAPHID_FRAME make_hid_init(uint32_t cid, uint8_t cmd, uint16_t len) {
  CTAPHID_FRAME frame = {0};
  frame.cid = cid;
  frame.init.cmd = cmd;
  frame.init.bcnth = (uint8_t)(len >> 8);
  frame.init.bcntl = (uint8_t)len;
  return frame;
}

static void test_ctaphid_out_event_only_enqueues(void **state) {
  (void)state;
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);

  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
  assert_int_equal(hid_capture_count, 0);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 1);
  assert_int_equal(hid_capture[0].init.cmd, CTAPHID_PING);
}

static void test_ctaphid_rx_high_water_pauses_and_resumes(void **state) {
  (void)state;
  reset_hid_capture();
  USBD_CTAPHID_Init(&usb_device);
  CTAPHID_Init(capture_hid_report);
  EPType *out = dummy_get_ep_by_addr(EP_OUT(ctap_hid));
  CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);

  for (size_t i = 0; i < 8; ++i) {
    memcpy(out->xfer_buff, &ping, sizeof(ping));
    const uint8_t status = USBD_CTAPHID_DataOut(&usb_device);
    assert_int_equal(status, i == 7 ? USBD_BUSY : USBD_OK);
  }
  assert_false(CTAPHID_RxCanAccept());
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 0);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_true(CTAPHID_RxCanAccept());
  assert_int_equal(hid_capture_count, 8);

  memcpy(out->xfer_buff, &ping, sizeof(ping));
  assert_int_equal(USBD_CTAPHID_DataOut(&usb_device), USBD_OK);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 9);
}

static void test_ctaphid_uses_receive_tick_for_timeout(void **state) {
  (void)state;
  const uint32_t cid = 0x12345678;
  CTAPHID_FRAME init = make_hid_init(cid, CTAPHID_PING, 58);
  CTAPHID_FRAME cont = {.cid = cid};
  memset(init.init.data, 0x5a, sizeof(init.init.data));
  cont.cont.seq = 0;
  cont.cont.data[0] = 0xa5;

  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  set_test_tick(100);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&init), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 0);
  set_test_tick(700);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&cont), 1);
  set_test_tick(1100);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 2);
  assert_int_equal(hid_capture[0].init.cmd, CTAPHID_PING);
  assert_int_equal(MSG_LEN(hid_capture[0]), 58);
  assert_int_equal(hid_capture[1].cont.data[0], 0xa5);

  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  set_test_tick(100);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&init), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  set_test_tick(1000);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&cont), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 1);
  assert_int_equal(hid_capture[0].init.cmd, CTAPHID_ERROR);
  assert_int_equal(hid_capture[0].init.data[0], ERR_MSG_TIMEOUT);
  set_test_tick(0);
}

static void test_ctaphid_cancel_is_consumed_from_queue(void **state) {
  (void)state;
  reset_hid_capture();
  inject_cancel_on_send = 1;
  cancel_enqueue_result = 0;
  cancel_loop_result = LOOP_SUCCESS;
  CTAPHID_Init(capture_hid_report_and_cancel);
  CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);

  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(cancel_enqueue_result, 1);
  assert_int_equal(cancel_loop_result, LOOP_CANCEL);
}

static unsigned cancel_queue_case;
static uint8_t capture_hid_report_with_competitors(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len) {
  uint8_t ret = capture_hid_report(pdev, report, len);
  if (ret != 0 || !inject_cancel_on_send) return ret;
  inject_cancel_on_send = 0;
  const uint32_t cid = ((CTAPHID_FRAME *)report)->cid;
  CTAPHID_FRAME other = make_hid_init(0x99887766, CTAPHID_PING, 0);
  CTAPHID_FRAME cancel = make_hid_init(cid, CTAPHID_CANCEL, 0);
  if (cancel_queue_case == 2) {
    uint8_t snapshot[HID_RPT_SIZE];
    memcpy(snapshot, report, sizeof(snapshot));
    assert_int_equal(USBD_CTAPHID_SendReport(&usb_device, report, len), USBD_OK);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&other), 1);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&cancel), 1);
    cancel_loop_result = CTAPHID_Loop(1);
    assert_memory_equal(report, snapshot, sizeof(snapshot)); // No host IN completion: backing stays intact.
    USBD_CTAPHID_DataIn();
    return 0;
  }
  if (cancel_queue_case == 1) {
    EPType *out = dummy_get_ep_by_addr(EP_OUT(ctap_hid));
    for (unsigned i = 0; i < 8; ++i) {
      memcpy(out->xfer_buff, &other, sizeof(other));
      assert_int_equal(USBD_CTAPHID_DataOut(&usb_device), i == 7 ? USBD_BUSY : USBD_OK);
    }
    assert_false(CTAPHID_RxCanAccept());
    assert_int_equal(CTAPHID_Loop(1), LOOP_SUCCESS);
    assert_true(CTAPHID_RxCanAccept());
    memcpy(out->xfer_buff, &cancel, sizeof(cancel));
    assert_int_equal(USBD_CTAPHID_DataOut(&usb_device), USBD_OK);
  } else {
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&other), 1);
    CTAPHID_FRAME wrong = make_hid_init(other.cid, CTAPHID_CANCEL, 0);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&wrong), 1);
    wrong = make_hid_init(cid, CTAPHID_CANCEL, 1);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&wrong), 1);
    CTAPHID_FRAME continuation = {.cid = cid};
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&continuation), 1);
    assert_int_equal(CTAPHID_Loop(1), LOOP_SUCCESS); // Wrong/malformed CANCEL must not cancel.
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&cancel), 1);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&cancel), 1); // Duplicate must not affect the next command.
  }
  cancel_loop_result = CTAPHID_Loop(1);
  return 0;
}
static void test_ctaphid_cancel_bypasses_competitors(void **state) {
  (void)state;
  const uint8_t previous_state = usb_device.dev_state;
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  for (cancel_queue_case = 0; cancel_queue_case < 3; ++cancel_queue_case) {
    reset_hid_capture();
    USBD_CTAPHID_Init(&usb_device);
    CTAPHID_Init(capture_hid_report_with_competitors);
    inject_cancel_on_send = 1;
    cancel_loop_result = LOOP_SUCCESS;
    CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
    uint8_t ret = CTAPHID_Loop(0);
    assert_int_equal(cancel_loop_result, LOOP_CANCEL);
    assert_int_equal(ret, LOOP_SUCCESS);
    // Competing requests are refused, never dispatched during execution.
    const size_t expected_reports[] = {4, 9, 1}; // Response plus each initialization-report refusal.
    assert_int_equal(hid_capture_count, expected_reports[cancel_queue_case]);
    for (size_t i = 1; i < hid_capture_count; ++i) {
      const uint32_t refused_cid = cancel_queue_case == 0 && i == 3 ? ping.cid : 0x99887766;
      assert_int_equal(hid_capture[i].cid, refused_cid);
      assert_int_equal(hid_capture[i].init.cmd, CTAPHID_ERROR);
      assert_int_equal(MSG_LEN(hid_capture[i]), 1);
      assert_int_equal(hid_capture[i].init.data[0], ERR_CHANNEL_BUSY);
    }
    reset_hid_capture();
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
    assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
    assert_int_equal(hid_capture_count, 1);
    assert_int_equal(hid_capture[0].init.cmd, CTAPHID_PING);
  }
  usb_device.dev_state = previous_state;
}

static uint8_t inject_init_on_send;
static uint8_t init_poll_result;
static uint8_t capture_hid_report_with_resync(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len) {
  uint8_t ret = capture_hid_report(pdev, report, len);
  if (ret != 0 || !inject_init_on_send) return ret;
  inject_init_on_send = 0;
  const uint32_t cid = ((CTAPHID_FRAME *)report)->cid;
  CTAPHID_FRAME other = make_hid_init(0x99887766, CTAPHID_INIT, 8);
  CTAPHID_FRAME malformed = make_hid_init(cid, CTAPHID_INIT, 7);
  CTAPHID_FRAME init = make_hid_init(cid, CTAPHID_INIT, 8);
  memcpy(init.init.data, "resync42", 8);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&other), 1);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&malformed), 1);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&init), 1);
  init_poll_result = CTAPHID_Loop(1);
  // Only competitors have replied: the INIT must survive until the handler unwinds.
  assert_int_equal(hid_capture_count, 3);
  for (size_t i = 1; i < hid_capture_count; ++i) {
    assert_int_equal(hid_capture[i].cid, i == 1 ? other.cid : malformed.cid);
    assert_int_equal(hid_capture[i].init.cmd, CTAPHID_ERROR);
    assert_int_equal(MSG_LEN(hid_capture[i]), 1);
    assert_int_equal(hid_capture[i].init.data[0], ERR_CHANNEL_BUSY);
  }
  return 0;
}

static void test_ctaphid_init_survives_execution_poll(void **state) {
  (void)state;
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report_with_resync);
  inject_init_on_send = 1;
  init_poll_result = LOOP_SUCCESS;
  CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(init_poll_result, LOOP_CANCEL);
  assert_int_equal(hid_capture_count, 4);
  assert_int_equal(hid_capture[3].cid, ping.cid);
  assert_int_equal(hid_capture[3].init.cmd, CTAPHID_INIT);
  assert_memory_equal(hid_capture[3].init.data, "resync42", 8);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 5);
  assert_int_equal(hid_capture[4].init.cmd, CTAPHID_PING);
}

static void test_usb_string_descriptor_wire_encoding(void **state) {
  (void)state;
  uint8_t buffer[254];
  uint16_t len = 0;
  const uint8_t expected[] = {8, USB_DESC_TYPE_STRING, 'A', 0, 'b', 0, '9', 0};
  USBD_GetString((uint8_t *)"Ab9", buffer, &len);
  assert_int_equal(len, sizeof(expected));
  assert_memory_equal(buffer, expected, sizeof(expected));
  USBD_GetString((uint8_t *)"", buffer, &len);
  assert_int_equal(len, 2);
  assert_int_equal(buffer[0], 2);
  assert_int_equal(buffer[1], USB_DESC_TYPE_STRING);
  // Largest whole-character payload that fits the one-byte descriptor length.
  uint8_t text[127];
  memset(text, 'x', sizeof(text) - 1);
  text[sizeof(text) - 1] = 0;
  USBD_GetString(text, buffer, &len);
  assert_int_equal(len, sizeof(buffer));
  assert_int_equal(buffer[0], sizeof(buffer));
  assert_int_equal(buffer[252], 'x');
  assert_int_equal(buffer[253], 0);
}

static void test_ctaphid_sustains_fifty_reports(void **state) {
  (void)state;
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);

  for (size_t i = 0; i < 50; ++i) {
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&ping), 1);
    if ((i & 3) == 3) assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  }
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_int_equal(hid_capture_count, 50);
}

static void assert_ctaphid_ping_round_trip(size_t payload_len) {
  static uint8_t payload[PKE_BUFFER_SIZE];
  static uint8_t response[PKE_BUFFER_SIZE];
  const uint32_t cid = 0x12345678;
  assert_true(payload_len <= sizeof(payload));
  CTAPHID_FRAME frame = make_hid_init(cid, CTAPHID_PING, (uint16_t)payload_len);
  size_t offset = sizeof(frame.init.data);
  size_t reports = 1;

  for (size_t i = 0; i < payload_len; ++i)
    payload[i] = (uint8_t)i;
  memcpy(frame.init.data, payload, sizeof(frame.init.data));
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);

  for (uint8_t seq = 0; offset < payload_len; ++seq, ++reports) {
    memset(&frame, 0, sizeof(frame));
    frame.cid = cid;
    frame.cont.seq = seq;
    const size_t copied = MIN(sizeof(frame.cont.data), payload_len - offset);
    memcpy(frame.cont.data, payload + offset, copied);
    offset += copied;
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
    if ((reports & 3) == 3) assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  }
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);

  assert_int_equal(MSG_LEN(hid_capture[0]), payload_len);
  size_t response_offset = MIN(payload_len, sizeof(hid_capture[0].init.data));
  memcpy(response, hid_capture[0].init.data, response_offset);
  for (size_t i = 1; response_offset < payload_len; ++i) {
    const size_t copied = MIN(sizeof(hid_capture[i].cont.data), payload_len - response_offset);
    assert_int_equal(hid_capture[i].cont.seq, i - 1);
    memcpy(response + response_offset, hid_capture[i].cont.data, copied);
    response_offset += copied;
  }
  assert_memory_equal(response, payload, payload_len);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
}

static void test_ctaphid_large_ping_is_consumed_incrementally(void **state) {
  (void)state;
  assert_ctaphid_ping_round_trip(CTAPHID_STREAM_THRESHOLD);
  assert_ctaphid_ping_round_trip(CTAPHID_STREAM_THRESHOLD + 1);
  assert_ctaphid_ping_round_trip(PKE_BUFFER_SIZE);
}

static void test_ctaphid_large_rx_session_cleanup(void **state) {
  (void)state;
  const uint32_t cid = 0x12345678;
  for (int mode = 0; mode < 4; ++mode) {
    init_apdu_buffer();
    device_init();
    CTAPHID_Init(capture_hid_report);
    reset_hid_capture();
    set_test_tick(100);
    CTAPHID_FRAME frame = make_hid_init(cid, CTAPHID_PING, CTAPHID_INLINE_BUFSIZE + 1);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
    assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
    assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
    // A CCID interrupt must not acquire the session between HID fragments.
    assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), -1);
    if (mode == 0) {
      set_test_tick(1000); // RX timeout
    } else if (mode == 1) {
      frame = (CTAPHID_FRAME){.cid = cid};
      frame.cont.seq = 1; // Invalid first continuation
      assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
    } else if (mode == 2) {
      frame = make_hid_init(cid, CTAPHID_INIT, 8); // Resynchronize
      assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
    } else {
      CTAPHID_Init(capture_hid_report); // Transport reset
    }
    assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
    assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
    assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV), 0);
    assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_PIV), 0);
  }
  set_test_tick(0);
}

static void test_ccid_large_hid_request_survives_session_switch(void **state) {
  (void)state;
  for (int prior_ccid = 0; prior_ccid < 2; ++prior_ccid) {
    init_apdu_buffer();
    device_init();
    CCID_Init();
    CTAPHID_Init(capture_hid_report);
    reset_hid_capture();
    if (prior_ccid) {
      uint8_t select[] = {PC_TO_RDR_XFRBLOCK, 9, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xA4, 4, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF};
      assert_int_equal(CCID_OutEvent(select, sizeof(select)), 0);
      CCID_Loop();
      CCID_InFinished(0);
      assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CCID);
    }
    // Padding forces GetInfo through PKE without creating credentials.
    uint8_t payload[CTAPHID_INLINE_BUFSIZE + 1] = {0x04};
    CTAPHID_FRAME frame = make_hid_init(0x12345678, CTAPHID_CBOR, sizeof(payload));
    size_t offset = sizeof(frame.init.data);
    memcpy(frame.init.data, payload, offset);
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
    assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
    for (uint8_t seq = 0; offset < sizeof(payload); ++seq) {
      memset(&frame, 0, sizeof(frame));
      frame.cid = 0x12345678;
      frame.cont.seq = seq;
      size_t n = MIN(sizeof(frame.cont.data), sizeof(payload) - offset);
      memcpy(frame.cont.data, payload + offset, n);
      offset += n;
      assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
      assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
    }
    assert_true(hid_capture_count > 0);
    assert_int_equal(hid_capture[0].init.cmd, CTAPHID_CBOR);
    assert_int_equal(hid_capture[0].init.data[0], CTAP1_ERR_SUCCESS);
    assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
  }
}

static int capture_ctaphid_msg(const uint8_t *apdu, size_t apdu_len, uint8_t *response, size_t response_size,
                               size_t *response_len) {
  if (apdu_len > sizeof(((CTAPHID_FRAME *)0)->init.data)) return -1;

  hid_capture_count = 0;
  memset(hid_capture, 0, sizeof(hid_capture));
  CTAPHID_Init(capture_hid_report);

  CTAPHID_FRAME request = {0};
  request.cid = 0x12345678;
  request.init.cmd = CTAPHID_MSG;
  request.init.bcnth = (uint8_t)(apdu_len >> 8);
  request.init.bcntl = (uint8_t)apdu_len;
  memcpy(request.init.data, apdu, apdu_len);
  if (CTAPHID_OutEvent((uint8_t *)&request) != 1 || CTAPHID_Loop(0) != LOOP_SUCCESS || hid_capture_count == 0)
    return -1;

  const CTAPHID_FRAME *first = &hid_capture[0];
  const size_t total = MSG_LEN(*first);
  if (first->cid != request.cid || first->init.cmd != CTAPHID_MSG || total > response_size) return -1;

  size_t copied = MIN(total, sizeof(first->init.data));
  memcpy(response, first->init.data, copied);
  for (size_t i = 1; copied < total; ++i) {
    if (i >= hid_capture_count || hid_capture[i].cid != request.cid || hid_capture[i].cont.seq != i - 1) return -1;
    const size_t chunk = MIN(total - copied, sizeof(hid_capture[i].cont.data));
    memcpy(response + copied, hid_capture[i].cont.data, chunk);
    copied += chunk;
  }

  *response_len = total;
  return 0;
}

typedef struct {
  const uint8_t *ptr;
  size_t len;
} test_cbor_view;

static int test_cbor_read_len(const uint8_t **p, const uint8_t *end, uint8_t addl, size_t *len) {
  if (addl < 24) {
    *len = addl;
    return 0;
  }
  if (addl == 24) {
    if (*p >= end) return -1;
    *len = *(*p)++;
    return 0;
  }
  if (addl == 25) {
    if ((size_t)(end - *p) < 2) return -1;
    *len = ((size_t)(*p)[0] << 8) | (*p)[1];
    *p += 2;
    return 0;
  }
  return -1;
}

static int test_cbor_skip(const uint8_t **p, const uint8_t *end);

static int test_cbor_skip_array_or_map(const uint8_t **p, const uint8_t *end, uint8_t major, size_t len) {
  size_t items = major == 0xA0 ? len * 2 : len;
  for (size_t i = 0; i < items; ++i) {
    if (test_cbor_skip(p, end) < 0) return -1;
  }
  return 0;
}

static int test_cbor_skip(const uint8_t **p, const uint8_t *end) {
  if (*p >= end) return -1;
  uint8_t initial = *(*p)++;
  uint8_t major = initial & 0xE0;
  uint8_t addl = initial & 0x1F;
  size_t len;

  switch (major) {
  case 0x00:
  case 0x20:
    return test_cbor_read_len(p, end, addl, &len);
  case 0x40:
  case 0x60:
    if (test_cbor_read_len(p, end, addl, &len) < 0 || (size_t)(end - *p) < len) return -1;
    *p += len;
    return 0;
  case 0x80:
  case 0xA0:
    if (test_cbor_read_len(p, end, addl, &len) < 0) return -1;
    return test_cbor_skip_array_or_map(p, end, major, len);
  default:
    if (initial == 0xF4 || initial == 0xF5 || initial == 0xF6 || initial == 0xF7) return 0;
    return -1;
  }
}

static int test_cbor_map_lookup_int_key(const uint8_t *buf, size_t len, int key, test_cbor_view *value) {
  CborParser parser;
  CborValue map, item;
  if (cbor_parser_init(buf, len, 0, &parser, &map) != CborNoError || !cbor_value_is_map(&map) ||
      cbor_value_enter_container(&map, &item) != CborNoError)
    return -1;
  while (!cbor_value_at_end(&item)) {
    int64_t item_key;
    if (!cbor_value_is_integer(&item) || cbor_value_get_int64(&item, &item_key) != CborNoError ||
        cbor_value_advance(&item) != CborNoError || cbor_value_at_end(&item))
      return -1;
    const uint8_t *value_start = cbor_value_get_next_byte(&item);
    if (cbor_value_advance(&item) != CborNoError) return -1;
    if (item_key == key) {
      value->ptr = value_start;
      value->len = (size_t)(cbor_value_get_next_byte(&item) - value_start);
      return 0;
    }
  }
  return -1;
}

static int test_cbor_map_lookup_text_key(test_cbor_view map_value, const char *key, test_cbor_view *value) {
  const uint8_t *p = map_value.ptr;
  const uint8_t *end = map_value.ptr + map_value.len;
  size_t map_len;
  size_t key_len = strlen(key);

  if (p >= end || (*p & 0xE0) != 0xA0) return -1;
  if (test_cbor_read_len(&p, end, *p++ & 0x1F, &map_len) < 0) return -1;
  for (size_t i = 0; i < map_len; ++i) {
    size_t item_key_len;
    const uint8_t *item_key;
    const uint8_t *value_start;

    if (p >= end || (*p & 0xE0) != 0x60) return -1;
    if (test_cbor_read_len(&p, end, *p++ & 0x1F, &item_key_len) < 0 || (size_t)(end - p) < item_key_len) return -1;
    item_key = p;
    p += item_key_len;
    value_start = p;
    if (test_cbor_skip(&p, end) < 0) return -1;
    if (item_key_len == key_len && memcmp(item_key, key, key_len) == 0) {
      value->ptr = value_start;
      value->len = (size_t)(p - value_start);
      return 0;
    }
  }
  return -1;
}

static int test_cbor_get_bool(test_cbor_view value, bool *out) {
  if (value.len != 1) return -1;
  if (value.ptr[0] == 0xF4) {
    *out = false;
    return 0;
  }
  if (value.ptr[0] == 0xF5) {
    *out = true;
    return 0;
  }
  return -1;
}

static int test_cbor_get_byte_string(test_cbor_view value, const uint8_t **bytes, size_t *len) {
  const uint8_t *p = value.ptr;
  const uint8_t *end = value.ptr + value.len;

  if (p >= end || (*p & 0xE0) != 0x40) return -1;
  if (test_cbor_read_len(&p, end, *p++ & 0x1F, len) < 0 || (size_t)(end - p) < *len) return -1;
  *bytes = p;
  return 0;
}

static int test_cbor_get_uint(test_cbor_view value, uint64_t *out) {
  const uint8_t *p = value.ptr;
  const uint8_t *end = value.ptr + value.len;
  size_t value_len;

  if (p >= end || (*p & 0xE0) != 0x00) return -1;
  if (test_cbor_read_len(&p, end, *p++ & 0x1F, &value_len) < 0 || p != end) return -1;
  *out = value_len;
  return 0;
}

static int test_cbor_get_int(test_cbor_view value, int64_t *out) {
  CborParser parser;
  CborValue item;
  if (cbor_parser_init(value.ptr, value.len, 0, &parser, &item) != CborNoError || !cbor_value_is_integer(&item) ||
      cbor_value_get_int64(&item, out) != CborNoError || cbor_value_advance(&item) != CborNoError ||
      cbor_value_get_next_byte(&item) != value.ptr + value.len)
    return -1;
  return 0;
}

static int test_cbor_is_canonical(const uint8_t *buf, size_t len) {
  CborParser parser;
  CborValue value;

  if (cbor_parser_init(buf, len, 0, &parser, &value) != CborNoError) return -1;
  return cbor_value_validate(&value, CborValidateCanonicalFormat | CborValidateCompleteData) == CborNoError ? 0 : -1;
}

static int test_cbor_get_auth_data(const uint8_t *resp, size_t written, int auth_data_key, uint8_t *auth_data_buf,
                                   size_t auth_data_buf_len, size_t *auth_data_len) {
  test_cbor_view auth_data_value;
  const uint8_t *auth_data;
  size_t len = auth_data_buf_len;

  if (written == 0 || resp[0] != 0x00) return -1;
  if (test_cbor_map_lookup_int_key(resp + 1, written - 1, auth_data_key, &auth_data_value) < 0) return -1;
  if (test_cbor_get_byte_string(auth_data_value, &auth_data, &len) < 0) return -1;
  if (len > auth_data_buf_len || len <= 37) return -1;
  memcpy(auth_data_buf, auth_data, len);
  *auth_data_len = len;
  return 0;
}

static int test_cbor_get_auth_data_extensions(const uint8_t *resp, size_t written, int auth_data_key,
                                              uint8_t *auth_data_buf, size_t auth_data_buf_len,
                                              test_cbor_view *extension_map) {
  size_t auth_data_len;

  if (test_cbor_get_auth_data(resp, written, auth_data_key, auth_data_buf, auth_data_buf_len, &auth_data_len) < 0)
    return -1;
  if ((auth_data_buf[32] & 0x80) == 0) return -1;

  const uint8_t *auth_p = auth_data_buf + 37;
  const uint8_t *auth_end = auth_data_buf + auth_data_len;
  if (auth_data_buf[32] & 0x40) {
    auth_p += AAGUID_SIZE;
    if ((size_t)(auth_end - auth_p) < sizeof(uint16_t)) return -1;
    size_t cred_id_len = ((size_t)auth_p[0] << 8) | auth_p[1];
    auth_p += sizeof(uint16_t);
    if ((size_t)(auth_end - auth_p) < cred_id_len) return -1;
    auth_p += cred_id_len;
    if (test_cbor_skip(&auth_p, auth_end) < 0) return -1;
  }
  if (auth_p >= auth_end) return -1;
  extension_map->ptr = auth_p;
  extension_map->len = (size_t)(auth_end - auth_p);
  return 0;
}

static void assert_make_credential_auth_data_has_hmac_secret_mc(const uint8_t *resp, size_t written,
                                                                uint8_t *auth_data_buf, size_t auth_data_buf_len) {
  test_cbor_view extension_map, hmac_secret_value, hmac_secret_mc_value;
  const uint8_t *hmac_secret_mc;
  size_t hmac_secret_mc_len;
  bool hmac_secret;

  assert_int_equal(test_cbor_get_auth_data_extensions(resp, written, MC_RESP_AUTH_DATA, auth_data_buf,
                                                      auth_data_buf_len, &extension_map),
                   0);
  assert_true((auth_data_buf[32] & 0x40) != 0);
  assert_int_equal(test_cbor_map_lookup_text_key(extension_map, "hmac-secret", &hmac_secret_value), 0);
  assert_int_equal(test_cbor_get_bool(hmac_secret_value, &hmac_secret), 0);
  assert_true(hmac_secret);
  assert_int_equal(test_cbor_map_lookup_text_key(extension_map, "hmac-secret-mc", &hmac_secret_mc_value), 0);
  assert_int_equal(test_cbor_get_byte_string(hmac_secret_mc_value, &hmac_secret_mc, &hmac_secret_mc_len), 0);
  assert_int_equal(hmac_secret_mc_len, HMAC_SECRET_SALT_SIZE);
}

static void test_input_chaining(void **state) {
  (void)state;

  uint8_t c_buf[1024], total_buf[2048];
  uint8_t data[] = {0x74, 0x05, 0x21, 0x06, 0x00, 0x01, 0x02};
  CAPDU C = {.data = c_buf};
  CAPDU_CHAINING CC = {.capdu.data = total_buf, .in_chaining = 0};

  // test no chaining
  C.cla = 0x80;
  C.ins = 0x00;
  C.p1 = 0x01;
  C.p2 = 0xFF;
  C.lc = sizeof(data);
  memcpy(C.data, data, C.lc);
  int ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 0);

  // test normal chaining
  C.cla = 0x90;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_NOT_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 1);
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_NOT_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 1);
  C.cla = 0x80;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 0);
  assert_int_equal(CC.capdu.lc, sizeof(data) * 3);

  // test abnormal chaining 1
  C.cla = 0x90;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_NOT_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 1);
  C.ins = 0x20;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_NOT_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 1);
  C.cla = 0x80;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 0);
  assert_int_equal(CC.capdu.lc, sizeof(data) * 2);

  // test abnormal chaining 2
  C.cla = 0x90;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_NOT_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 1);
  C.cla = 0x80;
  C.ins = 0x10;
  ret = apdu_input(&CC, &C);
  assert_int_equal(ret, APDU_CHAINING_LAST_BLOCK);
  assert_int_equal(CC.in_chaining, 0);
  assert_int_equal(CC.capdu.lc, sizeof(data) * 1);
}

static void test_output_chaining(void **state) {
  (void)state;

  uint8_t r_buf[1024], total_buf[2048];
  RAPDU R = {.data = r_buf, .len = 254};
  RAPDU_CHAINING RC = {.rapdu.data = total_buf, .rapdu.len = 512, .rapdu.sw = 0x9000, .sent = 0};

  int ret = apdu_output(&RC, &R);
  assert_int_equal(ret, 0);
  assert_int_equal(R.len, 254);
  assert_int_equal(R.sw, 0x61FF);

  ret = apdu_output(&RC, &R);
  assert_int_equal(ret, 0);
  assert_int_equal(R.len, 254);
  assert_int_equal(R.sw, 0x6104);

  ret = apdu_output(&RC, &R);
  assert_int_equal(ret, 0);
  assert_int_equal(R.len, 4);
  assert_int_equal(R.sw, 0x9000);
}

static void test_acquire_apdu_interface_releases_session_on_buffer_conflict(void **state) {
  (void)state;

  init_apdu_buffer();
  device_init();

  assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_CCID), 0);
  assert_int_equal(acquire_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID), -1);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
  assert_int_equal(release_apdu_buffer(BUFFER_OWNER_CCID), 0);
}

static void test_ccid_le32_wire_encoding(void **state) {
  (void)state;

  uint8_t encoded[4];
  static const uint8_t expected[] = {0x12, 0x34, 0x56, 0x78};
  ccid_put_le32(encoded, 0x78563412u);
  assert_memory_equal(encoded, expected, sizeof(expected));
  assert_int_equal(ccid_get_le32(encoded), 0x78563412u);

  assert_int_equal(offsetof(ccid_bulkout_data_t, dwLength), 1);
  assert_int_equal(sizeof(ccid_bulkout_data_t), CCID_CMD_HEADER_SIZE);
  assert_int_equal(offsetof(ccid_bulkin_data_t, dwLength), 1);
  assert_int_equal(offsetof(ccid_bulkin_data_t, abData), CCID_CMD_HEADER_SIZE);
  assert_int_equal(offsetof(ccid_bulkin_short_t, dwLength), 1);
  assert_int_equal(offsetof(ccid_bulkin_short_t, abData), CCID_CMD_HEADER_SIZE);
  assert_int_equal(offsetof(empty_ccid_bulkin_data_t, dwLength), 1);
  assert_int_equal(sizeof(empty_ccid_bulkin_data_t), CCID_CMD_HEADER_SIZE);
}

// Literal wire headers include failed status for unsupported commands and absent slots.
static void test_ccid_response_headers(void **state) {
  (void)state;
  static const uint8_t cases[][7] = {
      // request, slot, response, payload length, status, error, specific
      {0x62, 0, 0x80, 17, 0x00, 0x81, 0}, {0x63, 0, 0x81, 0, 0x01, 0x81, 0}, {0x65, 0, 0x81, 0, 0x01, 0x81, 0},
      {0x6C, 0, 0x82, 7, 0x01, 0x81, 1},  {0x6D, 0, 0x82, 0, 0x41, 0x00, 1}, {0x61, 0, 0x82, 0, 0x41, 0x00, 1},
      {0x6B, 0, 0x83, 0, 0x41, 0x00, 0},  {0x69, 0, 0x80, 0, 0x41, 0x00, 0}, {0x72, 0, 0x81, 0, 0x41, 0x00, 0},
      {0xFF, 0, 0x81, 0, 0x41, 0x00, 0}, {0xFF, 1, 0x81, 0, 0x42, 0x05, 0},
      {0x65, 1, 0x81, 0, 0x42, 0x05, 0},  {0x6C, 1, 0x82, 0, 0x42, 0x05, 1}, {0x62, 1, 0x80, 0, 0x42, 0x05, 0},
  };
  const uint8_t previous_state = usb_device.dev_state;
  init_apdu_buffer();
  device_init();
  USBD_CCID_Init(&usb_device);
  // Keep one session: unsupported replies must not inherit preceding success.
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    const uint8_t *c = cases[i];
    usb_device.dev_state = USBD_STATE_CONFIGURED;
    EPType *in = dummy_get_ep_by_addr(EP_IN(ccid));
    in->maxpacket = 64;
    uint8_t request[] = {c[0], 0, 0, 0, 0, c[1], 0x37, 0, 0, 0};
    uint8_t expected[] = {c[2], c[3], 0, 0, 0, c[1], 0x37, c[4], c[5], c[6]};
    assert_int_equal(CCID_OutEvent(request, sizeof(request)), 0);
    CCID_Loop();
    assert_non_null(in->xfer_buff);
    const uint8_t *response = in->xfer_buff - (10 + c[3]);
    assert_memory_equal(response, expected, sizeof(expected));
    if (c[0] == 0x6C && c[1] == 0) {
      const uint8_t params[] = {0x11, 0x10, 0, 0x15, 0, 0xFE, 0};
      assert_memory_equal(response + 10, params, sizeof(params));
    }
    USBD_CCID_DataIn(&usb_device);
  }
  usb_device.dev_state = previous_state;
}

static void test_hid_setup_descriptors_and_errors(void **state) {
  (void)state;
  uint8_t (*const setup[])(USBD_HandleTypeDef *, USBD_SetupReqTypedef *) = {
      USBD_CTAPHID_Setup,
      USBD_KBDHID_Setup,
  };
  const uint8_t report_lengths[] = {34, 87};
  for (size_t i = 0; i < 2; ++i) {
    EPType *in = dummy_get_ep_by_addr(0x80);
    in->maxpacket = 128;
    USBD_SetupReqTypedef req = {.bmRequest = 0x81, .bRequest = 6, .wValue = 0x2100, .wLength = 255};
    const uint8_t expected[] = {9, 0x21, 0x11, 1, 0, 1, 0x22, report_lengths[i], 0};
    assert_int_equal(setup[i](&usb_device, &req), USBD_OK);
    assert_int_equal(usb_device.ep0_in.total_length, sizeof(expected));
    assert_memory_equal(in->xfer_buff - sizeof(expected), expected, sizeof(expected));
    req.wValue = 0x2200;
    assert_int_equal(setup[i](&usb_device, &req), USBD_OK);
    assert_int_equal(usb_device.ep0_in.total_length, report_lengths[i]);
    uint8_t prefix[4];
    memcpy(prefix, in->xfer_buff - report_lengths[i], sizeof(prefix));
    req.wLength = sizeof(prefix);
    assert_int_equal(setup[i](&usb_device, &req), USBD_OK);
    assert_int_equal(usb_device.ep0_in.total_length, sizeof(prefix));
    assert_memory_equal(in->xfer_buff - sizeof(prefix), prefix, sizeof(prefix));
    req.bmRequest = 0x21;
    req.bRequest = 0x0A;
    req.wValue = 0x1200;
    assert_int_equal(setup[i](&usb_device, &req), USBD_OK);
    req.bRequest = 0xFF;
    assert_int_equal(setup[i](&usb_device, &req), USBD_FAIL);
    assert_true(USBD_LL_IsStallEP(&usb_device, 0x80));
    USBD_LL_ClearStallEP(&usb_device, 0x80);
    USBD_LL_ClearStallEP(&usb_device, 0);
  }
}

static void test_ccid_power_on_does_not_steal_ctaphid_session(void **state) {
  (void)state;

  static const uint8_t power_on[] = {
      PC_TO_RDR_ICCPOWERON, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  };
  static const uint8_t power_off[] = {
      PC_TO_RDR_ICCPOWEROFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
  };

  init_apdu_buffer();
  device_init();
  CCID_Init();
  uint8_t aid[] = {0xF0, 0x43, 0x41, 0x4E, 0x4F, 0x46, 0x49, 0x44}, response[16];
  CAPDU capdu = {.ins = 0xA4, .p1 = 4, .lc = sizeof(aid), .le = sizeof(response), .data = aid};
  RAPDU rapdu = {.data = response};
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), 0);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_CTAPHID), 0);

  assert_int_equal(CCID_OutEvent((uint8_t *)power_on, sizeof(power_on)), 0);
  CCID_Loop();
  CCID_InFinished(0);

  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);

  assert_int_equal(CCID_OutEvent((uint8_t *)power_off, sizeof(power_off)), 0);
  CCID_Loop();

  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(release_apdu_buffer(BUFFER_OWNER_CTAPHID), 0);
  // Both refused resets must leave the selected application intact.
  capdu = (CAPDU){.ins = 3, .le = sizeof(response), .data = aid};
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 6);
  assert_memory_equal(rapdu.data, "U2F_V2", 6);
  device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
}

static void test_ccid_slot_reset_clears_selection(void **state) {
  (void)state;
  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xF0, 0x43, 0x41, 0x4E, 0x4F, 0x46, 0x49, 0x44, 0x00,
  };
  static const uint8_t version[] = {0x00, 0x03, 0x00, 0x00, 0x00};
  static const uint8_t reset_commands[] = {PC_TO_RDR_ICCPOWERON, PC_TO_RDR_ICCPOWEROFF};
  uint8_t c_buf[16], r_buf[16];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  for (unsigned owned = 0; owned < 2; ++owned) {
    for (size_t i = 0; i < sizeof(reset_commands); ++i) {
      init_apdu_buffer();
      device_init();
      CCID_Init();
      if (owned) assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);
      assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
      process_apdu(&capdu, &rapdu);
      assert_int_equal(rapdu.sw, SW_NO_ERROR);

      uint8_t request[10] = {reset_commands[i], 0, 0, 0, 0, 0, 1, 0, 0, 0};
      assert_int_equal(CCID_OutEvent(request, sizeof(request)), 0);
      CCID_Loop();
      CCID_InFinished(0);
      assert_int_equal(build_capdu(&capdu, version, sizeof(version)), 0);
      process_apdu(&capdu, &rapdu);
      assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
      assert_int_equal(rapdu.len, 0);

      assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
      process_apdu(&capdu, &rapdu);
      assert_int_equal(rapdu.sw, SW_NO_ERROR);
      assert_int_equal(build_capdu(&capdu, version, sizeof(version)), 0);
      process_apdu(&capdu, &rapdu);
      assert_int_equal(rapdu.sw, SW_NO_ERROR);
      assert_int_equal(rapdu.len, 6);
      assert_memory_equal(rapdu.data, "U2F_V2", 6);
    }
  }
}

static void test_ccid_slot_status_survives_ctaphid_release(void **state) {
  (void)state;
  uint8_t request[] = {PC_TO_RDR_GETSLOTSTATUS, 0, 0, 0, 0, 0, 0x37, 0, 0, 0};
  const uint8_t previous_state = usb_device.dev_state;
  init_apdu_buffer();
  device_init();
  USBD_CCID_Init(&usb_device);
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  EPType *in = dummy_get_ep_by_addr(EP_IN(ccid));
  in->maxpacket = 64;
  in->xfer_buff = NULL;

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), 0);
  // A USB interrupt queues the host's presence poll just before CTAP finishes.
  assert_int_equal(CCID_OutEvent(request, sizeof(request)), 0);
  device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  CCID_Loop();

  assert_non_null(in->xfer_buff);
  const uint8_t *response = in->xfer_buff - CCID_CMD_HEADER_SIZE;
  assert_int_equal(response[0], RDR_TO_PC_SLOTSTATUS);
  assert_int_equal(response[6], 0x37);
  assert_int_equal(response[7], BM_ICC_PRESENT_INACTIVE);
  assert_int_equal(response[8], SLOT_NO_ERROR);
  USBD_CCID_DataIn(&usb_device);
  usb_device.dev_state = previous_state;
}

static void test_ctaphid_wait_services_ccid_without_applet_access(void **state) {
  (void)state;
  uint8_t request[] = {PC_TO_RDR_GETSLOTSTATUS, 0, 0, 0, 0, 0, 0x38, 0, 0, 0};
  const uint8_t previous_state = usb_device.dev_state;
  init_apdu_buffer();
  device_init();
  CTAPHID_Init(capture_hid_report);
  USBD_CCID_Init(&usb_device);
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  EPType *in = dummy_get_ep_by_addr(EP_IN(ccid));
  in->maxpacket = 64;
  in->xfer_buff = NULL;
  assert_int_equal(acquire_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID), 0);
  shared_io_buffer[0] = 0xA5;
  applet_session_scratch.buffer[0] = 0x5A;

  assert_int_equal(CCID_OutEvent(request, sizeof(request)), 0);
  assert_int_equal(CTAPHID_Loop(1), LOOP_SUCCESS);
  assert_non_null(in->xfer_buff);
  const uint8_t *response = in->xfer_buff - CCID_CMD_HEADER_SIZE;
  assert_int_equal(response[0], RDR_TO_PC_SLOTSTATUS);
  assert_int_equal(response[6], 0x38);
  assert_int_equal(response[7], BM_ICC_PRESENT_INACTIVE);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(shared_io_buffer[0], 0xA5);
  assert_int_equal(applet_session_scratch.buffer[0], 0x5A);
  USBD_CCID_DataIn(&usb_device);

  static const uint8_t commands[] = {PC_TO_RDR_ICCPOWERON, PC_TO_RDR_ICCPOWEROFF};
  for (size_t i = 0; i < sizeof(commands); ++i) {
    request[0] = commands[i];
    in->xfer_buff = NULL;
    assert_int_equal(CCID_OutEvent(request, sizeof(request)), 0);
    assert_int_equal(CTAPHID_Loop(1), LOOP_SUCCESS);
    assert_non_null(in->xfer_buff);
    response = in->xfer_buff - CCID_CMD_HEADER_SIZE;
    assert_int_equal(response[0], i == 0 ? RDR_TO_PC_DATABLOCK : RDR_TO_PC_SLOTSTATUS);
    assert_int_equal(response[6], 0x38);
    assert_int_equal(response[7], BM_COMMAND_STATUS_FAILED | BM_ICC_PRESENT_INACTIVE);
    assert_int_equal(response[8], SLOTERROR_CMD_SLOT_BUSY);
    assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
    assert_int_equal(shared_io_buffer[0], 0xA5);
    assert_int_equal(applet_session_scratch.buffer[0], 0x5A);
    USBD_CCID_DataIn(&usb_device);
  }

  uint8_t select_piv[] = {
      PC_TO_RDR_XFRBLOCK, 13, 0, 0, 0, 0, 0x39, 0, 0, 0, 0, 0xA4, 4, 0, 8, 0xA0, 0, 0, 3, 8, 0, 0, 0x10};
  in->xfer_buff = NULL;
  assert_int_equal(CCID_OutEvent(select_piv, sizeof(select_piv)), 0);
  assert_int_equal(CTAPHID_Loop(1), LOOP_SUCCESS);
  assert_non_null(in->xfer_buff);
  response = in->xfer_buff - (CCID_CMD_HEADER_SIZE + 2);
  assert_int_equal(response[0], RDR_TO_PC_DATABLOCK);
  assert_int_equal(response[6], 0x39);
  assert_int_equal(response[7], BM_ICC_PRESENT_INACTIVE);
  assert_memory_equal(response + CCID_CMD_HEADER_SIZE, "\x64\x00", 2);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(shared_io_buffer[0], 0xA5);
  assert_int_equal(applet_session_scratch.buffer[0], 0x5A);
  USBD_CCID_DataIn(&usb_device);
  release_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID);
  CCID_Init();
  usb_device.dev_state = previous_state;
}

static void test_ccid_refused_apdu_survives_ctaphid_release(void **state) {
  (void)state;
  uint8_t select_piv[] = {
      PC_TO_RDR_XFRBLOCK, 13, 0, 0, 0, 0, 0x3A, 0, 0, 0, 0, 0xA4, 4, 0, 8, 0xA0, 0, 0, 3, 8, 0, 0, 0x10};
  const uint8_t previous_state = usb_device.dev_state;
  for (unsigned fragmented = 0; fragmented < 2; ++fragmented) {
    init_apdu_buffer();
    device_init();
    USBD_CCID_Init(&usb_device);
    usb_device.dev_state = USBD_STATE_CONFIGURED;
    EPType *in = dummy_get_ep_by_addr(EP_IN(ccid));
    in->maxpacket = 64;
    in->xfer_buff = NULL;
    assert_int_equal(acquire_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID), 0);
    const uint8_t first_len = fragmented ? 12 : sizeof(select_piv);
    assert_int_equal(CCID_OutEvent(select_piv, first_len), 0);
    release_apdu_interface(DEVICE_APPLET_SESSION_CTAPHID, BUFFER_OWNER_CTAPHID);
    if (fragmented) {
      CCID_Loop();
      assert_null(in->xfer_buff); // Must drain the whole request before replying.
      assert_int_equal(CCID_OutEvent(select_piv + first_len, sizeof(select_piv) - first_len), 0);
    }
    CCID_Loop();
    assert_non_null(in->xfer_buff);
    const uint8_t *response = in->xfer_buff - (CCID_CMD_HEADER_SIZE + 2);
    assert_int_equal(response[0], RDR_TO_PC_DATABLOCK);
    assert_int_equal(response[6], 0x3A);
    assert_memory_equal(response + CCID_CMD_HEADER_SIZE, "\x64\x00", 2);
    USBD_CCID_DataIn(&usb_device);
  }
  usb_device.dev_state = previous_state;
}

static void test_ccid_rejects_reentrant_command_until_response_finishes(void **state) {
  (void)state;

  static const uint8_t first[] = {
      PC_TO_RDR_XFRBLOCK,
      0x0D,
      0x00,
      0x00,
      0x00,
      0x00,
      0x11,
      0x00,
      0x00,
      0x00,
      0x00,
      0xA4,
      0x04,
      0x00,
      0x08,
      0xA0,
      0x00,
      0x00,
      0x03,
      0x08,
      0x00,
      0x00,
      0x10,
  };
  static const uint8_t second[] = {
      PC_TO_RDR_XFRBLOCK,
      0x0D,
      0x00,
      0x00,
      0x00,
      0x00,
      0x22,
      0x00,
      0x00,
      0x00,
      0x00,
      0xA4,
      0x04,
      0x00,
      0x08,
      0xA0,
      0x00,
      0x00,
      0x03,
      0x08,
      0x00,
      0x00,
      0x01,
  };
  const uint8_t *first_apdu = first + CCID_CMD_HEADER_SIZE;
  const uint8_t *second_apdu = second + CCID_CMD_HEADER_SIZE;

  init_apdu_buffer();
  device_init();
  USBD_CCID_Init(&usb_device);
  const uint8_t previous_state = usb_device.dev_state;
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  EPType *in = dummy_get_ep_by_addr(EP_IN(ccid));
  in->maxpacket = 64;

  assert_int_equal(CCID_OutEvent((uint8_t *)first, sizeof(first)), 0);
  assert_memory_equal(shared_io_buffer, first_apdu, sizeof(first) - CCID_CMD_HEADER_SIZE);

  // The rejection gets its own header and never takes the APDU buffer.
  assert_int_equal(CCID_OutEvent((uint8_t *)second, sizeof(second)), 0);
  assert_memory_equal(shared_io_buffer, first_apdu, sizeof(first) - CCID_CMD_HEADER_SIZE);

  CCID_Loop();
  assert_int_equal(bulkin_data.bSeq, 0x11);
  ccid_bulkin_data_t first_response;
  memcpy(&first_response, &bulkin_data, sizeof(first_response));

  assert_int_equal(CCID_OutEvent((uint8_t *)second, sizeof(second)), USBD_BUSY);
  assert_memory_equal(&bulkin_data, &first_response, sizeof(first_response));

  USBD_CCID_DataIn(&usb_device);
  CCID_Loop();
  const uint8_t *response = in->xfer_buff - CCID_CMD_HEADER_SIZE;
  assert_int_equal(response[0], RDR_TO_PC_DATABLOCK);
  assert_int_equal(response[6], 0x22);
  assert_int_equal(response[7] & ~BM_ICC_STATUS_MASK, BM_COMMAND_STATUS_FAILED);
  assert_int_equal(response[8], SLOTERROR_CMD_SLOT_BUSY);
  assert_int_equal(ccid_get_le32(response + 1), 0);
  USBD_CCID_DataIn(&usb_device);
  assert_int_equal(CCID_OutEvent((uint8_t *)second, sizeof(second)), 0);
  assert_memory_equal(shared_io_buffer, second_apdu, sizeof(second) - CCID_CMD_HEADER_SIZE);
  CCID_Loop();
  assert_int_equal(bulkin_data.bSeq, 0x22);
  USBD_CCID_DataIn(&usb_device);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  usb_device.dev_state = previous_state;
}

static void test_ccid_power_on_preempts_idle_webusb_session(void **state) {
  (void)state;

  static const uint8_t power_on[] = {
      PC_TO_RDR_ICCPOWERON, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  };

  init_apdu_buffer();
  device_init();
  CCID_Init();

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_WEBUSB), 0);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_WEBUSB);

  assert_int_equal(CCID_OutEvent((uint8_t *)power_on, sizeof(power_on)), 0);
  CCID_Loop();

  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
}

static uint32_t observed_streaming_le;

static int record_streaming_capdu_le(const CAPDU *capdu, RAPDU *rapdu) {
  observed_streaming_le = capdu->le;
  rapdu->len = 0;
  rapdu->sw = SW_NO_ERROR;
  return 0;
}

static void test_streaming_message_preserves_original_le_for_handler(void **state) {
  (void)state;

  static const uint8_t read_binary_extended[] = {
      0x00, 0xB0, 0x00, 0x00, 0x00, 0x04, 0x01,
  };

  uint8_t c_buf[16], r_buf[16];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  RAPDU_CHAINING rapdu_chaining = {.rapdu.data = r_buf};

  observed_streaming_le = 0;

  assert_int_equal(build_capdu(&capdu, read_binary_extended, sizeof(read_binary_extended)), 0);
  assert_int_equal(capdu.le, 0x0401);
  assert_int_equal(
      apdu_process_streaming_message(&rapdu_chaining, &capdu, &rapdu, 0, APDU_BUFFER_SIZE, record_streaming_capdu_le),
      0);
  assert_int_equal(observed_streaming_le, 0x0401);
}

static void test_pke_buffer_fallback_for_ctap(void **state) {
  (void)state;

  assert_true(pke_buffer_size() >= CTAP_MAX_REQUEST_SIZE);
  assert_int_equal(pke_buffer_clear(), 0);

  static const uint8_t payload[] = {
      0x01, 0xA6, 0x01, 0x58, 0x20, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62,
  };
  uint8_t out[sizeof(payload)];
  uint8_t zero[sizeof(payload)] = {0};

  assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_CTAP), 0);
  assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_CTAP), 0);
  assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV), -1);
  assert_int_equal(pke_buffer_write(0, payload, sizeof(payload)), 0);
  assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_CTAP), 0);

  memset(out, 0, sizeof(out));
  assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_CTAP), 0);
  assert_int_equal(pke_buffer_read(0, out, sizeof(out)), 0);
  assert_memory_equal(out, payload, sizeof(payload));
  assert_int_equal(pke_buffer_clear(), 0);
  memset(out, 0xA5, sizeof(out));
  assert_int_equal(pke_buffer_read(0, out, sizeof(out)), 0);
  assert_memory_equal(out, zero, sizeof(out));
  assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_CTAP), 0);
}

static void test_fido_chained_make_credential_nfc(void **state) {
  (void)state;

  static const uint8_t fido_private_key[PRI_KEY_SIZE] = {1};
  static const uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
  };
  static const uint8_t mc_part1[] = {
      0x90, 0x10, 0x80, 0x00, 0xFA, 0x01, 0xA6, 0x01, 0x58, 0x20, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
      0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63,
      0x64, 0x65, 0x66, 0x30, 0x02, 0xA2, 0x62, 0x69, 0x64, 0x6B, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x6F,
      0x72, 0x67, 0x64, 0x6E, 0x61, 0x6D, 0x65, 0x69, 0x45, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x52, 0x50, 0x03, 0xA4,
      0x62, 0x69, 0x64, 0x58, 0x20, 0xF2, 0x0F, 0x6B, 0x47, 0xCB, 0x6E, 0xA1, 0x3C, 0x3E, 0xA4, 0x28, 0xE2, 0x4D, 0xF7,
      0x6B, 0x65, 0x8E, 0x8C, 0x7F, 0x3B, 0x39, 0x4E, 0x29, 0x3B, 0x44, 0x7D, 0xA3, 0x79, 0xB5, 0x7B, 0x78, 0x98, 0x64,
      0x69, 0x63, 0x6F, 0x6E, 0x78, 0x1F, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x77,
      0x33, 0x2E, 0x6F, 0x72, 0x67, 0x2F, 0x54, 0x52, 0x2F, 0x77, 0x65, 0x62, 0x61, 0x75, 0x74, 0x68, 0x6E, 0x2F, 0x64,
      0x6E, 0x61, 0x6D, 0x65, 0x74, 0x42, 0x72, 0x61, 0x6E, 0x61, 0x20, 0x44, 0x61, 0x63, 0x79, 0x20, 0x52, 0x6F, 0x73,
      0x65, 0x6D, 0x61, 0x72, 0x69, 0x61, 0x6B, 0x64, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x4E, 0x61, 0x6D, 0x65, 0x78,
      0x1E, 0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x65, 0x64, 0x20, 0x42, 0x72, 0x61, 0x6E, 0x61, 0x20, 0x44, 0x61,
      0x63, 0x79, 0x20, 0x52, 0x6F, 0x73, 0x65, 0x6D, 0x61, 0x72, 0x69, 0x61, 0x04, 0x81, 0xA2, 0x63, 0x61, 0x6C, 0x67,
      0x26, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6A, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, 0x2D, 0x6B, 0x65, 0x79, 0x06, 0xA1,
      0x6B, 0x68, 0x6D, 0x61, 0x63, 0x2D, 0x73, 0x65,
  };
  static const uint8_t mc_part2[] = {
      0x80, 0x10, 0x80, 0x00, 0x0B, 0x63, 0x72, 0x65, 0x74, 0xF5, 0x07, 0xA1, 0x62, 0x72, 0x6B, 0xF5, 0x00,
  };

  uint8_t c_buf[512], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  assert_int_equal(write_attr(CTAP_CERT_FILE, KEY_ATTR, fido_private_key, sizeof(fido_private_key)), 0);
  assert_int_equal(write_file(CTAP_CERT_FILE, cert, 0, sizeof(cert), 1), 0);
  set_nfc_state(1);

  assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, mc_part1, sizeof(mc_part1)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 0);

  assert_int_equal(build_capdu(&capdu, mc_part2, sizeof(mc_part2)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  // Match 7644370f: CTAP2 exposes ISO 7816 response chaining to the NFC
  // reader. The reader must issue 00 C0 GET RESPONSE to fetch later chunks.
  assert_int_equal(rapdu.sw & 0xFF00, 0x6100);
  assert_true(rapdu.len > 0);
  assert_int_equal(rapdu.data[0], 0x00);
  assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV), 0);
  assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_PIV), 0);

  uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};
  size_t total = rapdu.len;
  while (rapdu.sw != SW_NO_ERROR) {
    assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
    process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
    assert_true(rapdu.sw == SW_NO_ERROR || (rapdu.sw & 0xFF00) == 0x6100);
    total += rapdu.len;
  }
  assert_true(total > 1);

  ctap_poweroff();
  set_nfc_state(0);
}

static void test_fido_ctap1_register_nfc(void **state) {
  (void)state;

  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
  };
  static const uint8_t register_apdu[] = {
      0x00, 0x01, 0x00, 0x00, 0x40, 0xE0, 0x78, 0xA7, 0xB2, 0xCA, 0xC4, 0x1D, 0xDC, 0x13, 0x14, 0x72, 0x90, 0x76,
      0xB6, 0xDF, 0xC1, 0xCD, 0x53, 0x45, 0x50, 0xFE, 0x0A, 0x78, 0xB8, 0x28, 0x5D, 0x8F, 0x06, 0xEC, 0x37, 0xC9,
      0xBD, 0xBF, 0xAB, 0xC3, 0x74, 0x32, 0x95, 0x8B, 0x06, 0x33, 0x60, 0xD3, 0xAD, 0x64, 0x61, 0xC9, 0xC4, 0x73,
      0x5A, 0xE7, 0xF8, 0xED, 0xD4, 0x65, 0x92, 0xA5, 0xE0, 0xF0, 0x14, 0x52, 0xB2, 0xE4, 0xB5, 0x00,
  };

  uint8_t c_buf[512], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  set_nfc_state(1);

  assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, register_apdu, sizeof(register_apdu)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_true(rapdu.len > 0);
  assert_int_equal(rapdu.data[0], 0x05);

  uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};
  size_t total = rapdu.len;
  unsigned int rounds = 0;
  while (rapdu.sw != SW_NO_ERROR) {
    assert_int_equal(rapdu.sw & 0xFF00, 0x6100);
    assert_true(++rounds < 64);
    assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
    process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
    total += rapdu.len;
  }

  assert_true(total > 67);
}

static void test_large_blob_noncanonical_string_offset(void **state) {
  (void)state;

  // Map {2: h'000102...10', 3: 0, 4: 17}; the byte string uses a non-canonical
  // uint16 length header, so its payload starts at offset 5 rather than 3.
  static const uint8_t request[] = {0xA3, 0x02, 0x59, 0x00, 0x11, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x03, 0x00, 0x04, 0x11};
  CborParser parser;
  CTAP_large_blobs large_blobs;

  assert_int_equal(parse_large_blobs(&parser, &large_blobs, request, sizeof(request)), 0);
  assert_int_equal(large_blobs.set_len, 17);
  assert_int_equal(large_blobs.set_offset, 5);
  for (size_t i = 0; i < large_blobs.set_len; ++i) {
    assert_int_equal(request[large_blobs.set_offset + i], i);
  }
}

static void test_applet_session_tick_wraparound(void **state) {
  (void)state;

  testmode_set_initial_ticks(0);
  const uint32_t raw_ticks = device_get_tick();
  testmode_set_initial_ticks(raw_ticks - (UINT32_MAX - 1000u));
  device_init();

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CCID);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);

  testmode_set_initial_ticks(0);
  testmode_set_initial_ticks(device_get_tick());
}

static void test_pin_uv_auth_token_timer_wraparound(void **state) {
  (void)state;

  static const uint8_t msg[] = {0x01, 0x02, 0x03};
  uint8_t sig[PIN_AUTH_SIZE_P1];

  set_test_tick(UINT32_MAX - 10000u);
  cp_reset_pin_uv_auth_token();
  cp_begin_using_uv_auth_token(false);
  cp_test_authenticate_pin_token(msg, sizeof(msg), sig, 1);

  set_test_tick(UINT32_MAX - 5000u);
  assert_true(cp_verify_pin_token(msg, sizeof(msg), sig, 1));
  set_test_tick(10000u);
  assert_true(cp_verify_pin_token(msg, sizeof(msg), sig, 1));
  set_test_tick(40001u);
  assert_false(cp_verify_pin_token(msg, sizeof(msg), sig, 1));

  set_test_tick(0);
}

static void test_pin_uv_auth_token_invalid_auth_does_not_refresh_timer(void **state) {
  (void)state;

  static const uint8_t msg[] = {0x04, 0x05, 0x06};
  uint8_t sig[PIN_AUTH_SIZE_P1];
  uint8_t invalid_sig[PIN_AUTH_SIZE_P1] = {0};

  set_test_tick(100000u);
  cp_reset_pin_uv_auth_token();
  cp_begin_using_uv_auth_token(false);
  cp_test_authenticate_pin_token(msg, sizeof(msg), sig, 1);

  set_test_tick(120000u);
  assert_false(cp_verify_pin_token(msg, sizeof(msg), invalid_sig, 1));
  set_test_tick(130001u);
  assert_false(cp_verify_pin_token(msg, sizeof(msg), sig, 1));

  set_test_tick(0);
}

static void test_pin_uv_auth_token_max_lifetime(void **state) {
  (void)state;

  static const uint8_t msg[] = {0x07, 0x08, 0x09};
  uint8_t sig[PIN_AUTH_SIZE_P1];

  set_test_tick(0);
  cp_reset_pin_uv_auth_token();
  cp_begin_using_uv_auth_token(false);
  cp_test_authenticate_pin_token(msg, sizeof(msg), sig, 1);

  for (uint32_t tick = 29000u; tick < 600000u; tick += 29000u) {
    set_test_tick(tick);
    assert_true(cp_verify_pin_token(msg, sizeof(msg), sig, 1));
  }
  set_test_tick(600000u);
  assert_false(cp_verify_pin_token(msg, sizeof(msg), sig, 1));

  set_test_tick(0);
}

static void test_fido_ctap1_register_rejects_missing_attestation_key(void **state) {
  (void)state;

  static const uint8_t private_key[PRI_KEY_SIZE] = {1};
  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
  };
  static const uint8_t register_apdu[] = {
      0x00, 0x01, 0x00, 0x00, 0x40, 0xE0, 0x78, 0xA7, 0xB2, 0xCA, 0xC4, 0x1D, 0xDC, 0x13, 0x14, 0x72, 0x90, 0x76,
      0xB6, 0xDF, 0xC1, 0xCD, 0x53, 0x45, 0x50, 0xFE, 0x0A, 0x78, 0xB8, 0x28, 0x5D, 0x8F, 0x06, 0xEC, 0x37, 0xC9,
      0xBD, 0xBF, 0xAB, 0xC3, 0x74, 0x32, 0x95, 0x8B, 0x06, 0x33, 0x60, 0xD3, 0xAD, 0x64, 0x61, 0xC9, 0xC4, 0x73,
      0x5A, 0xE7, 0xF8, 0xED, 0xD4, 0x65, 0x92, 0xA5, 0xE0, 0xF0, 0x14, 0x52, 0xB2, 0xE4, 0xB5, 0x00,
  };

  uint8_t c_buf[512], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  set_nfc_state(1);
  assert_int_equal(remove_attr(CTAP_CERT_FILE, KEY_ATTR), 0);

  assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, register_apdu, sizeof(register_apdu)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_UNABLE_TO_PROCESS);
  assert_int_equal(rapdu.len, 0);
  assert_false(apdu_response_source_active());

  assert_int_equal(write_attr(CTAP_CERT_FILE, KEY_ATTR, private_key, sizeof(private_key)), 0);
  set_nfc_state(0);
}

static void test_fido_reset_nfc_bypasses_user_presence(void **state) {
  (void)state;

  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
  };
  static const uint8_t reset_apdu[] = {
      0x80, 0x10, 0x80, 0x00, 0x01, 0x07, 0x00,
  };

  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  testmode_set_initial_ticks(0);
  testmode_set_initial_ticks(device_get_tick());
  set_nfc_state(1);

  CTAP_sm2_attr saved_sm2, actual_sm2;
  const CTAP_sm2_attr custom_sm2 = {.curve_id = -65537, .algo_id = -65538};
  assert_int_equal(ctap_platform_sm2_config_read(&saved_sm2, sizeof(saved_sm2)), 0);
  uint8_t config_wire[CTAP_SM2_CONFIG_WIRE_SIZE];
  encode_sm2_config(config_wire, &custom_sm2);
  CAPDU config_capdu = {.data = config_wire, .lc = sizeof(config_wire)};
  assert_int_equal(ctap_write_sm2_config(&config_capdu, &rapdu), 0);

  assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, reset_apdu, sizeof(reset_apdu)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);

  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 1);
  assert_int_equal(rapdu.data[0], 0x00);

  assert_int_equal(ctap_platform_sm2_config_read(&actual_sm2, sizeof(actual_sm2)), 0);
  assert_memory_equal(&actual_sm2, &custom_sm2, sizeof(actual_sm2));
  encode_sm2_config(config_wire, &saved_sm2);
  assert_int_equal(ctap_write_sm2_config(&config_capdu, &rapdu), 0);
  ctap_poweroff();
  set_nfc_state(0);
}

static void test_fido_cbor_after_reset_without_select(void **state) {
  (void)state;

  static const uint8_t get_info_apdu[] = {
      0x80, 0x10, 0x80, 0x00, 0x01, 0x04, 0x00,
  };

  uint8_t c_buf[64], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, get_info_apdu, sizeof(get_info_apdu)), 0);
  process_apdu(&capdu, &rapdu);

  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
  assert_int_equal(rapdu.len, 0);
}

static void test_fido_chained_cbor_after_reset_without_select(void **state) {
  (void)state;

  static const uint8_t get_info_apdu[] = {
      0x90, 0x10, 0x80, 0x00, 0x01, 0x04, 0x00,
  };

  uint8_t c_buf[64], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, get_info_apdu, sizeof(get_info_apdu)), 0);
  process_apdu(&capdu, &rapdu);

  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
  assert_int_equal(rapdu.len, 0);
}

static void test_fido_u2f_without_select(void **state) {
  (void)state;
  static const uint8_t instructions[] = {0x01, 0x02, 0x03, 0xA4};
  static const apdu_transport_t transports[] = {APDU_TRANSPORT_CCID, APDU_TRANSPORT_WEBUSB, APDU_TRANSPORT_NFC};
  uint8_t c_buf[16], r_buf[16];
  for (size_t t = 0; t < sizeof(transports) / sizeof(transports[0]); ++t) {
    for (size_t i = 0; i < sizeof(instructions); ++i) {
      init_apdu_buffer();
      CAPDU capdu = {.ins = instructions[i], .le = sizeof(r_buf), .data = c_buf};
      RAPDU rapdu = {.data = r_buf};
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
      assert_int_equal(rapdu.len, 0);
      // Rejection must not leave FIDO selected for the next command.
      capdu.ins = 0x03;
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
      assert_int_equal(rapdu.len, 0);
    }
  }
}

static void test_ctap_deselect_clears_get_next_assertion_state(void **state) {
  (void)state;

  uint8_t req[] = {0x08};
  uint8_t resp[16] = {0};
  size_t resp_len = sizeof(resp);

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  ctap_test_seed_get_next_assertion_state();
  ctap_deselect();

  assert_int_equal(ctap_process_cbor_with_src(req, sizeof(req), resp, &resp_len, CTAP_SRC_CCID), 0);
  assert_int_equal(resp_len, 1);
  assert_int_equal(resp[0], 0x30);
}

static void test_ctap_poweroff_keeps_credential_management_state(void **state) {
  (void)state;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  ctap_test_seed_credential_management_state();
  ctap_poweroff();

  assert_true(ctap_test_credential_management_state_active());
}

static void test_ctap_deselect_clears_credential_management_state(void **state) {
  (void)state;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  ctap_test_seed_credential_management_state();
  ctap_deselect();

  assert_false(ctap_test_credential_management_state_active());
}

static void write_ctap_dc_fixture(const CTAP_discoverable_credential *credentials, size_t credential_count,
                                  const CTAP_rp_meta *metadata, size_t metadata_count,
                                  const CTAP_dc_general_attr *attr) {
  assert_int_equal(write_file(DC_FILE, credentials, 0, (lfs_size_t)(credential_count * sizeof(*credentials)), 1), 0);
  assert_int_equal(write_file(DC_META_FILE, metadata, 0, (lfs_size_t)(metadata_count * sizeof(*metadata)), 1), 0);
  assert_int_equal(write_attr(DC_FILE, DC_GENERAL_ATTR, attr, sizeof(*attr)), 0);
}

static void init_dc_record(CTAP_discoverable_credential *dc, uint8_t rp_hash_byte, uint8_t nonce_byte) {
  memset(dc, 0, sizeof(*dc));
  memset(dc->credential_id.rp_id_hash, rp_hash_byte, SHA256_DIGEST_LENGTH);
  dc->credential_id.nonce[0] = nonce_byte;
  dc->credential_id.nonce[CREDENTIAL_NONCE_DC_POS] = 1;
  dc->credential_id.alg_type = COSE_ALG_ES256;
}

static void init_rp_meta(CTAP_rp_meta *meta, uint8_t rp_hash_byte, uint32_t live_count) {
  memset(meta, 0, sizeof(*meta));
  memset(meta->rp_id_hash, rp_hash_byte, SHA256_DIGEST_LENGTH);
  meta->live_count = live_count;
  meta->deleted = live_count == 0;
}

static void test_ctap_capacity_uses_credential_metadata(void **state) {
  (void)state;
  CTAP_discoverable_credential credentials[3];
  CTAP_rp_meta metadata[2];
  CTAP_dc_general_attr attr = {.numbers = 2, .pending_op = CTAP_DC_PENDING_NONE};
  init_dc_record(&credentials[0], 0x11, 1);
  init_dc_record(&credentials[1], 0x22, 2);
  init_dc_record(&credentials[2], 0x33, 3);
  credentials[1].deleted = true;
  init_rp_meta(&metadata[0], 0x11, 1);
  init_rp_meta(&metadata[1], 0x33, 1);
  write_ctap_dc_fixture(credentials, 3, metadata, 2, &attr);

  uint32_t with_tombstone = ctap_test_capacity_remaining_new_credentials();

  attr.numbers = 3;
  assert_int_equal(write_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)), 0);
  uint32_t without_tombstone = ctap_test_capacity_remaining_new_credentials();
  assert_int_equal(with_tombstone, without_tombstone + 1);
}

static void test_ctap_capacity_cached_by_fs_generation(void **state) {
  (void)state;
  CTAP_discoverable_credential credentials[1];
  CTAP_rp_meta metadata[1];
  CTAP_dc_general_attr attr = {.numbers = 1, .pending_op = CTAP_DC_PENDING_NONE};
  init_dc_record(&credentials[0], 0x44, 1);
  init_rp_meta(&metadata[0], 0x44, 1);
  write_ctap_dc_fixture(credentials, 1, metadata, 1, &attr);

  const uint32_t first = ctap_test_capacity_remaining_new_credentials();
  const uint32_t computes0 = ctap_test_capacity_compute_count();

  // Consecutive read-only queries reuse the cache.
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0);

  // A write through any fs helper invalidates the cache.
  assert_int_equal(write_file("cap-probe", "x", 0, 1, 1), 0);
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 1);
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 1);

  // A failed write also invalidates: it may still have compacted.
  testmode_inject_error(TESTMODE_ERR_WRITE, 0, 9, (const uint8_t *)"cap-probe");
  assert_int_equal(write_file("cap-probe", "y", 0, 1, 1), LFS_ERR_IO);
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 2);

  // A remount advances the generation and invalidates the cache.
  assert_int_equal(fs_mount(test_apdu_fs_cfg), 0);
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 3);

  // A failed computation is not cached; the next query retries even without
  // an intervening write. Invalidate first so the failed call is a cache miss.
  assert_int_equal(write_file("cap-probe", "z", 0, 1, 0), 0);
  bd_read_fails = true;
  ctap_test_capacity_remaining_new_credentials();
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 4);
  bd_read_fails = false;
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 5);
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), first);
  assert_int_equal(ctap_test_capacity_compute_count(), computes0 + 5);

  assert_int_equal(remove_file("cap-probe"), 0);
}

static void test_ctap_capacity_dc_read_failure_not_cached(void **state) {
  (void)state;
  CTAP_discoverable_credential credentials[2];
  CTAP_rp_meta metadata[1];
  CTAP_dc_general_attr attr = {.numbers = 1, .pending_op = CTAP_DC_PENDING_NONE};
  init_dc_record(&credentials[0], 0x55, 1);
  init_dc_record(&credentials[1], 0x55, 2);
  credentials[1].deleted = true; // one tombstone: reusable = 1
  init_rp_meta(&metadata[0], 0x55, 1);
  write_ctap_dc_fixture(credentials, 2, metadata, 1, &attr);

  const uint32_t full = ctap_test_capacity_remaining_new_credentials();

  // Remount to drop littlefs caches and invalidate the capacity cache.
  assert_int_equal(fs_mount(test_apdu_fs_cfg), 0);
  // Fail only the first block-device read: the DC record count fails, but
  // the free-space scan afterwards still succeeds.
  bd_read_fail_count = 1;
  // The DC reads fail, so the result is the bare (zero) reusable count
  // without the free-space estimate, and it must not be cached.
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), 0);
  const uint32_t computes = ctap_test_capacity_compute_count();
  // The failed computation must not be cached: the next query recomputes
  // even without any intervening write.
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), full);
  assert_int_equal(ctap_test_capacity_compute_count(), computes + 1);
  // And the query after that hits the cache again.
  assert_int_equal(ctap_test_capacity_remaining_new_credentials(), full);
  assert_int_equal(ctap_test_capacity_compute_count(), computes + 1);
}

static void test_ctap_pending_recovery_rebuilds_metadata(void **state) {
  (void)state;
  for (uint8_t pending_op = CTAP_DC_PENDING_ADD; pending_op <= CTAP_DC_PENDING_DELETE; ++pending_op) {
    CTAP_discoverable_credential credentials[2];
    CTAP_rp_meta metadata[2];
    CTAP_dc_general_attr attr = {
        .numbers = pending_op == CTAP_DC_PENDING_ADD ? 1 : 2,
        .pending_index = 0,
        .pending_op = pending_op,
    };
    init_dc_record(&credentials[0], 0x41, 1);
    init_dc_record(&credentials[1], 0x42, 2);
    init_rp_meta(&metadata[0], 0x41, 1);
    init_rp_meta(&metadata[1], 0x42, 9);
    write_ctap_dc_fixture(credentials, 2, metadata, 2, &attr);

    assert_int_equal(ctap_consistency_check(), 0);
    assert_int_equal(read_file(DC_FILE, &credentials[0], 0, sizeof(credentials[0])), sizeof(credentials[0]));
    assert_true(credentials[0].deleted);
    assert_int_equal(read_file(DC_META_FILE, metadata, 0, sizeof(metadata)), sizeof(metadata));
    assert_true(metadata[0].deleted);
    assert_int_equal(metadata[0].live_count, 0);
    assert_false(metadata[1].deleted);
    assert_int_equal(metadata[1].live_count, 1);
    assert_int_equal(read_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)), sizeof(attr));
    assert_int_equal(attr.pending_op, CTAP_DC_PENDING_NONE);
    assert_int_equal(attr.numbers, 1);
  }
}

static void test_ctap_delete_updates_only_target_rp(void **state) {
  (void)state;
  CTAP_discoverable_credential credentials[2];
  CTAP_rp_meta metadata[2], unchanged;
  CTAP_dc_general_attr attr = {.numbers = 2, .pending_op = CTAP_DC_PENDING_NONE};
  init_dc_record(&credentials[0], 0x51, 1);
  init_dc_record(&credentials[1], 0x52, 2);
  init_rp_meta(&metadata[0], 0x51, 1);
  init_rp_meta(&metadata[1], 0x52, 9);
  unchanged = metadata[1];
  write_ctap_dc_fixture(credentials, 2, metadata, 2, &attr);

  assert_int_equal(ctap_test_delete_discoverable_credential(&credentials[0].credential_id), 0);
  assert_int_equal(read_file(DC_FILE, credentials, 0, sizeof(credentials)), sizeof(credentials));
  assert_true(credentials[0].deleted);
  assert_false(credentials[1].deleted);
  assert_int_equal(read_file(DC_META_FILE, metadata, 0, sizeof(metadata)), sizeof(metadata));
  assert_true(metadata[0].deleted);
  assert_int_equal(metadata[0].live_count, 0);
  assert_memory_equal(&metadata[1], &unchanged, sizeof(unchanged));
  assert_int_equal(read_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)), sizeof(attr));
  assert_int_equal(attr.numbers, 1);
  assert_int_equal(attr.pending_op, CTAP_DC_PENDING_NONE);
}

static void test_ctap_allow_list_matches_multiple_dc_ids_in_one_scan(void **state) {
  (void)state;
  CTAP_discoverable_credential credentials[2], selected;
  CTAP_rp_meta metadata;
  CTAP_dc_general_attr attr = {.numbers = 2, .pending_op = CTAP_DC_PENDING_NONE};
  credential_id allow_list[2];
  init_dc_record(&credentials[0], 0x61, 1);
  init_dc_record(&credentials[1], 0x61, 2);
  init_rp_meta(&metadata, 0x61, 2);
  write_ctap_dc_fixture(credentials, 2, &metadata, 1, &attr);
  allow_list[0] = credentials[0].credential_id;
  allow_list[0].nonce[0] = 0x7f;
  allow_list[1] = credentials[1].credential_id;

  assert_int_equal(
      ctap_test_find_allow_list_dc(allow_list, 2, credentials[0].credential_id.rp_id_hash, false, &selected), 0);
  assert_memory_equal(&selected.credential_id, &credentials[1].credential_id, sizeof(credential_id));
}

static void provision_test_attestation(void) {
  static const uint8_t private_key[PRI_KEY_SIZE] = {1};
  static const uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};

  assert_int_equal(write_attr(CTAP_CERT_FILE, KEY_ATTR, private_key, sizeof(private_key)), 0);
  assert_int_equal(write_file(CTAP_CERT_FILE, cert, 0, sizeof(cert), 1), 0);
}

static void assert_ctap_install_resets_counter(void) {
  uint32_t counter = UINT32_MAX;

  assert_int_equal(ctap_install(0), 0);
  assert_int_equal(read_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &counter, sizeof(counter)), sizeof(counter));
  assert_int_equal(counter, 0);
  provision_test_attestation();
  assert_int_equal(ctap_install(0), 0);
}

static void test_ctap_install_preserves_complete_attestation_state(void **state) {
  (void)state;
  const uint32_t expected_counter = 0x12345678;
  uint32_t actual_counter = 0;

  provision_test_attestation();
  assert_int_equal(write_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &expected_counter, sizeof(expected_counter)), 0);
  assert_int_equal(ctap_install(0), 0);
  assert_int_equal(read_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &actual_counter, sizeof(actual_counter)),
                   sizeof(actual_counter));
  assert_int_equal(actual_counter, expected_counter);
}

static void test_ctap_install_rebuilds_state_without_attestation_key(void **state) {
  (void)state;
  const uint32_t counter = 0x12345678;

  provision_test_attestation();
  assert_int_equal(remove_attr(CTAP_CERT_FILE, KEY_ATTR), 0);
  assert_int_equal(write_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &counter, sizeof(counter)), 0);
  assert_ctap_install_resets_counter();
}

static void test_ctap_install_rebuilds_state_with_short_attestation_key(void **state) {
  (void)state;
  const uint8_t short_key[PRI_KEY_SIZE - 1] = {1};
  const uint32_t counter = 0x12345678;

  provision_test_attestation();
  assert_int_equal(write_attr(CTAP_CERT_FILE, KEY_ATTR, short_key, sizeof(short_key)), 0);
  assert_int_equal(write_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &counter, sizeof(counter)), 0);
  assert_ctap_install_resets_counter();
}

static void test_ctap_install_rebuilds_state_with_empty_attestation_cert(void **state) {
  (void)state;
  const uint32_t counter = 0x12345678;

  provision_test_attestation();
  assert_int_equal(write_file(CTAP_CERT_FILE, NULL, 0, 0, 1), 0);
  assert_int_equal(write_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &counter, sizeof(counter)), 0);
  assert_ctap_install_resets_counter();
}

static void test_ctap_hid_get_info_stream_source(void **state) {
  (void)state;

  uint8_t req[] = {0x04};
  uint8_t scratch[64] = {0};
  uint8_t chunk[APPLET_SHARED_BUFFER_LENGTH] = {0};
  CTAPHID_TxSource source = {0};
  size_t written = 0;
  const uint8_t canonical_options[] = {
      0x04, 0xA9, 0x62, 'r',  'k', 0xF5, 0x68, 'a',  'l', 'w',  'a',  'y', 's', 'U', 'v', 0xF4, 0x68, 'c',  'r',
      'e',  'd',  'M',  'g',  'm', 't',  0xF5, 0x69, 'a', 'u',  't',  'h', 'n', 'r', 'C', 'f',  'g',  0xF5, 0x69,
      'c',  'l',  'i',  'e',  'n', 't',  'P',  'i',  'n', 0xF4, 0x6A, 'l', 'a', 'r', 'g', 'e',  'B',  'l',  'o',
      'b',  's',  0xF5, 0x6E, 'p', 'i',  'n',  'U',  'v', 'A',  'u',  't', 'h', 'T', 'o', 'k',  'e',  'n',  0xF5,
      0x6F, 's',  'e',  't',  'M', 'i',  'n',  'P',  'I', 'N',  'L',  'e', 'n', 'g', 't', 'h',  0xF5, 0x70, 'm',
      'a',  'k',  'e',  'C',  'r', 'e',  'd',  'U',  'v', 'N',  'o',  't', 'R', 'q', 'd', 0xF5,
  };

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(ctap_process_cbor_stream_with_src(req, sizeof(req), scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                   1);
  assert_true(source.total_len > 1);
  assert_true(source.total_len <= sizeof(chunk));
  assert_non_null(source.read);
  assert_int_equal(source.read(source.ctx, chunk, source.total_len, &written), 0);
  assert_int_equal(written, source.total_len);
  assert_int_equal(chunk[0], 0x00);
  assert_non_null(find_bytes(chunk, written, "FIDO_2_3", sizeof("FIDO_2_3") - 1));
  assert_non_null(find_bytes(chunk, written, "minPinLength", sizeof("minPinLength") - 1));
  assert_non_null(find_bytes(chunk, written, "thirdPartyPayment", sizeof("thirdPartyPayment") - 1));
  assert_non_null(find_bytes(chunk + 1, written - 1, canonical_options, sizeof(canonical_options)));
  test_cbor_view algorithms;
  assert_int_equal(test_cbor_map_lookup_int_key(chunk + 1, written - 1, GI_RESP_ALGORITHMS, &algorithms), 0);
  CborParser parser;
  CborValue array, entry, alg;
  size_t count;
  CTAP_sm2_attr sm2;
  assert_int_equal(ctap_platform_sm2_config_read(&sm2, sizeof(sm2)), 0);
  const int32_t expected[] = {COSE_ALG_ES256, COSE_ALG_EDDSA, COSE_ALG_ML_DSA_65, sm2.algo_id};
  assert_int_equal(cbor_parser_init(algorithms.ptr, algorithms.len, 0, &parser, &array), CborNoError);
  assert_int_equal(cbor_value_get_array_length(&array, &count), CborNoError);
  assert_int_equal(count, CTAP_RESTRICT_ALGORITHMS ? 2 : 4);
  assert_int_equal(cbor_value_enter_container(&array, &entry), CborNoError);
  for (size_t i = 0; i < count; ++i) {
    int algorithm;
    assert_int_equal(cbor_value_map_find_value(&entry, "alg", &alg), CborNoError);
    assert_int_equal(cbor_value_get_int(&alg, &algorithm), CborNoError);
    assert_int_equal(algorithm, expected[i]);
    assert_int_equal(cbor_value_advance(&entry), CborNoError);
  }
  assert_true(cbor_value_at_end(&entry));
}

static void test_ctap_algorithm_policy(void **state) {
  (void)state;
  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  CTAP_sm2_attr sm2;
  assert_int_equal(ctap_platform_sm2_config_read(&sm2, sizeof(sm2)), 0);
  const int32_t algorithms[] = {COSE_ALG_ES256, COSE_ALG_EDDSA, COSE_ALG_ML_DSA_65, sm2.algo_id};
  for (size_t i = 0; i < 4; ++i) {
    // Exercise unsupported-only lists and fallback to the RP's next choice.
    for (size_t fallback = 0; fallback < 2; ++fallback) {
      uint8_t req[256], zero32[32] = {0}, *p = req;
      *p++ = 0xA4;
      *p++ = 1;
      put_cbor_bytes(&p, zero32, sizeof(zero32));
      *p++ = 2;
      *p++ = 0xA1;
      put_cbor_text(&p, "id");
      put_cbor_text(&p, "pay.example");
      *p++ = 3;
      *p++ = 0xA1;
      put_cbor_text(&p, "id");
      put_cbor_bytes(&p, zero32, 1);
      *p++ = 4;
      *p++ = 0x81 + fallback;
      for (size_t j = 0; j <= fallback; ++j) {
        *p++ = 0xA2;
        put_cbor_text(&p, "alg");
        put_cbor_int(&p, j ? COSE_ALG_EDDSA : algorithms[i]);
        put_cbor_text(&p, "type");
        put_cbor_text(&p, "public-key");
      }
      CborParser parser;
      CTAP_make_credential mc = {0};
      bool restricted = CTAP_RESTRICT_ALGORITHMS && i >= 2;
      assert_int_equal(parse_make_credential(&parser, &mc, req, p - req),
                       restricted && !fallback ? CTAP2_ERR_UNSUPPORTED_ALGORITHM : 0);
      if (!restricted || fallback) assert_int_equal(mc.alg_type, restricted ? COSE_ALG_EDDSA : algorithms[i]);
    }

    // Construct genuine pre-existing credentials independent of registration policy.
    for (int mode = 0; mode < 3; ++mode) {
      bool resident = mode != 0;
      CTAP_discoverable_credential dc = {0};
      uint8_t pub[64], req[256], scratch[64], resp[8192];
      size_t written = 0;
      CTAPHID_TxSource source = {0};
      sha256_raw((const uint8_t *)"pay.example", 11, dc.credential_id.rp_id_hash);
      assert_int_equal(generate_key_handle(&dc.credential_id, pub, algorithms[i], resident,
                                           CRED_PROTECT_VERIFICATION_OPTIONAL, false),
                       0);
      assert_int_equal(write_file(DC_FILE, resident ? &dc : NULL, 0, resident ? sizeof(dc) : 0, 1), 0);
      size_t len = build_third_party_payment_get_assertion(req, &dc.credential_id);
      if (mode == 2) {
        // Discoverable assertion without an allowList must enforce the same policy.
        uint8_t zero32[32] = {0}, *p = req;
        *p++ = CTAP_GET_ASSERTION;
        *p++ = 0xA3;
        *p++ = 1;
        put_cbor_text(&p, "pay.example");
        *p++ = 2;
        put_cbor_bytes(&p, zero32, sizeof(zero32));
        *p++ = 5;
        *p++ = 0xA1;
        put_cbor_text(&p, "up");
        *p++ = 0xF4;
        len = p - req;
      }
      assert_int_equal(ctap_process_cbor_stream_with_src(req, len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
      assert_int_equal(read_tx_source_all(&source, resp, sizeof(resp), &written), 0);
      assert_int_equal(resp[0], CTAP_RESTRICT_ALGORITHMS && i >= 2 ? CTAP2_ERR_NO_CREDENTIALS : 0);
      if (source.close) source.close(source.ctx);
    }
  }
  assert_int_equal(write_file(DC_FILE, NULL, 0, 0, 1), 0);
}

static void test_ctap_kh_cache_lifecycle(void **state) {
  (void)state;
  static const uint8_t path[] = CTAP_CERT_FILE;
  credential_id first = {0}, second = {0};
  ecc_key_t key;
  uint8_t pub[64], stored_kh[KH_KEY_SIZE];
  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  provision_test_attestation();
  assert_int_equal(ctap_install(0), 0);
  assert_int_equal(generate_key_handle(&first, pub, COSE_ALG_ES256, 0, 0, false), 0);

  // A warm allow/exclude-list verification and new credential generation do
  // not read KH_KEY again, even across unrelated commits or applet switches.
  testmode_inject_error(TESTMODE_ERR_READ, 0, sizeof(path) - 1, path);
  assert_int_equal(write_file("kh-probe", NULL, 0, 0, 1), 0);
  ctap_deselect();
  assert_int_equal(verify_key_handle(&first, &key), 0);
  assert_int_equal(generate_key_handle(&second, pub, COSE_ALG_ES256, 0, 0, false), 0);
  assert_int_equal(verify_key_handle(&second, &key), 0);
  assert_true(testmode_err_triggered(CTAP_CERT_FILE, false));
  assert_int_equal(remove_file("kh-probe"), 0);

  // Reconnect/install invalidates RAM, but preserves existing credentials.
  assert_int_equal(ctap_install(0), 0);
  testmode_inject_error(TESTMODE_ERR_READ, 0, sizeof(path) - 1, path);
  assert_int_equal(verify_key_handle(&first, &key), LFS_ERR_IO);
  assert_int_equal(verify_key_handle(&first, &key), 0); // Retry after read failure.

  assert_int_equal(read_attr(CTAP_CERT_FILE, KH_KEY_ATTR, stored_kh, sizeof(stored_kh)), sizeof(stored_kh));
  assert_int_equal(write_attr(CTAP_CERT_FILE, KH_KEY_ATTR, stored_kh, 1), 0);
  ctap_kh_cache_reset(); // Fault injection bypasses the sole production writer.
  assert_int_equal(verify_key_handle(&first, &key), LFS_ERR_CORRUPT);
  assert_int_equal(verify_key_handle(&first, &key), LFS_ERR_CORRUPT);
  assert_int_equal(write_attr(CTAP_CERT_FILE, KH_KEY_ATTR, stored_kh, sizeof(stored_kh)), 0);
  assert_int_equal(verify_key_handle(&first, &key), 0);

  // Factory reset rotates KH_KEY; neither old credential may use a stale cache.
  assert_int_equal(ctap_install(1), 0);
  assert_int_equal(verify_key_handle(&first, &key), 1);
  assert_int_equal(verify_key_handle(&second, &key), 1);
  assert_int_equal(generate_key_handle(&second, pub, COSE_ALG_ES256, 0, 0, false), 0);
  assert_int_equal(verify_key_handle(&second, &key), 0);
}

static void test_ctap_pin_state_read_errors_are_propagated(void **state) {
  (void)state;

  static const uint8_t cert_path[] = CTAP_CERT_FILE;
  static const uint8_t dc_path[] = DC_FILE;
  uint8_t req[] = {CTAP_GET_INFO};
  uint8_t scratch[64] = {0};
  CTAPHID_TxSource source = {0};
  CTAP_dc_general_attr attr;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  testmode_inject_error(TESTMODE_ERR_WRITE, 0, sizeof(dc_path) - 1, dc_path);
  assert_int_equal(read_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)), sizeof(attr));
  assert_int_equal(write_file(DC_FILE, NULL, 0, 0, 0), LFS_ERR_IO);

  testmode_inject_error(TESTMODE_ERR_READ, 0, sizeof(cert_path) - 1, cert_path);
  assert_int_equal(has_pin(), LFS_ERR_IO);

  testmode_inject_error(TESTMODE_ERR_READ, 0, sizeof(cert_path) - 1, cert_path);
  assert_int_equal(ctap_process_cbor_stream_with_src(req, sizeof(req), scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                   -1);
  assert_null(source.read);
}

static void test_ctap_hid_get_info_with_force_pin_change_is_canonical(void **state) {
  (void)state;

  uint8_t req[] = {CTAP_GET_INFO};
  uint8_t scratch[64] = {0};
  uint8_t resp[APPLET_SHARED_BUFFER_LENGTH] = {0};
  CTAPHID_TxSource source = {0};
  CborParser parser;
  CborValue value;
  size_t written = 0;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  assert_int_equal(ctap_test_set_force_pin_change(true), 0);

  assert_int_equal(ctap_process_cbor_stream_with_src(req, sizeof(req), scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                   1);
  assert_int_equal(read_tx_source_all(&source, resp, sizeof(resp), &written), 0);
  assert_true(written > 1);
  assert_int_equal(resp[0], CTAP1_ERR_SUCCESS);
  assert_int_equal(cbor_parser_init(resp + 1, written - 1, 0, &parser, &value), CborNoError);
  assert_int_equal(cbor_value_validate(&value, CborValidateCanonicalFormat | CborValidateCompleteData), CborNoError);
  assert_int_equal(ctap_test_set_force_pin_change(false), 0);
  if (source.close) source.close(source.ctx);
}

static void test_ctaphid_msg_case3_and_case4_send_complete_response(void **state) {
  (void)state;

  static const uint8_t case3_get_info[] = {
      0x80, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04,
  };
  static const uint8_t case4_get_info[] = {
      0x80, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00,
  };
  static const uint8_t case4_limited_get_info[] = {
      0x80, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x01,
  };
  static const uint8_t get_response[] = {
      0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  uint8_t case3_response[1024] = {0};
  uint8_t case4_response[1024] = {0};
  uint8_t limited_response[8] = {0};
  uint8_t continuation_response[1024] = {0};
  size_t case3_len = 0, case4_len = 0, limited_len = 0, continuation_len = 0;

  init_apdu_buffer();
  device_init();
  set_nfc_state(0);
  assert_int_equal(applets_install(), 0);

  assert_int_equal(
      capture_ctaphid_msg(case3_get_info, sizeof(case3_get_info), case3_response, sizeof(case3_response), &case3_len),
      0);
  assert_true(case3_len > APDU_BUFFER_SIZE + 2);
  assert_int_equal(case3_response[0], 0x00);
  assert_int_equal(case3_response[case3_len - 2], HI(SW_NO_ERROR));
  assert_int_equal(case3_response[case3_len - 1], LO(SW_NO_ERROR));

  device_init();
  assert_int_equal(applets_install(), 0);
  assert_int_equal(
      capture_ctaphid_msg(case4_get_info, sizeof(case4_get_info), case4_response, sizeof(case4_response), &case4_len),
      0);
  assert_int_equal(case4_len, case3_len);
  assert_memory_equal(case4_response, case3_response, case3_len);

  device_init();
  assert_int_equal(applets_install(), 0);
  assert_int_equal(capture_ctaphid_msg(case4_limited_get_info, sizeof(case4_limited_get_info), limited_response,
                                       sizeof(limited_response), &limited_len),
                   0);
  assert_int_equal(limited_len, 3);
  assert_int_equal(limited_response[0], 0x00);
  assert_int_equal(limited_response[1], 0x61);
  assert_true(apdu_response_source_active());

  assert_int_equal(capture_ctaphid_msg(get_response, sizeof(get_response), continuation_response,
                                       sizeof(continuation_response), &continuation_len),
                   0);
  assert_int_equal(continuation_len, case3_len - 1);
  assert_memory_equal(continuation_response, case3_response + 1, continuation_len);
  assert_false(apdu_response_source_active());
}

static void test_ndef_chained_update_and_streaming_read(void **state) {
  (void)state;

  static const uint8_t select_ndef[] = {0x00, 0x01};
  static const uint8_t first[] = {0x11, 0x22, 0x33};
  static const uint8_t second[] = {0x44, 0x55};
  static const uint8_t expected[] = {0x11, 0x22, 0x33, 0x44, 0x55};
  uint8_t response[APDU_COMMAND_BUFFER_SIZE] = {0};
  CAPDU capdu = {.data = (uint8_t *)select_ndef};
  RAPDU rapdu = {.data = response};

  assert_int_equal(ndef_install(1), 0);

  capdu.ins = NDEF_INS_SELECT;
  capdu.p1 = 0x00;
  capdu.p2 = 0x0C;
  capdu.lc = sizeof(select_ndef);
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  capdu.cla = 0x10;
  capdu.ins = NDEF_INS_UPDATE;
  capdu.p1 = 0x00;
  capdu.p2 = 20;
  capdu.data = (uint8_t *)first;
  capdu.lc = sizeof(first);
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  capdu.cla = 0x00;
  capdu.p1 = 0x03;
  capdu.p2 = 0xFF;
  capdu.data = (uint8_t *)second;
  capdu.lc = sizeof(second);
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  capdu.ins = NDEF_INS_READ_BINARY;
  capdu.p1 = 0x00;
  capdu.p2 = 20;
  capdu.le = sizeof(expected);
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  assert_int_equal(rapdu.len, sizeof(expected));
  assert_memory_equal(rapdu.data, expected, sizeof(expected));

  capdu.p2 = 0;
  capdu.le = 300;
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  assert_true(apdu_response_source_active());
  assert_int_equal(apdu_response_source_output(&rapdu, capdu.le), 0);
  assert_int_equal(rapdu.len, 250);
  assert_int_equal(rapdu.sw, 0x6132);
  assert_int_equal(apdu_response_source_output(&rapdu, capdu.le), 0);
  assert_int_equal(rapdu.len, 50);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_false(apdu_response_source_active());

  // Recover the fixed-size backing file before serving reads from a persisted
  // image that was truncated by an interrupted write or an older build.
  assert_int_equal(truncate_file("NDEF", 32), 0);
  assert_int_equal(ndef_install(0), 0);
  assert_int_equal(get_file_size("NDEF"), 1024);
  capdu.ins = NDEF_INS_SELECT;
  capdu.p1 = 0x00;
  capdu.p2 = 0x0C;
  capdu.data = (uint8_t *)select_ndef;
  capdu.lc = sizeof(select_ndef);
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  capdu.ins = NDEF_INS_READ_BINARY;
  capdu.p1 = 0x00;
  capdu.p2 = 31;
  capdu.le = 2;
  memset(response, 0xA5, 2);
  assert_int_equal(ndef_process_apdu(&capdu, &rapdu), 0);
  assert_int_equal(rapdu.len, 2);
  assert_memory_equal(response, ((const uint8_t[]){0, 0}), 2);
}

static void test_ctap_config_empty_request_is_legacy_unhandled(void **state) {
  (void)state;

  uint8_t config_req[] = {CTAP_CONFIG};
  uint8_t resp[64] = {0};
  size_t resp_len = sizeof(resp);

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(ctap_process_cbor_with_src(config_req, sizeof(config_req), resp, &resp_len, CTAP_SRC_HID), 0);
  assert_int_equal(resp_len, 1);
  assert_int_equal(resp[0], CTAP2_ERR_UNHANDLED_REQUEST);
}

static void test_ctap_config_toggle_always_uv_without_pin(void **state) {
  (void)state;

  uint8_t config_req[] = {CTAP_CONFIG, 0xA1, 0x01, 0x02};
  uint8_t get_info_req[] = {0x04};
  uint8_t resp[64] = {0};
  size_t resp_len = sizeof(resp);
  uint8_t scratch[64] = {0};
  uint8_t chunk[APPLET_SHARED_BUFFER_LENGTH] = {0};
  CTAPHID_TxSource source = {0};
  size_t written = 0;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(ctap_process_cbor_with_src(config_req, sizeof(config_req), resp, &resp_len, CTAP_SRC_HID), 0);
  assert_int_equal(resp_len, 1);
  assert_int_equal(resp[0], 0x00);

  assert_int_equal(ctap_process_cbor_stream_with_src(get_info_req, sizeof(get_info_req), scratch, sizeof(scratch),
                                                     &source, CTAP_SRC_HID),
                   1);
  assert_true(source.total_len <= sizeof(chunk));
  assert_int_equal(source.read(source.ctx, chunk, source.total_len, &written), 0);
  assert_int_equal(written, source.total_len);
  assert_null(find_bytes(chunk, written, "U2F_V2", sizeof("U2F_V2") - 1));

  resp_len = sizeof(resp);
  assert_int_equal(ctap_process_cbor_with_src(config_req, sizeof(config_req), resp, &resp_len, CTAP_SRC_HID), 0);
  assert_int_equal(resp_len, 1);
  assert_int_equal(resp[0], 0x00);
}

static void test_ctap_hid_make_credential_accepts_p9_pub_key_param_order(void **state) {
  (void)state;

  static uint8_t req[] = {
      0x01, 0xA5, 0x01, 0x58, 0x20, 0xA5, 0x14, 0x7D, 0x80, 0x4F, 0xFC, 0x8B, 0x7E, 0xAD, 0x9F, 0x64, 0x7A, 0x9C, 0x8B,
      0x30, 0x29, 0xCB, 0x37, 0xAE, 0x35, 0xB7, 0x2A, 0xB1, 0xD5, 0xEA, 0x58, 0x1A, 0xB7, 0x75, 0x47, 0xD6, 0x1F, 0x02,
      0xA2, 0x62, 0x69, 0x64, 0x6F, 0x68, 0x61, 0x70, 0x6C, 0x65, 0x73, 0x73, 0x67, 0x75, 0x69, 0x64, 0x65, 0x2E, 0x72,
      0x65, 0x64, 0x6E, 0x61, 0x6D, 0x65, 0x78, 0x29, 0x54, 0x68, 0x65, 0x20, 0x45, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65,
      0x20, 0x43, 0x6F, 0x72, 0x70, 0x6F, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x66,
      0x61, 0x6B, 0x65, 0x20, 0x64, 0x6F, 0x6D, 0x61, 0x69, 0x6E, 0x21, 0x03, 0xA3, 0x62, 0x69, 0x64, 0x58, 0x20, 0x9B,
      0xD3, 0xD8, 0xBA, 0x12, 0xC6, 0xA3, 0x05, 0xBB, 0x96, 0xB2, 0x2F, 0x8A, 0xE5, 0xEE, 0xEF, 0x34, 0xA3, 0x19, 0x12,
      0x29, 0x16, 0xD0, 0x6A, 0xBA, 0x49, 0x86, 0x08, 0x16, 0xBF, 0x9B, 0xC3, 0x64, 0x6E, 0x61, 0x6D, 0x65, 0x78, 0x1D,
      0x72, 0x6F, 0x73, 0x61, 0x6C, 0x69, 0x61, 0x6A, 0x61, 0x72, 0x72, 0x65, 0x74, 0x40, 0x6E, 0x6F, 0x69, 0x73, 0x65,
      0x6C, 0x65, 0x73, 0x73, 0x66, 0x69, 0x67, 0x2E, 0x63, 0x76, 0x6B, 0x64, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x4E,
      0x61, 0x6D, 0x65, 0x6E, 0x52, 0x6F, 0x73, 0x61, 0x6C, 0x69, 0x61, 0x20, 0x4A, 0x61, 0x72, 0x72, 0x65, 0x74, 0x04,
      0x82, 0xA2, 0x63, 0x61, 0x6C, 0x67, 0x26, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6A, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63,
      0x2D, 0x6B, 0x65, 0x79, 0xA2, 0x63, 0x61, 0x6C, 0x67, 0x27, 0x64, 0x74, 0x79, 0x70, 0x65, 0x6A, 0x70, 0x75, 0x62,
      0x6C, 0x69, 0x63, 0x2D, 0x6B, 0x65, 0x79, 0x07, 0xA0,
  };
  uint8_t scratch[64] = {0};
  uint8_t resp[8] = {0};
  CTAPHID_TxSource source = {0};
  size_t written = 0;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(ctap_process_cbor_stream_with_src(req, sizeof(req), scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                   1);
  assert_true(source.total_len > 0);
  assert_non_null(source.read);
  assert_int_equal(source.read(source.ctx, resp, MIN(source.total_len, sizeof(resp)), &written), 0);
  assert_true(written > 0);
  assert_int_not_equal(resp[0], 0x11);
  if (source.close) source.close(source.ctx);
}

static void test_ctap_make_credential_rejects_enterprise_attestation(void **state) {
  (void)state;

  static const struct {
    uint8_t value;
    uint8_t status;
  } cases[] = {
      {0x01, CTAP1_ERR_INVALID_PARAMETER},    {0x02, CTAP1_ERR_INVALID_PARAMETER},
      {0x03, CTAP1_ERR_INVALID_PARAMETER},    {0x20, CTAP2_ERR_CBOR_UNEXPECTED_TYPE},
      {0xF5, CTAP2_ERR_CBOR_UNEXPECTED_TYPE},
  };
  uint8_t req[256];
  uint8_t resp[8];

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t req_len = build_third_party_payment_make_credential(req, false, true);
    req[1] = 0xA7;
    req[req_len++] = MC_REQ_ENTERPRISE_ATTESTATION;
    req[req_len++] = cases[i].value;
    size_t resp_len = sizeof(resp);

    assert_int_equal(ctap_process_cbor_with_src(req, req_len, resp, &resp_len, CTAP_SRC_HID), 0);
    assert_int_equal(resp_len, 1);
    assert_int_equal(resp[0], cases[i].status);
  }
}

static void test_ctap_hid_make_credential_hmac_secret_mc_requires_hmac_secret(void **state) {
  (void)state;

  uint8_t req[384] = {0};
  uint8_t resp[16] = {0};
  size_t resp_len = sizeof(resp);
  size_t req_len = build_hmac_secret_mc_make_credential(req, false, COSE_ALG_ES256, NULL, NULL, NULL);
  assert_true(req_len <= sizeof(req));

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(ctap_process_cbor_with_src(req, req_len, resp, &resp_len, CTAP_SRC_HID), 0);
  assert_int_equal(resp_len, 1);
  assert_int_equal(resp[0], CTAP2_ERR_MISSING_PARAMETER);
}

static void test_ctap_hid_make_credential_hmac_secret_mc_output_key_is_separate(void **state) {
  (void)state;

  uint8_t req[384] = {0};
  uint8_t scratch[64] = {0};
  uint8_t resp[APPLET_SHARED_BUFFER_LENGTH] = {0};
  uint8_t fido_private_key[32] = {1};
  uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  uint8_t salt[64] = {0};
  uint8_t salt_auth[16] = {0};
  uint8_t shared_secret[64] = {0};
  uint8_t key_agreement[64] = {0};
  uint8_t auth_data_buf[sizeof(CTAP_auth_data)] = {0};
  size_t written = 0;
  size_t req_len;
  CTAPHID_TxSource source = {0};
  uint8_t mac[32] = {0};
  uint8_t authenticator_pub[64] = {0};
  ecc_key_t platform_key = {0};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(write_attr("ctap_cert", 0, fido_private_key, sizeof(fido_private_key)), 0);
  assert_int_equal(write_file("ctap_cert", cert, 0, sizeof(cert), 1), 0);

  memset(platform_key.pri, 1, 32);
  assert_int_equal(ecc_complete_key(SECP256R1, &platform_key), 0);
  memcpy(key_agreement, platform_key.pub, sizeof(key_agreement));

  cp_get_public_key(authenticator_pub);
  assert_int_equal(ecdh(SECP256R1, platform_key.pri, authenticator_pub, shared_secret), 0);
  sha256_raw(shared_secret, 32, shared_secret);
  hmac_sha256(shared_secret, 32, salt, sizeof(salt), mac);
  memcpy(salt_auth, mac, sizeof(salt_auth));

  req_len = build_hmac_secret_mc_make_credential(req, true, COSE_ALG_ES256, key_agreement, salt, salt_auth);
  assert_true(req_len <= sizeof(req));

  assert_int_equal(ctap_process_cbor_stream_with_src(req, req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
  assert_true(source.total_len > APDU_BUFFER_SIZE);
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, resp, sizeof(resp), &written), 0);
  assert_int_equal(written, source.total_len);
  assert_make_credential_auth_data_has_hmac_secret_mc(resp, written, auth_data_buf, sizeof(auth_data_buf));

  if (source.close) source.close(source.ctx);
}

static void test_ctap_hid_make_credential_mldsa_hmac_secret_mc_output_key_is_separate(void **state) {
  (void)state;

  static uint8_t resp[4096];
  static uint8_t auth_data_buf[sizeof(CTAP_auth_data) + MLDSA_PK_BYTES];
  uint8_t req[384] = {0};
  uint8_t scratch[64] = {0};
  uint8_t fido_private_key[32] = {1};
  uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  uint8_t salt[64] = {0};
  uint8_t salt_auth[16] = {0};
  uint8_t shared_secret[64] = {0};
  uint8_t key_agreement[64] = {0};
  size_t written = 0;
  size_t req_len;
  CTAPHID_TxSource source = {0};
  uint8_t mac[32] = {0};
  uint8_t authenticator_pub[64] = {0};
  ecc_key_t platform_key = {0};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  memset(resp, 0, sizeof(resp));
  memset(auth_data_buf, 0, sizeof(auth_data_buf));

  assert_int_equal(write_attr("ctap_cert", 0, fido_private_key, sizeof(fido_private_key)), 0);
  assert_int_equal(write_file("ctap_cert", cert, 0, sizeof(cert), 1), 0);

  memset(platform_key.pri, 1, 32);
  assert_int_equal(ecc_complete_key(SECP256R1, &platform_key), 0);
  memcpy(key_agreement, platform_key.pub, sizeof(key_agreement));

  cp_get_public_key(authenticator_pub);
  assert_int_equal(ecdh(SECP256R1, platform_key.pri, authenticator_pub, shared_secret), 0);
  sha256_raw(shared_secret, 32, shared_secret);
  hmac_sha256(shared_secret, 32, salt, sizeof(salt), mac);
  memcpy(salt_auth, mac, sizeof(salt_auth));

  req_len = build_hmac_secret_mc_make_credential(req, true, COSE_ALG_ML_DSA_65, key_agreement, salt, salt_auth);
  assert_true(req_len <= sizeof(req));

  assert_int_equal(ctap_process_cbor_stream_with_src(req, req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
  assert_true(source.total_len > 0);
  assert_true(source.total_len <= sizeof(resp));
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, resp, sizeof(resp), &written), 0);
#if CTAP_RESTRICT_ALGORITHMS
  assert_int_equal(written, 1);
  assert_int_equal(resp[0], CTAP2_ERR_UNSUPPORTED_ALGORITHM);
#else
  assert_make_credential_auth_data_has_hmac_secret_mc(resp, written, auth_data_buf, sizeof(auth_data_buf));
#endif

  if (source.close) source.close(source.ctx);
}

static void test_ctap_hid_third_party_payment_round_trip(void **state) {
  (void)state;

  uint8_t mc_req[256] = {0};
  uint8_t ga_req[256] = {0};
  uint8_t scratch[64] = {0};
  uint8_t mc_resp[APPLET_SHARED_BUFFER_LENGTH] = {0};
  uint8_t ga_resp[APPLET_SHARED_BUFFER_LENGTH] = {0};
  uint8_t auth_data_buf[sizeof(CTAP_auth_data)] = {0};
  uint8_t fido_private_key[32] = {1};
  uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  size_t mc_written = 0;
  size_t ga_written = 0;
  size_t mc_req_len;
  size_t ga_req_len;
  CTAPHID_TxSource source = {0};
  test_cbor_view extension_map, third_party_payment_value;
  bool third_party_payment;
  credential_id cid;
  size_t auth_data_len;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(write_attr("ctap_cert", 0, fido_private_key, sizeof(fido_private_key)), 0);
  assert_int_equal(write_file("ctap_cert", cert, 0, sizeof(cert), 1), 0);

  mc_req_len = build_third_party_payment_make_credential(mc_req, false, true);
  assert_int_equal(
      ctap_process_cbor_stream_with_src(mc_req, mc_req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, mc_resp, sizeof(mc_resp), &mc_written), 0);
  assert_int_equal(mc_resp[0], 0x00);
  assert_int_equal(test_cbor_get_auth_data(mc_resp, mc_written, MC_RESP_AUTH_DATA, auth_data_buf, sizeof(auth_data_buf),
                                           &auth_data_len),
                   0);
  assert_true((auth_data_buf[32] & 0x80) == 0);
  assert_true((auth_data_buf[32] & 0x40) != 0);
  memcpy(&cid, auth_data_buf + 37 + AAGUID_SIZE + sizeof(uint16_t), sizeof(cid));
  assert_false(cid.nonce[CREDENTIAL_NONCE_DC_POS]);
  assert_true(credential_third_party_payment(&cid));
  if (source.close) source.close(source.ctx);

  memset(&source, 0, sizeof(source));
  ga_req_len = build_third_party_payment_get_assertion(ga_req, &cid);
  assert_int_equal(
      ctap_process_cbor_stream_with_src(ga_req, ga_req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, ga_resp, sizeof(ga_resp), &ga_written), 0);
  assert_int_equal(test_cbor_get_auth_data_extensions(ga_resp, ga_written, GA_RESP_AUTH_DATA, auth_data_buf,
                                                      sizeof(auth_data_buf), &extension_map),
                   0);
  assert_int_equal(test_cbor_map_lookup_text_key(extension_map, "thirdPartyPayment", &third_party_payment_value), 0);
  assert_int_equal(test_cbor_get_bool(third_party_payment_value, &third_party_payment), 0);
  assert_true(third_party_payment);
  if (source.close) source.close(source.ctx);
}

static void test_ctap_hid_credential_management_returns_third_party_payment(void **state) {
  (void)state;

  uint8_t mc_req[256] = {0};
  uint8_t cm_req[128] = {0};
  uint8_t scratch[64] = {0};
  uint8_t mc_resp[APPLET_SHARED_BUFFER_LENGTH] = {0};
  uint8_t cm_resp[APPLET_SHARED_BUFFER_LENGTH] = {0};
  uint8_t cm_pin_msg[64] = {0};
  uint8_t pin_auth[PIN_AUTH_SIZE_P1] = {0};
  uint8_t rp_id_hash[SHA256_DIGEST_LENGTH] = {0};
  uint8_t fido_private_key[32] = {1};
  uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  size_t mc_written = 0;
  size_t cm_written = 0;
  size_t mc_req_len;
  size_t cm_req_len;
  size_t cm_pin_msg_len;
  CTAPHID_TxSource source = {0};
  test_cbor_view value;
  bool third_party_payment;
  int64_t algorithm;
  uint64_t total_credentials;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(write_attr("ctap_cert", 0, fido_private_key, sizeof(fido_private_key)), 0);
  assert_int_equal(write_file("ctap_cert", cert, 0, sizeof(cert), 1), 0);

  mc_req_len = build_third_party_payment_make_credential(mc_req, true, true);
  assert_int_equal(
      ctap_process_cbor_stream_with_src(mc_req, mc_req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, mc_resp, sizeof(mc_resp), &mc_written), 0);
  assert_int_equal(mc_resp[0], 0x00);
  if (source.close) source.close(source.ctx);

  sha256_raw((const uint8_t *)"pay.example", sizeof("pay.example") - 1, rp_id_hash);
  cp_reset_pin_uv_auth_token();
  cp_begin_using_uv_auth_token(false);
  cp_set_permission(CP_PERMISSION_CM);
  cm_pin_msg_len = build_enumerate_credentials_pin_message(cm_pin_msg, rp_id_hash, true);
  cp_test_authenticate_pin_token(cm_pin_msg, cm_pin_msg_len, pin_auth, 1);
  cm_req_len = build_third_party_payment_credential_management(cm_req, rp_id_hash, pin_auth, true);

  memset(&source, 0, sizeof(source));
  assert_int_equal(
      ctap_process_cbor_stream_with_src(cm_req, cm_req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID), 1);
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, cm_resp, sizeof(cm_resp), &cm_written), 0);
  assert_int_equal(cm_resp[0], 0x00);
  assert_int_equal(test_cbor_is_canonical(cm_resp + 1, cm_written - 1), 0);
  assert_int_equal(test_cbor_map_lookup_int_key(cm_resp + 1, cm_written - 1, CM_RESP_TOTAL_CREDENTIALS, &value), 0);
  assert_int_equal(test_cbor_get_uint(value, &total_credentials), 0);
  assert_int_equal(total_credentials, 1);
  assert_int_equal(test_cbor_map_lookup_int_key(cm_resp + 1, cm_written - 1, CM_RESP_PUBLIC_KEY, &value), -1);
  assert_int_equal(test_cbor_map_lookup_int_key(cm_resp + 1, cm_written - 1, CM_RESP_VENDOR_ALGORITHM, &value), 0);
  assert_int_equal(test_cbor_get_int(value, &algorithm), 0);
  assert_int_equal(algorithm, COSE_ALG_ES256);
  assert_int_equal(test_cbor_map_lookup_int_key(cm_resp + 1, cm_written - 1, CM_RESP_THIRD_PARTY_PAYMENT, &value), 0);
  assert_int_equal(test_cbor_get_bool(value, &third_party_payment), 0);
  assert_true(third_party_payment);
  if (source.close) source.close(source.ctx);
}

static void test_ctap_apdu_credential_management_streams_mldsa_public_key(void **state) {
  (void)state;

  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xF0, 0x43, 0x41, 0x4E, 0x4F, 0x46, 0x49, 0x44,
  };
  static uint8_t response[4096];
  static uint8_t expected_public_key[MLDSA_PK_BYTES];
  uint8_t cm_req[128] = {0};
  uint8_t cm_apdu[5 + sizeof(cm_req)] = {0};
  uint8_t cm_pin_msg[64] = {0};
  uint8_t pin_auth[PIN_AUTH_SIZE_P1] = {0};
  uint8_t seed[PRI_KEY_SIZE] = {0};
  uint8_t c_buf[APDU_COMMAND_BUFFER_SIZE] = {0};
  uint8_t r_buf[APDU_COMMAND_BUFFER_SIZE] = {0};
  CTAP_discoverable_credential dc = {0};
  CTAP_discoverable_credential credentials[2] = {0};
  CTAP_rp_meta meta = {0};
  CTAP_dc_general_attr attr = {.numbers = 2, .pending_op = CTAP_DC_PENDING_NONE};
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  test_cbor_view algorithm_value, public_key, total_value;
  int64_t algorithm;
  uint64_t total_credentials;
  size_t cm_pin_msg_len;
  size_t cm_req_len;
  size_t response_len = 0;

  init_apdu_buffer();
  device_init();
  assert_int_equal(ctap_install(1), 0);

  sha256_raw((const uint8_t *)"demo.yubico.com", sizeof("demo.yubico.com") - 1, dc.credential_id.rp_id_hash);
  assert_int_equal(
      generate_key_handle(&dc.credential_id, seed, COSE_ALG_ML_DSA_65, 1, CRED_PROTECT_VERIFICATION_OPTIONAL, false),
      0);
  assert_int_equal(ml_dsa_65_keygen(expected_public_key, NULL, NULL, seed), 0);
  dc.user.id[0] = 1;
  dc.user.id_size = 1;
  memcpy(&credentials[0], &dc, sizeof(dc));
  memcpy(&credentials[1], &dc, sizeof(dc));
  assert_int_equal(generate_key_handle(&credentials[1].credential_id, seed, COSE_ALG_ML_DSA_65, 1,
                                       CRED_PROTECT_VERIFICATION_OPTIONAL, false),
                   0);
  credentials[1].user.id[0] = 2;
  memcpy(meta.rp_id_hash, dc.credential_id.rp_id_hash, SHA256_DIGEST_LENGTH);
  memcpy(meta.rp_id, "demo.yubico.com", sizeof("demo.yubico.com") - 1);
  meta.rp_id_len = sizeof("demo.yubico.com") - 1;
  meta.live_count = 2;
  write_ctap_dc_fixture(credentials, 2, &meta, 1, &attr);

  assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  cp_reset_pin_uv_auth_token();
  cp_begin_using_uv_auth_token(false);
  cp_set_permission(CP_PERMISSION_CM);
  cm_pin_msg_len = build_enumerate_credentials_pin_message(cm_pin_msg, dc.credential_id.rp_id_hash, true);
  cp_test_authenticate_pin_token(cm_pin_msg, cm_pin_msg_len, pin_auth, 1);
  cm_req_len = build_third_party_payment_credential_management(cm_req, dc.credential_id.rp_id_hash, pin_auth, true);
  assert_true(cm_req_len <= UINT8_MAX);
  cm_apdu[0] = 0x80;
  cm_apdu[1] = CTAP_INS_MSG;
  cm_apdu[4] = (uint8_t)cm_req_len;
  memcpy(cm_apdu + 5, cm_req, cm_req_len);

  assert_int_equal(build_capdu(&capdu, cm_apdu, 5 + cm_req_len), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_true(rapdu.len > 1);
  assert_int_equal(rapdu.data[0], CTAP1_ERR_SUCCESS);
  assert_int_equal(test_cbor_is_canonical(rapdu.data + 1, rapdu.len - 1), 0);
  assert_int_equal(test_cbor_map_lookup_int_key(rapdu.data + 1, rapdu.len - 1, CM_RESP_PUBLIC_KEY, &public_key), -1);
  assert_int_equal(
      test_cbor_map_lookup_int_key(rapdu.data + 1, rapdu.len - 1, CM_RESP_VENDOR_ALGORITHM, &algorithm_value), 0);
  assert_int_equal(test_cbor_get_int(algorithm_value, &algorithm), 0);
  assert_int_equal(algorithm, COSE_ALG_ML_DSA_65);
  assert_int_equal(test_cbor_map_lookup_int_key(rapdu.data + 1, rapdu.len - 1, CM_RESP_TOTAL_CREDENTIALS, &total_value),
                   0);
  assert_int_equal(test_cbor_get_uint(total_value, &total_credentials), 0);
  assert_int_equal(total_credentials, 2);

  cm_req_len = build_credential_management_get_next(cm_req);
  cm_apdu[4] = (uint8_t)cm_req_len;
  memcpy(cm_apdu + 5, cm_req, cm_req_len);
  assert_int_equal(build_capdu(&capdu, cm_apdu, 5 + cm_req_len), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_true(rapdu.len > 1);
  assert_int_equal(rapdu.data[0], CTAP1_ERR_SUCCESS);
  assert_int_equal(test_cbor_is_canonical(rapdu.data + 1, rapdu.len - 1), 0);
  assert_int_equal(test_cbor_map_lookup_int_key(rapdu.data + 1, rapdu.len - 1, CM_RESP_PUBLIC_KEY, &public_key), -1);
  assert_int_equal(
      test_cbor_map_lookup_int_key(rapdu.data + 1, rapdu.len - 1, CM_RESP_VENDOR_ALGORITHM, &algorithm_value), 0);
  assert_int_equal(test_cbor_get_int(algorithm_value, &algorithm), 0);
  assert_int_equal(algorithm, COSE_ALG_ML_DSA_65);
  assert_int_equal(test_cbor_map_lookup_int_key(rapdu.data + 1, rapdu.len - 1, CM_RESP_TOTAL_CREDENTIALS, &total_value),
                   -1);

  cm_pin_msg_len = build_enumerate_credentials_pin_message(cm_pin_msg, dc.credential_id.rp_id_hash, false);
  cp_test_authenticate_pin_token(cm_pin_msg, cm_pin_msg_len, pin_auth, 1);
  cm_req_len = build_third_party_payment_credential_management(cm_req, dc.credential_id.rp_id_hash, pin_auth, false);
  cm_apdu[4] = (uint8_t)cm_req_len;
  memcpy(cm_apdu + 5, cm_req, cm_req_len);
  assert_int_equal(build_capdu(&capdu, cm_apdu, 5 + cm_req_len), 0);
  process_apdu(&capdu, &rapdu);
  assert_true((rapdu.sw & 0xFF00) == 0x6100);
  assert_true(rapdu.len > 1);
  assert_int_equal(rapdu.data[0], CTAP1_ERR_SUCCESS);
  memcpy(response, rapdu.data, rapdu.len);
  response_len = rapdu.len;

  const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};
  while (rapdu.sw != SW_NO_ERROR) {
    assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
    process_apdu(&capdu, &rapdu);
    assert_true(rapdu.sw == SW_NO_ERROR || (rapdu.sw & 0xFF00) == 0x6100);
    assert_true(response_len + rapdu.len <= sizeof(response));
    memcpy(response + response_len, rapdu.data, rapdu.len);
    response_len += rapdu.len;
  }

  assert_true(response_len > MLDSA_PK_BYTES);
  assert_int_equal(test_cbor_is_canonical(response + 1, response_len - 1), 0);
  assert_int_equal(test_cbor_map_lookup_int_key(response + 1, response_len - 1, CM_RESP_PUBLIC_KEY, &public_key), 0);
  test_cbor_view public_bytes;
  const uint8_t *public_data;
  size_t public_len;
  assert_int_equal(test_cbor_map_lookup_int_key(public_key.ptr, public_key.len, COSE_KEY_LABEL_AKP_PUB, &public_bytes),
                   0);
  assert_int_equal(test_cbor_get_byte_string(public_bytes, &public_data, &public_len), 0);
  assert_int_equal(public_len, sizeof(expected_public_key));
  assert_memory_equal(public_data, expected_public_key, public_len);
  assert_int_equal(
      test_cbor_map_lookup_int_key(response + 1, response_len - 1, CM_RESP_TOTAL_CREDENTIALS, &total_value), 0);
  assert_int_equal(test_cbor_get_uint(total_value, &total_credentials), 0);
  assert_int_equal(total_credentials, 2);

  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);
  assert_int_equal(rapdu.len, 0);
}

static void test_pin_uv_auth_clear_permissions_except_lbw(void **state) {
  (void)state;

  cp_reset_pin_uv_auth_token();
  cp_begin_using_uv_auth_token(false);
  cp_set_permission(CP_PERMISSION_MC | CP_PERMISSION_GA | CP_PERMISSION_LBW);

  cp_clear_pin_uv_auth_token_permissions_except_lbw();

  assert_false(cp_has_permission(CP_PERMISSION_MC));
  assert_false(cp_has_permission(CP_PERMISSION_GA));
  assert_true(cp_has_permission(CP_PERMISSION_LBW));
}

static void test_ctap_hid_large_cbor_response_keeps_payload(void **state) {
  (void)state;

  static uint8_t req[] = {
      CTAP_LARGE_BLOBS, 0xA2, 0x01, 0x19, HI(MAX_FRAGMENT_LENGTH), LO(MAX_FRAGMENT_LENGTH), 0x03, 0x00,
  };
  uint8_t blob[MAX_FRAGMENT_LENGTH];
  uint8_t scratch[64] = {0};
  uint8_t chunk[16] = {0};
  CTAPHID_TxSource source = {0};
  size_t written = 0;

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  for (size_t i = 0; i < sizeof(blob); ++i) {
    blob[i] = (uint8_t)i;
  }
  assert_int_equal(write_file(LB_FILE, blob, 0, sizeof(blob), 1), 0);

  assert_int_equal(ctap_process_cbor_stream_with_src(req, sizeof(req), scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                   1);
  assert_int_equal(source.total_len, 1 + 1 + 1 + 3 + sizeof(blob));
  assert_non_null(source.read);
  assert_int_equal(source.read(source.ctx, chunk, sizeof(chunk), &written), 0);
  assert_int_equal(written, sizeof(chunk));
  assert_int_equal(chunk[0], 0x00);
  assert_int_equal(chunk[1], 0xA1);
  assert_int_equal(chunk[2], 0x01);
  assert_int_equal(chunk[3], 0x59);
  assert_int_equal(chunk[4], HI(MAX_FRAGMENT_LENGTH));
  assert_int_equal(chunk[5], LO(MAX_FRAGMENT_LENGTH));
  assert_int_equal(chunk[6], 0x00);
  assert_int_equal(chunk[7], 0x01);
  uint8_t response[MAX_FRAGMENT_LENGTH + 6];
  size_t total = written;
  memcpy(response, chunk, written);
  while (total < source.total_len) {
    assert_int_equal(source.read(source.ctx, response + total, MIN(57, source.total_len - total), &written), 0);
    assert_true(written > 0);
    total += written;
  }
  assert_memory_equal(response + 6, blob, sizeof(blob));
  if (source.close) source.close(source.ctx);
}

typedef struct {
  size_t closes;
  int read_should_fail;
} ctaphid_source_ctx;

static int ctaphid_test_source_read(void *ctx, uint8_t *out, size_t max_len, size_t *written) {
  ctaphid_source_ctx *source = (ctaphid_source_ctx *)ctx;
  if (source->read_should_fail) return -1;
  if (max_len != 0) out[0] = 0;
  *written = MIN(max_len, 1);
  return 0;
}

static void ctaphid_test_source_close(void *ctx) { ((ctaphid_source_ctx *)ctx)->closes++; }

static uint8_t ctaphid_test_send_report(USBD_HandleTypeDef *pdev, uint8_t *report, uint16_t len) {
  (void)pdev;
  (void)report;
  (void)len;
  return 0;
}

static void test_ctaphid_rejected_source_closes_once(void **state) {
  (void)state;
  ctaphid_source_ctx ctx = {0};
  CTAPHID_TxSource source = {
      .total_len = UINT16_MAX + (size_t)1,
      .read = ctaphid_test_source_read,
      .close = ctaphid_test_source_close,
      .ctx = &ctx,
  };

  CTAPHID_Init(ctaphid_test_send_report);
  assert_int_equal(CTAPHID_SendStreamSource(1, CTAPHID_CBOR, &source), -1);
  assert_int_equal(ctx.closes, 1);
  assert_false(CTAPHID_TxBusy());
}

static void test_ctaphid_active_source_failure_closes_once(void **state) {
  (void)state;
  ctaphid_source_ctx ctx = {.read_should_fail = 1};
  CTAPHID_TxSource source = {
      .total_len = 1,
      .read = ctaphid_test_source_read,
      .close = ctaphid_test_source_close,
      .ctx = &ctx,
  };

  CTAPHID_Init(ctaphid_test_send_report);
  assert_int_equal(CTAPHID_SendStreamSource(1, CTAPHID_CBOR, &source), -1);
  assert_int_equal(ctx.closes, 1);
  assert_false(CTAPHID_TxBusy());
}

static void test_ctap_get_info_reports_transport_msg_size(void **state) {
  (void)state;

  static uint8_t req[] = {CTAP_GET_INFO};
  uint8_t scratch[64] = {0};
  uint8_t resp[512] = {0};
  CTAPHID_TxSource source = {0};
  size_t written = 0;
  const uint8_t expected[] = {GI_RESP_MAX_MSG_SIZE, 0x19, HI(CTAP_MAX_MSG_SIZE), LO(CTAP_MAX_MSG_SIZE)};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(ctap_process_cbor_stream_with_src(req, sizeof(req), scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                   1);
  assert_non_null(source.read);
  assert_int_equal(read_tx_source_all(&source, resp, sizeof(resp), &written), 0);
  assert_non_null(find_bytes(resp, written, expected, sizeof(expected)));
  if (source.close) source.close(source.ctx);
}

static void test_get_response_after_reset_without_pending_response(void **state) {
  (void)state;

  static const uint8_t get_response[] = {
      0x00, 0xC0, 0x00, 0x00, 0x2D,
  };

  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);

  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);
}

// ---------------------------------------------------------------------------
// Streaming response source coverage
//
// `apdu_response_source_set` + `apdu_output` are the streaming primitive
// used by PIV / OpenPGP / NFC FIDO to emit responses larger than the APDU
// buffer. The tests below exercise:
//   - the multi-chunk read loop driven by GET RESPONSE
//   - the tail-restore branch that protects bytes the caller will overwrite
//     with the SW trailer when the source is aliased on shared_io_buffer
//   - the read-failure error path (sets sh->sw to SW_UNABLE_TO_PROCESS)
//   - the close callback bookkeeping
//
// Each callback uses static state because the response source API stores raw
// pointers (no per-source allocation) and we want to verify ordering.

typedef struct {
  const uint8_t *data;
  size_t total;
  size_t reads;
  size_t closes;
  int read_should_fail;
} streaming_source_ctx;

static streaming_source_ctx stream_ctx;

static int streaming_source_read(void *ctx, uint32_t offset, uint8_t *buf, uint16_t len) {
  streaming_source_ctx *s = (streaming_source_ctx *)ctx;
  s->reads++;
  if (s->read_should_fail) return -1;
  if (offset > s->total || len > s->total - offset) return -1;
  memcpy(buf, s->data + offset, len);
  return len;
}

static void streaming_source_close(void *ctx) {
  streaming_source_ctx *s = (streaming_source_ctx *)ctx;
  s->closes++;
}

static void test_pending_ccid_response_cannot_be_abandoned_by_ctaphid(void **state) {
  (void)state;

  static const uint8_t payload[300] = {0};
  init_apdu_buffer();
  device_init();
  stream_ctx = (streaming_source_ctx){.data = payload, .total = sizeof(payload)};

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);
  apdu_response_source_set(sizeof(payload), SW_NO_ERROR, streaming_source_read, streaming_source_close, &stream_ctx);
  assert_true(apdu_response_source_active());

  set_test_tick(3600100);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), -1);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CCID);
  assert_true(apdu_response_source_active());
  assert_int_equal(stream_ctx.closes, 0);
  assert_int_equal(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(stream_ctx.closes, 1);
  set_test_tick(0);
}

static void test_active_ccid_transfer_cannot_be_preempted(void **state) {
  (void)state;

  static const uint8_t payload[300] = {0};
  init_apdu_buffer();
  device_init();
  stream_ctx = (streaming_source_ctx){.data = payload, .total = sizeof(payload)};

  assert_int_equal(acquire_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID), 0);
  apdu_response_source_set(sizeof(payload), SW_NO_ERROR, streaming_source_read, streaming_source_close, &stream_ctx);

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), -1);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CCID);
  assert_true(apdu_response_source_active());
  assert_int_equal(stream_ctx.closes, 0);

  release_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID);
  assert_true(apdu_response_source_active());
  assert_int_equal(stream_ctx.closes, 0);
  apdu_response_source_clear();
  assert_false(apdu_response_source_active());
  assert_int_equal(stream_ctx.closes, 1);
}

static void test_openpgp_ccid_idle_timeout_preserves_pin_on_reselect(void **state) {
  (void)state;

  static const uint8_t select_openpgp[] = {
      0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01,
  };
  static const uint8_t verify_pw1[] = {
      0x00, 0x20, 0x00, 0x81, 0x06, '1', '2', '3', '4', '5', '6',
  };
  static const uint8_t query_pw1[] = {0x00, 0x20, 0x00, 0x81};
  uint8_t c_buf[16], r_buf[16];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(openpgp_install(1), 0);
  set_test_tick(100);

  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(build_capdu(&capdu, select_openpgp, sizeof(select_openpgp)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, verify_pw1, sizeof(verify_pw1)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Passing the lease deadline does not represent a card reset. The same
  // transport can resume and SELECT the current applet without losing PW1.
  set_test_tick(2101);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(build_capdu(&capdu, select_openpgp, sizeof(select_openpgp)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, query_pw1, sizeof(query_pw1)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Native HID borrows execution without resetting the APDU card context.
  set_test_tick(4102);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), 0);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), -1);
  device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);

  assert_int_equal(build_capdu(&capdu, query_pw1, sizeof(query_pw1)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  set_test_tick(0);
}

// SP 800-73-4 Part 2 §3.1.1: re-selecting the PIV Card Application (full or
// right-truncated AID) must leave all security status indicators unchanged;
// they are reset only when the selected application changes (piv_poweroff).
static void test_piv_reselect_preserves_security_status(void **state) {
  (void)state;

  static const uint8_t select_piv[] = {
      0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
  };
  static const uint8_t select_piv_rid_only[] = {
      0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08,
  };
  static const uint8_t select_openpgp[] = {
      0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01,
  };
  static const uint8_t verify_pin[] = {
      0x00, 0x20, 0x00, 0x80, 0x08, '1', '2', '3', '4', '5', '6', 0xFF, 0xFF,
  };
  static const uint8_t query_pin[] = {0x00, 0x20, 0x00, 0x80};

  uint8_t c_buf[16], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, verify_pin, sizeof(verify_pin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Re-selecting PIV (full AID) must keep PIN verified.
  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, query_pin, sizeof(query_pin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Re-selecting via the right-truncated RID-only AID must also keep PIN verified.
  assert_int_equal(build_capdu(&capdu, select_piv_rid_only, sizeof(select_piv_rid_only)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, query_pin, sizeof(query_pin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Selecting a different application drops the PIV security status.
  assert_int_equal(build_capdu(&capdu, select_openpgp, sizeof(select_openpgp)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, query_pin, sizeof(query_pin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_PIN_RETRIES | 3);
}

static void test_response_source_multi_chunk_get_response(void **state) {
  (void)state;
  init_apdu_buffer();

  // 600 bytes is enough to require three GET RESPONSE rounds at the 250-byte
  // streaming chunk size (250 + 250 + 100).
  static uint8_t payload[600];
  for (size_t i = 0; i < sizeof(payload); ++i)
    payload[i] = (uint8_t)(i * 7 + 1);

  stream_ctx = (streaming_source_ctx){.data = payload, .total = sizeof(payload)};
  apdu_response_source_set((uint32_t)sizeof(payload), SW_NO_ERROR, streaming_source_read, streaming_source_close,
                           &stream_ctx);
  assert_int_equal(apdu_response_source_active(), 1);

  uint8_t c_buf[64], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  static const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};

  // Round 1: 250 bytes, 0x61FF (more than 0xFF remaining).
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 250);
  assert_int_equal(rapdu.sw, 0x61FF);
  assert_memory_equal(rapdu.data, payload, 250);

  // Round 2: another 250 bytes, still 0x61FF (100 remaining).
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 250);
  assert_int_equal(rapdu.sw, 0x6164);
  assert_memory_equal(rapdu.data, payload + 250, 250);

  // Round 3: final 100 bytes + 0x9000.
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 100);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_memory_equal(rapdu.data, payload + 500, 100);

  // Stream is finalized; close callback must have fired exactly once.
  assert_int_equal(apdu_response_source_active(), 0);
  assert_int_equal(stream_ctx.closes, 1);
  assert_int_equal(stream_ctx.reads, 3);

  // A trailing GET RESPONSE without a pending stream is rejected.
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);
}

// Source that reads directly from shared_io_buffer, exercising the case where
// the source data IS the response buffer (e.g. PIV / OpenPGP staging the
// payload in shared_io_buffer before calling apdu_response_source_set with
// ctx == shared_io_buffer-relative pointer). The interesting bug this guards
// against: after the first chunk, the transport stamps the SW trailer at
// sh->data + sh->len, which lands inside the source's still-pending data;
// apdu_output must save and restore those bytes around the SW stamp so the
// next chunk's read gets the original payload.
static int shared_buffer_source_read(void *ctx, uint32_t offset, uint8_t *buf, uint16_t len) {
  (void)ctx;
  // The source data lives in shared_io_buffer at the "source view" offset
  // we set up before kicking the stream. memmove handles the buffer overlap
  // when buf == shared_io_buffer + 0 and the source data starts at the same
  // address (first chunk is a no-op copy; later chunks read from forward
  // offsets and write back near the start).
  memmove(buf, shared_io_buffer + offset, len);
  return len;
}

static void test_response_source_tail_restore_on_shared_buffer(void **state) {
  (void)state;
  init_apdu_buffer();

  // Stage 260 bytes of payload directly into shared_io_buffer. The source
  // reads from shared_io_buffer and writes back to it.
  for (size_t i = 0; i < 260; ++i)
    shared_io_buffer[i] = (uint8_t)(0x40 + (i & 0x3F));
  const uint8_t expected_byte250 = shared_io_buffer[250];
  const uint8_t expected_byte251 = shared_io_buffer[251];
  assert_int_not_equal(expected_byte250, 0x61);
  assert_int_not_equal(expected_byte251, 0x0A);

  stream_ctx = (streaming_source_ctx){.data = NULL, .total = 260};
  apdu_response_source_set(260, SW_NO_ERROR, shared_buffer_source_read, streaming_source_close, &stream_ctx);

  CAPDU capdu = {.data = shared_io_buffer};
  RAPDU rapdu = {.data = shared_io_buffer};
  static const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};

  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 250);
  assert_int_equal(rapdu.sw, 0x610A);
  // First chunk content: payload[0..249] which still equals the original
  // staging bytes since memmove covers same-source/dest.
  for (size_t i = 0; i < 250; ++i)
    assert_int_equal(rapdu.data[i], (uint8_t)(0x40 + (i & 0x3F)));

  // Simulate the transport stamping the 2-byte SW trailer right after the
  // chunk data. This corrupts shared_io_buffer[250..251], which is what the
  // source would otherwise return on the next read.
  shared_io_buffer[250] = 0x61;
  shared_io_buffer[251] = 0x0A;

  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 10);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  // The tail-restore branch must have written the saved bytes back to
  // shared_io_buffer[250..251] before the source read; otherwise the first
  // two output bytes would be 0x61 0x0A.
  assert_int_equal(rapdu.data[0], expected_byte250);
  assert_int_equal(rapdu.data[1], expected_byte251);
  assert_int_equal(stream_ctx.closes, 1);
}

static void test_response_source_read_failure_clears_state(void **state) {
  (void)state;
  init_apdu_buffer();

  static uint8_t payload[300];
  memset(payload, 0xAA, sizeof(payload));
  stream_ctx = (streaming_source_ctx){.data = payload, .total = sizeof(payload), .read_should_fail = 1};
  apdu_response_source_set((uint32_t)sizeof(payload), SW_NO_ERROR, streaming_source_read, streaming_source_close,
                           &stream_ctx);

  uint8_t c_buf[64], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  static const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};

  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_UNABLE_TO_PROCESS);
  assert_int_equal(apdu_response_source_active(), 0);
  // close should still fire so applets release their backing storage.
  assert_int_equal(stream_ctx.closes, 1);
}

static void check_apdu_output_chaining_aliased_buffer(uint16_t first_le, uint16_t continuation_le) {
  init_apdu_buffer();

  enum { RESP_LEN = 280 };
  uint8_t expected[RESP_LEN];
  uint16_t expected_offset = 0;
  static const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};
  for (size_t i = 0; i < RESP_LEN; ++i)
    expected[i] = (uint8_t)(0x80 + (i & 0x3F));

  memcpy(shared_io_buffer, expected, RESP_LEN);
  RAPDU_CHAINING rc = {
      .rapdu.data = shared_io_buffer,
      .rapdu.len = RESP_LEN,
      .rapdu.sw = SW_NO_ERROR,
      .sent = 0,
  };
  RAPDU sh = {.data = shared_io_buffer};

  for (uint8_t first = 1; expected_offset < RESP_LEN; first = 0) {
    sh.len = first ? first_le : continuation_le;
    const uint16_t expected_len = MIN(sh.len, RESP_LEN - expected_offset);
    assert_int_equal(apdu_output(&rc, &sh), 0);
    assert_int_equal(sh.len, expected_len);
    assert_memory_equal(sh.data, expected + expected_offset, expected_len);
    expected_offset += expected_len;

    if (expected_offset < RESP_LEN) {
      assert_true(HI(sh.sw) == 0x61);
      shared_io_buffer[sh.len] = HI(sh.sw);
      shared_io_buffer[sh.len + 1] = LO(sh.sw);
      memcpy(shared_io_buffer, get_response, sizeof(get_response));
    } else {
      assert_int_equal(sh.sw, SW_NO_ERROR);
    }
  }
}

// Exercise the 32-byte protected boundary, the formerly unprotected 33-byte
// tail, a small first Le that requires an overlapping in-buffer move, and a
// zero first Le (Le absent): the latter sends no bytes on the first command,
// so `sent` stays 0 and the GET RESPONSE continuation must still restore the
// tail clobbered by the SW trailer / incoming GET RESPONSE bytes.
static void test_apdu_output_chaining_aliased_buffer(void **state) {
  (void)state;
  check_apdu_output_chaining_aliased_buffer(248, APDU_BUFFER_SIZE);
  check_apdu_output_chaining_aliased_buffer(247, APDU_BUFFER_SIZE);
  check_apdu_output_chaining_aliased_buffer(1, 200);
  check_apdu_output_chaining_aliased_buffer(0, APDU_BUFFER_SIZE);
}

// A pending RAPDU chain must be abandoned when a new non-GET-RESPONSE command
// is dispatched (ISO 7816-4). Regression test for the stale-chain revival
// observed on hardware: PIV VERSION with Le absent leaves a 3-byte pending
// chain (sent=0, len=3); the subsequent SELECT + READ_VERSION go through
// handlers that never touch rapdu_chaining.rapdu, so a stale len survived
// with a reset sent=0, and a GET RESPONSE was then served leftover bytes
// from the shared I/O buffer with SW=9000.
static void test_new_command_abandons_pending_rapdu_chain(void **state) {
  (void)state;

  static const uint8_t select_piv[] = {
      0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
  };
  static const uint8_t piv_version_no_le[] = {0x00, 0xFD, 0x00, 0x00};
  static const uint8_t select_admin[] = {0x00, 0xA4, 0x04, 0x00, 0x05, 0xF0, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t admin_read_version[] = {0x00, 0x31, 0x00, 0x00, 0x00};
  static const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};

  uint8_t c_buf[64], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();

  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Chain pending: 3-byte response, nothing sent yet (Le absent).
  assert_int_equal(build_capdu(&capdu, piv_version_no_le, sizeof(piv_version_no_le)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, 0x6103);
  assert_int_equal(rapdu.len, 0);

  // New commands abandon the chain, even though these handlers write only the
  // transport RAPDU and never touch rapdu_chaining.
  assert_int_equal(build_capdu(&capdu, select_admin, sizeof(select_admin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, admin_read_version, sizeof(admin_read_version)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_true(rapdu.len > 0);

  // Nothing may be pending now: GET RESPONSE is an error, not a replay of
  // stale buffer bytes with SW=9000.
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);
}

// A pending chain must also die with the card-side APDU context: CCID slot
// power off/on calls device_applet_session_reset(), after which a stray
// GET RESPONSE must not be served stale buffer contents.
static void test_session_reset_drops_pending_rapdu_chain(void **state) {
  (void)state;

  static const uint8_t select_piv[] = {
      0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
  };
  static const uint8_t piv_version_no_le[] = {0x00, 0xFD, 0x00, 0x00};
  static const uint8_t get_response[] = {0x00, 0xC0, 0x00, 0x00, 0x00};

  uint8_t c_buf[64], r_buf[1024];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  testmode_set_initial_ticks(0);
  testmode_set_initial_ticks(device_get_tick());

  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Variant 1: no session owned (e.g. chain created over NFC, which does not
  // take a session) — slot reset must still drop the chain.
  assert_int_equal(build_capdu(&capdu, piv_version_no_le, sizeof(piv_version_no_le)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, 0x6103);

  assert_int_equal(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);

  // Variant 2: the owning transport explicitly resets the context.
  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(build_capdu(&capdu, piv_version_no_le, sizeof(piv_version_no_le)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, 0x6103);

  assert_int_equal(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID), 0);
  assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);
}

static void check_fido_usb_private_management_select(apdu_transport_t transport) {
  static const uint8_t standard[] = {0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1, 0};
  static const uint8_t management[] = {0, 0xa4, 4, 0, 8, 0xf0, 0x43, 0x41, 0x4e, 0x4f, 0x46, 0x49, 0x44, 0};
  static const uint8_t obsolete[] = {0, 0xa4, 4, 0, 8, 0xf0, 0, 0, 0, 0, 0xf1, 0xd0, 2, 0};
  static const uint8_t get_response[] = {0, 0xc0, 0, 0, 0};
  static const uint8_t info[] = {0x80, 0x10, 0, 0, 1, 4, 0};
  static const uint8_t version[] = {0, 3, 0, 0, 0};
  uint8_t command[32], response[APDU_COMMAND_BUFFER_SIZE];
  CAPDU capdu = {.data = command};
  RAPDU rapdu = {.data = response};
  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, standard, sizeof(standard)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
  assert_int_equal(build_capdu(&capdu, info, sizeof(info)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
  assert_false(apdu_response_source_active());
  assert_int_equal(build_capdu(&capdu, obsolete, sizeof(obsolete)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  assert_int_equal(build_capdu(&capdu, management, sizeof(management)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
  assert_int_equal(build_capdu(&capdu, standard, sizeof(standard)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  for (size_t len = sizeof(management) - 1; len <= sizeof(management); ++len) {
    assert_int_equal(build_capdu(&capdu, management, len), 0);
    process_apdu_from(&capdu, &rapdu, transport);
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    assert_int_equal(rapdu.len, 6);
    assert_memory_equal(rapdu.data, "U2F_V2", 6);
  }
  assert_int_equal(build_capdu(&capdu, info, sizeof(info)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_int_equal(rapdu.sw & 0xff00, 0x6100);
  assert_int_equal(rapdu.data[0], CTAP1_ERR_SUCCESS);
  size_t total = rapdu.len;
  unsigned rounds = 0;
  while ((rapdu.sw & 0xff00) == 0x6100) {
    assert_true(++rounds < 16);
    assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
    process_apdu_from(&capdu, &rapdu, transport);
    total += rapdu.len;
  }
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_true(total > APDU_BUFFER_SIZE);
  assert_false(apdu_response_source_active());

  // Leave another response pending to verify failed SELECT abandons it.
  assert_int_equal(build_capdu(&capdu, info, sizeof(info)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_int_equal(rapdu.sw & 0xff00, 0x6100);

  // Standard USB SELECT followed by U2F_VERSION cannot borrow Console selection.
  assert_int_equal(build_capdu(&capdu, standard, sizeof(standard)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_false(apdu_response_source_active());
  assert_int_equal(build_capdu(&capdu, version, sizeof(version)), 0);
  process_apdu_from(&capdu, &rapdu, transport);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  for (uint8_t len = 7; len <= 9; len += 2) {
    uint8_t invalid[14];
    memcpy(invalid, management, sizeof(management));
    invalid[4] = len;
    assert_int_equal(build_capdu(&capdu, invalid, 5 + len), 0);
    process_apdu_from(&capdu, &rapdu, transport);
    assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
  }

  // Failed USB APDU discovery leaves native HID discovery usable.
  hid_capture_count = 0;
  CTAPHID_Init(capture_hid_report);
  CTAPHID_FRAME frame = {0};
  frame.cid = 0x12345678;
  frame.init.cmd = CTAPHID_CBOR;
  frame.init.bcnth = 0;
  frame.init.bcntl = 1;
  frame.init.data[0] = CTAP_GET_INFO;
  assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
  assert_int_equal(CTAPHID_Loop(0), LOOP_SUCCESS);
  assert_true(hid_capture_count > 1);
  assert_int_equal(hid_capture[0].init.cmd, CTAPHID_CBOR);
  assert_int_equal(hid_capture[0].init.data[0], CTAP1_ERR_SUCCESS);
  device_applet_session_clear();
}

static void test_fido_usb_private_management_select(void **state) {
  (void)state;
  check_fido_usb_private_management_select(APDU_TRANSPORT_CCID);
  check_fido_usb_private_management_select(APDU_TRANSPORT_WEBUSB);
}

// fido_apdu_input rejects chains whose accumulated length would exceed the
// PKE staging buffer. Send maximum-sized chained APDUs until APDU_CHAINING_OVERFLOW
// fires, which process_apdu maps to SW_WRONG_LENGTH and which must also reset
// the chain so subsequent commands can run.
static void test_fido_apdu_chain_overflow_returns_wrong_length(void **state) {
  (void)state;

  static const uint8_t select_fido[] = {
      0x00, 0xA4, 0x04, 0x00, 0x08, 0xF0, 0x43, 0x41, 0x4E, 0x4F, 0x46, 0x49, 0x44,
  };

  uint8_t c_buf[512], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  set_nfc_state(0);

  assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  // Build a maximally-sized chained APDU (CLA=0x90, INS=0x10, Lc=0xFF=255).
  uint8_t big[5 + 255];
  big[0] = 0x90;
  big[1] = 0x10;
  big[2] = 0x00;
  big[3] = 0x00;
  big[4] = 0xFF;
  memset(big + 5, 0xAB, 255);

  size_t total = 0;
  for (int i = 0; i < 32; ++i) {
    assert_int_equal(build_capdu(&capdu, big, sizeof(big)), 0);
    process_apdu(&capdu, &rapdu);
    if (rapdu.sw == SW_WRONG_LENGTH) {
      // Overflow correctly signaled. fido_capdu_reset was called on this
      // path, releasing PKE; we should now be able to acquire it elsewhere.
      assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV), 0);
      assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_PIV), 0);
      return;
    }
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    total += 255;
  }
  fail_msg("Expected SW_WRONG_LENGTH after %zu accumulated bytes", total);
}

static void test_response_source_clear_calls_close(void **state) {
  (void)state;
  init_apdu_buffer();

  static const uint8_t payload[16] = {0};
  stream_ctx = (streaming_source_ctx){.data = payload, .total = sizeof(payload)};
  apdu_response_source_set((uint32_t)sizeof(payload), SW_NO_ERROR, streaming_source_read, streaming_source_close,
                           &stream_ctx);
  assert_int_equal(apdu_response_source_active(), 1);
  assert_int_equal(stream_ctx.closes, 0);

  apdu_response_source_clear();
  assert_int_equal(apdu_response_source_active(), 0);
  assert_int_equal(stream_ctx.closes, 1);

  // Clearing again is a no-op; close must not fire twice.
  apdu_response_source_clear();
  assert_int_equal(stream_ctx.closes, 1);
}

static void test_fido_magic_reboot_after_reset_without_select(void **state) {
  (void)state;

  static const uint8_t magic_reboot_apdu[] = {
      0x00, 0xEE, 0x00, 0x00, 0x04, 0x12, 0x56, 0xAB, 0xF0,
  };

  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, magic_reboot_apdu, sizeof(magic_reboot_apdu)), 0);
  process_apdu(&capdu, &rapdu);

  assert_int_equal(rapdu.len, 0);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
}

static void admin_send(CAPDU *capdu, RAPDU *rapdu, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                       uint16_t lc, uint32_t le) {
  capdu->cla = 0x00;
  capdu->ins = ins;
  capdu->p1 = p1;
  capdu->p2 = p2;
  capdu->lc = lc;
  capdu->le = le;
  if (lc > 0) memcpy(capdu->data, data, lc);

  admin_process_apdu(capdu, rapdu);
}

static void test_admin_chained_fido_cert_write(void **state) {
  (void)state;

  static const uint8_t first[] = {0x30, 0x03, 0x01};
  static const uint8_t second[] = {0x01, 0x00};
  static const uint8_t expected[] = {0x30, 0x03, 0x01, 0x01, 0x00};
  static const uint8_t default_pin[] = {'1', '2', '3', '4', '5', '6'};
  uint8_t c_buf[sizeof(default_pin)];
  uint8_t r_buf[sizeof(expected)];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  admin_send(&capdu, &rapdu, ADMIN_INS_VERIFY, 0x00, 0x00, default_pin, sizeof(default_pin), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  capdu.cla = 0x10;
  capdu.ins = ADMIN_INS_WRITE_FIDO_CERT;
  capdu.p1 = 0x00;
  capdu.p2 = 0x00;
  capdu.lc = sizeof(first);
  capdu.le = 0;
  memcpy(capdu.data, first, sizeof(first));
  admin_process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  capdu.cla = 0x00;
  capdu.lc = sizeof(second);
  memcpy(capdu.data, second, sizeof(second));
  admin_process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(read_file(CTAP_CERT_FILE, r_buf, 0, sizeof(r_buf)), sizeof(expected));
  assert_memory_equal(r_buf, expected, sizeof(expected));

  capdu.cla = 0x10;
  capdu.ins = ADMIN_INS_READ_VERSION;
  capdu.lc = 0;
  admin_process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_CLA_NOT_SUPPORTED);
}

static void admin_verify_default_pin(CAPDU *capdu, RAPDU *rapdu) {
  static const uint8_t default_pin[] = {'1', '2', '3', '4', '5', '6'};

  admin_send(capdu, rapdu, ADMIN_INS_VERIFY, 0x00, 0x00, default_pin, sizeof(default_pin), 0);
  assert_int_equal(rapdu->sw, SW_NO_ERROR);
  assert_int_equal(rapdu->len, 0);
}

static void admin_set_feature_mask(CAPDU *capdu, RAPDU *rapdu, uint8_t mask) {
  admin_send(capdu, rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_FEATURE, mask, NULL, 0, 0);
  assert_int_equal(rapdu->sw, SW_NO_ERROR);
  assert_int_equal(rapdu->len, 0);
}

static void test_rejected_usb_select_clears_fido_state(void **state) {
  (void)state;
  static const uint8_t management[] = {0, 0xa4, 4, 0, 8, 0xf0, 0x43, 0x41, 0x4e, 0x4f, 0x46, 0x49, 0x44, 0};
  static const uint8_t bad_p2[] = {0, 0xa4, 4, 1, 8, 0xf0, 0x43, 0x41, 0x4e, 0x4f, 0x46, 0x49, 0x44, 0};
  static const uint8_t piv[] = {0, 0xa4, 4, 0, 9, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 0};
#if ENABLE_APPLET_NDEF
  static const uint8_t ndef[] = {0, 0xa4, 4, 0, 7, 0xd2, 0x76, 0, 0, 0x85, 1, 1, 0};
#endif
  static const uint8_t version[] = {0, 3, 0, 0, 0};
  static const uint8_t info[] = {0x80, 0x10, 0, 0, 1, 4, 0};
  static const uint8_t get_response[] = {0, 0xc0, 0, 0, 0};
  const struct {
    const uint8_t *command;
    size_t len;
    uint16_t sw;
  } rejected[] = {
      {bad_p2, sizeof(bad_p2), SW_WRONG_P1P2},
      {piv, sizeof(piv), SW_FILE_NOT_FOUND},
#if ENABLE_APPLET_NDEF
      {ndef, sizeof(ndef), SW_FILE_NOT_FOUND},
#endif
  };
  const apdu_transport_t transports[] = {APDU_TRANSPORT_CCID, APDU_TRANSPORT_WEBUSB};
  uint8_t command[32], response[APDU_COMMAND_BUFFER_SIZE];
  CAPDU capdu = {.data = command};
  RAPDU rapdu = {.data = response};
  init_apdu_buffer();
  device_init();
  assert_int_equal(admin_install(1), 0);
  admin_verify_default_pin(&capdu, &rapdu);
  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK & ~ADMIN_FEATURE_PIV_CCID);
  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_NDEF, 0, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  for (size_t t = 0; t < sizeof(transports) / sizeof(transports[0]); ++t) {
    for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
      assert_int_equal(build_capdu(&capdu, management, sizeof(management)), 0);
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw, SW_NO_ERROR);
      assert_int_equal(build_capdu(&capdu, info, sizeof(info)), 0);
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw & 0xff00, 0x6100);
      ctap_test_seed_credential_management_state();
      assert_true(ctap_test_credential_management_state_active());
      assert_int_equal(build_capdu(&capdu, rejected[i].command, rejected[i].len), 0);
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw, rejected[i].sw);
      assert_false(ctap_test_credential_management_state_active());
      assert_false(apdu_response_source_active());
      assert_int_equal(build_capdu(&capdu, get_response, sizeof(get_response)), 0);
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw, SW_COMMAND_NOT_ALLOWED);
      assert_int_equal(build_capdu(&capdu, version, sizeof(version)), 0);
      process_apdu_from(&capdu, &rapdu, transports[t]);
      assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
    }
  }
  assert_int_equal(admin_install(1), 0);
}

static uint32_t admin_usage_record_bytes(const uint8_t *data, uint8_t id, uint8_t *flags) {
  for (size_t off = 0; off < ADMIN_APPLET_USAGE_RESPONSE_LENGTH; off += ADMIN_APPLET_USAGE_RECORD_LENGTH) {
    if (data[off] != id) continue;
    if (flags) *flags = data[off + 1];
    return ((uint32_t)data[off + 2] << 24) | ((uint32_t)data[off + 3] << 16) | ((uint32_t)data[off + 4] << 8) |
           data[off + 5];
  }
  fail_msg("admin applet usage id %u not found", id);
  return 0;
}

static void test_admin_platform_config_and_serial_apdus(void **state) {
  (void)state;

  uint8_t c_buf[ADMIN_KBD_KEYMAP_LENGTH];
  uint8_t r_buf[ADMIN_KBD_KEYMAP_LENGTH];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(admin_install(1), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_CONFIG, 0x00, 0x00, NULL, 0, 6);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 6);
  assert_int_equal(rapdu.data[0], 1);
  assert_int_equal(rapdu.data[3], 1);
  assert_int_equal(rapdu.data[4], 1);
  assert_int_equal(rapdu.data[5], ADMIN_FEATURE_MASK);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_CONFIG, 0x01, 0x00, NULL, 0, 6);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_CONFIG, 0x00, 0x00, NULL, 0, 5);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_LED_ON, 0x00, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_SECURITY_STATUS_NOT_SATISFIED);

  admin_verify_default_pin(&capdu, &rapdu);

  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_LED_ON, 0x00, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(device_config_is_led_normally_on(), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_NDEF, 0x00, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(device_config_is_ndef_enabled(), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_WEBUSB_LANDING, 0x00, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(device_config_is_webusb_landing_enabled(), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_FEATURE, ADMIN_FEATURE_MASK | 0x80, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  uint8_t feature_value = 0;
  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, ADMIN_P1_CFG_FEATURE, ADMIN_FEATURE_MASK, &feature_value, 1, 0);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_set_feature_mask(&capdu, &rapdu, 0);
  assert_int_equal(device_config_is_pass_enabled(), 0);
  assert_int_equal(device_config_is_openpgp_ccid_enabled(), 0);
  assert_int_equal(device_config_is_openpgp_nfc_enabled(), 0);
  assert_int_equal(device_config_is_piv_ccid_enabled(), 0);
  assert_int_equal(device_config_is_piv_nfc_enabled(), 0);
  assert_int_equal(device_config_is_webauthn_enabled(), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_CONFIG, 0x7F, 0x00, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_CONFIG, 0x00, 0x00, NULL, 0, 6);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 6);
  assert_int_equal(rapdu.data[0], 0);
  assert_int_equal(rapdu.data[3], 0);
  assert_int_equal(rapdu.data[4], 0);
  assert_int_equal(rapdu.data[5], 0);

  uint8_t serial[4];
  device_config_fill_serial(serial);
  assert_memory_equal(serial, "\x00\x00\x00\x00", sizeof(serial));

  const uint8_t expected_serial[] = {0xA1, 0xB2, 0xC3, 0xD4};
  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_SN, 0x00, 0x00, expected_serial, sizeof(expected_serial), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_SN, 0x00, 0x00, NULL, 0, sizeof(expected_serial));
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, sizeof(expected_serial));
  assert_memory_equal(rapdu.data, expected_serial, sizeof(expected_serial));

  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_SN, 0x00, 0x00, expected_serial, sizeof(expected_serial), 0);
  assert_int_equal(rapdu.sw, SW_CONDITIONS_NOT_SATISFIED);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_SN, 0x00, 0x00, NULL, 0, sizeof(expected_serial) - 1);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);
}

static void test_platform_config_flags_preserve_other_state(void **state) {
  (void)state;
  admin_device_config_t saved, actual;
  uint8_t serial[4], after_serial[4];
  assert_int_equal(admin_platform_device_config_read(&saved), 0);
  assert_int_equal(admin_platform_serial_read(serial), 0);
  assert_int_equal(device_config_mark_initialized(), 0);
  const uint8_t nfc_enabled = device_config_is_nfc_enabled();
  assert_int_equal(device_config_set_nfc_enabled(0), 0);

  const admin_device_config_t input = {.led_normally_on = 1,
                                       .ndef_en = 0,
                                       .webusb_landing_en = 1,
                                       .pass_en = 0,
                                       .openpgp_ccid_en = 1,
                                       .openpgp_nfc_en = 0,
                                       .piv_ccid_en = 1,
                                       .piv_nfc_en = 0,
                                       .webauthn_en = 1};
  assert_int_equal(admin_platform_device_config_write(&input), 0);
  assert_int_equal(admin_platform_device_config_read(&actual), 0);
  assert_int_equal(actual.led_normally_on, 1);
  assert_int_equal(actual.ndef_en, 0);
  assert_int_equal(actual.webusb_landing_en, 1);
  assert_int_equal(actual.pass_en, 0);
  assert_int_equal(actual.openpgp_ccid_en, 1);
  assert_int_equal(actual.openpgp_nfc_en, 0);
  assert_int_equal(actual.piv_ccid_en, 1);
  assert_int_equal(actual.piv_nfc_en, 0);
  assert_int_equal(actual.webauthn_en, 1);
  assert_int_equal(device_config_is_initialized(), 1);
  assert_int_equal(device_config_is_nfc_enabled(), 0);
  assert_int_equal(admin_platform_serial_read(after_serial), 0);
  assert_memory_equal(after_serial, serial, sizeof(serial));

  assert_int_equal(admin_platform_device_config_write(&saved), 0);
  assert_int_equal(device_config_set_nfc_enabled(nfc_enabled), 0);
}

static void test_virt_card_config_page_persistence(void **state) {
  (void)state;
  static const char root[] = "lfs-root-config-page-test";
  static const char sidecar[] = "lfs-root-config-page-test.config";
  uint8_t page[PLATFORM_CONFIG_PAGE_SIZE];
  uint8_t restored[PLATFORM_CONFIG_PAGE_SIZE];
  memset(page, 0x5A, sizeof(page));

  assert_int_equal(virt_card_config_page_open(root, true), 0);
  assert_int_equal(platform_config_page_write(page, sizeof(page)), 0);
  assert_int_equal(virt_card_config_page_open(root, false), 0);
  assert_int_equal(platform_config_page_read(0, restored, sizeof(restored)), 0);
  assert_memory_equal(restored, page, sizeof(page));

  assert_int_equal(virt_card_config_page_open(root, true), 0);
  assert_int_equal(platform_config_page_read(0, restored, sizeof(restored)), 0);
  for (size_t i = 0; i < sizeof(restored); ++i)
    assert_int_equal(restored[i], 0xFF);
  assert_int_equal(remove(sidecar), -1);
}

static void test_admin_read_core_commit_apdu(void **state) {
  (void)state;

  uint8_t c_buf[64], r_buf[APDU_BUFFER_SIZE];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_VERSION, ADMIN_P1_READ_CORE_COMMIT, 0x00, NULL, 0, sizeof(r_buf));
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  size_t expected_len = sizeof(CANOKEY_CORE_GIT_REV) - 1;
  if (expected_len > APDU_BUFFER_SIZE) expected_len = APDU_BUFFER_SIZE;
  assert_int_equal(rapdu.len, expected_len);
  assert_memory_equal(rapdu.data, CANOKEY_CORE_GIT_REV, expected_len);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_VERSION, ADMIN_P1_READ_CORE_COMMIT, 0x01, NULL, 0, sizeof(r_buf));
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_VERSION, ADMIN_P1_READ_CORE_COMMIT + 1, 0x00, NULL, 0, sizeof(r_buf));
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);
}

static void test_admin_flash_usage_apdus(void **state) {
  (void)state;

  uint8_t c_buf[64], r_buf[ADMIN_APPLET_USAGE_RESPONSE_LENGTH];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_FLASH_USAGE, ADMIN_FLASH_USAGE_TOTAL, 0x01, NULL, 0, 2);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_FLASH_USAGE, ADMIN_FLASH_USAGE_TOTAL, 0x00, NULL, 0, 1);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_FLASH_USAGE, ADMIN_FLASH_USAGE_TOTAL, 0x00, NULL, 0, 2);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 2);

  assert_int_equal(write_file("oath", "abcd", 0, 4, 1), 0);
  assert_int_equal(write_attr("oath", ATTR_KEY, "xy", 2), 0);
  assert_int_equal(write_file("ctap_lb", "12345", 0, 5, 1), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_FLASH_USAGE, ADMIN_FLASH_USAGE_APPLETS, 0x00, NULL, 0,
             ADMIN_APPLET_USAGE_RESPONSE_LENGTH - 1);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_FLASH_USAGE, ADMIN_FLASH_USAGE_APPLETS, 0x00, NULL, 0,
             ADMIN_APPLET_USAGE_RESPONSE_LENGTH);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, ADMIN_APPLET_USAGE_RESPONSE_LENGTH);

  uint8_t flags = 0;
  assert_true(admin_usage_record_bytes(rapdu.data, ADMIN_APPLET_USAGE_ID_OATH, &flags) >= 6);
  assert_int_equal(flags & ADMIN_APPLET_USAGE_FLAG_MISSING, 0);
  assert_true(admin_usage_record_bytes(rapdu.data, ADMIN_APPLET_USAGE_ID_CTAP, &flags) >= 5);
  assert_true(admin_usage_record_bytes(rapdu.data, ADMIN_APPLET_USAGE_ID_OPENPGP, NULL) > 0);
  assert_true(admin_usage_record_bytes(rapdu.data, ADMIN_APPLET_USAGE_ID_SYSTEM, &flags) > 0);
  assert_int_equal(flags, 0);

  const uint32_t piv_before = admin_usage_record_bytes(rapdu.data, ADMIN_APPLET_USAGE_ID_PIV, NULL);
  if (get_file_size("piv-cf9") >= 0) assert_int_equal(remove_file("piv-cf9"), 0);
  if (get_file_size("piv-kf9") >= 0) assert_int_equal(remove_file("piv-kf9"), 0);
  assert_int_equal(write_file("piv-cf9", "cert", 0, 4, 1), 0);
  assert_int_equal(write_file("piv-kf9", "key", 0, 3, 1), 0);
  assert_int_equal(write_file("piv-c82", "cert", 0, 4, 1), 0);
  assert_int_equal(write_file("piv-k95", "key", 0, 3, 1), 0);
  const char *const unowned_paths[] = {"piv-c81", "piv-k96", "piv-c9b", "piv-k9A", "piv-c82-extra"};
  for (size_t i = 0; i < sizeof(unowned_paths) / sizeof(unowned_paths[0]); ++i)
    assert_int_equal(write_file(unowned_paths[i], "extra", 0, 5, 1), 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_FLASH_USAGE, ADMIN_FLASH_USAGE_APPLETS, 0x00, NULL, 0,
             ADMIN_APPLET_USAGE_RESPONSE_LENGTH);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(admin_usage_record_bytes(rapdu.data, ADMIN_APPLET_USAGE_ID_PIV, &flags), piv_before + 14);
  assert_int_equal(flags, ADMIN_APPLET_USAGE_FLAG_MISSING);

  assert_int_equal(remove_file("piv-cf9"), 0);
  assert_int_equal(remove_file("piv-kf9"), 0);
  assert_int_equal(remove_file("piv-c82"), 0);
  assert_int_equal(remove_file("piv-k95"), 0);
  for (size_t i = 0; i < sizeof(unowned_paths) / sizeof(unowned_paths[0]); ++i)
    assert_int_equal(remove_file(unowned_paths[i]), 0);
}

static void test_admin_kbd_keymap_apdus(void **state) {
  (void)state;

  uint8_t c_buf[ADMIN_KBD_KEYMAP_LENGTH];
  uint8_t r_buf[ADMIN_KBD_KEYMAP_LENGTH];
  uint8_t keymap[ADMIN_KBD_KEYMAP_LENGTH];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(admin_install(1), 0);
  admin_verify_default_pin(&capdu, &rapdu);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, ADMIN_P2_KBD_READ_LAYOUT_ID, NULL, 0, 1);
  assert_int_equal(rapdu.sw, SW_REFERENCE_DATA_NOT_FOUND);

  for (size_t i = 0; i < sizeof(keymap); ++i)
    keymap[i] = (uint8_t)(i ^ 0x5A);

  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_KBD_KEYMAP, 0x01, 0x33, keymap, sizeof(keymap), 0);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_KBD_KEYMAP, 0x00, 0x33, keymap, sizeof(keymap) - 1, 0);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_KBD_KEYMAP, 0x00, 0x33, keymap, sizeof(keymap), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 0);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, ADMIN_P2_KBD_READ_LAYOUT_ID, NULL, 0, 1);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 1);
  assert_int_equal(rapdu.data[0], 0x33);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, ADMIN_P2_KBD_READ_KEYMAP, NULL, 0,
             ADMIN_KBD_KEYMAP_LENGTH - 1);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, ADMIN_P2_KBD_READ_KEYMAP, keymap, 1,
             ADMIN_KBD_KEYMAP_LENGTH);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, ADMIN_P2_KBD_READ_KEYMAP, NULL, 0,
             ADMIN_KBD_KEYMAP_LENGTH);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, ADMIN_KBD_KEYMAP_LENGTH);
  assert_memory_equal(rapdu.data, keymap, sizeof(keymap));

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, 0x7F, NULL, 0, 1);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_CLEAR_KBD_KEYMAP, 0x00, 0x01, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  admin_send(&capdu, &rapdu, ADMIN_INS_CLEAR_KBD_KEYMAP, 0x00, 0x00, keymap, 1, 0);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  admin_send(&capdu, &rapdu, ADMIN_INS_CLEAR_KBD_KEYMAP, 0x00, 0x00, NULL, 0, 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  admin_send(&capdu, &rapdu, ADMIN_INS_READ_KBD_KEYMAP, 0x00, ADMIN_P2_KBD_READ_KEYMAP, NULL, 0,
             ADMIN_KBD_KEYMAP_LENGTH);
  assert_int_equal(rapdu.sw, SW_REFERENCE_DATA_NOT_FOUND);
}

static void test_runtime_feature_apdu_routing(void **state) {
  (void)state;

  static const uint8_t select_openpgp[] = {
      0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01,
  };
  static const uint8_t select_piv[] = {
      0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08,
  };
  static const uint8_t fido_version[] = {
      0x00, 0x03, 0x00, 0x00, 0x00,
  };
  static const uint8_t openpgp_get_aid[] = {
      0x00, 0xCA, 0x00, 0x4F, 0x00,
  };

  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  assert_int_equal(admin_install(1), 0);
  admin_verify_default_pin(&capdu, &rapdu);

  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK & (uint8_t)~ADMIN_FEATURE_OPENPGP_CCID);
  assert_int_equal(build_capdu(&capdu, select_openpgp, sizeof(select_openpgp)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK);
  assert_int_equal(build_capdu(&capdu, select_openpgp, sizeof(select_openpgp)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, openpgp_get_aid, sizeof(openpgp_get_aid)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_true(rapdu.len > 0);
  assert_int_equal(rapdu.data[0], 0xD2);

  init_apdu_buffer();
  admin_verify_default_pin(&capdu, &rapdu);

  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK & (uint8_t)~ADMIN_FEATURE_OPENPGP_NFC);
  assert_int_equal(build_capdu(&capdu, select_openpgp, sizeof(select_openpgp)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK & (uint8_t)~ADMIN_FEATURE_PIV_CCID);
  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK & (uint8_t)~ADMIN_FEATURE_PIV_NFC);
  assert_int_equal(build_capdu(&capdu, select_piv, sizeof(select_piv)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_NFC);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  admin_set_feature_mask(&capdu, &rapdu, ADMIN_FEATURE_MASK & (uint8_t)~ADMIN_FEATURE_WEBAUTHN);
  init_apdu_buffer();
  assert_int_equal(build_capdu(&capdu, fido_version, sizeof(fido_version)), 0);
  process_apdu_from(&capdu, &rapdu, APDU_TRANSPORT_CCID);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);
}

static void test_select_and_read_command_validation(void **state) {
  (void)state;

  static const uint8_t select_admin[] = {
      0x00, 0xA4, 0x04, 0x00, 0x05, 0xF0, 0x00, 0x00, 0x00, 0x00,
  };
  static const uint8_t select_admin_suffix[] = {
      0x00, 0xA4, 0x04, 0x00, 0x06, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  static const uint8_t select_unknown_p2[] = {
      0x00, 0xA4, 0x04, 0x0C, 0x01, 0xFF,
  };
  static const uint8_t admin_wrong_cla[] = {0x80, 0x31, 0x00, 0x00, 0x00};
  static const uint8_t admin_version_data[] = {0x00, 0x31, 0x00, 0x00, 0x01, 0xFF};
  static const uint8_t select_oath[] = {
      0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01,
  };
  static const uint8_t select_piv_truncated[] = {
      0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
  };
  static const uint8_t select_piv_full[] = {
      0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
  };
  static const uint8_t select_piv_rid_only[] = {
      0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08,
  };
  static const uint8_t select_piv_invalid_truncation[] = {
      0x00, 0xA4, 0x04, 0x00, 0x0A, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01,
  };
  static const uint8_t select_piv_wrong_version[] = {
      0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x01,
  };
  static const uint8_t oath_list_wrong_cla[] = {0xFE, 0xA1, 0x00, 0x00, 0x00};

  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};

  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  assert_int_equal(build_capdu(&capdu, select_admin, sizeof(select_admin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, select_admin_suffix, sizeof(select_admin_suffix)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  assert_int_equal(build_capdu(&capdu, select_piv_truncated, sizeof(select_piv_truncated)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, select_piv_full, sizeof(select_piv_full)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, select_piv_rid_only, sizeof(select_piv_rid_only)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, select_piv_invalid_truncation, sizeof(select_piv_invalid_truncation)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  assert_int_equal(build_capdu(&capdu, select_piv_wrong_version, sizeof(select_piv_wrong_version)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_FILE_NOT_FOUND);

  assert_int_equal(build_capdu(&capdu, select_admin, sizeof(select_admin)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, admin_wrong_cla, sizeof(admin_wrong_cla)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_CLA_NOT_SUPPORTED);

  assert_int_equal(build_capdu(&capdu, admin_version_data, sizeof(admin_version_data)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);

  assert_int_equal(build_capdu(&capdu, select_unknown_p2, sizeof(select_unknown_p2)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_WRONG_P1P2);

  assert_int_equal(build_capdu(&capdu, select_oath, sizeof(select_oath)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);

  assert_int_equal(build_capdu(&capdu, oath_list_wrong_cla, sizeof(oath_list_wrong_cla)), 0);
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_CLA_NOT_SUPPORTED);
}

static void test_admin_sm2_config_validation(void **state) {
  (void)state;
  const int32_t invalid_curves[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 256, 257, 258, 259};
  const int32_t valid_curves[] = {9, 23, 24, 255, 260, -1, -65536, -65537, INT32_MIN, INT32_MAX};
  const int32_t invalid_algorithms[] = {COSE_ALG_ES256, COSE_ALG_EDDSA, COSE_ALG_ML_DSA_65};
  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  CTAP_sm2_attr saved, actual, attr = {.curve_id = 9, .algo_id = -54};
  uint8_t wire[CTAP_SM2_CONFIG_WIRE_SIZE];
  encode_sm2_config(wire, &attr);

  init_apdu_buffer();
  device_init();
  assert_int_equal(ctap_install(1), 0);
  assert_int_equal(ctap_platform_sm2_config_read(&saved, sizeof(saved)), 0);
  assert_int_equal(admin_install(1), 0);
  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, wire, sizeof(wire), 0);
  assert_int_equal(rapdu.sw, SW_SECURITY_STATUS_NOT_SATISFIED);
  admin_verify_default_pin(&capdu, &rapdu);

  for (size_t i = 0; i < sizeof(invalid_curves) / sizeof(invalid_curves[0]); ++i) {
    attr.curve_id = invalid_curves[i];
    encode_sm2_config(wire, &attr);
    admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, wire, sizeof(wire), 0);
    assert_int_equal(rapdu.sw, SW_WRONG_DATA);
    assert_int_equal(ctap_platform_sm2_config_read(&actual, sizeof(actual)), 0);
    assert_memory_equal(&actual, &saved, sizeof(actual));
  }
  attr.curve_id = 9;
  for (size_t i = 0; i < sizeof(invalid_algorithms) / sizeof(invalid_algorithms[0]); ++i) {
    attr.algo_id = invalid_algorithms[i];
    encode_sm2_config(wire, &attr);
    admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, wire, sizeof(wire), 0);
    assert_int_equal(rapdu.sw, SW_WRONG_DATA);
  }
  attr.algo_id = -54;
  for (size_t i = 0; i < sizeof(valid_curves) / sizeof(valid_curves[0]); ++i) {
    attr.curve_id = valid_curves[i];
    encode_sm2_config(wire, &attr);
    admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, wire, sizeof(wire), 0);
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    admin_send(&capdu, &rapdu, ADMIN_INS_READ_CTAP_SM2_CONFIG, 0, 0, NULL, 0, sizeof(attr));
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    assert_int_equal(rapdu.len, sizeof(attr));
    assert_memory_equal(rapdu.data, wire, sizeof(wire));
    assert_int_equal(ctap_platform_sm2_config_read(&actual, sizeof(actual)), 0);
    assert_memory_equal(&actual, &attr, sizeof(actual));
  }
  encode_sm2_config(wire, &saved);
  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, wire, sizeof(wire), 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
}

static void test_admin_sm2_config_wire_format(void **state) {
  (void)state;
  static const struct {
    uint8_t wire[8];
    int32_t curve, algo;
  } cases[] = {
      {{0x00, 0x00, 0x00, 0x09, 0xff, 0xff, 0xff, 0xca}, 9, -54},
      {{0x01, 0x23, 0x45, 0x67, 0xfe, 0xdc, 0xba, 0x98}, 0x01234567, -19088744},
      {{0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff}, INT32_MIN, INT32_MAX},
      {{0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00}, INT32_MAX, INT32_MIN},
  };
  uint8_t c_buf[64], r_buf[64], saved_wire[8];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  CTAP_sm2_attr actual;
  init_apdu_buffer();
  device_init();
  assert_int_equal(ctap_install(1), 0);
  assert_int_equal(admin_install(1), 0);
  admin_send(&capdu, &rapdu, ADMIN_INS_READ_CTAP_SM2_CONFIG, 0, 0, NULL, 0, 8);
  assert_int_equal(rapdu.sw, SW_SECURITY_STATUS_NOT_SATISFIED);
  admin_verify_default_pin(&capdu, &rapdu);
  admin_send(&capdu, &rapdu, ADMIN_INS_READ_CTAP_SM2_CONFIG, 0, 0, NULL, 0, 8);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  assert_int_equal(rapdu.len, 8);
  memcpy(saved_wire, rapdu.data, sizeof(saved_wire));

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, cases[i].wire, 8, 0);
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    assert_int_equal(ctap_platform_sm2_config_read(&actual, sizeof(actual)), 0);
    assert_int_equal(actual.curve_id, cases[i].curve);
    assert_int_equal(actual.algo_id, cases[i].algo);
    // Reload persisted configuration before checking the fixed response bytes.
    assert_int_equal(ctap_install(0), 0);
    admin_send(&capdu, &rapdu, ADMIN_INS_READ_CTAP_SM2_CONFIG, 0, 0, NULL, 0, 8);
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    assert_int_equal(rapdu.len, 8);
    assert_memory_equal(rapdu.data, cases[i].wire, 8);
  }
  for (size_t len = 7; len <= 9; len += 2) {
    const uint8_t invalid[9] = {0};
    admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, invalid, len, 0);
    assert_int_equal(rapdu.sw, SW_WRONG_LENGTH);
    admin_send(&capdu, &rapdu, ADMIN_INS_READ_CTAP_SM2_CONFIG, 0, 0, NULL, 0, 8);
    assert_int_equal(rapdu.sw, SW_NO_ERROR);
    assert_memory_equal(rapdu.data, cases[3].wire, 8);
  }
  admin_send(&capdu, &rapdu, ADMIN_INS_WRITE_CTAP_SM2_CONFIG, 0, 0, saved_wire, 8, 0);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
}

static void test_ctap_install_preserves_sm2_during_state_rebuild(void **state) {
  (void)state;
  CTAP_sm2_attr saved, actual;
  const CTAP_sm2_attr custom = {.curve_id = INT32_MIN, .algo_id = INT32_MAX};
  const CTAP_sm2_attr invalid = {.curve_id = 1, .algo_id = -54};
  assert_int_equal(ctap_platform_sm2_config_read(&saved, sizeof(saved)), 0);
  assert_int_equal(ctap_platform_sm2_config_write(&custom, sizeof(custom)), 0);
  assert_int_equal(write_file(LB_FILE, NULL, 0, 0, 1), 0);
  assert_int_equal(remove_attr(CTAP_CERT_FILE, KEY_ATTR), 0);
  assert_int_equal(ctap_install(0), 0);
  assert_int_equal(ctap_platform_sm2_config_read(&actual, sizeof(actual)), 0);
  assert_memory_equal(&actual, &custom, sizeof(actual));

  assert_int_equal(ctap_platform_sm2_config_write(&invalid, sizeof(invalid)), 0);
  assert_int_equal(ctap_install(0), 0);
  assert_int_equal(ctap_platform_sm2_config_read(&actual, sizeof(actual)), 0);
  assert_int_equal(actual.curve_id, 9);
  assert_int_equal(actual.algo_id, -54);
  assert_int_equal(ctap_platform_sm2_config_write(&saved, sizeof(saved)), 0);
  provision_test_attestation();
  assert_int_equal(ctap_install(0), 0);
}

static size_t read_cm_response(bool hid, uint8_t *req, size_t req_len, uint8_t *out, size_t capacity) {
  size_t total = 0;
  if (hid) {
    uint8_t scratch[128];
    CTAPHID_TxSource source = {0};
    assert_int_equal(ctap_process_cbor_stream_with_src(req, req_len, scratch, sizeof(scratch), &source, CTAP_SRC_HID),
                     1);
    assert_true(source.total_len <= capacity);
    while (total < source.total_len) {
      size_t written = 0;
      assert_int_equal(source.read(source.ctx, out + total, MIN(57, source.total_len - total), &written), 0);
      assert_true(written > 0);
      total += written;
    }
    source.close(source.ctx);
  } else {
    uint8_t c_buf[APDU_COMMAND_BUFFER_SIZE], r_buf[APDU_COMMAND_BUFFER_SIZE];
    CAPDU capdu = {.cla = 0x80, .ins = CTAP_INS_MSG, .lc = req_len, .le = APDU_BUFFER_SIZE, .data = c_buf};
    RAPDU rapdu = {.data = r_buf};
    assert_true(req_len <= sizeof(c_buf));
    memcpy(c_buf, req, req_len);
    process_apdu(&capdu, &rapdu);
    for (;;) {
      assert_true(rapdu.sw == SW_NO_ERROR || (rapdu.sw & 0xFF00) == 0x6100);
      assert_true(total + rapdu.len <= capacity);
      memcpy(out + total, rapdu.data, rapdu.len);
      total += rapdu.len;
      if (rapdu.sw == SW_NO_ERROR) break;
      assert_int_equal(build_capdu(&capdu, (const uint8_t[]){0, 0xC0, 0, 0, 0}, 5), 0);
      process_apdu(&capdu, &rapdu);
    }
  }
  return total;
}

static void test_ctap_cm_mixed_algorithms(void **state) {
  (void)state;
  const CTAP_sm2_attr sm2_configs[] = {{9, -54}, {INT32_MIN, INT32_MAX}, {INT32_MAX, INT32_MIN}};
  CTAP_sm2_attr saved;
  CTAP_discoverable_credential credentials[6] = {0};
  CTAP_rp_meta meta = {0};
  CTAP_dc_general_attr attr = {.numbers = 6};
  static uint8_t expected[6][MLDSA_PK_BYTES], response[4096];
  uint8_t req[128], msg[64], auth[PIN_AUTH_SIZE_P1], seed[PRI_KEY_SIZE];
  uint8_t c_buf[64], r_buf[64];
  CAPDU capdu = {.data = c_buf};
  RAPDU rapdu = {.data = r_buf};
  const uint8_t select_fido[] = {0, 0xA4, 4, 0, 8, 0xF0, 0x43, 0x41, 0x4E, 0x4F, 0x46, 0x49, 0x44};

  init_apdu_buffer();
  device_init();
  assert_int_equal(ctap_install(1), 0);
  assert_int_equal(ctap_platform_sm2_config_read(&saved, sizeof(saved)), 0);
  provision_test_attestation();
  for (size_t config = 0; config < sizeof(sm2_configs) / sizeof(sm2_configs[0]); ++config) {
    uint8_t config_wire[CTAP_SM2_CONFIG_WIRE_SIZE];
    encode_sm2_config(config_wire, &sm2_configs[config]);
    CAPDU config_capdu = {.data = config_wire, .lc = sizeof(config_wire)};
    assert_int_equal(ctap_write_sm2_config(&config_capdu, &rapdu), 0);
    const int32_t algorithms[] = {sm2_configs[config].algo_id, COSE_ALG_ML_DSA_65, COSE_ALG_ES256,
                                  COSE_ALG_ML_DSA_65,          COSE_ALG_EDDSA,     sm2_configs[config].algo_id};
    sha256_raw((const uint8_t *)"cm.example", 10, meta.rp_id_hash);
    memcpy(meta.rp_id, "cm.example", 10);
    meta.rp_id_len = 10;
    meta.live_count = 6;
    for (size_t i = 0; i < 6; ++i) {
      memcpy(credentials[i].credential_id.rp_id_hash, meta.rp_id_hash, SHA256_DIGEST_LENGTH);
      assert_int_equal(generate_key_handle(&credentials[i].credential_id,
                                           algorithms[i] == COSE_ALG_ML_DSA_65 ? seed : expected[i], algorithms[i], 1,
                                           CRED_PROTECT_VERIFICATION_OPTIONAL, true),
                       0);
      if (algorithms[i] == COSE_ALG_ML_DSA_65) assert_int_equal(ml_dsa_65_keygen(expected[i], NULL, NULL, seed), 0);
      credentials[i].user.id[0] = (uint8_t)i;
      credentials[i].user.id_size = 1;
    }
    write_ctap_dc_fixture(credentials, 6, &meta, 1, &attr);
    for (int hid = 0; hid <= 1; ++hid) {
      assert_int_equal(build_capdu(&capdu, select_fido, sizeof(select_fido)), 0);
      process_apdu(&capdu, &rapdu);
      assert_int_equal(rapdu.sw, SW_NO_ERROR);
      cp_reset_pin_uv_auth_token();
      cp_begin_using_uv_auth_token(false);
      cp_set_permission(CP_PERMISSION_CM);
      size_t msg_len = build_enumerate_credentials_pin_message(msg, meta.rp_id_hash, false);
      cp_test_authenticate_pin_token(msg, msg_len, auth, 1);
      size_t req_len = build_third_party_payment_credential_management(req, meta.rp_id_hash, auth, false);
      for (size_t i = 0; i < 6; ++i) {
        size_t len = read_cm_response(hid, req, req_len, response, sizeof(response));
        test_cbor_view key, value;
        int64_t integer;
        const uint8_t *bytes;
        size_t bytes_len;
        assert_true(len > 1);
        assert_int_equal(response[0], CTAP1_ERR_SUCCESS);
        assert_int_equal(test_cbor_is_canonical(response + 1, len - 1), 0);
        assert_int_equal(test_cbor_map_lookup_int_key(response + 1, len - 1, CM_RESP_TOTAL_CREDENTIALS, &value),
                         i == 0 ? 0 : -1);
        assert_int_equal(test_cbor_map_lookup_int_key(response + 1, len - 1, CM_RESP_PUBLIC_KEY, &key), 0);
        assert_int_equal(test_cbor_map_lookup_int_key(key.ptr, key.len, COSE_KEY_LABEL_ALG, &value), 0);
        assert_int_equal(test_cbor_get_int(value, &integer), 0);
        assert_int_equal(integer, algorithms[i]);
        bool mldsa = algorithms[i] == COSE_ALG_ML_DSA_65;
        bool eddsa = algorithms[i] == COSE_ALG_EDDSA;
        assert_int_equal(test_cbor_map_lookup_int_key(key.ptr, key.len, COSE_KEY_LABEL_KTY, &value), 0);
        assert_int_equal(test_cbor_get_int(value, &integer), 0);
        assert_int_equal(integer, mldsa ? COSE_KEY_KTY_AKP : eddsa ? COSE_KEY_KTY_OKP : COSE_KEY_KTY_EC2);
        assert_int_equal(
            test_cbor_map_lookup_int_key(key.ptr, key.len, mldsa ? COSE_KEY_LABEL_AKP_PUB : COSE_KEY_LABEL_X, &value),
            0);
        assert_int_equal(test_cbor_get_byte_string(value, &bytes, &bytes_len), 0);
        assert_int_equal(bytes_len, mldsa ? MLDSA_PK_BYTES : 32);
        assert_memory_equal(bytes, expected[i], bytes_len);
        if (!mldsa) {
          assert_int_equal(test_cbor_map_lookup_int_key(key.ptr, key.len, COSE_KEY_LABEL_CRV, &value), 0);
          assert_int_equal(test_cbor_get_int(value, &integer), 0);
          assert_int_equal(integer, eddsa                             ? COSE_KEY_CRV_ED25519
                                    : algorithms[i] == COSE_ALG_ES256 ? COSE_KEY_CRV_P256
                                                                      : sm2_configs[config].curve_id);
          if (!eddsa) {
            assert_int_equal(test_cbor_map_lookup_int_key(key.ptr, key.len, COSE_KEY_LABEL_Y, &value), 0);
            assert_int_equal(test_cbor_get_byte_string(value, &bytes, &bytes_len), 0);
            assert_int_equal(bytes_len, 32);
            assert_memory_equal(bytes, expected[i] + 32, 32);
          }
        }
        req_len = build_credential_management_get_next(req);
      }
      size_t len = read_cm_response(hid, req, req_len, response, sizeof(response));
      assert_int_equal(len, 1);
      assert_int_equal(response[0], CTAP2_ERR_NOT_ALLOWED);
    }
  }
  uint8_t config_wire[CTAP_SM2_CONFIG_WIRE_SIZE];
  encode_sm2_config(config_wire, &saved);
  CAPDU config_capdu = {.data = config_wire, .lc = sizeof(config_wire)};
  assert_int_equal(ctap_write_sm2_config(&config_capdu, &rapdu), 0);
}

static int client_pin_length_source_read(void *ctx, size_t offset, uint8_t *buf, size_t len) {
  memcpy(buf, (const uint8_t *)ctx + offset, len);
  return 0;
}

static void test_make_credential_min_pin_exact_rpid(void **state) {
  UNUSED(state);
  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);
  uint8_t private_key[32] = {1};
  const uint8_t cert[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  assert_int_equal(write_attr(CTAP_CERT_FILE, KEY_ATTR, private_key, sizeof(private_key)), 0);
  assert_int_equal(write_file(CTAP_CERT_FILE, cert, 0, sizeof(cert), 1), 0);
  char domain[DOMAIN_NAME_MAX_SIZE + 1];
  memset(domain, 'a', sizeof(domain) - 1);
  domain[sizeof(domain) - 1] = 0;
  CTAP_min_pin_rp_id allowed = {.len = DOMAIN_NAME_MAX_SIZE};
  memcpy(allowed.id, domain, allowed.len);
  assert_int_equal(write_file(MIN_PIN_RPIDS_FILE, &allowed, 0, sizeof(allowed), 1), 0);
  uint8_t stored[MAX_STORED_RPID_LENGTH];
  for (int source_backed = 0; source_backed < 2; ++source_backed) {
    for (int match = 1; match >= 0; --match) {
      // These full RP IDs have the same truncated stored representation.
      domain[0] = match ? 'a' : 'b';
      uint8_t req[1024], zero32[32] = {0}, *p = req;
      *p++ = 0xA5;
      *p++ = 1;
      put_cbor_bytes(&p, zero32, sizeof(zero32));
      *p++ = 2;
      *p++ = 0xA1;
      put_cbor_text(&p, "id");
      put_cbor_text(&p, domain);
      *p++ = 3;
      *p++ = 0xA1;
      put_cbor_text(&p, "id");
      put_cbor_bytes(&p, zero32, 1);
      *p++ = 4;
      *p++ = 0x81;
      *p++ = 0xA2;
      put_cbor_text(&p, "alg");
      put_cbor_int(&p, COSE_ALG_ES256);
      put_cbor_text(&p, "type");
      put_cbor_text(&p, "public-key");
      *p++ = 6;
      *p++ = 0xA1;
      put_cbor_text(&p, "minPinLength");
      *p++ = 0xF5;
      CborParser parser;
      CTAP_make_credential *mc = &applet_session_scratch.ctap_mc;
      ctap_req_src_t source = {.read = client_pin_length_source_read, .ctx = req, .len = p - req};
      assert_int_equal(source_backed ? parse_make_credential_src(&parser, mc, &source, p - req)
                                     : parse_make_credential(&parser, mc, req, p - req),
                       0);
      assert_true(mc->ext_min_pin_length);
      assert_int_equal(mc->min_pin_rpid_authorized, match);
      assert_int_equal(mc->rp_id_len, sizeof(stored));
      if (match)
        memcpy(stored, mc->rp_id, sizeof(stored));
      else
        assert_memory_equal(stored, mc->rp_id, sizeof(stored));

      // Check the emitted extension, not only the parser's authorization flag.
      uint8_t command[sizeof(req) + 1], scratch[64], response[2048], auth_data[1024];
      command[0] = CTAP_MAKE_CREDENTIAL;
      memcpy(command + 1, req, p - req);
      CTAPHID_TxSource output = {0};
      size_t written, auth_len;
      assert_int_equal(
          ctap_process_cbor_stream_with_src(command, p - req + 1, scratch, sizeof(scratch), &output, CTAP_SRC_HID), 1);
      assert_int_equal(read_tx_source_all(&output, response, sizeof(response), &written), 0);
      assert_int_equal(response[0], 0);
      assert_int_equal(
          test_cbor_get_auth_data(response, written, MC_RESP_AUTH_DATA, auth_data, sizeof(auth_data), &auth_len), 0);
      if (match) {
        test_cbor_view extensions, value;
        assert_int_equal(test_cbor_get_auth_data_extensions(response, written, MC_RESP_AUTH_DATA, auth_data,
                                                            sizeof(auth_data), &extensions),
                         0);
        assert_int_equal(test_cbor_map_lookup_text_key(extensions, "minPinLength", &value), 0);
      } else {
        assert_false(auth_data[32] & 0x80); // No other extensions were requested.
      }
      if (output.close) output.close(output.ctx);
    }
  }
  assert_int_equal(write_file(MIN_PIN_RPIDS_FILE, NULL, 0, 0, 1), 0);
}

static void test_client_pin_encrypted_length_policy(void **state) {
  UNUSED(state);
  for (uint8_t protocol = 1; protocol <= 2; ++protocol) {
    size_t expected_len = protocol == 1 ? PIN_ENC_SIZE_P1 : PIN_ENC_SIZE_P2;
    const size_t lengths[] = {0, expected_len - 1, expected_len, expected_len + 1, expected_len + 16, 240};
    for (uint8_t command = CP_CMD_SET_PIN; command <= CP_CMD_CHANGE_PIN; ++command) {
      for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        uint8_t request[256], encrypted[240] = {0};
        CborEncoder encoder, map;
        cbor_encoder_init(&encoder, request, sizeof(request), 0);
        assert_int_equal(cbor_encoder_create_map(&encoder, &map, 3), CborNoError);
        assert_int_equal(cbor_encode_int(&map, CP_REQ_PIN_UV_AUTH_PROTOCOL), CborNoError);
        assert_int_equal(cbor_encode_int(&map, protocol), CborNoError);
        assert_int_equal(cbor_encode_int(&map, CP_REQ_SUB_COMMAND), CborNoError);
        assert_int_equal(cbor_encode_int(&map, command), CborNoError);
        assert_int_equal(cbor_encode_int(&map, CP_REQ_NEW_PIN_ENC), CborNoError);
        assert_int_equal(cbor_encode_byte_string(&map, encrypted, lengths[i]), CborNoError);
        assert_int_equal(cbor_encoder_close_container(&encoder, &map), CborNoError);
        size_t request_len = cbor_encoder_get_buffer_size(&encoder, request);
        // An exact-size field passes parsing and reaches the missing-key check.
        uint8_t expected = lengths[i] > expected_len   ? CTAP2_ERR_PIN_POLICY_VIOLATION
                           : lengths[i] < expected_len ? CTAP2_ERR_INVALID_CBOR
                                                       : CTAP2_ERR_MISSING_PARAMETER;
        CborParser parser;
        CTAP_client_pin cp;
        assert_int_equal(parse_client_pin(&parser, &cp, request, request_len), expected);
        ctap_req_src_t source = {.read = client_pin_length_source_read, .ctx = request, .len = request_len};
        assert_int_equal(parse_client_pin_src(&parser, &cp, &source, request_len), expected);
      }
    }
  }
}

static uint16_t session_ccid_apdu(const uint8_t *apdu, size_t len) {
  uint8_t frame[CCID_CMD_HEADER_SIZE + 261] = {PC_TO_RDR_XFRBLOCK};
  assert_true(len <= 261);
  ccid_put_le32(frame + 1, len);
  frame[6] = 0x67;
  memcpy(frame + CCID_CMD_HEADER_SIZE, apdu, len);
  for (size_t offset = 0; offset < len + CCID_CMD_HEADER_SIZE;) {
    uint8_t chunk = (uint8_t)MIN(64, len + CCID_CMD_HEADER_SIZE - offset);
    assert_int_equal(CCID_OutEvent(frame + offset, chunk), USBD_OK);
    offset += chunk;
  }
  CCID_Loop();
  uint32_t response_len = ccid_get_le32(bulkin_data.dwLength);
  assert_true(response_len >= 2);
  uint16_t sw = ((uint16_t)bulkin_data.abData[response_len - 2] << 8) | bulkin_data.abData[response_len - 1];
  USBD_CCID_DataIn(&usb_device);
  return sw;
}
static void session_openpgp_long_idle(void **unused) {
  (void)unused;
  const uint8_t select[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1};
  const uint8_t verify[] = {0, 0x20, 0, 0x81, 6, '1', '2', '3', '4', '5', '6'};
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  init_apdu_buffer();
  device_init();
  USBD_CCID_Init(&usb_device);
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  assert_int_equal(openpgp_install(1), 0);
  set_test_tick(100);
  assert_int_equal(session_ccid_apdu(select, sizeof(select)), SW_NO_ERROR);
  assert_int_equal(session_ccid_apdu(verify, sizeof(verify)), SW_NO_ERROR);
  set_test_tick(3600100); /* One hour between completed APDUs. */
  assert_int_equal(session_ccid_apdu(select, sizeof(select)), SW_NO_ERROR);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  /* Presence polling is harmless even after a further idle hour. */
  set_test_tick(7200100);
  uint8_t poll[CCID_CMD_HEADER_SIZE] = {PC_TO_RDR_GETSLOTSTATUS};
  CCID_OutEvent(poll, sizeof(poll));
  CCID_Loop();
  USBD_CCID_DataIn(&usb_device);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  CTAPHID_FRAME ping = make_hid_init(0x12345678, CTAPHID_PING, 0);
  CTAPHID_OutEvent((uint8_t *)&ping);
  CTAPHID_Loop(0);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  /* Native GetInfo preserves the idle CCID context. */
  set_test_tick(7200200);
  CTAPHID_FRAME info = make_hid_init(0x12345678, CTAPHID_CBOR, 1);
  info.init.data[0] = CTAP_GET_INFO;
  reset_hid_capture();
  CTAPHID_OutEvent((uint8_t *)&info);
  CTAPHID_Loop(0);
  assert_true(hid_capture_count > 0);
  assert_int_equal(hid_capture[0].init.cmd, CTAPHID_CBOR);
  assert_int_equal(hid_capture[0].init.data[0], 0);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  /* SELECT remains OpenPGP: the PIN-status response is not 6A82. */
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  set_test_tick(0);
}
static const uint8_t session_select[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1};
static const uint8_t session_verify[] = {0, 0x20, 0, 0x81, 6, '1', '2', '3', '4', '5', '6'};
static void session_setup_openpgp(void) {
  init_apdu_buffer();
  device_init();
  USBD_CCID_Init(&usb_device);
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  set_test_tick(100);
  assert_int_equal(openpgp_install(1), 0);
  assert_int_equal(session_ccid_apdu(session_select, sizeof(session_select)), SW_NO_ERROR);
  assert_int_equal(session_ccid_apdu(session_verify, sizeof(session_verify)), SW_NO_ERROR);
}
// Exercise an RX reservation on either side of the main-loop CAS. Same-owner
// receive used to leave session_owner unchanged and evade the contender's CAS.
static int session_irq_acquire_result;
static void session_receive_irq(void) {
  session_irq_acquire_result = acquire_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID);
}
static void session_acquire_interrupt_boundary(void **unused) {
  (void)unused;
  for (unsigned after = 0; after < 2; ++after) {
    device_applet_session_clear();
    session_setup_openpgp();
    testmode_set_atomic_hook(session_receive_irq, after);
    int ret = device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID);
    // Exactly one reservation succeeds; the loser must preserve the winner.
    assert_true((ret == 0) != (session_irq_acquire_result == 0));
    if (session_irq_acquire_result == 0) {
      assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CCID);
      assert_false(apdu_session_can_preempt());
      release_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID);
    } else {
      assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
      device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
    }
    const uint8_t query[] = {0, 0x20, 0, 0x81};
    assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  }
  device_applet_session_clear();
  set_test_tick(0);
}

static void session_descriptors_preserve_response(void **unused) {
  (void)unused;
  device_applet_session_clear();
  session_setup_openpgp();
  uint8_t expected[APDU_BUFFER_SIZE];
  const uint8_t full[] = {0, 0xca, 0, 0x6e, 0};
  assert_int_equal(session_ccid_apdu(full, sizeof(full)), SW_NO_ERROR);
  size_t len = ccid_get_le32(bulkin_data.dwLength) - 2;
  assert_true(len > 32);
  memcpy(expected, shared_io_buffer, len);
  const uint8_t partial[] = {0, 0xca, 0, 0x6e, 1};
  const uint8_t get[] = {0, 0xc0, 0, 0, 0};
  const uint8_t *(*descriptors[])(USBD_SpeedTypeDef, uint16_t *) = {
      usbdDescriptors.GetConfigurationDescriptor,
      usbdDescriptors.GetProductStrDescriptor,
      usbdDescriptors.GetManufacturerStrDescriptor,
      usbdDescriptors.GetSerialStrDescriptor,
      usbdDescriptors.GetBOSDescriptor,
      usbdDescriptors.GetMSOS20Descriptor,
  };
  for (unsigned i = 0; i < sizeof(descriptors) / sizeof(descriptors[0]); ++i) {
    assert_int_equal(session_ccid_apdu(partial, sizeof(partial)) & 0xff00, 0x6100);
    uint16_t desc_len = 123;
    const uint8_t *desc = descriptors[i](USBD_SPEED_FULL, &desc_len);
    if (desc) release_apdu_buffer(BUFFER_OWNER_USBD);
    assert_null(desc);
    assert_int_equal(desc_len, 0);
    assert_int_equal(session_ccid_apdu(get, sizeof(get)), SW_NO_ERROR);
    assert_memory_equal(shared_io_buffer, expected + 1, len - 1);
    assert_non_null(descriptors[i](USBD_SPEED_FULL, &desc_len));
    assert_true(desc_len > 0);
    release_apdu_buffer(BUFFER_OWNER_USBD);
  }
  // Streaming sources may also retain bytes in shared_io_buffer. Refusal must
  // neither close the source nor advance it; explicit abandonment restores EP0.
  memcpy(shared_io_buffer, expected, len);
  apdu_response_source_set(len, SW_NO_ERROR, apdu_response_source_read_memory, NULL, shared_io_buffer);
  uint16_t desc_len = 123;
  assert_null(usbdDescriptors.GetConfigurationDescriptor(USBD_SPEED_FULL, &desc_len));
  assert_int_equal(desc_len, 0);
  assert_int_equal(apdu_response_source_view()->offset, 0);
  assert_memory_equal(shared_io_buffer, expected, len);
  apdu_response_source_clear();
  assert_non_null(usbdDescriptors.GetConfigurationDescriptor(USBD_SPEED_FULL, &desc_len));
  release_apdu_buffer(BUFFER_OWNER_USBD);
  device_applet_session_clear();
  set_test_tick(0);
}

static void session_getinfo_busy(void) {
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  CTAPHID_FRAME info = make_hid_init(0x12345678, CTAPHID_CBOR, 1);
  info.init.data[0] = CTAP_GET_INFO;
  CTAPHID_OutEvent((uint8_t *)&info);
  CTAPHID_Loop(0);
  assert_int_equal(hid_capture_count, 1);
  assert_int_equal(hid_capture[0].init.cmd, CTAPHID_ERROR);
  assert_int_equal(hid_capture[0].init.data[0], ERR_CHANNEL_BUSY);
}
static void session_webusb_cannot_inherit(void **unused) {
  (void)unused;
  session_setup_openpgp();
  USBD_WEBUSB_Init(&usb_device);
  USBD_SetupReqTypedef req = {.bRequest = WEBUSB_REQ_CMD, .wLength = 4};
  assert_int_equal(USBD_WEBUSB_Setup(&usb_device, &req), USBD_OK);
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  memcpy(shared_io_buffer, query, sizeof(query));
  USBD_WEBUSB_RxReady(&usb_device);
  WebUSB_Loop();
  assert_memory_equal(shared_io_buffer, "\x6a\x82", 2);
  req.bRequest = WEBUSB_REQ_RESP;
  req.wLength = 2;
  assert_int_equal(USBD_WEBUSB_Setup(&usb_device, &req), USBD_OK);
  USBD_WEBUSB_TxSent(&usb_device);
  assert_int_equal(session_ccid_apdu(session_select, sizeof(session_select)), SW_NO_ERROR);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_PIN_RETRIES | 3);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  set_test_tick(0);
}
static void session_decipher_chain_pins_scratch(void **unused) {
  (void)unused;
  session_setup_openpgp();
  const uint8_t part[] = {0x10, 0x2a, 0x80, 0x86, 2, 0, 1};
  assert_int_equal(session_ccid_apdu(part, sizeof(part)), SW_NO_ERROR);
  assert_false(openpgp_session_can_yield());
  uint8_t snapshot[2];
  memcpy(snapshot, applet_session_scratch.buffer, sizeof(snapshot));
  set_test_tick(3600100);
  session_getinfo_busy();
  assert_memory_equal(snapshot, applet_session_scratch.buffer, sizeof(snapshot));
  assert_false(openpgp_session_can_yield());
  assert_int_equal(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID), 0);
  assert_true(openpgp_session_can_yield());
  set_test_tick(0);
}
static void session_pending_response_pins_source(void **unused) {
  (void)unused;
  session_setup_openpgp();
  static const uint8_t bytes[300] = {0x55};
  apdu_response_source_set(sizeof(bytes), SW_NO_ERROR, apdu_response_source_read_memory, NULL, (void *)bytes);
  set_test_tick(3600100);
  session_getinfo_busy();
  assert_true(apdu_response_source_active());
  assert_int_equal(apdu_response_source_view()->offset, 0);
  assert_int_equal(apdu_response_source_view()->total_len, sizeof(bytes));
  assert_int_equal(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID), 0);
  assert_false(apdu_response_source_active());
  set_test_tick(0);
}
static size_t session_hid_cbor(const uint8_t *request, size_t length, uint8_t *response, size_t capacity) {
  reset_hid_capture();
  CTAPHID_Init(capture_hid_report);
  size_t offset = 0;
  uint8_t seq = 0;
  while (offset < length) {
    CTAPHID_FRAME frame = {.cid = 0x12345678};
    size_t n;
    if (!offset) {
      frame = make_hid_init(frame.cid, CTAPHID_CBOR, (uint16_t)length);
      n = MIN(length, sizeof(frame.init.data));
      memcpy(frame.init.data, request, n);
    } else {
      frame.cont.seq = seq++;
      n = MIN(length - offset, sizeof(frame.cont.data));
      memcpy(frame.cont.data, request + offset, n);
    }
    assert_int_equal(CTAPHID_OutEvent((uint8_t *)&frame), 1);
    CTAPHID_Loop(0);
    offset += n;
  }
  size_t total = 0, copied = 0;
  uint8_t next = 0;
  for (size_t i = 0; i < hid_capture_count; i++) {
    const CTAPHID_FRAME *f = &hid_capture[i];
    if (FRAME_TYPE(*f) == TYPE_INIT) {
      if (f->init.cmd != CTAPHID_CBOR) continue;
      total = MSG_LEN(*f);
      assert_true(total <= capacity);
      copied = MIN(total, sizeof(f->init.data));
      memcpy(response, f->init.data, copied);
    } else if (total && copied < total) {
      assert_int_equal(f->cont.seq, next++);
      size_t n = MIN(total - copied, sizeof(f->cont.data));
      memcpy(response + copied, f->cont.data, n);
      copied += n;
    }
  }
  assert_true(total > 0);
  assert_int_equal(copied, total);
  return total;
}
static void session_fido_sign_between_openpgp_apdus(void **unused) {
  (void)unused;
  session_setup_openpgp();
  uint8_t private_key[32] = {1}, cert[] = {0x30, 0x03, 0x02, 1, 1};
  assert_int_equal(write_attr("ctap_cert", 0, private_key, sizeof(private_key)), 0);
  assert_int_equal(write_file("ctap_cert", cert, 0, sizeof(cert), 1), 0);
  uint8_t request[256], response[APPLET_SHARED_BUFFER_LENGTH], auth[sizeof(CTAP_auth_data)];
  credential_id cid;
  size_t auth_len;
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  size_t n = build_third_party_payment_make_credential(request, false, true);
  size_t size = session_hid_cbor(request, n, response, sizeof(response));
  assert_int_equal(response[0], 0);
  assert_int_equal(test_cbor_get_auth_data(response, size, MC_RESP_AUTH_DATA, auth, sizeof(auth), &auth_len), 0);
  memcpy(&cid, auth + 37 + AAGUID_SIZE + sizeof(uint16_t), sizeof(cid));
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  n = build_third_party_payment_get_assertion(request, &cid);
  size = session_hid_cbor(request, n, response, sizeof(response));
  assert_true(size > 1);
  assert_int_equal(response[0], 0);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  set_test_tick(0);
  usb_device.dev_state = USBD_STATE_DEFAULT;
}

static void session_msg_source_releases_execution(void **unused) {
  (void)unused;
  session_setup_openpgp();
  const uint8_t request[] = {0x80, CTAP_INS_MSG, 0, 0, 0, 0, 1, CTAP_GET_INFO, 0, 0};
  uint8_t response[1024];
  size_t len;
  assert_int_equal(capture_ctaphid_msg(request, sizeof(request), response, sizeof(response), &len), 0);
  assert_true(len > 57);
  assert_int_equal(response[0], 0);
  assert_memory_equal(response + len - 2, "\x90\x00", 2);
  assert_false(apdu_response_source_active());
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  usb_device.dev_state = USBD_STATE_DEFAULT;
  set_test_tick(0);
}

static void session_failed_receive_preserves_context(void **unused) {
  (void)unused;
  session_setup_openpgp();
  USBD_WEBUSB_Init(&usb_device);
  assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_CCID), 0);
  USBD_SetupReqTypedef req = {.bRequest = WEBUSB_REQ_CMD, .wLength = 4};
  assert_int_equal(USBD_WEBUSB_Setup(&usb_device, &req), USBD_FAIL);
  release_apdu_buffer(BUFFER_OWNER_CCID);
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  assert_int_equal(USBD_WEBUSB_Setup(&usb_device, &req), USBD_OK);
  /* Receiving a foreign command does not run applet poweroff in IRQ context. */
  CAPDU capdu = {.cla = 0, .ins = 0x20, .p2 = 0x81};
  uint8_t data[16];
  RAPDU rapdu = {.data = data};
  process_apdu(&capdu, &rapdu);
  assert_int_equal(rapdu.sw, SW_NO_ERROR);
  WebUSB_SetupAborted();
  USBD_WEBUSB_RxReady(&usb_device); /* Completion for the superseded data stage. */
  USBD_WEBUSB_TxSent(&usb_device);
  WebUSB_Loop();
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  usb_device.dev_state = USBD_STATE_DEFAULT;
  set_test_tick(0);
}

static void session_usb_reset_defers_cleanup(void **unused) {
  (void)unused;
  session_setup_openpgp();
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), 0);
  assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_CTAPHID), 0);
  static const uint8_t bytes[300] = {0x55};
  stream_ctx = (streaming_source_ctx){.data = bytes, .total = sizeof(bytes)};
  apdu_response_source_set(sizeof(bytes), SW_NO_ERROR, streaming_source_read, streaming_source_close, &stream_ctx);
  applet_session_scratch.buffer[0] = 0x5a;
  USBD_CANOKEY.DeInit(&usb_device, 0);
  assert_false(USBD_CANOKEY_Ready());
  assert_false(device_usb_ready());
  assert_int_equal(applet_session_scratch.buffer[0], 0x5a);
  assert_true(apdu_response_source_active());
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), -1);
  assert_int_equal(USBD_CANOKEY.DataIn(&usb_device, EP_NUM_ccid), USBD_BUSY);
  assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_CCID), -1);
  USBD_CANOKEY.Init(&usb_device, 0);
  assert_false(USBD_CANOKEY_Ready());
  assert_int_equal(stream_ctx.closes, 0);
  device_usb_service();
  assert_true(USBD_CANOKEY_Ready());
  assert_true(device_usb_ready());
  assert_int_equal(stream_ctx.closes, 1);
  assert_false(apdu_response_source_active());
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_FILE_NOT_FOUND);
  assert_int_equal(session_ccid_apdu(session_select, sizeof(session_select)), SW_NO_ERROR);
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_PIN_RETRIES | 3);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  usb_device.dev_state = USBD_STATE_DEFAULT;
  set_test_tick(0);
}

static void session_hid_source_retains_lease_until_init(void **unused) {
  (void)unused;
  session_setup_openpgp();
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), 0);
  static const uint8_t bytes[300] = {0x55};
  apdu_response_source_set(sizeof(bytes), SW_NO_ERROR, apdu_response_source_read_memory, NULL, (void *)bytes);
  device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
  assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID), -1);
  session_getinfo_busy();
  assert_true(apdu_response_source_active());
  CTAPHID_FRAME init = make_hid_init(0x12345678, CTAPHID_INIT, 8);
  CTAPHID_OutEvent((uint8_t *)&init);
  CTAPHID_Loop(0);
  assert_false(apdu_response_source_active());
  assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_NONE);
  const uint8_t query[] = {0, 0x20, 0, 0x81};
  assert_int_equal(session_ccid_apdu(query, sizeof(query)), SW_NO_ERROR);
  device_applet_session_release(DEVICE_APPLET_SESSION_CCID);
  usb_device.dev_state = USBD_STATE_DEFAULT;
  set_test_tick(0);
}

static EPType *ccid_transport_fixture(void) {
  init_apdu_buffer();
  device_init();
  device_applet_session_clear();
  USBD_CCID_Init(&usb_device);
  usb_device.dev_state = USBD_STATE_CONFIGURED;
  EPType *in = dummy_get_ep_by_addr(EP_IN(ccid));
  in->maxpacket = 64;
  in->xfer_buff = NULL;
  return in;
}

static void ccid_transport_done(void) {
  device_applet_session_clear();
  USBD_CCID_Init(&usb_device);
  usb_device.dev_state = USBD_STATE_DEFAULT;
  set_test_tick(0);
}

static void assert_ccid_header(EPType *in, uint8_t type, uint8_t seq, uint8_t error) {
  assert_non_null(in->xfer_buff);
  const uint8_t *response = in->xfer_buff - CCID_CMD_HEADER_SIZE;
  assert_int_equal(response[0], type);
  assert_int_equal(ccid_get_le32(response + 1), 0);
  assert_int_equal(response[6], seq);
  assert_int_equal(response[7] & ~BM_ICC_STATUS_MASK,
                   error == SLOT_NO_ERROR ? BM_COMMAND_STATUS_NO_ERROR : BM_COMMAND_STATUS_FAILED);
  assert_int_equal(response[8], error);
}

static void test_ccid_short_apdu_only(void **unused) {
  (void)unused;
  ccid_transport_fixture();
  // Reject every extended case, including encodings far below the size limit.
  static const uint8_t extended[][10] = {
      {0x80, 0x10, 0, 0, 0, 0, 0}, // Case 2E, maximum Le
      {0x80, 0x10, 0, 0, 0, 0, 1}, // Case 2E, Le=1
      {0x80, 0x10, 0, 0, 0, 0, 1, CTAP_GET_INFO}, // Case 3E
      {0x80, 0x10, 0, 0, 0, 0, 1, CTAP_GET_INFO, 0, 0}, // Case 4E
  };
  static const size_t lengths[] = {7, 7, 8, 10};
  const uint8_t select[] = {0, 0xa4, 4, 0, 8, 0xf0, 0x43, 0x41, 0x4e, 0x4f, 0x46, 0x49, 0x44, 0};
  for (unsigned selected = 0; selected < 2; ++selected) {
    if (selected) assert_int_equal(session_ccid_apdu(select, sizeof(select)), SW_NO_ERROR);
    for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
      uint32_t generation = fs_generation();
      assert_int_equal(session_ccid_apdu(extended[i], lengths[i]), SW_WRONG_LENGTH);
      assert_int_equal(fs_generation(), generation);
    }
  }
  // A genuine maximum-length short Case 4 must still reach the applet.
  uint8_t short_max[261] = {0x90, 0x10, 0, 0, 255};
  short_max[5] = CTAP_CLIENT_PIN;
  // clientPIN getRetries with one unknown field carrying a 250-byte bstr.
  // The complete 260-byte CBOR request requires two short APDUs and PKE.
  uint8_t body[260] = {CTAP_CLIENT_PIN, 0xa3, 1, 1, 2, 1, 0x18, 0x63, 0x58, 250};
  memcpy(short_max + 5, body, 255);
  assert_int_equal(session_ccid_apdu(short_max, sizeof(short_max)), SW_NO_ERROR);
  assert_false(apdu_session_can_preempt());
  uint8_t last[11] = {0x80, 0x10, 0, 0, 5};
  memcpy(last + 5, body + 255, 5);
  assert_int_equal(session_ccid_apdu(last, sizeof(last)), SW_NO_ERROR);
  assert_int_equal(bulkin_data.abData[0], CTAP1_ERR_SUCCESS);
  assert_true(apdu_session_can_preempt());
  assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV), 0);
  assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_PIV), 0);
  ccid_transport_done();
}

static void test_ccid_oversized_apdu_drains(void **unused) {
  (void)unused;
  EPType *in = ccid_transport_fixture();
  static const uint32_t lengths[] = {262, 288, 309, 422, 65536};
  uint8_t sentinel[16], actual[16];
  memset(sentinel, 0x5a, sizeof(sentinel));
  for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
    assert_int_equal(device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID), 0);
    assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_CTAPHID), 0);
    assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV), 0);
    assert_int_equal(pke_buffer_write(0, sentinel, sizeof(sentinel)), 0);
    memcpy(shared_io_buffer, sentinel, sizeof(sentinel));
    uint8_t packet[64] = {PC_TO_RDR_XFRBLOCK};
    ccid_put_le32(packet + 1, lengths[i]);
    packet[6] = 0x42;
    assert_int_equal(CCID_OutEvent(packet, sizeof(packet)), USBD_OK);
    memset(packet, 0xa5, sizeof(packet));
    uint32_t remaining = lengths[i] - (64 - CCID_CMD_HEADER_SIZE);
    while (remaining) {
      uint8_t chunk = (uint8_t)MIN(remaining, sizeof(packet));
      // No response or release until the complete rejected payload is drained.
      CCID_Loop();
      assert_true(CCID_Response_IsIdle());
      assert_int_equal(CCID_OutEvent(packet, chunk), USBD_OK);
      remaining -= chunk;
    }
    CCID_Loop();
    assert_ccid_header(in, RDR_TO_PC_DATABLOCK, 0x42, SLOTERROR_BAD_LENTGH);
    assert_int_equal(device_applet_session_owner(), DEVICE_APPLET_SESSION_CTAPHID);
    assert_memory_equal(shared_io_buffer, sentinel, sizeof(sentinel));
    assert_int_equal(pke_buffer_read(0, actual, sizeof(actual)), 0);
    assert_memory_equal(actual, sentinel, sizeof(sentinel));
    assert_int_equal(pke_buffer_acquire(PKE_BUFFER_OWNER_CTAP), -1);
    USBD_CCID_DataIn(&usb_device);
    assert_int_equal(pke_buffer_release(PKE_BUFFER_OWNER_PIV), 0);
    release_apdu_buffer(BUFFER_OWNER_CTAPHID);
    device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
    // The next message must parse normally after every refused length.
    assert_int_equal(session_ccid_apdu((const uint8_t[]){0, 0x31, 0, 0}, 4), SW_FILE_NOT_FOUND);
  }
  // Direct callers must also be bounded before parsing or logging any bytes.
  extern ccid_bulkout_data_t bulkout_data;
  bulkout_data.bSlot = 0;
  ccid_set_bulkout_length(UINT32_MAX);
  assert_int_equal(PC_to_RDR_XfrBlock(), SLOTERROR_BAD_LENTGH);
  assert_int_equal(ccid_get_le32(bulkin_data.dwLength), 0);
  ccid_transport_done();
}

static void test_ccid_busy_drains_and_backpressures(void **unused) {
  (void)unused;
  EPType *in = ccid_transport_fixture();
  uint8_t first[] = {PC_TO_RDR_XFRBLOCK, 4, 0, 0, 0, 0, 0x11, 0, 0, 0, 0, 0x31, 0, 0};
  uint8_t second[64] = {PC_TO_RDR_XFRBLOCK, 0, 0, 1, 0, 0, 0x22}; // 65536 payload bytes.
  uint8_t tail[64] = {0};
  assert_int_equal(CCID_OutEvent(first, sizeof(first)), USBD_OK);
  assert_int_equal(CCID_OutEvent(second, sizeof(second)), USBD_OK);
  for (unsigned i = 0; i < 1023; ++i)
    assert_int_equal(CCID_OutEvent(tail, sizeof(tail)), USBD_OK);
  assert_true(CCID_CanReceive()); // Ten bytes remain; the counter must not wrap at 65535.
  assert_int_equal(CCID_OutEvent(tail, 10), USBD_OK);
  assert_memory_equal(shared_io_buffer, first + CCID_CMD_HEADER_SIZE, 4);
  assert_false(CCID_CanReceive());
  CCID_ServicePresencePoll();
  assert_ccid_header(in, RDR_TO_PC_DATABLOCK, 0x22, SLOTERROR_CMD_SLOT_BUSY);
  uint8_t snapshot[CCID_CMD_HEADER_SIZE];
  memcpy(snapshot, in->xfer_buff - CCID_CMD_HEADER_SIZE, sizeof(snapshot));
  CCID_TimeExtensionLoop();
  assert_memory_equal(in->xfer_buff - CCID_CMD_HEADER_SIZE, snapshot, sizeof(snapshot));
  // A third packet can already be in the DCD when the rejection becomes ready.
  EPType *out = dummy_get_ep_by_addr(EP_OUT(ccid));
  uint8_t third[CCID_CMD_HEADER_SIZE] = {PC_TO_RDR_GETSLOTSTATUS, 0, 0, 0, 0, 0, 0x33};
  memcpy(out->xfer_buff, third, sizeof(third));
  out->xfer_count = CCID_CMD_HEADER_SIZE;
  assert_int_equal(USBD_CCID_DataOut(&usb_device), USBD_BUSY);
  USBD_CCID_DataIn(&usb_device); // Auxiliary completion must keep the first APDU pinned.
  assert_int_equal(acquire_apdu_buffer(BUFFER_OWNER_WEBUSB), -1);
  CCID_ServicePresencePoll();
  assert_ccid_header(in, RDR_TO_PC_SLOTSTATUS, 0x33, SLOTERROR_CMD_SLOT_BUSY);
  USBD_CCID_DataIn(&usb_device);
  CCID_Loop();
  assert_int_equal(bulkin_data.bSeq, 0x11);
  USBD_CCID_DataIn(&usb_device);
  assert_int_equal(session_ccid_apdu((const uint8_t[]){0, 0x31, 0, 0}, 4), SW_FILE_NOT_FOUND);
  ccid_transport_done();
}

#include "nfc-transport.inc"

int main() {
  struct lfs_config cfg;
  lfs_filebd_t bd;
  struct lfs_filebd_config bdcfg = {.read_size = 1, .prog_size = 512, .erase_size = 512, .erase_count = 256};
  bd.cfg = &bdcfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.context = &bd;
  cfg.read = &test_bd_read;
  cfg.prog = &lfs_filebd_prog;
  cfg.erase = &lfs_filebd_erase;
  cfg.sync = &lfs_filebd_sync;
  cfg.read_size = 1;
  cfg.prog_size = 512;
  cfg.block_size = 512;
  cfg.block_count = 256;
  cfg.block_cycles = 50000;
  cfg.cache_size = 512;
  cfg.lookahead_size = 32;
  // Static littlefs work buffers: the capacity-cache test remounts mid-suite,
  // and malloc'd buffers would leak on every re-init.
  static uint8_t read_buffer[512], prog_buffer[512], lookahead_buffer[32];
  cfg.read_buffer = read_buffer;
  cfg.prog_buffer = prog_buffer;
  cfg.lookahead_buffer = lookahead_buffer;
  test_apdu_fs_cfg = &cfg;
  lfs_filebd_create(&cfg, "lfs-root-apdu", &bdcfg);

  fs_format(&cfg);
  fs_mount(&cfg);
  init_apdu_buffer();
  device_init();
  assert_int_equal(applets_install(), 0);

  const struct CMUnitTest tests[] = {
      cmocka_unit_test(test_nfc_extended_envelope_and_recovery),
      cmocka_unit_test(test_nfc_extended_mc_ga),
      cmocka_unit_test(test_nfc_extended_make_credential),
      cmocka_unit_test(test_nfc_large_lists_and_continuations),
      cmocka_unit_test(test_nfc_deferred_cancellation),
      cmocka_unit_test(test_nfc_drain_validation_and_control),
      cmocka_unit_test(test_nfc_large_blob_stream),
      cmocka_unit_test(test_nfc_other_ctap_handlers),
      cmocka_unit_test(test_nfc_command_and_frame_errors),
      cmocka_unit_test(test_ccid_busy_drains_and_backpressures),
      cmocka_unit_test(session_hid_source_retains_lease_until_init),
      cmocka_unit_test(session_usb_reset_defers_cleanup),
      cmocka_unit_test(session_failed_receive_preserves_context),
      cmocka_unit_test(session_msg_source_releases_execution),
      cmocka_unit_test(session_openpgp_long_idle),
      cmocka_unit_test(session_acquire_interrupt_boundary),
      cmocka_unit_test(session_descriptors_preserve_response),
      cmocka_unit_test(session_webusb_cannot_inherit),
      cmocka_unit_test(session_decipher_chain_pins_scratch),
      cmocka_unit_test(session_pending_response_pins_source),
      cmocka_unit_test(session_fido_sign_between_openpgp_apdus),
      cmocka_unit_test(test_client_pin_encrypted_length_policy),
      cmocka_unit_test(test_make_credential_min_pin_exact_rpid),
      cmocka_unit_test(test_ccid_response_headers),
      cmocka_unit_test(test_fido_usb_private_management_select),
      cmocka_unit_test(test_rejected_usb_select_clears_fido_state),
      cmocka_unit_test(test_hid_setup_descriptors_and_errors),
      cmocka_unit_test(test_ccid_large_hid_request_survives_session_switch),
      cmocka_unit_test(test_ctaphid_large_rx_session_cleanup),
      cmocka_unit_test(test_admin_sm2_config_validation),
      cmocka_unit_test(test_admin_sm2_config_wire_format),
      cmocka_unit_test(test_ctap_install_preserves_sm2_during_state_rebuild),
      cmocka_unit_test(test_ctap_cm_mixed_algorithms),
      cmocka_unit_test(test_input_chaining),
      cmocka_unit_test(test_output_chaining),
      cmocka_unit_test(test_acquire_apdu_interface_releases_session_on_buffer_conflict),
      cmocka_unit_test(test_ccid_le32_wire_encoding),
      cmocka_unit_test(test_ccid_power_on_does_not_steal_ctaphid_session),
      cmocka_unit_test(test_ccid_slot_reset_clears_selection),
      cmocka_unit_test(test_ccid_slot_status_survives_ctaphid_release),
      cmocka_unit_test(test_ctaphid_wait_services_ccid_without_applet_access),
      cmocka_unit_test(test_ccid_refused_apdu_survives_ctaphid_release),
      cmocka_unit_test(test_ccid_power_on_preempts_idle_webusb_session),
      cmocka_unit_test(test_ccid_rejects_reentrant_command_until_response_finishes),
      cmocka_unit_test(test_streaming_message_preserves_original_le_for_handler),
      cmocka_unit_test(test_pke_buffer_fallback_for_ctap),
      cmocka_unit_test(test_nfc_irq_rx_handoff),
      cmocka_unit_test(test_nfc_fifo_full_frames),
      cmocka_unit_test(test_nfc_reader_frame_limit),
      cmocka_unit_test(test_nfc_coalesced_activation),
      cmocka_unit_test(test_nfc_retry_last_rx_ack),
      cmocka_unit_test(test_nfc_shared_buffer_staging_bytes),
      cmocka_unit_test(test_nfc_recovery_irq_mask),
      cmocka_unit_test(test_nfc_first_extended_select),
      cmocka_unit_test(test_nfc_envelope_length_controls),
      cmocka_unit_test(test_nfc_nak_does_not_advance_tx),
      cmocka_unit_test(test_nfc_ack_without_response_chain),
      cmocka_unit_test(test_ccid_short_apdu_only),
      cmocka_unit_test(test_ccid_oversized_apdu_drains),
      cmocka_unit_test(test_fido_chained_make_credential_nfc),
      cmocka_unit_test(test_fido_ctap1_register_nfc),
      cmocka_unit_test(test_large_blob_noncanonical_string_offset),
      cmocka_unit_test(test_applet_session_tick_wraparound),
      cmocka_unit_test(test_pin_uv_auth_token_timer_wraparound),
      cmocka_unit_test(test_pin_uv_auth_token_invalid_auth_does_not_refresh_timer),
      cmocka_unit_test(test_pin_uv_auth_token_max_lifetime),
      cmocka_unit_test(test_fido_ctap1_register_rejects_missing_attestation_key),
      cmocka_unit_test(test_fido_reset_nfc_bypasses_user_presence),
      cmocka_unit_test(test_fido_u2f_without_select),
      cmocka_unit_test(test_fido_cbor_after_reset_without_select),
      cmocka_unit_test(test_fido_chained_cbor_after_reset_without_select),
      cmocka_unit_test(test_ctap_deselect_clears_get_next_assertion_state),
      cmocka_unit_test(test_ctap_poweroff_keeps_credential_management_state),
      cmocka_unit_test(test_ctap_deselect_clears_credential_management_state),
      cmocka_unit_test(test_ctap_capacity_uses_credential_metadata),
      cmocka_unit_test(test_ctap_capacity_cached_by_fs_generation),
      cmocka_unit_test(test_ctap_capacity_dc_read_failure_not_cached),
      cmocka_unit_test(test_ctap_pending_recovery_rebuilds_metadata),
      cmocka_unit_test(test_ctap_delete_updates_only_target_rp),
      cmocka_unit_test(test_ctap_allow_list_matches_multiple_dc_ids_in_one_scan),
      cmocka_unit_test(test_ctap_install_preserves_complete_attestation_state),
      cmocka_unit_test(test_ctap_install_rebuilds_state_without_attestation_key),
      cmocka_unit_test(test_ctap_install_rebuilds_state_with_short_attestation_key),
      cmocka_unit_test(test_ctap_install_rebuilds_state_with_empty_attestation_cert),
      cmocka_unit_test(test_ctap_hid_get_info_stream_source),
      cmocka_unit_test(test_ctap_algorithm_policy),
      cmocka_unit_test(test_ctap_kh_cache_lifecycle),
      cmocka_unit_test(test_ctap_pin_state_read_errors_are_propagated),
      cmocka_unit_test(test_ctap_hid_get_info_with_force_pin_change_is_canonical),
      cmocka_unit_test(test_ctaphid_out_event_only_enqueues),
      cmocka_unit_test(test_ctaphid_rx_high_water_pauses_and_resumes),
      cmocka_unit_test(test_ctaphid_uses_receive_tick_for_timeout),
      cmocka_unit_test(test_ctaphid_cancel_is_consumed_from_queue),
      cmocka_unit_test(test_ctaphid_cancel_bypasses_competitors),
      cmocka_unit_test(test_ctaphid_init_survives_execution_poll),
      cmocka_unit_test(test_usb_string_descriptor_wire_encoding),
      cmocka_unit_test(test_ctaphid_sustains_fifty_reports),
      cmocka_unit_test(test_ctaphid_large_ping_is_consumed_incrementally),
      cmocka_unit_test(test_ctaphid_msg_case3_and_case4_send_complete_response),
      cmocka_unit_test(test_ndef_chained_update_and_streaming_read),
      cmocka_unit_test(test_ctap_config_empty_request_is_legacy_unhandled),
      cmocka_unit_test(test_ctap_config_toggle_always_uv_without_pin),
      cmocka_unit_test(test_ctap_hid_make_credential_accepts_p9_pub_key_param_order),
      cmocka_unit_test(test_ctap_make_credential_rejects_enterprise_attestation),
      cmocka_unit_test(test_ctap_hid_make_credential_hmac_secret_mc_requires_hmac_secret),
      cmocka_unit_test(test_ctap_hid_make_credential_hmac_secret_mc_output_key_is_separate),
      cmocka_unit_test(test_ctap_hid_make_credential_mldsa_hmac_secret_mc_output_key_is_separate),
      cmocka_unit_test(test_ctap_hid_third_party_payment_round_trip),
      cmocka_unit_test(test_ctap_hid_credential_management_returns_third_party_payment),
      cmocka_unit_test(test_ctap_apdu_credential_management_streams_mldsa_public_key),
      cmocka_unit_test(test_pin_uv_auth_clear_permissions_except_lbw),
      cmocka_unit_test(test_ctap_hid_large_cbor_response_keeps_payload),
      cmocka_unit_test(test_ctaphid_rejected_source_closes_once),
      cmocka_unit_test(test_ctaphid_active_source_failure_closes_once),
      cmocka_unit_test(test_ctap_get_info_reports_transport_msg_size),
      cmocka_unit_test(test_get_response_after_reset_without_pending_response),
      cmocka_unit_test(test_response_source_multi_chunk_get_response),
      cmocka_unit_test(test_pending_ccid_response_cannot_be_abandoned_by_ctaphid),
      cmocka_unit_test(test_active_ccid_transfer_cannot_be_preempted),
      cmocka_unit_test(test_openpgp_ccid_idle_timeout_preserves_pin_on_reselect),
      cmocka_unit_test(test_piv_reselect_preserves_security_status),
      cmocka_unit_test(test_response_source_tail_restore_on_shared_buffer),
      cmocka_unit_test(test_response_source_read_failure_clears_state),
      cmocka_unit_test(test_apdu_output_chaining_aliased_buffer),
      cmocka_unit_test(test_new_command_abandons_pending_rapdu_chain),
      cmocka_unit_test(test_session_reset_drops_pending_rapdu_chain),
      cmocka_unit_test(test_fido_apdu_chain_overflow_returns_wrong_length),
      cmocka_unit_test(test_response_source_clear_calls_close),
      cmocka_unit_test(test_fido_magic_reboot_after_reset_without_select),
      cmocka_unit_test(test_admin_platform_config_and_serial_apdus),
      cmocka_unit_test(test_platform_config_flags_preserve_other_state),
      cmocka_unit_test(test_admin_chained_fido_cert_write),
      cmocka_unit_test(test_admin_read_core_commit_apdu),
      cmocka_unit_test(test_admin_flash_usage_apdus),
      cmocka_unit_test(test_admin_kbd_keymap_apdus),
      cmocka_unit_test(test_runtime_feature_apdu_routing),
      cmocka_unit_test(test_select_and_read_command_validation),
      cmocka_unit_test(test_virt_card_config_page_persistence),
  };

  int ret = cmocka_run_group_tests(tests, NULL, NULL);

  lfs_filebd_destroy(&cfg);

  return ret;
}
