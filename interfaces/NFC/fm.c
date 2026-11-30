// SPDX-License-Identifier: Apache-2.0
#include "device.h"

#if ENABLE_NFC

#include <stdint.h>

fm_status_t fm_read_regs(uint16_t reg, uint8_t *buf, uint8_t len) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  return fm11nt_read(reg, buf, len);
#else
  (void)reg;
  (void)buf;
  (void)len;
  return FM_STATUS_NACK;
#endif
}

fm_status_t fm_write_regs(uint16_t reg, const uint8_t *buf, uint8_t len) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  return fm11nt_write(reg, buf, len);
#else
  (void)reg;
  (void)buf;
  (void)len;
  return FM_STATUS_NACK;
#endif
}

fm_status_t fm_read_eeprom(uint16_t addr, uint8_t *buf, uint8_t len) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  return fm11nt_read(addr, buf, len);
#else
  (void)addr;
  (void)buf;
  (void)len;
  return FM_STATUS_NACK;
#endif
}

fm_status_t fm_write_eeprom(uint16_t addr, const uint8_t *buf, uint8_t len) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  const fm_status_t ret = fm11nt_write(addr, buf, len);
  device_delay(10);
  return ret;
#else
  (void)addr;
  (void)buf;
  (void)len;
  return FM_STATUS_NACK;
#endif
}

fm_status_t fm_read_fifo(uint8_t *buf, uint8_t len) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  return fm11nt_read(FM_REG_FIFO_ACCESS, buf, len);
#else
  (void)buf;
  (void)len;
  return FM_STATUS_NACK;
#endif
}

fm_status_t fm_write_fifo(uint8_t *buf, uint8_t len) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  return fm11nt_write(FM_REG_FIFO_ACCESS, buf, len);
#else
  (void)buf;
  (void)len;
  return FM_STATUS_NACK;
#endif
}

#if NFC_CHIP == NFC_CHIP_FM11NT
static bool ensure_eeprom(uint16_t address, const uint8_t *expected, uint8_t length) {
  uint8_t readback[7]; // The largest field is the seven-byte ATS and pad span.
  if (fm_read_eeprom(address, readback, length) != FM_STATUS_OK) return false;
  if (memcmp(readback, expected, length) == 0) return true;
  return fm_write_eeprom(address, expected, length) == FM_STATUS_OK &&
         fm_read_eeprom(address, readback, length) == FM_STATUS_OK &&
         memcmp(readback, expected, length) == 0;
}

static bool provision_eeprom(void) {
  // FM11NT082C section 3.2.3 stores UID0..2, BCC0, UID3..6, BCC1.
  enum { UID_BCC_BYTES = 9 };
  const uint8_t user_cfg[] = {0x91, 0x80, 0x21, 0xCF};
  const uint8_t atqa_sak[] = {0x44, 0x00, 0x04, 0x20};
  uint8_t identity[UID_BCC_BYTES + sizeof(atqa_sak)];
  // ISO/IEC 14443-4 TB1 encodes FWI=9 in bits 7:4 and SFGI=4 in bits 3:0.
  const uint8_t ats_tb1 = 0x94;
  // FM11NT082C Figure 3-2 places VOUT_RES_CFG and I2C Addr between T0 and TA1.
  const uint8_t ats[] = {0x05, 0x78, 0xA0, 0x57, 0x00, ats_tb1, 0x00}; // FSCI 0x08 advertises 256 bytes.
  if (fm_read_eeprom(FM_EEPROM_SN, identity, UID_BCC_BYTES) != FM_STATUS_OK) return false;
  // ISO/IEC 14443-3 includes the cascade tag 0x88 in the first BCC.
  if ((0x88 ^ identity[0] ^ identity[1] ^ identity[2]) != identity[3] ||
      (identity[4] ^ identity[5] ^ identity[6] ^ identity[7]) != identity[8]) return false;
  memcpy(identity + UID_BCC_BYTES, atqa_sak, sizeof(atqa_sak));
  const uint8_t crc8 = fm_crc8(identity, sizeof(identity));
  return ensure_eeprom(FM_EEPROM_USER_CFG0, user_cfg, sizeof(user_cfg)) &&
         ensure_eeprom(FM_EEPROM_ATS, ats, sizeof(ats)) &&
         ensure_eeprom(FM_EEPROM_ATQA, atqa_sak, sizeof(atqa_sak)) &&
         ensure_eeprom(FM_EEPROM_CRC8, &crc8, 1);
}
#endif

fm_status_t fm11_init(void) {
#if NFC_CHIP == NFC_CHIP_FM11NT
  fm_csn_low();
  device_delay(1); // FM11NT082C section 3.4.2 requires 250 us after CSN falls.
  const bool ok = provision_eeprom();
  fm_csn_high();
  return ok ? FM_STATUS_OK : FM_STATUS_NACK;
#else
  return FM_STATUS_OK;
#endif
}

#if NFC_CHIP == NFC_CHIP_FM11NT

#define I2C_WRITE_WITH_CHECK(data)                                                                                     \
  do {                                                                                                                 \
    if (i2c_write_byte(data) == FM_STATUS_NACK) return FM_STATUS_NACK;                                                 \
  } while (0)

#define I2C_ADDR 0x57

fm_status_t fm11nt_read(uint16_t addr, uint8_t *buf, uint8_t len) {
  if (len == 0) return FM_STATUS_OK;

  uint8_t slave_id = (I2C_ADDR << 1) | 0;
  i2c_start();
  I2C_WRITE_WITH_CHECK(slave_id);

  // set reg/eeprom addr
  I2C_WRITE_WITH_CHECK(addr >> 8);
  I2C_WRITE_WITH_CHECK(addr & 0xFF);

  // switch to read mode
  slave_id |= 1;
  i2c_start();
  I2C_WRITE_WITH_CHECK(slave_id);

  for (uint8_t k = 0; k < len; k++) {
    buf[k] = i2c_read_byte(k + 1 == len);
  }
  i2c_stop();
  return FM_STATUS_OK;
}

fm_status_t fm11nt_write(const uint16_t addr, const uint8_t *buf, const uint8_t len) {
  const uint8_t slave_id = (I2C_ADDR << 1) | 0;
  i2c_start();
  I2C_WRITE_WITH_CHECK(slave_id);

  // set reg/eeprom addr
  I2C_WRITE_WITH_CHECK(addr >> 8);
  I2C_WRITE_WITH_CHECK(addr & 0xFF);

  // master transmit
  for (size_t i = 0; i < len; i++) {
    // master write a byte to salve and check ACK signal
    I2C_WRITE_WITH_CHECK(buf[i]);
  }
  i2c_stop();

  return FM_STATUS_OK;
}

uint8_t fm_crc8(const uint8_t *data, const uint8_t data_length) {
  int crc8 = 0xff;
  for (uint8_t i = 0; i < data_length; i++) {
    crc8 ^= data[i];
    for (int j = 0; j < 8; j++) {
      if ((crc8 & 0x01) == 0x01)
        crc8 = (crc8 >> 1) ^ 0xb8;
      else
        crc8 >>= 1;
      crc8 &= 0xff;
    }
  }
  return crc8 & 0xff;
}

#endif // NFC_CHIP == NFC_CHIP_FM11NT

#endif // ENABLE_NFC
