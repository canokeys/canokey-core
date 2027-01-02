/* SPDX-License-Identifier: Apache-2.0 */
/* Native C support declarations. */
#ifndef CANOKEY_CORE_INCLUDE_COMMON_H
#define CANOKEY_CORE_INCLUDE_COMMON_H

#include <stdbool.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef DEBUG_OUTPUT
#include <crypto-util.h>
#include <stdio.h>
#define DBG_MSG(format, ...) printf("[DBG] %s(%d): " format, __func__, __LINE__, ##__VA_ARGS__)
#define ERR_MSG(format, ...) printf("[ERR] %s(%d): " format, __func__, __LINE__, ##__VA_ARGS__)
#define PRINT_HEX(...) print_hex(__VA_ARGS__)
#else
#define DBG_MSG(...)                                                                                                   \
  do {                                                                                                                 \
  } while (0)
#define ERR_MSG(...)                                                                                                   \
  do {                                                                                                                 \
  } while (0)
#define PRINT_HEX(...)                                                                                                 \
  do {                                                                                                                 \
  } while (0)
#endif

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define htobe32(x) (x)
#define be32toh(x) (x)
#else
#define htobe32(x) __builtin_bswap32(x)
#define be32toh(x) __builtin_bswap32(x)
#endif

#define LO(x) ((uint8_t)((x) & 0x00FF))
#define HI(x) ((uint8_t)(((x) & 0xFF00) >> 8))
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#define MAX(a, b) (((a) > (b)) ? (a) : (b))

#define UNUSED(x) ((void)(x))
#define __weak __attribute__((weak))
#ifndef __packed
#define __packed __attribute__((packed))
#endif

#endif // CANOKEY_CORE_INCLUDE_COMMON_H
