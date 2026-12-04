/* crypto.h - authenticated transport helpers built on OpenSSL */
#ifndef NOFRP_CRYPTO_H
#define NOFRP_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* HMAC-SHA256.  key may be arbitrary length.  Returns 0 on success. */
int nofrp_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len,
                      uint8_t out[32]);

/* SHA-256 convenience. */
int nofrp_sha256(const void *data, size_t len, uint8_t out[32]);

#endif
