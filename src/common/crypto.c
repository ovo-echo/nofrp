/* crypto.c - HMAC/SHA helpers (OpenSSL libcrypto only, no home grown crypto) */
#include "crypto.h"
#include "log.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string.h>

int nofrp_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len,
                      uint8_t out[32])
{
    unsigned int outlen = 0;
    /* HMAC() takes int lengths; callers stay well below INT_MAX. */
    if (key_len > (size_t)INT32_MAX || data_len > (size_t)INT32_MAX) {
        LOGE("hmac input too large");
        return -1;
    }
    if (!HMAC(EVP_sha256(), key, (int)key_len, data, data_len, out, &outlen) ||
        outlen != 32)
        return -1;
    return 0;
}

int nofrp_sha256(const void *data, size_t len, uint8_t out[32])
{
    unsigned int outlen = 0;
    if (!EVP_Digest(data, len, out, &outlen, EVP_sha256(), NULL) || outlen != 32)
        return -1;
    return 0;
}
