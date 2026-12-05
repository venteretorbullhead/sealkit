/*
 * sealkit — offline licence tokens for Windows applications.
 *
 * Link against sealkit.dll and include this header. All functions are cdecl,
 * take UTF-8 NUL-terminated strings and return i32:
 *
 *      0   success
 *     >0   verification or key error (see sealkit_strerror)
 *     -1   null argument
 *     -2   output buffer too small
 */
#ifndef SEALKIT_H
#define SEALKIT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 32 hex characters. Returns 7 when nothing stable could be read. */
int32_t sealkit_machine_id(char* out, uint32_t cap);

/* Derive the public key from the 32-byte hex seed. Ship the result, not the seed. */
int32_t sealkit_public_key(const char* seed_hex, char* out, uint32_t cap);

/* Sign a token. Seller side only. `exp` is unix seconds. */
int32_t sealkit_issue(const char* seed_hex,
                      const char* key,
                      const char* hwid,
                      int64_t exp,
                      const char* tier,
                      char* out,
                      uint32_t cap);

/* Verify. `hwid` empty or token unbound skips the machine check.
   `tier_out` may be NULL. A token is accepted while now < exp + skew. */
int32_t sealkit_verify(const char* token,
                       const char* public_hex,
                       const char* hwid,
                       int64_t now,
                       int64_t skew,
                       char* tier_out,
                       uint32_t tier_cap);

/* Static, human readable name for a return code. */
const char* sealkit_strerror(int32_t code);

#ifdef __cplusplus
}
#endif

#endif
