/*
 * Copyright (C) 2017 Denys Vlasenko
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 *
 * Selected few declarations for AES.
 */
int FAST_FUNC aes_KeyExpansion(uint32_t *RoundKey, const void *key, unsigned key_len);
// ^^^ only used in this public API:
static ALWAYS_INLINE void aes_setkey(struct tls_aes *aes, const void *key, unsigned key_len)
{
	aes->rounds = aes_KeyExpansion(aes->key, key, key_len);
}

void aes_encrypt_one_block(struct tls_aes *aes, const void *data, void *dst) FAST_FUNC;
void aes_cbc_encrypt(struct tls_aes *aes, const void *iv, const void *data, size_t len, void *dst) FAST_FUNC;
void aes_cbc_decrypt(struct tls_aes *aes, const void *iv, const void *data, size_t len, void *dst) FAST_FUNC;

// Exists only if FEATURE_TLS_UNROLL_CTR
void aes_ctr_crypt(struct tls_aes *aes, void *nonce, const void *src, size_t len, void *dst) FAST_FUNC;
