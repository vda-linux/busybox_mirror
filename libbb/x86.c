/* vi: set sw=4 ts=4: */
/*
 * Runtime detection of x86 CPU crypto features (AES-NI, SHA-NI, PCLMULQDQ).
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
#include "libbb.h"

#if defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))

int8_t x86_crypto_bits;

// Bit layout in x86_crypto_bits (2 bits per feature):
//   bits 1:0  SHA-NI    (cpuid leaf 7, EBX bit 29)
//   bits 3:2  future
//   bits 5:4  PCLMULQDQ (cpuid leaf 1, ECX bit  1)
//   bits 7:6  AES-NI    (cpuid leaf 1, ECX bit 25)
// Values per 2-bit group:
//   00 = not checked yet
//   01 = supported by CPU
//   1x = not supported
//
// The inline accessors (libbb.h) shift the group to bits 7:6 of a
// signed byte: 0 = unknown, >0 = supported, <0 = not supported.

static void cpuid_all(unsigned *eax, unsigned *ebx, unsigned *ecx, unsigned *edx)
{
	asm("cpuid"
		: "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
		: "0" (*eax), "1" (*ebx), "2" (*ecx)
	);
}

/* Detect SHA-NI: cpuid leaf 7 subleaf 0, EBX bit 29.
 * Leaf 7 exists on all CPUs since Merom (2006); on older CPUs
 * cpuid returns all zeros, which correctly reads as "not supported".
 * Sets ONLY the SHA-NI bits (leaf 7 tells nothing about AES/PCLMUL).
 * Returns >0: supported, <0: not supported.
 */
int8_t FAST_FUNC detect_x86_shaNI(void)
{
	unsigned eax = 7, ebx = 0, ecx = 0, edx = 0;

	cpuid_all(&eax, &ebx, &ecx, &edx);
	ebx >>= (29 - 1);
	ebx &= 2;   /*  0/2 - cant/can do SHA */
	ebx--;      /* -1/1 - cant/can do SHA */
	x86_crypto_bits |= ebx & 3;
	//bb_error_msg("sha:%d x86_crypto_bits:0x%02x", ebx, x86_crypto_bits);
	return ebx;
}

/* Detect AES-NI and PCLMULQDQ: both from cpuid leaf 1, ECX.
 * Sets both bit pairs (free from the same cpuid call).
 * Returns >0: supported, <0: not supported.
 */
int8_t FAST_FUNC detect_x86_aes_pclmul(int want_aesni)
{
	unsigned aes, t;
	unsigned eax = 1, ebx = 0, ecx = 0, edx = 0;

	cpuid_all(&eax, &ebx, &ecx, &edx);
	aes = ecx >> (25 - 1);
	aes &= 2; /*  0/2 - cant/can do AES */
	ecx &= 2; /*  0/2 - cant/can do PCLMULQDQ */
	aes--;    /* -1/1 - cant/can do AES */
	ecx--;    /* -1/1 - cant/can do PCLMULQDQ */
	t = (aes << 2) | (ecx & 3);
	x86_crypto_bits |= (t << 4); /* implicit & 0xff */
	//bb_error_msg("aes:%d clmul:%d x86_crypto_bits:0x%02x", aes, ecx, x86_crypto_bits);
	return want_aesni ? aes : ecx;
}

void FAST_FUNC detect_x86(void)
{
	if (!(x86_crypto_bits & 3))
		detect_x86_shaNI();
	if (!(x86_crypto_bits & 0xf0))
		detect_x86_aes_pclmul(0);
}
#endif
