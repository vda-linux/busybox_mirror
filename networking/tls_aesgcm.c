/*
 * Copyright (C) 2018 Denys Vlasenko
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
#include "tls.h"

typedef uint8_t byte;
typedef uint32_t word32;
#define XMEMSET memset
#define XMEMCPY memcpy

/* from wolfssl-3.15.3/wolfcrypt/src/aes.c */

#ifdef UNUSED
static ALWAYS_INLINE void FlattenSzInBits(byte* buf, word32 sz)
{
    /* Multiply the sz by 8 */
//bbox: these sizes are never even close to 2^32/8
//    word32 szHi = (sz >> (8*sizeof(sz) - 3));
    sz <<= 3;

    /* copy over the words of the sz into the destination buffer */
//    buf[0] = (szHi >> 24) & 0xff;
//    buf[1] = (szHi >> 16) & 0xff;
//    buf[2] = (szHi >>  8) & 0xff;
//    buf[3] = szHi & 0xff;
    *(uint32_t*)(buf + 0) = 0;
//    buf[4] = (sz >> 24) & 0xff;
//    buf[5] = (sz >> 16) & 0xff;
//    buf[6] = (sz >>  8) & 0xff;
//    buf[7] = sz & 0xff;
    *(uint32_t*)(buf + 4) = SWAP_BE32(sz);
}
#endif

static void RIGHTSHIFTX(byte* x)
{
#define l ((unsigned long*)x)
#if 0

    // Generic byte-at-a-time algorithm
    int i;
    byte carryIn = (x[15] & 0x01) ? 0xE1 : 0;
    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        byte carryOut = (x[i] << 7); // zero, or 0x80
        x[i] = (x[i] >> 1) ^ carryIn;
        carryIn = carryOut;
    }

#elif BB_BIG_ENDIAN

    // Big-endian can shift-right in larger than byte chunks
    // (we use the fact that 'x' is long-aligned)
    unsigned long carryIn = (x[15] & 0x01)
        ? ((unsigned long)0xE1 << (LONG_BIT-8))
        : 0;
# if ULONG_MAX <= 0xffffffff
    int i;
    for (i = 0; i < AES_BLOCK_SIZE/sizeof(long); i++) {
        unsigned long carryOut = l[i] << (LONG_BIT-1); // zero, or 0x800..00
        l[i] = (l[i] >> 1) ^ carryIn;
        carryIn = carryOut;
    }
# else
    // 64-bit code: need to process only 2 words
    unsigned long carryOut = l[0] << (LONG_BIT-1); // zero, or 0x800..00
    l[0] = (l[0] >> 1) ^ carryIn;
    l[1] = (l[1] >> 1) ^ carryOut;
# endif

#else /* LITTLE_ENDIAN */

    // In order to use word-sized ops, little-endian needs to byteswap.
    // On x86, code size increase is ~10 bytes compared to byte-by-byte.
    unsigned long carryIn = (x[15] & 0x01)
        ? ((unsigned long)0xE1 << (LONG_BIT-8))
        : 0;
# if ULONG_MAX <= 0xffffffff
    int i;
    for (i = 0; i < AES_BLOCK_SIZE/sizeof(long); i++) {
        unsigned long ti = SWAP_BE32(l[i]);
        unsigned long carryOut = ti << (LONG_BIT-1); // zero, or 0x800..00
        ti = (ti >> 1) ^ carryIn;
        l[i] = SWAP_BE32(ti);
        carryIn = carryOut;
    }
# else
    // 64-bit code: need to process only 2 words
    unsigned long tt = SWAP_BE64(l[0]);
    unsigned long carryOut = tt << (LONG_BIT-1); // zero, or 0x800..00
    tt = (tt >> 1) ^ carryIn; l[0] = SWAP_BE64(tt);
    tt = SWAP_BE64(l[1]);
    tt = (tt >> 1) ^ carryOut; l[1] = SWAP_BE64(tt);
# endif

#endif /* LITTLE_ENDIAN */
#undef l
}

//bbox:
// for TLS AES-GCM, a (which is AAD) is always 13 bytes long, and bbox code provides
// extra 3 zeroed bytes, making it a[16], or a[AES_BLOCK_SIZE].
// Resulting auth tag in s[] is also always AES_BLOCK_SIZE bytes.
//
// This allows some simplifications.
#define aSz 13
#define sSz AES_BLOCK_SIZE

//
// Faster routines for x86
//
#if X86_PCLMUL
#pragma GCC target("sse2") //,ssse3,pclmul

// This is how <*mmintrin.h> define __m128i and __m128i_u:
typedef uint64_t vector128  __attribute__((vector_size(16), may_alias));
typedef uint64_t vector128u __attribute__((vector_size(16), may_alias, aligned(1)));

#define ZERO_VECTOR128 ((vector128){0,0})

#define get_unaligned128(p)   (*(const vector128u*)(p))
#define put_unaligned128(p,v) (*(vector128u*)(p) = (v))

#if defined(__x86_64__)
# define E "r"
#else
# define E "e"
#endif

// Compiler _usually_ would generate a xorps xmm,xmm for this,
// but if it already has a zeroed xmm, it will use it without any extra instructions
static ALWAYS_INLINE vector128 zeroed_xmm_register(void)
{
	register vector128 xmm;
	asm("## compiler gives us zeroed %0 ##"
	: "=x" (xmm)
	: "0" (ZERO_VECTOR128)
	);
	return xmm;
}

// Reverse bits in each byte, keep byte order.
//
// PSHUFB below is used as a *value* lookup, dest[i] = table[mask[i]]:
// the TABLE is the destination operand, the DATA is the source.
// The "& 0x0f"s are not for the table index (PSHUFB ignores index
// bits 4..6) but to clear bit 7, which would make PSHUFB zero
// the output byte; after ">>4", neighbor byte's bit 3 lands there.
//
// ALWAYS_INLINE here would cost ~90 bytes:
// use this only if you measure not-insignificant performance advantage
// (describe the CPU and the test you do).
static NOINLINE vector128 bitrev128(vector128 v)
{
	// MEM_CONST=1 is +10 bytes in text size
#define MEM_CONST 0
	static const uint8_t reversed_bits4[16] ALIGNED(16) = {
	//	0000 0001 0010 0011 0100 0101 0110 0111 1000 1001 1010 1011 1100 1101 1110 1111
	//	0000 1000 0100 1100 0010 1010 0110 1110 0001 1001 0101 1101 0011 1011 0111 1111
		0x0, 0x8, 0x4, 0xc, 0x2, 0xa, 0x6, 0xe, 0x1, 0x9, 0x5, 0xd, 0x3, 0xb, 0x7, 0xf
	};
#if MEM_CONST
	static const uint8_t mask_0f0f[16] ALIGNED(16) = {
		0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f,
		0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f,
	};
#endif
	register vector128 xmm0 asm("xmm0");
	xmm0 = v;
	asm(
#if !MEM_CONST
"\n		pcmpeqw %%xmm1,%%xmm1"      // ffff ffff...
"\n		psrlw   $12,%%xmm1"         // 000f 000f...
"\n		packuswb %%xmm1,%%xmm1"     // 0f0f 0f0f...
#else
"\n		movaps	%[ofof],%%xmm1"     // xmm1 = 0f0f... mask
#endif
"\n		movaps	%%xmm0,%%xmm2"      // xmm2 = v
"\n		psrlq	$4,%%xmm0"          // v >>= 4 (per 64-bit lane)
"\n		andps	%%xmm1,%%xmm2"      // xmm2 = lo nibbles
"\n		andps	%%xmm0,%%xmm1"      // xmm1 = hi nibbles (mask dead)
"\n		movaps	%[tbl],%%xmm0"      // xmm0 = table (v>>4 dead)
"\n		movaps	%%xmm0,%%xmm3"      // xmm3 = table copy
"\n		pshufb	%%xmm2,%%xmm3"      // xmm3 = lo' = table[lo]
"\n		pshufb	%%xmm1,%%xmm0"      // xmm0 = hi' = table[hi]
"\n		psllq  $4,%%xmm3"           // lo' <<= 4
"\n		orps	%%xmm3,%%xmm0"      // xmm0 = lo' | hi'
	: "+x" (xmm0)
	:
#if MEM_CONST
	[ofof] "m" (mask_0f0f),
#endif
	[tbl] "m" (reversed_bits4)
	: "xmm1", "xmm2", "xmm3"
	);
	return xmm0;
}

void FAST_FUNC aesgcm_arch_init(tls_state_t *tls)
{
	vector128 t;
	if (is_pclmulqdq_supported_flag()) {
		t = bitrev128(get_unaligned128(tls->H_tx));
		put_unaligned128(tls->H_tx, t);
		t = bitrev128(get_unaligned128(tls->H_rx));
		put_unaligned128(tls->H_rx, t);
	}
}

// GHASH multiplication in GF(2^128) with the GCM polynomial
// P(x) = x^128 + x^7 + x^2 + x + 1.
//
// GCM numbers bits "backwards" compared to x86:
// coefficient of x^d is bit (7 - d%8) of byte d/8 of the block
// (the first bit of the block is the coefficient of x^0, which
// is why the software RIGHTSHIFTX() reduces via 0xE1: shifting
// the block right multiplies by x, and x^128 wraps to degrees
// 0,1,2,7).
// PCLMULQDQ instead treats bit d of the register as the
// coefficient of x^d. Intra-byte bit reversal (no byte
// reordering!) maps one convention onto the other, and is its
// own inverse, so it is applied to both operands and the result.
//
// Product is 255 bits: p = lo + mid<<64 + hi<<128. Reduction:
// x^128 = x^7 + x^2 + x + 1 (0x87 in a low 64-bit half), thus
//   p mod P = lo ^ low128(hi * 0x87) ^ ((hi * 0x87 >> 128) * 0x87)
// Since hi < 2^127, hi * 0x87 < 2^134: the second fold's input
// is < 2^7 and its product < 2^14 - two folds suffice.
static NOINLINE vector128 gcm_mul(vector128 a, vector128 b)
{
	register vector128 xmm0 asm("xmm0");
	register vector128 xmm1 asm("xmm1");
	xmm0 = a;
	xmm1 = b;
	asm(
"\n		mov     $0x87,%%eax"
"\n		movd    %%eax,%%xmm5"             // xmm5 = polynomial constant (0x87)
"\n		movaps  %%xmm0,%%xmm2"            // xmm2 = a
"\n		movaps  %%xmm0,%%xmm3"            // xmm3 = a
"\n		pclmulhqlqdq %%xmm1,%%xmm2"       // xmm2 = a.hi * b.lo
"\n		pclmullqhqdq %%xmm1,%%xmm3"       // xmm3 = a.lo * b.hi
"\n		xorps   %%xmm2,%%xmm3"            // xmm3 = mid = (a.hi*b.lo) ^ (a.lo*b.hi)
"\n		movaps  %%xmm0,%%xmm2"            // xmm2 = a
"\n		pclmulhqhqdq %%xmm1,%%xmm0"       // xmm0 = a.hi * b.hi
"\n		movaps  %%xmm3,%%xmm4"            // xmm4 = mid
"\n		psrldq  $8,%%xmm3"                // xmm3 = mid.hi
"\n		pclmullqlqdq %%xmm1,%%xmm2"       // xmm2 = a.lo * b.lo
"\n		xorps   %%xmm3,%%xmm0"            // xmm0 = hi = (a.hi*b.hi) ^ mid.hi
"\n		pslldq  $8,%%xmm4"                // xmm4 = mid.lo << 64
"\n		xorps   %%xmm4,%%xmm2"            // xmm2 = lo = (a.lo*b.lo) ^ (mid.lo << 64)
"\n		movaps  %%xmm0,%%xmm3"            // xmm3 = hi
"\n		pclmulhqlqdq %%xmm5,%%xmm0"       // xmm0 = m1 = hi.hi * 0x87
"\n		pclmullqlqdq %%xmm5,%%xmm3"       // xmm3 = m0 = hi.lo * 0x87
// m0 and m1 are at most 71 bits wide: x^63 * x^7 = x^70
"\n	##	movhlps %%xmm0,%%xmm5"            // xmm5.lo = m1.hi
"\n	##	movd    %%xmm5,%%edx"             // edx = c = m1.hi (7 bits at most)
"\n		pextrw  $4,%%xmm0,%%edx ##"       // ^^^ same (because result fits 16 bits), and this is (the only!) PEXTR form which is not SSE4.1
"\n		pslldq  $8,%%xmm0"                // xmm0 = m1.lo << 64
// calculating lo ^ m0 ^ (m1.lo<<64) ^ (m1.hi*0x87):
"\n		xorps   %%xmm3,%%xmm2"            // lo ^= m0
"\n		xorps   %%xmm0,%%xmm2"            // lo ^= m1.lo << 64
"\n	##	lea     (,%%"E"dx,4),%%ecx"       // ecx = c << 2
"\n		imul	$4,%%edx,%%ecx ##"        // ^^^ same but 3 bytes instead of 7: "lea (reg*4)" must have disp32 (even if it is 0)
"\n		lea     (%%"E"dx,%%"E"dx,1),%%eax"// eax = c << 1
"\n		xor     %%ecx,%%eax"              // eax = (c << 1) ^ (c << 2)
"\n		xor     %%edx,%%eax"              // eax = c ^ (c << 1) ^ (c << 2)
"\n		shl     $7,%%edx"                 // edx = c << 7
"\n		xor     %%edx,%%eax"              // eax = c ^ (c << 1) ^ (c << 2) ^ (c << 7)
"\n		movd    %%eax,%%xmm0"             // xmm0 = c * 0x87
"\n		xorps   %%xmm2,%%xmm0"            // xmm0 = lo ^ (c * 0x87)
	: "+x" (xmm0), "+x" (xmm1)
	:
	: "xmm2", "xmm3", "xmm4", "xmm5", "eax", "ecx", "edx"
	);
	return xmm0;
}

// GHASH, whole computation in the reflected domain:
// the running value Z = bitrev(X) is kept reflected across all
// blocks, and H is reflected once per call. Only each incoming
// data block needs bit-reversing then (bitrev(A^B) =
// bitrev(A)^bitrev(B), and gcm_mul(bitrev(a),bitrev(b)) =
// bitrev(a*b) - so this computes the same X as the serial loop
// in aesgcm_GHASH()). One bitrev per block, not three.
static void aesgcm_GHASH_x86(const byte* h,
		const byte* a,
		const byte* c, unsigned cSz,
		byte* s)
{
	vector128 Z, Hr;
	byte scratch[AES_BLOCK_SIZE]; // [16]: 128 bits
	unsigned blocks;
	unsigned partial;

//done once by aesgcm_arch_init():
//	Hr = bitrev128(get_unaligned128(h));
	Hr = get_unaligned128(h);

	// Hash in A, the Additional Authentication Data (a[16])
	Z = gcm_mul(bitrev128(get_unaligned128(a)), Hr);

	// Hash in C, the Ciphertext
	blocks = cSz / AES_BLOCK_SIZE;
	partial = cSz % AES_BLOCK_SIZE;
	while (blocks--) {
		Z = gcm_mul(Z ^ bitrev128(get_unaligned128(c)), Hr);
		c += AES_BLOCK_SIZE;
	}
	if (partial) { // zero-padded last block
		//XMEMSET(scratch, 0, AES_BLOCK_SIZE);
		//XMEMCPY(scratch, c, partial);
		//^^^ Prevent gcc from doing silly things with slow microcoded "rep stos/movs"
		byte *p;
		put_unaligned128(scratch, zeroed_xmm_register()); // xorps + movups/movaps
		p = scratch;
		do *p++ = *c++; while (--partial > 0);
		Z = gcm_mul(Z ^ bitrev128(get_unaligned128(scratch)), Hr);
	}

	// Hash in the lengths of A and C in bits
	//XMEMSET(scratch, 0, AES_BLOCK_SIZE);
	put_unaligned128(scratch, zeroed_xmm_register()); // xorps + movups/movaps
	*(uint32_t*)(scratch + 4) = SWAP_BE32(aSz * 8);
	*(uint32_t*)(scratch + 12) = SWAP_BE32(cSz * 8);
	Z = gcm_mul(Z ^ bitrev128(get_unaligned128(scratch)), Hr);

	// Un-reflect the result into s[] (s[] is [16])
	put_unaligned128(s, bitrev128(Z));
}

#endif // X86_PCLMUL

// Caller guarantees X is aligned
static void GMULT(byte* X, byte* Y)
{
    byte Z[AES_BLOCK_SIZE] ALIGNED_long;
    //byte V[AES_BLOCK_SIZE] ALIGNED_long;
    int i;

    XMEMSET(Z, 0, AES_BLOCK_SIZE);
    //XMEMCPY(V, X, AES_BLOCK_SIZE);
    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        uint32_t y = 0x800000 | Y[i];
        for (;;) { // for every bit in Y[i], from msb to lsb
            if (y & 0x80) {
                xorbuf_aligned_AES_BLOCK_SIZE(Z, X); // was V, not X
            }
            RIGHTSHIFTX(X); // was V, not X
            y = y << 1;
            if ((int32_t)y < 0) // if bit 0x80000000 set = if 8 iterations done
                break;
        }
    }
    XMEMCPY(X, Z, AES_BLOCK_SIZE);
}

void FAST_FUNC aesgcm_GHASH(byte* h,
    const byte* a, //unsigned aSz,
    const byte* c, unsigned cSz,
    byte* s //, unsigned sSz
)
{
    byte x[AES_BLOCK_SIZE] ALIGNED_long;
//    byte scratch[AES_BLOCK_SIZE] ALIGNED_long;
    unsigned blocks, partial;
    //was: byte* h = aes->H_tx;

#if X86_PCLMUL
	if (is_pclmulqdq_supported_flag()) {
		aesgcm_GHASH_x86(h, a, c, cSz, s);
		return;
	}
#endif

    //XMEMSET(x, 0, AES_BLOCK_SIZE);

    /* Hash in A, the Additional Authentication Data */
//    if (aSz != 0 && a != NULL) {
//        blocks = aSz / AES_BLOCK_SIZE;
//        partial = aSz % AES_BLOCK_SIZE;
//        while (blocks--) {
            //xorbuf(x, a, AES_BLOCK_SIZE);
            XMEMCPY(x, a, AES_BLOCK_SIZE);// memcpy(x,a) = memset(x,0)+xorbuf(x,a)
            GMULT(x, h);
//            a += AES_BLOCK_SIZE;
//        }
//        if (partial != 0) {
//            XMEMSET(scratch, 0, AES_BLOCK_SIZE);
//            XMEMCPY(scratch, a, partial);
//            xorbuf(x, scratch, AES_BLOCK_SIZE);
//            GMULT(x, h);
//        }
//    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 /*&& c != NULL*/) {
        blocks = cSz / AES_BLOCK_SIZE;
        partial = cSz % AES_BLOCK_SIZE;
        while (blocks--) {
            xorbuf_AES_BLOCK_SIZE(x, c);
            GMULT(x, h);
            c += AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            //XMEMSET(scratch, 0, AES_BLOCK_SIZE);
            //XMEMCPY(scratch, c, partial);
            //xorbuf(x, scratch, AES_BLOCK_SIZE);
            xorbuf(x, c, partial);//same result as above
            GMULT(x, h);
        }
    }

    /* Hash in the lengths of A and C in bits */
    //FlattenSzInBits(&scratch[0], aSz);
    //FlattenSzInBits(&scratch[8], cSz);
    //xorbuf_aligned_AES_BLOCK_SIZE(x, scratch);
    // simpler:
#define P32(v) ((uint32_t*)v)
  //P32(x)[0] ^= 0;
    P32(x)[1] ^= SWAP_BE32(aSz * 8);
  //P32(x)[2] ^= 0;
    P32(x)[3] ^= SWAP_BE32(cSz * 8);
#undef P32

    GMULT(x, h);

    /* Copy the result into s. */
    XMEMCPY(s, x, sSz);
}
