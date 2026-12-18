/* vi: set sw=4 ts=4: */
/*
 * Utility routines.
 *
 * Copyright (C) 2026 Denys Vlasenko
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//kbuild:lib-y += good_blocksize.o

#include "libbb.h"

int FAST_FUNC good_blocksize_512(unsigned blksz)
{
	unsigned bitshift;
	if (blksz < 512)
		return 0;
	if (blksz & (blksz-1))
		return 0;
	bitshift = bb_popcnt_32(blksz - 1);
	return bitshift;
}

int FAST_FUNC good_blocksize_512_to_4k(unsigned blksz)
{
	unsigned bitshift = good_blocksize_512(blksz);
	return bitshift <= 12 ? bitshift : 0;
}
