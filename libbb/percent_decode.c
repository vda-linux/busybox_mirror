/* vi: set sw=4 ts=4: */
/*
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
//kbuild:lib-y += percent_decode.o

#include "libbb.h"

static unsigned hex_to_bin(unsigned char c)
{
	unsigned v;

	v = c - '0';
	if (v <= 9)
		return v;
	/* c | 0x20: letters to lower case, non-letters
	 * to (potentially different) non-letters */
	v = (unsigned)(c | 0x20) - 'a';
	if (v <= 5)
		return v + 10;
	return ~0;
/* For testing:
void t(char c) { printf("'%c'(%u) %u\n", c, c, hex_to_bin(c)); }
int main() { t(0x10); t(0x20); t('0'); t('9'); t('A'); t('F'); t('a'); t('f');
t('0'-1); t('9'+1); t('A'-1); t('F'+1); t('a'-1); t('f'+1); return 0; }
*/
}

/* Decodes %xx. Invalid %xx are left as is. Always succeeds, returns str.
 * ('+' is not decoded to space: do it before calling us if it's form data)
 */
char* FAST_FUNC percent_decode_in_place(char *str)
{
	char *src = str;
	char *dst;
	char c;

	/* Common case is "nothing to decode": skip to the first '%'
	 * without copying every byte to itself */
	while ((c = *src) != '%') {
		if (c == '\0')
			return str;
		src++;
	}
	dst = src;
	while ((c = *src++) != '\0') {
		unsigned v;

		if (c != '%') {
			*dst++ = c;
			continue;
		}
		v = hex_to_bin(src[0]);
		if (v > 15) {
 bad_hex:
			*dst++ = '%';
			continue;
		}
		v = (v * 16) | hex_to_bin(src[1]);
		if (v > 255)
			goto bad_hex;
		*dst++ = v;
		src += 2;
	}
	*dst = '\0';
	return str;
}

/* Strict decoding for URL paths: decodes up to the first '?' or NUL.
 * Returns pointer to that '?' or NUL (the query string, if any, is left
 * untouched after it). The decoded path is NUL-terminated, except
 * if nothing needed decoding: then it ends at the returned pointer
 * (we don't overwrite '?' with NUL: caller needs to see it).
 * Thus caller can always do "*ret = '\0'" (after looking at *ret).
 * Returns NULL on invalid %xx (bad hex chars),
 * and on encoded '/', control chars (incl. NUL) and DEL:
 * they are never legitimate in a path, only in path trickery
 * (unencoded control chars are not checked here).
 */
char* FAST_FUNC path_decode_in_place(char *src)
{
	char *dst;
	char c;

	/* Common case is "nothing to decode": skip to the first '%'
	 * without copying every byte to itself */
	while ((c = *src) != '%') {
		if (c == '\0' || c == '?')
			return src;
		src++;
	}
	dst = src;
	while ((c = *src) != '\0' && c != '?') {
		unsigned v;

		src++;
		if (c != '%') {
			*dst++ = c;
			continue;
		}
		v = hex_to_bin(src[0]);
		if (v > 15)
			return NULL;
		v = (v * 16) | hex_to_bin(src[1]);
		if (v > 255) /* (also catches "%X<NUL>") */
			return NULL;
		if (v < ' ' || v == '/' || v == 0x7f)
			return NULL;
		*dst++ = v;
		src += 2;
	}
	/* At least one %xx was decoded: dst < src, '?' at src is not clobbered */
	*dst = '\0';
	return src;
}
