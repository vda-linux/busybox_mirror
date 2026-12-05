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

/* Strict decoding and canonicalization of URL paths.
 * Decodes %xx up to the first '?' or NUL, collapses "//" and "/./",
 * resolves "/../" - in *decoded* text: "%2e%2e" is "..".
 * The trailing slash is kept: "/a/." and "/a/b/.." become "/a/".
 * Returns pointer to the '?' or NUL which ended the path (the query
 * string, if any, is left untouched after it). The resulting path is
 * NUL-terminated, except if nothing needed changing: then it ends
 * at the returned pointer (we don't overwrite '?' with NUL: caller
 * needs to see it). Thus caller can always do "*ret = '\0'"
 * (after looking at *ret).
 * Returns NULL if str[0] is not '/', on invalid %xx (bad hex chars),
 * on encoded '/', control chars (incl. NUL) and DEL - never legitimate
 * in a path, only in path trickery (unencoded control chars
 * are not checked here) - and if ".." would go above the root.
 */
char* FAST_FUNC path_decode_in_place(char *src)
{
	char *start;
	char *seg; /* start of current path segment (after its '/') */
	char *dst;
	char c;

	if (*src != '/') /* e.g. HTTP/2 "*", or garbage */
		return NULL;
	/* Common case is "nothing to change": skip to the first char
	 * which needs work, without copying every byte to itself.
	 * Work: %xx, and segments starting with '/' (empty) or '.' */
	start = seg = ++src; /* skip root '/'. start: first segment */
	for (;;) {
		c = *src;
		if (c == '%' || (src == seg && (c == '/' || c == '.')))
			break;
		if (c == '\0' || c == '?')
			return src;
		src++;
		if (c == '/')
			seg = src;
	}
	dst = src;
	for (;;) {
		c = *src;
		if (c == '%') {
			unsigned v = hex_to_bin(src[1]);
			if (v > 15)
				return NULL;
			v = (v * 16) | hex_to_bin(src[2]);
			if (v > 255) /* (also catches "%X<NUL>") */
				return NULL;
			if (v < ' ' || v == '/' || v == 0x7f)
				return NULL;
			c = v;
			src += 3;
		} else if (c == '\0' || c == '?') {
			c = '\0'; /* end of path (src stays on it) */
		} else {
			src++;
		}
		if (c != '/' && c != '\0') {
			*dst++ = c;
			continue;
		}
		/* We are past NAME in "/NAME/" or "/NAME<NUL>" or "/NAME?" */
		/* Need to handle NAMEs of "", ".", ".." */

		if (dst - seg == 1 && seg[0] == '.') {
			dst = seg;
		} else
		if (dst - seg == 2 && seg[0] == '.' && seg[1] == '.') {
			if (seg == start) /* "/..": above the root */
				return NULL;
			dst = seg - 1; /* on '/' before ".." */
			while (*--dst != '/') /* back to previous '/' */
				continue;
			seg = ++dst;
		} else
		if (c == '/') { /* "/NAME/" (IOW: not NUL or ? terminator) */
			if (dst != seg) {
				*dst++ = '/';
				seg = dst;
			}
			/* else: NAME is "", do not store second '/' */
			continue;
		}

		if (c == '\0')
			break;
	}
	/* If something changed, dst < src: '?' at src is not clobbered.
	 * (Else, e.g. "/.hidden": path already ends at src) */
	if (dst != src)
		*dst = '\0';
	return src;
}
