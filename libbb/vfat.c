/* vi: set sw=4 ts=4: */
/*
 * Utility routines.
 *
 * Copyright (C) 2026 Denys Vlasenko
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//kbuild:lib-y += vfat.o

#include "libbb.h"

#define ATTR_RO         0x01
#define ATTR_HIDDEN     0x02
#define ATTR_SYSTEM     0x04
#define ATTR_VOLUME     0x08
#define ATTR_DIR        0x10
#define ATTR_ARCHIVE    0x20
#define ATTR_unused1    0x40
#define ATTR_unused2    0x80
#define ATTR_MASK       0x3f
// combination with special meaning:
#define ATTR_LONG_NAME  0x0f
// special value for name[0]:
#define ENTRY_FREE      0xe5

/* Scan directory entries for the volume label entry.
 * Return pointer to its name, or NULL if not found
 */
char* FAST_FUNC find_label_in_vfat_dir(void *d, int count)
{
	struct vfat_dir_entry *dir = d;

	for (; --count >= 0; dir++) {
		// end of directory marker
		if (dir->name[0] == 0x00)
			break;

// In normal operation, deleting of label probably would reset the attr too, just to be sure?
// Hmm let's check for this anyway.
		// empty (deleted) entry
		if (dir->name[0] == ENTRY_FREE)
			continue;

		// This does not match "attr == ATTR_VOLUME" anyway:
		//// long name entry
		//if ((dir->attr & ATTR_MASK) == ATTR_LONG_NAME)
		//	continue;

		// Correctly created labels have exactly this one bit set in attrs byte.
		// No known new/fancy additions to FAT dir handling use entries with just this bit set.
		if (dir->attr == ATTR_VOLUME
		// && dir->starthi == 0
		// && dir->start == 0
		) {
			return dir->name;
		}
	}
	return NULL;
}

