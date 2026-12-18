/* vi: set sw=4 ts=4: */
/*
 * Copyright 2026 Denys Vlasenko <vda.linux@googlemail.com>
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config FATLABEL
//config:	bool "fatlabel (1.7 kb)"
//config:	default y
//config:	help
//config:	fatlabel shows or sets the label of a FAT12/16/32 filesystem.

//applet:IF_FATLABEL(APPLET(fatlabel, BB_DIR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_FATLABEL) += fatlabel.o

//usage:#define fatlabel_trivial_usage
//usage:       "BLOCKDEV [LABEL]"
//usage:#define fatlabel_full_usage "\n\n"
//usage:       "Show or set FAT volume label on BLOCKDEV"

#include "libbb.h"
#include "common_bufsiz.h"

#define SECTOR_SIZE     512

#define MAX_CLUST_CNT32 0x0FFFFFF5

// FAT32 filesystem looks like this:
// sector -nn...-1: "hidden" sectors, all sectors before this partition
// (-h hidden-sectors sets it. Useful only for boot loaders,
//  they need to know _disk_ offset in order to be able to correctly
//  address sectors relative to start of disk)
// sector 0: boot sector
// sector 1: info sector
// sector 2: set aside for boot code which didn't fit into sector 0
// ...(zero-filled sectors)...
// sector B: backup copy of sector 0 [B set by mkfs.vfat -b backup-boot-sector]
// sector B+1: backup copy of sector 1
// sector B+2: backup copy of sector 2
// ...(zero-filled sectors)...
// sector R: FAT#1 [R set by mkfs.vfat -R reserved-sectors]
// ...(FAT#1)...
// sector R+fat_size: FAT#2
// ...(FAT#2)...
// sector R+fat_size*2: cluster #2 - this is the ROOT DIRECTORY
// ...(cluster #2)...
// sector R+fat_size*2+clust_size: cluster #3
// ...(the rest is filled by clusters till the end)...
//
// FAT12/16 filesystems look the same (sans missing info sector and backups)
// up to the end of FAT tables, what follows is a fixed-size root directory
// (dir_entries entries, 32 bytes each), data clusters come after it:
// sector R+fat_size*num_fats: root directory (dir_entries*32 bytes)
// ...data clusters...
//
// The volume label is stored in two places:
// - in the root directory, as an entry with ATTR_VOLUME.
//   This one is authoritative. It may be missing (e.g. mkfs.vfat
//   without -n does not create it).
// - in the boot sector, as an 11-byte space-padded string (offset 0x2b
//   in FAT12/16, 0x47 in FAT32).
//   "NO NAME    " here means "no label" (this special case does not apply
//   to the root directory entry, where "NO NAME" is a valid label).

struct msdos_dir_entry {
	char     name[11];       // 000 name and extension
	uint8_t  attr;           // 00b attribute bits
	uint8_t  lcase;          // 00c case for base and extension
	uint8_t  ctime_cs;       // 00d creation time, centiseconds (0-199)
	uint16_t ctime;          // 00e creation time
	uint16_t cdate;          // 010 creation date
	uint16_t adate;          // 012 last access date
	uint16_t starthi;        // 014 high 16 bits of cluster in FAT32
	uint16_t time;           // 016 time
	uint16_t date;           // 018 date
	uint16_t start;          // 01a first cluster
	uint32_t size;           // 01c file size in bytes
} PACKED;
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

/* Example of boot sector's beginning:
0000  eb 58 90 4d 53 57 49 4e  34 2e 31 00 02 08 26 00  |...MSWIN4.1...&.|
0010  02 00 00 00 00 f8 00 00  3f 00 ff 00 3f 00 00 00  |........?...?...|
0020  54 9b d0 00 0d 34 00 00  00 00 00 00 02 00 00 00  |T....4..........|
0030  01 00 06 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
0040  80 00 29 71 df 51 e0 4e  4f 20 4e 41 4d 45 20 20  |..)q.Q.NO NAME  |
0050  20 20 46 41 54 33 32 20  20 20 33 c9 8e d1 bc f4  |  FAT32   3.....|
*/
struct msdos_boot_sector {
	uint8_t  m_boot_jump[3];
	char     m_system_id[8];          // 003 name - can be used to special case partition manager volumes
	uint16_t m_sector_size;           // 00b bytes per logical sector
	uint8_t  m_cluster_size_sct;      // 00d sectors/cluster
	uint16_t m_reserved_sct;          // 00e reserved sectors (sector offset of 1st FAT relative to volume start)
	uint8_t  m_fats;                  // 010 number of FATs
	uint16_t m_dir_entries;           // 011 root directory entries, must be 0 for FAT32
	uint16_t m_volume_size_sct16;     // 013 volume size in sectors, must be 0 for FAT32
	uint8_t  m_media_byte;            // 015 media code
	uint16_t m_fat_size_sct16;        // 016 sectors/FAT, must be 0 for FAT32
	uint16_t m_sect_per_track;        // 018 sectors per track
	uint16_t m_heads;                 // 01a number of heads
	uint32_t m_hidden_sct;            // 01c hidden sectors (sector offset of volume within physical disk)
	uint32_t m_volume_size_sct32;     // 020 volume size in sectors (if volume_size_sct16 == 0)
	// FAT32 inserts additional fields here - see below
	uint8_t  m_drive_number;          // 024 BIOS drive number
	uint8_t  m_boot_flags;            // 025 WinNT: bits: 0:dirty, 1:I/O error (bad sector scan probably required)
	uint8_t  m_ext_boot_sign;         // 026 0x28 - DOS 3.4 EBPB; 0x29 - DOS 4.0 EBPB
	uint32_t m_volume_id32;           // 027 volume serial number
	char     m_volume_label[11];      // 02b volume label (exists if ext_boot_sign=0x29)
	char     m_fs_type[8];            // 036 typically "FATnn" (exists if ext_boot_sign=0x29)
	uint8_t  m_boot_code[0x1fe - 0x3e];//03e
#define BOOT_SIGN 0xAA55
	uint16_t m_boot_sign;             // 1fe 55,aa here means "bootable". Offset is the same even for sectors > 512 bytes
} PACKED;
struct msdos_boot_sector32 {
	uint8_t	 m_boot_jump[3];
	char     m_system_id[8];          // 003 name - can be used to special case partition manager volumes
	uint16_t m_sector_size;           // 00b bytes per logical sector
	uint8_t  m_cluster_size_sct;      // 00d sectors/cluster
	uint16_t m_reserved_sct;          // 00e reserved sectors (sector offset of 1st FAT relative to volume start)
	uint8_t  m_fats;                  // 010 number of FATs
	uint16_t m_dir_entries;           // 011 root directory entries, must be 0 for FAT32
	uint16_t m_volume_size_sct16;     // 013 volume size in sectors, must be 0 for FAT32
	uint8_t  m_media_byte;            // 015 media code
	uint16_t m_fat_size_sct16;        // 016 sectors/FAT, must be 0 for FAT32
	uint16_t m_sect_per_track;        // 018 sectors per track
	uint16_t m_heads;                 // 01a number of heads
	uint32_t m_hidden_sct;            // 01c hidden sectors (sector offset of volume within physical disk)
	uint32_t m_volume_size_sct32;     // 020 volume size in sectors (if volume_size_sct16 == 0)
	// start of FAT32-specific fields
	uint32_t m_fat32_fat_size_sct32;  // 024 sectors/FAT
	uint16_t m_fat32_flags;           // 028 bit 8: FAT mirroring, low 4: active FAT
	uint8_t  m_fat32_version[2];      // 02a major, minor filesystem version (I see 0,0)
	uint32_t m_fat32_root_cluster;    // 02c first cluster in root directory
	uint16_t m_fat32_info_sector;     // 030 filesystem info sector (usually 1)
	uint16_t m_fat32_backup_boot_sct; // 032 backup boot sector (usually 6, 0: none)
	uint8_t	 m_fat32_boot_file[12];   // 034 Boot file name (boot code may search root dir for this name)
	// end of FAT32-specific fields
	uint8_t  m_fat32_drive_number;    // 040 BIOS drive number
	uint8_t  m_fat32_boot_flags;      // 041 WinNT: bits: 0:dirty, 1:I/O error (bad sector scan probably required)
	uint8_t  m_fat32_ext_boot_sign;	  // 042 0x28 - DOS 3.4 EBPB; 0x29 - DOS 4.0 EBPB
	uint32_t m_fat32_volume_id32;     // 043 volume serial number
	char     m_fat32_volume_label[11];// 047 volume label (exists if ext_boot_sign=0x29)
	char     m_fat32_fs_type[8];      // 052 typically "FATnn" (exists if ext_boot_sign=0x29)
	uint8_t  m_boot_code[0x1fe - 0x5a];//05a
	uint16_t m_boot_sign;             // 1fe 55,aa here means "bootable". Offset is the same even for sectors > 512 bytes
} PACKED;

// Microsoft's EFI FAT32 specification states that any FAT file system with
// less than 4085 clusters is FAT12, else any FAT file system with less than
// 65525 clusters is FAT16, and otherwise it is FAT32.
//
// In practice, FAT12/16 has to have nonzero fat_size_sct16 field.
// (it never needs more than 16 bits for this value, unlike FAT32).
// If it is zero, it is either not a FAT fs at all, or it is FAT32.
//
// Linux kernel does not bother with cluster counting to determine the FAT type:
// it simply looks at fat_size_sct16, and if it is zero, it considers
// the fs to be FAT32. This means Linux supports arbitrarily tiny FAT32.
// We detect FAT32 the same way, to avoid disagreeing with the kernel.
//
// A better field for FAT32 discrimination could be dir_entries.
// By necessity, it has to be nonzero for FAT12/16 (you have to have
// a non-empty root dir). It does not make sense for FAT32 whose root dir
// is not fixed size, thus presumably always 0.
// Some people experimented with extending FAT12/16 to have variable-sized
// rootdir: set dir_entries=0, use it as a flag to use FAT[1] entry
// as rootdir's starting cluster. Nice. Evidently did not get much traction.

struct bug_check {
	char BUG1[sizeof(struct msdos_dir_entry      ) == 0x20 ? 1 : -1];
	char BUG2[sizeof(struct msdos_boot_sector    ) == 0x200 ? 1 : -1];
	char BUG4[sizeof(struct msdos_boot_sector32  ) == 0x200 ? 1 : -1];
};

// compat: dosfstools-4.2
// $ fatlabel --version
// fatlabel 4.2 (2021-01-31)
// $ fatlabel --help
// Usage: fatlabel [OPTIONS] DEVICE [NEW]
// Change the FAT filesystem label or serial on DEVICE to NEW or display the
// existing label or serial if NEW is not given.
// Options:
//   -i, --volume-id     Work on serial number instead of label
//   -r, --reset         Remove label or generate new serial number
//   -c N, --codepage=N  use DOS codepage N to encode/decode label (default: 850)
//   -V, --version       Show version number and terminate
//   -h, --help          Print this message and terminate
// We implement only "DEVICE [NEW]". Differences from dosfstools-4.2:
// - when the root directory has no label entry, we show the boot sector
//   label as a fallback (dosfstools-4.2 shows nothing in this case);
// - when setting a label and no root directory label entry exists,
//   we only update the boot sector (dosfstools-4.2 also creates
//   a root directory label entry, taking up a free directory slot);
// - sector size can be 512...4096, not just 512.

/* Scan directory entries for the volume label entry.
 * Returns it, or NULL if not found. */
static struct msdos_dir_entry *
find_label_in_dir(struct msdos_dir_entry *dir, int count)
{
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
			return dir;
		}
	}
	return NULL;
}

/* Print an 11-byte space-padded label, trailing spaces removed */
static void print_label11(const char *label11)
{
	int sz = strnlen(label11, 11);
	while (sz != 0 && label11[sz - 1] == ' ')
		sz--;
	printf("%.*s\n", sz, label11);
}

int fatlabel_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int fatlabel_main(int argc UNUSED_PARAM, char **argv)
{
	char sector1[1 * SECTOR_SIZE];
	struct msdos_boot_sector *boot_blk16 = (void*)sector1;
	struct msdos_boot_sector32 *boot_blk32 = (void*)sector1;
	const char *boot_label11;     // 11-byte boot sector label, NULL if none
	char rootdir_label11[12];     // copy of the root directory label entry name
	uoff_t label_off;             // offset of the root directory label entry
	unsigned data_area_ofs_sct;   // offset of the end of the last FAT table, in sectors
	unsigned cluster_count32 = cluster_count32; /* for compiler: FAT32-only */
	unsigned sector_size, sect_per_clust, reserved_sct16, fat_size_sct;
	unsigned fat32;
	int fd;

	getopt32(argv, "^" "\0" "-1?2"/* 1 or 2 args */);
	argv += optind;

	fd = xopen(argv[0], argv[1] ? O_RDWR : O_RDONLY);

	xread(fd, sector1, sizeof(sector1));

	sector_size = FETCH_LE16(boot_blk32->m_sector_size);
	sect_per_clust = boot_blk32->m_cluster_size_sct; // 8-bit
	reserved_sct16 = FETCH_LE16(boot_blk32->m_reserved_sct);

	// Do the checks which allow to avoid overflow/underflow checks later
	// We are not fsck - don't check every imaginable breakage: only as necessary
	if ((uint8_t)(boot_blk32->m_fats - 1) > 1  // 0 or >2 FATs
	 || !good_blocksize_512_to_4k(sector_size) // Linux kernel does not support >4k sectors
	 || sect_per_clust == 0               // need to check this: we can div/0 otherwise
//	 || (sect_per_clust & (sect_per_clust - 1))
//	 || reserved_sct16 == 0
	) {
		bb_error_msg_and_die("'%s' is not a FAT filesystem", argv[0]);
	}

	/* Determine FAT type (and the FAT table size) the way the Linux kernel does: */
	fat_size_sct = FETCH_LE16(boot_blk32->m_fat_size_sct16);
	fat32 = (fat_size_sct == 0);
	if (fat32) {
		fat_size_sct = FETCH_LE32(boot_blk32->m_fat32_fat_size_sct32);
		// Maximum size of FAT32 table is fewer than 0x10000000 32-bit elements.
		// A 512-byte sector contains 0x200/4=0x80 of them.
		// 0x10000000/0x80=0x00200000 sectors per FAT is the maximum.
		if (fat_size_sct == 0 || fat_size_sct > 0x00200000
//		 || FETCH_LE32(boot_blk32->m_fat32_root_cluster) < 2
		) {
			bb_error_msg_and_die("'%s' is not a FAT filesystem", argv[0]);
		}
	} else {
//		if (boot_blk16->m_dir_entries == 0) { /* must be nonzero for FAT12/16 */
//			bb_error_msg_and_die("'%s' is not a FAT filesystem", argv[0]);
//		}
	}

	data_area_ofs_sct = reserved_sct16 + fat_size_sct * boot_blk32->m_fats;
	// Calculate cluster_count32 (only used for FAT32 dir traversal)
	if (fat32) {
		uint32_t max_cluster_count;
		uint32_t volume_size_sct32 = FETCH_LE16(boot_blk32->m_volume_size_sct16);
		if (volume_size_sct32 == 0)
			volume_size_sct32 = FETCH_LE32(boot_blk32->m_volume_size_sct32);
		cluster_count32 = volume_size_sct32 - data_area_ofs_sct;
		//if (!fat32) {
		//	/* FAT12/16: subtract the fixed-size root directory area */
		//	unsigned dir_entries = FETCH_LE16(boot_blk16->m_dir_entries);
		//	cluster_count32 -= (dir_entries * sizeof(struct msdos_dir_entry) - 1) / sector_size + 1;
		//}
		if (cluster_count32 > volume_size_sct32 /* subtraction underflowed? */
		 || (cluster_count32 /= sect_per_clust) == 0 /* data area can't be missing */
		 || cluster_count32 > MAX_CLUST_CNT32 /* this check makes next_cluster * 4 safe later */
		) {
			bb_error_msg_and_die("'%s' is not a FAT filesystem", argv[0]);
		}
		/* FATs can be too small to address the entire data area */
		max_cluster_count = fat_size_sct * (sector_size / 4) - 2;
//NB: (sector_size / 4) logic is correct only for FAT32
		/* fat_size_sct<=0x00200000, sectors<=4k: max mul result is 0x80000000 */
		if (cluster_count32 > max_cluster_count)
			cluster_count32 = max_cluster_count;
	}

	/* Boot sector label (exists only if ext_boot_sign is 0x29) */
	boot_label11 = NULL;
	if (fat32) {
		if (boot_blk32->m_fat32_ext_boot_sign == 0x29)
			boot_label11 = boot_blk32->m_fat32_volume_label;
	} else {
		if (boot_blk16->m_ext_boot_sign == 0x29)
			boot_label11 = boot_blk16->m_volume_label;
	}
	/* "NO NAME    " in the boot sector means "no label" */
	if (boot_label11 && memcmp(boot_label11, bb_NO_NAME_11, 11) == 0)
		boot_label11 = NULL;

	/* Find the label entry in the root directory */
	label_off = 0;
	if (fat32) {
		/* FAT32: the root directory is a cluster chain like any other
		 * directory. A label entry can be in any cluster of the chain. */
		char *buf = xmalloc((uoff_t)sect_per_clust * sector_size);
		unsigned buf_bytes = sect_per_clust * sector_size;
		unsigned next_cluster = FETCH_LE32(boot_blk32->m_fat32_root_cluster);
		/* Limit the chain length: guards against loops and huge dirs */
		int maxloop = 100;

		while (--maxloop) {
			uoff_t off;
			uint32_t next32;
			struct msdos_dir_entry *de;

			next_cluster -= 2;
			if (next_cluster >= cluster_count32)
				break; // also catches if was < 2

			// overflow-safe because:
			//	data_area_ofs_sct + cluster_count32 * sect_per_clust
			// is known to fit into 32 bits (see how cluster_count32 is derived)
			off = (uoff_t)(data_area_ofs_sct + next_cluster * sect_per_clust) * sector_size;
			xlseek(fd, off, SEEK_SET);
			xread(fd, buf, buf_bytes);
			de = find_label_in_dir((void*)buf, buf_bytes / sizeof(*de));
			if (de) {
				memcpy(rootdir_label11, de->name, 11);
				label_off = off + ((char*)de - buf);
				break;
			}

			/* Get the next cluster of the chain from the FAT */
			xlseek(fd, reserved_sct16 * sector_size + 4 * next_cluster, SEEK_SET);
			xread(fd, &next32, 4);
			next_cluster = SWAP_LE32(next32) & 0x0fffffff;
		}
		if (ENABLE_FEATURE_CLEAN_UP)
			free(buf);
	} else {
		/* FAT12/16: the root directory is a fixed-size area
		 * right after the FAT tables */
		unsigned dir_entries;
		unsigned size;
		char *buf;
		struct msdos_dir_entry *de;
		unsigned after_fat_off; // not off_t: FAT12/16 are too small to overflow 32 bits

		dir_entries = FETCH_LE16(boot_blk16->m_dir_entries);
		size = dir_entries * sizeof(struct msdos_dir_entry);
// We did not verify dir_entries != 0 earlier - just skip if bogus
		if (size != 0) {
			buf = xmalloc(size);
			after_fat_off = data_area_ofs_sct * sector_size;
			xlseek(fd, after_fat_off, SEEK_SET);
			xread(fd, buf, size);
			de = find_label_in_dir((void*)buf, dir_entries);
			if (de) {
				memcpy(rootdir_label11, de->name, 11);
				label_off = after_fat_off + ((char*)de - buf);
			}
			if (ENABLE_FEATURE_CLEAN_UP)
				free(buf);
		}
	}

	if (argv[1]) {
		/* Set the label */
		unsigned len = strlen(argv[1]);
		char volume_label11[12];
//		unsigned i;

		if (len > 11)
			bb_error_msg_and_die("label '%s' is too long", argv[1]);
//		for (i = 0; i < len; i++) // is it all spaces?
//			if (argv[1][i] != ' ')
//				break;
//		if (i == len)
//			bb_simple_error_msg_and_die("labels can't be empty or white space only");
//		for (i = 0; i < len; i++) {
//			if (argv[1][i] >= 'a' && argv[1][i] <= 'z') {
//				bb_simple_error_msg("warning - lowercase labels might not work properly on some systems");
//				break;
//			}
//		}
		// truncate to exactly 11 chars, pad with spaces (note we do need 12 bytes: NUL!)
		sprintf(volume_label11, "%-11.11s", argv[1]);

		/* Update the boot sector copy of the label */
		if (fat32) {
			unsigned backup_bootsector_ofs;
			/* FAT32 also has a backup copy of the boot sector.
			 * backup_boot_sct can be 0 or 0xffff for 'disabled'.
			 * 1 is almost certainly bogus (info sector is usually
			 * sector 1). Let's also not accept large values. */
			backup_bootsector_ofs = FETCH_LE16(boot_blk32->m_fat32_backup_boot_sct);
			if (backup_bootsector_ofs > 1 && backup_bootsector_ofs < 0x100) {
//				char sector2[1 * SECTOR_SIZE];
				backup_bootsector_ofs *= sector_size;
//				xlseek(fd, backup_bootsector_ofs, SEEK_SET);
//				xread(fd, sector2, sizeof(sector2));
//				/* Ignore the two runtime state bits (dirty, I/O
//				 * error - see struct msdos_volume_info): they
//				 * are not format content, a mounted volume can
//				 * have them set in one copy only */
//				boot_blk32->m_vi.boot_flags &= ~3;
//				((struct msdos_boot_sector32*)sector2)->vi.boot_flags &= ~3;
//				if (memcmp(sector1, sector2, sizeof(sector1)) != 0)
//					bb_error_msg("warning: '%s' backup sector mismatch", argv[0]);
// The point of checking the backup sector is to not overwrite a wrong sector's label field.
// For this idea, the error should be fatal. As the above is written, it's nearly useless:
// the sector is written to anyway.
			} else {
				backup_bootsector_ofs = 0;
			}
			xlseek(fd, 0x047, SEEK_SET);
			xwrite(fd, volume_label11, 11);
			if (backup_bootsector_ofs != 0) {
				xlseek(fd, backup_bootsector_ofs + 0x047, SEEK_SET);
				xwrite(fd, volume_label11, 11);
			}
		} else {
			/* FAT12/16 have no backup boot sector */
			xlseek(fd, 0x02b, SEEK_SET);
			xwrite(fd, volume_label11, 11);
		}

		/* Update the root directory label entry, if it exists.
		 * (Creating one where none exists is not implemented.) */
		if (label_off != 0) {
			xlseek(fd, label_off, SEEK_SET);
			xwrite(fd, volume_label11, 11);
		}
		//else {
		//	bb_simple_error_msg("warning: no volume label entry in the root"
		//		" directory, only the boot sector label was set");
		//}
	} else {
		/* Show the label */
		if (label_off != 0)
			print_label11(rootdir_label11);
		else
		if (boot_label11)
			print_label11(boot_label11);
	}

	if (ENABLE_FEATURE_CLEAN_UP)
		close(fd);

	fflush_stdout_and_exit_SUCCESS();
}
