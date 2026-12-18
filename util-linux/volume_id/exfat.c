/*
 * volume_id - reads filesystem label and uuid
 *
 * Copyright (C) 2012 S-G Bergh <sgb@systemasis.org>
 *
 *	This library is free software; you can redistribute it and/or
 *	modify it under the terms of the GNU Lesser General Public
 *	License as published by the Free Software Foundation; either
 *	version 2.1 of the License, or (at your option) any later version.
 *
 *	This library is distributed in the hope that it will be useful,
 *	but WITHOUT ANY WARRANTY; without even the implied warranty of
 *	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 *	Lesser General Public License for more details.
 *
 *	You should have received a copy of the GNU Lesser General Public
 *	License along with this library; if not, write to the Free Software
 *	Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307 USA
 */
//config:config FEATURE_VOLUMEID_EXFAT
//config:	bool "exFAT filesystem"
//config:	default y
//config:	depends on VOLUMEID
//config:	help
//config:	exFAT (extended FAT) is a proprietary file system designed especially
//config:	for flash drives. It has many features from NTFS, but with less
//config:	overhead. exFAT is used on most SDXC cards for consumer electronics.

//kbuild:lib-$(CONFIG_FEATURE_VOLUMEID_EXFAT) += exfat.o

#include "volume_id_internal.h"

#define EXFAT_SB_OFFSET		0
#define EXFAT_DIR_ENTRY_SZ	32

// Overall volume structure:
// 0      Boot Sector. Boot signature is 0x55,0xAA at byte 510
// 1..8   Extended Boot Sectors. Each must have 0x00,0x00,0x55,0xAA at the end of the sector (NOT at byte 508, if sector is > 512)
// 9      OEM Parameters. 48-byte records: (16-byte GUID, 32 bytes payload)
// 10     Reserved sector
// 11     Checksum sector
// 12..23 Copy of the above 12 sectors
//        [padding]
//        FAT#1
//        [FAT#2]
//        [padding]
//        Clusters

struct exfat_super_block {
	uint8_t  boot_jump[3];          // 000
	uint8_t  fs_name[8];            // 003 "EXFAT   "
	uint8_t  must_be_zero[0x40-11]; // 00B
	uint64_t partition_ofs_sct;     // 040 What FAT calls "hidden sectors"
	uint64_t volume_size_sct;       // 048 In sectors
	uint32_t fat_ofs_sct;           // 050 Sector address of 1st FAT (what FAT calls "reserved sector count")
	uint32_t fat_size_sct;          // 054 In sectors
	uint32_t data_ofs_sct;          // 058 Sector address of data region (IOW: of cluster#2)
	uint32_t cluster_count;         // 05C (feels redundant, volume_size_sct allows calculation of it)
	uint32_t root_cluster;          // 060 Cluster where root directory starts
	uint8_t  volume_id32[4];        // 064 Volume ID
	uint8_t  fs_rev_min_maj[2];     // 068 Minor,major version (as of 2026, 1.0 stored as 0x00,0x01). M$ promises future 1.x will not have incompatible changes wrt 1.0
	uint16_t volume_flags;          // 06A bits: 0:active fat 1/2, 1:dirty, 2:I/O error (bad sector scan probably required); excluded from checksumming (both bytes)
	uint8_t  sector_size_shift;     // 06C Power of 2: 9 => 512, 12 => 4096
	uint8_t  cluster_sct_shift;     // 06D Power of 2
	uint8_t  fats;                  // 06E must be 2 for TexFAT ("Transaction-safe exFAT")
	uint8_t  drive_number;          // 06F usually 0x80
	uint8_t  percent_used;          // 070 0xff for "unknown percentage". excluded from checksumming.
	uint8_t  unused[7];             // 071
	uint8_t  boot_code[510 - 0x78]; // 078
	uint16_t boot_sign;             // 1FE 55,aa here means "bootable". Offset is the same even for sectors > 512 bytes
} PACKED;

// Maximum total clusters: 0xFFFFFFF5.
// Maximum valid cluster no is 0xFFFFFFF6.
// 0xFFFFFFF7 is "bad cluster"
// 0xFFFFFFFF is "last cluster", 0xFFFFFFF8..E *not* used as "last cluster"
// FAT[0] entry is 0xFFFFFFF8 (IOW: unlike FAT fs, "media byte" is fixed: 0xF8)
// FAT[1] entry is 0xFFFFFFFF
// Unlike FAT fs, exFAT fs with one FAT table (not 2) is common
// (mkfs.exfat from exfatprogs 1.4.5 has no option to create 2-fats filesystem).

// Checksum sector is filled with a 32-bit value, repeated to fill entire sector.
// It is calculated via
// uint32 csum = 0;
// for (idx = 0; idx < nbytes; idx++) {
//	if (idx == 0x6a || idx == 0x6b || idx == 0x70)
//		continue;
//	csum = ((csum&1) ? 0x80000000 : 0) + (csum>>1) + byte[idx];
// }

// Microsoft recommends that a newly formatted volume should have clusters
// allocated for Allocation Bitmap(s), Upcase Table, rootdir (in this order).

// Some directory entry types:
// 0x00     End of directory
// 0x01..7F unused / deleted
// 0x80     (do not use this value)
// 0x81     Allocation bitmap
// 0x82     Upcase table
// 0x83     Volume Label
// 0x85     File or directory
// 0xA0     Volume GUID
// 0xA1     TexFAT Padding
// 0xA2     Windows CE Access Control Table
// 0xC0     Stream Extension
// 0xC1     File Name
// 0xC2     Windows CE Access Control List
// 0xE0     Vendor Extension
// 0xE1     Vendor Allocation
struct exfat_dir_entry {
	uint8_t		entry_type;             // 000
	union {
		struct volume_label {
			uint8_t  char_count;    // 001 length of label in UTF16 chars
			uint16_t vol_label[11]; // 002 UTF16 string without null termination
			uint8_t  reserved[8];   // 018
		} PACKED label;                 // 020
		struct volume_guid {
			uint8_t  secondary_cnt; // 001 how many entries following me are secondary ents [should be 0?]
			uint16_t set_checksum;  // 002
			uint16_t flags;         // 004 bits: 0:alloc; 1:NoFatChain [both unused for this entry type]
			uint8_t  vol_guid[16];  // 006
			uint8_t  reserved[10];  // 016
		} PACKED guid;                  // 020
		struct alloc_bitmap {
			uint8_t  bitmap_flags;  // 001 bits: 0:BitmapIdentifier (0/1:use FAT 1/2)
			uint8_t  reserved[18];  // 002
			uint32_t first_clust;   // 014
			uint64_t data_length;   // 018
		} PACKED bitmap;                // 020
		struct upcase_table {
			uint8_t  reserved1[3];  // 001
			uint32_t table_checksum;// 004
			uint8_t  reserved2[12]; // 008
			uint32_t first_clust;   // 014
			uint64_t data_length;   // 018
		} PACKED upcase;                // 020
		// An ordinary file uses a 3+ dir_entry set, File+Stream+Name(s):
		struct exfat_file {
			uint8_t  secondary_cnt; // 001 how many entries following me are secondary ents
			uint16_t set_checksum;  // 002
			uint16_t attr;          // 004 bits: 0:RO 1:hidden 2:system 3:(reserved) 4:dir 5:archive
			uint8_t  reserved1[2];  // 006
			uint32_t ctime;         // 008 DOS format (YMDhms using 7,4,5,5,6,5 bits; 2 second precision)
			uint32_t mtime;         // 00C DOS format
			uint32_t atime;         // 010 DOS format
			uint8_t  ctime10ms;     // 014 valid range 0..199
			uint8_t  mtime10ms;     // 015
			uint8_t  ctimeUTCofs;   // 016 bit 7:valid, bits 0-6:signed 15-minute offset from UTC
			uint8_t  mtimeUTCofs;   // 017
			uint8_t  atimeUTCofs;   // 018
			uint8_t  reserved2[7];  // 019
		} PACKED file;                  // 020
		struct exfat_stream {
			uint8_t  flags;         // 001 bits: 0:alloc [should be 1 for this entry type?]; 1:NoFatChain
			uint8_t  reserved1;     // 002
			uint8_t  name_length;   // 003 number of UTF16 chars in name
			uint16_t name_hash;     // 004
			uint8_t  reserved2[2];  // 006
			uint64_t valid_length;  // 008 <= data_length
			uint8_t  reserved3[4];  // 010
			uint32_t first_clust;   // 014 should be nonzero if NoFatChain=1
			uint64_t data_length;   // 018
		} PACKED stream;                // 020
		struct exfat_name {
			uint8_t  flags;         // 001 bits: 0:alloc; 1:NoFatChain [both unused for this entry type]
			uint16_t utf16[15];     // 002 zero-padded
		} PACKED name;                  // 020
	} PACKED type;
} PACKED;
// mkfs.exfat -L FSLABEL -U 11112222-3333-4444-5555-666677778888 makes this rootdir:
// 00201a00  83 07 46 00 53 00 4c 00  41 00 42 00 45 00 4c 00  Volume Label: char_count:7 "FSLABEL"
// 00201a10  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  (if no -L: created too, filled with zeros)
// 00201a20  a0 00 2a a7 00 00 22 22  11 11 33 33 44 44 55 55    Volume GUID: secondary_cnt:0 set_checksum:0xa72a flags:0
// 00201a30  66 66 77 77 88 88 00 00  00 00 00 00 00 00 00 00    (if no -U: created as DELETED 0x20, filled with zeros)
// 00201a40  81 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  Allocation bitmap: BitmapIdentifier:0 (bitmap for fat#1)
// 00201a50  00 00 00 00 02 00 00 00  00 01 00 00 00 00 00 00  first_clust:2 data_length:0x100
// 00201a60  82 00 00 00 0d d3 19 e6  00 00 00 00 00 00 00 00    Upcase table: table_checksum:0xe619d30d
// 00201a70  00 00 00 00 03 00 00 00  cc 16 00 00 00 00 00 00    first_clust:3 data_length:0x16cc
// 00201a80  the rest is zeroed

// If fs has two FATs, it also has *two* allocation bitmap entries in root dir.
// The active FAT and bitmap is determined by superblock's vol_flags bit 0.

// upcase table checksum algo:
// uint32 csum = 0;
// for (idx = 0; idx < nbytes; idx++) {
//	csum = ((csum&1) ? 0x80000000 : 0) + (csum>>1) + byte[idx];
// }
// guid checksum algo is the generic algo used for all "chained" primary+sec1+sec2... entries:
// uint16 csum = 0;
// for (idx = 0; idx < nbytes; idx++) { // spans whole set of primary+sec1+sec2... entries
//	if (idx == 2 || idx == 3) // skip primary's chksum bytes
//		continue;
//	csum = ((csum&1) ? 0x8000 : 0) + (csum>>1) + byte[idx];
// }
// Name hash uses the same hash (without byte skipping) on upcased little-endian UTF16 strings.
//
// the minimal upcase table (upcasing only ASCII) is:
// FFFF 0061 // NUL to "`": identity mapped
//      0041 0042 0043 0044 0045 0046 0047 0048 0049 004A 004B 004C 004D 004E 004F
// 0050 0051 0052 0053 0054 0055 0056 0057 0058 0059 005A
// ^^^ map a-z to A-Z
// FFFF FF84 // identity mapped {,|,},~,DEL; identity map 0xFF7F next UTF16 values as well
// FFFF // last char U+FFFF: also identity-mapped
// (unknown why M$ requires last char to be not in a range)

int FAST_FUNC volume_id_probe_exfat(struct volume_id *id /*,uint64_t off*/)
{
	struct exfat_super_block *sb;
	struct exfat_dir_entry *de;
	uint64_t root_dir_byte_ofs;
	unsigned cluster_sz;
	unsigned dirpos;
	unsigned need_lbl_guid;

	BUILD_BUG_ON(sizeof(*sb) != 512);
	BUILD_BUG_ON(sizeof(*de) != EXFAT_DIR_ENTRY_SZ);

	// Primary super block
	dbg("exFAT: probing at offset 0x%x", EXFAT_SB_OFFSET);
	sb = volume_id_get_buffer(id, EXFAT_SB_OFFSET, sizeof(*sb));
	if (!sb)
		return -1;
	if (memcmp(sb->fs_name, "EXFAT   ", 8) != 0)
		return -1;
	if (sb->fats < 1 || sb->fats > 2)
		return -1;
	// spec: 512..4096 byte sectors, clusters up to 32M
	if (sb->sector_size_shift < 9
	 || sb->sector_size_shift > 12
	 || sb->cluster_sct_shift > (25 - sb->sector_size_shift)
	)
		return -1;

	// Use DOS uuid as fallback, if no GUID set
	volume_id_set_uuid(id, sb->volume_id32, UUID_DOS);

	if (le32_to_cpu(sb->root_cluster) < 2)
		return -1;
	root_dir_byte_ofs = (((uint64_t)(le32_to_cpu(sb->root_cluster) - 2) << sb->cluster_sct_shift) // which sector (relative to data area) rootdir starts?
			+ le32_to_cpu(sb->data_ofs_sct))                                     // + at which sector data area starts
			<< sb->sector_size_shift;                                            // ^^^ multiply the above by sector size
	dbg("exFAT: sector size 0x%x bytes", 1 << sb->sector_size_shift);
	dbg("exFAT: root dir is at 0x%llx", (long long)root_dir_byte_ofs);
// TODO: we scan only first cluster of rootdir (128 entries if cluster is 4K)
// fat.c has code to walk FAT table, do the same here
// NB: unlike FAT32, exFAT uses full 32 bits in FAT entries. 0xFFFFFFF7 is bad cluster, EOF is 0xFFFFFFFF
	cluster_sz = (1 << sb->sector_size_shift) << sb->cluster_sct_shift;
	dbg("exFAT: cluster size 0x%x bytes", cluster_sz);
	need_lbl_guid = (1 << 0) | (1 << 1);
	for (dirpos = 0; dirpos < cluster_sz; dirpos += EXFAT_DIR_ENTRY_SZ) {
		de = volume_id_get_buffer(id, root_dir_byte_ofs + dirpos, EXFAT_DIR_ENTRY_SZ);
		if (de == NULL)
			break;
		if (de->entry_type == 0x00) {
			// End of Directory Marker
			dbg("exFAT: End of root directory reached after %u entries", dirpos / EXFAT_DIR_ENTRY_SZ);
			break;
		}
		if (de->entry_type == 0x83) {
			// Volume Label Directory Entry
			unsigned char_count = de->type.label.char_count;
			// at most 11 chars; more would read past the 32-byte entry
			if (char_count > ARRAY_SIZE(de->type.label.vol_label))
				char_count = ARRAY_SIZE(de->type.label.vol_label);
			volume_id_set_label_unicode16(id, (uint8_t *)de->type.label.vol_label,
						LE, 2 * char_count);
			need_lbl_guid &= ~(1 << 0);
		}
		if (de->entry_type == 0xA0) {
			// Volume GUID Directory Entry
			volume_id_set_uuid(id, de->type.guid.vol_guid, UUID_DCE);
			need_lbl_guid &= ~(1 << 1);
		}
		if (!need_lbl_guid)
			break;
	}

	IF_FEATURE_BLKID_TYPE(id->type = "exfat";)
	return 0;
}
