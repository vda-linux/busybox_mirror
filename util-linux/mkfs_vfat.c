/* vi: set sw=4 ts=4: */
/*
 * mkfs_vfat: utility to create FAT32 filesystem
 * inspired by dosfstools
 *
 * Busybox'ed (2009) by Vladimir Dronnikov <dronnikov@gmail.com>
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config MKDOSFS
//config:	bool "mkdosfs (7.6 kb)"
//config:	default y
//config:	help
//config:	Utility to create FAT filesystems.
//config:
//config:config MKFS_VFAT
//config:	bool "mkfs.vfat (7.6 kb)"
//config:	default y
//config:	help
//config:	Alias to "mkdosfs".
//config:
//config:config MKFS_EXFAT
//config:	bool "mkfs.exfat (7 kb)"
//config:	default y
//config:	help
//config:	Utility to create exFAT filesystems.

//                     APPLET_ODDNAME:name        main        location     suid_type     help
//applet:IF_MKDOSFS(   APPLET_ODDNAME(mkdosfs,    mkfs_vfat,  BB_DIR_SBIN, BB_SUID_DROP, mkfs_vfat))
//applet:IF_MKFS_VFAT( APPLET_ODDNAME(mkfs.vfat,  mkfs_vfat,  BB_DIR_SBIN, BB_SUID_DROP, mkfs_vfat))
//applet:IF_MKFS_EXFAT(APPLET_ODDNAME(mkfs.exfat, mkfs_exfat, BB_DIR_SBIN, BB_SUID_DROP, mkfs_exfat))

//kbuild:lib-$(CONFIG_MKDOSFS) += mkfs_vfat.o
//kbuild:lib-$(CONFIG_MKFS_VFAT) += mkfs_vfat.o
//kbuild:lib-$(CONFIG_MKFS_EXFAT) += mkfs_vfat.o

//compat:
//mkdosfs 2.11 (12 Mar 2005)
//Usage: mkdosfs [-A] [-c] [-C] [-v] [-I] [-l bad-block-file]
//        [-b backup-boot-sector]
//        [-m boot-msg-file] [-n volume-name] [-i volume-id]
//        [-s sectors-per-cluster] [-S logical-sector-size]
//        [-f number-of-FATs]
//        [-h hidden-sectors] [-F fat-size] [-r root-dir-entries]
//        [-R reserved-sectors]
//        /dev/name [blocks]

//usage:#define mkfs_vfat_trivial_usage
//usage:       "[-Cv] [-n LABEL] [-F12|16|32] [-f1|2] [-b NUM] [-R NUM] [-S SECTSIZE] [-s SECTCLUST] FILE|BLOCKDEV [KBYTES]"
// Accepted but ignored:
//     "[-c] [-I] [-l bad-block-file] "
//     "[-m boot-msg-file] [-i volume-id] "
//     "[-h hidden-sectors] [-r root-dir-entries]"
//
//usage:#define mkfs_vfat_full_usage "\n\n"
//usage:       "Make FAT filesystem\n"
////usage:   "\n	-c		Check BLOCKDEV for bad blocks"
//usage:     "\n	-C		Create new FILE"
//usage:     "\n	-f 1|2		Number of FATs"
//usage:     "\n	-F 12|16|32"
//usage:     "\n	-b BACKUP_SECT"
//usage:     "\n	-R FAT_START	FAT start sector"
// ^^^ even though in FAT lingo it's "reserved sectors", in ordinary language
// it's the sector where FAT table starts.
//usage:     "\n	-S SECTOR_SIZE"
//usage:     "\n	-s SECTORS_PER_CLUSTER"
////usage:   "\n	-I		Allow to use entire disk device (e.g. /dev/hda)"
//usage:     "\n	-n LBL		Volume label"
//usage:     "\n	-v		Verbose"
//
//usage:#define mkfs_exfat_trivial_usage
//usage:       "[-L LABEL] [-U GUID] [-c CLUSTSIZE] [-b ALIGN_BYTES] BLOCKDEV"
//usage:#define mkfs_exfat_full_usage "\n\n"
//usage:       "Make exFAT filesystem\n"
//usage:     "\n	-c BYTES_PER_CLUSTER"
//redundant:
////usage:   "\n	-b ALIGN_BYTES"
//usage:     "\n	-L LBL		Volume label"
//usage:     "\n	-U GUID		Volume GUID"

#include "libbb.h"

#include <linux/hdreg.h> // HDIO_GETGEO
#include <linux/fd.h>    // FDGETPRM
#include <sys/mount.h>   // BLKSSZGET
#if !defined(BLKSSZGET)
# define BLKSSZGET _IO(0x12, 104)
#endif

// sys/mount.h and linux/fs.h define these, but let's not depend on that
#undef BLOCK_SIZE_BITS
#undef BLOCK_SIZE
#define BLOCK_SIZE_BITS 10
#define BLOCK_SIZE      (1<<BLOCK_SIZE_BITS)

#define ULL(x) ((unsigned long long)(x))

#if 0
# define dbg(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg(...) ((void)0)
#endif

#define EXFAT_SANITY_CHECK 1

#define ENABLE_VFAT (ENABLE_MKFS_VFAT || ENABLE_MKDOSFS)
#define ENABLE_XFAT (ENABLE_MKFS_EXFAT)

// M$ says the high 4 bits of FAT32 FAT entries are reserved

#define MAX_CLUST_CNT12 0xFF4
#define MAX_CLUST_CNT16 0xFFF4
#define MAX_CLUST_CNT32 0x0FFFFFF5
// ^^^ The cluster numbers on largest possible FAT32 are 2..MAX_CLUST_CNT32+1.
// General rules for cluster numbers in FAT table (for all sizes: 12,16,32):
// 0x0: is "free clister"
// 0x1: reserved
// from 0x2 to 0xF..F5 are valid cluster numbers.
// 0xF..F6 reserved - but we consider it as valid too.
// 0xF..F7 is "has bad sector(s)"
// from 0xF..F8 to 0xF..FF are "no next cluster in this chain".
// NB: Linux kernel uses 0x0FFFFFF6, making it treat 0x0FFFFFF7 as valid cluster# too.
// These large cluster numbers can only occur on 129GB+ disks
// if cluster size is 512 bytes, 1TB+ if 4k clusters.
// Example of command creating filesystem with 0x0ffffff5 clusters:
// mkfs.vfat -F32 -b0 -R3 -s1 -C IMAGE.bin $((130*1024*1024 - 4))

#define MAX_CLUST_EXFAT 0xFFFFFFF5
// TODO: exfatprogs 1.4.5 seems to stop at exactly 0xFFFFFFF4!
// Do they do this to avoid having a cluster with cluster# 0xFFFFFFF6?
// (It would be similar to the "reserved" number used by FAT fs.)
// Do the same? It's a conservative, safe choice when _creating_ fs.

#define BAD_FAT32       0x0FFFFFF7
#define EOF_FAT32       0x0FFFFFF8

#define ATTR_VOLUME     8

#define SECTOR_SIZE     512

#define SECTORS_PER_BLOCK	(BLOCK_SIZE / SECTOR_SIZE)

// how many blocks we try to read while testing
#define TEST_BUFFER_BLOCKS      16

// FAT32 filesystem looks like this:
// sector -nn...-1: "hidden" sectors, all sectors before this partition
// (-h hidden-sectors sets it. Useful only for boot loaders,
//  they need to know _disk_ offset in order to be able to correctly
//  address sectors relative to start of disk)
// sector 0: boot sector
// sector 1: info sector
// sector 2: set aside for boot code which didn't fit into sector 0
// ...(zero-filled sectors)...
// sector B: backup copy of sector 0 [B set by -b backup-boot-sector]
// sector B+1: backup copy of sector 1
// sector B+2: backup copy of sector 2
// ...(zero-filled sectors)...
// sector R: FAT#1 [R set by -R reserved-sectors]
// ...(FAT#1)...
// sector R+fat_size: FAT#2
// ...(FAT#2)...
// sector R+fat_size*2: cluster #2
// ...(cluster #2)...
// sector R+fat_size*2+clust_size: cluster #3
// ...(the rest is filled by clusters till the end)...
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

// Example of boot sector's beginning:
//0000  eb 58 90 4d 53 57 49 4e  34 2e 31 00 02 08 26 00  |...MSWIN4.1...&.|
//0010  02 00 00 00 00 f8 00 00  3f 00 ff 00 3f 00 00 00  |........?...?...|
//0020  54 9b d0 00 0d 34 00 00  00 00 00 00 02 00 00 00  |T....4..........|
//0030  01 00 06 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
//0040  80 00 29 71 df 51 e0 4e  4f 20 4e 41 4d 45 20 20  |..)q.Q.NO NAME  |
//0050  20 20 46 41 54 33 32 20  20 20 33 c9 8e d1 bc f4  |  FAT32   3.....|
struct msdos_boot_sector {
	// We use strcpy to fill both, and gcc-4.4.x complains if they are separate
	char     m_boot_jump_and_sys_id[3+8]; // short or near jump instruction
	//char   m_system_id[8];          // 003 name - can be used to special case partition manager volumes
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
	// We use strcpy to fill both, and gcc-4.4.x complains if they are separate
	char     m_boot_jump_and_sys_id[3+8]; // short or near jump instruction
	//char   m_system_id[8];          // 003 name - can be used to special case partition manager volumes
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

#define FAT_FSINFO_SIG1 0x41615252
#define FAT_FSINFO_SIG2 0x61417272
struct fat32_fsinfo {
	uint32_t i_signature1;            // 0x52,0x52,0x41,0x61, "RRaA"
	uint32_t i_reserved1[128 - 8];
	uint32_t i_signature2;            // 0x72,0x72,0x61,0x41, "rrAa"
	uint32_t i_free_clusters;         // free cluster count. -1 if unknown
	uint32_t i_next_cluster;          // most recently allocated cluster
	uint32_t i_reserved2[3];
	uint16_t i_reserved3;             // 1fc
	uint16_t i_boot_sign;             // 1fe
} PACKED;

struct bug_check {
	char BUG1[sizeof(struct msdos_dir_entry    ) == 0x20 ? 1 : -1];
	char BUG2[sizeof(struct msdos_boot_sector  ) == 0x200 ? 1 : -1];
	char BUG3[sizeof(struct msdos_boot_sector32) == 0x200 ? 1 : -1];
	char BUG4[sizeof(struct fat32_fsinfo       ) == 0x200 ? 1 : -1];
};

#define STORE_BYTE_VALUE(var, val) (((uint8_t*)&(var))[0] = (val))

enum {
	//-A "make Atari variant": won't be supported - obsolete (early 1990s)
	//TODO: implement these as needed:
	OPT_s = 1 << 0,    // sectors per cluster
//NB: -s (option which fixes cluster size) _must have_ value 1, to match EXFAT!
	//OPT_a = 1 << 1,  // [IGNORED] disable alignment of data structures
	//OPT_b = 1 << 2,  // location of backup boot sector, 0: none
	//OPT_c = 1 << 3,  // [IGNORED] check filesystem
	OPT_C = 1 << 4,    // create new file (fail if exists)
	OPT_f = 1 << 5,    // number of FATs
	OPT_F = 1 << 6,    // choose FAT size: 12/16/32
	//OPT_h = 1 << 7,  // [IGNORED] number of hidden sectors
	//OPT_I = 1 << 8,  // [IGNORED] don't bark at entire disk devices
	//OPT_i = 1 << 9,  // [IGNORED] volume ID
	//OPT_l = 1 << 10, // [IGNORED] bad block filename
	//OPT_m = 1 << 11, // [IGNORED] message file
	//OPT_n = 1 << 12, // volume label
	//OPT_r = 1 << 13, // [IGNORED] root directory entries
	OPT_R = 1 << 14,   // number of reserved sectors
	OPT_S = 1 << 15,   // sector size
	OPT_v = 1 << 16,   // verbose
};

// Shared FAT size estimator for mkfs.vfat and mkfs.exfat.
// The caller fills the struct in, gets back the number of FAT
// sectors (and the cluster count in ->cluster_cnt32). Two values are
// reserved for reports instead of a filesystem:
// UINT_MAX - too many clusters, caller should retry with a bigger
//            FAT (mkfs.vfat: as FAT16 or FAT32)
// 0        - cluster size would have to grow beyond the limit
// The cluster size is auto-doubled (->sect_per_clust) while the
// estimate does not fit.
typedef struct {
	uoff_t   volume_size_sect;
	uint32_t cluster_cnt32;
	unsigned bytes_per_sect;
	unsigned sect_per_clust;
	unsigned fat_ofs_sct;
#if ENABLE_VFAT
	unsigned num_fats;
	uint32_t max_clust_cnt;
	unsigned rootdir_size_sct;
	unsigned fat_entry_nibbles;
#endif
} fat_estimator_t;
#define volume_size_sect  FEST.volume_size_sect
#define cluster_cnt32     FEST.cluster_cnt32
#define bytes_per_sect    FEST.bytes_per_sect
#define sect_per_clust    FEST.sect_per_clust
#define fat_ofs_sct       FEST.fat_ofs_sct
#if ENABLE_VFAT
#define num_fats          FEST.num_fats
#define max_clust_cnt     FEST.max_clust_cnt
#define rootdir_size_sct  FEST.rootdir_size_sct
#define fat_entry_nibbles FEST.fat_entry_nibbles
#else
#define num_fats          1
#define max_clust_cnt     MAX_CLUST_EXFAT
#define rootdir_size_sct  0
#define fat_entry_nibbles 8
#endif
static unsigned calc_fat_sectors_needed(fat_estimator_t *fest)
{
#define FEST (*fest)
#if ENABLE_XFAT
	uoff_t cluster_cnt;
#else
# define cluster_cnt cluster_cnt32
#endif
	unsigned sect_per_fat;

	// Calculate number of clusters, sectors/cluster, sectors/FAT
	// (an initial guess for sect_per_clust should already be set)
	while (1) {
		dbg("sect_per_clust:%d", sect_per_clust);
		sect_per_fat = 1;
		while (1) {
			int spf_adj;
			uoff_t data_sect = (volume_size_sect - fat_ofs_sct - rootdir_size_sct - num_fats * sect_per_fat);
			dbg("FAT%d sect_per_clust:%u sect_per_fat:%u fat_ofs_sct:%u root_sct:%u num_fats:%u data_sect:%llu 0x%08llx",
				fat_entry_nibbles * 4, sect_per_clust, sect_per_fat,
				fat_ofs_sct, rootdir_size_sct, num_fats,
				ULL(data_sect), ULL(data_sect));
			if (data_sect > volume_size_sect) { // subtraction overflowed
 too_small:
				bb_error_msg_and_die("image is too small: %d bytes", // common message
					(int)volume_size_sect * bytes_per_sect);
			}
			// on VFAT, caller caps volume_size_sect to 32 bits
			// and cluster_cnt fits into 32 bits here.
			// On VFAT, it can be larger and we can't just reject it right here:
			// it can be _just a bit_ too large! Example: 0x1000000ff clusters
			// may be decreased later in this fn to fit max_clust_cnt.
			cluster_cnt = data_sect / sect_per_clust;

			// "mkfs.vfat -v -F32 -b0 -R2 -s4 -C IMAGE_ZERO_CLUSTERS 3" has cluster_cnt = 0
			if (cluster_cnt == 0) { // Linux would not mount such FS
				goto too_small;
			}
			// cluster_cnt may be > max_clust_cnt here, but it may be
			// because sect_per_fat is underestimated,
			// and with increased sect_per_fat it still may become
			// <= max_clust_cnt. Therefore, we do not check
			// against max_clust_cnt, but against a bigger const:
			// if cluster_cnt >= 2 * max_clust_cnt
			if (cluster_cnt / 2 >= max_clust_cnt) { // safe wrt overflow
				dbg("0x%llx >= max_clust_cnt", ULL(cluster_cnt) / 2);
				goto need_bigger_clusters;
			}
			// +2 since FAT has space for non-existent clusters 0 and 1.
			// Let's see how many sectors that needs.
#if ENABLE_XFAT
			spf_adj = ((ULL(cluster_cnt)+2)*fat_entry_nibbles /*+ (bytes_per_sect*2)*/ - 1) // number of half-bytes needed, rounded up to full sector
#else
// 32-bit overflow is impossible since cluster_cnt <= 0x1ffffff0 and fat_entry_nibbles <= 8, 0x1fffffff*8 does not overflow
			spf_adj = ((    cluster_cnt +2)*fat_entry_nibbles /*+ (bytes_per_sect*2)*/ - 1) // number of half-bytes needed, rounded up to full sector
#endif
					// ...divide by number of half-bytes in one sector:
					/ (bytes_per_sect*2)
					+ 1 // round up! instead of "(X + ALIGN1-1)/ALIGN", use "(X-1)/ALIGN + 1", requires X nonzero
				- sect_per_fat;
			dbg("adjust to sect_per_fat:%d", spf_adj);
			if (spf_adj <= 0) {
				// do not need to adjust sect_per_fat.
				// so, was cluster_cnt too big after all?
				if (cluster_cnt <= max_clust_cnt) {
#if ENABLE_XFAT
					cluster_cnt32 = cluster_cnt;
#endif
					return sect_per_fat; // no, it fits - success
				}
				// yes, cluster_cnt is _a bit_ too big
				goto need_bigger_clusters;
			}
			// adjust sect_per_fat, go back and recalc cluster_cnt
			// (note: just "sect_per_fat += spf_adj" isn't ok)
			sect_per_fat += ((unsigned)spf_adj / 2) | 1;
		} // while (1)
 need_bigger_clusters:
		// We need larger clusters
#if ENABLE_VFAT
		if (fat_entry_nibbles != 8 && !(option_mask32 & OPT_F)) {
			return UINT_MAX; // "retry as FAT16 or FAT32"
		}
		if (option_mask32 & OPT_s) // if -s SECTORS was given explicitly, do not auto-adjust
			// upstream says "Not enough or too many clusters for filesystem - try less or more sectors per cluster"
			bb_simple_error_msg_and_die("cluster size too small");
#endif
		sect_per_clust *= 2;
		if (sect_per_clust > 0x10000) // EXFAT limit is 32MB = 64K 512-byte sectors
			return 0; // "cluster too big"
		// loop back and restart with initial 1-sector FAT size estimate
	} // while (1)
#undef FEST
}

#if 0
static const char boot_code5A[] ALIGN1 =
	"\x0e"          // 05a:         push  cs
	"\x1f"          // 05b:         pop   ds
	"\xbe\x77\x7c"  //  write_msg:  mov   si, offset message_txt
	"\xac"          // 05f:         lodsb
	"\x22\xc0"      // 060:         and   al, al
	"\x74\x0b"      // 062:         jz    key_press
	"\x56"          // 064:         push  si
	"\xb4\x0e"      // 065:         mov   ah, 0eh
	"\xbb\x07\x00"  // 067:         mov   bx, 0007h
	"\xcd\x10"      // 06a:         int   10h
	"\x5e"          // 06c:         pop   si
	"\xeb\xf0"      // 06d:         jmp   write_msg
	"\x32\xe4"      //  key_press:  xor   ah, ah
	"\xcd\x16"      // 071:         int   16h
	"\xcd\x19"      // 073:         int   19h
	"\xeb\xfe"      //  foo:        jmp   foo
	// 077: message_txt:
	"This is not a bootable disk\r\n";
#else
static const char boot_code78[] ALIGN1 =
	"\x0e"          // 078:         push  cs
	"\x1f"          // 079:         pop   ds
	"\xbe\x95\x7c"  //  write_msg:  mov   si, offset message_txt
	"\xac"          // 07d:         lodsb
	"\x22\xc0"      // 07e:         and   al, al
	"\x74\x0b"      // 080:         jz    key_press
	"\x56"          // 082:         push  si
	"\xb4\x0e"      // 083:         mov   ah, 0eh
	"\xbb\x07\x00"  // 085:         mov   bx, 0007h
	"\xcd\x10"      // 088:         int   10h
	"\x5e"          // 08a:         pop   si
	"\xeb\xf0"      // 08b:         jmp   write_msg
	"\x32\xe4"      //  key_press:  xor   ah, ah
	"\xcd\x16"      // 08f:         int   16h
	"\xcd\x19"      // 091:         int   19h
	"\xeb\xfe"      //  foo:        jmp   foo
	// 095: message_txt:
	"This is not a bootable disk\r\n";
#endif

#if ENABLE_VFAT
// -S, -s accept hex too, require power-of-2
static unsigned parse_power2(const char *str, unsigned min_max)
{
	unsigned n;
	unsigned min = 1 << (min_max & 0xf);
	// "1<<N" encoding is needed: we need to fit 32M into max
	// for EXFAT. With simply using 12 bits for min and the rest for max,
	// (32*1024*1024) << 12 overflows 32 bits. "1<<N" needs only 4 bits.
	unsigned max = 1 << (min_max >> 4);
	n = bb_strtou(str, NULL, 0);
	if (n < min || n > max || (n & (n-1)))
		return 0;
	return n;
}
#define parse_power2(str, pow_min, pow_max) \
	parse_power2((str), ((pow_min) | ((pow_max) << 4)))

int mkfs_vfat_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int mkfs_vfat_main(int argc UNUSED_PARAM, char **argv)
{
	mode_t st_mode;
	const char *arg_volume_label;
	const char *arg_sector_size;
	const char *arg_sect_per_clust;
	const char *arg_F;
	const char *arg_num_fats;
	char volume_label11[12];
	char *buf;
	uoff_t volume_size_bytes;
	uint32_t volume_id;
	int dev;
	unsigned sect_per_fat;
	unsigned backup_boot_sct;
	unsigned opts;
	uint16_t sect_per_track;
	uint8_t media_byte;
	uint8_t heads_8bit;
	unsigned rootdir_ent_cnt;
	fat_estimator_t FEST;
	// contains:
	//uoff_t   volume_size_sect
	//uint32_t cluster_cnt32
	//uint32_t max_clust_cnt
	//unsigned bytes_per_sect
	//unsigned sect_per_clust
	//unsigned fat_ofs_sct
	//unsigned rootdir_size_sct
	//unsigned num_fats
	//unsigned fat_entry_nibbles // 3, 4 or 8

	arg_volume_label = bb_NO_NAME_11; //default
	backup_boot_sct = 6; // match default of mkfs.fat 4.2
	rootdir_ent_cnt = 0;
	fat_ofs_sct = 32; // match default of mkfs.fat 4.2

	opts = getopt32(argv, "^"
		"s:ab:+cCf:F:h:Ii:l:m:n:r:R:+S:v"
		"\0" "-1", //:b+:f+:F+:h+:r+:R+:s+:S+:vv:c--l:l--c
		/*s*/&arg_sect_per_clust,
		/*b*/&backup_boot_sct,
		/*f*/&arg_num_fats,
		/*F*/&arg_F, /*h*/NULL, /*i*/NULL, /*l*/NULL, /*m*/NULL,
		/*n*/&arg_volume_label, /*r*/NULL,
		/*R*/&fat_ofs_sct,
		/*S*/&arg_sector_size
	);
	argv += optind;

	// default volume ID: somewhat random (not crypto-strong)
	// (mix in pid to avoid same IDs when run in rapid succession)
	volume_id = time(NULL) ^ getpid();
	// truncate to exactly 11 chars, pad with spaces
	sprintf(volume_label11, "%-11.11s", arg_volume_label);

	dev = xopen(argv[0], (opts & OPT_C) ? (O_CREAT|O_EXCL|O_RDWR) : O_RDWR);
	st_mode = xfstat_mode(dev, argv[0]);

	//
	// Get image size and sector size
	//
	bytes_per_sect = SECTOR_SIZE;
	if (!S_ISBLK(st_mode)) {
		if (!S_ISREG(st_mode))
			bb_error_msg_and_die("'%s' is not a regular file or block device", argv[0]);
		// not a block device, skip bad sectors check
//		opts &= ~OPT_c;
	} else {
		int min_bytes_per_sect;
#if 0
		unsigned device_num;
		// for true block devices we do check sanity
		device_num = st.st_rdev & 0xff3f;
		// do we allow to format the whole disk device?
		if (!(opts & OPT_I) && (
			device_num == 0x0300 || // hda, hdb
			(device_num & 0xff0f) == 0x0800 || // sd
			device_num == 0x0d00 || // xd
			device_num == 0x1600 )  // hdc, hdd
		)
			bb_error_msg_and_die("will not try to make filesystem on full-disk device (use -I if wanted)");
		// can't work on mounted filesystems
		if (find_mount_point(argv[0], 0))
			bb_error_msg_and_die("can't format mounted filesystem");
#endif
		// get true sector size
		// (parameter must be int*, not long* or size_t*)
		xioctl(dev, BLKSSZGET, &min_bytes_per_sect);
		if (min_bytes_per_sect > SECTOR_SIZE) {
			bytes_per_sect = min_bytes_per_sect;
			bb_error_msg("sector size: %u", min_bytes_per_sect);
		}
	}

	num_fats = 2;
	if (opts & OPT_f) {
		num_fats = parse_power2(arg_num_fats, /*1=2^0:*/ 0, /*2=2^1:*/ 1);
		if (!num_fats)
			bb_error_msg_and_die("bad -%c '%s'", 'f', arg_num_fats);
	}
	if (opts & OPT_S) {
		// -S must be from 512 to 0x8000, but sectors >4k emit
		// "Warning: sector size N > 4096 is non-standard, filesystem may not be usable"
		// and it's correct: Linux kernel does not support >4k
		bytes_per_sect = parse_power2(arg_sector_size, /*512=2^9:*/ 9, /*0x8000=2^15:*/ 15);
		if (!bytes_per_sect)
			bb_error_msg_and_die("bad -%c '%s'", 'S', arg_sector_size);
	}

	volume_size_bytes = get_volume_size_in_bytes(dev, argv[1], 1024,
			/*minsize:*/ 3 * bytes_per_sect | /*extend:*/ 1
		);
	volume_size_sect = volume_size_bytes / bytes_per_sect;
	dbg("volume_size_sect:%llu", ULL(volume_size_sect));
	//
	// Find out or guess media parameters
	//
	media_byte = 0xf8; // "hard disk"
	heads_8bit = 255;
	sect_per_track = 63;
	sect_per_clust = 1;
	{
		struct hd_geometry geometry;
		// size (in sectors), sect (per track), head
		struct floppy_struct floppy;

		// N.B. whether to use HDIO_GETGEO or HDIO_REQ?
		if (ioctl(dev, HDIO_GETGEO, &geometry) == 0
		 && geometry.sectors != 0
		 && geometry.heads != 0
		) {
			// hard drive
			sect_per_track = geometry.sectors;
			heads_8bit = geometry.heads;
 set_cluster_size:
			// For FAT32, try to do the same as M$'s format command
			// (see http://www.win.tue.nl/~aeb/linux/fs/fat/fatgen103.pdf p. 20):
			// size <= 260M: 0.5k clusters
			// size <=   8G: 4k clusters
			// size <=  16G: 8k clusters
			// size <=  32G: 16k clusters
			// else: 32k clusters // TODO: we don't implement this step, we max out at 16k
			if (volume_size_bytes >= 260*1024*1024) {
				sect_per_clust = 8;
				// fight gcc:
				// "error: integer overflow in expression"
				// "error: right shift count >= width of type"
				if (sizeof(off_t) > 4) {
					unsigned t = (volume_size_bytes >> 31 >> 1);
					if (t >= 8/4)
						sect_per_clust = 16;
					if (t >= 16/4)
						sect_per_clust = 32;
// with 2^32 (0x100000000) sectors and 32 sectors/cluster, there are 0x08000000 clusters
// (which fits into maximum allowed FAT32 cluster number, 0x0FFFFFF7)
// and each FAT table is 512 MBytes.
// 32 sectors/cluster stops being enough only at about twice as many sectors,
// which is currently not allowed anyway (total sector count must fit into a 32 bit header field).
				}
//FIXME: do we need to adjust for bigger sectors? sect_per_clust /= (bytes_per_sect/0x200)
				dbg("sect_per_clust:%d", sect_per_clust);
			}
		} else {
			// floppy, loop, or regular file
			int not_floppy = ioctl(dev, FDGETPRM, &floppy);
			if (not_floppy == 0) {
				// floppy disk
				sect_per_track = floppy.sect;
				heads_8bit = floppy.head;
				volume_size_sect = floppy.size;
				volume_size_bytes = floppy.size * SECTOR_SIZE;
			}
			// setup media descriptor byte and floppy-specific params
			switch (volume_size_sect) {
			case 2*360:	// 5.25", 2, 9, 40 - 360K
				media_byte = 0xfd;
				rootdir_ent_cnt = 112;
				sect_per_clust = 2; // dosfstools-4.2
				break;
			case 2*720:	// 3.5", 2, 9, 80 - 720K
				media_byte = 0xf9;
				rootdir_ent_cnt = 112;
				sect_per_clust = 2; // dosfstools-4.2
				break;
			case 2*1200:	// 5.25", 2, 15, 80 - 1200K
				media_byte = 0xf9;
				rootdir_ent_cnt = 224;
				//sect_per_clust = 1; // dosfstools-4.2
				break;
			default:	// anything else
				if (not_floppy)
					goto set_cluster_size;
				// non-standard sized floppy: use 2880k format's params
			case 2*2880:	// 3.5", 2, 36, 80 - 2880K
				sect_per_clust = 2; // dosfstools-4.2
				//^^^ necessary to make 2880k image use FAT12, not FAT16
			case 2*1440:	// 3.5", 2, 18, 80 - 1440K
				//sect_per_clust = 1; // dosfstools-4.2
				media_byte = 0xf0;
				rootdir_ent_cnt = 224;
				break;
			}
			// not floppy, but size matches floppy exactly.
			// perhaps it is a floppy image.
			// we already set media_byte as if it is a floppy,
			// now set sect_per_track and heads.
			heads_8bit = 2;
			sect_per_track = (unsigned)volume_size_sect / 160;
			if (sect_per_track < 9)
				sect_per_track = 9;
			if (!(opts & OPT_R))
				fat_ofs_sct = 1;
		}
	}

	if (fat_ofs_sct < 1 || fat_ofs_sct > 0xffff /* won't fit in header field */)
		bb_error_msg_and_die("bad -R %u", fat_ofs_sct);

	if (volume_size_sect > 0xFFFFFFFFu) {
		// FAT32 can't store this (modulo sparsely supported DR-DOS extension).
		// Match upstream message and adjust.
		// Upstream does not try to automatically increase sector size,
		// requires explicit -S SECTSIZE.
		// Example: mkfs.vfat -F32 -C FILE2TB $((1024*1024*1024*2))
		// should say that one sector is unused:
		bb_error_msg("image too large, unused sectors: %llu",
			ULL(volume_size_sect - 0xFFFFFFFFu));
		volume_size_sect = 0xFFFFFFFFu;
	}

// From now on we know it fits 32 bits
#define volume_size_sect32 ((uint32_t)volume_size_sect)

	if (opts & OPT_s) {
		// -s must be from 1 to 0x80
		sect_per_clust = parse_power2(arg_sect_per_clust, /*1=2^0:*/ 0, /*0x80=2^7:*/ 7);
		if (!sect_per_clust)
			bb_error_msg_and_die("bad -%c '%s'", 's', arg_sect_per_clust);
	}

	if (opts & OPT_F) {
		int f = index_in_strings("12\0""16\0""32\0", arg_F);
		if (f < 0)
			bb_show_usage();
		if (f > 1)
			goto make_fat32;
		if (f != 1) {
 make_fat12:
			dbg("trying FAT12");
			fat_entry_nibbles = 3;
			max_clust_cnt = MAX_CLUST_CNT12;
		} else {
 make_fat16:
			dbg("trying FAT16");
			fat_entry_nibbles = 4;
			max_clust_cnt = MAX_CLUST_CNT16;
		}
		// mkfs.fat 4.2 simply sets rootdir_ent_cnt = 512. For small images,
		// we use rootdir size which is close to what "standard floppy" has.
		// The formula generates rootdirs as follows:
		//  360k floppy: 112 entries (standard, see code above)
		//  361k image:   96 entries (this formula)
		//  720k floppy: 112 entries (standard)
		//  721k image:  192 entries (this formula)
		// 1200k floppy: 224 entries (standard)
		// 1201k image:  304 entries (this formula)
		if (!rootdir_ent_cnt) {
			rootdir_ent_cnt = volume_size_sect32 / 8 ? : 1;
			if (rootdir_ent_cnt > 512)
				rootdir_ent_cnt = 512;
		}
		// Round up rootdir_ent_cnt so that rootdir fills its last sector
		while ((rootdir_ent_cnt * sizeof(struct msdos_dir_entry)) & (bytes_per_sect-1))
			rootdir_ent_cnt++;
		rootdir_size_sct = (rootdir_ent_cnt * sizeof(struct msdos_dir_entry)) / bytes_per_sect;
	} else {
 make_fat32:
		dbg("trying FAT32");
		fat_entry_nibbles = 8;
		max_clust_cnt = MAX_CLUST_CNT32;
		rootdir_size_sct = 0;
	}

	// Calculate number of clusters, sectors/cluster, sectors/FAT
	// (an initial guess for sect_per_clust should already be set)
	sect_per_fat = calc_fat_sectors_needed(&FEST);
	// ^^^ this also sets cluster_cnt32, can modify sect_per_clust
	if (sect_per_fat == UINT_MAX) {
		// retry as FAT16 or FAT32
		if (fat_entry_nibbles == 3)
			goto make_fat16;
		opts |= OPT_F; // do not try FAT16 anymore, we now know it does not fit
		goto make_fat32;
	}
	if ((uint8_t)sect_per_clust == 0 /*redundant: || sect_per_fat == 0*/ )
		bb_simple_error_msg_and_die("can't make FAT32 with >128 sectors/cluster");

	if (fat_entry_nibbles == 8) { // FAT32?
		if (cluster_cnt32 <= MAX_CLUST_CNT16) { // maybe fits FAT12/16?
			if (!(opts & OPT_F)) // not explicit -F32?
				goto make_fat12; // go try to fit into FAT12
// NB: FATs shrink when you go 32->12/16, increasing new cluster_cnt32 - this could
// make attempt to go to FAT16 invalid (too many clusters). In this case
// FAT size calc loop goes back to FAT32 but sets OPT_F, preventing another
// attempt of trying to fit into FAT16.
		}

		// Ok, we have to be FAT32. A few additional sanity checks...
//		if (fat_ofs_sct < 2)
//			bb_error_msg_and_die("bad -R %u", fat_ofs_sct);
//We do support -b0 -R1 for FAT32: we write 0 as its sector number in the superblock
		if (backup_boot_sct != 0 && backup_boot_sct >= fat_ofs_sct - 1)
			bb_error_msg_and_die("-b %u is too large", backup_boot_sct);
		// We allow -b1 (will write the value to header) but treat it as 0.
		// mkfs.fat 4.2 allows "-b N -R N+1" (meaning: backup of only bootsect,
		// but no backup of fsinfo). We do not allow this (not very useful, adds code).
	}

	//
	// Print info
	//
	if (opts & OPT_v) {
		fprintf(stderr,
			"%s has %u heads and %u sectors/track, bytes/sector:%u\n"
			"media descriptor:%02x\n"
			"total sectors:%u, clusters:%u, sectors/cluster:%u\n"
			"FATs:%u, sectors/FAT:%u\n"
			"volumeID:%08x, label:'%s'\n",
// Example output from mkfs.vfat -v -F32 -S4096 -C IMAGE $((1024*1024*1024*2))
//mkfs.fat 4.2 (2021-01-31)
//IMAGE has 255 heads and 63 sectors per track,
//hidden sectors 0x0000;
//logical sector size is 4096,
//using 0xf8 media descriptor, with 536870880 sectors;
//drive number 0x80;
//filesystem has 2 32-bit FATs and 64 sectors per cluster.
//FAT size is 8192 sectors, and provides 8388350 clusters.
//There are 64 reserved sectors.
//Root directory contains 512 slots and uses 32 sectors. <--FAT12/16 adds this line
//Volume ID is bd24d78e, no volume label.
			argv[0],
			heads_8bit, sect_per_track, bytes_per_sect,
			(unsigned)media_byte,
			(unsigned)volume_size_sect32, (unsigned)cluster_cnt32, sect_per_clust,
			num_fats, sect_per_fat,
			(unsigned)volume_id, volume_label11
		);
		//fprintf(stderr,
		//	"root directory:%u slots\n",
		//	rootdir_ent_cnt
		//);
	}

	//
	// Write filesystem image sequentially (no seeking)
	//
	{
		unsigned bufsize = fat_ofs_sct;
		// (a | b) is poor man's max(a, b)
		bufsize |= sect_per_clust;
		bufsize |= rootdir_size_sct;
		bufsize |= 2; // FAT writing code uses 2 sectors
		buf = xzalloc(bufsize * bytes_per_sect);
	}

	{
		// Common for all FATnn
		struct msdos_boot_sector32 *boot_blk = (void*)buf;

		//strcpy(boot_blk->m_boot_jump_and_sys_id, "\xeb\x58\x90" "mkdosfs");
		strcpy(boot_blk->m_boot_jump_and_sys_id, "\xeb\x76\x90" "mkdosfs");
		STORE_LE(boot_blk->m_sector_size, bytes_per_sect);
		boot_blk->m_cluster_size_sct = sect_per_clust;
		// cast is needed on big endian to suppress a warning
		STORE_LE(boot_blk->m_reserved_sct, (uint16_t)fat_ofs_sct);
		boot_blk->m_fats = num_fats;
		boot_blk->m_media_byte = media_byte;
		STORE_LE(boot_blk->m_sect_per_track, sect_per_track);
		STORE_BYTE_VALUE(boot_blk->m_heads, heads_8bit); // even though field is 16-bit, values are always < 256
		//STORE_LE(boot_blk->m_hidden, 0);
		STORE_LE(boot_blk->m_volume_size_sct32, volume_size_sect32); // field exists in FAT12/16 too
		// we place boot code at the same offset for all types of FATnn
		//memcpy(boot_blk->m_boot_code, boot_code5A, sizeof(boot_code5A));
		memcpy(buf + 0x78, boot_code78, sizeof(boot_code78));
		boot_blk->m_boot_sign = SWAP_LE16(BOOT_SIGN);
	}
	if (fat_entry_nibbles != 8) {
		// FAT12/16
		struct msdos_boot_sector *boot_blk = (void*)buf;

		STORE_LE(boot_blk->m_dir_entries, rootdir_ent_cnt);
		if (volume_size_sect32 <= 0xffff)
			STORE_LE(boot_blk->m_volume_size_sct16, (uint16_t)volume_size_sect32);
		STORE_LE(boot_blk->m_fat_size_sct16, sect_per_fat);
		//STORE_LE(boot_blk->m_drive_number, 0); ???
		//STORE_LE(boot_blk->m_boot_flags, 0);
		boot_blk->m_ext_boot_sign = 0x29;
		boot_blk->m_volume_id32 = volume_id; // STORE_LE not used here since the id is random anyway, swap does not add anything
		memcpy(boot_blk->m_fs_type, "FAT16   ", sizeof(boot_blk->m_fs_type));
		if (fat_entry_nibbles == 3)
			boot_blk->m_fs_type[4] = '2';
		memcpy(boot_blk->m_volume_label, volume_label11, 11);
	} else {
		// FAT32: boot and fsinfo sectors, and their copies
		struct msdos_boot_sector32 *boot_blk = (void*)buf;
		struct fat32_fsinfo *info = (void*)(buf + bytes_per_sect);

		//STORE_LE(boot_blk->m_dir_entries, 0);
		//STORE_LE(boot_blk->m_volume_size_sct16, 0); // for FAT32, stays 0 (Microsoft says must be 0 for FAT32, Linux does not care)
		//STORE_LE(boot_blk->m_fat_size_sct16, 0); // for FAT32, stays 0. Linux treats this as FAT32 indicator
		STORE_LE(boot_blk->m_fat32_fat_size_sct32, sect_per_fat);
		//STORE_LE(boot_blk->m_fat32_flags, 0);
		//STORE_LE(boot_blk->m_fat32_version[2], 0,0);
		STORE_BYTE_VALUE(boot_blk->m_fat32_root_cluster, 2);
		// Normally fsinfo is sector 1, but with -R1 it does not exist ("sector 0")
		// Linux kernel supports this, barely: treats 0 as 1,
		// emits "Invalid FSINFO signature" warning
		// after trying to interpret sector 1 (FAT first sector) as fsinfo.
		STORE_BYTE_VALUE(boot_blk->m_fat32_info_sector, (fat_ofs_sct > 1));
		STORE_LE(boot_blk->m_fat32_backup_boot_sct, backup_boot_sct);
		//boot_blk->m_fat32_boot_file filled with zeros
		//STORE_LE(boot_blk->m_fat32_drive_number, 0); ???
		//STORE_LE(boot_blk->m_fat32_boot_flags, 0);
		boot_blk->m_fat32_ext_boot_sign = 0x29;
		boot_blk->m_fat32_volume_id32 = volume_id; // STORE_LE not used here since the id is random anyway, swap does not add anything
		memcpy(boot_blk->m_fat32_fs_type, "FAT32   ", sizeof(boot_blk->m_fat32_fs_type));
		memcpy(boot_blk->m_fat32_volume_label, volume_label11, 11);

		info->i_signature1 = SWAP_LE32(FAT_FSINFO_SIG1);
		info->i_signature2 = SWAP_LE32(FAT_FSINFO_SIG2);
		// we've allocated cluster 2 for the root dir
		STORE_LE(info->i_free_clusters, (cluster_cnt32 - 1));
		STORE_BYTE_VALUE(info->i_next_cluster, 2);
		info->i_boot_sign = SWAP_LE16(BOOT_SIGN);

		if (backup_boot_sct > 1) // if backup should exist, create it
			memcpy(buf + bytes_per_sect * backup_boot_sct, buf, bytes_per_sect * 2);
	}

	// fill entire area up to start of FATs
	xwrite(dev, buf, bytes_per_sect * fat_ofs_sct);

	{ // file allocation tables
		unsigned i, j;
		unsigned value;

		memset(buf, 0, bytes_per_sect * 2);

		// initial FAT entries
#define MARK_CLUSTER(cluster, value) ((uint32_t *)buf)[cluster] = SWAP_LE32(value)
		value = 0x00ffff00 | media_byte;
		if (fat_entry_nibbles != 3)
			value |= 0xff000000;
		MARK_CLUSTER(0, value);
		if (fat_entry_nibbles == 8) {
			MARK_CLUSTER(1, EOF_FAT32);
			// mark cluster 2 as EOF (used for root dir)
			MARK_CLUSTER(2, EOF_FAT32);
		}
		for (i = 0; i < num_fats; i++) {
			xwrite(dev, buf, bytes_per_sect);
//TODO: this is slow on very large images (FAT tables can be up to 1 GByte).
//Can try fallocate(FALLOC_FL_PUNCH_HOLE), then try fallocate(FALLOC_FL_ZERO_RANGE).
//Can have larger write buffer.
			for (j = 1; j < sect_per_fat; j++) {
				if (opts & OPT_C)
					// If -C, file has been created and extended from zero size,
					// no need to clear FAT tables.
					xlseek(dev, bytes_per_sect, SEEK_CUR);
				else
					xwrite(dev, buf + bytes_per_sect, bytes_per_sect);
			}
		}
	}

	// root directory
	if (fat_entry_nibbles == 8)
		rootdir_size_sct = sect_per_clust; // size of rootdir
	dbg("rootdir_size_sct:%d", rootdir_size_sct);
	// empty directory is just zero bytes
	memset(buf, 0, rootdir_size_sct * bytes_per_sect);
	// mkfs.fat 4.1 won't create dir entry even with explicit -n 'NO NAME',
	// but will create one with e.g. -n '', -n '  zZz'
	// We _will_ create a 'NO NAME' volume label in root directory
	// when explicitly requested using -n option.
	if (arg_volume_label != bb_NO_NAME_11) {
		// create dir entry for volume label
		struct msdos_dir_entry *de;
#if 0
		struct tm tm_time;
		uint16_t t, d;
#endif
		de = (void*)buf;
		memcpy(de->name, volume_label11, 11);
		STORE_LE(de->attr, ATTR_VOLUME);
#if 0
		localtime_r(&create_time, &tm_time);
		t = (tm_time.tm_sec >> 1) + (tm_time.tm_min << 5) + (tm_time.tm_hour << 11);
		d = tm_time.tm_mday + ((tm_time.tm_mon+1) << 5) + ((tm_time.tm_year-80) << 9);
		STORE_LE(de->time, t);
		STORE_LE(de->date, d);
		//STORE_LE(de->ctime_cs, 0);
		de->ctime = de->time;
		de->cdate = de->date;
		de->adate = de->date;
#endif
		goto write_rootdir;
	}
	// If -C, file has been created and extended from zero size,
	// no need to clear rootdir. Else:
	if (!(opts & OPT_C)) {
 write_rootdir:
		xwrite(dev, buf, rootdir_size_sct * bytes_per_sect);
	}

#if 0
	if (opts & OPT_c) {
		uoff_t volume_size_blocks;
		unsigned start_data_sector;
		unsigned start_data_block;
		unsigned badblocks = 0;
		int try, got;
		off_t currently_testing;
		char *blkbuf = xmalloc(BLOCK_SIZE * TEST_BUFFER_BLOCKS);

		volume_size_blocks = (volume_size_bytes >> BLOCK_SIZE_BITS);
		// N.B. the two following vars are in hard sectors, i.e. SECTOR_SIZE byte sectors!
		start_data_sector = (reserved_sct + num_fats * sect_per_fat) * (bytes_per_sect / SECTOR_SIZE);
		start_data_block = (start_data_sector + SECTORS_PER_BLOCK - 1) / SECTORS_PER_BLOCK;

		bb_error_msg("searching for bad blocks");
		currently_testing = 0;
		try = TEST_BUFFER_BLOCKS;
		while (currently_testing < volume_size_blocks) {
			if (currently_testing + try > volume_size_blocks)
				try = volume_size_blocks - currently_testing;
			// perform a test on a block. return the number of blocks
			// that could be read successfully.
			// seek to the correct location
			xlseek(dev, currently_testing * BLOCK_SIZE, SEEK_SET);
			// try reading
			got = read(dev, blkbuf, try * BLOCK_SIZE);
			if (got < 0)
				got = 0;
			if (got & (BLOCK_SIZE - 1))
				bb_error_msg("unexpected values in do_check: probably bugs");
			got /= BLOCK_SIZE;
			currently_testing += got;
			if (got == try) {
				try = TEST_BUFFER_BLOCKS;
				continue;
			}
			try = 1;
			if (currently_testing < start_data_block)
				bb_error_msg_and_die("bad blocks before data-area: cannot make fs");

			// mark all of the sectors in the block as bad
			for (i = 0; i < SECTORS_PER_BLOCK; i++) {
				int cluster = (currently_testing * SECTORS_PER_BLOCK + i - start_data_sector) / (int) (sect_per_clust) / (bytes_per_sect / SECTOR_SIZE);
				if (cluster < 0)
					bb_error_msg_and_die("invalid cluster number in mark_sector: probably bug!");
				MARK_CLUSTER(cluster, BAD_FAT32);
			}
			badblocks++;
			currently_testing++;
		}
		free(blkbuf);
		if (badblocks)
			bb_error_msg("%d bad block(s)", badblocks);
	}
#endif

	// cleanup
	if (ENABLE_FEATURE_CLEAN_UP) {
		free(buf);
		close(dev);
	}

	return 0;
}
#endif // ENABLE_VFAT

#if ENABLE_XFAT
// Written from scratch, guided by the exFAT on-disk format;
// not derived from exfatprogs or any other mkfs.exfat implementation.
// The layout mirrors exfatprogs output for small images:
// main + backup boot region (12 sectors each), FAT at the 1 MiB
// boundary, cluster heap at the next 1 MiB boundary, and in the heap:
// allocation bitmap, upcase table, then the root directory cluster.
// Untouched areas are assumed zeroed (quick format of a fresh image);
// only the sectors we really need are written.
#define XF_BITS_PER_SECT      (8 * SECTOR_SIZE)
#define XF_EOF_MARK           0xffffffff
#define XF_FAT_ENT0           0xfffffff8 // media byte 0xf8 | 0xffffff00
#define XF_ALIGN_SCT          (0x100000 / SECTOR_SIZE) // alignment, sectors

struct xf_boot_sector {
	char     x_boot_jump_and_fsname[3+8]; // short or near jump instruction
	//uint8_t x_fsname[8];            // 003 "EXFAT   "
	uint8_t  x_must_be_zero[0x40-11]; // 00b must be zero
	uint64_t x_partition_ofs_sct;     // 040 What FAT calls "hidden sectors"
	uint64_t x_volume_size_sct;       // 048 In sectors
	uint32_t x_fat_ofs_sct;           // 050 Sector address of 1st FAT (what FAT calls "reserved sector count")
	uint32_t x_fat_size_sct;          // 054 In sectors
	uint32_t x_data_ofs_sct;          // 058 Sector address of data region (IOW: of cluster#2)
	uint32_t x_cluster_count;         // 05c (feels redundant, volume_size_sct allows calculation of it)
	uint32_t x_root_cluster;          // 060 Cluster where root directory starts
	uint32_t x_volume_id32;           // 064 Volume ID
	uint8_t  x_fs_rev_min_maj[2];     // 068 Minor,major version (as of 2026, 1.0 stored as 0x00,0x01). M$ promises future 1.x will not have incompatible changes wrt 1.0
	uint16_t x_volume_flags;          // 06a bits: 0:active fat 1/2, 1:dirty, 2:I/O error (bad sector scan probably required); excluded from checksumming (both bytes)
	uint8_t  x_sect_size_shift;       // 06c Power of 2: 9 => 512, 12 => 4096
	uint8_t  x_cluster_sct_shift;     // 06d Power of 2
	uint8_t  x_fats;                  // 06e must be 2 for TexFAT ("Transaction-safe exFAT")
	uint8_t  x_drive_number;          // 06f 0x80: usual BIOS disk number
	uint8_t  x_percent_used;          // 070 0xff for "unknown percentage". excluded from checksumming.
	uint8_t  x_unused[7];             // 071 must be zero
	uint8_t  x_boot_code[0x1fe - 0x78]; // 078
	uint16_t x_boot_sign;             // 1fe
} PACKED;

// Root directory: volume label first (written even without -L,
// with a zero-length label), then volume GUID (0xa0, or 0x20 "deleted"
// flavor if no -U), then allocation bitmap, then upcase table.
// Rest of the root cluster is zeroed (end-of-directory marker 0).
struct xf_label_entry {
	uint8_t  type;            // 000 0x83
	uint8_t  char_count;      // 001 0..15
	uint16_t label[15];       // 002 UTF-16LE, zero padded
} PACKED;
struct xf_guid_entry {
	uint8_t  type;            // 000 0xa0 (0x20 if unused)
	uint8_t  secondary_cnt;   // 001 0
	uint16_t set_checksum;    // 002 csum of entry, excluding these 2 bytes
	uint16_t flags;           // 004 0
	uint8_t  guid[16];        // 006
	uint8_t  reserved[10];    // 016
} PACKED;
struct xf_bitmap_entry {
	uint8_t  type;            // 000 0x81
	uint8_t  flags;           // 001 0: bitmap covers FAT#1
	uint8_t  reserved[18];    // 002
	uint32_t first_clu;       // 014
	uint64_t data_len;        // 018 bitmap size, bytes
} PACKED;
struct xf_upcase_entry {
	uint8_t  type;            // 000 0x82
	uint8_t  reserved1[3];    // 001
	uint32_t table_checksum;  // 004 checksum of the compressed table
	uint8_t  reserved2[12];   // 008
	uint32_t first_clu;       // 014
	uint64_t data_len;        // 018 5836
} PACKED;

struct xf_bug_check {
	char BUG1[sizeof(struct xf_boot_sector)  == 0x200 ? 1 : -1];
	char BUG2[sizeof(struct xf_label_entry)  == 0x20 ? 1 : -1];
	char BUG3[sizeof(struct xf_guid_entry)   == 0x20 ? 1 : -1];
	char BUG4[sizeof(struct xf_bitmap_entry) == 0x20 ? 1 : -1];
	char BUG5[sizeof(struct xf_upcase_entry) == 0x20 ? 1 : -1];
};

static NOINLINE unsigned parse_power2_km(const char *str, unsigned min, unsigned max, char ch)
{
	unsigned n;
	n = xatoul_range_sfx(str, min, max, km_suffixes);
	n /= min;
	if (n & (n-1)) { // Not power-of-2
		bb_error_msg_and_die("bad -%c '%s'", ch, str);
	}
	return n;
}

// Both exFAT checksums (32-bit) rotate the running sum right one bit,
// then add the byte
static NOINLINE uint32_t exfat_csum32_add(uint32_t csum, const uint8_t *p, unsigned len)
{
	while (len--) {
		csum = ((csum & 1) << 31) + (csum >> 1);
		csum += *p++;
	}
	return csum;
}

// 16-bit and over all 32 bytes of a directory entry, excluding
// the checksum bytes themselves (exfatprogs calls this "set checksum")
static unsigned exfat_csum16_entry(const uint8_t *entry)
{
	uint16_t csum;
	unsigned i;

	csum = entry[0];
	csum = ((csum & 1) << 15) + (csum >> 1); // hopefully compiler realizes it's rotr16()
	csum += entry[1];
	for (i = 4; i < 32; i++) {
		/*if (i != 2 && i != 3)*/ {
			csum = ((csum & 1) << 15) + (csum >> 1);
			csum += entry[i];
		}
	}
	return csum;
}

// The standard 5836-byte compressed upcase table
// maps Unicode char -> its uppercase char. Decoding (see the exFAT spec
// and fs/exfat in the Linux kernel): each 16-bit word is either
// an explicit mapping of the next char, or 0xffff,
// followed by a word with the count of identity-mapped chars.
// Last entry must be a single 0xffff word.
// Instead of a magic 5836-byte blob, the table below stores, in 218
// steps covering all 2^16 chars, what every char maps to,
// and the generator reconstructs the byte-exact standard table.
struct xf_upcase_step {
	uint16_t count;
	int16_t  d0;
} PACKED;
#define XU_RANGE 2 // run with no mapping: 2 words: 0xffff + count
#define XU_ALTER 1 // alternating: char + d0, then identity, ...
#define XU_DELTA 0 // char + d0 (if d0 = 0: identity entries)

#define UT_PACK(v,ofs,t)  { (v) | ((t)<<14), (ofs) },
// XU_* in the 2 upper bits of start works only for count <= 0x3fff.
// There is only one element with count > 0x3fff.
// The generator special-cases it as UT_RANGE.
#define UT_RANGE(v)     UT_PACK(v,0,XU_RANGE)
#define UT_DELTA(v,ofs) UT_PACK(v,ofs,XU_DELTA)
#define UT_ALTER(v,ofs) UT_PACK(v,ofs,XU_ALTER)
// For some reason, the "canonical" upcase table stored on disk by Microsoft
// has numerous runs of identity mapped UTF16 chars which are NOT encoded
// as 0xffff,COUNT pairs. We generate exactly this table by generating
// DELTA runs with offset 0 for them:
#define UT_IDENT(v)     UT_DELTA(v,0)
// If you want to instead write them out as 0xffff,COUNT pairs, use this:
//#define UT_IDENT(v)     UT_RANGE(v)

static const struct xf_upcase_step exfat_upcase_steps[] ALIGN4 = {
	UT_IDENT(0x0061 - 0x0000)
	UT_DELTA(0x007b - 0x0061, -32)
	UT_IDENT(0x00e0 - 0x007b)
	UT_DELTA(0x00f7 - 0x00e0, -32)
	UT_IDENT(0x00f8 - 0x00f7)
	UT_DELTA(0x00ff - 0x00f8, -32)
	UT_DELTA(0x0100 - 0x00ff, 121)
	UT_IDENT(0x0101 - 0x0100)
	UT_ALTER(0x0131 - 0x0101, -1)
	UT_IDENT(0x0133 - 0x0131)
	UT_ALTER(0x0139 - 0x0133, -1)
	UT_IDENT(0x013a - 0x0139)
	UT_ALTER(0x014a - 0x013a, -1)
	UT_IDENT(0x014b - 0x014a)
	UT_ALTER(0x0179 - 0x014b, -1)
	UT_IDENT(0x017a - 0x0179)
	UT_ALTER(0x0180 - 0x017a, -1)
	UT_DELTA(0x0181 - 0x0180, 195)
	UT_IDENT(0x0183 - 0x0181)
	UT_ALTER(0x0187 - 0x0183, -1)
	UT_IDENT(0x0188 - 0x0187)
	UT_DELTA(0x0189 - 0x0188, -1)
	UT_IDENT(0x018c - 0x0189)
	UT_DELTA(0x018d - 0x018c, -1)
	UT_IDENT(0x0192 - 0x018d)
	UT_DELTA(0x0193 - 0x0192, -1)
	UT_IDENT(0x0195 - 0x0193)
	UT_DELTA(0x0196 - 0x0195, 97)
	UT_IDENT(0x0199 - 0x0196)
	UT_DELTA(0x019a - 0x0199, -1)
	UT_DELTA(0x019b - 0x019a, 163)
	UT_IDENT(0x019e - 0x019b)
	UT_DELTA(0x019f - 0x019e, 130)
	UT_IDENT(0x01a1 - 0x019f)
	UT_ALTER(0x01a7 - 0x01a1, -1)
	UT_IDENT(0x01a8 - 0x01a7)
	UT_DELTA(0x01a9 - 0x01a8, -1)
	UT_IDENT(0x01ad - 0x01a9)
	UT_DELTA(0x01ae - 0x01ad, -1)
	UT_IDENT(0x01b0 - 0x01ae)
	UT_DELTA(0x01b1 - 0x01b0, -1)
	UT_IDENT(0x01b4 - 0x01b1)
	UT_ALTER(0x01b8 - 0x01b4, -1)
	UT_IDENT(0x01b9 - 0x01b8)
	UT_DELTA(0x01ba - 0x01b9, -1)
	UT_IDENT(0x01bd - 0x01ba)
	UT_DELTA(0x01be - 0x01bd, -1)
	UT_IDENT(0x01bf - 0x01be)
	UT_DELTA(0x01c0 - 0x01bf, 56)
	UT_IDENT(0x01c6 - 0x01c0)
	UT_DELTA(0x01c7 - 0x01c6, -2)
	UT_IDENT(0x01c9 - 0x01c7)
	UT_DELTA(0x01ca - 0x01c9, -2)
	UT_IDENT(0x01cc - 0x01ca)
	UT_DELTA(0x01cd - 0x01cc, -2)
	UT_IDENT(0x01ce - 0x01cd)
	UT_ALTER(0x01dd - 0x01ce, -1)
	UT_DELTA(0x01de - 0x01dd, -79)
	UT_IDENT(0x01df - 0x01de)
	UT_ALTER(0x01f1 - 0x01df, -1)
	UT_IDENT(0x01f3 - 0x01f1)
	UT_DELTA(0x01f4 - 0x01f3, -2)
	UT_IDENT(0x01f5 - 0x01f4)
	UT_DELTA(0x01f6 - 0x01f5, -1)
	UT_IDENT(0x01f9 - 0x01f6)
	UT_ALTER(0x0221 - 0x01f9, -1)
	UT_IDENT(0x0223 - 0x0221)
	UT_ALTER(0x0235 - 0x0223, -1)
	UT_IDENT(0x023a - 0x0235)
	UT_DELTA(0x023b - 0x023a, 10795)
	UT_IDENT(0x023c - 0x023b)
	UT_DELTA(0x023d - 0x023c, -1)
	UT_IDENT(0x023e - 0x023d)
	UT_DELTA(0x023f - 0x023e, 10792)
	UT_IDENT(0x0242 - 0x023f)
	UT_DELTA(0x0243 - 0x0242, -1)
	UT_IDENT(0x0247 - 0x0243)
	UT_ALTER(0x0251 - 0x0247, -1)
	UT_IDENT(0x0253 - 0x0251)
	UT_DELTA(0x0254 - 0x0253, -210)
	UT_DELTA(0x0255 - 0x0254, -206)
	UT_IDENT(0x0256 - 0x0255)
	UT_DELTA(0x0258 - 0x0256, -205)
	UT_IDENT(0x0259 - 0x0258)
	UT_DELTA(0x025a - 0x0259, -202)
	UT_IDENT(0x025b - 0x025a)
	UT_DELTA(0x025c - 0x025b, -203)
	UT_IDENT(0x0260 - 0x025c)
	UT_DELTA(0x0261 - 0x0260, -205)
	UT_IDENT(0x0263 - 0x0261)
	UT_DELTA(0x0264 - 0x0263, -207)
	UT_IDENT(0x0268 - 0x0264)
	UT_DELTA(0x0269 - 0x0268, -209)
	UT_DELTA(0x026a - 0x0269, -211)
	UT_IDENT(0x026b - 0x026a)
	UT_DELTA(0x026c - 0x026b, 10743)
	UT_IDENT(0x026f - 0x026c)
	UT_DELTA(0x0270 - 0x026f, -211)
	UT_IDENT(0x0272 - 0x0270)
	UT_DELTA(0x0273 - 0x0272, -213)
	UT_IDENT(0x0275 - 0x0273)
	UT_DELTA(0x0276 - 0x0275, -214)
	UT_IDENT(0x027d - 0x0276)
	UT_DELTA(0x027e - 0x027d, 10727)
	UT_IDENT(0x0280 - 0x027e)
	UT_DELTA(0x0281 - 0x0280, -218)
	UT_IDENT(0x0283 - 0x0281)
	UT_DELTA(0x0284 - 0x0283, -218)
	UT_IDENT(0x0288 - 0x0284)
	UT_DELTA(0x0289 - 0x0288, -218)
	UT_DELTA(0x028a - 0x0289, -69)
	UT_DELTA(0x028c - 0x028a, -217)
	UT_DELTA(0x028d - 0x028c, -71)
	UT_IDENT(0x0292 - 0x028d)
	UT_DELTA(0x0293 - 0x0292, -219)
	UT_IDENT(0x037b - 0x0293)
	UT_DELTA(0x037e - 0x037b, 130)
	UT_IDENT(0x03ac - 0x037e)
	UT_DELTA(0x03ad - 0x03ac, -38)
	UT_DELTA(0x03b0 - 0x03ad, -37)
	UT_IDENT(0x03b1 - 0x03b0)
	UT_DELTA(0x03c2 - 0x03b1, -32)
	UT_DELTA(0x03c3 - 0x03c2, -31)
	UT_DELTA(0x03cc - 0x03c3, -32)
	UT_DELTA(0x03cd - 0x03cc, -64)
	UT_DELTA(0x03cf - 0x03cd, -63)
	UT_IDENT(0x03d9 - 0x03cf)
	UT_ALTER(0x03f1 - 0x03d9, -1)
	UT_IDENT(0x03f2 - 0x03f1)
	UT_DELTA(0x03f3 - 0x03f2, 7)
	UT_IDENT(0x03f8 - 0x03f3)
	UT_DELTA(0x03f9 - 0x03f8, -1)
	UT_IDENT(0x03fb - 0x03f9)
	UT_DELTA(0x03fc - 0x03fb, -1)
	UT_IDENT(0x0430 - 0x03fc)
	UT_DELTA(0x0450 - 0x0430, -32)
	UT_DELTA(0x0460 - 0x0450, -80)
	UT_IDENT(0x0461 - 0x0460)
	UT_ALTER(0x0483 - 0x0461, -1)
	UT_IDENT(0x048b - 0x0483)
	UT_ALTER(0x04c1 - 0x048b, -1)
	UT_IDENT(0x04c2 - 0x04c1)
	UT_ALTER(0x04cf - 0x04c2, -1)
	UT_DELTA(0x04d0 - 0x04cf, -15)
	UT_IDENT(0x04d1 - 0x04d0)
	UT_ALTER(0x0515 - 0x04d1, -1)
	UT_IDENT(0x0561 - 0x0515)
	UT_DELTA(0x0587 - 0x0561, -48)
	UT_RANGE(0x1d7d - 0x0587)
	UT_DELTA(0x1d7e - 0x1d7d, 3814)
	UT_IDENT(0x1e01 - 0x1d7e)
	UT_ALTER(0x1e97 - 0x1e01, -1)
	UT_IDENT(0x1ea1 - 0x1e97)
	UT_ALTER(0x1efb - 0x1ea1, -1)
	UT_IDENT(0x1f00 - 0x1efb)
	UT_DELTA(0x1f08 - 0x1f00, 8)
	UT_IDENT(0x1f10 - 0x1f08)
	UT_DELTA(0x1f16 - 0x1f10, 8)
	UT_IDENT(0x1f20 - 0x1f16)
	UT_DELTA(0x1f28 - 0x1f20, 8)
	UT_IDENT(0x1f30 - 0x1f28)
	UT_DELTA(0x1f38 - 0x1f30, 8)
	UT_IDENT(0x1f40 - 0x1f38)
	UT_DELTA(0x1f46 - 0x1f40, 8)
	UT_IDENT(0x1f51 - 0x1f46)
	UT_ALTER(0x1f59 - 0x1f51, 8)
	UT_IDENT(0x1f60 - 0x1f59)
	UT_DELTA(0x1f68 - 0x1f60, 8)
	UT_IDENT(0x1f70 - 0x1f68)
	UT_DELTA(0x1f72 - 0x1f70, 74)
	UT_DELTA(0x1f76 - 0x1f72, 86)
	UT_DELTA(0x1f78 - 0x1f76, 100)
	UT_DELTA(0x1f7a - 0x1f78, 128)
	UT_DELTA(0x1f7c - 0x1f7a, 112)
	UT_DELTA(0x1f7e - 0x1f7c, 126)
	UT_IDENT(0x1f80 - 0x1f7e)
	UT_DELTA(0x1f88 - 0x1f80, 8)
	UT_IDENT(0x1f90 - 0x1f88)
	UT_DELTA(0x1f98 - 0x1f90, 8)
	UT_IDENT(0x1fa0 - 0x1f98)
	UT_DELTA(0x1fa8 - 0x1fa0, 8)
	UT_IDENT(0x1fb0 - 0x1fa8)
	UT_DELTA(0x1fb2 - 0x1fb0, 8)
	UT_IDENT(0x1fb3 - 0x1fb2)
	UT_DELTA(0x1fb4 - 0x1fb3, 9)
	UT_IDENT(0x1fcc - 0x1fb4)
	UT_DELTA(0x1fcd - 0x1fcc, -9)
	UT_IDENT(0x1fd0 - 0x1fcd)
	UT_DELTA(0x1fd2 - 0x1fd0, 8)
	UT_IDENT(0x1fe0 - 0x1fd2)
	UT_DELTA(0x1fe2 - 0x1fe0, 8)
	UT_IDENT(0x1fe5 - 0x1fe2)
	UT_DELTA(0x1fe6 - 0x1fe5, 7)
	UT_IDENT(0x1ffc - 0x1fe6)
	UT_DELTA(0x1ffd - 0x1ffc, -9)
	UT_IDENT(0x214e - 0x1ffd)
	UT_DELTA(0x214f - 0x214e, -28)
	UT_IDENT(0x2170 - 0x214f)
	UT_DELTA(0x2180 - 0x2170, -16)
	UT_IDENT(0x2184 - 0x2180)
	UT_DELTA(0x2185 - 0x2184, -1)
	UT_RANGE(0x24d0 - 0x2185)
	UT_DELTA(0x24ea - 0x24d0, -26)
	UT_RANGE(0x2c30 - 0x24ea)
	UT_DELTA(0x2c5f - 0x2c30, -48)
	UT_IDENT(0x2c61 - 0x2c5f)
	UT_DELTA(0x2c62 - 0x2c61, -1)
	UT_IDENT(0x2c68 - 0x2c62)
	UT_ALTER(0x2c6e - 0x2c68, -1)
	UT_IDENT(0x2c76 - 0x2c6e)
	UT_DELTA(0x2c77 - 0x2c76, -1)
	UT_IDENT(0x2c81 - 0x2c77)
	UT_ALTER(0x2ce5 - 0x2c81, -1)
	UT_IDENT(0x2d00 - 0x2ce5)
	UT_DELTA(0x2d26 - 0x2d00, -7264)
	UT_RANGE(0xff41 - 0x2d26)	// count = 0xd21b
	UT_DELTA(0xff5b - 0xff41, -32)
	UT_IDENT(0x10000- 0xff5b)
};
#define XF_UPCASE_SIZE 0x16cc // 5836: compressed upcase table size
#define XF_UPCASE_CSUM 0xe619d30d
// Regenerate the standard compressed upcase table into buf
// (must have room for XF_UPCASE_SIZE bytes). Sanity-checks itself:
// exFAT only documents the exact 5836-byte layout, so anything else
// is a source data bug and must abort, not corrupt an image.
//
// I thought about bzip2-compressing the table instead, but it generates
// 3769-byte bz2 stream, whereas our custom-designed table is 872 bytes.
static void exfat_gen_upcase(void *buf)
{
	const struct xf_upcase_step *u = exfat_upcase_steps;
	uint16_t *p = buf;
	uint32_t csum;
	unsigned start;

	start = 0;
	while (1) {
		unsigned count;
		unsigned how;
		unsigned k;

		// XU_* lives in the 2 upper bits of count.
		// There is one exceptional element.
		count = u->count;
		how = count >> 14;
		if (how == 3) {
			how = XU_RANGE; // exception
		} else {
			count &= 0x3fff;
		}

#define XF_PUT_WORD(word) (*p++ = SWAP_LE16(word))
		switch (how) {
		case XU_RANGE:
			XF_PUT_WORD(0xffff);
			XF_PUT_WORD(count);
			start += count;
			break;
		default: // XU_ALTER=1: alternating d0/0; XU_DELTA=0: always d0
			k = 0;
			while (1) {
				unsigned val = start + (k ? 0 : u->d0);
				XF_PUT_WORD(val);
				k ^= how;
				start++;
				if (--count == 0)
					break;
			}
			break;
		}
#undef XF_PUT_WORD
		u++;
		if (start >= 0x10000)
			break;
	}

#if EXFAT_SANITY_CHECK
	csum = exfat_csum32_add(0, buf, XF_UPCASE_SIZE);
	if ((char*)p != (char*)buf + XF_UPCASE_SIZE || csum != XF_UPCASE_CSUM)
		bb_error_msg_and_die("BUG bad upcase table");
#endif
}

// Parse n hex digits, die if anything is wrong. str is kept for messages
static unsigned exfat_hex_n(const char *str, const char *p, unsigned n)
{
	unsigned v = 0;
	unsigned i;

	for (i = 0; i < n; i++) {
		char c = *p++;
		unsigned d;

		if (c >= '0' && c <= '9')
			d = c - '0';
		else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f')
			d = (c | 0x20) - 'a' + 10;
		else
			bb_error_msg_and_die("bad volume GUID '%s'", str);
		v = (v << 4) | d;
	}
	return v;
}

// Parse GUID in canonical form, e.g.
// 11112222-3333-4444-5555-666677778888 (as mkfs.exfat prints it)
static void exfat_parse_guid(const char *str, uint32_t guid32[16/4])
{
	uint8_t *guid = (void*)guid32;
	const char *p = str;
	uint32_t v32;
	uint16_t v16;
	unsigned i;

	if (strlen(str) != 36
	 || str[8] != '-' || str[13] != '-' || str[18] != '-' || str[23] != '-'
	) {
		bb_error_msg_and_die("bad volume GUID '%s'", str);
	}

	// the first 3 groups are stored little-endian, the last 2 as written
	v32 = exfat_hex_n(str, p, 8);
	*((uint32_t*)&guid[0]) = SWAP_LE32(v32);
	p += 9; // '-'
	v16 = exfat_hex_n(str, p, 4);
	*((uint16_t*)&guid[4]) = SWAP_LE16(v16);
	p += 5;
	v16 = exfat_hex_n(str, p, 4);
	*((uint16_t*)&guid[6]) = SWAP_LE16(v16);
	p += 5;
	for (i = 8; i < 16; i++) {
		guid[i] = exfat_hex_n(str, p, 2);
		p += 2;
		if (i == 9)
			p++; // '-' between the last two groups
	}
}

int mkfs_exfat_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int mkfs_exfat_main(int argc UNUSED_PARAM, char **argv)
{
	enum {
		EXOPT_c = 1 << 0, // [works]   -c --cluster-size=size[K|M]             Specify cluster size
//NB: -c (option which fixes cluster size) _must have_ value 1, to match VFAT!
		EXOPT_b = 1 << 1, // [works]   -b --boundary-align=size[K|M]           Specify boundary alignment
		EXOPT_L = 1 << 2, // [works]   -L --volume-label=label                 Set volume label
		EXOPT_U = 1 << 3, // [works]   -U --volume-guid=guid                   Set volume GUID
		//EXOPT_i = 1 <<, //           -i --volume-serial=serial               Set volume serial
		//EXOPT_  = 1 <<, //              --disk-guid=guid                     Set disk GUID (if GPT)
		//EXOPT_  = 1 <<, //              --part-guid=guid                     Set partition GUID (if GPT)
		//EXOPT_s = 1 <<, //           -s --sector-size=size[K]                Specify sector size
		//EXOPT_  = 1 <<, //              --pack-bitmap                        Move bitmap into FAT segment
		//EXOPT_  = 1 <<, //              --upcase=file                        Specify up-case table binary file
		//EXOPT_  = 1 <<, //              --bootcode-msg=message               Specify custom message in MBR bootstrap code
		//EXOPT_P = 1 <<, //           -P --partition-table=auto|none|mbr|gpt  Specify partition table
		//EXOPT_f = 1 <<, //           -f --full-format                        Full format
		//EXOPT_C = 1 <<, //           -C --check-written                      Verify written data by read-back
		//EXOPT_K = 1 <<, //           -K --no-discard                         Do not discard blocks
		//EXOPT_V = 1 <<, //           -V --version                            Show version
		//EXOPT_F = 1 <<, // [IGNORED] -F --force                              Overwrite existing filesystem
		//EXOPT_q = 1 <<, // [IGNORED] -q --quiet                              Print only errors
		//EXOPT_v = 1 <<, // [IGNORED] -v --verbose                            Print debug
	};
	enum { fd = 0 };
	const char *arg_label;
	const char *arg_guid;
	const char *arg_cluster_size;
	const char *arg_alignment;
	unsigned label_len;
	uint32_t guid[16/4];
	mode_t st_mode;
	unsigned opts;
//NB: calc_fat_sectors_needed() detects when cluster size is fixed by user
//and should not be modified, by testing for mkfs.vfat's OPT_s bit.
//mkfs.exfat's bit will correspond to option -c: "-c | --cluster-size=size[K|M] Specify cluster size"
//		EXOPT_c = ...
//but it's value must be kept in sync:
//	BUILD_BUG_ON(EXOPT_c != OPT_s);
//for calc_fat_sectors_needed() to work as intended.
	uoff_t volume_size_bytes;
	uint32_t heap_start_sct32;   // only 32-bit wide: stored in 32-bit boot sector field
	uint32_t volume_id32;
	unsigned sect_per_fat;       // FAT size, sectors
	unsigned alignment;
	unsigned cluster_byte_size;
	unsigned bitmap_byte_size;   // allocation bitmap size
	unsigned bitmap_clu_cnt, upcase_clu_cnt;
	unsigned upcase_clu, root_clu;
	unsigned used_bits;
	uint32_t csum;
	uint8_t *buf;
	unsigned bufsize;
	unsigned i;
	fat_estimator_t FEST;
	// contains:
	//uoff_t   volume_size_sect
	//uint32_t cluster_cnt32
	//uint32_t max_clust_cnt
	//unsigned bytes_per_sect
	//unsigned sect_per_clust
	//unsigned fat_ofs_sct
	//unsigned rootdir_size_sct
	//unsigned num_fats
	//unsigned fat_entry_nibbles

	bytes_per_sect = SECTOR_SIZE; //TODO: support variable size
#if ENABLE_VFAT
	num_fats = 1;
	rootdir_size_sct = 0; // what are we, FAT12? NOPE!
	fat_entry_nibbles = 8;
	max_clust_cnt = MAX_CLUST_EXFAT;
#endif

	opts = getopt32(argv, "^" "c:b:L:U:Fqv" "\0" "=1",
			&arg_cluster_size,
			&arg_alignment,
			&arg_label,
			&arg_guid
	);
	argv += optind;
	alignment = XF_ALIGN_SCT;
	if (opts & EXOPT_b) {
		alignment = parse_power2_km(arg_alignment, SECTOR_SIZE, INT_MAX, 'b');
	}
	fat_ofs_sct = (((24 - 1) / alignment) + 1) * alignment;

	label_len = 0;
	if (opts & EXOPT_L) {
		label_len = strlen(arg_label);
		if (label_len > 15)
			bb_error_msg_and_die("volume label '%s' is too long (max 15 chars)", arg_label);
		for (i = 0; i < label_len; i++) {
			if (arg_label[i] & 0x80)
				bb_error_msg_and_die("volume label '%s' is not ASCII (not supported)", arg_label);
		}
	}
	if (opts & EXOPT_U)
		exfat_parse_guid(arg_guid, guid);

	xmove_fd(xopen(argv[0], O_RDWR), fd);
	st_mode = xfstat_mode(fd, argv[0]);
	if (!S_ISREG(st_mode) && !S_ISBLK(st_mode))
		bb_error_msg_and_die("'%s' is not a regular file or block device", argv[0]);

	volume_size_bytes = get_volume_size_in_bytes(fd, /*override string:*/ NULL,
			(24 + 1 + 1 + 1 + 1) // minimum sectors for: header + FAT + bitmap + uptable + rootdir
			* SECTOR_SIZE,
			/*extend:*/0
	);
	volume_size_sect = volume_size_bytes / SECTOR_SIZE;
	dbg("volume: %llu sectors", ULL(volume_size_sect));

	// Choose cluster size, mimicking upstream
	sect_per_clust = 1;
	if (opts & EXOPT_c) {
		sect_per_clust = parse_power2_km(arg_cluster_size, SECTOR_SIZE, 32*1024*1024, 'c');
	} else {
		if (volume_size_sect > 32*1024 * 1024*2) {
			sect_per_clust = 128 * 2; // >32G: 128k clusters
		} else {
			// (it fits in 32 bits here, narrower type can be used)
			uint32_t volsz32 = volume_size_sect;
			if (volsz32 > 256 * 1024*2) {
				sect_per_clust = 32 * 2; // >256M: 32k clusters
			} else
			if (volsz32 >= 7 * 1024*2) {
				sect_per_clust = 4 * 2; // >= 7M: 4k clusters
			}
		}
	}

	// Calculate number of clusters, sectors/cluster, sectors/FAT
	// (an initial guess for sect_per_clust should already be set)
	sect_per_fat = calc_fat_sectors_needed(&FEST);
	// ^^^ this also sets cluster_cnt32 [which we don't use], can modify sect_per_clust.
	// It _guarantees_ cluster_cnt32 is valid.
	// IOW: cluster count is not zero and fits into 32 bits, it's <= MAX_CLUST_EXFAT
	if (sect_per_fat == 0) // "cluster too big"?
		bb_simple_error_msg_and_die("can't make exFAT with >32M clusters");

	// Cluster heap starts at the next alignment boundary after FAT,
	// so heap position (and with it cluster count) depends on FAT size
	heap_start_sct32 = (((fat_ofs_sct + sect_per_fat - 1) / alignment) + 1) * alignment;

	// Division cannot overflow (calc_fat_sectors_needed() checked for this)
	// but subtraction _can_ underflow? Example?
	if (heap_start_sct32 >= volume_size_sect) {
 too_small:
		bb_error_msg_and_die("image is too small: %d bytes", (int)volume_size_bytes); // common message
	}
	cluster_cnt32 = (volume_size_sect - heap_start_sct32) / sect_per_clust;
	if (cluster_cnt32 == 0) // can happen if sect_per_clust > 1
		goto too_small;
	cluster_byte_size = sect_per_clust * SECTOR_SIZE;

	// clusters 2..root_clu hold the metadata; they all have to fit
	bitmap_byte_size = (cluster_cnt32 + 7) / 8; //can't be zero or overflow in +7
	bitmap_clu_cnt   = ((bitmap_byte_size - 1) / cluster_byte_size) + 1;
	upcase_clu_cnt   = ((XF_UPCASE_SIZE - 1) / cluster_byte_size) + 1;
	upcase_clu       = 2 + bitmap_clu_cnt;
	root_clu         = upcase_clu + upcase_clu_cnt;
	used_bits        = root_clu - 1; // bitmap bits: 0..root_clu-2
	if (cluster_cnt32 <= used_bits) // example?
		goto too_small;

	volume_id32 = (uint32_t)(time(NULL) ^ getpid());

	// boot region: sectors 0..11, then a byte-identical copy at 12..23.
	// buf is reused for everything below.
	//bufsize = (2 * 12 * SECTOR_SIZE); // 12K
	bufsize = (2 * 32 * SECTOR_SIZE); // 32K: reduce number of write() calls during FAT/bitmap fills
	buf = xzalloc(bufsize);
	{
		struct xf_boot_sector *bs = (void *)buf;

		memcpy(bs->x_boot_jump_and_fsname, "\xeb\x76\x90""EXFAT   ", 3 + 8);
		//bs->x_partition_ofs_sct = SWAP_LE64(0);
		bs->x_volume_size_sct         = SWAP_LE64(volume_size_sect);
		STORE_LE(bs->x_fat_ofs_sct,   fat_ofs_sct);
		STORE_LE(bs->x_fat_size_sct,  sect_per_fat);
		STORE_LE(bs->x_data_ofs_sct,  heap_start_sct32);
		STORE_LE(bs->x_cluster_count, cluster_cnt32);
		STORE_LE(bs->x_root_cluster,  root_clu);
		bs->x_volume_id32 = volume_id32; // no need for LE conversion, it's random anyway
		//STORE_LE(bs->x_fs_rev_min_maj[0], 0); // filesystem revision 1.00
		STORE_LE(bs->x_fs_rev_min_maj[1], 1);
		//STORE_LE(bs->x_volume_flags, 0);
		bs->x_sect_size_shift   = 9;  // 512
		bs->x_cluster_sct_shift = bb_popcnt_32(sect_per_clust - 1);
		bs->x_fats              = 1;
		bs->x_drive_number      = 0x80;
//write 0 instead?
		bs->x_percent_used = 0xff; // "percentage not specified"
		memcpy(bs->x_boot_code, boot_code78, sizeof(boot_code78));
		STORE_LE(bs->x_boot_sign, BOOT_SIGN);

		// sectors 1..8 (extended boot) carry the 55 AA signature;
		// OEM parameters (sector 9), reserved (10) and checksum (11)
		// sectors do not
		for (i = 1; i <= 8; i++)
			STORE_LE(*(uint16_t *)(buf + i * SECTOR_SIZE + 510), BOOT_SIGN);

		// checksum covers sectors 0..10, except volume flags
		// (0x6a..0x6b) and percent used (0x70)
		csum = exfat_csum32_add(0, buf, 0x6a);
		csum = exfat_csum32_add(csum, buf + 0x6c, 0x70 - 0x6c);
		csum = exfat_csum32_add(csum, buf + 0x71, 11 * SECTOR_SIZE - 0x71);
		csum = SWAP_LE32(csum);
		for (i = 0; i < 128; i++)
			*(uint32_t *)(buf + 11 * SECTOR_SIZE + 4*i) = csum;
	}
	memcpy(buf + 12 * SECTOR_SIZE, buf, 12 * SECTOR_SIZE); // backup boot region
	xwrite(fd, buf, 24 * SECTOR_SIZE); // write both

	// FAT. Only the leading entries are nonzero:
	// FAT[0]: 0xffffff<media byte>, FAT[1]: 0xffffffff,
	// a chain of bitmap clusters (can be big, >4MB in extreme cases),
	// a chain of upcase clusters,
	// and the single root directory cluster.
	//(exfatprogs 1.4.5 does this with _individual_ pwrite(len=4) calls per FAT element...)
	xlseek(fd, fat_ofs_sct * SECTOR_SIZE, SEEK_SET);
	{
		unsigned last_idx = root_clu;
		unsigned idx, idx0;
		uint32_t *fw = (void *)buf;

		fw[0] = SWAP_LE32(XF_FAT_ENT0);
		fw[1] = SWAP_LE32(XF_EOF_MARK);
		idx = 2;
		idx0 = idx * 4;
		do {
			do {
				uint32_t v = ++idx;
				if (v == upcase_clu
				 || v >= root_clu // = root_clu or root_clu + 1
				) {
					v = XF_EOF_MARK;
				}
				// fw[idx0 / 4]:
				*(uint32_t*)(buf + idx0) = SWAP_LE32(v);
				idx0 += 4;
			} while (idx0 < bufsize && idx <= last_idx);
			// exact write size makes memset(0) unnecessary:
			xwrite(fd, buf, idx0);
			idx0 = 0;
		} while (idx <= last_idx);
		// rest of the FAT stays uninitialized (quick format)
//is this correct? We do not need to zero out entire FAT?
	}

	// Allocation bitmap (full, not only used clusters' bits).
	// Can write in smaller chunks, but for very large fs
	// bitmap can be up to 512mbytes (0xfffffff5 / 8 bytes):
	//k=$(( 2*1024*1024*1024 + 16*1024*1024 + 1018 ))
	//dd bs=512 count=1 seek=$((k*2)) </dev/zero >eximage
	//mkfs.exfat -c512 eximage
	// Ensure the entire slack (unused part of last cluster) is zeroed.
	//(exfatprogs 1.4.5 does this with _one_ allocation (potentially 512M big) + write)
	xlseek(fd, heap_start_sct32 * (uoff_t)SECTOR_SIZE, SEEK_SET);
	{
		unsigned bm_bytes = bitmap_clu_cnt * cluster_byte_size;
		uint8_t *b;
		memset(buf, 0xff, bufsize);
		while (used_bits >= bufsize * 8) {
			xwrite(fd, buf, bufsize);
			bm_bytes -= bufsize;
			used_bits -= bufsize * 8;
		}
		b = buf + (used_bits / 8); // can't be at end of buf
		used_bits %= 8;
		*b++ = (1 << used_bits) - 1; // 01111111 if used_bits=7...00000000 if used_bits=0
		// Write one partially-111111 buffer, then zeroed buffers
		memset(b, 0, buf + bufsize - b);
		do {
			unsigned sz;
			sz = bm_bytes > bufsize ? bufsize : bm_bytes;
			xwrite(fd, buf, sz); // ~16K write() calls in worst case
			if (b) {
				memset(buf, 0, bufsize);
				b = NULL;
			}
			bm_bytes -= sz;
		} while (bm_bytes != 0);
	}

	// upcase table
	//memset(buf, 0, XF_UPCASE_SIZE); // unnecessary, fully overwritten by upcase table
	exfat_gen_upcase(buf);
//TODO: check that sector# fits 32 bits
	xlseek(fd, (heap_start_sct32 + (upcase_clu - 2) * sect_per_clust) * (uoff_t)SECTOR_SIZE, SEEK_SET);
	xwrite(fd, buf, XF_UPCASE_SIZE);

	// root directory
	memset(buf, 0, SECTOR_SIZE);
	{
		struct xf_label_entry  *le = (void *)(buf + 0x00);
		struct xf_guid_entry   *ge = (void *)(buf + 0x20);
		struct xf_bitmap_entry *be = (void *)(buf + 0x40);
		struct xf_upcase_entry *ue = (void *)(buf + 0x60);

		le->type = 0x83;
		le->char_count = label_len;
		for (i = 0; i < label_len; i++)
			STORE_BYTE_VALUE(le->label[i], (uint8_t)arg_label[i]);

		ge->type = 0x20; // unused GUID entry
		if (opts & EXOPT_U) {
			ge->type = 0xa0;
			memcpy(ge->guid, guid, 16);
			STORE_LE(ge->set_checksum, exfat_csum16_entry((void*)ge));
		}

		be->type = 0x81;
		STORE_BYTE_VALUE(be->first_clu, 2);
		be->data_len = SWAP_LE64(bitmap_byte_size);

		ue->type = 0x82;
		STORE_LE(ue->table_checksum, XF_UPCASE_CSUM);
		STORE_LE(ue->first_clu, upcase_clu);
		ue->data_len = SWAP_LE64(XF_UPCASE_SIZE);
	}
//TODO: check that sector# fits 32 bits
	xlseek(fd, (heap_start_sct32 + (root_clu - 2) * sect_per_clust) * (uoff_t)SECTOR_SIZE, SEEK_SET);
	xwrite(fd, buf, SECTOR_SIZE);

	// cleanup
	if (ENABLE_FEATURE_CLEAN_UP) {
		free(buf);
		close(fd);
	}

	return 0;
}
#endif // ENABLE_XFAT
#if 0

// Investigative script: what cluster sizes are chosen by mkfs.exfat?
// I recommend running it on tmpfs: it supports large sparse files, and do not wear
// from repeated 1G+ fills.
w() {
	local k=$1
	dd bs=1024 count=1 seek=$((k - 1)) </dev/zero >eximage 2>/dev/null || exit 1
	mkfs.exfat eximage >/dev/null || exit 1
	o=`dump.exfat eximage | grep 'Sectors per Cluster: *'` || exit 1
	echo "kb: $i, $o"
}
#//7168k (=7M exactly): 4k clusters
i=$((7 * 1024 - 32))
while true; do
	w $i
	: $((i+=1))
	test $i -lt 7170 || break
done;echo
#//256M + 1K: 32k clusters
i=$((256 * 1024))
while true; do
	w $i
	: $((i+=1))
	test $i -lt 262146 || break
done;echo
#//32G + 1K: 128k clusters
i=$(( 32 * 1024 * 1024 ))
while true; do
	w $i
	: $((i+=1))
	test $i -lt 33554434 || break
done;echo
#//"cluster size is too small"
i=$(( 512 * 1024*1024*1024 + 16 * 1024*1024 - 512 + 127))
while true; do
	w $i
	: $((i+=1))
	test $i -lt $(( 513 * 1024 * 1024 * 1024 )) || break
done;echo
// "dump.exfat eximage" of the last, largest image 512T + 16G - 512K + 127K
// (mkfs.exfat refuses to create larger images):
// exfatprogs version : 1.4.5 (2026-11-18)
// Volume Length(sectors):                  1099545181438 // 0x10001fffcfe
// FAT Offset(sector offset):               2048
// FAT Length(sectors):                     33554432    // 0x02000000 - 16G of FAT
// Cluster Heap Offset (sector offset):     33556480
// Cluster Count:                           4294967284  // 0xfffffff4
// Root Cluster (cluster offset):           4099
// Bytes per Sector:                        512
// Sectors per Cluster:                     256
// Upcase table start cluster:              1002
// Upcase table size:                       5836
// Bitmap entry position:                   0x420120040
// Bitmap start cluster:                    2
// Bitmap size:                             536870911  // 0x1fffffff - 512M bitmap
// Cluster size:                            131072     // 128K
// Total Clusters:                          4294967284 // this is the same as "Cluster Count", right?

#// exfatprogs 1.4.5 would not create a FS with 0xfffffff5 clusters (we do):
k=$(( 2*1024*1024*1024 + 16*1024*1024 + 1018 ))
dd bs=512 count=1 seek=$((k*2)) </dev/zero >eximage
mkfs.exfat -c512 eximage
#// minus one 512-byte sector - and it works: 0xfffffff4 clusters:
dd bs=512 count=1 seek=$((k*2 - 1)) </dev/zero >eximage
mkfs.exfat -c512 eximage

#endif // 0
