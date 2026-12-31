/* vi: set sw=4 ts=4: */
/*
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
#include "libbb.h"
#include "bb_archive.h"

void FAST_FUNC header_verbose_list(archive_handle_t *archive_handle)
{
	const file_header_t *file_header = archive_handle->file_header;
	struct tm tm_time;
	char mtime[sizeof("YYYYYYYYYY-MM-DD HH:MM:SS")];
	char modestr[12];
	/* "tar xvvOf TARFILE >OUTFILE" should use stderr for file list output: */
	FILE *fp = (archive_handle->action_data == data_extract_to_stdout) ? stderr : stdout;

#if ENABLE_FEATURE_TAR_UNAME_GNAME
	char uid[sizeof(int)*3 + 2];
	/*char gid[sizeof(int)*3 + 2];*/
	char *user;
	char *group;
#endif

	if (localtime_r(&file_header->mtime, &tm_time))
		sprintf(mtime, "%4u-%02u-%02u %02u:%02u:%02u",
			1900 + tm_time.tm_year,
			1 + tm_time.tm_mon,
			tm_time.tm_mday,
			tm_time.tm_hour,
			tm_time.tm_min,
			tm_time.tm_sec);
	else /* the year does not fit into an int */
		sprintf(mtime, "%19lld", (long long)file_header->mtime);

#if ENABLE_FEATURE_TAR_UNAME_GNAME
	user = file_header->tar__uname;
	if (user == NULL) {
		sprintf(uid, "%u", (unsigned)file_header->uid);
		user = uid;
	}
	group = file_header->tar__gname;
	if (group == NULL) {
		/*sprintf(gid, "%u", (unsigned)file_header->gid);*/
		group = utoa(file_header->gid);
	}
	fprintf(fp, "%s %s/%s %9"OFF_FMT"u %s %s",
		bb_mode_string(modestr, file_header->mode),
		user,
		group,
		file_header->size,
		mtime,
		printable_string(file_header->name));

#else /* !FEATURE_TAR_UNAME_GNAME */

	fprintf(fp, "%s %u/%u %9"OFF_FMT"u %s %s",
		bb_mode_string(modestr, file_header->mode),
		(unsigned)file_header->uid,
		(unsigned)file_header->gid,
		file_header->size,
		mtime,
		printable_string(file_header->name));

#endif /* FEATURE_TAR_UNAME_GNAME */

	/* NB: GNU tar shows "->" for symlinks and "link to" for hardlinks */
	if (file_header->link_target) {
		fprintf(fp, " -> %s", printable_string(file_header->link_target));
	}
	putc('\n', fp);
}
