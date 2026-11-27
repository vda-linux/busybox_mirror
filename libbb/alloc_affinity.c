/* vi: set sw=4 ts=4: */
/*
 * Utility routines.
 *
 * Copyright (C) 2024 Denys Vlasenko
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
#include <sched.h>
#include "libbb.h"

unsigned long* FAST_FUNC get_malloc_cpu_affinity(int pid, unsigned *sz)
{
	unsigned long *mask = NULL;
	unsigned sz_in_bytes = *sz;

	for (;;) {
		mask = xrealloc(mask, sz_in_bytes);
		if (sched_getaffinity(pid, sz_in_bytes, (void*)mask) == 0)
			break; /* got it */
		sz_in_bytes *= 2;
		if (errno == EINVAL && (int)sz_in_bytes > 0)
			continue;
		bb_perror_msg_and_die("can't %cet pid %d's affinity", 'g', pid);
	}
	//bb_error_msg("get mask[0]:%lx sz_in_bytes:%d", mask[0], sz_in_bytes);
	*sz = sz_in_bytes;
	return mask;
}

/* Number of CPUs we are allowed to run on (taskset-aware), at least 1.
 * Useful as "how much parallel work can I do" estimate.
 */
//TODO: CPU affinity does not reflect container CPU quotas (cgroup cpu.max):
//a container limited to 2 CPUs on a 64-CPU machine sees 64.
unsigned FAST_FUNC count_allowed_cpus(void)
{
	unsigned sz = 2 * 1024;
	unsigned long *mask = get_malloc_cpu_affinity(0, &sz);
	unsigned i, count = 0;

	sz /= sizeof(long);
	for (i = 0; i < sz; i++) {
		if (mask[i] != 0) /* most mask[i] are usually 0 */
			count += bb_popcnt_long(mask[i]);
	}
	free(mask);
	return count ? count : 1;
}
