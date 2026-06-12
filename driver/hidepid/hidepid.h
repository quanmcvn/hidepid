#ifndef __HIDEPID_H__
#define __HIDEPID_H__

#include <linux/kprobes.h>
static struct kprobe kp = {.symbol_name = "kallsyms_lookup_name"};

struct linux_dirent {
	unsigned long d_ino;
	unsigned long d_off;
	unsigned short d_reclen;
	char d_name[1];
};

#define DUMP_SIZE 0x5000

#include "hidepid_netlink.h"

#endif