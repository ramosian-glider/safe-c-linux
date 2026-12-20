// SPDX-License-Identifier: GPL-2.0
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/tty.h>
#include <linux/module.h>

/*
 *  n_null.c - Null line discipline used in the failure path
 *
 *  Copyright (C) Intel 2017
 */

static ssize_t n_null_read(struct tty_struct *tty, struct file *file, u8 *buf,
			   size_t nr, void *_Unchecked *cookie, unsigned long offset)
{
	return -EOPNOTSUPP;
}

static ssize_t n_null_write(struct tty_struct *tty, struct file *file,
			    const u8 *buf, size_t nr)
{
	return -EOPNOTSUPP;
}

__unsafe static struct tty_ldisc_ops null_ldisc = {
	.owner		=	THIS_MODULE,
	.num		=	N_NULL,
#ifndef __SAFE_C__
	.name		=	"n_null",
	.read		=	n_null_read,
#endif
	.write		=	n_null_write,
};

#ifdef __SAFE_C__
__unsafe static __always_inline void n_null_init_ldisc(void)
{
	null_ldisc.name = __unsafe_forge_single(char *, "n_null");
	null_ldisc.read = (typeof(null_ldisc.read))n_null_read;
}

__unsafe static __always_inline void n_null_bug_on(int cond)
{
	BUG_ON(cond);
}
#endif

static int __init n_null_init(void)
{
#ifdef __SAFE_C__
	n_null_init_ldisc();
	n_null_bug_on(tty_register_ldisc(&null_ldisc));
#else
	BUG_ON(tty_register_ldisc(&null_ldisc));
#endif
	return 0;
}

static void __exit n_null_exit(void)
{
	tty_unregister_ldisc(&null_ldisc);
}

module_init(n_null_init);
#if defined(__SAFE_C__) && !defined(MODULE)
static const struct {
	exitcall_t fn;
} __exitcall_n_null_exit __exit_call = { n_null_exit };
#else
module_exit(n_null_exit);
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Alan Cox");
MODULE_ALIAS_LDISC(N_NULL);
MODULE_DESCRIPTION("Null ldisc driver");
