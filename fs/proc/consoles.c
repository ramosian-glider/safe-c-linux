// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2010 Werner Fink, Jiri Slaby
 */

#include <linux/console.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/tty_driver.h>

#ifdef __SAFE_C__
__unsafe static __always_inline struct console *__single
__safec_v_to_console(void *v)
{
	return (struct console *)v;
}

__unsafe static __always_inline void *
__safec_console_start(struct seq_file *m, loff_t pos)
{
	struct console *__safec_nullable __single con;
	loff_t off = 0;

	(void)m;
	for_each_console(con)
		if (off++ == pos)
			break;

	return __unsafe_forge_single(void *, con);
}

__unsafe static __always_inline void *
__safec_console_next(struct seq_file *m, void *v)
{
	struct console *__single con = (struct console *)v;

	(void)m;
	return __unsafe_forge_single(void *,
		hlist_entry_safe(con->node.next, struct console, node));
}

__unsafe static __always_inline void
__safec_console_seq_setwidth(struct seq_file *m, int width)
{
	seq_setwidth(m, width);
}

__unsafe static __always_inline void
__safec_console_seq_printf_name(struct seq_file *m, const char *__bidi_indexable name,
				short index)
{
	seq_printf(m, "%s%d",
		   __unsafe_forge_null_terminated(const char *, name), index);
}

__unsafe static __always_inline void
__safec_console_seq_printf_flags(struct seq_file *m, char r, char w, char u,
				 const char *__bidi_indexable flags)
{
	seq_printf(m, "%c%c%c (%s)", r, w, u,
		   __unsafe_forge_null_terminated(const char *, flags));
}

__unsafe static __always_inline void
__safec_console_seq_printf_dev(struct seq_file *m, unsigned int maj,
			       unsigned int min)
{
	seq_printf(m, " %4d:%d", maj, min);
}
#endif

/*
 * This is handler for /proc/consoles
 */
static int show_console_dev(struct seq_file *m, void *v)
{
	static const struct {
		short flag;
		char name;
	} con_flags[] = {
		{ CON_ENABLED,		'E' },
		{ CON_CONSDEV,		'C' },
		{ CON_BOOT,		'B' },
		{ CON_NBCON,		'N' },
		{ CON_PRINTBUFFER,	'p' },
		{ CON_BRL,		'b' },
		{ CON_ANYTIME,		'a' },
	};
	char flags[ARRAY_SIZE(con_flags) + 1];
#ifdef __SAFE_C__
	struct console *__single con = __safec_v_to_console(v);
#else
	struct console *con = v;
#endif
	unsigned int a;
	dev_t dev = 0;

	if (con->device) {
		const struct tty_driver *driver;
		int index;

		/*
		 * Take console_lock to serialize device() callback with
		 * other console operations. For example, fg_console is
		 * modified under console_lock when switching vt.
		 */
		console_lock();
		driver = con->device(con, &index);
		console_unlock();

		if (driver) {
			dev = MKDEV(driver->major, driver->minor_start);
			dev += index;
		}
	}

	for (a = 0; a < ARRAY_SIZE(con_flags); a++)
		flags[a] = (con->flags & con_flags[a].flag) ?
			con_flags[a].name : ' ';
	flags[a] = 0;

#ifdef __SAFE_C__
	__safec_console_seq_setwidth(m, 21 - 1);
#else
	seq_setwidth(m, 21 - 1);
#endif
#ifdef __SAFE_C__
	{
		char name[sizeof(con->name)];

		memcpy(name, con->name, sizeof(name));
		name[sizeof(name) - 1] = '\0';
		__safec_console_seq_printf_name(m, name, con->index);
	}
#else
	seq_printf(m, "%s%d", con->name, con->index);
#endif
	seq_pad(m, ' ');
#ifdef __SAFE_C__
	__safec_console_seq_printf_flags(m, con->read ? 'R' : '-',
					 ((con->flags & CON_NBCON) || con->write) ? 'W' : '-',
					 con->unblank ? 'U' : '-', flags);
	if (dev)
		__safec_console_seq_printf_dev(m, MAJOR(dev), MINOR(dev));
#else
	seq_printf(m, "%c%c%c (%s)", con->read ? 'R' : '-',
		   ((con->flags & CON_NBCON) || con->write) ? 'W' : '-',
		   con->unblank ? 'U' : '-', flags);
	if (dev)
		seq_printf(m, " %4d:%d", MAJOR(dev), MINOR(dev));
#endif

	seq_putc(m, '\n');
	return 0;
}

static void *c_start(struct seq_file *m, loff_t *pos)
	__acquires(&console_mutex)
{
#ifdef __SAFE_C__
	/*
	 * Hold the console_list_lock to guarantee safe traversal of the
	 * console list. SRCU cannot be used because there is no
	 * place to store the SRCU cookie.
	 */
	console_list_lock();
	return __safec_console_start(m, *pos);
#else
	struct console *__safec_nullable __single con;
	loff_t off = 0;

	/*
	 * Hold the console_list_lock to guarantee safe traversal of the
	 * console list. SRCU cannot be used because there is no
	 * place to store the SRCU cookie.
	 */
	console_list_lock();
	for_each_console(con)
		if (off++ == *pos)
			break;

	__unsafe {
		return __unsafe_forge_single(void *, con);
	}
#endif
}

static void *c_next(struct seq_file *m, void *v, loff_t *pos)
{
#ifdef __SAFE_C__
	++*pos;
	return __safec_console_next(m, v);
#else
	struct console *con = v;

	++*pos;
	return hlist_entry_safe(con->node.next, struct console, node);
#endif
}

static void c_stop(struct seq_file *m, void *v)
	__releases(&console_mutex)
{
	console_list_unlock();
}

static const struct seq_operations consoles_op = {
	.start	= c_start,
	.next	= c_next,
	.stop	= c_stop,
	.show	= show_console_dev
};

static int __init proc_consoles_init(void)
{
	__unsafe {
		proc_create_seq("consoles", 0, NULL, &consoles_op);
	}
	return 0;
}
fs_initcall(proc_consoles_init);
