// SPDX-License-Identifier: GPL-2.0
/*
 * kernel userspace event delivery
 *
 * Copyright (C) 2004 Red Hat, Inc.  All rights reserved.
 * Copyright (C) 2004 Novell, Inc.  All rights reserved.
 * Copyright (C) 2004 IBM, Inc. All rights reserved.
 *
 * Authors:
 *	Robert Love		<rml@novell.com>
 *	Kay Sievers		<kay.sievers@vrfy.org>
 *	Arjan van de Ven	<arjanv@redhat.com>
 *	Greg Kroah-Hartman	<greg@kroah.com>
 */

#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/kobject.h>
#include <linux/export.h>
#include <linux/umh.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/skbuff.h>
#include <linux/netlink.h>
#include <linux/uidgid.h>
#include <linux/uuid.h>
#include <linux/ctype.h>
#include <net/sock.h>
#include <net/netlink.h>
#include <net/net_namespace.h>


atomic64_t uevent_seqnum;
#ifdef CONFIG_UEVENT_HELPER
char uevent_helper[UEVENT_HELPER_PATH_LEN] = CONFIG_UEVENT_HELPER_PATH;
#endif

struct uevent_sock {
	struct list_head list;
	struct sock *_Unchecked sk;
};

#ifdef CONFIG_NET
__unsafe static LIST_HEAD(uevent_sock_list);
/* This lock protects uevent_sock_list */
__unsafe static DEFINE_MUTEX(uevent_sock_mutex);
#endif

/* the strings here must match the enum in include/linux/kobject.h */
static const char *const kobject_actions[] = {
	[KOBJ_ADD] =		"add",
	[KOBJ_REMOVE] =		"remove",
	[KOBJ_CHANGE] =		"change",
	[KOBJ_MOVE] =		"move",
	[KOBJ_ONLINE] =		"online",
	[KOBJ_OFFLINE] =	"offline",
	[KOBJ_BIND] =		"bind",
	[KOBJ_UNBIND] =		"unbind",
};

#ifdef __SAFE_C__
static int kobject_action_type(const char *__counted_by(count) buf, size_t count,
			       enum kobject_action *type,
			       size_t *args_off, bool *has_args)
#else
static int kobject_action_type(const char *buf, size_t count,
			       enum kobject_action *type,
			       const char **args)
#endif
{
	enum kobject_action action;
	size_t count_first;
#ifdef __SAFE_C__
	const char *args_start;
	size_t orig_count = count;
	size_t scan_len;
#else
	const char *args_start;
#endif
	int ret = -EINVAL;

#ifdef __SAFE_C__
	scan_len = count;
	if (scan_len && (buf[scan_len - 1] == '\n' || buf[scan_len - 1] == '\0'))
		scan_len--;

	if (!scan_len)
		goto out;

	args_start = NULL;
	for (size_t i = 0; i < scan_len; i++) {
		if (buf[i] == ' ') {
			args_start = &buf[i];
			break;
		}
	}
	if (args_start) {
		count_first = args_start - buf;
	} else {
		count_first = scan_len;
	}

	for (action = 0; action < ARRAY_SIZE(kobject_actions); action++) {
		if (strlen(kobject_actions[action]) != count_first)
			continue;
		if (memcmp(__null_terminated_to_indexable(kobject_actions[action]),
			   buf, count_first) != 0)
			continue;
		if (args_off && has_args) {
			if (args_start && count_first + 1 <= orig_count) {
				*has_args = true;
				*args_off = count_first + 1;
			} else {
				*has_args = false;
				*args_off = 0;
			}
		}
		*type = action;
		ret = 0;
		break;
	}
#else
	if (count && (buf[count-1] == '\n' || buf[count-1] == '\0'))
		count--;

	if (!count)
		goto out;

	args_start = strnchr(buf, count, ' ');
	if (args_start) {
		count_first = args_start - buf;
		args_start = args_start + 1;
	} else
		count_first = count;

	for (action = 0; action < ARRAY_SIZE(kobject_actions); action++) {
		if (strncmp(kobject_actions[action], buf, count_first) != 0)
			continue;
		if (strlen(kobject_actions[action]) != count_first)
			continue;
		if (args)
			*args = args_start;
		*type = action;
		ret = 0;
		break;
	}
#endif
out:
	return ret;
}

#ifdef __SAFE_C__
static ssize_t action_arg_word_end(const char *__counted_by(len) buf,
				   size_t len, size_t off, char delim)
{
	size_t next = off;

	while (next < len && buf[next] != delim)
		if (!isalnum(buf[next++]))
			return -1;

	if (next == off)
		return -1;

	return next;
}

__unsafe static __always_inline const char *__bidi_indexable
__safec_uevent_b(const char *buf, size_t count)
{
	return __unsafe_forge_bidi_indexable(const char *, buf, count);
}

__unsafe static __always_inline const char *__null_terminated
__safec_uevent_cstr(const void *p)
{
	return __unsafe_forge_null_terminated(const char *, p);
}

__unsafe static __always_inline int
__safec_uevent_synth_no_uuid(struct kobject *kobj, enum kobject_action action)
{
	char synth_arg[] = "SYNTH_UUID=0";
	char *no_uuid_envp[] = { synth_arg, NULL };

	return kobject_uevent_env(kobj, action,
				  (char *_Unchecked __safec_nullable *_Unchecked __safec_nullable)no_uuid_envp);
}

__unsafe static __always_inline int
__safec_uevent_env_send(struct kobject *kobj, enum kobject_action action,
			struct kobj_uevent_env *env)
{
	return kobject_uevent_env(kobj, action,
				  (char *_Unchecked __safec_nullable *_Unchecked __safec_nullable)env->envp);
}

__unsafe static __always_inline int
__safec_add_uevent_ext(struct kobj_uevent_env *env,
		       char *_Unchecked __safec_nullable *_Unchecked __safec_nullable envp_ext)
{
	char *_Unchecked __safec_nullable *__unsafe_indexable ep =
		(char *_Unchecked __safec_nullable *__unsafe_indexable)envp_ext;

	for (int i = 0; ep[i]; i++) {
		const char *__null_terminated entry =
			__unsafe_forge_null_terminated(const char *, ep[i]);
		int retval = add_uevent_var(env, "%s", entry);

		if (retval)
			return retval;
	}
	return 0;
}

__unsafe static __always_inline struct kobj_uevent_env *_Owned __safec_nullable
__safec_alloc_uevent_env(void)
{
	return kzalloc(sizeof(struct kobj_uevent_env), GFP_KERNEL);
}

__unsafe static __always_inline void
__safec_free_uevent_env(struct kobj_uevent_env *_Owned __safec_nullable env)
{
	kfree(env);
}

static __always_inline struct kset *__safec_nullable
__safec_find_kset(struct kobject *kobj)
{
	struct kobject *top_kobj = kobj;

	__unsafe {
		while (!top_kobj->kset && top_kobj->parent)
			top_kobj = top_kobj->parent;
		return top_kobj->kset;
	}
}

static __always_inline const struct kset_uevent_ops *__safec_nullable
__safec_kset_uevent_ops(const struct kset *kset)
{
	__unsafe {
		return kset->uevent_ops;
	}
}

static struct kobj_uevent_env *_Owned __safec_nullable
kobject_action_args(const char *__counted_by(count) buf, size_t count,
		    int *err)
{
	struct kobj_uevent_env *__single _Owned __safec_nullable env = NULL;
	size_t next, buf_len, key_off;
	ssize_t end_off;
	int key_len;
	char uuid_buf[UUID_STRING_LEN + 1];
	const char *__null_terminated uuid_nt;

	buf_len = count;
	if (buf_len && (buf[buf_len - 1] == '\n' || buf[buf_len - 1] == '\0'))
		buf_len--;

	if (!buf_len) {
		*err = -EINVAL;
		return NULL;
	}

	env = __safec_alloc_uevent_env();
	if (!env) {
		*err = -ENOMEM;
		return NULL;
	}

	/* first arg is UUID */
	if (buf_len < UUID_STRING_LEN)
		goto out;
	memcpy(uuid_buf, buf, UUID_STRING_LEN);
	uuid_buf[UUID_STRING_LEN] = '\0';
	__unsafe {
		uuid_nt = __unsafe_null_terminated_from_indexable(uuid_buf);
	}
	if (!uuid_is_valid(uuid_nt) ||
	    add_uevent_var(env, "SYNTH_UUID=%s", uuid_nt))
		goto out;

	/*
	 * the rest are custom environment variables in KEY=VALUE
	 * format with ' ' delimiter between each KEY=VALUE pair
	 */
	next = UUID_STRING_LEN;

	while (next < buf_len) {
		char key_buf[UEVENT_BUFFER_SIZE];
		char val_buf[UEVENT_BUFFER_SIZE];
		const char *__null_terminated key_nt;
		const char *__null_terminated val_nt;
		size_t val_off, val_len;

		if (buf[next] != ' ')
			goto out;

		/* skip the ' ', key must follow */
		key_off = ++next;
		if (key_off >= buf_len)
			goto out;

		end_off = action_arg_word_end(buf, buf_len, key_off, '=');
		if (end_off < 0 || (size_t)end_off >= buf_len ||
		    buf[end_off] != '=')
			goto out;
		key_len = end_off - key_off;

		/* skip the '=', value must follow */
		next = end_off + 1;
		if (next >= buf_len)
			goto out;

		val_off = next;
		end_off = action_arg_word_end(buf, buf_len, val_off, ' ');
		if (end_off < 0)
			goto out;
		val_len = end_off - val_off;
		next = end_off;

		if (key_len >= sizeof(key_buf) || val_len >= sizeof(val_buf))
			goto out;
		memcpy(key_buf, buf + key_off, key_len);
		key_buf[key_len] = '\0';
		memcpy(val_buf, buf + val_off, val_len);
		val_buf[val_len] = '\0';
		__unsafe {
			key_nt = __unsafe_null_terminated_from_indexable(key_buf);
			val_nt = __unsafe_null_terminated_from_indexable(val_buf);
		}
		if (add_uevent_var(env, "SYNTH_ARG_%s=%s", key_nt, val_nt))
			goto out;
	}

	return env;
out:
	__safec_free_uevent_env(env);
	*err = -EINVAL;
	return NULL;
}
#else
#define __safec_alloc_uevent_env()	kzalloc(sizeof(struct kobj_uevent_env), GFP_KERNEL)
#define __safec_free_uevent_env(env)	kfree(env)
#define __safec_kset_uevent_ops(kset)	((kset)->uevent_ops)

static inline struct kset *__safec_find_kset(struct kobject *kobj)
{
	struct kobject *top_kobj = kobj;

	while (!top_kobj->kset && top_kobj->parent)
		top_kobj = top_kobj->parent;
	return top_kobj->kset;
}
static const char *action_arg_word_end(const char *buf, const char *buf_end,
				       char delim)
{
	const char *next = buf;

	while (next <= buf_end && *next != delim)
		if (!isalnum(*next++))
			return NULL;

	if (next == buf)
		return NULL;

	return next;
}

static struct kobj_uevent_env *
kobject_action_args(const char *buf, size_t count)
{
	struct kobj_uevent_env *env = NULL;
	const char *next, *buf_end, *key;
	int key_len;

	if (count && (buf[count - 1] == '\n' || buf[count - 1] == '\0'))
		count--;

	if (!count)
		return ERR_PTR(-EINVAL);

	env = kzalloc(sizeof(*env), GFP_KERNEL);
	if (!env)
		return ERR_PTR(-ENOMEM);

	/* first arg is UUID */
	if (count < UUID_STRING_LEN || !uuid_is_valid(buf) ||
	    add_uevent_var(env, "SYNTH_UUID=%.*s", UUID_STRING_LEN, buf))
		goto out;

	/*
	 * the rest are custom environment variables in KEY=VALUE
	 * format with ' ' delimiter between each KEY=VALUE pair
	 */
	next = buf + UUID_STRING_LEN;
	buf_end = buf + count - 1;

	while (next <= buf_end) {
		if (*next != ' ')
			goto out;

		/* skip the ' ', key must follow */
		key = ++next;
		if (key > buf_end)
			goto out;

		buf = next;
		next = action_arg_word_end(buf, buf_end, '=');
		if (!next || next > buf_end || *next != '=')
			goto out;
		key_len = next - buf;

		/* skip the '=', value must follow */
		if (++next > buf_end)
			goto out;

		buf = next;
		next = action_arg_word_end(buf, buf_end, ' ');
		if (!next)
			goto out;

		if (add_uevent_var(env, "SYNTH_ARG_%.*s=%.*s",
				   key_len, key, (int) (next - buf), buf))
			goto out;
	}

	return env;
out:
	kfree(env);
	return ERR_PTR(-EINVAL);
}
#endif

/**
 * kobject_synth_uevent - send synthetic uevent with arguments
 *
 * @kobj: struct kobject for which synthetic uevent is to be generated
 * @buf: buffer containing action type and action args, newline is ignored
 * @count: length of buffer
 *
 * Returns 0 if kobject_synthetic_uevent() is completed with success or the
 * corresponding error when it fails.
 */
int kobject_synth_uevent(struct kobject *kobj, const char *buf, size_t count)
{
#ifdef __SAFE_C__
	enum kobject_action action;
	const char *__bidi_indexable b;
	size_t args_off = 0;
	bool has_args = false;
	struct kobj_uevent_env *__single _Owned __safec_nullable env;
	const char *__null_terminated __safec_nullable msg = NULL;
	char *__safec_nullable devpath;
	int r;

	b = __safec_uevent_b(buf, count);
	r = kobject_action_type(b, count, &action, &args_off, &has_args);
	if (r) {
		msg = "unknown uevent action string";
		goto out;
	}

	if (!has_args) {
		r = __safec_uevent_synth_no_uuid(kobj, action);
		goto out;
	}

	env = kobject_action_args(b + args_off, count - args_off, &r);
	if (!env) {
		if (r == -EINVAL)
			msg = "incorrect uevent action arguments";
		goto out;
	}

	r = __safec_uevent_env_send(kobj, action, env);
	__safec_free_uevent_env(env);
out:
	if (r) {
		const char *__null_terminated dp_nt;
		const char *__null_terminated msg_nt;

		devpath = kobject_get_path(kobj, GFP_KERNEL);
		dp_nt = devpath ? __safec_uevent_cstr(devpath) : "unknown device";
		msg_nt = msg ?: "failed to send uevent";
		pr_warn_ratelimited("synth uevent: %s: %s\n", dp_nt, msg_nt);
		kfree(devpath);
	}
	return r;
#else
	char *no_uuid_envp[] = { "SYNTH_UUID=0", NULL };
	enum kobject_action action;
	const char *action_args;
	struct kobj_uevent_env *env;
	const char *msg = NULL, *devpath;
	int r;

	r = kobject_action_type(buf, count, &action, &action_args);
	if (r) {
		msg = "unknown uevent action string";
		goto out;
	}

	if (!action_args) {
		r = kobject_uevent_env(kobj, action, no_uuid_envp);
		goto out;
	}

	env = kobject_action_args(action_args,
				  count - (action_args - buf));
	if (IS_ERR(env)) {
		r = PTR_ERR(env);
		if (r == -EINVAL)
			msg = "incorrect uevent action arguments";
		goto out;
	}

	r = kobject_uevent_env(kobj, action, env->envp);
	kfree(env);
out:
	if (r) {
		devpath = kobject_get_path(kobj, GFP_KERNEL);
		pr_warn_ratelimited("synth uevent: %s: %s\n",
				    devpath ?: "unknown device",
				    msg ?: "failed to send uevent");
		kfree(devpath);
	}
	return r;
#endif
}

#ifdef CONFIG_UEVENT_HELPER
static int kobj_usermode_filter(struct kobject *kobj)
{
	const struct kobj_ns_type_operations *ops;

	ops = kobj_ns_ops(kobj);
	if (ops) {
		const struct ns_common *init_ns, *ns;

		ns = kobj->ktype->namespace(kobj);
		init_ns = ops->initial_ns();
		return ns != init_ns;
	}

	return 0;
}

static int init_uevent_argv(struct kobj_uevent_env *env, const char *subsystem)
{
	int buffer_size = sizeof(env->buf) - env->buflen;
	int len;

	len = strscpy(&env->buf[env->buflen], subsystem, buffer_size);
	if (len < 0) {
		pr_warn("%s: insufficient buffer space (%u left) for %s\n",
			__func__, buffer_size, subsystem);
		return -ENOMEM;
	}

	env->argv[0] = uevent_helper;
	env->argv[1] = &env->buf[env->buflen];
	env->argv[2] = NULL;

	env->buflen += len + 1;
	return 0;
}

static void cleanup_uevent_env(struct subprocess_info *info)
{
	kfree(info->data);
}
#endif

#ifdef CONFIG_NET
__unsafe static struct sk_buff *__safec_nullable
alloc_uevent_skb(struct kobj_uevent_env *env,
		 const char *action_string,
		 const char *devpath)
{
	struct netlink_skb_parms *parms;
	struct sk_buff *skb = NULL;
	char *__single scratch;
	size_t len;

	/* allocate message with maximum possible size */
	len = strlen(action_string) + strlen(devpath) + 2;
	skb = alloc_skb(len + env->buflen, GFP_KERNEL);
	if (!skb)
		return NULL;

	/* add header */
	scratch = (char *__single)skb_put(skb, len);
	sprintf(scratch, "%s@%s", action_string, devpath);

	skb_put_data(skb, env->buf, env->buflen);

	parms = &NETLINK_CB(skb);
	parms->creds.uid = GLOBAL_ROOT_UID;
	parms->creds.gid = GLOBAL_ROOT_GID;
	parms->dst_group = 1;
	parms->portid = 0;

	return skb;
}

__unsafe static int uevent_net_broadcast_untagged(struct kobj_uevent_env *env,
					 const char *action_string,
					 const char *devpath)
{
	struct sk_buff *skb = NULL;
	struct uevent_sock *ue_sk;
	int retval = 0;

	/* send netlink message */
	mutex_lock(&uevent_sock_mutex);
	list_for_each_entry(ue_sk, &uevent_sock_list, list) {
		struct sock *uevent_sock;

		__unsafe { uevent_sock = ue_sk->sk; }

		if (!netlink_has_listeners(uevent_sock, 1))
			continue;

		if (!skb) {
			retval = -ENOMEM;
			skb = alloc_uevent_skb(env, action_string, devpath);
			if (!skb)
				continue;
		}

		retval = netlink_broadcast(uevent_sock, skb_get(skb), 0, 1,
					   GFP_KERNEL);
		/* ENOBUFS should be handled in userspace */
		if (retval == -ENOBUFS || retval == -ESRCH)
			retval = 0;
	}
	mutex_unlock(&uevent_sock_mutex);
	consume_skb(skb);

	return retval;
}

__unsafe static int uevent_net_broadcast_tagged(struct sock *usk,
				       struct kobj_uevent_env *env,
				       const char *action_string,
				       const char *devpath)
{
	struct user_namespace *owning_user_ns = sock_net(usk)->user_ns;
	struct sk_buff *skb = NULL;
	int ret = 0;

	skb = alloc_uevent_skb(env, action_string, devpath);
	if (!skb)
		return -ENOMEM;

	/* fix credentials */
	if (owning_user_ns != &init_user_ns) {
		struct netlink_skb_parms *parms = &NETLINK_CB(skb);
		kuid_t root_uid;
		kgid_t root_gid;

		/* fix uid */
		root_uid = make_kuid(owning_user_ns, 0);
		if (uid_valid(root_uid))
			parms->creds.uid = root_uid;

		/* fix gid */
		root_gid = make_kgid(owning_user_ns, 0);
		if (gid_valid(root_gid))
			parms->creds.gid = root_gid;
	}

	ret = netlink_broadcast(usk, skb, 0, 1, GFP_KERNEL);
	/* ENOBUFS should be handled in userspace */
	if (ret == -ENOBUFS || ret == -ESRCH)
		ret = 0;

	return ret;
}
#endif

#ifdef CONFIG_NET
__unsafe
#endif
static int kobject_uevent_net_broadcast(const struct kobject *kobj,
					struct kobj_uevent_env *env,
					const char *action_string,
					const char *devpath)
{
	int ret = 0;

#ifdef CONFIG_NET
	const struct kobj_ns_type_operations *ops;
	const struct ns_common *ns = NULL;

	ops = kobj_ns_ops(kobj);
	if (!ops && kobj->kset) {
		const struct kobject *ksobj = &kobj->kset->kobj;

		if (ksobj->parent != NULL)
			ops = kobj_ns_ops(ksobj->parent);
	}

	/* kobjects currently only carry network namespace tags and they
	 * are the only tag relevant here since we want to decide which
	 * network namespaces to broadcast the uevent into.
	 */
	if (ops && ops->netlink_ns && kobj->ktype) {
		const struct kobj_type *ktype = kobj->ktype;

		if (ktype->namespace && ops->type == KOBJ_NS_TYPE_NET)
			ns = ktype->namespace(kobj);
	}

	if (!ns)
		ret = uevent_net_broadcast_untagged(env, action_string,
						    devpath);
	else {
		const struct net *net = container_of(ns, struct net, ns);
		struct sock *usk;

		__unsafe { usk = net->uevent_sock->sk; }
		ret = uevent_net_broadcast_tagged(usk, env, action_string,
						  devpath);
	}
#endif

	return ret;
}

__unsafe static void zap_modalias_env(struct kobj_uevent_env *env)
{
	static const char modalias_prefix[] = "MODALIAS=";
	size_t len;
	int i, j;

	for (i = 0; i < env->envp_idx;) {
#ifdef __SAFE_C__
		const char *__null_terminated var;
		size_t var_len;

		var = __unsafe_forge_null_terminated(const char *, env->envp[i]);
		var_len = strlen(var);
		if (var_len < sizeof(modalias_prefix) - 1 ||
		    memcmp(__null_terminated_to_indexable(var),
			   modalias_prefix, sizeof(modalias_prefix) - 1)) {
			i++;
			continue;
		}
		len = var_len + 1;

		if (i != env->envp_idx - 1) {
			char *__bidi_indexable dst =
				__unsafe_forge_bidi_indexable(char *,
					env->envp[i],
					env->buflen - (env->envp[i] - env->envp[0]));
			const char *__bidi_indexable src =
				__unsafe_forge_bidi_indexable(const char *,
					env->envp[i + 1],
					env->buflen - (env->envp[i + 1] - env->envp[0]));
			memmove(dst, src,
				env->buflen - (env->envp[i + 1] - env->envp[0]));
			for (j = i; j < env->envp_idx - 1; j++)
				env->envp[j] = __unsafe_forge_single(char *,
					(unsigned long)env->envp[j + 1] - len);
		}
#else
		if (strncmp(env->envp[i], modalias_prefix,
			    sizeof(modalias_prefix) - 1)) {
			i++;
			continue;
		}

		len = strlen(env->envp[i]) + 1;

		if (i != env->envp_idx - 1) {
			/* @env->envp[] contains pointers to @env->buf[]
			 * with @env->buflen chars, and we are removing
			 * variable MODALIAS here pointed by @env->envp[i]
			 * with length @len as shown below:
			 *
			 * 0               @env->buf[]      @env->buflen
			 * ---------------------------------------------
			 * ^             ^              ^              ^
			 * |             |->   @len   <-| target block |
			 * @env->envp[0] @env->envp[i]  @env->envp[i + 1]
			 *
			 * so the "target block" indicated above is moved
			 * backward by @len, and its right size is
			 * @env->buflen - (@env->envp[i + 1] - @env->envp[0]).
			 */
			memmove(env->envp[i], env->envp[i + 1],
				env->buflen - (env->envp[i + 1] - env->envp[0]));

			for (j = i; j < env->envp_idx - 1; j++)
				env->envp[j] = env->envp[j + 1] - len;
		}
#endif

		env->envp_idx--;
		env->buflen -= len;
	}
}

/**
 * kobject_uevent_env - send an uevent with environmental data
 *
 * @kobj: struct kobject that the action is happening to
 * @action: action that is happening
 * @envp_ext: pointer to environmental data
 *
 * Returns 0 if kobject_uevent_env() is completed with success or the
 * corresponding error when it fails.
 */
#ifdef __SAFE_C__
int kobject_uevent_env(struct kobject *kobj, enum kobject_action action,
		       char *_Unchecked __safec_nullable *_Unchecked __safec_nullable envp_ext)
#else
int kobject_uevent_env(struct kobject *kobj, enum kobject_action action,
		       char *envp_ext[])
#endif
{
#ifdef __SAFE_C__
	struct kobj_uevent_env *__single _Owned __safec_nullable env = NULL;
#else
	struct kobj_uevent_env *env;
#endif
	const char *action_string = kobject_actions[action];
#ifdef __SAFE_C__
	char *__safec_nullable devpath_raw = NULL;
	const char *__null_terminated devpath = "";
	const char *__null_terminated __safec_nullable subsystem;
#else
	const char *devpath = NULL;
	const char *subsystem;
#endif
	struct kset *kset;
	const struct kset_uevent_ops *__safec_nullable uevent_ops;
#ifndef __SAFE_C__
	int i = 0;
#endif
	int retval = 0;

	/*
	 * Mark "remove" event done regardless of result, for some subsystems
	 * do not want to re-trigger "remove" event via automatic cleanup.
	 */
	if (action == KOBJ_REMOVE)
		kobj->state_remove_uevent_sent = 1;

	pr_debug("kobject: '%s' (%p): %s\n",
		 kobject_name(kobj), kobj,
		 (const char *__null_terminated)__func__);

	/* search the kset we belong to */
	kset = __safec_find_kset(kobj);
	if (!kset) {
		pr_debug("kobject: '%s' (%p): %s: attempted to send uevent "
			 "without kset!\n", kobject_name(kobj), kobj,
			 (const char *__null_terminated)__func__);
		return -EINVAL;
	}

	uevent_ops = __safec_kset_uevent_ops(kset);

	/* skip the event, if uevent_suppress is set*/
	if (kobj->uevent_suppress) {
		pr_debug("kobject: '%s' (%p): %s: uevent_suppress "
				 "caused the event to drop!\n",
				 kobject_name(kobj), kobj,
				 (const char *__null_terminated)__func__);
		return 0;
	}
	/* skip the event, if the filter returns zero. */
#ifdef __SAFE_C__
	if (uevent_ops) {
		int (*__safec_nullable filter_fn)(const struct kobject *kobj) =
			uevent_ops->filter;

		if (filter_fn && !filter_fn(kobj)) {
			pr_debug("kobject: '%s' (%p): %s: filter function "
				 "caused the event to drop!\n",
				 kobject_name(kobj), kobj,
				 (const char *__null_terminated)__func__);
			return 0;
		}
	}

	/* originating subsystem */
	if (uevent_ops) {
		const char *__safec_nullable (*__safec_nullable name_fn)(const struct kobject *kobj) =
			uevent_ops->name;

		if (name_fn)
			subsystem = name_fn(kobj);
		else
			subsystem = kobject_name(&kset->kobj);
	} else {
		subsystem = kobject_name(&kset->kobj);
	}
#else
	if (uevent_ops && uevent_ops->filter)
		if (!uevent_ops->filter(kobj)) {
			pr_debug("kobject: '%s' (%p): %s: filter function "
				 "caused the event to drop!\n",
				 kobject_name(kobj), kobj, __func__);
			return 0;
		}

	/* originating subsystem */
	if (uevent_ops && uevent_ops->name) {
		subsystem = uevent_ops->name(kobj);
	} else {
		subsystem = kobject_name(&kset->kobj);
	}
#endif
	if (!subsystem) {
		pr_debug("kobject: '%s' (%p): %s: unset subsystem caused the "
			 "event to drop!\n", kobject_name(kobj), kobj,
			 (const char *__null_terminated)__func__);
		return 0;
	}

	/* environment buffer */
	env = __safec_alloc_uevent_env();
	if (!env)
		return -ENOMEM;

	/* complete object path */
#ifdef __SAFE_C__
	devpath_raw = kobject_get_path(kobj, GFP_KERNEL);
	if (!devpath_raw) {
		retval = -ENOENT;
		goto exit;
	}
	devpath = __safec_uevent_cstr(devpath_raw);
#else
	devpath = kobject_get_path(kobj, GFP_KERNEL);
	if (!devpath) {
		retval = -ENOENT;
		goto exit;
	}
#endif

	/* default keys */
	retval = add_uevent_var(env, "ACTION=%s", action_string);
	if (retval)
		goto exit;
	retval = add_uevent_var(env, "DEVPATH=%s", devpath);
	if (retval)
		goto exit;
	retval = add_uevent_var(env, "SUBSYSTEM=%s", subsystem);
	if (retval)
		goto exit;

	/* keys passed in from the caller */
	if (envp_ext) {
#ifdef __SAFE_C__
		retval = __safec_add_uevent_ext(env, envp_ext);
		if (retval)
			goto exit;
#else
		for (i = 0; envp_ext[i]; i++) {
			retval = add_uevent_var(env, "%s", envp_ext[i]);
			if (retval)
				goto exit;
		}
#endif
	}

	/* let the kset specific function add its stuff */
#ifdef __SAFE_C__
	if (uevent_ops) {
		int (*__safec_nullable uevent_fn)(const struct kobject *kobj,
						  struct kobj_uevent_env *env) =
			uevent_ops->uevent;

		if (uevent_fn) {
			retval = uevent_fn(kobj, env);
			if (retval) {
				pr_debug("kobject: '%s' (%p): %s: uevent() returned "
					 "%d\n", kobject_name(kobj), kobj,
					 (const char *__null_terminated)__func__, retval);
				goto exit;
			}
		}
	}
#else
	if (uevent_ops && uevent_ops->uevent) {
		retval = uevent_ops->uevent(kobj, env);
		if (retval) {
			pr_debug("kobject: '%s' (%p): %s: uevent() returned "
				 "%d\n", kobject_name(kobj), kobj,
				 __func__, retval);
			goto exit;
		}
	}
#endif

	switch (action) {
	case KOBJ_ADD:
		/*
		 * Mark "add" event so we can make sure we deliver "remove"
		 * event to userspace during automatic cleanup. If
		 * the object did send an "add" event, "remove" will
		 * automatically generated by the core, if not already done
		 * by the caller.
		 */
		kobj->state_add_uevent_sent = 1;
		break;

	case KOBJ_UNBIND:
		zap_modalias_env(env);
		break;

	default:
		break;
	}

	/* we will send an event, so request a new sequence number */
	retval = add_uevent_var(env, "SEQNUM=%llu",
				atomic64_inc_return(&uevent_seqnum));
	if (retval)
		goto exit;

	retval = kobject_uevent_net_broadcast(kobj, env, action_string,
					      devpath);

#ifdef CONFIG_UEVENT_HELPER
	/* call uevent_helper, usually only enabled during early boot */
	if (uevent_helper[0] && !kobj_usermode_filter(kobj)) {
		struct subprocess_info *info;

		retval = add_uevent_var(env, "HOME=/");
		if (retval)
			goto exit;
		retval = add_uevent_var(env,
					"PATH=/sbin:/bin:/usr/sbin:/usr/bin");
		if (retval)
			goto exit;
		retval = init_uevent_argv(env, subsystem);
		if (retval)
			goto exit;

		retval = -ENOMEM;
		info = call_usermodehelper_setup(env->argv[0], env->argv,
						 env->envp, GFP_KERNEL,
						 NULL, cleanup_uevent_env, env);
		if (info) {
			retval = call_usermodehelper_exec(info, UMH_NO_WAIT);
			env = NULL;	/* freed by cleanup_uevent_env */
		}
	}
#endif

exit:
#ifdef __SAFE_C__
	kfree(devpath_raw);
#else
	kfree(devpath);
#endif
	__safec_free_uevent_env(env);
	return retval;
}
EXPORT_SYMBOL_GPL(kobject_uevent_env);

/**
 * kobject_uevent - notify userspace by sending an uevent
 *
 * @kobj: struct kobject that the action is happening to
 * @action: action that is happening
 *
 * Returns 0 if kobject_uevent() is completed with success or the
 * corresponding error when it fails.
 */
int kobject_uevent(struct kobject *kobj, enum kobject_action action)
{
	return kobject_uevent_env(kobj, action, NULL);
}
EXPORT_SYMBOL_GPL(kobject_uevent);

/**
 * add_uevent_var - add key value string to the environment buffer
 * @env: environment buffer structure
 * @format: printf format for the key=value pair
 *
 * Returns 0 if environment variable was added successfully or -ENOMEM
 * if no space was available.
 */
__unsafe int add_uevent_var(struct kobj_uevent_env *env, const char *format, ...)
{
	va_list args;
	int len;

	if (env->envp_idx >= ARRAY_SIZE(env->envp)) {
		WARN(1, KERN_ERR "add_uevent_var: too many keys\n");
		return -ENOMEM;
	}

	va_start(args, format);
	len = vsnprintf(&env->buf[env->buflen],
			sizeof(env->buf) - env->buflen,
			format, args);
	va_end(args);

	if (len >= (sizeof(env->buf) - env->buflen)) {
		WARN(1, KERN_ERR "add_uevent_var: buffer size too small\n");
		return -ENOMEM;
	}

	env->envp[env->envp_idx++] = &env->buf[env->buflen];
	env->buflen += len + 1;
	return 0;
}
EXPORT_SYMBOL_GPL(add_uevent_var);

#if defined(CONFIG_NET)
static int uevent_net_broadcast(struct sock *usk, struct sk_buff *skb,
				struct netlink_ext_ack *extack)
{
	/* u64 to chars: 2^64 - 1 = 21 chars */
	char buf[sizeof("SEQNUM=") + 21];
	struct sk_buff *skbc;
	int ret;

	/* bump and prepare sequence number */
	ret = snprintf(buf, sizeof(buf), "SEQNUM=%llu",
		       atomic64_inc_return(&uevent_seqnum));
	if (ret < 0 || (size_t)ret >= sizeof(buf))
		return -ENOMEM;
	ret++;

	/* verify message does not overflow */
	if ((skb->len + ret) > UEVENT_BUFFER_SIZE) {
		NL_SET_ERR_MSG(extack, "uevent message too big");
		return -EINVAL;
	}

	/* copy skb and extend to accommodate sequence number */
	skbc = skb_copy_expand(skb, 0, ret, GFP_KERNEL);
	if (!skbc)
		return -ENOMEM;

	/* append sequence number */
	skb_put_data(skbc, buf, ret);

	/* remove msg header */
	skb_pull(skbc, NLMSG_HDRLEN);

	/* set portid 0 to inform userspace message comes from kernel */
	NETLINK_CB(skbc).portid = 0;
	NETLINK_CB(skbc).dst_group = 1;

	ret = netlink_broadcast(usk, skbc, 0, 1, GFP_KERNEL);
	/* ENOBUFS should be handled in userspace */
	if (ret == -ENOBUFS || ret == -ESRCH)
		ret = 0;

	return ret;
}

__unsafe static int uevent_net_rcv_skb(struct sk_buff *skb, struct nlmsghdr *nlh,
			      struct netlink_ext_ack *extack)
{
	struct net *net;
	int ret;

	if (!nlmsg_data(nlh))
		return -EINVAL;

	/*
	 * Verify that we are allowed to send messages to the target
	 * network namespace. The caller must have CAP_SYS_ADMIN in the
	 * owning user namespace of the target network namespace.
	 */
	net = sock_net(NETLINK_CB(skb).sk);
	if (!netlink_ns_capable(skb, net->user_ns, CAP_SYS_ADMIN)) {
		NL_SET_ERR_MSG(extack, "missing CAP_SYS_ADMIN capability");
		return -EPERM;
	}

	{
		struct sock *usk;

		__unsafe { usk = net->uevent_sock->sk; }
		ret = uevent_net_broadcast(usk, skb, extack);
	}

	return ret;
}

static void uevent_net_rcv(struct sk_buff *skb)
{
	netlink_rcv_skb(skb, &uevent_net_rcv_skb);
}

__unsafe static int uevent_net_init(struct net *net)
{
	struct uevent_sock *ue_sk;
	struct netlink_kernel_cfg cfg = {
		.groups	= 1,
		.input = uevent_net_rcv,
		.flags	= NL_CFG_F_NONROOT_RECV
	};
	struct sock *sk;

	ue_sk = kzalloc_obj(*ue_sk);
	if (!ue_sk)
		return -ENOMEM;

	sk = netlink_kernel_create(net, NETLINK_KOBJECT_UEVENT, &cfg);
	if (!sk) {
		pr_err("kobject_uevent: unable to create netlink socket!\n");
		kfree(ue_sk);
		return -ENODEV;
	}
	__unsafe { ue_sk->sk = sk; }

	net->uevent_sock = ue_sk;

	/* Restrict uevents to initial user namespace. */
	if (sock_net(sk)->user_ns == &init_user_ns) {
		mutex_lock(&uevent_sock_mutex);
		list_add_tail(&ue_sk->list, &uevent_sock_list);
		mutex_unlock(&uevent_sock_mutex);
	}

	return 0;
}

__unsafe static void uevent_net_exit(struct net *net)
{
	struct uevent_sock *ue_sk = net->uevent_sock;
	struct sock *sk;

	__unsafe { sk = ue_sk->sk; }
	if (sock_net(sk)->user_ns == &init_user_ns) {
		mutex_lock(&uevent_sock_mutex);
		list_del(&ue_sk->list);
		mutex_unlock(&uevent_sock_mutex);
	}

	netlink_kernel_release(sk);
	kfree(ue_sk);
}

__unsafe static struct pernet_operations uevent_net_ops = {
	.init	= uevent_net_init,
	.exit	= uevent_net_exit,
};

static int __init kobject_uevent_init(void)
{
	return register_pernet_subsys(&uevent_net_ops);
}


postcore_initcall(kobject_uevent_init);
#endif

#ifdef CONFIG_UEVENT_HELPER
static const struct ctl_table uevent_helper_sysctl_table[] = {
	{
		.procname	= "hotplug",
		.data		= &uevent_helper,
		.maxlen		= UEVENT_HELPER_PATH_LEN,
		.mode		= 0644,
		.proc_handler	= proc_dostring,
	},
};

static int __init init_uevent_helper_sysctl(void)
{
	register_sysctl_init("kernel", uevent_helper_sysctl_table);
	return 0;
}

postcore_initcall(init_uevent_helper_sysctl);
#endif
