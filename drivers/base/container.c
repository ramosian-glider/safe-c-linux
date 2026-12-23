// SPDX-License-Identifier: GPL-2.0
/*
 * System bus type for containers.
 *
 * Copyright (C) 2013, Intel Corporation
 * Author: Rafael J. Wysocki <rafael.j.wysocki@intel.com>
 */

#include <linux/container.h>

#include "base.h"

#define CONTAINER_BUS_NAME	"container"

static int trivial_online(struct device *dev)
{
	return 0;
}

static int container_offline(struct device *dev)
{
	struct container_dev *cdev = to_container_dev(dev);

	return cdev->offline ? cdev->offline(cdev) : 0;
}

const struct bus_type container_subsys = {
	.name = CONTAINER_BUS_NAME,
	.dev_name = CONTAINER_BUS_NAME,
	.online = trivial_online,
	.offline = container_offline,
};

__unsafe static __always_inline int container_subsys_register(void)
{
	return subsys_system_register(&container_subsys, NULL);
}

void __init container_dev_init(void)
{
	int ret = container_subsys_register();
	if (ret)
		pr_err("%s() failed: %d\n", (const char *__null_terminated)__func__, ret);
}
