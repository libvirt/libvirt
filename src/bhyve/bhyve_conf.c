/*
 * bhyve_conf.c: bhyve config file
 *
 * Copyright (C) 2017 Roman Bogorodskiy
 * Copyright (C) 2025 The FreeBSD Foundation
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.  If not, see
 * <http://www.gnu.org/licenses/>.
 *
 */

#include <config.h>

#include "viralloc.h"
#include "virlog.h"
#include "virstring.h"
#include "virutil.h"
#include "bhyve_conf.h"
#include "bhyve_domain.h"
#include "configmake.h"

#define VIR_FROM_THIS VIR_FROM_BHYVE

VIR_LOG_INIT("bhyve.bhyve_conf");

static virClass *virBhyveDriverConfigClass;
static void virBhyveDriverConfigDispose(void *obj);

static int virBhyveConfigOnceInit(void)
{
    if (!VIR_CLASS_NEW(virBhyveDriverConfig, virClassForObject()))
        return -1;

    return 0;
}

VIR_ONCE_GLOBAL_INIT(virBhyveConfig);

struct _virBhyveDriverConfig *
virBhyveDriverConfigNew(bool privileged)
{
    struct _virBhyveDriverConfig *cfg;

    if (virBhyveConfigInitialize() < 0)
        return NULL;

    if (!(cfg = virObjectNew(virBhyveDriverConfigClass)))
        return NULL;

    if (privileged) {
        cfg->configBaseDir = g_strdup(SYSCONFDIR "/libvirt");

        cfg->firmwareDir = g_strdup(DATADIR "/uefi-firmware");
        cfg->libDir = g_strdup_printf("%s/lib/libvirt/bhyve", LOCALSTATEDIR);
        cfg->nvramDir = g_strdup_printf("%s/nvram", cfg->libDir);

        cfg->ubootPath = g_strdup(DATADIR "/u-boot/u-boot-bhyve-arm64/u-boot.bin");

        cfg->configDir = g_strdup_printf("%s/bhyve", cfg->configBaseDir);
        cfg->autostartDir = g_strdup_printf("%s/bhyve/autostart", cfg->configBaseDir);
        cfg->stateDir = g_strdup_printf("%s/libvirt/bhyve", RUNSTATEDIR);
        cfg->bhyveRunDir = g_strdup(RUNSTATEDIR "/bhyve");
        cfg->logDir = g_strdup_printf("%s/log/libvirt/bhyve", LOCALSTATEDIR);
    } else {
        g_autofree char *rundir = NULL;
        g_autofree char *cachedir = NULL;

        cfg->configBaseDir = virGetUserConfigDirectory();

        cachedir = virGetUserCacheDirectory();
        rundir = virGetUserRuntimeDirectory();

        cfg->firmwareDir = g_strdup(DATADIR "/uefi-firmware");
        cfg->libDir = g_strdup_printf("%s/bhyve/lib", cfg->configBaseDir);
        cfg->nvramDir = g_strdup_printf("%s/bhyve/nvram", cfg->configBaseDir);

        cfg->ubootPath = g_strdup(DATADIR "/u-boot/u-boot-bhyve-arm64/u-boot.bin");

        cfg->configDir = g_strdup_printf("%s/bhyve", cfg->configBaseDir);
        cfg->autostartDir = g_strdup_printf("%s/bhyve/autostart", cfg->configBaseDir);
        cfg->stateDir = g_strdup_printf("%s/bhyve/run", rundir);
        cfg->bhyveRunDir = g_strdup(cfg->stateDir);
        cfg->logDir = g_strdup_printf("%s/bhyve/log", cachedir);
    }

    cfg->snapshotDir = g_build_filename(cfg->stateDir, "snapshot", NULL);

    cfg->bhyveloadTimeout = 300;
    cfg->bhyveloadTimeoutKill = 15;

    return cfg;
}

int
virBhyveLoadDriverConfig(struct _virBhyveDriverConfig *cfg,
                         const char *filename)
{
    g_autoptr(virConf) conf = NULL;

    if (access(filename, R_OK) == -1) {
        VIR_INFO("Could not read bhyve config file %s", filename);
        return 0;
    }

    if (!(conf = virConfReadFile(filename, 0)))
        return -1;

    if (virConfGetValueString(conf, "firmware_dir",
                              &cfg->firmwareDir) < 0)
        return -1;

    if (virConfGetValueString(conf, "uboot_path",
                              &cfg->ubootPath) < 0)
        return -1;

    if (virConfGetValueInt(conf, "bhyveload_timeout",
                           &cfg->bhyveloadTimeout) < 0)
        return -1;

    if (virConfGetValueInt(conf, "bhyveload_timeout_kill",
                           &cfg->bhyveloadTimeoutKill) < 0)
        return -1;

    return 0;
}

struct _virBhyveDriverConfig *
virBhyveDriverGetConfig(struct _bhyveConn *driver)
{
    VIR_LOCK_GUARD lock = virLockGuardLock(&driver->lock);
    return virObjectRef(driver->config);
}

static void
virBhyveDriverConfigDispose(void *obj)
{
    struct _virBhyveDriverConfig *cfg = obj;

    g_free(cfg->autostartDir);
    g_free(cfg->configBaseDir);
    g_free(cfg->configDir);
    g_free(cfg->firmwareDir);
    g_free(cfg->libDir);
    g_free(cfg->logDir);
    g_free(cfg->nvramDir);
    g_free(cfg->stateDir);
    g_free(cfg->snapshotDir);
    g_free(cfg->bhyveRunDir);

    g_free(cfg->ubootPath);
}

void
bhyveDomainCmdlineDefFree(bhyveDomainCmdlineDef *def)
{
    size_t i;

    if (!def)
        return;

    for (i = 0; i < def->num_args; i++)
        g_free(def->args[i]);

    g_free(def->args);
    g_free(def);
}
