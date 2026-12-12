/*
 * bhyve_capabilities.c: bhyve capabilities module
 *
 * Copyright (C) 2014 Roman Bogorodskiy
 * Copyright (C) 2014 Semihalf
 * Copyright (C) 2020 Fabian Freyer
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
#include <sys/utsname.h>
#include <dirent.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#include "viralloc.h"
#include "virfile.h"
#include "virlog.h"
#include "virstring.h"
#include "cpu/cpu.h"
#include "domain_conf.h"
#include "vircommand.h"
#include "bhyve_capabilities.h"
#include "bhyve_conf.h"

#define VIR_FROM_THIS   VIR_FROM_BHYVE

VIR_LOG_INIT("bhyve.bhyve_capabilities");


void
virBhyveCapsSet(virBitmap *caps,
                virBhyveCapsFlags flag)
{
    ignore_value(virBitmapSetBit(caps, flag));
}


void
virBhyveCapsClear(virBitmap *caps,
                  virBhyveCapsFlags flag)
{
    ignore_value(virBitmapClearBit(caps, flag));
}


bool
virBhyveCapsGet(virBitmap *caps,
                virBhyveCapsFlags flag)
{
    return caps && virBitmapIsBitSet(caps, flag);
}


virCaps *
virBhyveCapsBuild(void)
{
    virCaps *caps;
    virCapsGuest *guest;
    virArch hostarch = virArchFromHost();
    g_autofree char *binary = virFindFileInPath("bhyve");

    if ((caps = virCapabilitiesNew(hostarch,
                                   false, false)) == NULL)
        return NULL;

    guest = virCapabilitiesAddGuest(caps, VIR_DOMAIN_OSTYPE_HVM,
                                    hostarch, binary ? binary : "/usr/sbin/bhyve",
                                    NULL, 0, NULL);

    virCapabilitiesAddGuestDomain(guest, VIR_DOMAIN_VIRT_BHYVE,
                                  NULL, NULL, 0, NULL);

    if (!(caps->host.cpu = virCPUProbeHost(caps->host.arch)))
        VIR_WARN("Failed to get host CPU");

    return caps;
}

int
virBhyveDomainCapsFill(virDomainCaps *caps,
                       virBitmap *bhyvecaps,
                       virDomainCapsStringValues *firmwares)
{
    caps->disk.supported = VIR_TRISTATE_BOOL_YES;
    caps->disk.diskDevice.report = true;
    caps->disk.bus.report = true;
    caps->disk.model.report = true;
    VIR_DOMAIN_CAPS_ENUM_SET(caps->disk.diskDevice,
                             VIR_DOMAIN_DISK_DEVICE_DISK,
                             VIR_DOMAIN_DISK_DEVICE_CDROM);

    VIR_DOMAIN_CAPS_ENUM_SET(caps->disk.bus,
                             VIR_DOMAIN_DISK_BUS_SATA,
                             VIR_DOMAIN_DISK_BUS_VIRTIO);

    caps->os.supported = VIR_TRISTATE_BOOL_YES;

    caps->os.loader.supported = VIR_TRISTATE_BOOL_NO;
    if (virBhyveCapsGet(bhyvecaps, BHYVE_CAP_LPC_BOOTROM)) {
        caps->os.loader.type.report = true;
        caps->os.loader.readonly.report = true;
        caps->os.loader.supported = VIR_TRISTATE_BOOL_YES;
        VIR_DOMAIN_CAPS_ENUM_SET(caps->os.loader.type,
                                 VIR_DOMAIN_LOADER_TYPE_PFLASH);
        VIR_DOMAIN_CAPS_ENUM_SET(caps->os.loader.readonly,
                                 VIR_TRISTATE_BOOL_YES);

        caps->os.loader.values.values = firmwares->values;
        caps->os.loader.values.nvalues = firmwares->nvalues;
    }


    caps->graphics.supported = VIR_TRISTATE_BOOL_NO;
    caps->video.supported = VIR_TRISTATE_BOOL_NO;
    if (virBhyveCapsGet(bhyvecaps, BHYVE_CAP_FBUF)) {
        caps->graphics.supported = VIR_TRISTATE_BOOL_YES;
        caps->graphics.type.report = true;
        caps->video.supported = VIR_TRISTATE_BOOL_YES;
        caps->video.modelType.report = true;
        VIR_DOMAIN_CAPS_ENUM_SET(caps->graphics.type, VIR_DOMAIN_GRAPHICS_TYPE_VNC);
        VIR_DOMAIN_CAPS_ENUM_SET(caps->video.modelType, VIR_DOMAIN_VIDEO_TYPE_GOP);
    }

    if (virBhyveCapsGet(bhyvecaps, BHYVE_CAP_VIRTIO_RND)) {
        caps->rng.supported = VIR_TRISTATE_BOOL_YES;
        caps->rng.model.report = true;
        caps->rng.backendModel.report = true;

        VIR_DOMAIN_CAPS_ENUM_SET(caps->rng.model, VIR_DOMAIN_RNG_MODEL_VIRTIO);
        VIR_DOMAIN_CAPS_ENUM_SET(caps->rng.backendModel,
                                 VIR_DOMAIN_RNG_BACKEND_RANDOM);
    }
    if (virBhyveCapsGet(bhyvecaps, BHYVE_CAP_LPC_TPM)) {
        caps->tpm.supported = VIR_TRISTATE_BOOL_YES;
        caps->tpm.model.report = true;
        caps->tpm.backendModel.report = true;

        VIR_DOMAIN_CAPS_ENUM_SET(caps->tpm.model,
                                 VIR_DOMAIN_TPM_MODEL_CRB);
        VIR_DOMAIN_CAPS_ENUM_SET(caps->tpm.backendModel,
                                 VIR_DOMAIN_TPM_TYPE_EXTERNAL);
    }

    caps->hostdev.supported = VIR_TRISTATE_BOOL_YES;
    caps->features[VIR_DOMAIN_CAPS_FEATURE_IOTHREADS] = VIR_TRISTATE_BOOL_NO;
    caps->features[VIR_DOMAIN_CAPS_FEATURE_VMCOREINFO] = VIR_TRISTATE_BOOL_NO;
    caps->features[VIR_DOMAIN_CAPS_FEATURE_GENID] = VIR_TRISTATE_BOOL_NO;
    caps->gic.supported = VIR_TRISTATE_BOOL_NO;

    caps->console.supported = VIR_TRISTATE_BOOL_YES;
    caps->console.type.report = true;
    VIR_DOMAIN_CAPS_ENUM_SET(caps->console.type,
                             VIR_DOMAIN_CHR_TYPE_NMDM,
                             VIR_DOMAIN_CHR_TYPE_TCP);

    caps->sound.supported = VIR_TRISTATE_BOOL_NO;
    if (virBhyveCapsGet(bhyvecaps, BHYVE_CAP_SOUND_HDA)) {
        caps->sound.supported = VIR_TRISTATE_BOOL_YES;
        caps->sound.model.report = true;

        VIR_DOMAIN_CAPS_ENUM_SET(caps->sound.model,
                                 VIR_DOMAIN_SOUND_MODEL_ICH7);
    }

    return 0;
}


virDomainCaps *
virBhyveDomainCapsBuild(struct _bhyveConn *conn,
                        const char *emulatorbin,
                        const char *machine,
                        virArch arch,
                        virDomainVirtType virttype)
{
    virDomainCaps *caps = NULL;
    g_autoptr(virBitmap) bhyve_caps = NULL;
    g_autoptr(DIR) dir = NULL;
    struct dirent *entry;
    size_t firmwares_alloc = 0;
    struct _virBhyveDriverConfig *cfg = virBhyveDriverGetConfig(conn);
    const char *firmware_dir = cfg->firmwareDir;
    virDomainCapsStringValues *firmwares = NULL;

    if (!(caps = virDomainCapsNew(emulatorbin, machine, arch, virttype)))
        goto cleanup;

    if (virBhyveProbeCaps(&bhyve_caps)) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("failed probing capabilities"));
        goto cleanup;
    }

    firmwares = g_new0(virDomainCapsStringValues, 1);

    if (virDirOpenIfExists(&dir, firmware_dir) > 0) {
        while ((virDirRead(dir, &entry, firmware_dir)) > 0) {
            VIR_RESIZE_N(firmwares->values, firmwares_alloc, firmwares->nvalues, 1);
            firmwares->values[firmwares->nvalues] = g_strdup_printf("%s/%s",
                                                    firmware_dir, entry->d_name);
            firmwares->nvalues++;
        }
    } else {
        VIR_WARN("Cannot open firmware directory %s", firmware_dir);
    }

    if (virBhyveDomainCapsFill(caps, bhyve_caps, firmwares) < 0)
        goto cleanup;

 cleanup:
    VIR_FREE(firmwares);
    virObjectUnref(cfg);
    return caps;
}

int
virBhyveProbeGrubCaps(virBhyveGrubCapsFlags *caps)
{
    g_autofree char *binary = NULL;
    g_autofree char *help = NULL;
    g_autoptr(virCommand) cmd = NULL;
    int exit;

    *caps = 0;

    binary = virFindFileInPath("grub-bhyve");
    if (!binary)
        return 0;

    cmd = virCommandNew(binary);
    virCommandAddArg(cmd, "--help");
    virCommandSetOutputBuffer(cmd, &help);
    if (virCommandRun(cmd, &exit) < 0)
        return -1;

    if (strstr(help, "--cons-dev") != NULL)
        *caps |= BHYVE_GRUB_CAP_CONSDEV;

    return 0;
}

static int
bhyveProbeCapsDeviceHelper(virBitmap *caps,
                           char *binary,
                           const char *bus,
                           const char *device,
                           const char *errormsg,
                           virBhyveCapsFlags flag)
{
    g_autofree char *error = NULL;
    g_autoptr(virCommand) cmd = NULL;
    int exit;

    cmd = virCommandNew(binary);
    virCommandAddArgList(cmd, bus, device, NULL);
    virCommandSetErrorBuffer(cmd, &error);
    if (virCommandRun(cmd, &exit) < 0)
        return -1;

    if (strstr(error, errormsg) == NULL)
        virBhyveCapsSet(caps, flag);

    return 0;
}

static int
bhyveProbeCapsFromHelp(virBitmap *caps, char *binary)
{
    g_autofree char *help = NULL;
    g_autoptr(virCommand) cmd = NULL;
    int exit;

    cmd = virCommandNew(binary);
    virCommandAddArg(cmd, "-h");
    virCommandSetErrorBuffer(cmd, &help);
    if (virCommandRun(cmd, &exit) < 0)
        return -1;

    if (strstr(help, "-u:") != NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_RTC_UTC);

    /* "-c vcpus" was there before CPU topology support was introduced,
     * then it became
     * "-c [[cpus=]numcpus][,sockets=n][,cores=n][,threads=n] */
    if (strstr(help, "-c vcpus") == NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_CPUTOPOLOGY);

    if (strstr(help, "-A:") != NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_ACPI);

    if (strstr(help, "-n:") != NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_NUMA);

    if (strstr(help, "-M:") != NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_MONITOR);

    return 0;
}

static int
bhyveFillCapForDevice(virBitmap *caps, const char *device)
{
   if (STREQ(device, "ahci"))
       virBhyveCapsSet(caps, BHYVE_CAP_AHCI32SLOT);
   else if (STREQ(device, "e1000"))
       virBhyveCapsSet(caps, BHYVE_CAP_NET_E1000);
   else if (STREQ(device, "fbuf"))
       virBhyveCapsSet(caps, BHYVE_CAP_FBUF);
   else if (STREQ(device, "hda"))
       virBhyveCapsSet(caps, BHYVE_CAP_SOUND_HDA);
   else if (STREQ(device, "nvme"))
       virBhyveCapsSet(caps, BHYVE_CAP_NVME);
   else if (STREQ(device, "virtio-9p"))
       virBhyveCapsSet(caps, BHYVE_CAP_VIRTIO_9P);
   else if (STREQ(device, "virtio-rnd"))
       virBhyveCapsSet(caps, BHYVE_CAP_VIRTIO_RND);
   else if (STREQ(device, "xhci"))
       virBhyveCapsSet(caps, BHYVE_CAP_XHCI);

   return 0;
}


static int
bhyveProbeCapsFromSHelp(virBitmap *caps, char *binary)
{
    g_autofree char *help = NULL;
    g_autoptr(virCommand) cmd = NULL;
    int exit;
    char *cur = NULL;
    char *saveptr = NULL;

    cmd = virCommandNew(binary);
    virCommandAddArgList(cmd, "-s", "help", NULL);
    virCommandSetOutputBuffer(cmd, &help);
    if (virCommandRun(cmd, &exit) < 0)
        return -1;

    cur = strtok_r(help, "\n", &saveptr);
    while (cur != NULL) {
        bhyveFillCapForDevice(caps, cur);
        cur = strtok_r(NULL, "\n", &saveptr);
    }

    return 0;
}

static int
bhyveProbeCapsLpcBootrom(virBitmap *caps, char *binary)
{
    return bhyveProbeCapsDeviceHelper(caps, binary,
                                      "-l",
                                      "bootrom",
                                      "bhyve: invalid lpc device configuration 'bootrom'",
                                      BHYVE_CAP_LPC_BOOTROM);
}


static int
bhyveProbeCapsVNCPassword(virBitmap *caps, char *binary)
{
    return bhyveProbeCapsDeviceHelper(caps, binary,
                                      "-s",
                                      "0,fbuf,password=",
                                      "Invalid fbuf emulation \"password\"",
                                      BHYVE_CAP_VNC_PASSWORD);
}


static int
bhyveProbeCapsLpcTpm(virBitmap *caps, char *binary)
{
    return bhyveProbeCapsDeviceHelper(caps, binary,
                                      "-l",
                                      "tpm",
                                      "bhyve: invalid lpc device configuration 'tpm'",
                                      BHYVE_CAP_LPC_TPM);
}


static void
bhyveProbeCapsRctl(virBitmap *caps)
{
    bool racct_enable;
    size_t racct_enable_len;
    g_autofree char *rctl = NULL;

    if (!(rctl = virFindFileInPath("rctl")))
        return;

    racct_enable_len = sizeof(racct_enable);
    if (sysctlbyname("kern.racct.enable", &racct_enable,
                     &racct_enable_len, NULL, 0) < 0)
        return;

    if (racct_enable)
        virBhyveCapsSet(caps, BHYVE_CAP_RCTL);

    return;
}

static int
bhyveProbeCapsBhyvectl(virBitmap *caps)
{
    g_autofree char *binary = virFindFileInPath("bhyvectl");
    g_autofree char *help = NULL;
    g_autoptr(virCommand) cmd = NULL;
    int exit;

    if (!binary)
        return 0;

    cmd = virCommandNew(binary);
    virCommandAddArg(cmd, "--help");
    virCommandSetErrorBuffer(cmd, &help);
    if (virCommandRun(cmd, &exit) < 0)
        return -1;

    if (strstr(help, "--get-vm-pid") != NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_GET_VMPID);

    if (strstr(help, "--suspend=") != NULL)
        virBhyveCapsSet(caps, BHYVE_CAP_SUSPEND_RESUME);

    return 0;
}

int
virBhyveProbeCaps(virBitmap **caps)
{
    g_autoptr(virBitmap) bitmap = virBitmapNew(BHYVE_CAP_LAST);
    char *binary;
    int ret = 0;

    binary = virFindFileInPath("bhyve");
    if (binary == NULL)
        goto out;

    if ((ret = bhyveProbeCapsFromHelp(bitmap, binary)))
        goto out;

    if ((ret = bhyveProbeCapsFromSHelp(bitmap, binary)))
        goto out;

    if ((ret = bhyveProbeCapsLpcBootrom(bitmap, binary)))
        goto out;

    if ((ret = bhyveProbeCapsVNCPassword(bitmap, binary)))
        goto out;

    if ((ret = bhyveProbeCapsBhyvectl(bitmap)))
        goto out;

    bhyveProbeCapsRctl(bitmap);

    if ((ret = bhyveProbeCapsLpcTpm(bitmap, binary)))
        goto out;

 out:
    if (ret == 0)
        *caps = g_steal_pointer(&bitmap);
    VIR_FREE(binary);
    return ret;
}
