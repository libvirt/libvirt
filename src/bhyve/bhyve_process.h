/*
 * bhyve_process.h: bhyve process management
 *
 * Copyright (C) 2014 Roman Bogorodskiy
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

#pragma once

#include "bhyve_utils.h"

int
bhyvePrepareNVRAM(bhyveConn *driver,
                  virDomainDef *def);

int
bhyveProcessPrepareDomain(bhyveConn *driver,
                          virDomainObj *vm,
                          unsigned int flags);
int
bhyveProcessPrepareHost(bhyveConn *driver,
                        virDomainDef *def,
                        unsigned int flags);

int virBhyveProcessStart(bhyveConn *driver,
                         virConnectPtr conn,
                         virDomainObj *vm,
                         virDomainRunningReason reason,
                         unsigned int flags);

int virBhyveProcessStop(struct _bhyveConn *driver,
                        virDomainObj *vm,
                        virDomainShutoffReason reason,
                        bool forceCleanup);

int virBhyveProcessSuspend(struct _bhyveConn *driver,
                           virDomainObj *vm);

int virBhyveProcessRestart(struct _bhyveConn *driver,
                           virDomainObj *vm);

int virBhyveProcessReset(struct _bhyveConn *driver,
                         virDomainObj *vm);

int virBhyveProcessResume(struct _bhyveConn *driver,
                          virDomainObj *vm);

int virBhyveProcessShutdown(virDomainObj *vm);

pid_t virBhyveProcessGetBhyvePid(virDomainObj *vm);

int virBhyveGetDomainTotalCpuStats(virDomainObj *vm,
                                   unsigned long long *cpustats);

void virBhyveProcessReconnectAll(struct _bhyveConn *driver);

int bhyveConnectAgent(struct _bhyveConn *driver, virDomainObj *vm);

virDomainChrDef *bhyveFindAgentConfig(virDomainDef *def);

typedef enum {
    VIR_BHYVE_PROCESS_START_AUTODESTROY = 1 << 0,
} bhyveProcessStartFlags;
