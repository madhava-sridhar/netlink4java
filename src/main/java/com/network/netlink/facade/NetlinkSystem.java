/*
 * Copyright 2026 Madhava Sridhar
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.network.netlink.facade;

import com.network.netlink.core.NetlinkConstants;
import com.network.netlink.util.Result;
import com.network.netlink.facade.networking.NftablesManager;
import com.network.netlink.facade.networking.RouteManager;
import com.network.netlink.facade.system.AuditManager;
import com.network.netlink.facade.system.TaskStatsManager;
import com.network.netlink.facade.system.UeventManager;
import java.util.ArrayList;
import java.util.List;

public final class NetlinkSystem implements AutoCloseable {

    private final RouteManager routes;
    private final NftablesManager nftables;
    private final SystemDomain system;

    public record SystemDomain(
        AuditManager audit,
        TaskStatsManager taskStats,
        UeventManager uevents
    ) {
        public void closeAll() {
            closeQuietly(uevents);
            closeQuietly(taskStats);
            closeQuietly(audit);
        }
    }

    NetlinkSystem(RouteManager routes, NftablesManager nftables, SystemDomain system) {
        this.routes = routes;
        this.nftables = nftables;
        this.system = system;
    }

    /**
     * Opens all networking and system managers (using the resolved Generic Netlink family ID
     * for TASKSTATS). Any manager opened before a failure is closed automatically.
     */
    public static Result<NetlinkSystem, String> openAll(short taskStatsFamilyId) {
        if (taskStatsFamilyId <= 0) {
            return Result.failure("Resolved TASKSTATS family ID must be positive: " + taskStatsFamilyId);
        }
        Result<Void, String> osCheck = NetlinkConstants.requireLinux();
        if (osCheck instanceof Result.Failure<Void, String>(var osErr)) {
            return Result.failure(osErr);
        }

        List<AutoCloseable> opened = new ArrayList<>();

        Result<RouteManager, String> routeRes = RouteManager.open();
        if (routeRes instanceof Result.Failure<RouteManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening RouteManager: " + err);
        }
        RouteManager routeMgr = routeRes.getOrThrow();
        opened.add(routeMgr);

        Result<NftablesManager, String> nftRes = NftablesManager.open();
        if (nftRes instanceof Result.Failure<NftablesManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening NftablesManager: " + err);
        }
        NftablesManager nftMgr = nftRes.getOrThrow();
        opened.add(nftMgr);

        Result<AuditManager, String> auditRes = AuditManager.open();
        if (auditRes instanceof Result.Failure<AuditManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening AuditManager: " + err);
        }
        AuditManager auditMgr = auditRes.getOrThrow();
        opened.add(auditMgr);

        Result<TaskStatsManager, String> taskRes = TaskStatsManager.open(taskStatsFamilyId);
        if (taskRes instanceof Result.Failure<TaskStatsManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening TaskStatsManager: " + err);
        }
        TaskStatsManager taskMgr = taskRes.getOrThrow();
        opened.add(taskMgr);

        Result<UeventManager, String> ueventRes = UeventManager.open();
        if (ueventRes instanceof Result.Failure<UeventManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening UeventManager: " + err);
        }
        UeventManager ueventMgr = ueventRes.getOrThrow();
        opened.add(ueventMgr);

        return Result.success(new NetlinkSystem(
            routeMgr,
            nftMgr,
            new SystemDomain(auditMgr, taskMgr, ueventMgr)
        ));
    }

    /**
     * Opens only the networking managers (RouteManager and NftablesManager) so callers
     * that do not need system telemetry or elevated audit/uevent sockets can start cleanly.
     */
    public static Result<NetlinkSystem, String> openNetworkingOnly() {
        Result<Void, String> osCheck = NetlinkConstants.requireLinux();
        if (osCheck instanceof Result.Failure<Void, String>(var osErr)) {
            return Result.failure(osErr);
        }
        List<AutoCloseable> opened = new ArrayList<>();

        Result<RouteManager, String> routeRes = RouteManager.open();
        if (routeRes instanceof Result.Failure<RouteManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening RouteManager: " + err);
        }
        RouteManager routeMgr = routeRes.getOrThrow();
        opened.add(routeMgr);

        Result<NftablesManager, String> nftRes = NftablesManager.open();
        if (nftRes instanceof Result.Failure<NftablesManager, String>(var err)) {
            rollback(opened);
            return Result.failure("NetlinkSystem failed opening NftablesManager: " + err);
        }
        NftablesManager nftMgr = nftRes.getOrThrow();
        opened.add(nftMgr);

        return Result.success(new NetlinkSystem(routeMgr, nftMgr, null));
    }

    public RouteManager routes() {
        return routes;
    }

    public NftablesManager nftables() {
        return nftables;
    }

    public SystemDomain system() {
        return system;
    }

    @Override
    public void close() {
        if (system != null) {
            system.closeAll();
        }
        closeQuietly(nftables);
        closeQuietly(routes);
    }

    private static void rollback(List<AutoCloseable> opened) {
        for (int i = opened.size() - 1; i >= 0; i--) {
            closeQuietly(opened.get(i));
        }
    }

    private static void closeQuietly(AutoCloseable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
            }
        }
    }
}
