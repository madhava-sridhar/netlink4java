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
import com.network.netlink.facade.networking.EthtoolManager;
import com.network.netlink.facade.networking.NftablesManager;
import com.network.netlink.facade.networking.OpenVSwitchManager;
import com.network.netlink.facade.networking.PsampleManager;
import com.network.netlink.facade.networking.RouteManager;
import com.network.netlink.facade.system.AuditManager;
import com.network.netlink.facade.system.TaskStatsManager;
import com.network.netlink.facade.system.UeventManager;
import com.network.netlink.protocol.generic.GenlController;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.util.Result;
import java.util.ArrayList;
import java.util.List;

/**
 * Unified {@link AutoCloseable} facade container coordinating multiple Linux Netlink subsystem
 * managers with atomic startup rollback and deterministic teardown.
 *
 * <p><b>Linux context:</b> Applications managing a Linux host often need several independent
 * {@code AF_NETLINK} sockets simultaneously—such as {@code NETLINK_ROUTE} for links/IPs/routes/TC,
 * {@code NETLINK_NETFILTER} for {@code nftables}, {@code NETLINK_AUDIT} for audit records,
 * {@code NETLINK_KOBJECT_UEVENT} for device hotplug events, and {@code NETLINK_GENERIC} sockets
 * for {@code nlctrl}, {@code TASKSTATS}, {@code ethtool}, {@code psample}, and Open vSwitch.
 * Opening them individually risks leaking already-opened kernel file descriptors when a later
 * socket fails (for example due to missing capabilities or running on a non-Linux OS).
 *
 * <p><b>What this container does:</b>
 * <ul>
 *   <li>Validates upfront that the JVM is running on Linux (failing fast with
 *       {@link Result.Failure} on non-Linux systems).</li>
 *   <li>Provides quick presets ({@link #openNetworkingOnly()} and {@link #openAll(short)}) as well
 *       as a composable {@link #builder()} allowing callers to opt into any subset of
 *       {@link RouteManager}, {@link NftablesManager}, {@link EthtoolManager},
 *       {@link PsampleManager}, {@link OpenVSwitchManager}, {@link GenlController},
 *       {@link AuditManager}, {@link TaskStatsManager}, and {@link UeventManager}.</li>
 *   <li>Automatically rolls back (closes) every already-opened manager if any subsequent open
 *       fails, and closes all active managers in reverse order on {@link #close()}.</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * Result<NetlinkSystem, String> sysRes = NetlinkSystem.builder()
 *     .withRoutes()
 *     .withNftables()
 *     .withGenlController()
 *     .open();
 * if (sysRes instanceof Result.Success<NetlinkSystem, String>(var sys)) {
 *     try (sys) {
 *         sys.routes().setInterfaceUp(2, true);
 *         sys.nftables().createTable(NftablesManager.NFPROTO_INET, "filter");
 *     }
 * }
 * }</pre>
 */
public final class NetlinkSystem implements AutoCloseable {

    private final RouteManager routes;
    private final NftablesManager nftables;
    private final EthtoolManager ethtool;
    private final PsampleManager psample;
    private final OpenVSwitchManager openVSwitch;
    private final GenlController genlController;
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
        this(routes, nftables, null, null, null, null, system);
    }

    NetlinkSystem(
        RouteManager routes,
        NftablesManager nftables,
        EthtoolManager ethtool,
        PsampleManager psample,
        OpenVSwitchManager openVSwitch,
        GenlController genlController,
        SystemDomain system
    ) {
        this.routes = routes;
        this.nftables = nftables;
        this.ethtool = ethtool;
        this.psample = psample;
        this.openVSwitch = openVSwitch;
        this.genlController = genlController;
        this.system = system;
    }

    /** Creates a composable builder to open any desired subset of Netlink managers atomically. */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Composable builder for opening an arbitrary subset of Netlink managers with atomic rollback
     * on partial startup failure.
     */
    public static final class Builder {
        private boolean enableRoutes;
        private boolean enableNftables;
        private boolean enableAudit;
        private boolean auditReadOnly;
        private boolean enableUevents;
        private int ueventGroups = UeventManager.UDEV_MONITOR_KERNEL;
        private boolean enableGenlController;
        private Short taskStatsFamilyId;
        private GenlFamilySpec taskStatsSpec;
        private GenlFamilySpec ethtoolSpec;
        private GenlFamilySpec psampleSpec;
        private GenlFamilySpec ovsSpec;

        private Builder() {}

        public Builder withRoutes() {
            this.enableRoutes = true;
            return this;
        }

        public Builder withNftables() {
            this.enableNftables = true;
            return this;
        }

        public Builder withAudit() {
            this.enableAudit = true;
            this.auditReadOnly = false;
            return this;
        }

        public Builder withAuditReadOnly() {
            this.enableAudit = true;
            this.auditReadOnly = true;
            return this;
        }

        public Builder withUevents() {
            return withUevents(UeventManager.UDEV_MONITOR_KERNEL);
        }

        public Builder withUevents(int multicastGroups) {
            this.enableUevents = true;
            this.ueventGroups = multicastGroups;
            return this;
        }

        public Builder withGenlController() {
            this.enableGenlController = true;
            return this;
        }

        public Builder withTaskStats(short familyId) {
            this.taskStatsFamilyId = familyId;
            this.taskStatsSpec = null;
            return this;
        }

        public Builder withTaskStats(GenlFamilySpec spec) {
            this.taskStatsSpec = spec;
            this.taskStatsFamilyId = null;
            return this;
        }

        public Builder withEthtool(GenlFamilySpec spec) {
            this.ethtoolSpec = spec;
            return this;
        }

        public Builder withPsample(GenlFamilySpec spec) {
            this.psampleSpec = spec;
            return this;
        }

        public Builder withOpenVSwitch(GenlFamilySpec spec) {
            this.ovsSpec = spec;
            return this;
        }

        public Result<NetlinkSystem, String> open() {
            if (taskStatsFamilyId != null && taskStatsFamilyId <= 0) {
                return Result.failure("Resolved TASKSTATS family ID must be positive: " + taskStatsFamilyId);
            }
            if (!enableRoutes && !enableNftables && !enableAudit && !enableUevents && !enableGenlController
                && taskStatsFamilyId == null && taskStatsSpec == null
                && ethtoolSpec == null && psampleSpec == null && ovsSpec == null) {
                return Result.failure("NetlinkSystem.Builder requires at least one manager to be enabled");
            }
            Result<Void, String> osCheck = NetlinkConstants.requireLinux();
            if (osCheck instanceof Result.Failure<Void, String>(var osErr)) {
                return Result.failure(osErr);
            }

            List<AutoCloseable> opened = new ArrayList<>();
            RouteManager routeMgr = null;
            NftablesManager nftMgr = null;
            EthtoolManager ethMgr = null;
            PsampleManager psampleMgr = null;
            OpenVSwitchManager ovsMgr = null;
            GenlController ctrlMgr = null;
            AuditManager auditMgr = null;
            TaskStatsManager tsMgr = null;
            UeventManager ueventMgr = null;

            if (enableRoutes) {
                Result<RouteManager, String> res = RouteManager.open();
                if (res instanceof Result.Failure<RouteManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening RouteManager: " + err);
                }
                routeMgr = res.getOrThrow();
                opened.add(routeMgr);
            }
            if (enableNftables) {
                Result<NftablesManager, String> res = NftablesManager.open();
                if (res instanceof Result.Failure<NftablesManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening NftablesManager: " + err);
                }
                nftMgr = res.getOrThrow();
                opened.add(nftMgr);
            }
            if (ethtoolSpec != null) {
                Result<EthtoolManager, String> res = EthtoolManager.open(ethtoolSpec);
                if (res instanceof Result.Failure<EthtoolManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening EthtoolManager: " + err);
                }
                ethMgr = res.getOrThrow();
                opened.add(ethMgr);
            }
            if (psampleSpec != null) {
                Result<PsampleManager, String> res = PsampleManager.open(psampleSpec);
                if (res instanceof Result.Failure<PsampleManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening PsampleManager: " + err);
                }
                psampleMgr = res.getOrThrow();
                opened.add(psampleMgr);
            }
            if (ovsSpec != null) {
                Result<OpenVSwitchManager, String> res = OpenVSwitchManager.open(ovsSpec);
                if (res instanceof Result.Failure<OpenVSwitchManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening OpenVSwitchManager: " + err);
                }
                ovsMgr = res.getOrThrow();
                opened.add(ovsMgr);
            }
            if (enableGenlController) {
                Result<GenlController, String> res = GenlController.open();
                if (res instanceof Result.Failure<GenlController, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening GenlController: " + err);
                }
                ctrlMgr = res.getOrThrow();
                opened.add(ctrlMgr);
            }
            if (enableAudit) {
                Result<AuditManager, String> res = auditReadOnly ? AuditManager.openReadOnly() : AuditManager.open();
                if (res instanceof Result.Failure<AuditManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening AuditManager: " + err);
                }
                auditMgr = res.getOrThrow();
                opened.add(auditMgr);
            }
            if (taskStatsSpec != null || taskStatsFamilyId != null) {
                Result<TaskStatsManager, String> res = taskStatsSpec != null
                    ? TaskStatsManager.open(taskStatsSpec)
                    : TaskStatsManager.open(taskStatsFamilyId);
                if (res instanceof Result.Failure<TaskStatsManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening TaskStatsManager: " + err);
                }
                tsMgr = res.getOrThrow();
                opened.add(tsMgr);
            }
            if (enableUevents) {
                Result<UeventManager, String> res = UeventManager.open(ueventGroups);
                if (res instanceof Result.Failure<UeventManager, String>(var err)) {
                    rollback(opened);
                    return Result.failure("NetlinkSystem failed opening UeventManager: " + err);
                }
                ueventMgr = res.getOrThrow();
                opened.add(ueventMgr);
            }

            SystemDomain domain = (auditMgr != null || tsMgr != null || ueventMgr != null)
                ? new SystemDomain(auditMgr, tsMgr, ueventMgr)
                : null;
            return Result.success(new NetlinkSystem(
                routeMgr, nftMgr, ethMgr, psampleMgr, ovsMgr, ctrlMgr, domain
            ));
        }
    }

    /**
     * Opens all networking and system managers (using the resolved Generic Netlink family ID
     * for TASKSTATS). Any manager opened before a failure is closed automatically.
     */
    public static Result<NetlinkSystem, String> openAll(short taskStatsFamilyId) {
        return builder()
            .withRoutes()
            .withNftables()
            .withAudit()
            .withTaskStats(taskStatsFamilyId)
            .withUevents()
            .open();
    }

    /**
     * Opens only the networking managers (RouteManager and NftablesManager) so callers
     * that do not need system telemetry or elevated audit/uevent sockets can start cleanly.
     */
    public static Result<NetlinkSystem, String> openNetworkingOnly() {
        return builder()
            .withRoutes()
            .withNftables()
            .open();
    }

    public RouteManager routes() {
        return routes;
    }

    public NftablesManager nftables() {
        return nftables;
    }

    public EthtoolManager ethtool() {
        return ethtool;
    }

    public PsampleManager psample() {
        return psample;
    }

    public OpenVSwitchManager openVSwitch() {
        return openVSwitch;
    }

    public GenlController genlController() {
        return genlController;
    }

    public SystemDomain system() {
        return system;
    }

    @Override
    public void close() {
        if (system != null) {
            system.closeAll();
        }
        closeQuietly(genlController);
        closeQuietly(openVSwitch);
        closeQuietly(psample);
        closeQuietly(ethtool);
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
