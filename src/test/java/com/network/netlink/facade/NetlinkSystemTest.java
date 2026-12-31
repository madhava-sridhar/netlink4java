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
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.facade.networking.NftablesManager;
import com.network.netlink.facade.networking.RouteManager;
import com.network.netlink.facade.system.AuditManager;
import com.network.netlink.facade.system.TaskStatsManager;
import com.network.netlink.facade.system.UeventManager;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.reflect.Constructor;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkSystemTest {

    private static <T> T newWithNullSocket(Class<T> type) throws Exception {
        Constructor<T> ctor = type.getDeclaredConstructor(NetlinkSocket.class);
        ctor.setAccessible(true);
        return ctor.newInstance(new Object[] { null });
    }

    private static TaskStatsManager newOfflineTaskStatsManager() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(TaskStatsManager.TASKSTATS_GENL_NAME, (short) 20, (byte) 1, Map.of());
        Constructor<GenericNetlinkManager> genlCtor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        genlCtor.setAccessible(true);
        Constructor<TaskStatsManager> tsCtor =
            TaskStatsManager.class.getDeclaredConstructor(GenericNetlinkManager.class);
        tsCtor.setAccessible(true);
        return tsCtor.newInstance(genlCtor.newInstance(spec, null));
    }

    @Test
    @DisplayName("should expose managers and close cleanly with or without SystemDomain")
    void shouldExposeManagersAndCloseCleanly() throws Exception {
        RouteManager routeManager = newWithNullSocket(RouteManager.class);
        NftablesManager nftablesManager = newWithNullSocket(NftablesManager.class);

        try (NetlinkSystem networkingOnly = new NetlinkSystem(routeManager, nftablesManager, null)) {
            assertSame(routeManager, networkingOnly.routes());
            assertSame(nftablesManager, networkingOnly.nftables());
            assertNull(networkingOnly.system());
        }

        AuditManager auditManager = newWithNullSocket(AuditManager.class);
        TaskStatsManager taskStatsManager = newOfflineTaskStatsManager();
        UeventManager ueventManager = newWithNullSocket(UeventManager.class);
        NetlinkSystem.SystemDomain domain =
            new NetlinkSystem.SystemDomain(auditManager, taskStatsManager, ueventManager);

        try (NetlinkSystem full = new NetlinkSystem(routeManager, nftablesManager, domain)) {
            assertSame(routeManager, full.routes());
            assertSame(nftablesManager, full.nftables());
            assertSame(domain, full.system());
            assertSame(auditManager, full.system().audit());
            assertSame(taskStatsManager, full.system().taskStats());
            assertSame(ueventManager, full.system().uevents());
        }

        assertDoesNotThrow(() -> new NetlinkSystem.SystemDomain(null, null, null).closeAll());
    }

    @Test
    @DisplayName("should fail openAll and builder cleanly for invalid configurations")
    void shouldRejectInvalidTaskStatsFamilyIdUpfront() {
        assertTrue(NetlinkSystem.openAll((short) 0).isFailure());
        assertTrue(NetlinkSystem.openAll((short) -5).isFailure());
        assertTrue(NetlinkSystem.builder().open().isFailure());
        assertTrue(NetlinkSystem.builder().withTaskStats((short) 0).open().isFailure());
    }

    @Test
    @DisplayName("should expose extended Generic Netlink managers and close cleanly")
    void shouldExposeExtendedManagersAndCloseCleanly() throws Exception {
        RouteManager routeManager = newWithNullSocket(RouteManager.class);
        NftablesManager nftablesManager = newWithNullSocket(NftablesManager.class);
        GenlFamilySpec ethSpec = new GenlFamilySpec("ethtool", (short) 24, (byte) 1, Map.of("monitor", 2));
        GenlFamilySpec psSpec = new GenlFamilySpec("psample", (short) 28, (byte) 1, Map.of("packets", 1));
        GenlFamilySpec ovsSpec = new GenlFamilySpec("ovs_flow", (short) 31, (byte) 1, Map.of("ovs_flow", 5));

        Constructor<GenericNetlinkManager> genlCtor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        genlCtor.setAccessible(true);

        var ethCtor = com.network.netlink.facade.networking.EthtoolManager.class
            .getDeclaredConstructor(GenericNetlinkManager.class);
        ethCtor.setAccessible(true);
        var ethtool = ethCtor.newInstance(genlCtor.newInstance(ethSpec, null));

        var psCtor = com.network.netlink.facade.networking.PsampleManager.class
            .getDeclaredConstructor(GenericNetlinkManager.class);
        psCtor.setAccessible(true);
        var psample = psCtor.newInstance(genlCtor.newInstance(psSpec, null));

        var ovsCtor = com.network.netlink.facade.networking.OpenVSwitchManager.class
            .getDeclaredConstructor(GenericNetlinkManager.class);
        ovsCtor.setAccessible(true);
        var ovs = ovsCtor.newInstance(genlCtor.newInstance(ovsSpec, null));

        try (NetlinkSystem sys = new NetlinkSystem(routeManager, nftablesManager, ethtool, psample, ovs, null, null)) {
            assertSame(routeManager, sys.routes());
            assertSame(nftablesManager, sys.nftables());
            assertSame(ethtool, sys.ethtool());
            assertSame(psample, sys.psample());
            assertSame(ovs, sys.openVSwitch());
            assertNull(sys.genlController());
            assertNull(sys.system());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open networking-only NetlinkSystem on Linux")
    void shouldOpenNetworkingOnlyOnLinux() {
        Result<NetlinkSystem, String> netOnlyRes = NetlinkSystem.openNetworkingOnly();
        assertTrue(netOnlyRes.isSuccess(), () -> "Networking sockets failed: " + netOnlyRes);
        try (NetlinkSystem sys = netOnlyRes.getOrThrow()) {
            assertNotNull(sys.routes());
            assertNotNull(sys.nftables());
            assertNull(sys.system());
        }
    }

    @Test
    @DisabledOnOs(OS.LINUX)
    @DisplayName("should fail openAll and openNetworkingOnly with unsupported OS error on non-Linux OS")
    void shouldFailCleanlyOnNonLinuxOs() {
        Result<NetlinkSystem, String> netOnly = NetlinkSystem.openNetworkingOnly();
        assertTrue(netOnly.isFailure());
        if (netOnly instanceof Result.Failure<NetlinkSystem, String>(var err)) {
            assertTrue(err.contains("Linux"), "Expected Linux mention: " + err);
            assertTrue(err.contains(NetlinkConstants.currentOsName()), "Expected OS name: " + err);
        }

        Result<NetlinkSystem, String> full = NetlinkSystem.openAll((short) 20);
        assertTrue(full.isFailure());
        if (full instanceof Result.Failure<NetlinkSystem, String>(var err)) {
            assertTrue(err.contains("Linux"), "Expected Linux mention: " + err);
            assertTrue(err.contains(NetlinkConstants.currentOsName()), "Expected OS name: " + err);
        }
    }
}
