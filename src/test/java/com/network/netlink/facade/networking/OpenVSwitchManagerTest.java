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

package com.network.netlink.facade.networking;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.reflect.Constructor;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OpenVSwitchManagerTest {

    private static GenericNetlinkManager newOfflineGenl(GenlFamilySpec spec) throws Exception {
        Constructor<GenericNetlinkManager> ctor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        ctor.setAccessible(true);
        return ctor.newInstance(spec, null);
    }

    @Test
    @DisplayName("should fail open cleanly on invalid family name or ID")
    void shouldFailOnInvalidSpec() {
        assertTrue(OpenVSwitchManager.open(" ", (short) 30, (byte) 1, Map.of()).isFailure());
        assertTrue(OpenVSwitchManager.open(OpenVSwitchManager.FAMILY_DATAPATH, (short) 0, (byte) 1, Map.of()).isFailure());
    }

    @Test
    @DisplayName("should build datapath, vport, and dump-flows Generic Netlink requests")
    void shouldBuildOvsRequests() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(
            OpenVSwitchManager.FAMILY_DATAPATH,
            (short) 30,
            (byte) 2,
            Map.of("ovs_datapath", 4)
        );
        try (OpenVSwitchManager manager = new OpenVSwitchManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            assertTrue(manager.buildGetDatapath(null, arena).isFailure());
            assertTrue(manager.buildGetDatapath(" ", arena).isFailure());
            assertTrue(manager.buildGetVportByName(null, arena).isFailure());
            assertTrue(manager.buildGetVportByName(" ", arena).isFailure());

            MemorySegment dpMsg = manager.buildGetDatapath(" ovs-system ", arena).getOrThrow();
            var parsedDp = NetlinkMessageParser.parseMessages(dpMsg, dpMsg.byteSize()).getOrThrow().getFirst();
            assertEquals((short) 30, parsedDp.type());
            assertEquals(OpenVSwitchManager.OVS_DP_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedDp.payload()));
            var dpAttrs = NetlinkMessageParser.parseAttributes(
                parsedDp.payload().asSlice(4, parsedDp.payload().byteSize() - 4)
            ).getOrThrow();
            assertEquals(OpenVSwitchManager.OVS_DP_ATTR_NAME, dpAttrs.getFirst().type());
            assertEquals("ovs-system", dpAttrs.getFirst().asCString());

            MemorySegment vportMsg = manager.buildGetVportByName(" br0 ", arena).getOrThrow();
            var parsedVport = NetlinkMessageParser.parseMessages(vportMsg, vportMsg.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_VPORT_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedVport.payload()));
            var vportAttrs = NetlinkMessageParser.parseAttributes(
                parsedVport.payload().asSlice(4, parsedVport.payload().byteSize() - 4)
            ).getOrThrow();
            assertEquals(OpenVSwitchManager.OVS_VPORT_ATTR_NAME, vportAttrs.getFirst().type());
            assertEquals("br0", vportAttrs.getFirst().asCString());

            MemorySegment dumpMsg = manager.buildDumpFlows(arena).getOrThrow();
            var parsedDump = NetlinkMessageParser.parseMessages(dumpMsg, dumpMsg.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_FLOW_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedDump.payload()));
            assertTrue((parsedDump.flags() & GenericNetlinkManager.NLM_F_DUMP) == GenericNetlinkManager.NLM_F_DUMP);

            assertTrue(manager.subscribeGroup("unknown").isFailure());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live OpenVSwitchManager socket on Linux")
    void shouldOpenLiveOvsManagerOnLinux() {
        Result<OpenVSwitchManager, String> openRes = OpenVSwitchManager.open(
            OpenVSwitchManager.FAMILY_FLOW,
            (short) 31,
            (byte) 1,
            Map.of("ovs_flow", 5)
        );
        assertTrue(openRes.isSuccess(), () -> "OVS open failed: " + openRes);
        try (OpenVSwitchManager manager = openRes.getOrThrow()) {
            assertTrue(manager.subscribeGroup("unknown").isFailure());
        }
    }
}
