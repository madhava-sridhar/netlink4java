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
import com.network.netlink.buffer.NetlinkMessageBuilder;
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
import java.lang.foreign.ValueLayout;
import java.lang.reflect.Constructor;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EthtoolManagerTest {

    private static GenericNetlinkManager newOfflineGenl(GenlFamilySpec spec) throws Exception {
        Constructor<GenericNetlinkManager> ctor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        ctor.setAccessible(true);
        return ctor.newInstance(spec, null);
    }

    @Test
    @DisplayName("should fail open cleanly on invalid family ID")
    void shouldFailOnInvalidFamilyId() {
        assertTrue(EthtoolManager.open((short) 0, (byte) 1, Map.of()).isFailure());
        assertTrue(EthtoolManager.open((short) -3, (byte) 1, Map.of()).isFailure());
    }

    @Test
    @DisplayName("should build ethtool linkmodes/rings requests and parse reply attributes")
    void shouldBuildRequestsAndParseReplies() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(EthtoolManager.FAMILY_NAME, (short) 24, (byte) 1, Map.of("monitor", 2));
        try (EthtoolManager manager = new EthtoolManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            assertTrue(manager.buildLinkModesGetByIfIndex(0, arena).isFailure());
            assertTrue(manager.buildLinkModesGetByIfIndex(-1, arena).isFailure());
            assertTrue(manager.buildRingsGetByDevName(null, arena).isFailure());
            assertTrue(manager.buildRingsGetByDevName("   ", arena).isFailure());

            MemorySegment linkModesMsg = manager.buildLinkModesGetByIfIndex(3, arena).getOrThrow();
            var parsedLink = NetlinkMessageParser.parseMessages(linkModesMsg, linkModesMsg.byteSize())
                .getOrThrow().getFirst();
            assertEquals((short) 24, parsedLink.type());
            assertEquals(EthtoolManager.ETHTOOL_MSG_LINKMODES_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedLink.payload()));

            List<NetlinkMessageParser.TlvAttribute> linkAttrs =
                manager.parseReplyAttributes(linkModesMsg, linkModesMsg.byteSize()).getOrThrow();
            assertEquals(1, linkAttrs.size());
            assertEquals(EthtoolManager.ETHTOOL_A_HEADER_DEV_INDEX, linkAttrs.getFirst().type());
            assertEquals(3, linkAttrs.getFirst().asInt());

            MemorySegment ringsMsg = manager.buildRingsGetByDevName(" eth0 ", arena).getOrThrow();
            List<NetlinkMessageParser.TlvAttribute> ringAttrs =
                manager.parseReplyAttributes(ringsMsg, ringsMsg.byteSize()).getOrThrow();
            assertEquals(1, ringAttrs.size());
            assertEquals(EthtoolManager.ETHTOOL_A_HEADER_DEV_NAME, ringAttrs.getFirst().type());
            assertEquals("eth0", ringAttrs.getFirst().asCString());

            // Streaming zero-list attribute visitor
            var visitedTypes = new java.util.ArrayList<Short>();
            assertTrue(manager.forEachReplyAttribute(ringsMsg, ringsMsg.byteSize(), (t, v) -> {
                visitedTypes.add(t);
                return true;
            }).isSuccess());
            assertEquals(List.of(EthtoolManager.ETHTOOL_A_HEADER_DEV_NAME), visitedTypes);

            // Error reply returns Failure
            MemorySegment errPayload = arena.allocate(20, 4);
            errPayload.set(ValueLayout.JAVA_INT, 0, -19); // -ENODEV
            MemorySegment errMsg = NetlinkMessageBuilder.create(NetlinkLayouts.NLMSG_ERROR)
                .rawHeader(errPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(manager.parseReplyAttributes(errMsg, errMsg.byteSize()).isFailure());

            // NLMSG_DONE returns empty attribute list
            MemorySegment doneMsg = NetlinkMessageBuilder.create(NetlinkLayouts.NLMSG_DONE)
                .build(arena)
                .getOrThrow();
            assertTrue(manager.parseReplyAttributes(doneMsg, doneMsg.byteSize()).getOrThrow().isEmpty());

            // Unknown multicast group fails cleanly
            assertTrue(manager.subscribeNotifications("unknown").isFailure());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live EthtoolManager socket on Linux")
    void shouldOpenLiveEthtoolManagerOnLinux() {
        Result<EthtoolManager, String> openRes = EthtoolManager.open((short) 24, (byte) 1, Map.of("monitor", 2));
        assertTrue(openRes.isSuccess(), () -> "ethtool open failed: " + openRes);
        try (EthtoolManager manager = openRes.getOrThrow()) {
            assertTrue(manager.subscribeNotifications("unknown").isFailure());
        }
    }
}
