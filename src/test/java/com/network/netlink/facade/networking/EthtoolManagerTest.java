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
            assertEquals((byte) 4, EthtoolManager.ETHTOOL_MSG_LINKMODES_GET);
            assertEquals((byte) 2, EthtoolManager.ETHTOOL_MSG_LINKINFO_GET);
            assertEquals((byte) 15, EthtoolManager.ETHTOOL_MSG_RINGS_GET);

            // Top-level attribute must be nested ETHTOOL_A_REQUEST_HEADER (1 | NLA_F_NESTED)
            List<NetlinkMessageParser.TlvAttribute> linkAttrs =
                manager.parseReplyAttributes(linkModesMsg, linkModesMsg.byteSize()).getOrThrow();
            assertEquals(1, linkAttrs.size());
            assertTrue(linkAttrs.getFirst().isNested());
            assertEquals(EthtoolManager.ETHTOOL_A_REQUEST_HEADER, linkAttrs.getFirst().maskedType());
            var linkHeaderFields = linkAttrs.getFirst().parseNested().getOrThrow();
            assertEquals(1, linkHeaderFields.size());
            assertEquals(EthtoolManager.ETHTOOL_A_HEADER_DEV_INDEX, linkHeaderFields.getFirst().type());
            assertEquals(3, linkHeaderFields.getFirst().asInt());

            MemorySegment ringsMsg = manager.buildRingsGetByDevName(" eth0 ", arena).getOrThrow();
            List<NetlinkMessageParser.TlvAttribute> ringAttrs =
                manager.parseReplyAttributes(ringsMsg, ringsMsg.byteSize()).getOrThrow();
            assertEquals(1, ringAttrs.size());
            assertTrue(ringAttrs.getFirst().isNested());
            assertEquals(EthtoolManager.ETHTOOL_A_REQUEST_HEADER, ringAttrs.getFirst().maskedType());
            var ringHeaderFields = ringAttrs.getFirst().parseNested().getOrThrow();
            assertEquals(EthtoolManager.ETHTOOL_A_HEADER_DEV_NAME, ringHeaderFields.getFirst().type());
            assertEquals("eth0", ringHeaderFields.getFirst().asCString());

            // Additional symmetric builders
            assertTrue(manager.buildLinkInfoGetByIfIndex(3, arena).isSuccess());
            assertTrue(manager.buildLinkInfoGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildLinkStateGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildLinkModesGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildRingsGetByIfIndex(3, arena).isSuccess());

            // Streaming zero-list attribute visitor
            var visitedTypes = new java.util.ArrayList<Short>();
            assertTrue(manager.forEachReplyAttribute(ringsMsg, ringsMsg.byteSize(), (t, v) -> {
                visitedTypes.add((short) (Short.toUnsignedInt(t) & NetlinkLayouts.NLA_TYPE_MASK));
                return true;
            }).isSuccess());
            assertEquals(List.of(EthtoolManager.ETHTOOL_A_REQUEST_HEADER), visitedTypes);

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
            assertTrue(manager.unsubscribeNotifications("unknown").isFailure());
        }
    }

    @Test
    @DisplayName("should build GET/DUMP/SET requests and decode typed ethtool replies")
    void shouldSupportFullEthtoolOperationsAndDecoders() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(EthtoolManager.FAMILY_NAME, (short) 24, (byte) 1, Map.of("monitor", 2));
        try (EthtoolManager manager = new EthtoolManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            // GET & DUMP builders across all ethtool message types
            assertTrue(manager.buildLinkStateGetByIfIndex(3, arena).isSuccess());
            assertTrue(manager.buildChannelsGetByIfIndex(3, arena).isSuccess());
            assertTrue(manager.buildChannelsGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildPauseGetByIfIndex(3, arena).isSuccess());
            assertTrue(manager.buildPauseGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildCoalesceGetByIfIndex(3, arena).isSuccess());
            assertTrue(manager.buildCoalesceGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildFeaturesGetByIfIndex(3, arena).isSuccess());
            assertTrue(manager.buildFeaturesGetByDevName("eth0", arena).isSuccess());
            assertTrue(manager.buildRingsDump(arena).isSuccess());
            assertTrue(manager.buildChannelsDump(arena).isSuccess());
            assertTrue(manager.buildPauseDump(arena).isSuccess());
            assertTrue(manager.buildCoalesceDump(arena).isSuccess());
            assertTrue(manager.buildFeaturesDump(arena).isSuccess());
            assertTrue(manager.buildLinkInfoDump(arena).isSuccess());
            assertTrue(manager.buildLinkStateDump(arena).isSuccess());
            assertTrue(manager.buildLinkModesDump(arena).isSuccess());

            // SET builders + typed decoders round-trip
            MemorySegment linkModesSet = manager.buildLinkModesSet("eth0", true, 10000, EthtoolManager.DUPLEX_FULL, arena).getOrThrow();
            var decodedModes = manager.parseLinkModesReplies(linkModesSet, linkModesSet.byteSize()).getOrThrow().getFirst();
            assertEquals("eth0", decodedModes.header().devName());
            assertTrue(decodedModes.autoneg());
            assertEquals(10000, decodedModes.speedMbps());
            assertEquals(EthtoolManager.DUPLEX_FULL, decodedModes.duplex());

            MemorySegment ringsSet = manager.buildRingsSet("eth0", 1024, null, null, 2048, arena).getOrThrow();
            var decodedRings = manager.parseRingsReplies(ringsSet, ringsSet.byteSize()).getOrThrow().getFirst();
            assertEquals(1024, decodedRings.rx());
            assertEquals(2048, decodedRings.tx());

            MemorySegment channelsSet = manager.buildChannelsSet("eth0", 2, 2, 1, 4, arena).getOrThrow();
            var decodedChannels = manager.parseChannelsReplies(channelsSet, channelsSet.byteSize()).getOrThrow().getFirst();
            assertEquals(2, decodedChannels.rxCount());
            assertEquals(2, decodedChannels.txCount());
            assertEquals(1, decodedChannels.otherCount());
            assertEquals(4, decodedChannels.combinedCount());

            MemorySegment pauseSet = manager.buildPauseSet("eth0", true, true, false, arena).getOrThrow();
            var decodedPause = manager.parsePauseReplies(pauseSet, pauseSet.byteSize()).getOrThrow().getFirst();
            assertTrue(decodedPause.autoneg());
            assertTrue(decodedPause.rx());
            assertEquals(false, decodedPause.tx());

            MemorySegment coalesceSet = manager.buildCoalesceSet("eth0", 50, 32, 80, 64, true, false, arena).getOrThrow();
            var decodedCoalesce = manager.parseCoalesceReplies(coalesceSet, coalesceSet.byteSize()).getOrThrow().getFirst();
            assertEquals(50, decodedCoalesce.rxUsecs());
            assertEquals(32, decodedCoalesce.rxMaxFrames());
            assertEquals(80, decodedCoalesce.txUsecs());
            assertEquals(64, decodedCoalesce.txMaxFrames());
            assertTrue(decodedCoalesce.adaptiveRx());
            assertEquals(false, decodedCoalesce.adaptiveTx());

            // Features named bitset SET & decoder
            MemorySegment featuresSet = manager.buildFeaturesSet(
                "eth0",
                Map.of("tx-checksumming", true, "rx-gro", false),
                arena
            ).getOrThrow();
            var decodedFeatures = manager.parseFeaturesReplies(featuresSet, featuresSet.byteSize()).getOrThrow().getFirst();
            assertEquals(Boolean.TRUE, decodedFeatures.wantedFeatures().get("tx-checksumming"));
            assertEquals(Boolean.FALSE, decodedFeatures.wantedFeatures().get("rx-gro"));

            // Synthetic LINKSTATE & LINKINFO replies
            MemorySegment linkStateReply = NetlinkMessageBuilder.create((short) 24)
                .genericHeader(EthtoolManager.ETHTOOL_MSG_LINKSTATE_GET, (byte) 1, (short) 0)
                .attrNested(EthtoolManager.ETHTOOL_A_LINKSTATE_HEADER, h -> h
                    .attrInt(EthtoolManager.ETHTOOL_A_HEADER_DEV_INDEX, 3)
                    .attrString(EthtoolManager.ETHTOOL_A_HEADER_DEV_NAME, "eth0"))
                .attrByte(EthtoolManager.ETHTOOL_A_LINKSTATE_LINK, (byte) 1)
                .attrInt(EthtoolManager.ETHTOOL_A_LINKSTATE_SQI, 7)
                .attrInt(EthtoolManager.ETHTOOL_A_LINKSTATE_SQI_MAX, 7)
                .build(arena).getOrThrow();
            var linkState = manager.parseLinkStateReplies(linkStateReply, linkStateReply.byteSize()).getOrThrow().getFirst();
            assertEquals(3, linkState.header().devIndex());
            assertEquals("eth0", linkState.header().devName());
            assertTrue(linkState.linkUp());
            assertEquals(7, linkState.sqi());

            MemorySegment linkInfoReply = NetlinkMessageBuilder.create((short) 24)
                .genericHeader(EthtoolManager.ETHTOOL_MSG_LINKINFO_GET, (byte) 1, (short) 0)
                .attrNested(EthtoolManager.ETHTOOL_A_LINKINFO_HEADER, h -> h
                    .attrInt(EthtoolManager.ETHTOOL_A_HEADER_DEV_INDEX, 3)
                    .attrString(EthtoolManager.ETHTOOL_A_HEADER_DEV_NAME, "eth0"))
                .attrByte(EthtoolManager.ETHTOOL_A_LINKINFO_PORT, (byte) 0)
                .attrByte(EthtoolManager.ETHTOOL_A_LINKINFO_PHYADDR, (byte) 1)
                .build(arena).getOrThrow();
            var linkInfo = manager.parseLinkInfoReplies(linkInfoReply, linkInfoReply.byteSize()).getOrThrow().getFirst();
            assertEquals(1, linkInfo.phyAddr());

            // Validation failures
            assertTrue(manager.buildRingsSet("eth0", -1, null, null, null, arena).isFailure());
            assertTrue(manager.buildChannelsSet("eth0", -1, null, null, null, arena).isFailure());
            assertTrue(manager.buildCoalesceSet("eth0", -1, null, null, null, null, null, arena).isFailure());
            assertTrue(manager.buildFeaturesSet("eth0", Map.of(), arena).isFailure());

            // Malformed undersized typed attributes return Result.Failure instead of throwing unchecked exceptions
            MemorySegment shortRingAttr = NetlinkMessageBuilder.create((short) 24)
                .genericHeader(EthtoolManager.ETHTOOL_MSG_RINGS_GET, (byte) 1, (short) 0)
                .attrBytes(EthtoolManager.ETHTOOL_A_RINGS_RX, new byte[] { 0x01, 0x02 })
                .build(arena).getOrThrow();
            assertTrue(manager.parseRingsReplies(shortRingAttr, shortRingAttr.byteSize()).isFailure());

            MemorySegment emptyPauseAttr = NetlinkMessageBuilder.create((short) 24)
                .genericHeader(EthtoolManager.ETHTOOL_MSG_PAUSE_GET, (byte) 1, (short) 0)
                .attrBytes(EthtoolManager.ETHTOOL_A_PAUSE_RX, new byte[0])
                .build(arena).getOrThrow();
            assertTrue(manager.parsePauseReplies(emptyPauseAttr, emptyPauseAttr.byteSize()).isFailure());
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
