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
import java.lang.reflect.Constructor;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PsampleManagerTest {

    private static GenericNetlinkManager newOfflineGenl(GenlFamilySpec spec) throws Exception {
        Constructor<GenericNetlinkManager> ctor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        ctor.setAccessible(true);
        return ctor.newInstance(spec, null);
    }

    @Test
    @DisplayName("should fail open cleanly on invalid family ID")
    void shouldFailOnInvalidFamilyId() {
        assertTrue(PsampleManager.open((short) 0, (byte) 1, Map.of()).isFailure());
        assertTrue(PsampleManager.open((short) -1, (byte) 1, Map.of()).isFailure());
    }

    @Test
    @DisplayName("should build sample group requests and parse psample packet attributes")
    void shouldBuildGroupRequestAndParseSampleAttributes() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(
            PsampleManager.FAMILY_NAME,
            (short) 28,
            (byte) 1,
            Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
        );
        try (PsampleManager manager = new PsampleManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            assertTrue(manager.buildGetSampleGroup(-1, arena).isFailure());

            MemorySegment groupReq = manager.buildGetSampleGroup(7, arena).getOrThrow();
            var parsedReq = NetlinkMessageParser.parseMessages(groupReq, groupReq.byteSize()).getOrThrow().getFirst();
            assertEquals((short) 28, parsedReq.type());
            assertEquals(PsampleManager.PSAMPLE_CMD_GET_GROUP, (byte) NetlinkLayouts.GENL_CMD.get(parsedReq.payload()));

            List<NetlinkMessageParser.TlvAttribute> reqAttrs = manager.parseSampleAttributes(parsedReq).getOrThrow();
            assertEquals(1, reqAttrs.size());
            assertEquals(PsampleManager.PSAMPLE_ATTR_SAMPLE_GROUP, reqAttrs.getFirst().type());
            assertEquals(7, reqAttrs.getFirst().asInt());

            // Simulate incoming sampled packet notification
            byte[] packetBytes = new byte[] { 0x45, 0x00, 0x00, 0x3c };
            MemorySegment sampleMsg = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_SAMPLE, (byte) 1, (short) 0)
                .attrInt(PsampleManager.PSAMPLE_ATTR_IIFINDEX, 2)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_GROUP, 7)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_RATE, 100)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_DATA, packetBytes)
                .build(arena)
                .getOrThrow();

            var parsedSample = NetlinkMessageParser.parseMessages(sampleMsg, sampleMsg.byteSize())
                .getOrThrow().getFirst();
            List<NetlinkMessageParser.TlvAttribute> sampleAttrs =
                manager.parseSampleAttributes(parsedSample).getOrThrow();
            assertEquals(4, sampleAttrs.size());
            assertEquals(2, sampleAttrs.get(0).asInt());
            assertEquals(7, sampleAttrs.get(1).asInt());
            assertEquals(100, sampleAttrs.get(2).asInt());
            assertArrayEquals(packetBytes, sampleAttrs.get(3).asBytes());

            // Streaming zero-list attribute visitor
            var streamedCount = new int[] { 0 };
            assertTrue(manager.forEachSampleAttribute(parsedSample.payload(), (t, v) -> {
                streamedCount[0]++;
                return true;
            }).isSuccess());
            assertEquals(4, streamedCount[0]);

            // Subscription with offline null socket fails cleanly
            assertTrue(manager.subscribePacketSamples().isFailure());
            assertTrue(manager.unsubscribePacketSamples().isFailure());
            assertTrue(manager.subscribeConfigEvents().isFailure());
            assertTrue(manager.unsubscribeConfigEvents().isFailure());

            // Typed SamplePacket decoding including extended psample attributes
            byte[] cookie = new byte[] { 0x0a, 0x0b };
            MemorySegment richSample = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_SAMPLE, (byte) 1, (short) 0)
                .attrShort(PsampleManager.PSAMPLE_ATTR_IIFINDEX, (short) 2)
                .attrShort(PsampleManager.PSAMPLE_ATTR_OIFINDEX, (short) 5)
                .attrInt(PsampleManager.PSAMPLE_ATTR_ORIGSIZE, 1500)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_GROUP, 7)
                .attrInt(PsampleManager.PSAMPLE_ATTR_GROUP_SEQ, 99)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_RATE, 256)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_DATA, packetBytes)
                .attrShort(PsampleManager.PSAMPLE_ATTR_OUT_TC, (short) 3)
                .attrLong(PsampleManager.PSAMPLE_ATTR_OUT_TC_OCC, 4096L)
                .attrLong(PsampleManager.PSAMPLE_ATTR_LATENCY, 1500L)
                .attrLong(PsampleManager.PSAMPLE_ATTR_TIMESTAMP, 1_700_000_000_000L)
                .attrShort(PsampleManager.PSAMPLE_ATTR_PROTO, (short) 0x0800)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_USER_COOKIE, cookie)
                .build(arena)
                .getOrThrow();

            var decodedPackets = manager.parseSamplePackets(richSample, richSample.byteSize()).getOrThrow();
            assertEquals(1, decodedPackets.size());
            var pkt = decodedPackets.getFirst();
            assertEquals(2, pkt.iifIndex());
            assertEquals(5, pkt.oifIndex());
            assertEquals(1500, pkt.origSize());
            assertEquals(7, pkt.sampleGroup());
            assertEquals(99, pkt.groupSeq());
            assertEquals(256, pkt.sampleRate());
            assertArrayEquals(packetBytes, pkt.data());
            assertEquals(3, pkt.outTc());
            assertEquals(4096L, pkt.outTcOcc());
            assertEquals(1500L, pkt.latencyNs());
            assertEquals(1_700_000_000_000L, pkt.timestampNs());
            assertEquals(0x0800, pkt.proto());
            assertArrayEquals(cookie, pkt.userCookie());

            // Sample group dump request & SampleGroupInfo decoder
            MemorySegment dumpGroups = manager.buildDumpSampleGroups(arena).getOrThrow();
            var parsedDump = NetlinkMessageParser.parseMessages(dumpGroups, dumpGroups.byteSize()).getOrThrow().getFirst();
            assertTrue((parsedDump.flags() & GenericNetlinkManager.NLM_F_DUMP) == GenericNetlinkManager.NLM_F_DUMP);

            MemorySegment groupReply = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_NEW_GROUP, (byte) 1, (short) 0)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_GROUP, 7)
                .attrInt(PsampleManager.PSAMPLE_ATTR_GROUP_REFCOUNT, 3)
                .attrInt(PsampleManager.PSAMPLE_ATTR_GROUP_SEQ, 42)
                .build(arena)
                .getOrThrow();
            var groups = manager.parseSampleGroups(groupReply, groupReply.byteSize()).getOrThrow();
            assertEquals(1, groups.size());
            assertEquals(7, groups.getFirst().groupId());
            assertEquals(3, groups.getFirst().refCount());
            assertEquals(42, groups.getFirst().seq());
        }
    }

    @Test
    @DisplayName("should decode psample packet and group replies using independent Linux UAPI wire IDs (0..15)")
    void shouldDecodePsampleUsingIndependentWireAttributeIds() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(
            PsampleManager.FAMILY_NAME,
            (short) 28,
            (byte) 1,
            Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
        );
        try (PsampleManager manager = new PsampleManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            // Verify raw wire IDs match <linux/psample.h> (0..15, no UNSPEC)
            byte[] payload = new byte[] { 0x60, 0x00, 0x00, 0x00 };
            byte[] cookie = new byte[] { (byte) 0xde, (byte) 0xad, (byte) 0xbe, (byte) 0xef };
            MemorySegment wireSample = NetlinkMessageBuilder.create((short) 28)
                .genericHeader((byte) 0, (byte) 1, (short) 0) // PSAMPLE_CMD_SAMPLE = 0
                .attrShort((short) 0, (short) 11)             // PSAMPLE_ATTR_IIFINDEX = 0
                .attrShort((short) 1, (short) 22)             // PSAMPLE_ATTR_OIFINDEX = 1
                .attrInt((short) 2, 1280)                     // PSAMPLE_ATTR_ORIGSIZE = 2
                .attrInt((short) 3, 44)                       // PSAMPLE_ATTR_SAMPLE_GROUP = 3
                .attrInt((short) 4, 88)                       // PSAMPLE_ATTR_GROUP_SEQ = 4
                .attrInt((short) 5, 1000)                     // PSAMPLE_ATTR_SAMPLE_RATE = 5
                .attrBytes((short) 6, payload)                // PSAMPLE_ATTR_DATA = 6
                .attrShort((short) 10, (short) 4)             // PSAMPLE_ATTR_OUT_TC = 10
                .attrLong((short) 11, 8192L)                  // PSAMPLE_ATTR_OUT_TC_OCC = 11
                .attrLong((short) 12, 2500L)                  // PSAMPLE_ATTR_LATENCY = 12
                .attrLong((short) 13, 1_700_000_001_000L)     // PSAMPLE_ATTR_TIMESTAMP = 13
                .attrShort((short) 14, (short) 0x86DD)        // PSAMPLE_ATTR_PROTO = 14 (IPv6)
                .attrBytes((short) 15, cookie)                // PSAMPLE_ATTR_USER_COOKIE = 15
                .build(arena)
                .getOrThrow();

            PsampleManager.SamplePacket decoded =
                manager.parseSamplePackets(wireSample, wireSample.byteSize()).getOrThrow().getFirst();
            assertEquals(11, decoded.iifIndex());
            assertEquals(22, decoded.oifIndex());
            assertEquals(1280, decoded.origSize());
            assertEquals(44, decoded.sampleGroup());
            assertEquals(88, decoded.groupSeq());
            assertEquals(1000, decoded.sampleRate());
            assertArrayEquals(payload, decoded.data());
            assertEquals(4, decoded.outTc());
            assertEquals(8192L, decoded.outTcOcc());
            assertEquals(2500L, decoded.latencyNs());
            assertEquals(1_700_000_001_000L, decoded.timestampNs());
            assertEquals(0x86DD, decoded.proto());
            assertArrayEquals(cookie, decoded.userCookie());

            // Group reply using literal wire IDs: GROUP=3, GROUP_SEQ=4, GROUP_REFCOUNT=7
            MemorySegment wireGroup = NetlinkMessageBuilder.create((short) 28)
                .genericHeader((byte) 2, (byte) 1, (short) 0) // PSAMPLE_CMD_NEW_GROUP = 2
                .attrInt((short) 3, 44)                       // PSAMPLE_ATTR_SAMPLE_GROUP = 3
                .attrInt((short) 4, 88)                       // PSAMPLE_ATTR_GROUP_SEQ = 4
                .attrInt((short) 7, 5)                        // PSAMPLE_ATTR_GROUP_REFCOUNT = 7
                .build(arena)
                .getOrThrow();

            PsampleManager.SampleGroupInfo groupInfo =
                manager.parseSampleGroups(wireGroup, wireGroup.byteSize()).getOrThrow().getFirst();
            assertEquals(44, groupInfo.groupId());
            assertEquals(88, groupInfo.seq());
            assertEquals(5, groupInfo.refCount());

            // Verify buildGetSampleGroup emits literal wire attribute ID 3
            MemorySegment getGroupReq = manager.buildGetSampleGroup(44, arena).getOrThrow();
            var parsedReq = NetlinkMessageParser.parseMessages(getGroupReq, getGroupReq.byteSize()).getOrThrow().getFirst();
            var reqAttrs = manager.parseSampleAttributes(parsedReq).getOrThrow();
            assertEquals((short) 3, reqAttrs.getFirst().type());
            assertEquals(44, reqAttrs.getFirst().asInt());

            // NLMSG_DONE status propagation: 0 succeeds, nonzero fails
            MemorySegment zeroStatus = arena.allocate(4, 4);
            zeroStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            MemorySegment doneOk = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkLayouts.NLM_F_MULTI)
                .rawHeader(zeroStatus)
                .build(arena).getOrThrow();
            assertTrue(manager.parseSampleGroups(doneOk, doneOk.byteSize()).getOrThrow().isEmpty());
            assertTrue(manager.parseSamplePackets(doneOk, doneOk.byteSize()).getOrThrow().isEmpty());

            MemorySegment errStatus = arena.allocate(4, 4);
            errStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, -12);
            MemorySegment doneErr = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkLayouts.NLM_F_MULTI)
                .rawHeader(errStatus)
                .build(arena).getOrThrow();
            var groupErrRes = manager.parseSampleGroups(doneErr, doneErr.byteSize());
            assertTrue(groupErrRes.isFailure());
            if (groupErrRes instanceof Result.Failure<List<PsampleManager.SampleGroupInfo>, String>(var msg)) {
                assertTrue(msg.contains("-12"), "Expected errno in message: " + msg);
            }
            assertTrue(manager.parseSamplePackets(doneErr, doneErr.byteSize()).isFailure());

            // Command validation prevents mismatched packet/group records
            var parsedWireSample = NetlinkMessageParser.parseMessages(wireSample, wireSample.byteSize()).getOrThrow().getFirst();
            var parsedWireGroup = NetlinkMessageParser.parseMessages(wireGroup, wireGroup.byteSize()).getOrThrow().getFirst();
            assertTrue(manager.parseSamplePacket(parsedWireSample).isSuccess());
            assertTrue(manager.parseSamplePacket(parsedWireGroup).isFailure());
            assertTrue(manager.parseSamplePackets(wireGroup, wireGroup.byteSize()).getOrThrow().isEmpty());
            assertTrue(manager.parseSampleGroups(wireSample, wireSample.byteSize()).getOrThrow().isEmpty());

            // Sequence-filtered group dump: ignore seq=0 sample/group notifications, complete only on matching NLMSG_DONE
            var sampleMatch = PsampleManager.inspectGroupDumpDatagram(wireSample, wireSample.byteSize(), 77).getOrThrow();
            assertEquals(false, sampleMatch.hasMatching());
            assertEquals(false, sampleMatch.finished());

            MemorySegment seq77Group = NetlinkMessageBuilder.create((short) 28)
                .sequence(77)
                .genericHeader(PsampleManager.PSAMPLE_CMD_NEW_GROUP, (byte) 1, (short) 0)
                .attrInt((short) 3, 44)
                .attrInt((short) 7, 5)
                .build(arena).getOrThrow();
            var groupMatch = PsampleManager.inspectGroupDumpDatagram(seq77Group, seq77Group.byteSize(), 77).getOrThrow();
            assertTrue(groupMatch.hasMatching());
            assertEquals(false, groupMatch.finished()); // Not finished merely because NLM_F_MULTI is absent
            assertEquals(1, manager.parseSampleGroups(seq77Group, seq77Group.byteSize(), 77).getOrThrow().size());
            assertTrue(manager.parseSampleGroups(seq77Group, seq77Group.byteSize(), 88).getOrThrow().isEmpty());

            MemorySegment done77 = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkLayouts.NLM_F_MULTI)
                .sequence(77)
                .rawHeader(zeroStatus)
                .build(arena).getOrThrow();
            var doneMatch = PsampleManager.inspectGroupDumpDatagram(done77, done77.byteSize(), 77).getOrThrow();
            assertTrue(doneMatch.hasMatching());
            assertTrue(doneMatch.finished());

            // Undersized scalar attributes in both sample and group decoders return Result.Failure instead of throwing
            MemorySegment badOrigSize = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_SAMPLE, (byte) 1, (short) 0)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_ORIGSIZE, new byte[] { 0x01, 0x02 })
                .build(arena).getOrThrow();
            assertTrue(manager.parseSamplePackets(badOrigSize, badOrigSize.byteSize()).isFailure());
            var parsedBadOrigSize = NetlinkMessageParser.parseMessages(badOrigSize, badOrigSize.byteSize()).getOrThrow().getFirst();
            assertTrue(manager.parseSamplePacket(parsedBadOrigSize).isFailure());

            MemorySegment badIifIndex = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_SAMPLE, (byte) 1, (short) 0)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_IIFINDEX, new byte[] { 0x01 })
                .build(arena).getOrThrow();
            assertTrue(manager.parseSamplePackets(badIifIndex, badIifIndex.byteSize()).isFailure());

            MemorySegment badLatency = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_SAMPLE, (byte) 1, (short) 0)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_LATENCY, new byte[] { 1, 2, 3, 4 })
                .build(arena).getOrThrow();
            assertTrue(manager.parseSamplePackets(badLatency, badLatency.byteSize()).isFailure());

            MemorySegment badGroupRefCount = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_NEW_GROUP, (byte) 1, (short) 0)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_GROUP_REFCOUNT, new byte[] { 0x01 })
                .build(arena).getOrThrow();
            assertTrue(manager.parseSampleGroups(badGroupRefCount, badGroupRefCount.byteSize()).isFailure());
            assertEquals(false, PsampleManager.inspectGroupDumpDatagram(done77, done77.byteSize(), 88).getOrThrow().finished());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live PsampleManager socket on Linux")
    void shouldOpenLivePsampleManagerOnLinux() {
        Result<PsampleManager, String> openRes = PsampleManager.open(
            (short) 28,
            (byte) 1,
            Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
        );
        assertTrue(openRes.isSuccess(), () -> "psample open failed: " + openRes);
        try (PsampleManager manager = openRes.getOrThrow()) {
            assertTrue(manager.buildGetSampleGroup(0, Arena.ofAuto()).isSuccess());
        }
    }
}
