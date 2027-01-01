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

            MemorySegment dpMsg = manager.buildGetDatapath(7, " ovs-system ", arena).getOrThrow();
            var parsedDp = NetlinkMessageParser.parseMessages(dpMsg, dpMsg.byteSize()).getOrThrow().getFirst();
            assertEquals((short) 30, parsedDp.type());
            assertEquals(OpenVSwitchManager.OVS_DP_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedDp.payload()));
            assertEquals(7, OpenVSwitchManager.parseOvsHeaderDpIfIndex(parsedDp.payload()).getOrThrow());
            var dpAttrs = OpenVSwitchManager.extractOvsAttributes(parsedDp.payload()).getOrThrow();
            assertEquals(OpenVSwitchManager.OVS_DP_ATTR_NAME, dpAttrs.getFirst().type());
            assertEquals("ovs-system", dpAttrs.getFirst().asCString());

            MemorySegment vportMsg = manager.buildGetVportByName(7, " br0 ", arena).getOrThrow();
            var parsedVport = NetlinkMessageParser.parseMessages(vportMsg, vportMsg.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_VPORT_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedVport.payload()));
            assertEquals(7, OpenVSwitchManager.parseOvsHeaderDpIfIndex(parsedVport.payload()).getOrThrow());
            var vportAttrs = OpenVSwitchManager.extractOvsAttributes(parsedVport.payload()).getOrThrow();
            assertEquals(OpenVSwitchManager.OVS_VPORT_ATTR_NAME, vportAttrs.getFirst().type());
            assertEquals("br0", vportAttrs.getFirst().asCString());

            MemorySegment dumpMsg = manager.buildDumpFlows(7, arena).getOrThrow();
            var parsedDump = NetlinkMessageParser.parseMessages(dumpMsg, dumpMsg.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_FLOW_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(parsedDump.payload()));
            assertEquals(7, OpenVSwitchManager.parseOvsHeaderDpIfIndex(parsedDump.payload()).getOrThrow());
            assertTrue(OpenVSwitchManager.extractOvsAttributes(parsedDump.payload()).getOrThrow().isEmpty());
            assertTrue((parsedDump.flags() & GenericNetlinkManager.NLM_F_DUMP) == GenericNetlinkManager.NLM_F_DUMP);

            // Default dpIfIndex = 0 overloads & negative dpIfIndex validation
            assertEquals(0, OpenVSwitchManager.parseOvsHeaderDpIfIndex(
                NetlinkMessageParser.parseMessages(manager.buildDumpFlows(arena).getOrThrow(),
                    manager.buildDumpFlows(arena).getOrThrow().byteSize()).getOrThrow().getFirst().payload()
            ).getOrThrow());
            assertTrue(manager.buildDumpFlows(-1, arena).isFailure());

            assertTrue(manager.subscribeGroup("unknown").isFailure());
            assertTrue(manager.unsubscribeGroup("unknown").isFailure());
        }
    }

    @Test
    @DisplayName("should build CRUD requests and decode datapath, vport, flow, and packet replies")
    void shouldSupportFullOvsCrudAndDecoders() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(
            OpenVSwitchManager.FAMILY_DATAPATH,
            (short) 30,
            (byte) 2,
            Map.of("ovs_datapath", 4)
        );
        try (OpenVSwitchManager manager = new OpenVSwitchManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            // Datapath CRUD + stats decode (including unsigned 32-bit Netlink port IDs with bit 31 set)
            int highBitNlPid = 0x8000_0042;
            MemorySegment createdDp = manager.buildCreateDatapath("ovs-system", highBitNlPid, 1, arena).getOrThrow();
            assertEquals(highBitNlPid, manager.parseDatapaths(createdDp, createdDp.byteSize()).getOrThrow().getFirst().upcallPid());
            assertTrue(manager.buildSetDatapath(7, "ovs-system", 3, arena).isSuccess());
            assertTrue(manager.buildDeleteDatapath(7, "ovs-system", arena).isSuccess());
            assertTrue(manager.buildDumpDatapaths(arena).isSuccess());
            assertTrue(manager.buildDeleteDatapath(0, " ", arena).isFailure());

            byte[] dpStats = new byte[OpenVSwitchManager.OVS_DP_STATS_LEN];
            MemorySegment dpStatsSeg = MemorySegment.ofArray(dpStats);
            dpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 0L, 100L);
            dpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 8L, 12L);
            dpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 16L, 1L);
            dpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 24L, 42L);
            MemorySegment dpReply = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_DP_CMD_NEW,
                (short) 0,
                7,
                b -> b.attrString(OpenVSwitchManager.OVS_DP_ATTR_NAME, "ovs-system")
                    .attrInt(OpenVSwitchManager.OVS_DP_ATTR_UPCALL_PID, 555)
                    .attrBytes(OpenVSwitchManager.OVS_DP_ATTR_STATS, dpStats),
                arena
            ).getOrThrow();
            var dpInfo = manager.parseDatapaths(dpReply, dpReply.byteSize()).getOrThrow().getFirst();
            assertEquals(7, dpInfo.dpIfIndex());
            assertEquals("ovs-system", dpInfo.name());
            assertEquals(555, dpInfo.upcallPid());
            assertEquals(100L, dpInfo.nHit());
            assertEquals(12L, dpInfo.nMissed());
            assertEquals(1L, dpInfo.nLost());
            assertEquals(42L, dpInfo.nFlows());

            // Vport CRUD + stats decode (unsigned 32-bit upcallPid preserved; negative portNo rejected)
            MemorySegment createdVp = manager.buildCreateVport(
                7, "veth0", OpenVSwitchManager.OVS_VPORT_TYPE_NETDEV, highBitNlPid, null, arena
            ).getOrThrow();
            assertEquals(highBitNlPid, manager.parseVports(createdVp, createdVp.byteSize()).getOrThrow().getFirst().upcallPid());
            MemorySegment setUpcallVp = manager.buildSetVportUpcallPid(7, 2, highBitNlPid, arena).getOrThrow();
            assertEquals(highBitNlPid, manager.parseVports(setUpcallVp, setUpcallVp.byteSize()).getOrThrow().getFirst().upcallPid());
            assertTrue(manager.buildSetVportUpcallPid(7, -1, highBitNlPid, arena).isFailure());
            assertTrue(manager.buildGetVportByPortNo(7, 2, arena).isSuccess());
            assertTrue(manager.buildDeleteVportByName(7, "veth0", arena).isSuccess());
            assertTrue(manager.buildDeleteVportByPortNo(7, 2, arena).isSuccess());
            assertTrue(manager.buildDumpVports(7, arena).isSuccess());

            byte[] vpStats = new byte[OpenVSwitchManager.OVS_VPORT_STATS_LEN];
            MemorySegment vpStatsSeg = MemorySegment.ofArray(vpStats);
            vpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 0L, 500L);
            vpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 8L, 600L);
            vpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 16L, 64_000L);
            vpStatsSeg.set(java.lang.foreign.ValueLayout.JAVA_LONG_UNALIGNED, 24L, 128_000L);
            MemorySegment vpReply = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_VPORT_CMD_NEW,
                (short) 0,
                7,
                b -> b.attrInt(OpenVSwitchManager.OVS_VPORT_ATTR_PORT_NO, 2)
                    .attrInt(OpenVSwitchManager.OVS_VPORT_ATTR_TYPE, OpenVSwitchManager.OVS_VPORT_TYPE_NETDEV)
                    .attrString(OpenVSwitchManager.OVS_VPORT_ATTR_NAME, "veth0")
                    .attrInt(OpenVSwitchManager.OVS_VPORT_ATTR_IFINDEX, 9)
                    .attrBytes(OpenVSwitchManager.OVS_VPORT_ATTR_STATS, vpStats),
                arena
            ).getOrThrow();
            var vpInfo = manager.parseVports(vpReply, vpReply.byteSize()).getOrThrow().getFirst();
            assertEquals(2, vpInfo.portNo());
            assertEquals("veth0", vpInfo.name());
            assertEquals(9, vpInfo.ifIndex());
            assertEquals(500L, vpInfo.rxPackets());
            assertEquals(600L, vpInfo.txPackets());

            // Flow CRUD + decode
            byte[] ufid = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
            MemorySegment addFlow = manager.buildAddFlow(
                7,
                key -> key.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, 2),
                mask -> mask.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, -1),
                actions -> actions.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 3),
                ufid,
                arena
            ).getOrThrow();
            var flowInfo = manager.parseFlows(addFlow, addFlow.byteSize()).getOrThrow().getFirst();
            assertEquals(7, flowInfo.dpIfIndex());
            assertEquals(16, flowInfo.ufid().length);
            assertEquals(2, flowInfo.keyAttributes().getFirst().asInt());
            assertEquals(3, flowInfo.actionAttributes().getFirst().asInt());
            // NEW requires both key and actions
            assertTrue(manager.buildAddFlow(7, null, null, a -> a.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 3), ufid, arena).isFailure());
            assertTrue(manager.buildAddFlow(7, k -> k.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, 2), null, null, ufid, arena).isFailure());
            // Oversized UFIDs (> MAX_UFID_LENGTH) are rejected in NEW and SET
            byte[] oversizedUfid = new byte[OpenVSwitchManager.MAX_UFID_LENGTH + 1];
            assertTrue(manager.buildAddFlow(
                7,
                k -> k.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, 2),
                null,
                a -> a.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 3),
                oversizedUfid,
                arena
            ).isFailure());
            assertTrue(manager.buildSetFlow(7, null, null, null, oversizedUfid, true, arena).isFailure());
            // SET requires key whenever actions are supplied; UFID-only stats clear is allowed
            assertTrue(manager.buildSetFlow(7, null, null, a -> a.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 4), ufid, true, arena).isFailure());
            assertTrue(manager.buildSetFlow(7, null, null, null, ufid, true, arena).isSuccess());
            assertTrue(manager.buildSetFlow(
                7,
                k -> k.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, 2),
                null,
                a -> a.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 4),
                ufid,
                true,
                arena
            ).isSuccess());
            assertTrue(manager.buildGetFlowByUfid(7, ufid, arena).isSuccess());

            // Single-flow delete enforces 1..16 byte UFID bounds; unqualified delete remains exclusive to buildDeleteAllFlows
            assertTrue(manager.buildDeleteFlowByUfid(7, null, arena).isFailure());
            assertTrue(manager.buildDeleteFlowByUfid(7, new byte[0], arena).isFailure());
            assertTrue(manager.buildDeleteFlowByUfid(7, new byte[OpenVSwitchManager.MAX_UFID_LENGTH + 1], arena).isFailure());

            byte[] minUfid = new byte[] { 0x42 };
            MemorySegment delMinFlow = manager.buildDeleteFlowByUfid(7, minUfid, arena).getOrThrow();
            var delMinParsed = NetlinkMessageParser.parseMessages(delMinFlow, delMinFlow.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_FLOW_CMD_DEL, (byte) NetlinkLayouts.GENL_CMD.get(delMinParsed.payload()));
            var delMinAttrs = OpenVSwitchManager.extractOvsAttributes(delMinParsed.payload()).getOrThrow();
            assertEquals(1, delMinAttrs.size());
            assertEquals(OpenVSwitchManager.OVS_FLOW_ATTR_UFID, delMinAttrs.getFirst().type());
            assertEquals(1, delMinAttrs.getFirst().asBytes().length);
            assertEquals((byte) 0x42, delMinAttrs.getFirst().asBytes()[0]);

            MemorySegment delMaxFlow = manager.buildDeleteFlowByUfid(7, ufid, arena).getOrThrow();
            var delMaxParsed = NetlinkMessageParser.parseMessages(delMaxFlow, delMaxFlow.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_FLOW_CMD_DEL, (byte) NetlinkLayouts.GENL_CMD.get(delMaxParsed.payload()));
            var delMaxAttrs = OpenVSwitchManager.extractOvsAttributes(delMaxParsed.payload()).getOrThrow();
            assertEquals(1, delMaxAttrs.size());
            assertEquals(OpenVSwitchManager.OVS_FLOW_ATTR_UFID, delMaxAttrs.getFirst().type());
            assertEquals(16, delMaxAttrs.getFirst().asBytes().length);

            MemorySegment delAllFlows = manager.buildDeleteAllFlows(7, arena).getOrThrow();
            var delAllParsed = NetlinkMessageParser.parseMessages(delAllFlows, delAllFlows.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_FLOW_CMD_DEL, (byte) NetlinkLayouts.GENL_CMD.get(delAllParsed.payload()));
            assertTrue(OpenVSwitchManager.extractOvsAttributes(delAllParsed.payload()).getOrThrow().isEmpty());

            // Packet execute + upcall decode (OVS_PACKET_ATTR_KEY is mandatory)
            byte[] pkt = new byte[] { 0x45, 0x00, 0x00, 0x28 };
            assertTrue(manager.buildExecutePacket(
                7, pkt, null, actions -> actions.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 3), arena
            ).isFailure());
            MemorySegment execPkt = manager.buildExecutePacket(
                7,
                pkt,
                key -> key.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, 2),
                actions -> actions.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 3),
                arena
            ).getOrThrow();
            var upcall = manager.parsePacketUpcalls(execPkt, execPkt.byteSize()).getOrThrow().getFirst();
            assertEquals(OpenVSwitchManager.OVS_PACKET_CMD_EXECUTE, upcall.cmd());
            assertEquals(4, upcall.packetData().length);
            assertEquals(2, upcall.keyAttributes().getFirst().asInt());

            // Dump sequence matching: ignore unrelated sequence, do not complete on standalone ACK
            int expectedSeq = (int) NetlinkLayouts.NLMSG_SEQ.get(dpReply);
            var wrongSeqMatch = OpenVSwitchManager.inspectDumpDatagram(dpReply, dpReply.byteSize(), expectedSeq + 99)
                .getOrThrow();
            assertEquals(false, wrongSeqMatch.hasMatching());
            assertTrue(wrongSeqMatch.hasNonMatching());
            assertEquals(false, wrongSeqMatch.finished());

            // Standalone ACK (NLMSG_ERROR errno=0) must NOT complete the dump
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 12L, expectedSeq);
            MemorySegment ackMsg = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .sequence(expectedSeq)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();
            var ackMatch = OpenVSwitchManager.inspectDumpDatagram(ackMsg, ackMsg.byteSize(), expectedSeq).getOrThrow();
            assertTrue(ackMatch.hasMatching());
            assertEquals(false, ackMatch.finished());

            // Mixed datagram filters out non-matching sequence frames before decoding
            MemorySegment unrelatedDp = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_DP_CMD_NEW,
                (short) 0,
                99,
                b -> b.attrString(OpenVSwitchManager.OVS_DP_ATTR_NAME, "other-dp"),
                arena
            ).getOrThrow();
            MemorySegment mixed = com.network.netlink.buffer.NetlinkMessageBuilder.concat(
                arena, java.util.List.of(unrelatedDp, dpReply)
            ).getOrThrow();
            var mixedMatch = OpenVSwitchManager.inspectDumpDatagram(mixed, mixed.byteSize(), expectedSeq).getOrThrow();
            assertTrue(mixedMatch.hasMatching());
            assertTrue(mixedMatch.hasNonMatching());
            assertTrue(mixedMatch.finished());

            MemorySegment filtered = OpenVSwitchManager.filterDatagramBySequence(
                mixed, mixed.byteSize(), expectedSeq, arena
            );
            var filteredDps = manager.parseDatapaths(filtered, filtered.byteSize()).getOrThrow();
            assertEquals(1, filteredDps.size());
            assertEquals("ovs-system", filteredDps.getFirst().name());

            // Retained FlowInfo attributes remain valid after source Arena/buffer is overwritten and closed
            OpenVSwitchManager.FlowInfo detachedFlow;
            try (Arena scratch = Arena.ofConfined()) {
                MemorySegment tempFlow = manager.buildAddFlow(
                    7,
                    key -> key.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, 11),
                    mask -> mask.attrInt(OpenVSwitchManager.OVS_KEY_ATTR_IN_PORT, -1),
                    actions -> actions.attrInt(OpenVSwitchManager.OVS_ACTION_ATTR_OUTPUT, 22),
                    ufid,
                    scratch
                ).getOrThrow();
                detachedFlow = manager.parseFlows(tempFlow, tempFlow.byteSize()).getOrThrow().getFirst();
                tempFlow.fill((byte) 0);
            }
            assertEquals(11, detachedFlow.keyAttributes().getFirst().asInt());
            assertEquals(-1, detachedFlow.maskAttributes().getFirst().asInt());
            assertEquals(22, detachedFlow.actionAttributes().getFirst().asInt());

            // NLMSG_DONE status propagation and NLM_F_DUMP_INTR rejection
            MemorySegment zeroStatus = arena.allocate(4, 4);
            zeroStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            MemorySegment doneOk = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkLayouts.NLM_F_MULTI)
                .sequence(expectedSeq)
                .rawHeader(zeroStatus)
                .build(arena).getOrThrow();
            assertTrue(manager.parseDatapaths(doneOk, doneOk.byteSize()).getOrThrow().isEmpty());

            MemorySegment errStatus = arena.allocate(4, 4);
            errStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, -12);
            MemorySegment doneErr = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkLayouts.NLM_F_MULTI)
                .sequence(expectedSeq)
                .rawHeader(errStatus)
                .build(arena).getOrThrow();
            var doneErrRes = manager.parseDatapaths(doneErr, doneErr.byteSize());
            assertTrue(doneErrRes.isFailure());
            if (doneErrRes instanceof Result.Failure<java.util.List<OpenVSwitchManager.DatapathInfo>, String>(var msg)) {
                assertTrue(msg.contains("-12"), "Expected errno in message: " + msg);
            }

            MemorySegment doneIntr = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags((short) (NetlinkLayouts.NLM_F_MULTI | OpenVSwitchManager.NLM_F_DUMP_INTR))
                .sequence(expectedSeq)
                .rawHeader(zeroStatus)
                .build(arena).getOrThrow();
            assertTrue(manager.parseDatapaths(doneIntr, doneIntr.byteSize()).isFailure());

            MemorySegment dataIntr = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_DP_CMD_NEW,
                (short) (NetlinkLayouts.NLM_F_MULTI | OpenVSwitchManager.NLM_F_DUMP_INTR),
                7,
                b -> b.attrString(OpenVSwitchManager.OVS_DP_ATTR_NAME, "ovs-system"),
                arena
            ).getOrThrow();
            assertTrue(manager.parseDatapaths(dataIntr, dataIntr.byteSize()).isFailure());

            // Malformed scalar attribute values return Result.Failure instead of escaping unchecked
            MemorySegment badDpFeatures = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_DP_CMD_NEW,
                (short) 0,
                7,
                b -> b.attrBytes(OpenVSwitchManager.OVS_DP_ATTR_USER_FEATURES, new byte[] { 0x01 }),
                arena
            ).getOrThrow();
            assertTrue(manager.parseDatapaths(badDpFeatures, badDpFeatures.byteSize()).isFailure());

            MemorySegment badVportPortNo = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_VPORT_CMD_NEW,
                (short) 0,
                7,
                b -> b.attrBytes(OpenVSwitchManager.OVS_VPORT_ATTR_PORT_NO, new byte[] { 0x01, 0x02 }),
                arena
            ).getOrThrow();
            assertTrue(manager.parseVports(badVportPortNo, badVportPortNo.byteSize()).isFailure());

            MemorySegment badFlowTcpFlags = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_FLOW_CMD_NEW,
                (short) 0,
                7,
                b -> b.attrBytes(OpenVSwitchManager.OVS_FLOW_ATTR_TCP_FLAGS, new byte[0]),
                arena
            ).getOrThrow();
            assertTrue(manager.parseFlows(badFlowTcpFlags, badFlowTcpFlags.byteSize()).isFailure());

            // Malformed nested flow/packet attributes fail instead of being silently treated as absent
            byte[] truncatedNested = new byte[] { 0x04, 0x00 };
            MemorySegment badFlowKey = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_FLOW_CMD_NEW, (short) 0, 7,
                b -> b.attrBytes((short) (OpenVSwitchManager.OVS_FLOW_ATTR_KEY | NetlinkLayouts.NLA_F_NESTED), truncatedNested),
                arena
            ).getOrThrow();
            assertTrue(manager.parseFlows(badFlowKey, badFlowKey.byteSize()).isFailure());

            MemorySegment badFlowMask = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_FLOW_CMD_NEW, (short) 0, 7,
                b -> b.attrBytes((short) (OpenVSwitchManager.OVS_FLOW_ATTR_MASK | NetlinkLayouts.NLA_F_NESTED), truncatedNested),
                arena
            ).getOrThrow();
            assertTrue(manager.parseFlows(badFlowMask, badFlowMask.byteSize()).isFailure());

            MemorySegment badFlowActions = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_FLOW_CMD_NEW, (short) 0, 7,
                b -> b.attrBytes((short) (OpenVSwitchManager.OVS_FLOW_ATTR_ACTIONS | NetlinkLayouts.NLA_F_NESTED), truncatedNested),
                arena
            ).getOrThrow();
            assertTrue(manager.parseFlows(badFlowActions, badFlowActions.byteSize()).isFailure());

            MemorySegment badPacketKey = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_PACKET_CMD_MISS, (short) 0, 7,
                b -> b.attrBytes((short) (OpenVSwitchManager.OVS_PACKET_ATTR_KEY | NetlinkLayouts.NLA_F_NESTED), truncatedNested),
                arena
            ).getOrThrow();
            assertTrue(manager.parsePacketUpcalls(badPacketKey, badPacketKey.byteSize()).isFailure());

            // Valid empty nested containers still succeed with empty lists
            MemorySegment emptyNestedFlow = manager.buildOvsCommand(
                OpenVSwitchManager.OVS_FLOW_CMD_NEW, (short) 0, 7,
                b -> b.attrNested(OpenVSwitchManager.OVS_FLOW_ATTR_KEY, k -> {})
                    .attrNested(OpenVSwitchManager.OVS_FLOW_ATTR_ACTIONS, a -> {}),
                arena
            ).getOrThrow();
            var emptyFlow = manager.parseFlows(emptyNestedFlow, emptyNestedFlow.byteSize()).getOrThrow().getFirst();
            assertTrue(emptyFlow.keyAttributes().isEmpty());
            assertTrue(emptyFlow.actionAttributes().isEmpty());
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
            assertTrue(manager.unsubscribeGroup("unknown").isFailure());
        }
    }
}
