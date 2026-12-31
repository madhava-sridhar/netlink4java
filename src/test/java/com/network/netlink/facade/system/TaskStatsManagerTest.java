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

package com.network.netlink.facade.system;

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

class TaskStatsManagerTest {

    private static TaskStatsManager newOfflineManager(short familyId) throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(TaskStatsManager.TASKSTATS_GENL_NAME, familyId, (byte) 1, Map.of());
        Constructor<GenericNetlinkManager> ctor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        ctor.setAccessible(true);
        return new TaskStatsManager(ctor.newInstance(spec, null));
    }

    @Test
    @DisplayName("should reject non-positive family ID when opening TaskStatsManager")
    void shouldRejectNonPositiveFamilyId() {
        assertTrue(TaskStatsManager.open((short) 0).isFailure());
        assertTrue(TaskStatsManager.open((short) -5).isFailure());
    }

    @Test
    @DisplayName("should parse CpuDelayStats from 64-bit struct taskstats offsets and unwrap AGGR_PID/TGID")
    void shouldParseCpuDelayStats() throws Exception {
        assertTrue(TaskStatsManager.CpuDelayStats.fromSegment(null).isFailure());
        assertTrue(TaskStatsManager.CpuDelayStats.fromSegment(MemorySegment.NULL).isFailure());

        try (TaskStatsManager manager = newOfflineManager((short) 27);
             Arena arena = Arena.ofConfined()) {
            assertTrue(TaskStatsManager.CpuDelayStats.fromSegment(arena.allocate(64)).isFailure());

            byte[] rawStats = new byte[(int) TaskStatsManager.TASKSTATS_MIN_BYTES];
            MemorySegment seg = MemorySegment.ofArray(rawStats);
            seg.set(ValueLayout.JAVA_SHORT_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_VERSION, (short) 12);
            seg.set(ValueLayout.JAVA_INT_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_EXITCODE, 0);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_CPU_COUNT, 4L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_CPU_DELAY_TOTAL, 25_000L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_BLKIO_COUNT, 9L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_BLKIO_DELAY_TOTAL, 50_000L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_SWAPIN_COUNT, 2L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_SWAPIN_DELAY_TOTAL, 10_000L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_CPU_RUN_REAL_TOTAL, 1_000_000L);
            seg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_CPU_RUN_VIRTUAL_TOTAL, 800_000L);

            Result<TaskStatsManager.CpuDelayStats, String> res =
                TaskStatsManager.CpuDelayStats.fromSegment(seg);
            assertTrue(res.isSuccess());
            TaskStatsManager.CpuDelayStats stats = res.getOrThrow();
            assertEquals(4L, stats.cpuCount());
            assertEquals(1_000_000L, stats.cpuRunRealTotalNs());
            assertEquals(800_000L, stats.cpuRunVirtualTotalNs());
            assertEquals(25_000L, stats.cpuDelayTotalNs());

            // Unwrap nested TASKSTATS_TYPE_AGGR_PID and TASKSTATS_TYPE_AGGR_TGID reply
            MemorySegment aggrReply = NetlinkMessageBuilder.create((short) 27)
                .genericHeader(TaskStatsManager.TASKSTATS_CMD_NEW, (byte) 1, (short) 0)
                .attrNested(TaskStatsManager.TASKSTATS_TYPE_AGGR_PID, aggr -> aggr
                    .attrInt(TaskStatsManager.TASKSTATS_TYPE_PID, 4242)
                    .attrBytes(TaskStatsManager.TASKSTATS_TYPE_STATS, rawStats))
                .attrNested(TaskStatsManager.TASKSTATS_TYPE_AGGR_TGID, aggr -> aggr
                    .attrInt(TaskStatsManager.TASKSTATS_TYPE_TGID, 9001)
                    .attrBytes(TaskStatsManager.TASKSTATS_TYPE_STATS, rawStats))
                .build(arena)
                .getOrThrow();

            List<TaskStatsManager.TaskStatsEntry> entries =
                manager.parseAggregatedStats(aggrReply, aggrReply.byteSize()).getOrThrow();
            assertEquals(2, entries.size());
            assertEquals(4242, entries.get(0).id());
            assertEquals(false, entries.get(0).isTgid());
            assertEquals((short) 12, entries.get(0).version());
            assertEquals(9L, entries.get(0).blkioCount());
            assertEquals(25_000L, entries.get(0).cpuDelayStats().cpuDelayTotalNs());
            assertEquals(9001, entries.get(1).id());
            assertEquals(true, entries.get(1).isTgid());

            // CPU mask registration/deregistration request builders
            assertTrue(manager.buildRegisterCpuMaskRequest("0-3", arena).isSuccess());
            assertTrue(manager.buildDeregisterCpuMaskRequest("0-3", arena).isSuccess());
            assertTrue(manager.buildRegisterCpuMaskRequest(" ", arena).isFailure());

            // Extended v8+ 328-byte struct taskstats decoding
            byte[] extRaw = new byte[(int) TaskStatsManager.TASKSTATS_EXTENDED_MIN_BYTES];
            System.arraycopy(rawStats, 0, extRaw, 0, rawStats.length);
            MemorySegment extSeg = MemorySegment.ofArray(extRaw);
            byte[] comm = "java".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            MemorySegment.copy(comm, 0, extSeg, ValueLayout.JAVA_BYTE, TaskStatsManager.TASKSTATS_OFFSET_AC_COMM, comm.length);
            extSeg.set(ValueLayout.JAVA_INT_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_UID, 1000);
            extSeg.set(ValueLayout.JAVA_INT_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_GID, 1000);
            extSeg.set(ValueLayout.JAVA_INT_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_PID, 4242);
            extSeg.set(ValueLayout.JAVA_INT_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_PPID, 1);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_UTIME, 500_000L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_AC_STIME, 120_000L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_HIWATER_RSS, 65536L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_READ_BYTES, 1_048_576L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_WRITE_BYTES, 524_288L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_NVCSW, 300L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_NIVCSW, 45L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_FREEPAGES_COUNT, 7L);
            extSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, TaskStatsManager.TASKSTATS_OFFSET_FREEPAGES_DELAY_TOTAL, 9000L);

            MemorySegment extReply = NetlinkMessageBuilder.create((short) 27)
                .genericHeader(TaskStatsManager.TASKSTATS_CMD_NEW, (byte) 1, (short) 0)
                .attrNested(TaskStatsManager.TASKSTATS_TYPE_AGGR_PID, aggr -> aggr
                    .attrInt(TaskStatsManager.TASKSTATS_TYPE_PID, 4242)
                    .attrBytes(TaskStatsManager.TASKSTATS_TYPE_STATS, extRaw))
                .build(arena).getOrThrow();
            var extEntries = manager.parseExtendedAggregatedStats(extReply, extReply.byteSize()).getOrThrow();
            assertEquals(1, extEntries.size());
            var ext = extEntries.getFirst().extended();
            assertEquals("java", ext.comm());
            assertEquals(1000, ext.uid());
            assertEquals(4242, ext.pid());
            assertEquals(500_000L, ext.userTimeUs());
            assertEquals(65536L, ext.hiwaterRssKb());
            assertEquals(1_048_576L, ext.readBytes());
            assertEquals(300L, ext.voluntaryCtxSwitches());
            assertEquals(7L, ext.freepagesCount());

            // CGROUPSTATS request & reply decode
            assertTrue(manager.buildCgroupStatsRequest(-1, arena).isFailure());
            MemorySegment cgReq = manager.buildCgroupStatsRequest(12, arena).getOrThrow();
            var cgParsed = manager.parseStatsStream(cgReq, cgReq.byteSize()).getOrThrow().getFirst();
            assertEquals(TaskStatsManager.CGROUPSTATS_CMD_GET, (byte) NetlinkLayouts.GENL_CMD.get(cgParsed.payload()));

            byte[] cgBytes = new byte[TaskStatsManager.CGROUPSTATS_BYTE_SIZE];
            MemorySegment cgSeg = MemorySegment.ofArray(cgBytes);
            cgSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, 0L, 10L);
            cgSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, 8L, 2L);
            cgSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, 16L, 0L);
            cgSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, 24L, 1L);
            cgSeg.set(ValueLayout.JAVA_LONG_UNALIGNED, 32L, 3L);
            MemorySegment cgReply = NetlinkMessageBuilder.create((short) 27)
                .genericHeader(TaskStatsManager.CGROUPSTATS_CMD_NEW, (byte) 1, (short) 0)
                .attrBytes(TaskStatsManager.CGROUPSTATS_TYPE_CGROUP_STATS, cgBytes)
                .build(arena).getOrThrow();
            var cgStats = manager.parseCgroupStats(cgReply, cgReply.byteSize()).getOrThrow();
            assertEquals(10L, cgStats.nrSleeping());
            assertEquals(2L, cgStats.nrRunning());
            assertEquals(1L, cgStats.nrUninterruptible());
            assertEquals(3L, cgStats.nrIoWait());
        }
    }

    @Test
    @DisplayName("should build family lookup, PID, and TGID requests and parse family response")
    void shouldBuildRequestsAndParseFamilyResponse() throws Exception {
        short familyId = 27;
        try (TaskStatsManager manager = newOfflineManager(familyId);
             Arena arena = Arena.ofConfined()) {

            assertEquals(familyId, manager.getTaskStatsFamilyId());

            // Family lookup request
            MemorySegment lookupReq = manager.buildFamilyLookupRequest(arena).getOrThrow();
            var lookupParsed = manager.parseStatsStream(lookupReq, lookupReq.byteSize()).getOrThrow();
            assertEquals(TaskStatsManager.GENL_ID_CTRL, lookupParsed.getFirst().type());

            // Family ID response parsing
            MemorySegment familyResp = NetlinkMessageBuilder.create(TaskStatsManager.GENL_ID_CTRL)
                .genericHeader((byte) 1, (byte) 1, (short) 0)
                .attrString(TaskStatsManager.CTRL_ATTR_FAMILY_NAME, TaskStatsManager.TASKSTATS_GENL_NAME)
                .attrShort(TaskStatsManager.CTRL_ATTR_FAMILY_ID, familyId)
                .build(arena)
                .getOrThrow();
            assertEquals(familyId, manager.parseFamilyIdResponse(familyResp, familyResp.byteSize()).getOrThrow());

            // Family error & missing attribute
            MemorySegment errPayload = arena.allocate(20, 4);
            errPayload.set(ValueLayout.JAVA_INT, 0, -2);
            MemorySegment errResp = NetlinkMessageBuilder.create(NetlinkLayouts.NLMSG_ERROR)
                .rawHeader(errPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(manager.parseFamilyIdResponse(errResp, errResp.byteSize()).isFailure());

            MemorySegment missingResp = NetlinkMessageBuilder.create(TaskStatsManager.GENL_ID_CTRL)
                .genericHeader((byte) 1, (byte) 1, (short) 0)
                .attrString(TaskStatsManager.CTRL_ATTR_FAMILY_NAME, TaskStatsManager.TASKSTATS_GENL_NAME)
                .build(arena)
                .getOrThrow();
            assertTrue(manager.parseFamilyIdResponse(missingResp, missingResp.byteSize()).isFailure());

            // PID and TGID validation and building
            assertTrue(manager.buildPidStatsRequest(0, arena).isFailure());
            assertTrue(manager.buildPidStatsRequest(-1, arena).isFailure());
            assertTrue(manager.buildTgidStatsRequest(0, arena).isFailure());
            assertTrue(manager.buildTgidStatsRequest(-10, arena).isFailure());

            MemorySegment pidReq = manager.buildPidStatsRequest(4242, arena).getOrThrow();
            List<NetlinkMessageParser.ParsedMessage> pidMsgs =
                manager.parseStatsStream(pidReq, pidReq.byteSize()).getOrThrow();
            assertEquals(familyId, pidMsgs.getFirst().type());
            var pidAttrs = NetlinkMessageParser.parseAttributes(
                pidMsgs.getFirst().payload().asSlice(4, pidMsgs.getFirst().payload().byteSize() - 4)
            ).getOrThrow();
            assertEquals(TaskStatsManager.TASKSTATS_CMD_ATTR_PID, pidAttrs.getFirst().type());
            assertEquals(4242, pidAttrs.getFirst().asInt());

            MemorySegment tgidReq = manager.buildTgidStatsRequest(9001, arena).getOrThrow();
            var tgidMsgs = manager.parseStatsStream(tgidReq, tgidReq.byteSize()).getOrThrow();
            var tgidAttrs = NetlinkMessageParser.parseAttributes(
                tgidMsgs.getFirst().payload().asSlice(4, tgidMsgs.getFirst().payload().byteSize() - 4)
            ).getOrThrow();
            assertEquals(TaskStatsManager.TASKSTATS_CMD_ATTR_TGID, tgidAttrs.getFirst().type());
            assertEquals(9001, tgidAttrs.getFirst().asInt());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live TaskStatsManager socket on Linux")
    void shouldOpenLiveTaskStatsManagerOnLinux() {
        Result<TaskStatsManager, String> openRes = TaskStatsManager.open((short) 20);
        assertTrue(openRes.isSuccess(), () -> "NETLINK_GENERIC failed: " + openRes);
        try (TaskStatsManager manager = openRes.getOrThrow()) {
            assertTrue(manager.getFileDescriptor() >= 0);
        }
    }
}
