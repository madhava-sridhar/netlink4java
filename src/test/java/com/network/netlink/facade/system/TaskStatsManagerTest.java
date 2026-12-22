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
    @DisplayName("should parse CpuDelayStats and reject undersized or null segments")
    void shouldParseCpuDelayStats() {
        assertTrue(TaskStatsManager.CpuDelayStats.fromSegment(null).isFailure());
        assertTrue(TaskStatsManager.CpuDelayStats.fromSegment(MemorySegment.NULL).isFailure());

        try (Arena arena = Arena.ofConfined()) {
            assertTrue(TaskStatsManager.CpuDelayStats.fromSegment(arena.allocate(24)).isFailure());

            MemorySegment seg = arena.allocate(32, 8);
            seg.set(ValueLayout.JAVA_LONG, 0, 4L);
            seg.set(ValueLayout.JAVA_LONG, 8, 1_000_000L);
            seg.set(ValueLayout.JAVA_LONG, 16, 800_000L);
            seg.set(ValueLayout.JAVA_LONG, 24, 25_000L);

            Result<TaskStatsManager.CpuDelayStats, String> res =
                TaskStatsManager.CpuDelayStats.fromSegment(seg);
            assertTrue(res.isSuccess());
            TaskStatsManager.CpuDelayStats stats = res.getOrThrow();
            assertEquals(4L, stats.cpuCount());
            assertEquals(1_000_000L, stats.cpuRunRealTotalNs());
            assertEquals(800_000L, stats.cpuRunVirtualTotalNs());
            assertEquals(25_000L, stats.cpuDelayTotalNs());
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
