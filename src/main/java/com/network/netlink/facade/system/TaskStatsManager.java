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
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.List;
import java.util.Map;

public final class TaskStatsManager implements AutoCloseable {

    public static final int NETLINK_GENERIC = GenericNetlinkManager.NETLINK_GENERIC;
    public static final short GENL_ID_CTRL = 16;

    // nlctrl (<linux/genetlink.h>)
    public static final byte CTRL_CMD_GETFAMILY = 3;
    public static final short CTRL_ATTR_FAMILY_ID = 1;
    public static final short CTRL_ATTR_FAMILY_NAME = 2;

    // taskstats (<linux/taskstats.h>)
    public static final String TASKSTATS_GENL_NAME = "TASKSTATS";
    public static final byte TASKSTATS_CMD_GET = 1;
    public static final short TASKSTATS_CMD_ATTR_PID = 1;
    public static final short TASKSTATS_CMD_ATTR_TGID = 2;

    public static final short NLM_F_REQUEST = GenericNetlinkManager.NLM_F_REQUEST;
    public static final short NLM_F_ACK = GenericNetlinkManager.NLM_F_ACK;

    private final GenericNetlinkManager genl;

    TaskStatsManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    public record CpuDelayStats(
        long cpuCount,
        long cpuRunRealTotalNs,
        long cpuRunVirtualTotalNs,
        long cpuDelayTotalNs
    ) {
        // Mirrors core early taskstats accounting fields; verify exact struct taskstats
        // field offsets against your target kernel's <linux/taskstats.h> layout.
        public static Result<CpuDelayStats, String> fromSegment(MemorySegment stats) {
            if (stats == null || stats.equals(MemorySegment.NULL) || stats.byteSize() < 32) {
                return Result.failure("taskstats payload too small for CPU delay accounting");
            }
            return Result.success(new CpuDelayStats(
                stats.get(ValueLayout.JAVA_LONG, 0),
                stats.get(ValueLayout.JAVA_LONG, 8),
                stats.get(ValueLayout.JAVA_LONG, 16),
                stats.get(ValueLayout.JAVA_LONG, 24)
            ));
        }
    }

    public static Result<TaskStatsManager, String> open(short resolvedFamilyId) {
        if (resolvedFamilyId <= 0) {
            return Result.failure("Resolved TASKSTATS family ID must be positive: " + resolvedFamilyId);
        }

        GenlFamilySpec spec = new GenlFamilySpec(TASKSTATS_GENL_NAME, resolvedFamilyId, (byte) 1, Map.of());
        return GenericNetlinkManager.open(spec).map(TaskStatsManager::new);
    }

    public Result<MemorySegment, String> buildFamilyLookupRequest(Arena targetArena) {
        return NetlinkMessageBuilder.create(GENL_ID_CTRL)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(genl.nextSequence())
            .portId(0)
            .genericHeader(CTRL_CMD_GETFAMILY, (byte) 1, (short) 0)
            .attrString(CTRL_ATTR_FAMILY_NAME, TASKSTATS_GENL_NAME)
            .build(targetArena);
    }

    public Result<Short, String> parseFamilyIdResponse(MemorySegment buffer, long bytesRead) {
        final var outcome = new Object() {
            Result<Short, String> value;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    outcome.value = NetlinkMessageParser.parseErrorPayload(payload)
                        .flatMap(nlErr -> Result.failure("Kernel error during family lookup: " + nlErr.errorCode()));
                    return false;
                }
                if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() <= genlHdrSize) {
                    return true;
                }

                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<Void, String> attrScan = NetlinkMessageParser.forEachAttribute(attrSlice, (attrType, val) -> {
                    if (attrType == CTRL_ATTR_FAMILY_ID && val.byteSize() >= Short.BYTES) {
                        outcome.value = Result.success(val.get(ValueLayout.JAVA_SHORT_UNALIGNED, 0L));
                        return false;
                    }
                    return true;
                });

                if (attrScan instanceof Result.Failure<Void, String>(var attrErr)) {
                    outcome.value = Result.failure("Failed to parse family attributes: " + attrErr);
                    return false;
                }
                return outcome.value == null;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure("Failed to parse family lookup response: " + err);
        }
        if (outcome.value != null) {
            return outcome.value;
        }
        return Result.failure("CTRL_ATTR_FAMILY_ID not found in response for " + TASKSTATS_GENL_NAME);
    }

    public Result<MemorySegment, String> buildPidStatsRequest(int pid, Arena targetArena) {
        if (pid <= 0) {
            return Result.failure("PID must be positive: " + pid);
        }
        return genl.buildCommandWithIntAttr(
            TASKSTATS_CMD_GET,
            (short) 0,
            TASKSTATS_CMD_ATTR_PID,
            pid,
            targetArena
        );
    }

    public Result<MemorySegment, String> buildTgidStatsRequest(int tgid, Arena targetArena) {
        if (tgid <= 0) {
            return Result.failure("TGID must be positive: " + tgid);
        }
        return genl.buildCommandWithIntAttr(
            TASKSTATS_CMD_GET,
            (short) 0,
            TASKSTATS_CMD_ATTR_TGID,
            tgid,
            targetArena
        );
    }

    public Result<List<NetlinkMessageParser.ParsedMessage>, String> parseStatsStream(
        MemorySegment buffer,
        long bytesRead
    ) {
        return genl.parseStream(buffer, bytesRead);
    }

    /**
     * Streaming zero-list visitor over incoming {@code taskstats} messages.
     */
    public Result<Void, String> forEachStatsMessage(
        MemorySegment buffer,
        long bytesRead,
        NetlinkMessageParser.MessageVisitor visitor
    ) {
        return NetlinkMessageParser.forEachMessage(buffer, bytesRead, visitor);
    }

    public NetlinkSocket socket() {
        return genl != null ? genl.socket() : null;
    }

    public short getTaskStatsFamilyId() {
        return genl.spec().familyId();
    }

    public int getFileDescriptor() {
        return genl.getFileDescriptor();
    }

    @Override
    public void close() {
        if (genl != null) {
            genl.close();
        }
    }
}
