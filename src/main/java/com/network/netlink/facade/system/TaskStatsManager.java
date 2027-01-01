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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Generic Netlink facade for the Linux {@code TASKSTATS} per-task/per-process delay accounting
 * and {@code CGROUPSTATS} subsystem ({@code NETLINK_GENERIC}, family {@value #TASKSTATS_GENL_NAME},
 * {@code <linux/taskstats.h>} and {@code <linux/cgroupstats.h>}).
 *
 * <p><b>Linux context:</b> Linux {@code taskstats} exposes fine-grained per-thread (PID),
 * per-process (TGID), and per-cgroup kernel accounting metrics—such as CPU run time, scheduler
 * run-queue wait delay, block I/O wait, swap-in delay, memory/page-fault/RSS high-water marks,
 * storage I/O bytes, context switches, and cgroup task state counts—without polling {@code /proc}.
 * Because {@value #TASKSTATS_GENL_NAME} is a Generic Netlink family, its numeric family ID is
 * assigned dynamically by the kernel and must be resolved via
 * {@link com.network.netlink.protocol.generic.GenlController#parseFamilySpecResponse} (or
 * {@link #buildFamilyLookupRequest} / {@link #parseFamilyIdResponse}). Reading taskstats on
 * modern kernels typically requires {@code CAP_NET_ADMIN} (or root privileges).
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a {@code NETLINK_GENERIC} socket for the resolved {@code TASKSTATS}
 *       family via {@link #open(short)} or {@link #open(GenlFamilySpec)}.</li>
 *   <li>Builds off-heap {@code TASKSTATS_CMD_GET} requests by PID ({@link #buildPidStatsRequest}),
 *       TGID ({@link #buildTgidStatsRequest}), CPU-mask exit-notification registration/deregistration
 *       ({@link #buildRegisterCpuMaskRequest}, {@link #buildDeregisterCpuMaskRequest}), and
 *       {@code CGROUPSTATS_CMD_GET} requests by cgroup directory FD
 *       ({@link #buildCgroupStatsRequest}).</li>
 *   <li>Decodes {@code TASKSTATS_TYPE_AGGR_PID}/{@code TGID} replies into {@link TaskStatsEntry}
 *       ({@link #parseAggregatedStats}) or full 328-byte v8+ {@link ExtendedTaskStatsEntry}
 *       ({@link #parseExtendedAggregatedStats}), and {@code CGROUPSTATS_TYPE_CGROUP_STATS}
 *       replies into {@link CgroupStats} ({@link #parseCgroupStats}).</li>
 *   <li>Provides live query helpers ({@link #getPidStats}, {@link #getTgidStats},
 *       {@link #getCgroupStats}, {@link #registerCpuMask}, {@link #deregisterCpuMask}) as well
 *       as raw streaming helpers ({@link #parseStatsStream}, {@link #forEachStatsMessage}).</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * // Resolve the live "TASKSTATS" family ID via GenlController in production;
 * // family ID 27 below is an illustrative placeholder.
 * Result<TaskStatsManager, String> openRes = TaskStatsManager.open((short) 27);
 * if (openRes instanceof Result.Success<TaskStatsManager, String>(var taskStats)) {
 *     try (taskStats) {
 *         var entries = taskStats.getPidStats(1, 2000).getOrThrow();
 *         for (TaskStatsManager.TaskStatsEntry entry : entries) {
 *             System.out.println("PID " + entry.id()
 *                 + " cpuDelayNs=" + entry.cpuDelayStats().cpuDelayTotalNs());
 *         }
 *     }
 * }
 * }</pre>
 */
public final class TaskStatsManager implements AutoCloseable {

    public static final int NETLINK_GENERIC = GenericNetlinkManager.NETLINK_GENERIC;
    public static final short GENL_ID_CTRL = 16;

    // nlctrl (<linux/genetlink.h>)
    public static final byte CTRL_CMD_GETFAMILY = 3;
    public static final short CTRL_ATTR_FAMILY_ID = 1;
    public static final short CTRL_ATTR_FAMILY_NAME = 2;

    // taskstats commands & request attributes (<linux/taskstats.h>)
    public static final String TASKSTATS_GENL_NAME = "TASKSTATS";
    public static final byte TASKSTATS_CMD_GET = 1;
    public static final byte TASKSTATS_CMD_NEW = 2;
    public static final short TASKSTATS_CMD_ATTR_PID = 1;
    public static final short TASKSTATS_CMD_ATTR_TGID = 2;
    public static final short TASKSTATS_CMD_ATTR_REGISTER_CPUMASK = 3;
    public static final short TASKSTATS_CMD_ATTR_DEREGISTER_CPUMASK = 4;

    // cgroupstats commands & attributes (<linux/cgroupstats.h>; CGROUPSTATS_CMD_UNSPEC = __TASKSTATS_CMD_MAX = 3)
    public static final byte CGROUPSTATS_CMD_GET = 4;
    public static final byte CGROUPSTATS_CMD_NEW = 5;
    public static final short CGROUPSTATS_CMD_ATTR_FD = 1;
    public static final short CGROUPSTATS_TYPE_CGROUP_STATS = 1;
    public static final int CGROUPSTATS_BYTE_SIZE = 40;

    // taskstats reply attributes (<linux/taskstats.h>)
    public static final short TASKSTATS_TYPE_PID = 1;
    public static final short TASKSTATS_TYPE_TGID = 2;
    public static final short TASKSTATS_TYPE_STATS = 3;
    public static final short TASKSTATS_TYPE_AGGR_PID = 4;
    public static final short TASKSTATS_TYPE_AGGR_TGID = 5;

    // 64-bit Linux struct taskstats field byte offsets (<linux/taskstats.h>)
    public static final int TS_COMM_LEN = 32;
    public static final long TASKSTATS_OFFSET_VERSION = 0L;
    public static final long TASKSTATS_OFFSET_AC_EXITCODE = 4L;
    public static final long TASKSTATS_OFFSET_AC_FLAG = 8L;
    public static final long TASKSTATS_OFFSET_AC_NICE = 9L;
    public static final long TASKSTATS_OFFSET_CPU_COUNT = 16L;
    public static final long TASKSTATS_OFFSET_CPU_DELAY_TOTAL = 24L;
    public static final long TASKSTATS_OFFSET_BLKIO_COUNT = 32L;
    public static final long TASKSTATS_OFFSET_BLKIO_DELAY_TOTAL = 40L;
    public static final long TASKSTATS_OFFSET_SWAPIN_COUNT = 48L;
    public static final long TASKSTATS_OFFSET_SWAPIN_DELAY_TOTAL = 56L;
    public static final long TASKSTATS_OFFSET_CPU_RUN_REAL_TOTAL = 64L;
    public static final long TASKSTATS_OFFSET_CPU_RUN_VIRTUAL_TOTAL = 72L;
    /** Minimum byte size covering delay-accounting fields through {@code cpu_run_virtual_total}. */
    public static final long TASKSTATS_MIN_BYTES = 80L;

    // Extended accounting & I/O offsets (aligned(8) boundaries in <linux/taskstats.h>, v8+)
    public static final long TASKSTATS_OFFSET_AC_COMM = 80L;
    public static final long TASKSTATS_OFFSET_AC_SCHED = 112L;
    public static final long TASKSTATS_OFFSET_AC_UID = 120L;
    public static final long TASKSTATS_OFFSET_AC_GID = 124L;
    public static final long TASKSTATS_OFFSET_AC_PID = 128L;
    public static final long TASKSTATS_OFFSET_AC_PPID = 132L;
    public static final long TASKSTATS_OFFSET_AC_BTIME = 136L;
    public static final long TASKSTATS_OFFSET_AC_ETIME = 144L;
    public static final long TASKSTATS_OFFSET_AC_UTIME = 152L;
    public static final long TASKSTATS_OFFSET_AC_STIME = 160L;
    public static final long TASKSTATS_OFFSET_AC_MINFLT = 168L;
    public static final long TASKSTATS_OFFSET_AC_MAJFLT = 176L;
    public static final long TASKSTATS_OFFSET_COREMEM = 184L;
    public static final long TASKSTATS_OFFSET_VIRTMEM = 192L;
    public static final long TASKSTATS_OFFSET_HIWATER_RSS = 200L;
    public static final long TASKSTATS_OFFSET_HIWATER_VM = 208L;
    public static final long TASKSTATS_OFFSET_READ_CHAR = 216L;
    public static final long TASKSTATS_OFFSET_WRITE_CHAR = 224L;
    public static final long TASKSTATS_OFFSET_READ_SYSCALLS = 232L;
    public static final long TASKSTATS_OFFSET_WRITE_SYSCALLS = 240L;
    public static final long TASKSTATS_OFFSET_READ_BYTES = 248L;
    public static final long TASKSTATS_OFFSET_WRITE_BYTES = 256L;
    public static final long TASKSTATS_OFFSET_CANCELLED_WRITE_BYTES = 264L;
    public static final long TASKSTATS_OFFSET_NVCSW = 272L;
    public static final long TASKSTATS_OFFSET_NIVCSW = 280L;
    public static final long TASKSTATS_OFFSET_FREEPAGES_COUNT = 312L;
    public static final long TASKSTATS_OFFSET_FREEPAGES_DELAY_TOTAL = 320L;
    /** Minimum byte size covering full v8+ {@code struct taskstats} through {@code freepages_delay_total}. */
    public static final long TASKSTATS_EXTENDED_MIN_BYTES = 328L;

    public static final short NLM_F_REQUEST = GenericNetlinkManager.NLM_F_REQUEST;
    public static final short NLM_F_ACK = GenericNetlinkManager.NLM_F_ACK;

    private final GenericNetlinkManager genl;

    TaskStatsManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    /**
     * CPU delay-accounting metrics decoded from a 64-bit Linux {@code struct taskstats} payload
     * ({@code <linux/taskstats.h>}): {@code cpu_count} (offset 16), {@code cpu_delay_total}
     * (offset 24), {@code cpu_run_real_total} (offset 64), and {@code cpu_run_virtual_total}
     * (offset 72).
     */
    public record CpuDelayStats(
        long cpuCount,
        long cpuRunRealTotalNs,
        long cpuRunVirtualTotalNs,
        long cpuDelayTotalNs
    ) {
        public static Result<CpuDelayStats, String> fromSegment(MemorySegment stats) {
            if (stats == null || stats.equals(MemorySegment.NULL) || stats.byteSize() < TASKSTATS_MIN_BYTES) {
                return Result.failure(
                    "taskstats payload too small for struct taskstats delay accounting (need >= "
                        + TASKSTATS_MIN_BYTES + " bytes)"
                );
            }
            return Result.success(new CpuDelayStats(
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_CPU_COUNT),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_CPU_RUN_REAL_TOTAL),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_CPU_RUN_VIRTUAL_TOTAL),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_CPU_DELAY_TOTAL)
            ));
        }
    }

    /**
     * Decoded {@code TASKSTATS_TYPE_AGGR_PID} or {@code TASKSTATS_TYPE_AGGR_TGID} reply entry
     * combining the kernel task/process ID with its parsed {@code struct taskstats} delay metrics.
     */
    public record TaskStatsEntry(
        int id,
        boolean isTgid,
        short version,
        int exitCode,
        CpuDelayStats cpuDelayStats,
        long blkioCount,
        long blkioDelayTotalNs,
        long swapinCount,
        long swapinDelayTotalNs
    ) {
        public static Result<TaskStatsEntry, String> fromTaskStatsSegment(
            int id,
            boolean isTgid,
            MemorySegment stats
        ) {
            Result<CpuDelayStats, String> cpuRes = CpuDelayStats.fromSegment(stats);
            if (cpuRes instanceof Result.Failure<CpuDelayStats, String>(var err)) {
                return Result.failure(err);
            }
            return Result.success(new TaskStatsEntry(
                id,
                isTgid,
                stats.get(ValueLayout.JAVA_SHORT_UNALIGNED, TASKSTATS_OFFSET_VERSION),
                stats.get(ValueLayout.JAVA_INT_UNALIGNED, TASKSTATS_OFFSET_AC_EXITCODE),
                cpuRes.getOrThrow(),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_BLKIO_COUNT),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_BLKIO_DELAY_TOTAL),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_SWAPIN_COUNT),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_SWAPIN_DELAY_TOTAL)
            ));
        }
    }

    /**
     * Extended v8+ {@code struct taskstats} fields (process identity, CPU utime/stime, page faults,
     * RSS/VM high-water marks, storage I/O bytes, context switches, and freepages reclaim delay).
     */
    public record ExtendedTaskStats(
        String comm,
        int uid,
        int gid,
        int pid,
        int ppid,
        int beginTimeSec,
        long elapsedTimeUs,
        long userTimeUs,
        long sysTimeUs,
        long minorPageFaults,
        long majorPageFaults,
        long hiwaterRssKb,
        long hiwaterVmKb,
        long readBytes,
        long writeBytes,
        long voluntaryCtxSwitches,
        long involuntaryCtxSwitches,
        long freepagesCount,
        long freepagesDelayTotalNs
    ) {
        public static Result<ExtendedTaskStats, String> fromSegment(MemorySegment stats) {
            if (stats == null || stats.equals(MemorySegment.NULL) || stats.byteSize() < TASKSTATS_EXTENDED_MIN_BYTES) {
                return Result.failure(
                    "taskstats payload too small for extended struct taskstats (need >= "
                        + TASKSTATS_EXTENDED_MIN_BYTES + " bytes)"
                );
            }
            byte[] commBytes = new byte[TS_COMM_LEN];
            MemorySegment.copy(stats, ValueLayout.JAVA_BYTE, TASKSTATS_OFFSET_AC_COMM, commBytes, 0, TS_COMM_LEN);
            int commLen = 0;
            while (commLen < TS_COMM_LEN && commBytes[commLen] != 0) {
                commLen++;
            }
            String comm = new String(commBytes, 0, commLen, StandardCharsets.UTF_8);
            return Result.success(new ExtendedTaskStats(
                comm,
                stats.get(ValueLayout.JAVA_INT_UNALIGNED, TASKSTATS_OFFSET_AC_UID),
                stats.get(ValueLayout.JAVA_INT_UNALIGNED, TASKSTATS_OFFSET_AC_GID),
                stats.get(ValueLayout.JAVA_INT_UNALIGNED, TASKSTATS_OFFSET_AC_PID),
                stats.get(ValueLayout.JAVA_INT_UNALIGNED, TASKSTATS_OFFSET_AC_PPID),
                stats.get(ValueLayout.JAVA_INT_UNALIGNED, TASKSTATS_OFFSET_AC_BTIME),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_AC_ETIME),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_AC_UTIME),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_AC_STIME),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_AC_MINFLT),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_AC_MAJFLT),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_HIWATER_RSS),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_HIWATER_VM),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_READ_BYTES),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_WRITE_BYTES),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_NVCSW),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_NIVCSW),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_FREEPAGES_COUNT),
                stats.get(ValueLayout.JAVA_LONG_UNALIGNED, TASKSTATS_OFFSET_FREEPAGES_DELAY_TOTAL)
            ));
        }
    }

    /** Aggregated entry combining base delay stats and extended v8+ {@code struct taskstats} fields. */
    public record ExtendedTaskStatsEntry(TaskStatsEntry base, ExtendedTaskStats extended) {}

    /** Decoded 40-byte {@code struct cgroupstats} ({@code <linux/cgroupstats.h>}). */
    public record CgroupStats(
        long nrSleeping,
        long nrRunning,
        long nrStopped,
        long nrUninterruptible,
        long nrIoWait
    ) {
        public static Result<CgroupStats, String> fromSegment(MemorySegment seg) {
            if (seg == null || seg.equals(MemorySegment.NULL) || seg.byteSize() < CGROUPSTATS_BYTE_SIZE) {
                return Result.failure(
                    "cgroupstats payload too small (need >= " + CGROUPSTATS_BYTE_SIZE + " bytes)"
                );
            }
            return Result.success(new CgroupStats(
                seg.get(ValueLayout.JAVA_LONG_UNALIGNED, 0L),
                seg.get(ValueLayout.JAVA_LONG_UNALIGNED, 8L),
                seg.get(ValueLayout.JAVA_LONG_UNALIGNED, 16L),
                seg.get(ValueLayout.JAVA_LONG_UNALIGNED, 24L),
                seg.get(ValueLayout.JAVA_LONG_UNALIGNED, 32L)
            ));
        }
    }

    public static Result<TaskStatsManager, String> open(GenlFamilySpec spec) {
        if (spec == null) {
            return Result.failure("GenlFamilySpec must not be null");
        }
        return GenericNetlinkManager.open(spec).map(TaskStatsManager::new);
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

    public Result<MemorySegment, String> buildRegisterCpuMaskRequest(String cpuMask, Arena targetArena) {
        if (cpuMask == null || cpuMask.isBlank()) {
            return Result.failure("CPU mask must not be blank");
        }
        return genl.buildCommandWithStringAttr(
            TASKSTATS_CMD_GET,
            (short) 0,
            TASKSTATS_CMD_ATTR_REGISTER_CPUMASK,
            cpuMask.trim(),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeregisterCpuMaskRequest(String cpuMask, Arena targetArena) {
        if (cpuMask == null || cpuMask.isBlank()) {
            return Result.failure("CPU mask must not be blank");
        }
        return genl.buildCommandWithStringAttr(
            TASKSTATS_CMD_GET,
            (short) 0,
            TASKSTATS_CMD_ATTR_DEREGISTER_CPUMASK,
            cpuMask.trim(),
            targetArena
        );
    }

    /**
     * Builds a {@code CGROUPSTATS_CMD_GET} request querying task-state counts for the cgroup
     * directory referenced by open file descriptor {@code cgroupDirFd}.
     */
    public Result<MemorySegment, String> buildCgroupStatsRequest(int cgroupDirFd, Arena targetArena) {
        if (cgroupDirFd < 0) {
            return Result.failure("Cgroup directory FD must be non-negative: " + cgroupDirFd);
        }
        return genl.buildCommandWithIntAttr(
            CGROUPSTATS_CMD_GET,
            (short) 0,
            CGROUPSTATS_CMD_ATTR_FD,
            cgroupDirFd,
            targetArena
        );
    }

    /**
     * Unwraps nested {@link #TASKSTATS_TYPE_AGGR_PID} / {@link #TASKSTATS_TYPE_AGGR_TGID} replies
     * into typed {@link TaskStatsEntry} records by extracting {@link #TASKSTATS_TYPE_PID} /
     * {@link #TASKSTATS_TYPE_TGID} and {@link #TASKSTATS_TYPE_STATS} payloads.
     */
    public Result<List<TaskStatsEntry>, String> parseAggregatedStats(MemorySegment buffer, long bytesRead) {
        return parseAggregatedInternal(buffer, bytesRead, false).map(list -> {
            List<TaskStatsEntry> baseOnly = new ArrayList<>(list.size());
            for (ExtendedTaskStatsEntry e : list) {
                baseOnly.add(e.base());
            }
            return Collections.unmodifiableList(baseOnly);
        });
    }

    /**
     * Unwraps nested {@link #TASKSTATS_TYPE_AGGR_PID} / {@link #TASKSTATS_TYPE_AGGR_TGID} replies
     * into {@link ExtendedTaskStatsEntry} records including full v8+ {@link ExtendedTaskStats}
     * fields (process name, UID/GID, utime/stime, page faults, RSS, I/O bytes, context switches).
     */
    public Result<List<ExtendedTaskStatsEntry>, String> parseExtendedAggregatedStats(
        MemorySegment buffer,
        long bytesRead
    ) {
        return parseAggregatedInternal(buffer, bytesRead, true);
    }

    /** Decodes a {@code CGROUPSTATS_CMD_NEW} reply containing {@link #CGROUPSTATS_TYPE_CGROUP_STATS}. */
    public Result<CgroupStats, String> parseCgroupStats(MemorySegment buffer, long bytesRead) {
        final var outcome = new Object() {
            Result<CgroupStats, String> value;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
                        outcome.value = Result.failure(pErr);
                        return false;
                    }
                    if (!errRes.getOrThrow().isAck()) {
                        outcome.value = Result.failure("Kernel cgroupstats error: errno=" + errRes.getOrThrow().errorCode());
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE
                    || payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() <= genlHdrSize) {
                    return true;
                }
                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<Void, String> attrRes = NetlinkMessageParser.forEachAttribute(attrSlice, (rawType, val) -> {
                    int attrType = Short.toUnsignedInt(rawType) & NetlinkLayouts.NLA_TYPE_MASK;
                    if (attrType == CGROUPSTATS_TYPE_CGROUP_STATS) {
                        outcome.value = CgroupStats.fromSegment(val);
                        return false;
                    }
                    return true;
                });
                if (attrRes instanceof Result.Failure<Void, String>(var err)) {
                    outcome.value = Result.failure(err);
                    return false;
                }
                return outcome.value == null;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return outcome.value != null ? outcome.value : Result.failure("CGROUPSTATS_TYPE_CGROUP_STATS not found in reply");
    }

    // -------------------------------------------------------------------------
    // Live query helpers
    // -------------------------------------------------------------------------

    public Result<List<TaskStatsEntry>, String> getPidStats(int pid, int timeoutMs) {
        return sendAndParseAggregated(arena -> buildPidStatsRequest(pid, arena), timeoutMs);
    }

    public Result<List<TaskStatsEntry>, String> getTgidStats(int tgid, int timeoutMs) {
        return sendAndParseAggregated(arena -> buildTgidStatsRequest(tgid, arena), timeoutMs);
    }

    public Result<CgroupStats, String> getCgroupStats(int cgroupDirFd, int timeoutMs) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("TaskStatsManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> req = buildCgroupStatsRequest(cgroupDirFd, arena);
            if (req instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            Result<Long, String> sendRes = sock.send(req.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(timeoutMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            var datagram = recvRes.getOrThrow();
            if (datagram.isEmpty()) {
                return Result.failure("Timed out waiting for cgroupstats reply");
            }
            return parseCgroupStats(datagram.data(), datagram.bytesRead());
        }
    }

    public Result<Void, String> registerCpuMask(String cpuMask, int timeoutMs) {
        return sendAndAwaitAck(arena -> buildRegisterCpuMaskRequest(cpuMask, arena), timeoutMs);
    }

    public Result<Void, String> deregisterCpuMask(String cpuMask, int timeoutMs) {
        return sendAndAwaitAck(arena -> buildDeregisterCpuMaskRequest(cpuMask, arena), timeoutMs);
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

    private Result<List<ExtendedTaskStatsEntry>, String> parseAggregatedInternal(
        MemorySegment buffer,
        long bytesRead,
        boolean requireExtended
    ) {
        List<ExtendedTaskStatsEntry> entries = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
                        errorBox.message = pErr;
                        return false;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (!nlErr.isAck()) {
                        errorBox.message = "Kernel taskstats error: errno=" + nlErr.errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE
                    || payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() <= genlHdrSize) {
                    return true;
                }

                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<Void, String> attrRes = NetlinkMessageParser.forEachAttribute(attrSlice, (rawType, val) -> {
                    int attrType = Short.toUnsignedInt(rawType) & NetlinkLayouts.NLA_TYPE_MASK;
                    if (attrType == TASKSTATS_TYPE_AGGR_PID || attrType == TASKSTATS_TYPE_AGGR_TGID) {
                        boolean isTgid = (attrType == TASKSTATS_TYPE_AGGR_TGID);
                        Result<ExtendedTaskStatsEntry, String> entryRes =
                            parseAggrContainer(val, isTgid, requireExtended);
                        if (entryRes instanceof Result.Failure<ExtendedTaskStatsEntry, String>(var err)) {
                            errorBox.message = err;
                            return false;
                        }
                        entries.add(entryRes.getOrThrow());
                    }
                    return true;
                });
                if (attrRes instanceof Result.Failure<Void, String>(var attrErr)) {
                    errorBox.message = attrErr;
                    return false;
                }
                return errorBox.message == null;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(entries));
    }

    private static Result<ExtendedTaskStatsEntry, String> parseAggrContainer(
        MemorySegment container,
        boolean isTgid,
        boolean requireExtended
    ) {
        final var parsed = new Object() {
            Integer id;
            MemorySegment statsSegment;
        };
        Result<Void, String> nestedRes = NetlinkMessageParser.forEachAttribute(container, (rawType, val) -> {
            int attrType = Short.toUnsignedInt(rawType) & NetlinkLayouts.NLA_TYPE_MASK;
            if ((attrType == TASKSTATS_TYPE_PID || attrType == TASKSTATS_TYPE_TGID)
                && val != null && val.byteSize() >= Integer.BYTES) {
                parsed.id = val.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
            } else if (attrType == TASKSTATS_TYPE_STATS) {
                parsed.statsSegment = val;
            }
            return true;
        });
        if (nestedRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure("Failed to parse nested TASKSTATS_TYPE_AGGR container: " + err);
        }
        if (parsed.id == null) {
            return Result.failure("Missing TASKSTATS_TYPE_PID/TGID inside aggregated taskstats reply");
        }
        if (parsed.statsSegment == null) {
            return Result.failure("Missing TASKSTATS_TYPE_STATS inside aggregated taskstats reply");
        }
        Result<TaskStatsEntry, String> baseRes =
            TaskStatsEntry.fromTaskStatsSegment(parsed.id, isTgid, parsed.statsSegment);
        if (baseRes instanceof Result.Failure<TaskStatsEntry, String>(var err)) {
            return Result.failure(err);
        }
        ExtendedTaskStats ext = null;
        if (requireExtended || parsed.statsSegment.byteSize() >= TASKSTATS_EXTENDED_MIN_BYTES) {
            Result<ExtendedTaskStats, String> extRes = ExtendedTaskStats.fromSegment(parsed.statsSegment);
            if (extRes instanceof Result.Failure<ExtendedTaskStats, String>(var err)) {
                return Result.failure(err);
            }
            ext = extRes.getOrThrow();
        }
        return Result.success(new ExtendedTaskStatsEntry(baseRes.getOrThrow(), ext));
    }

    private Result<List<TaskStatsEntry>, String> sendAndParseAggregated(
        java.util.function.Function<Arena, Result<MemorySegment, String>> reqBuilder,
        int timeoutMs
    ) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("TaskStatsManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> req = reqBuilder.apply(arena);
            if (req instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            Result<Long, String> sendRes = sock.send(req.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(timeoutMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            var datagram = recvRes.getOrThrow();
            if (datagram.isEmpty()) {
                return Result.failure("Timed out waiting for taskstats reply");
            }
            return parseAggregatedStats(datagram.data(), datagram.bytesRead());
        }
    }

    private Result<Void, String> sendAndAwaitAck(
        java.util.function.Function<Arena, Result<MemorySegment, String>> reqBuilder,
        int timeoutMs
    ) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("TaskStatsManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> req = reqBuilder.apply(arena);
            if (req instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            Result<Long, String> sendRes = sock.send(req.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(timeoutMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            var datagram = recvRes.getOrThrow();
            if (datagram.isEmpty()) {
                return Result.failure("Timed out waiting for taskstats ACK");
            }
            return parseAggregatedStats(datagram.data(), datagram.bytesRead()).map(ignored -> null);
        }
    }
}
