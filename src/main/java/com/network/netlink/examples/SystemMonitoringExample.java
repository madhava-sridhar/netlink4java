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

package com.network.netlink.examples;

import com.network.netlink.facade.system.AuditManager;
import com.network.netlink.facade.system.TaskStatsManager;
import com.network.netlink.facade.system.UeventManager;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

/**
 * Walkthrough of Linux system monitoring and telemetry Netlink facades:
 * {@link UeventManager} ({@code NETLINK_KOBJECT_UEVENT}), {@link AuditManager}
 * ({@code NETLINK_AUDIT}), and {@link TaskStatsManager} (Generic Netlink {@code "TASKSTATS"}).
 *
 * <p>This example demonstrates three stages:
 * <ol>
 *   <li><b>Kernel kobject uevent decoding ({@link UeventManager.Uevent}):</b> Parses a raw
 *       NUL-delimited kernel uevent datagram ({@code <action>@<devpath>\0KEY=VALUE\0...}) into
 *       structured device metadata. Runs purely in memory on any OS.</li>
 *   <li><b>Off-heap audit &amp; taskstats codecs ({@link AuditManager.AuditStatus},
 *       {@link TaskStatsManager.CpuDelayStats}):</b> Round-trips a 24-byte
 *       {@code struct audit_status} payload and decodes a 32-byte synthetic
 *       {@code struct taskstats} CPU delay accounting slice from an off-heap {@link Arena}.
 *       Runs purely in memory on any OS.</li>
 *   <li><b>Live {@code TASKSTATS} socket &amp; PID query ({@link TaskStatsManager}):</b> Opens a
 *       {@code NETLINK_GENERIC} socket for {@code "TASKSTATS"} (using illustrative family ID
 *       {@code 27}) and builds a {@code TASKSTATS_CMD_GET} request for PID {@code 1}. Requires
 *       Linux; on non-Linux systems, {@link TaskStatsManager#open(short)} fails fast with an
 *       unsupported-OS {@link Result.Failure} and this step is skipped gracefully.</li>
 * </ol>
 *
 * <p><b>Note on placeholder family ID:</b> In production on Linux, resolve the live
 * {@code "TASKSTATS"} Generic Netlink family ID at runtime using
 * {@link com.network.netlink.protocol.generic.GenlController} (or
 * {@link TaskStatsManager#buildFamilyLookupRequest} /
 * {@link TaskStatsManager#parseFamilyIdResponse}) instead of hardcoding {@code 27}.
 *
 * <pre>{@code
 * mvn compile
 * java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.SystemMonitoringExample
 * }</pre>
 */
public final class SystemMonitoringExample {

    private SystemMonitoringExample() {
    }

    /**
     * Runs the system monitoring codecs (cross-platform) and live {@code TASKSTATS} setup (Linux).
     *
     * @param args unused command-line arguments
     */
    public static void main(String[] args) {
        // -----------------------------------------------------------------------------------------
        // Step 1: Parse a Linux kernel kobject uevent payload (cross-platform, pure byte parsing).
        //
        // The kernel broadcasts hotplug/device events over NETLINK_KOBJECT_UEVENT as a sequence of
        // NUL-terminated UTF-8 strings: a header ("<action>@<devpath>") followed by KEY=VALUE pairs.
        // -----------------------------------------------------------------------------------------
        String rawEvent = String.join("\0",
            "add@/devices/virtual/net/veth0",
            "ACTION=add",
            "DEVPATH=/devices/virtual/net/veth0",
            "SUBSYSTEM=net",
            "DEVNAME=veth0"
        ) + "\0";

        UeventManager.Uevent uevent = UeventManager.Uevent
            .fromBytes(rawEvent.getBytes(StandardCharsets.UTF_8))
            .getOrThrow();
        System.out.printf(
            "Parsed Uevent: action=%s subsystem=%s devName=%s%n",
            uevent.action(), uevent.subsystem(), uevent.devName()
        );

        // Arena.ofConfined() owns all off-heap buffers allocated in Steps 2 and 3.
        try (Arena arena = Arena.ofConfined()) {
            // -------------------------------------------------------------------------------------
            // Step 2a: Serialize and decode a 24-byte `struct audit_status` payload off-heap.
            //
            // Fields (six 32-bit ints):
            //   - mask:         AUDIT_STATUS_ENABLED | AUDIT_STATUS_PID (which fields to apply)
            //   - enabled:      1 (enable kernel audit subsystem)
            //   - failure:      0 (AUDIT_FAIL_SILENT)
            //   - pid:          1234 (audit daemon PID receiving audit records)
            //   - rateLimit:    100 (messages/sec limit)
            //   - backlogLimit: 8192 (kernel audit queue depth)
            // -------------------------------------------------------------------------------------
            AuditManager.AuditStatus status = new AuditManager.AuditStatus(
                AuditManager.AUDIT_STATUS_ENABLED | AuditManager.AUDIT_STATUS_PID,
                1, 0, 1234, 100, 8192
            );
            MemorySegment statusSeg = status.toSegment(arena);
            AuditManager.AuditStatus roundTripped = AuditManager.AuditStatus.fromSegment(statusSeg);
            System.out.println("Decoded AuditStatus: enabled=" + roundTripped.enabled() + ", pid=" + roundTripped.pid());

            // -------------------------------------------------------------------------------------
            // Step 2b: Decode 64-bit CPU delay accounting counters from a `struct taskstats` slice.
            //
            // Populates a 64-bit Linux `struct taskstats` buffer (minimum 80 bytes) at real kernel
            // <linux/taskstats.h> offsets:
            //   - offset  0: version               = 12 (__u16)
            //   - offset 16: cpu_count             = 10 scheduling events
            //   - offset 24: cpu_delay_total       = 120,000 ns run-queue wait delay
            //   - offset 64: cpu_run_real_total    = 5,000,000 ns wall-clock runtime
            //   - offset 72: cpu_run_virtual_total = 4,200,000 ns virtual/CPU runtime
            // -------------------------------------------------------------------------------------
            MemorySegment statsSeg = arena.allocate(TaskStatsManager.TASKSTATS_MIN_BYTES, 8);
            statsSeg.set(ValueLayout.JAVA_SHORT, TaskStatsManager.TASKSTATS_OFFSET_VERSION, (short) 12);
            statsSeg.set(ValueLayout.JAVA_LONG, TaskStatsManager.TASKSTATS_OFFSET_CPU_COUNT, 10L);
            statsSeg.set(ValueLayout.JAVA_LONG, TaskStatsManager.TASKSTATS_OFFSET_CPU_DELAY_TOTAL, 120_000L);
            statsSeg.set(ValueLayout.JAVA_LONG, TaskStatsManager.TASKSTATS_OFFSET_CPU_RUN_REAL_TOTAL, 5_000_000L);
            statsSeg.set(ValueLayout.JAVA_LONG, TaskStatsManager.TASKSTATS_OFFSET_CPU_RUN_VIRTUAL_TOTAL, 4_200_000L);
            TaskStatsManager.CpuDelayStats cpuStats = TaskStatsManager.CpuDelayStats.fromSegment(statsSeg).getOrThrow();
            System.out.println("Decoded CpuDelayStats: cpuDelayTotalNs=" + cpuStats.cpuDelayTotalNs());

            // -------------------------------------------------------------------------------------
            // Step 3: Open a live TaskStatsManager on Linux and build a PID stats request.
            //
            // Opens and binds a NETLINK_GENERIC socket targeting the "TASKSTATS" family (using
            // illustrative family ID 27; resolve dynamically via nlctrl in production), then
            // builds a TASKSTATS_CMD_GET request carrying TASKSTATS_CMD_ATTR_PID = 1 (init).
            // On non-Linux systems, open() returns Result.Failure with an unsupported-OS message.
            // -------------------------------------------------------------------------------------
            Result<TaskStatsManager, String> tsRes = TaskStatsManager.open((short) 27);
            if (tsRes instanceof Result.Success<TaskStatsManager, String>(var ts)) {
                try (ts) {
                    MemorySegment pidReq = ts.buildPidStatsRequest(1, arena).getOrThrow();
                    System.out.println("Built TASKSTATS PID request: " + pidReq.byteSize() + " bytes");
                }
            } else if (tsRes instanceof Result.Failure<TaskStatsManager, String>(var err)) {
                System.out.println("Live TaskStatsManager skipped (non-Linux or unavailable): " + err);
            }
        }
    }
}
