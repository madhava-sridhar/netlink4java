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
 * Shell-to-Netlink migration walkthrough for Linux system monitoring and telemetry:
 * {@code udevadm monitor}, {@code auditctl}, and {@code getdelays}/{@code iotop} using
 * {@link UeventManager} ({@code NETLINK_KOBJECT_UEVENT}), {@link AuditManager}
 * ({@code NETLINK_AUDIT}), and {@link TaskStatsManager} (Generic Netlink {@code "TASKSTATS"}).
 *
 * <table>
 *   <caption>Shell Command to netlink4java Mapping (System Monitoring)</caption>
 *   <thead>
 *     <tr><th>Traditional Shell Command</th><th>netlink4java Equivalent</th></tr>
 *   </thead>
 *   <tbody>
 *     <tr><td>{@code udevadm monitor --kernel --property}</td><td>{@link UeventManager#open()} + {@link UeventManager#receiveNextEvent(int)}</td></tr>
 *     <tr><td>{@code udevadm monitor --udev --property}</td><td>{@link UeventManager#openUdev()} + {@link UeventManager#receiveNextEvent(int)}</td></tr>
 *     <tr><td>{@code auditctl -s} (query audit status)</td><td>{@link AuditManager#getStatus(int)} / {@link AuditManager#buildGetStatusRequest(Arena)}</td></tr>
 *     <tr><td>{@code auditctl -e 1} (enable auditing)</td><td>{@link AuditManager#setStatus(AuditManager.AuditStatus, int)} / {@link AuditManager#buildEnableRequest(boolean, Arena)}</td></tr>
 *     <tr><td>{@code auditctl -l} (list audit rules)</td><td>{@link AuditManager#listRules(int)} / {@link AuditManager#buildListRulesRequest(Arena)}</td></tr>
 *     <tr><td>{@code getdelays -d -p 1} / {@code iotop}</td><td>{@link TaskStatsManager#getPidStats(int, int)} / {@link TaskStatsManager#buildPidStatsRequest(int, Arena)}</td></tr>
 *   </tbody>
 * </table>
 *
 * <p>This example demonstrates three stages (Steps 1–2 run purely in memory on any OS; Step 3
 * opens a live Linux socket and is skipped gracefully on non-Linux hosts):
 * <ol>
 *   <li><b>Kernel kobject uevent decoding ({@link UeventManager.Uevent}):</b> Parses a raw
 *       NUL-delimited kernel uevent datagram ({@code <action>@<devpath>\0KEY=VALUE\0...}) into
 *       structured device metadata, replacing {@code udevadm monitor --kernel --property} stdout
 *       scraping.</li>
 *   <li><b>Off-heap audit &amp; taskstats codecs ({@link AuditManager.AuditStatus},
 *       {@link TaskStatsManager.CpuDelayStats}):</b> Round-trips a 24-byte
 *       {@code struct audit_status} payload (replaces {@code auditctl -s} / {@code auditctl -e 1})
 *       and decodes real-offset {@code struct taskstats} CPU delay accounting counters (replaces
 *       {@code getdelays -d -p <pid>}).</li>
 *   <li><b>Live {@code TASKSTATS} socket &amp; PID query ({@link TaskStatsManager}):</b> Opens a
 *       {@code NETLINK_GENERIC} socket for {@code "TASKSTATS"} (using illustrative family ID
 *       {@code 27}) and builds a {@code TASKSTATS_CMD_GET} request for PID {@code 1}.</li>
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
        // Before (shelling out to a long-running child process and scraping stdout blocks):
        //   udevadm monitor --kernel --property
        //   udevadm monitor --udev --property
        //
        // After (netlink4java):
        //   On Linux, open UeventManager.open() (or openUdev()) and call receiveNextEvent(5000).
        //   Below we decode the exact NUL-delimited datagram format emitted by the kernel.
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
            // Step 2a: Serialize and decode `struct audit_status` off-heap.
            //
            // Before (shelling out):
            //   auditctl -s                  (query status -> AuditManager.getStatus(2000))
            //   auditctl -e 1 -r 100 -b 8192 (apply enabled/rate/backlog without touching auditd PID)
            //   auditctl -l                  (list rules   -> AuditManager.listRules(2000))
            //
            // After (netlink4java — live update equivalent of `auditctl -e 1 -r 100 -b 8192`):
            //   AuditManager.AuditStatus liveStatus = new AuditManager.AuditStatus(
            //       AuditManager.AUDIT_STATUS_ENABLED
            //           | AuditManager.AUDIT_STATUS_RATE_LIMIT
            //           | AuditManager.AUDIT_STATUS_BACKLOG_LIMIT,
            //       1, 0, 0, 100, 8192
            //   );
            //   audit.setStatus(liveStatus, 2000); // omits AUDIT_STATUS_PID so auditd PID is untouched
            //
            // Offline codec demo below round-trips a separate synthetic 24-byte `struct audit_status`
            // record (including a sample PID field) purely in off-heap memory:
            // -------------------------------------------------------------------------------------
            AuditManager.AuditStatus offlineSample = new AuditManager.AuditStatus(
                AuditManager.AUDIT_STATUS_ENABLED | AuditManager.AUDIT_STATUS_PID,
                1, 0, 1234, 100, 8192
            );
            MemorySegment statusSeg = offlineSample.toSegment(arena);
            AuditManager.AuditStatus roundTripped = AuditManager.AuditStatus.fromSegment(statusSeg);
            System.out.println("Decoded AuditStatus: enabled=" + roundTripped.enabled() + ", pid=" + roundTripped.pid());

            // -------------------------------------------------------------------------------------
            // Step 2b: Decode 64-bit CPU delay accounting counters from `struct taskstats`.
            //
            // Before (shelling out or scraping /proc/<pid>/schedstat):
            //   getdelays -d -p <pid>
            //
            // After (netlink4java):
            //   Decode directly from real <linux/taskstats.h> offsets (minimum 80 bytes):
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
            // Replaces `getdelays -d -p 1` (or live `ts.getPidStats(1, 2000)` on Linux).
            // Uses illustrative family ID 27; resolve dynamically via nlctrl in production.
            // On non-Linux systems, open() returns Result.Failure with an unsupported-OS message.
            // -------------------------------------------------------------------------------------
            Result<TaskStatsManager, String> tsRes = TaskStatsManager.open((short) 27);
            if (tsRes instanceof Result.Success<TaskStatsManager, String>(var ts)) {
                try (ts) {
                    MemorySegment pidReq = ts.buildPidStatsRequest(1, arena).getOrThrow();
                    System.out.println("Built TASKSTATS PID request (`getdelays -d -p 1`): " + pidReq.byteSize() + " bytes");
                }
            } else if (tsRes instanceof Result.Failure<TaskStatsManager, String>(var err)) {
                System.out.println("Live TaskStatsManager skipped (non-Linux or unavailable): " + err);
            }
        }
    }
}
