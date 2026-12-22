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
 * Demonstrates Linux system Netlink facades: {@link UeventManager}, {@link AuditManager},
 * and {@link TaskStatsManager}.
 *
 * <p>The payload parsing examples ({@link UeventManager.Uevent#fromBytes(byte[])},
 * {@link AuditManager.AuditStatus}, and {@link TaskStatsManager.CpuDelayStats}) work on any OS,
 * while opening live sockets requires Linux.
 */
public final class SystemMonitoringExample {

    private SystemMonitoringExample() {
    }

    public static void main(String[] args) {
        // 1. Parse a kernel kobject uevent payload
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

        // 2. Encode & decode AuditStatus and CpuDelayStats off-heap
        try (Arena arena = Arena.ofConfined()) {
            AuditManager.AuditStatus status = new AuditManager.AuditStatus(
                AuditManager.AUDIT_STATUS_ENABLED | AuditManager.AUDIT_STATUS_PID,
                1, 0, 1234, 100, 8192
            );
            MemorySegment statusSeg = status.toSegment(arena);
            AuditManager.AuditStatus roundTripped = AuditManager.AuditStatus.fromSegment(statusSeg);
            System.out.println("Decoded AuditStatus: enabled=" + roundTripped.enabled() + ", pid=" + roundTripped.pid());

            MemorySegment statsSeg = arena.allocate(32, 8);
            statsSeg.set(ValueLayout.JAVA_LONG, 0, 10L);
            statsSeg.set(ValueLayout.JAVA_LONG, 8, 5_000_000L);
            statsSeg.set(ValueLayout.JAVA_LONG, 16, 4_200_000L);
            statsSeg.set(ValueLayout.JAVA_LONG, 24, 120_000L);
            TaskStatsManager.CpuDelayStats cpuStats = TaskStatsManager.CpuDelayStats.fromSegment(statsSeg).getOrThrow();
            System.out.println("Decoded CpuDelayStats: cpuDelayTotalNs=" + cpuStats.cpuDelayTotalNs());

            // 3. Open a live TaskStatsManager on Linux (using resolved TASKSTATS family ID)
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
