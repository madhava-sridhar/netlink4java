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

import com.network.netlink.core.NetlinkConstants;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.util.Result;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BiPredicate;

public final class UeventManager implements AutoCloseable {

    public static final int NETLINK_KOBJECT_UEVENT = 15;

    // Standard uevent broadcast multicast group bitmask (1 << 0)
    public static final int UDEV_MONITOR_KERNEL = 1;

    private final NetlinkSocket socket;

    UeventManager(NetlinkSocket socket) {
        this.socket = socket;
    }

    public record Uevent(
        String rawHeader,
        String action,
        String devPath,
        String subsystem,
        String devName,
        Map<String, String> properties
    ) {
        public static Result<Uevent, String> fromSegment(MemorySegment buffer, long bytesRead) {
            if (buffer == null || bytesRead <= 0) {
                return Result.failure("Uevent buffer must not be null or empty");
            }
            if (bytesRead > buffer.byteSize()) {
                return Result.failure(
                    "bytesRead (" + bytesRead + ") exceeds buffer size (" + buffer.byteSize() + ")"
                );
            }
            if (bytesRead > Integer.MAX_VALUE) {
                return Result.failure("Uevent payload exceeds maximum supported size: " + bytesRead);
            }

            // Copy once into a single byte[] and scan/slice in-place via fromBytes
            byte[] raw = new byte[(int) bytesRead];
            MemorySegment.copy(buffer, ValueLayout.JAVA_BYTE, 0L, raw, 0, (int) bytesRead);
            return fromBytes(raw);
        }

        public static Result<Uevent, String> fromBytes(byte[] raw) {
            if (raw == null || raw.length == 0) {
                return Result.failure("Uevent payload must not be empty");
            }

            // Scan raw bytes directly splitting on '\0' or '\n' (ignoring '\r') to avoid
            // full-buffer String replacement and regex splitting during hotplug bursts.
            String header = "";
            Map<String, String> props = new LinkedHashMap<>();
            boolean headerCaptured = false;

            int len = raw.length;
            int pos = 0;
            while (pos < len) {
                int start = pos;
                int eqIdx = -1;
                while (pos < len) {
                    byte b = raw[pos];
                    if (b == 0 || b == '\n') {
                        break;
                    }
                    if (b == '=' && eqIdx < 0) {
                        eqIdx = pos;
                    }
                    pos++;
                }

                int end = pos;
                if (end > start && raw[end - 1] == '\r') {
                    end--;
                }
                pos++; // advance past delimiter (if any)

                if (end <= start) {
                    continue;
                }

                if (!headerCaptured && (eqIdx < 0 || eqIdx == start || eqIdx >= end)) {
                    header = new String(raw, start, end - start, StandardCharsets.UTF_8);
                    headerCaptured = true;
                    continue;
                }

                if (eqIdx > start && eqIdx < end) {
                    String key = new String(raw, start, eqIdx - start, StandardCharsets.UTF_8).trim();
                    String val = new String(raw, eqIdx + 1, end - (eqIdx + 1), StandardCharsets.UTF_8).trim();
                    props.put(key, val);
                }
            }

            if (!headerCaptured && props.isEmpty()) {
                return Result.failure("Malformed uevent payload: no header or KEY=VALUE entries found");
            }

            return Result.success(new Uevent(
                header,
                props.getOrDefault("ACTION", ""),
                props.getOrDefault("DEVPATH", ""),
                props.getOrDefault("SUBSYSTEM", ""),
                props.getOrDefault("DEVNAME", ""),
                Collections.unmodifiableMap(props)
            ));
        }

        /**
         * Streaming zero-{@link LinkedHashMap} visitor over raw uevent {@code KEY=VALUE} entries
         * directly from off-heap memory, allowing high-rate hotplug consumers to filter events
         * without materializing a full property map. Return {@code false} from {@code visitor} to
         * stop scanning early.
         */
        public static Result<Void, String> forEachProperty(
            MemorySegment buffer,
            long bytesRead,
            BiPredicate<String, String> visitor
        ) {
            if (buffer == null || bytesRead <= 0) {
                return Result.failure("Uevent buffer must not be null or empty");
            }
            if (bytesRead > buffer.byteSize()) {
                return Result.failure(
                    "bytesRead (" + bytesRead + ") exceeds buffer size (" + buffer.byteSize() + ")"
                );
            }
            if (bytesRead > Integer.MAX_VALUE) {
                return Result.failure("Uevent payload exceeds maximum supported size: " + bytesRead);
            }
            if (visitor == null) {
                return Result.failure("Property visitor must not be null");
            }

            // Scan directly off-heap without copying the full datagram; early termination
            // touches only the bytes preceding the stopping property.
            byte[] scratch = new byte[64];
            long pos = 0L;
            while (pos < bytesRead) {
                long start = pos;
                long eqIdx = -1L;
                while (pos < bytesRead) {
                    byte b = buffer.get(ValueLayout.JAVA_BYTE, pos);
                    if (b == 0 || b == '\n') {
                        break;
                    }
                    if (b == '=' && eqIdx < 0L) {
                        eqIdx = pos;
                    }
                    pos++;
                }
                long end = pos;
                if (end > start && buffer.get(ValueLayout.JAVA_BYTE, end - 1L) == '\r') {
                    end--;
                }
                pos++;
                if (eqIdx > start && eqIdx < end) {
                    long kStart = trimStart(buffer, start, eqIdx);
                    long kEnd = trimEnd(buffer, kStart, eqIdx);
                    long vStart = trimStart(buffer, eqIdx + 1L, end);
                    long vEnd = trimEnd(buffer, vStart, end);

                    int kLen = (int) (kEnd - kStart);
                    int vLen = (int) (vEnd - vStart);
                    int needed = Math.max(kLen, vLen);
                    if (needed > scratch.length) {
                        scratch = new byte[needed];
                    }
                    String key = decodeOffHeapToken(buffer, kStart, kLen, scratch);
                    String val = decodeOffHeapToken(buffer, vStart, vLen, scratch);
                    if (!visitor.test(key, val)) {
                        return Result.success(null);
                    }
                }
            }
            return Result.success(null);
        }

        private static long trimStart(MemorySegment buffer, long start, long end) {
            long p = start;
            while (p < end && (buffer.get(ValueLayout.JAVA_BYTE, p) & 0xFF) <= ' ') {
                p++;
            }
            return p;
        }

        private static long trimEnd(MemorySegment buffer, long start, long end) {
            long p = end;
            while (p > start && (buffer.get(ValueLayout.JAVA_BYTE, p - 1L) & 0xFF) <= ' ') {
                p--;
            }
            return p;
        }

        private static String decodeOffHeapToken(MemorySegment buffer, long offset, int len, byte[] scratch) {
            if (len <= 0) {
                return "";
            }
            MemorySegment.copy(buffer, ValueLayout.JAVA_BYTE, offset, scratch, 0, len);
            return new String(scratch, 0, len, StandardCharsets.UTF_8);
        }
    }

    public static Result<UeventManager, String> open() {
        return open(UDEV_MONITOR_KERNEL);
    }

    public static Result<UeventManager, String> open(int multicastGroups) {
        Result<NetlinkSocket, String> sockResult = NetlinkSocket.newSocket(
            NetlinkConstants.SOCK_RAW,
            NETLINK_KOBJECT_UEVENT
        );
        if (sockResult instanceof Result.Failure<NetlinkSocket, String>(var err)) {
            return Result.failure("Failed to open NETLINK_KOBJECT_UEVENT socket: " + err);
        }

        NetlinkSocket sock = sockResult.getOrThrow();
        Result<Void, String> bindResult = sock.bind(0, multicastGroups);
        if (bindResult instanceof Result.Failure<Void, String>(var bindErr)) {
            sock.close();
            return Result.failure("Failed to bind NETLINK_KOBJECT_UEVENT socket: " + bindErr);
        }

        return Result.success(new UeventManager(sock));
    }

    public Result<Uevent, String> parseEvent(MemorySegment buffer, long bytesRead) {
        return Uevent.fromSegment(buffer, bytesRead);
    }

    /**
     * Streaming zero-map visitor over uevent {@code KEY=VALUE} entries.
     */
    public Result<Void, String> forEachEventProperty(
        MemorySegment buffer,
        long bytesRead,
        BiPredicate<String, String> visitor
    ) {
        return Uevent.forEachProperty(buffer, bytesRead, visitor);
    }

    public NetlinkSocket socket() {
        return socket;
    }

    public int getFileDescriptor() {
        return socket.getFileDescriptor();
    }

    @Override
    public void close() {
        if (socket != null) {
            socket.close();
        }
    }
}

