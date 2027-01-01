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

/**
 * Classic Netlink facade for Linux kernel and {@code systemd-udevd} device hotplug notifications
 * ({@code NETLINK_KOBJECT_UEVENT}, protocol {@code 15}).
 *
 * <p><b>Linux context:</b> Whenever kernel devices ({@code kobject}s) are added, removed, bound,
 * or change state (such as USB drives, block devices, PCI devices, or virtual network interfaces),
 * the Linux kernel broadcasts NUL-delimited text datagrams
 * ({@code <action>@<devpath>\0KEY=VALUE\0...}) over multicast group {@link #UDEV_MONITOR_KERNEL}
 * ({@code 1}). After applying udev rules, {@code systemd-udevd} rebroadcasts enriched events
 * prefixed with a 40-byte {@code "libudev\0"} binary header over {@link #UDEV_MONITOR_UDEV}
 * ({@code 2}).
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a non-blocking {@code AF_NETLINK} / {@code SOCK_RAW} socket subscribed to
 *       {@link #UDEV_MONITOR_KERNEL} ({@link #open()}), {@link #UDEV_MONITOR_UDEV}
 *       ({@link #openUdev()}), or any custom multicast bitmask ({@link #open(int)}, such as
 *       {@link #UDEV_MONITOR_ALL}).</li>
 *   <li>Parses both raw kernel uevent datagrams and {@code "libudev\0"}-framed {@code systemd-udevd}
 *       datagrams into structured {@link Uevent} records ({@link #parseEvent},
 *       {@link Uevent#fromBytes}, {@link Uevent#fromSegment}) with typed accessors for
 *       {@code ACTION}, {@code DEVPATH}, {@code SUBSYSTEM}, {@code DEVNAME}, {@code SEQNUM},
 *       {@code DEVTYPE}, {@code DRIVER}, {@code MAJOR}, {@code MINOR}, and all {@code KEY=VALUE}
 *       properties.</li>
 *   <li>Supports high-rate hotplug filtering without allocating a property map via the zero-map
 *       off-heap streaming visitor {@link #forEachEventProperty}, plus {@link #receiveNextEvent}.</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * Result<UeventManager, String> openRes = UeventManager.open();
 * if (openRes instanceof Result.Success<UeventManager, String>(var uevents)) {
 *     try (uevents) {
 *         var eventRes = uevents.receiveNextEvent(5000);
 *         if (eventRes instanceof Result.Success<UeventManager.Uevent, String>(var event)) {
 *             System.out.println(event.action() + " " + event.subsystem()
 *                 + " " + event.devName() + " seq=" + event.seqNum());
 *         }
 *     }
 * }
 * }</pre>
 */
public final class UeventManager implements AutoCloseable {

    public static final int NETLINK_KOBJECT_UEVENT = 15;

    /** Standard kernel uevent broadcast multicast group bitmask ({@code 1 << 0}). */
    public static final int UDEV_MONITOR_KERNEL = 1;
    /** Processed {@code systemd-udevd} monitor multicast group bitmask ({@code 1 << 1}). */
    public static final int UDEV_MONITOR_UDEV = 2;
    /** Combined multicast bitmask receiving both kernel and {@code systemd-udevd} events. */
    public static final int UDEV_MONITOR_ALL = UDEV_MONITOR_KERNEL | UDEV_MONITOR_UDEV;

    private static final byte[] LIBUDEV_PREFIX = { 'l', 'i', 'b', 'u', 'd', 'e', 'v', 0 };
    private static final int LIBUDEV_HEADER_MIN_LEN = 40;
    private static final int LIBUDEV_PROPERTIES_OFF_OFFSET = 16;
    private static final int LIBUDEV_PROPERTIES_LEN_OFFSET = 20;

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
        public String seqNum() {
            return properties.getOrDefault("SEQNUM", "");
        }

        public String devType() {
            return properties.getOrDefault("DEVTYPE", "");
        }

        public String driver() {
            return properties.getOrDefault("DRIVER", "");
        }

        public String major() {
            return properties.getOrDefault("MAJOR", "");
        }

        public String minor() {
            return properties.getOrDefault("MINOR", "");
        }

        public String property(String key) {
            return key == null ? "" : properties.getOrDefault(key, "");
        }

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

            int pos = 0;
            int len = raw.length;
            String header = "";
            boolean headerCaptured = false;

            // Detect systemd-udevd "libudev\0" binary monitor frame header (40 bytes)
            if (hasLibudevPrefix(raw)) {
                MemorySegment hdrSeg = MemorySegment.ofArray(raw);
                int propsOff = hdrSeg.get(ValueLayout.JAVA_INT_UNALIGNED, LIBUDEV_PROPERTIES_OFF_OFFSET);
                int propsLen = hdrSeg.get(ValueLayout.JAVA_INT_UNALIGNED, LIBUDEV_PROPERTIES_LEN_OFFSET);
                if (propsOff < LIBUDEV_HEADER_MIN_LEN
                    || propsOff > raw.length
                    || propsLen < 0
                    || propsLen > raw.length - propsOff) {
                    return Result.failure("Malformed libudev monitor header: properties_off=" + propsOff
                        + ", properties_len=" + propsLen + ", available=" + raw.length);
                }
                pos = propsOff;
                len = propsLen == 0 ? raw.length : propsOff + propsLen;
                header = "libudev";
                headerCaptured = true;
            }

            // Scan raw bytes directly splitting on '\0' or '\n' (ignoring '\r') to avoid
            // full-buffer String replacement and regex splitting during hotplug bursts.
            Map<String, String> props = new LinkedHashMap<>();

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
            if ("libudev".equals(header) && props.isEmpty()) {
                return Result.failure("Malformed libudev payload: no KEY=VALUE entries found");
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
         * directly from off-heap memory (supporting both raw kernel uevents and {@code "libudev\0"}
         * monitor frames), allowing high-rate hotplug consumers to filter events without
         * materializing a full property map. Return {@code false} from {@code visitor} to stop early.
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

            long pos = 0L;
            long limit = bytesRead;
            if (hasLibudevPrefix(buffer, bytesRead)) {
                int propsOff = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, LIBUDEV_PROPERTIES_OFF_OFFSET);
                int propsLen = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, LIBUDEV_PROPERTIES_LEN_OFFSET);
                if (propsOff < LIBUDEV_HEADER_MIN_LEN
                    || propsOff > bytesRead
                    || propsLen < 0
                    || propsLen > bytesRead - propsOff) {
                    return Result.failure("Malformed libudev monitor header: properties_off=" + propsOff
                        + ", properties_len=" + propsLen + ", available=" + bytesRead);
                }
                pos = propsOff;
                limit = propsLen == 0 ? bytesRead : (long) propsOff + propsLen;
            }

            // Scan directly off-heap without copying the full datagram; early termination
            // touches only the bytes preceding the stopping property.
            byte[] scratch = new byte[64];
            while (pos < limit) {
                long start = pos;
                long eqIdx = -1L;
                while (pos < limit) {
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

        private static boolean hasLibudevPrefix(byte[] raw) {
            if (raw.length < LIBUDEV_HEADER_MIN_LEN) {
                return false;
            }
            for (int i = 0; i < LIBUDEV_PREFIX.length; i++) {
                if (raw[i] != LIBUDEV_PREFIX[i]) {
                    return false;
                }
            }
            return true;
        }

        private static boolean hasLibudevPrefix(MemorySegment buffer, long bytesRead) {
            if (bytesRead < LIBUDEV_HEADER_MIN_LEN) {
                return false;
            }
            for (int i = 0; i < LIBUDEV_PREFIX.length; i++) {
                if (buffer.get(ValueLayout.JAVA_BYTE, i) != LIBUDEV_PREFIX[i]) {
                    return false;
                }
            }
            return true;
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

    /** Opens a {@code NETLINK_KOBJECT_UEVENT} socket subscribed to {@code systemd-udevd} processed events. */
    public static Result<UeventManager, String> openUdev() {
        return open(UDEV_MONITOR_UDEV);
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

    /** Waits up to {@code timeoutMs} milliseconds for the next hotplug datagram and decodes it. */
    public Result<Uevent, String> receiveNextEvent(int timeoutMs) {
        if (socket == null) {
            return Result.failure("UeventManager socket is not initialized");
        }
        Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(timeoutMs);
        if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
            return Result.failure(err);
        }
        return parseReceivedDatagram(recvRes.getOrThrow());
    }

    Result<Uevent, String> parseReceivedDatagram(NetlinkSocket.ReceivedDatagram datagram) {
        if (datagram == null || datagram.isEmpty()) {
            return Result.failure("Timed out waiting for uevent datagram");
        }
        if (datagram.truncated()) {
            return Result.failure("Received truncated uevent datagram (" + datagram.bytesRead() + " bytes)");
        }
        return parseEvent(datagram.data(), datagram.bytesRead());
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
