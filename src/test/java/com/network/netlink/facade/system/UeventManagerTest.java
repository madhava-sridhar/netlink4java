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

import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UeventManagerTest {

    @Test
    @DisplayName("should parse null-delimited uevent buffer into structured Uevent")
    void shouldParseNullDelimitedUevent() {
        String payload = String.join("\0",
            "add@/devices/virtual/net/veth0",
            "ACTION=add",
            "DEVPATH=/devices/virtual/net/veth0",
            "SUBSYSTEM=net",
            "DEVNAME=veth0",
            "SEQNUM=1042"
        ) + "\0";
        byte[] raw = payload.getBytes(StandardCharsets.UTF_8);

        try (UeventManager manager = new UeventManager(null);
             Arena arena = Arena.ofConfined()) {

            MemorySegment seg = arena.allocate(raw.length);
            MemorySegment.copy(raw, 0, seg, ValueLayout.JAVA_BYTE, 0, raw.length);

            Result<UeventManager.Uevent, String> res = manager.parseEvent(seg, raw.length);
            assertTrue(res.isSuccess());

            UeventManager.Uevent uevent = res.getOrThrow();
            assertEquals("add@/devices/virtual/net/veth0", uevent.rawHeader());
            assertEquals("add", uevent.action());
            assertEquals("/devices/virtual/net/veth0", uevent.devPath());
            assertEquals("net", uevent.subsystem());
            assertEquals("veth0", uevent.devName());
            assertEquals("1042", uevent.properties().get("SEQNUM"));
            assertEquals("1042", uevent.seqNum());
            assertEquals("veth0", uevent.property("DEVNAME"));

            // Streaming zero-map property visitor with early stop
            var foundAction = new String[1];
            var visitedCount = new int[] { 0 };
            assertTrue(manager.forEachEventProperty(seg, raw.length, (k, v) -> {
                visitedCount[0]++;
                if ("ACTION".equals(k)) {
                    foundAction[0] = v;
                    return false;
                }
                return true;
            }).isSuccess());
            assertEquals("add", foundAction[0]);
            assertEquals(1, visitedCount[0]);
        }
    }

    @Test
    @DisplayName("should parse newline-delimited uevent bytes without explicit header")
    void shouldParseKeyOnlyUevent() {
        byte[] raw = "ACTION=remove\nDEVPATH=/devices/pci0\nSUBSYSTEM=pci\n".getBytes(StandardCharsets.UTF_8);
        Result<UeventManager.Uevent, String> res = UeventManager.Uevent.fromBytes(raw);
        assertTrue(res.isSuccess());

        UeventManager.Uevent uevent = res.getOrThrow();
        assertEquals("", uevent.rawHeader());
        assertEquals("remove", uevent.action());
        assertEquals("/devices/pci0", uevent.devPath());
        assertEquals("pci", uevent.subsystem());
        assertEquals("", uevent.devName());

        // CRLF delimiters and values containing '='
        byte[] crlf = "change@/devices/usb1\r\nACTION=change\r\nMODALIAS=usb:v1234=p5678\r\n"
            .getBytes(StandardCharsets.UTF_8);
        UeventManager.Uevent crlfEvent = UeventManager.Uevent.fromBytes(crlf).getOrThrow();
        assertEquals("change@/devices/usb1", crlfEvent.rawHeader());
        assertEquals("change", crlfEvent.action());
        assertEquals("usb:v1234=p5678", crlfEvent.properties().get("MODALIAS"));
    }

    @Test
    @DisplayName("should reject null, empty, oversized, or malformed uevent buffers")
    void shouldRejectInvalidUeventInputs() {
        assertTrue(UeventManager.Uevent.fromSegment(null, 10).isFailure());
        assertTrue(UeventManager.Uevent.fromBytes(null).isFailure());
        assertTrue(UeventManager.Uevent.fromBytes(new byte[0]).isFailure());
        assertTrue(UeventManager.Uevent.fromBytes("\0\n\0".getBytes(StandardCharsets.UTF_8)).isFailure());

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seg = arena.allocate(16);
            assertTrue(UeventManager.Uevent.fromSegment(seg, 0).isFailure());
            assertTrue(UeventManager.Uevent.fromSegment(seg, -1).isFailure());
            assertTrue(UeventManager.Uevent.fromSegment(seg, 17).isFailure());
        }
    }

    @Test
    @DisplayName("should parse systemd-udevd libudev-framed monitor datagrams")
    void shouldParseLibudevFramedUevent() {
        byte[] propsBytes = String.join("\0",
            "ACTION=add",
            "DEVPATH=/devices/pci0000:00/nvme0",
            "SUBSYSTEM=block",
            "DEVNAME=nvme0n1",
            "DEVTYPE=disk",
            "DRIVER=nvme",
            "MAJOR=259",
            "MINOR=0",
            "SEQNUM=5555"
        ).getBytes(StandardCharsets.UTF_8);

        byte[] frame = new byte[40 + propsBytes.length];
        byte[] prefix = "libudev\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(prefix, 0, frame, 0, prefix.length);
        MemorySegment frameSeg = MemorySegment.ofArray(frame);
        frameSeg.set(ValueLayout.JAVA_INT_UNALIGNED, 12, 40);
        frameSeg.set(ValueLayout.JAVA_INT_UNALIGNED, 16, 40);
        frameSeg.set(ValueLayout.JAVA_INT_UNALIGNED, 20, propsBytes.length);
        System.arraycopy(propsBytes, 0, frame, 40, propsBytes.length);

        UeventManager.Uevent uevent = UeventManager.Uevent.fromBytes(frame).getOrThrow();
        assertEquals("libudev", uevent.rawHeader());
        assertEquals("add", uevent.action());
        assertEquals("block", uevent.subsystem());
        assertEquals("nvme0n1", uevent.devName());
        assertEquals("disk", uevent.devType());
        assertEquals("nvme", uevent.driver());
        assertEquals("259", uevent.major());
        assertEquals("0", uevent.minor());
        assertEquals("5555", uevent.seqNum());

        // Off-heap visitor skips binary libudev header and visits properties directly
        var seen = new java.util.LinkedHashMap<String, String>();
        assertTrue(UeventManager.Uevent.forEachProperty(frameSeg, frame.length, (k, v) -> {
            seen.put(k, v);
            return true;
        }).isSuccess());
        assertEquals("nvme0n1", seen.get("DEVNAME"));
        assertEquals("disk", seen.get("DEVTYPE"));

        // Truncated libudev properties_len (exceeds available bytes after properties_off) must fail
        byte[] truncatedFrame = frame.clone();
        MemorySegment truncatedSeg = MemorySegment.ofArray(truncatedFrame);
        truncatedSeg.set(ValueLayout.JAVA_INT_UNALIGNED, 20, propsBytes.length + 1);
        assertTrue(UeventManager.Uevent.fromBytes(truncatedFrame).isFailure());
        assertTrue(UeventManager.Uevent.fromSegment(truncatedSeg, truncatedFrame.length).isFailure());
        assertTrue(UeventManager.Uevent.forEachProperty(truncatedSeg, truncatedFrame.length, (k, v) -> true).isFailure());

        // Integer-overflow-inducing properties_len (Integer.MAX_VALUE) must also fail cleanly
        byte[] overflowFrame = frame.clone();
        MemorySegment overflowSeg = MemorySegment.ofArray(overflowFrame);
        overflowSeg.set(ValueLayout.JAVA_INT_UNALIGNED, 20, Integer.MAX_VALUE);
        assertTrue(UeventManager.Uevent.fromBytes(overflowFrame).isFailure());
        assertTrue(UeventManager.Uevent.fromSegment(overflowSeg, overflowFrame.length).isFailure());
        assertTrue(UeventManager.Uevent.forEachProperty(overflowSeg, overflowFrame.length, (k, v) -> true).isFailure());
    }

    @Test
    @DisplayName("should reject truncated or empty received datagrams before parsing")
    void shouldRejectTruncatedReceivedDatagram() {
        byte[] raw = ("add@/devices/virtual/net/veth0\0ACTION=add\0SUBSYSTEM=net\0")
            .getBytes(StandardCharsets.UTF_8);

        try (UeventManager manager = new UeventManager(null);
             Arena arena = Arena.ofConfined()) {

            MemorySegment seg = arena.allocate(raw.length);
            MemorySegment.copy(raw, 0, seg, ValueLayout.JAVA_BYTE, 0, raw.length);

            Result<UeventManager.Uevent, String> emptyRes =
                manager.parseReceivedDatagram(NetlinkSocket.ReceivedDatagram.EMPTY);
            assertTrue(emptyRes.isFailure());

            Result<UeventManager.Uevent, String> truncatedRes =
                manager.parseReceivedDatagram(new NetlinkSocket.ReceivedDatagram(seg, raw.length, true));
            assertTrue(truncatedRes.isFailure());

            Result<UeventManager.Uevent, String> completeRes =
                manager.parseReceivedDatagram(new NetlinkSocket.ReceivedDatagram(seg, raw.length, false));
            assertTrue(completeRes.isSuccess());
            assertEquals("add", completeRes.getOrThrow().action());
            assertEquals("net", completeRes.getOrThrow().subsystem());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live NETLINK_KOBJECT_UEVENT socket on Linux")
    void shouldOpenLiveUeventManagerOnLinux() {
        Result<UeventManager, String> openRes = UeventManager.open();
        assertTrue(openRes.isSuccess(), () -> "NETLINK_KOBJECT_UEVENT failed: " + openRes);
        try (UeventManager manager = openRes.getOrThrow()) {
            assertTrue(manager.getFileDescriptor() >= 0);
        }
    }
}
