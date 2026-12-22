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

package com.network.netlink.buffer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

class NetlinkLayoutsTest {

    @Test
    @DisplayName("should verify layout byte sizes and aliases match Linux C headers")
    void shouldVerifyLayoutByteSizes() {
        // struct nlmsghdr: 4 + 2 + 2 + 4 + 4 = 16 bytes
        assertEquals(16, NetlinkLayouts.NLMSGHDR_LAYOUT.byteSize());
        assertEquals(16, NetlinkLayouts.NLMSG_HDRLEN);
        assertSame(NetlinkLayouts.NLMSGHDR_LAYOUT, NetlinkLayouts.NLMSGHDR);

        // struct genlmsghdr: 1 + 1 + 2 = 4 bytes
        assertEquals(4, NetlinkLayouts.GENLMSGHDR_LAYOUT.byteSize());
        assertEquals(4, NetlinkLayouts.GENL_HDRLEN);
        assertSame(NetlinkLayouts.GENLMSGHDR_LAYOUT, NetlinkLayouts.GENLMSGHDR);

        // struct nlattr: 2 + 2 = 4 bytes
        assertEquals(4, NetlinkLayouts.NLATTR_LAYOUT.byteSize());
        assertEquals(4, NetlinkLayouts.NLA_HDRLEN);
        assertSame(NetlinkLayouts.NLATTR_LAYOUT, NetlinkLayouts.NLATTR);

        // struct nfgenmsg: 1 + 1 + 2 = 4 bytes
        assertEquals(4, NetlinkLayouts.NFGENMSG_LAYOUT.byteSize());
        assertEquals(4, NetlinkLayouts.NFGENMSG_HDRLEN);
        assertSame(NetlinkLayouts.NFGENMSG_LAYOUT, NetlinkLayouts.NFGENMSG);

        // struct nlmsgerr: 4 (error) + 16 (nlmsghdr) = 20 bytes
        assertEquals(20, NetlinkLayouts.NLMSGERR_LAYOUT.byteSize());
        assertEquals(20, NetlinkLayouts.NLMSGERR_HDRLEN);
        assertSame(NetlinkLayouts.NLMSGERR_LAYOUT, NetlinkLayouts.NLMSGERR);

        // POSIX / socket I/O layouts
        assertEquals(12, NetlinkLayouts.SOCKADDR_NL_LAYOUT.byteSize());
        assertEquals(12, NetlinkLayouts.SOCKADDR_NL_LEN);
        assertEquals(16, NetlinkLayouts.IOVEC_LAYOUT.byteSize());
        assertEquals(8, NetlinkLayouts.POLLFD_LAYOUT.byteSize());
        long msgHdrSize = NetlinkLayouts.MSGHDR_LAYOUT.byteSize();
        assertEquals(
            System.getProperty("os.name", "").toLowerCase().contains("mac") ? 48 : 56,
            msgHdrSize
        );
    }

    @Test
    @DisplayName("should verify field byte offsets match Linux C headers")
    void shouldVerifyFieldByteOffsets() {
        // nlmsghdr offsets
        assertEquals(0, NetlinkLayouts.NLMSG_LEN_OFFSET);
        assertEquals(4, NetlinkLayouts.NLMSG_TYPE_OFFSET);
        assertEquals(6, NetlinkLayouts.NLMSG_FLAGS_OFFSET);
        assertEquals(8, NetlinkLayouts.NLMSG_SEQ_OFFSET);
        assertEquals(12, NetlinkLayouts.NLMSG_PID_OFFSET);

        // genlmsghdr offsets
        assertEquals(0, NetlinkLayouts.GENL_CMD_OFFSET);
        assertEquals(1, NetlinkLayouts.GENL_VERSION_OFFSET);
        assertEquals(2, NetlinkLayouts.GENL_RESERVED_OFFSET);

        // nlattr offsets
        assertEquals(0, NetlinkLayouts.NLA_LEN_OFFSET);
        assertEquals(2, NetlinkLayouts.NLA_TYPE_OFFSET);

        // nfgenmsg offsets
        assertEquals(0, NetlinkLayouts.NFGEN_FAMILY_OFFSET);
        assertEquals(1, NetlinkLayouts.NFGEN_VERSION_OFFSET);
        assertEquals(2, NetlinkLayouts.NFGEN_RES_ID_OFFSET);

        // nlmsgerr offsets
        assertEquals(0, NetlinkLayouts.NLMSGERR_ERROR_OFFSET);
        assertEquals(4, NetlinkLayouts.NLMSGERR_MSG_OFFSET);
    }

    @Test
    @DisplayName("should read and write struct nlmsghdr via VarHandles and bound handles")
    void shouldReadAndWriteNlmsghdrViaVarHandles() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(NetlinkLayouts.NLMSGHDR_LAYOUT);

            NetlinkLayouts.NLMSG_LEN_HANDLE.set(segment, 0L, 32);
            NetlinkLayouts.NLMSG_TYPE_HANDLE.set(segment, 0L, (short) 16);
            NetlinkLayouts.NLMSG_FLAGS_HANDLE.set(segment, 0L, (short) 0x01);
            NetlinkLayouts.NLMSG_SEQ_HANDLE.set(segment, 0L, 1001);
            NetlinkLayouts.NLMSG_PID_HANDLE.set(segment, 0L, 4321);

            assertEquals(32, (int) NetlinkLayouts.NLMSG_LEN.get(segment));
            assertEquals((short) 16, (short) NetlinkLayouts.NLMSG_TYPE.get(segment));
            assertEquals((short) 0x01, (short) NetlinkLayouts.NLMSG_FLAGS.get(segment));
            assertEquals(1001, (int) NetlinkLayouts.NLMSG_SEQ.get(segment));
            assertEquals(4321, (int) NetlinkLayouts.NLMSG_PID.get(segment));

            NetlinkLayouts.NLMSG_LEN.set(segment, 64);
            NetlinkLayouts.NLMSG_TYPE.set(segment, (short) 20);
            NetlinkLayouts.NLMSG_FLAGS.set(segment, (short) 0x05);
            NetlinkLayouts.NLMSG_SEQ.set(segment, 2002);
            NetlinkLayouts.NLMSG_PID.set(segment, 9999);

            assertEquals(64, (int) NetlinkLayouts.NLMSG_LEN_HANDLE.get(segment, 0L));
            assertEquals((short) 20, (short) NetlinkLayouts.NLMSG_TYPE_HANDLE.get(segment, 0L));
            assertEquals((short) 0x05, (short) NetlinkLayouts.NLMSG_FLAGS_HANDLE.get(segment, 0L));
            assertEquals(2002, (int) NetlinkLayouts.NLMSG_SEQ_HANDLE.get(segment, 0L));
            assertEquals(9999, (int) NetlinkLayouts.NLMSG_PID_HANDLE.get(segment, 0L));
        }
    }

    @Test
    @DisplayName("should read and write struct genlmsghdr via VarHandles and bound handles")
    void shouldReadAndWriteGenlmsghdrViaVarHandles() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(NetlinkLayouts.GENLMSGHDR_LAYOUT);

            NetlinkLayouts.GENL_CMD.set(segment, (byte) 3);
            NetlinkLayouts.GENL_VERSION.set(segment, (byte) 1);
            NetlinkLayouts.GENL_RESERVED.set(segment, (short) 0);

            assertEquals((byte) 3, (byte) NetlinkLayouts.GENL_CMD_HANDLE.get(segment, 0L));
            assertEquals((byte) 1, (byte) NetlinkLayouts.GENL_VERSION_HANDLE.get(segment, 0L));
            assertEquals((short) 0, (short) NetlinkLayouts.GENL_RESERVED_HANDLE.get(segment, 0L));
        }
    }

    @Test
    @DisplayName("should read and write struct nlattr via VarHandles and bound handles")
    void shouldReadAndWriteNlattrViaVarHandles() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(NetlinkLayouts.NLATTR_LAYOUT);

            NetlinkLayouts.NLA_LEN.set(segment, (short) 8);
            NetlinkLayouts.NLA_TYPE.set(segment, (short) 2);

            assertEquals((short) 8, (short) NetlinkLayouts.NLA_LEN_HANDLE.get(segment, 0L));
            assertEquals((short) 2, (short) NetlinkLayouts.NLA_TYPE_HANDLE.get(segment, 0L));
        }
    }

    @Test
    @DisplayName("should verify nfgenmsg res_id big-endian byte order")
    void shouldVerifyNfgenmsgResIdBigEndian() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(NetlinkLayouts.NFGENMSG_LAYOUT);

            NetlinkLayouts.NFGEN_FAMILY.set(segment, (byte) 2); // AF_INET
            NetlinkLayouts.NFGEN_VERSION.set(segment, NetlinkLayouts.NFNETLINK_V0);
            NetlinkLayouts.NFGEN_RES_ID.set(segment, (short) 0x1234);

            assertEquals((byte) 2, (byte) NetlinkLayouts.NFGEN_FAMILY_HANDLE.get(segment, 0L));
            assertEquals((byte) 0, (byte) NetlinkLayouts.NFGEN_VERSION_HANDLE.get(segment, 0L));
            assertEquals((short) 0x1234, (short) NetlinkLayouts.NFGEN_RES_ID_HANDLE.get(segment, 0L));

            // Verify raw byte ordering: Big Endian means 0x12 is at offset 2, 0x34 is at offset 3
            assertEquals((byte) 0x12, segment.get(ValueLayout.JAVA_BYTE, 2));
            assertEquals((byte) 0x34, segment.get(ValueLayout.JAVA_BYTE, 3));
        }
    }

    @Test
    @DisplayName("should calculate Netlink and attribute alignments correctly")
    void shouldCalculateAlignmentsCorrectly() {
        // align4
        assertEquals(0, NetlinkLayouts.align4(0));
        assertEquals(4, NetlinkLayouts.align4(1));
        assertEquals(4, NetlinkLayouts.align4(4));
        assertEquals(8L, NetlinkLayouts.align4(5L));

        // NLMSG alignment (4 bytes)
        assertEquals(16, NetlinkLayouts.nlmsgAlign(16));
        assertEquals(20, NetlinkLayouts.nlmsgAlign(17));
        assertEquals(20, NetlinkLayouts.nlmsgAlign(20));

        assertEquals(26, NetlinkLayouts.nlmsgLength(10));
        assertEquals(28, NetlinkLayouts.nlmsgSpace(10));
        assertEquals(28L, NetlinkLayouts.nlmsgSpace(10L));

        // NLA alignment (4 bytes)
        assertEquals(4, NetlinkLayouts.nlaAlign(4));
        assertEquals(8, NetlinkLayouts.nlaAlign(5));
        assertEquals(8, NetlinkLayouts.nlaAlign(8));

        assertEquals(5, NetlinkLayouts.nlaLength(1));
        assertEquals(8, NetlinkLayouts.nlaSpace(1));
        assertEquals(8L, NetlinkLayouts.nlaTotalSize(1L));
        assertEquals(16L, NetlinkLayouts.nlaTotalSize(10L));

        // Attribute type mask
        int nestedAttr = NetlinkLayouts.NLA_F_NESTED | NetlinkLayouts.NLA_F_NET_BYTEORDER | 7;
        assertEquals(7, nestedAttr & NetlinkLayouts.NLA_TYPE_MASK);
    }
}
