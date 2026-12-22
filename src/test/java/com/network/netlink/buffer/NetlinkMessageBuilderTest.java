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

import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkMessageBuilderTest {

    @Test
    @DisplayName("should build header-only Netlink message with zeroed padding")
    void shouldBuildHeaderOnlyMessage() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> res = NetlinkMessageBuilder.create((short) 16)
                .flags((short) (NetlinkLayouts.NLM_F_REQUEST | NetlinkLayouts.NLM_F_ACK))
                .sequence(42)
                .portId(1234)
                .build(arena);

            assertTrue(res.isSuccess());
            MemorySegment msg = res.getOrThrow();
            assertEquals(16L, msg.byteSize());
            assertEquals(16, (int) NetlinkLayouts.NLMSG_LEN.get(msg));
            assertEquals((short) 16, (short) NetlinkLayouts.NLMSG_TYPE.get(msg));
            assertEquals((short) 0x05, (short) NetlinkLayouts.NLMSG_FLAGS.get(msg));
            assertEquals(42, (int) NetlinkLayouts.NLMSG_SEQ.get(msg));
            assertEquals(1234, (int) NetlinkLayouts.NLMSG_PID.get(msg));
        }
    }

    @Test
    @DisplayName("should build Generic Netlink message with TLV attributes and round-trip parse")
    void shouldBuildGenericNetlinkMessageWithAttributes() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> res = NetlinkMessageBuilder.create((short) 16)
                .flags(NetlinkLayouts.NLM_F_REQUEST)
                .sequence(7)
                .portId(99)
                .genericHeader((byte) 3, (byte) 1, (short) 0)
                .attrString((short) 2, "TASKSTATS")
                .attrInt((short) 1, 555)
                .attrShort((short) 4, (short) 19)
                .attrBytes((short) 5, new byte[] { 0x0A, 0x0B })
                .build(arena);

            assertTrue(res.isSuccess());
            MemorySegment buffer = res.getOrThrow();

            // 16 (nlmsghdr) + 4 (genlmsghdr)
            // + align4(4 + 10) [16]
            // + align4(4 + 4)  [8]
            // + align4(4 + 2)  [8]
            // + align4(4 + 2)  [8]
            // = 60 bytes
            assertEquals(60L, buffer.byteSize());
            assertEquals(60, (int) NetlinkLayouts.NLMSG_LEN.get(buffer));

            Result<List<NetlinkMessageParser.ParsedMessage>, String> parsedRes =
                NetlinkMessageParser.parseMessages(buffer, buffer.byteSize());
            assertTrue(parsedRes.isSuccess());
            List<NetlinkMessageParser.ParsedMessage> msgs = parsedRes.getOrThrow();
            assertEquals(1, msgs.size());

            NetlinkMessageParser.ParsedMessage parsed = msgs.getFirst();
            assertEquals(60, parsed.length());
            assertEquals((short) 16, parsed.type());
            assertEquals(NetlinkLayouts.NLM_F_REQUEST, parsed.flags());
            assertEquals(7, parsed.sequence());
            assertEquals(99, parsed.portId());

            MemorySegment payload = parsed.payload();
            assertEquals((byte) 3, (byte) NetlinkLayouts.GENL_CMD.get(payload));
            assertEquals((byte) 1, (byte) NetlinkLayouts.GENL_VERSION.get(payload));
            assertEquals((short) 0, (short) NetlinkLayouts.GENL_RESERVED.get(payload));

            MemorySegment attrsSlice = payload.asSlice(4, payload.byteSize() - 4);
            Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                NetlinkMessageParser.parseAttributes(attrsSlice);
            assertTrue(attrsRes.isSuccess());

            List<NetlinkMessageParser.TlvAttribute> attrs = attrsRes.getOrThrow();
            assertEquals(4, attrs.size());

            assertEquals((short) 2, attrs.get(0).type());
            assertEquals("TASKSTATS", attrs.get(0).asCString());
            assertArrayEquals("TASKSTATS\0".getBytes(StandardCharsets.UTF_8), attrs.get(0).asBytes());

            assertEquals((short) 1, attrs.get(1).type());
            assertEquals(555, attrs.get(1).asInt());

            assertEquals((short) 4, attrs.get(2).type());
            assertEquals((short) 19, attrs.get(2).asShort());

            assertEquals((short) 5, attrs.get(3).type());
            assertArrayEquals(new byte[] { 0x0A, 0x0B }, attrs.get(3).asBytes());
        }
    }

    @Test
    @DisplayName("should build Netfilter Netlink message with nfgenHeader")
    void shouldBuildNfgenHeaderMessage() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> res = NetlinkMessageBuilder.create((short) ((10 << 8) | 0))
                .flags(NetlinkLayouts.NLM_F_REQUEST)
                .nfgenHeader((byte) 2, NetlinkLayouts.NFNETLINK_V0, (short) 5)
                .build(arena);

            assertTrue(res.isSuccess());
            MemorySegment msg = res.getOrThrow();
            assertEquals(20L, msg.byteSize());
            assertEquals((byte) 2, msg.get(ValueLayout.JAVA_BYTE, 16));
            assertEquals(NetlinkLayouts.NFNETLINK_V0, msg.get(ValueLayout.JAVA_BYTE, 17));
            assertEquals((short) 5, msg.get(ValueLayout.JAVA_SHORT, 18));
        }
    }

    @Test
    @DisplayName("should handle rawHeader with valid, empty, and null segments")
    void shouldHandleRawHeaderVariants() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment raw = MemorySegment.ofArray(new byte[] { 1, 2, 3, 4, 5 });
            Result<MemorySegment, String> res = NetlinkMessageBuilder.create((short) 1000)
                .rawHeader(raw)
                .build(arena);

            assertTrue(res.isSuccess());
            MemorySegment msg = res.getOrThrow();
            // 16 + 5 = 21 -> aligned to 24
            assertEquals(24L, msg.byteSize());
            assertEquals((byte) 1, msg.get(ValueLayout.JAVA_BYTE, 16));
            assertEquals((byte) 5, msg.get(ValueLayout.JAVA_BYTE, 20));
            assertEquals((byte) 0, msg.get(ValueLayout.JAVA_BYTE, 21));

            Result<MemorySegment, String> emptyRaw = NetlinkMessageBuilder.create((short) 1000)
                .rawHeader(null)
                .build(arena);
            assertTrue(emptyRaw.isSuccess());
            assertEquals(16L, emptyRaw.getOrThrow().byteSize());

            Result<MemorySegment, String> zeroRaw = NetlinkMessageBuilder.create((short) 1000)
                .rawHeader(MemorySegment.NULL)
                .build(arena);
            assertTrue(zeroRaw.isSuccess());
            assertEquals(16L, zeroRaw.getOrThrow().byteSize());
        }
    }

    @Test
    @DisplayName("should handle null string and null byte array attributes gracefully")
    void shouldHandleNullAttributePayloads() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> res = NetlinkMessageBuilder.create((short) 20)
                .attrString((short) 1, null)
                .attrBytes((short) 2, null)
                .build(arena);

            assertTrue(res.isSuccess());
            MemorySegment msg = res.getOrThrow();
            // 16 + align4(4+1=5 -> 8) + align4(4+0=4 -> 4) = 28
            assertEquals(28L, msg.byteSize());

            var parsed = NetlinkMessageParser.parseMessages(msg, msg.byteSize()).getOrThrow();
            var attrs = NetlinkMessageParser.parseAttributes(parsed.getFirst().payload()).getOrThrow();
            assertEquals(2, attrs.size());
            assertEquals("", attrs.get(0).asCString());
            assertEquals(0L, attrs.get(1).value().byteSize());
        }
    }

    @Test
    @DisplayName("should fail when target Arena is null")
    void shouldFailOnNullArena() {
        Result<MemorySegment, String> res = NetlinkMessageBuilder.create((short) 16).build(null);
        assertTrue(res.isFailure());
    }

    @Test
    @DisplayName("should grow attribute capacity beyond initial size and round-trip all attributes")
    void shouldGrowBeyondInitialAttributeCapacity() {
        try (Arena arena = Arena.ofConfined()) {
            NetlinkMessageBuilder builder = NetlinkMessageBuilder.create((short) 25)
                .flags(NetlinkLayouts.NLM_F_REQUEST)
                .sequence(9);
            for (int i = 1; i <= 12; i++) {
                builder.attrInt((short) i, i * 10);
            }
            MemorySegment msg = builder.build(arena).getOrThrow();
            var parsed = NetlinkMessageParser.parseMessages(msg, msg.byteSize()).getOrThrow().getFirst();
            var attrs = NetlinkMessageParser.parseAttributes(parsed.payload()).getOrThrow();
            assertEquals(12, attrs.size());
            for (int i = 0; i < 12; i++) {
                assertEquals((short) (i + 1), attrs.get(i).type());
                assertEquals((i + 1) * 10, attrs.get(i).asInt());
            }
        }
    }

    @Test
    @DisplayName("should write directly into dirty reusable buffer with buildInto and zero all padding")
    void shouldBuildIntoDirtyReusableBuffer() {
        try (Arena arena = Arena.ofConfined()) {
            NetlinkMessageBuilder builder = NetlinkMessageBuilder.create((short) 16)
                .flags(NetlinkLayouts.NLM_F_REQUEST)
                .sequence(5)
                .genericHeader((byte) 3, (byte) 1, (short) 0)
                .attrString((short) 2, "eth0") // 4 + 5 = 9 -> padded to 12 bytes (3 zero padding bytes)
                .attrBytes((short) 5, new byte[] { 0x42 }); // 4 + 1 = 5 -> padded to 8 bytes (3 zero padding bytes)

            long required = builder.requiredSize();
            assertEquals(40L, required);

            // Fail on null or undersized target
            assertTrue(builder.buildInto(null).isFailure());
            assertTrue(builder.buildInto(MemorySegment.NULL).isFailure());
            assertTrue(builder.buildInto(arena.allocate(required - 4)).isFailure());

            // Pre-fill reusable buffer with 0xFF to verify NUL terminator and alignment padding are zeroed
            MemorySegment reusable = arena.allocate(128, NetlinkLayouts.NLMSG_ALIGNTO);
            reusable.fill((byte) 0xFF);

            MemorySegment written = builder.buildInto(reusable).getOrThrow();
            assertEquals(required, written.byteSize());
            assertEquals(reusable.address(), written.address());

            // Verify NUL terminator and 3 trailing padding bytes of "eth0" (offset 20..32: hdr=20..24, "eth0"=24..28, \0=28, pad=29..31)
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 28));
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 29));
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 30));
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 31));

            // Verify 3 trailing padding bytes of 1-byte attr (offset 32..40: hdr=32..36, 0x42=36, pad=37..39)
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 37));
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 38));
            assertEquals((byte) 0, written.get(ValueLayout.JAVA_BYTE, 39));

            var parsed = NetlinkMessageParser.parseMessages(written, written.byteSize()).getOrThrow().getFirst();
            var attrs = NetlinkMessageParser.parseAttributes(
                parsed.payload().asSlice(4, parsed.payload().byteSize() - 4)
            ).getOrThrow();
            assertEquals("eth0", attrs.get(0).asCString());
            assertArrayEquals(new byte[] { 0x42 }, attrs.get(1).asBytes());

            // Reuse the same builder with reset() and write into the same buffer
            MemorySegment second = builder.reset((short) 20)
                .sequence(99)
                .attrInt((short) 7, 12345)
                .buildInto(reusable)
                .getOrThrow();
            assertEquals(24L, second.byteSize());
            var parsedSecond = NetlinkMessageParser.parseMessages(second, second.byteSize()).getOrThrow().getFirst();
            assertEquals((short) 20, parsedSecond.type());
            assertEquals(99, parsedSecond.sequence());
            var secondAttrs = NetlinkMessageParser.parseAttributes(parsedSecond.payload()).getOrThrow();
            assertEquals(1, secondAttrs.size());
            assertEquals(12345, secondAttrs.getFirst().asInt());
        }
    }
}
