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
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkMessageParserTest {

    @Test
    @DisplayName("should parse multipart Netlink stream and stop at NLMSG_DONE")
    void shouldParseMultipartMessagesAndStopAtDone() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment part1 = NetlinkMessageBuilder.create((short) 16)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .sequence(1)
                .portId(100)
                .attrInt((short) 1, 11)
                .build(arena)
                .getOrThrow();

            MemorySegment part2 = NetlinkMessageBuilder.create((short) 16)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .sequence(1)
                .portId(100)
                .attrInt((short) 1, 22)
                .build(arena)
                .getOrThrow();

            MemorySegment done = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .sequence(1)
                .portId(100)
                .build(arena)
                .getOrThrow();

            MemorySegment trailing = NetlinkMessageBuilder.create((short) 99)
                .sequence(2)
                .build(arena)
                .getOrThrow();

            long totalSize = part1.byteSize() + part2.byteSize() + done.byteSize() + trailing.byteSize();
            MemorySegment stream = arena.allocate(totalSize, 4);
            long offset = 0;
            for (MemorySegment seg : List.of(part1, part2, done, trailing)) {
                MemorySegment.copy(seg, 0, stream, offset, seg.byteSize());
                offset += seg.byteSize();
            }

            Result<List<NetlinkMessageParser.ParsedMessage>, String> res =
                NetlinkMessageParser.parseMessages(stream, totalSize);
            assertTrue(res.isSuccess());

            List<NetlinkMessageParser.ParsedMessage> messages = res.getOrThrow();
            assertEquals(3, messages.size());
            assertTrue(messages.get(0).isMultipart());
            assertFalse(messages.get(0).isDone());
            assertFalse(messages.get(0).isError());
            assertEquals(11, NetlinkMessageParser.parseAttributes(messages.get(0).payload())
                .getOrThrow().getFirst().asInt());

            assertEquals(22, NetlinkMessageParser.parseAttributes(messages.get(1).payload())
                .getOrThrow().getFirst().asInt());

            assertTrue(messages.get(2).isDone());
        }
    }

    @Test
    @DisplayName("should parse NLMSG_ERROR for both ACK and negative errno")
    void shouldParseNetlinkErrorAndAck() {
        try (Arena arena = Arena.ofConfined()) {
            // ACK: errorCode = 0 + original nlmsghdr (16 bytes)
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(ValueLayout.JAVA_INT, 0, 0);
            MemorySegment origHdr = ackPayload.asSlice(4, 16);
            NetlinkLayouts.NLMSG_LEN.set(origHdr, 24);
            NetlinkLayouts.NLMSG_TYPE.set(origHdr, (short) 20);
            NetlinkLayouts.NLMSG_FLAGS.set(origHdr, (short) 0x05);
            NetlinkLayouts.NLMSG_SEQ.set(origHdr, 77);
            NetlinkLayouts.NLMSG_PID.set(origHdr, 500);

            MemorySegment ackMsg = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .sequence(77)
                .portId(500)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();

            List<NetlinkMessageParser.ParsedMessage> parsed =
                NetlinkMessageParser.parseMessages(ackMsg, ackMsg.byteSize()).getOrThrow();
            assertEquals(1, parsed.size());
            assertTrue(parsed.getFirst().isError());

            Result<NetlinkMessageParser.NetlinkError, String> errRes =
                NetlinkMessageParser.parseError(parsed.getFirst());
            assertTrue(errRes.isSuccess());

            NetlinkMessageParser.NetlinkError ack = errRes.getOrThrow();
            assertTrue(ack.isAck());
            assertEquals(0, ack.errorCode());
            assertEquals((short) 20, ack.originalType());
            assertEquals((short) 0x05, ack.originalFlags());
            assertEquals(77, ack.originalSequence());
            assertEquals(500, ack.originalPortId());

            // Non-ACK error (-2 = -ENOENT)
            ackPayload.set(ValueLayout.JAVA_INT, 0, -2);
            MemorySegment errMsg = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();
            var parsedErrMsg = NetlinkMessageParser.parseMessages(errMsg, errMsg.byteSize())
                .getOrThrow().getFirst();
            NetlinkMessageParser.NetlinkError nlErr =
                NetlinkMessageParser.parseError(parsedErrMsg).getOrThrow();
            assertFalse(nlErr.isAck());
            assertEquals(-2, nlErr.errorCode());
        }
    }

    @Test
    @DisplayName("should reject invalid inputs to parseMessages")
    void shouldRejectInvalidParseMessagesInputs() {
        try (Arena arena = Arena.ofConfined()) {
            assertTrue(NetlinkMessageParser.parseMessages(null, 0).isFailure());

            MemorySegment buf = arena.allocate(32, 4);
            assertTrue(NetlinkMessageParser.parseMessages(buf, -1).isFailure());
            assertTrue(NetlinkMessageParser.parseMessages(buf, 33).isFailure());

            // Zero bytes read -> empty list
            Result<List<NetlinkMessageParser.ParsedMessage>, String> empty =
                NetlinkMessageParser.parseMessages(buf, 0);
            assertTrue(empty.isSuccess());
            assertTrue(empty.getOrThrow().isEmpty());

            // Truncated header (< 16 bytes)
            assertTrue(NetlinkMessageParser.parseMessages(buf, 12).isFailure());

            // nlmsg_len < 16
            NetlinkLayouts.NLMSG_LEN.set(buf, 8);
            assertTrue(NetlinkMessageParser.parseMessages(buf, 16).isFailure());

            // nlmsg_len > remaining
            NetlinkLayouts.NLMSG_LEN.set(buf, 64);
            assertTrue(NetlinkMessageParser.parseMessages(buf, 32).isFailure());
        }
    }

    @Test
    @DisplayName("should reject invalid inputs to parseError")
    void shouldRejectInvalidParseErrorInputs() {
        try (Arena arena = Arena.ofConfined()) {
            assertTrue(NetlinkMessageParser.parseError(null).isFailure());

            var nonErr = new NetlinkMessageParser.ParsedMessage(
                16, NetlinkMessageParser.NLMSG_NOOP, (short) 0, 1, 0, MemorySegment.NULL);
            assertTrue(NetlinkMessageParser.parseError(nonErr).isFailure());

            var nullPayloadErr = new NetlinkMessageParser.ParsedMessage(
                16, NetlinkMessageParser.NLMSG_ERROR, (short) 0, 1, 0, MemorySegment.NULL);
            assertTrue(NetlinkMessageParser.parseError(nullPayloadErr).isFailure());

            MemorySegment tooSmall = arena.allocate(16, 4);
            var shortPayloadErr = new NetlinkMessageParser.ParsedMessage(
                32, NetlinkMessageParser.NLMSG_ERROR, (short) 0, 1, 0, tooSmall);
            assertTrue(NetlinkMessageParser.parseError(shortPayloadErr).isFailure());
        }
    }

    @Test
    @DisplayName("should handle empty and malformed attribute segments in parseAttributes")
    void shouldHandleEmptyAndMalformedAttributes() {
        assertTrue(NetlinkMessageParser.parseAttributes(null).getOrThrow().isEmpty());
        assertTrue(NetlinkMessageParser.parseAttributes(MemorySegment.NULL).getOrThrow().isEmpty());

        try (Arena arena = Arena.ofConfined()) {
            // Truncated attribute (< 4 bytes)
            MemorySegment truncatedHdr = arena.allocate(2, 2);
            assertTrue(NetlinkMessageParser.parseAttributes(truncatedHdr).isFailure());

            // nla_len < 4
            MemorySegment badLen = arena.allocate(8, 4);
            NetlinkLayouts.NLA_LEN.set(badLen, (short) 2);
            NetlinkLayouts.NLA_TYPE.set(badLen, (short) 1);
            assertTrue(NetlinkMessageParser.parseAttributes(badLen).isFailure());

            // nla_len > remaining
            NetlinkLayouts.NLA_LEN.set(badLen, (short) 20);
            assertTrue(NetlinkMessageParser.parseAttributes(badLen).isFailure());

            // Valid CString with no trailing null and valid CString with multiple trailing nulls
            MemorySegment validAttr = arena.allocate(8, 4);
            NetlinkLayouts.NLA_LEN.set(validAttr, (short) 8);
            NetlinkLayouts.NLA_TYPE.set(validAttr, (short) 3);
            validAttr.set(ValueLayout.JAVA_BYTE, 4, (byte) 'o');
            validAttr.set(ValueLayout.JAVA_BYTE, 5, (byte) 'k');
            validAttr.set(ValueLayout.JAVA_BYTE, 6, (byte) 0);
            validAttr.set(ValueLayout.JAVA_BYTE, 7, (byte) 0);

            var attrs = NetlinkMessageParser.parseAttributes(validAttr).getOrThrow();
            assertEquals(1, attrs.size());
            assertEquals("ok", attrs.getFirst().asCString());
            assertArrayEquals(new byte[] { 'o', 'k', 0, 0 }, attrs.getFirst().asBytes());
        }
    }

    @Test
    @DisplayName("should support streaming forEachMessage and forEachAttribute with early stop")
    void shouldSupportStreamingVisitorsWithEarlyExit() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment msg = NetlinkMessageBuilder.create((short) 16)
                .sequence(1)
                .attrInt((short) 1, 10)
                .attrInt((short) 2, 20)
                .attrInt((short) 3, 30)
                .build(arena)
                .getOrThrow();

            MemorySegment twoMsgs = arena.allocate(msg.byteSize() * 2, 4);
            MemorySegment.copy(msg, 0, twoMsgs, 0, msg.byteSize());
            MemorySegment.copy(msg, 0, twoMsgs, msg.byteSize(), msg.byteSize());

            int[] msgCount = { 0 };
            int[] attrCount = { 0 };

            assertTrue(NetlinkMessageParser.forEachMessage(twoMsgs, twoMsgs.byteSize(), (len, type, flags, seq, pid, payload) -> {
                msgCount[0]++;
                assertTrue(NetlinkMessageParser.forEachAttribute(payload, (attrType, val) -> {
                    attrCount[0]++;
                    return attrType != 2; // stop on attribute type 2
                }).isSuccess());
                return false; // stop after first message
            }).isSuccess());

            assertEquals(1, msgCount[0]);
            assertEquals(2, attrCount[0]);
            assertTrue(NetlinkMessageParser.forEachMessage(twoMsgs, twoMsgs.byteSize(), null).isFailure());
            assertTrue(NetlinkMessageParser.forEachAttribute(msg, null).isFailure());
        }
    }
}
