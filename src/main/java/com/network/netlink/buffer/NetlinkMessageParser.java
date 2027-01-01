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
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class NetlinkMessageParser {

    // Standard Netlink control message types & flags
    public static final short NLMSG_NOOP = 1;
    public static final short NLMSG_ERROR = 2;
    public static final short NLMSG_DONE = 3;
    public static final short NLMSG_OVERRUN = 4;

    public static final short NLM_F_MULTI = 0x0002;
    public static final short NLM_F_ACK = 0x0004;

    private NetlinkMessageParser() {
        // Prevent instantiation
    }

    @FunctionalInterface
    public interface MessageVisitor {
        /**
         * Visits a parsed Netlink message frame without intermediate list materialization.
         *
         * @return {@code true} to continue scanning subsequent messages, {@code false} to stop early
         */
        boolean onMessage(int length, short type, short flags, int sequence, int portId, MemorySegment payload);
    }

    @FunctionalInterface
    public interface AttributeVisitor {
        /**
         * Visits a parsed Netlink TLV attribute without intermediate list materialization.
         *
         * @return {@code true} to continue scanning subsequent attributes, {@code false} to stop early
         */
        boolean onAttribute(short type, MemorySegment value);
    }

    public record ParsedMessage(
        int length,
        short type,
        short flags,
        int sequence,
        int portId,
        MemorySegment payload
    ) {
        public boolean isMultipart() {
            return (flags & NLM_F_MULTI) != 0;
        }

        public boolean isError() {
            return type == NLMSG_ERROR;
        }

        public boolean isDone() {
            return type == NLMSG_DONE;
        }
    }

    public record NetlinkError(
        int errorCode,
        short originalType,
        short originalFlags,
        int originalSequence,
        int originalPortId
    ) {
        public boolean isAck() {
            return errorCode == 0;
        }
    }

    public record TlvAttribute(
        short type,
        MemorySegment value
    ) {
        private static final ValueLayout.OfShort BE_SHORT_UNALIGNED =
            ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
        private static final ValueLayout.OfInt BE_INT_UNALIGNED =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
        private static final ValueLayout.OfLong BE_LONG_UNALIGNED =
            ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);

        /** Returns the attribute type with {@code NLA_F_NESTED} and {@code NLA_F_NET_BYTEORDER} masked off. */
        public short maskedType() {
            return (short) (Short.toUnsignedInt(type) & NetlinkLayouts.NLA_TYPE_MASK);
        }

        /** Returns {@code true} if {@link NetlinkLayouts#NLA_F_NESTED} is set on {@link #type}. */
        public boolean isNested() {
            return (Short.toUnsignedInt(type) & NetlinkLayouts.NLA_F_NESTED) != 0;
        }

        public byte[] asBytes() {
            return value.toArray(ValueLayout.JAVA_BYTE);
        }

        public byte asByte() {
            return value.get(ValueLayout.JAVA_BYTE, 0);
        }

        public int asInt() {
            return value.get(ValueLayout.JAVA_INT_UNALIGNED, 0);
        }

        public int asBeInt() {
            return value.get(BE_INT_UNALIGNED, 0);
        }

        public long asLong() {
            return value.get(ValueLayout.JAVA_LONG_UNALIGNED, 0);
        }

        public long asBeLong() {
            return value.get(BE_LONG_UNALIGNED, 0);
        }

        public short asShort() {
            return value.get(ValueLayout.JAVA_SHORT_UNALIGNED, 0);
        }

        public short asBeShort() {
            return value.get(BE_SHORT_UNALIGNED, 0);
        }

        /** Parses this attribute's payload as a nested sequence of TLV attributes. */
        public Result<List<TlvAttribute>, String> parseNested() {
            return NetlinkMessageParser.parseAttributes(value);
        }

        /**
         * Decodes the NUL-terminated UTF-8 attribute value directly via {@link MemorySegment#getString}
         * when NUL-terminated (avoiding intermediate {@code byte[]} allocation), falling back to a single
         * copy only when the attribute payload lacks a NUL terminator.
         */
        public String asCString() {
            long byteSize = value.byteSize();
            if (byteSize == 0L) {
                return "";
            }
            if (value.get(ValueLayout.JAVA_BYTE, byteSize - 1L) == 0) {
                return value.getString(0L, StandardCharsets.UTF_8);
            }
            byte[] raw = new byte[(int) byteSize];
            MemorySegment.copy(value, ValueLayout.JAVA_BYTE, 0L, raw, 0, (int) byteSize);
            return new String(raw, StandardCharsets.UTF_8);
        }
    }

    /**
     * Streams Netlink messages from {@code buffer[0..bytesRead)} directly to {@code visitor}
     * without allocating an intermediate list or header slices.
     */
    public static Result<Void, String> forEachMessage(
        MemorySegment buffer,
        long bytesRead,
        MessageVisitor visitor
    ) {
        if (buffer == null || bytesRead < 0) {
            return Result.failure("Buffer must not be null and bytesRead must be non-negative");
        }
        if (visitor == null) {
            return Result.failure("MessageVisitor must not be null");
        }
        if (bytesRead > buffer.byteSize()) {
            return Result.failure("bytesRead (" + bytesRead + ") exceeds buffer size (" + buffer.byteSize() + ")");
        }
        if (bytesRead == 0) {
            return Result.success(null);
        }

        long hdrSize = NetlinkLayouts.NLMSG_HDRLEN;
        long offset = 0;

        while (offset < bytesRead) {
            long remaining = bytesRead - offset;
            if (remaining < hdrSize) {
                return Result.failure("Truncated nlmsghdr at offset " + offset + " (remaining: " + remaining + " bytes)");
            }

            int msgLen = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_LEN_OFFSET);
            short msgType = buffer.get(ValueLayout.JAVA_SHORT_UNALIGNED, offset + NetlinkLayouts.NLMSG_TYPE_OFFSET);
            short msgFlags = buffer.get(ValueLayout.JAVA_SHORT_UNALIGNED, offset + NetlinkLayouts.NLMSG_FLAGS_OFFSET);
            int msgSeq = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_SEQ_OFFSET);
            int msgPid = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_PID_OFFSET);

            if (msgLen < hdrSize) {
                return Result.failure("Invalid nlmsg_len (" + msgLen + ") smaller than header (" + hdrSize + ") at offset " + offset);
            }
            if (msgLen > remaining) {
                return Result.failure("Truncated Netlink message at offset " + offset + ": expected " + msgLen + " bytes, have " + remaining);
            }

            long payloadOffset = offset + hdrSize;
            long payloadLen = msgLen - hdrSize;
            MemorySegment payload = payloadLen > 0
                ? buffer.asSlice(payloadOffset, payloadLen)
                : MemorySegment.NULL;

            boolean keepGoing = visitor.onMessage(msgLen, msgType, msgFlags, msgSeq, msgPid, payload);
            if (!keepGoing || msgType == NLMSG_DONE) {
                break;
            }

            // Widen to long before align4 to prevent signed 32-bit overflow when msgLen >= Integer.MAX_VALUE - 2
            long alignedStep = NetlinkLayouts.align4((long) msgLen);
            if (alignedStep >= remaining) {
                break;
            }
            offset += alignedStep;
        }

        return Result.success(null);
    }

    public static Result<List<ParsedMessage>, String> parseMessages(MemorySegment buffer, long bytesRead) {
        if (buffer != null && bytesRead == 0 && bytesRead <= buffer.byteSize()) {
            return Result.success(Collections.emptyList());
        }
        List<ParsedMessage> messages = new ArrayList<>();
        Result<Void, String> scanRes = forEachMessage(buffer, bytesRead, (len, type, flags, seq, pid, payload) -> {
            messages.add(new ParsedMessage(len, type, flags, seq, pid, payload));
            return true;
        });
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return Result.success(Collections.unmodifiableList(messages));
    }

    public static Result<NetlinkError, String> parseError(ParsedMessage message) {
        if (message == null) {
            return Result.failure("ParsedMessage must not be null");
        }
        if (!message.isError()) {
            return Result.failure("Message type " + message.type() + " is not NLMSG_ERROR");
        }
        return parseErrorPayload(message.payload());
    }

    /**
     * Parses an {@code NLMSG_ERROR} payload ({@code struct nlmsgerr}) directly without allocating header slices.
     */
    public static Result<NetlinkError, String> parseErrorPayload(MemorySegment payload) {
        long hdrSize = NetlinkLayouts.NLMSG_HDRLEN;
        // struct nlmsgerr: int error (4 bytes) + struct nlmsghdr (16 bytes) = 20 bytes minimum
        long minErrorLen = 4L + hdrSize;

        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() < minErrorLen) {
            return Result.failure("Malformed NLMSG_ERROR payload: expected at least " + minErrorLen + " bytes");
        }

        int errorCode = payload.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
        long origBase = 4L;
        short origType = payload.get(ValueLayout.JAVA_SHORT_UNALIGNED, origBase + NetlinkLayouts.NLMSG_TYPE_OFFSET);
        short origFlags = payload.get(ValueLayout.JAVA_SHORT_UNALIGNED, origBase + NetlinkLayouts.NLMSG_FLAGS_OFFSET);
        int origSeq = payload.get(ValueLayout.JAVA_INT_UNALIGNED, origBase + NetlinkLayouts.NLMSG_SEQ_OFFSET);
        int origPid = payload.get(ValueLayout.JAVA_INT_UNALIGNED, origBase + NetlinkLayouts.NLMSG_PID_OFFSET);

        return Result.success(new NetlinkError(errorCode, origType, origFlags, origSeq, origPid));
    }

    /**
     * Streams TLV attributes from {@code attributesSegment} directly to {@code visitor}
     * without allocating an intermediate list or header slices.
     */
    public static Result<Void, String> forEachAttribute(
        MemorySegment attributesSegment,
        AttributeVisitor visitor
    ) {
        if (visitor == null) {
            return Result.failure("AttributeVisitor must not be null");
        }
        if (attributesSegment == null || attributesSegment.equals(MemorySegment.NULL) || attributesSegment.byteSize() == 0) {
            return Result.success(null);
        }

        long totalBytes = attributesSegment.byteSize();
        long attrHdrSize = NetlinkLayouts.NLA_HDRLEN;
        long offset = 0;

        while (offset < totalBytes) {
            long remaining = totalBytes - offset;
            if (remaining < attrHdrSize) {
                return Result.failure("Truncated nlattr header at offset " + offset);
            }

            int rawAttrLen = Short.toUnsignedInt(
                attributesSegment.get(ValueLayout.JAVA_SHORT_UNALIGNED, offset + NetlinkLayouts.NLA_LEN_OFFSET)
            );
            short attrType = attributesSegment.get(
                ValueLayout.JAVA_SHORT_UNALIGNED, offset + NetlinkLayouts.NLA_TYPE_OFFSET
            );

            if (rawAttrLen < attrHdrSize) {
                return Result.failure("Invalid nla_len (" + rawAttrLen + ") smaller than header (" + attrHdrSize + ") at offset " + offset);
            }
            if (rawAttrLen > remaining) {
                return Result.failure("Truncated attribute value at offset " + offset + ": expected " + rawAttrLen + ", remaining " + remaining);
            }

            int valLen = rawAttrLen - (int) attrHdrSize;
            MemorySegment valSlice = valLen > 0
                ? attributesSegment.asSlice(offset + attrHdrSize, valLen)
                : MemorySegment.NULL;

            if (!visitor.onAttribute(attrType, valSlice)) {
                break;
            }

            long alignedAttrLen = NetlinkLayouts.align4((long) rawAttrLen);
            if (alignedAttrLen >= remaining) {
                break;
            }
            offset += alignedAttrLen;
        }

        return Result.success(null);
    }

    public static Result<List<TlvAttribute>, String> parseAttributes(MemorySegment attributesSegment) {
        if (attributesSegment == null || attributesSegment.equals(MemorySegment.NULL) || attributesSegment.byteSize() == 0) {
            return Result.success(Collections.emptyList());
        }
        List<TlvAttribute> parsed = new ArrayList<>();
        Result<Void, String> scanRes = forEachAttribute(attributesSegment, (type, valSlice) -> {
            parsed.add(new TlvAttribute(type, valSlice));
            return true;
        });
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return Result.success(Collections.unmodifiableList(parsed));
    }
}
