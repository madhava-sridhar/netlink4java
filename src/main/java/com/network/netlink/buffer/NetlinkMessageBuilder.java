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
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

public final class NetlinkMessageBuilder {

    private static final byte[] EMPTY_BYTES = new byte[0];
    private static final int INITIAL_ATTR_CAPACITY = 8;

    private static final ValueLayout.OfShort BE_SHORT_UNALIGNED =
        ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final ValueLayout.OfInt BE_INT_UNALIGNED =
        ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final ValueLayout.OfLong BE_LONG_UNALIGNED =
        ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);

    private static final byte SUBHEADER_NONE = 0;
    private static final byte SUBHEADER_GENERIC = 1;
    private static final byte SUBHEADER_NFGEN = 2;
    private static final byte SUBHEADER_RAW = 3;

    private static final byte ATTR_BYTES = 0;
    private static final byte ATTR_STRING = 1;
    private static final byte ATTR_INT = 2;
    private static final byte ATTR_SHORT = 3;
    private static final byte ATTR_BYTE = 4;
    private static final byte ATTR_LONG = 5;
    private static final byte ATTR_BE_SHORT = 6;
    private static final byte ATTR_BE_INT = 7;
    private static final byte ATTR_BE_LONG = 8;
    private static final byte ATTR_NESTED = 9;

    /**
     * Fluent builder for nested Netlink TLV attributes ({@code NLA_F_NESTED}), supporting
     * arbitrary nesting depth as well as host-endian and network-byte-order (big-endian) scalars.
     */
    public static final class NestedAttrBuilder {
        private short[] types;
        private byte[] kinds;
        private long[] primitives;
        private byte[][] payloads;
        private NestedAttrBuilder[] nestedBuilders;
        private int count = 0;

        NestedAttrBuilder() {
        }

        void clear() {
            if (payloads != null && count > 0) {
                Arrays.fill(payloads, 0, count, null);
            }
            if (nestedBuilders != null && count > 0) {
                Arrays.fill(nestedBuilders, 0, count, null);
            }
            count = 0;
        }

        public NestedAttrBuilder attrBytes(short type, byte[] data) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_BYTES;
            payloads[count] = data == null ? EMPTY_BYTES : data;
            count++;
            return this;
        }

        public NestedAttrBuilder attrFlag(short type) {
            return attrBytes(type, EMPTY_BYTES);
        }

        public NestedAttrBuilder attrString(short type, String value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_STRING;
            payloads[count] = (value == null || value.isEmpty())
                ? EMPTY_BYTES
                : value.getBytes(StandardCharsets.UTF_8);
            count++;
            return this;
        }

        public NestedAttrBuilder attrByte(short type, byte value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_BYTE;
            primitives[count] = value;
            count++;
            return this;
        }

        public NestedAttrBuilder attrShort(short type, short value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_SHORT;
            primitives[count] = value;
            count++;
            return this;
        }

        public NestedAttrBuilder attrBeShort(short type, short value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_BE_SHORT;
            primitives[count] = value;
            count++;
            return this;
        }

        public NestedAttrBuilder attrInt(short type, int value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_INT;
            primitives[count] = value;
            count++;
            return this;
        }

        public NestedAttrBuilder attrBeInt(short type, int value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_BE_INT;
            primitives[count] = value;
            count++;
            return this;
        }

        public NestedAttrBuilder attrLong(short type, long value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_LONG;
            primitives[count] = value;
            count++;
            return this;
        }

        public NestedAttrBuilder attrBeLong(short type, long value) {
            ensureCapacity();
            types[count] = type;
            kinds[count] = ATTR_BE_LONG;
            primitives[count] = value;
            count++;
            return this;
        }

        /**
         * Appends a nested TLV container with {@link NetlinkLayouts#NLA_F_NESTED} automatically set
         * in {@code nla_type}.
         */
        public NestedAttrBuilder attrNested(short type, Consumer<NestedAttrBuilder> nestedConfigurer) {
            short nestedType = (short) (Short.toUnsignedInt(type) | NetlinkLayouts.NLA_F_NESTED);
            return attrNestedWithRawType(nestedType, nestedConfigurer);
        }

        /**
         * Appends a nested TLV container preserving the caller's exact {@code rawType} bits.
         */
        public NestedAttrBuilder attrNestedWithRawType(short rawType, Consumer<NestedAttrBuilder> nestedConfigurer) {
            NestedAttrBuilder child = new NestedAttrBuilder();
            if (nestedConfigurer != null) {
                nestedConfigurer.accept(child);
            }
            ensureCapacity();
            types[count] = rawType;
            kinds[count] = ATTR_NESTED;
            nestedBuilders[count] = child;
            count++;
            return this;
        }

        private void ensureCapacity() {
            if (types == null) {
                types = new short[INITIAL_ATTR_CAPACITY];
                kinds = new byte[INITIAL_ATTR_CAPACITY];
                primitives = new long[INITIAL_ATTR_CAPACITY];
                payloads = new byte[INITIAL_ATTR_CAPACITY][];
                nestedBuilders = new NestedAttrBuilder[INITIAL_ATTR_CAPACITY];
            } else if (count == types.length) {
                int newCap = types.length << 1;
                types = Arrays.copyOf(types, newCap);
                kinds = Arrays.copyOf(kinds, newCap);
                primitives = Arrays.copyOf(primitives, newCap);
                payloads = Arrays.copyOf(payloads, newCap);
                nestedBuilders = Arrays.copyOf(nestedBuilders, newCap);
            }
        }

        long payloadByteSize(int index) {
            return switch (kinds[index]) {
                case ATTR_BYTES -> payloads[index].length;
                case ATTR_STRING -> payloads[index].length + 1L; // NUL-terminated UTF-8
                case ATTR_BYTE -> Byte.BYTES;
                case ATTR_SHORT, ATTR_BE_SHORT -> Short.BYTES;
                case ATTR_INT, ATTR_BE_INT -> Integer.BYTES;
                case ATTR_LONG, ATTR_BE_LONG -> Long.BYTES;
                case ATTR_NESTED -> nestedBuilders[index].totalByteSize();
                default -> 0L;
            };
        }

        long totalByteSize() {
            long total = 0L;
            for (int i = 0; i < count; i++) {
                total += NetlinkLayouts.nlaTotalSize(payloadByteSize(i));
            }
            return total;
        }

        String validateBounds() {
            for (int i = 0; i < count; i++) {
                if (kinds[i] == ATTR_NESTED) {
                    String childErr = nestedBuilders[i].validateBounds();
                    if (childErr != null) {
                        return childErr;
                    }
                }
                long rawAttrLen = NetlinkLayouts.NLA_HDRLEN + payloadByteSize(i);
                long alignedAttrLen = NetlinkLayouts.align4(rawAttrLen);
                if (alignedAttrLen > 0xFFFFL) {
                    return "Attribute length exceeds Netlink nla_len bounds: " + alignedAttrLen;
                }
            }
            return null;
        }

        long writeAll(MemorySegment buffer, long startCursor, boolean zeroPadding) {
            long cursor = startCursor;
            long attrHdrSize = NetlinkLayouts.NLA_HDRLEN;
            for (int i = 0; i < count; i++) {
                long valLen = payloadByteSize(i);
                long rawAttrLen = attrHdrSize + valLen;
                long attrTotal = NetlinkLayouts.align4(rawAttrLen);

                buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, cursor + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawAttrLen);
                buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, cursor + NetlinkLayouts.NLA_TYPE_OFFSET, types[i]);

                long valOffset = cursor + attrHdrSize;
                switch (kinds[i]) {
                    case ATTR_BYTES -> {
                        byte[] bytes = payloads[i];
                        if (bytes.length > 0) {
                            MemorySegment.copy(bytes, 0, buffer, ValueLayout.JAVA_BYTE, valOffset, bytes.length);
                        }
                    }
                    case ATTR_STRING -> {
                        byte[] utf8 = payloads[i];
                        if (utf8.length > 0) {
                            MemorySegment.copy(utf8, 0, buffer, ValueLayout.JAVA_BYTE, valOffset, utf8.length);
                        }
                        if (zeroPadding) {
                            buffer.set(ValueLayout.JAVA_BYTE, valOffset + utf8.length, (byte) 0);
                        }
                    }
                    case ATTR_BYTE -> buffer.set(ValueLayout.JAVA_BYTE, valOffset, (byte) primitives[i]);
                    case ATTR_SHORT -> buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, valOffset, (short) primitives[i]);
                    case ATTR_BE_SHORT -> buffer.set(BE_SHORT_UNALIGNED, valOffset, (short) primitives[i]);
                    case ATTR_INT -> buffer.set(ValueLayout.JAVA_INT_UNALIGNED, valOffset, (int) primitives[i]);
                    case ATTR_BE_INT -> buffer.set(BE_INT_UNALIGNED, valOffset, (int) primitives[i]);
                    case ATTR_LONG -> buffer.set(ValueLayout.JAVA_LONG_UNALIGNED, valOffset, primitives[i]);
                    case ATTR_BE_LONG -> buffer.set(BE_LONG_UNALIGNED, valOffset, primitives[i]);
                    case ATTR_NESTED -> nestedBuilders[i].writeAll(buffer, valOffset, zeroPadding);
                    default -> {
                    }
                }

                if (zeroPadding) {
                    for (long p = cursor + rawAttrLen; p < cursor + attrTotal; p++) {
                        buffer.set(ValueLayout.JAVA_BYTE, p, (byte) 0);
                    }
                }
                cursor += attrTotal;
            }
            return cursor;
        }
    }

    private short messageType;
    private short flags;
    private int sequence;
    private int portId;

    // Sub-header state stored inline without heap byte[] allocation for generic/nfgen headers
    private byte subHeaderKind = SUBHEADER_NONE;
    private byte subByte0;
    private byte subByte1;
    private short subShort0;
    private MemorySegment rawSubHeader = MemorySegment.NULL;

    // Top-level TLV attribute list
    private final NestedAttrBuilder rootAttrs = new NestedAttrBuilder();

    private String lastValidationError;

    private NetlinkMessageBuilder(short messageType) {
        this.messageType = messageType;
    }

    public static NetlinkMessageBuilder create(short messageType) {
        return new NetlinkMessageBuilder(messageType);
    }

    /**
     * Concatenates multiple pre-built Netlink message segments into a single contiguous 4-byte
     * aligned off-heap buffer (for example, {@code nf_tables} atomic batches).
     */
    public static Result<MemorySegment, String> concat(Arena targetArena, List<MemorySegment> messages) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (messages == null || messages.isEmpty()) {
            return Result.failure("Message list must not be null or empty");
        }
        long totalBytes = 0L;
        for (MemorySegment msg : messages) {
            if (msg == null || msg.equals(MemorySegment.NULL) || msg.byteSize() < NetlinkLayouts.NLMSG_HDRLEN) {
                return Result.failure("Each message in batch must be at least " + NetlinkLayouts.NLMSG_HDRLEN + " bytes");
            }
            totalBytes += NetlinkLayouts.align4(msg.byteSize());
        }
        if (totalBytes > Integer.MAX_VALUE) {
            return Result.failure("Concatenated Netlink batch exceeds maximum size: " + totalBytes);
        }

        MemorySegment batch = targetArena.allocate(totalBytes, NetlinkLayouts.NLMSG_ALIGNTO);
        long offset = 0L;
        for (MemorySegment msg : messages) {
            long len = msg.byteSize();
            MemorySegment.copy(msg, 0L, batch, offset, len);
            offset += NetlinkLayouts.align4(len);
        }
        return Result.success(batch);
    }

    /**
     * Resets this builder for reuse in a loop (typically paired with {@link #buildInto(MemorySegment)}),
     * retaining any already-allocated internal arrays while clearing references to previous byte payloads.
     */
    public NetlinkMessageBuilder reset(short messageType) {
        this.messageType = messageType;
        this.flags = 0;
        this.sequence = 0;
        this.portId = 0;
        this.subHeaderKind = SUBHEADER_NONE;
        this.subByte0 = 0;
        this.subByte1 = 0;
        this.subShort0 = 0;
        this.rawSubHeader = MemorySegment.NULL;
        this.rootAttrs.clear();
        this.lastValidationError = null;
        return this;
    }

    public NetlinkMessageBuilder flags(short flags) {
        this.flags = flags;
        return this;
    }

    public NetlinkMessageBuilder sequence(int sequence) {
        this.sequence = sequence;
        return this;
    }

    public NetlinkMessageBuilder portId(int portId) {
        this.portId = portId;
        return this;
    }

    public NetlinkMessageBuilder genericHeader(byte cmd, byte version, short reserved) {
        this.subHeaderKind = SUBHEADER_GENERIC;
        this.subByte0 = cmd;
        this.subByte1 = version;
        this.subShort0 = reserved;
        this.rawSubHeader = MemorySegment.NULL;
        return this;
    }

    /**
     * Configures a 4-byte {@code struct nfgenmsg} sub-header where {@code resId} is serialized
     * in big-endian (network byte order, {@code __be16}) per {@code <linux/netfilter/nfnetlink.h>}.
     */
    public NetlinkMessageBuilder nfgenHeader(byte family, byte version, short resId) {
        this.subHeaderKind = SUBHEADER_NFGEN;
        this.subByte0 = family;
        this.subByte1 = version;
        this.subShort0 = resId;
        this.rawSubHeader = MemorySegment.NULL;
        return this;
    }

    public NetlinkMessageBuilder rawHeader(MemorySegment headerSegment) {
        if (headerSegment == null || headerSegment.byteSize() == 0) {
            this.subHeaderKind = SUBHEADER_NONE;
            this.rawSubHeader = MemorySegment.NULL;
        } else {
            this.subHeaderKind = SUBHEADER_RAW;
            this.rawSubHeader = headerSegment;
        }
        return this;
    }

    public NetlinkMessageBuilder attrBytes(short type, byte[] data) {
        rootAttrs.attrBytes(type, data);
        return this;
    }

    public NetlinkMessageBuilder attrFlag(short type) {
        rootAttrs.attrFlag(type);
        return this;
    }

    public NetlinkMessageBuilder attrString(short type, String value) {
        rootAttrs.attrString(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrByte(short type, byte value) {
        rootAttrs.attrByte(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrShort(short type, short value) {
        rootAttrs.attrShort(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrBeShort(short type, short value) {
        rootAttrs.attrBeShort(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrInt(short type, int value) {
        rootAttrs.attrInt(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrBeInt(short type, int value) {
        rootAttrs.attrBeInt(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrLong(short type, long value) {
        rootAttrs.attrLong(type, value);
        return this;
    }

    public NetlinkMessageBuilder attrBeLong(short type, long value) {
        rootAttrs.attrBeLong(type, value);
        return this;
    }

    /**
     * Appends a nested TLV container attribute with {@link NetlinkLayouts#NLA_F_NESTED}
     * automatically OR'd into {@code type}.
     */
    public NetlinkMessageBuilder attrNested(short type, Consumer<NestedAttrBuilder> nestedConfigurer) {
        rootAttrs.attrNested(type, nestedConfigurer);
        return this;
    }

    /**
     * Appends a nested TLV container attribute preserving the exact {@code rawType} bits.
     */
    public NetlinkMessageBuilder attrNestedWithRawType(short rawType, Consumer<NestedAttrBuilder> nestedConfigurer) {
        rootAttrs.attrNestedWithRawType(rawType, nestedConfigurer);
        return this;
    }

    private long subHeaderByteSize() {
        return switch (subHeaderKind) {
            case SUBHEADER_GENERIC -> NetlinkLayouts.GENL_HDRLEN;
            case SUBHEADER_NFGEN -> NetlinkLayouts.NFGENMSG_HDRLEN;
            case SUBHEADER_RAW -> rawSubHeader.byteSize();
            default -> 0L;
        };
    }

    /**
     * Computes the total 4-byte aligned size required to serialize this message.
     */
    public long requiredSize() {
        long payloadSize = subHeaderByteSize() + rootAttrs.totalByteSize();
        return NetlinkLayouts.nlmsgSpace(payloadSize);
    }

    /**
     * Allocates a fresh off-heap buffer in {@code targetArena} and writes this message into it.
     * For repeated sends in a loop, prefer {@link #reset(short)} + {@link #buildInto(MemorySegment)} with a reused buffer.
     */
    public Result<MemorySegment, String> build(Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }

        long totalMsgLen = validateAndComputeTotalSize();
        if (totalMsgLen < 0L) {
            return Result.failure(lastValidationError);
        }

        // Arena.allocate returns zero-initialized native memory, so padding bytes are already zeroed.
        MemorySegment buffer = targetArena.allocate(totalMsgLen, NetlinkLayouts.NLMSG_ALIGNTO);
        writeMessage(buffer, totalMsgLen, false);
        return Result.success(buffer);
    }

    /**
     * Serializes this message directly into a caller-provided reusable {@link MemorySegment}
     * without allocating a new native buffer. Padding bytes are explicitly zeroed so dirty
     * reusable buffers never leak stale data.
     *
     * @return slice {@code target.asSlice(0, totalMsgLen)} on success
     */
    public Result<MemorySegment, String> buildInto(MemorySegment target) {
        if (target == null || target.equals(MemorySegment.NULL)) {
            return Result.failure("Target MemorySegment must not be null");
        }

        long totalMsgLen = validateAndComputeTotalSize();
        if (totalMsgLen < 0L) {
            return Result.failure(lastValidationError);
        }

        if (target.byteSize() < totalMsgLen) {
            return Result.failure(
                "Target MemorySegment too small: required " + totalMsgLen + " bytes, capacity " + target.byteSize()
            );
        }

        writeMessage(target, totalMsgLen, true);
        return Result.success(target.asSlice(0L, totalMsgLen));
    }

    private long validateAndComputeTotalSize() {
        String attrErr = rootAttrs.validateBounds();
        if (attrErr != null) {
            lastValidationError = attrErr;
            return -1L;
        }

        long payloadSize = subHeaderByteSize() + rootAttrs.totalByteSize();
        long totalMsgLen = NetlinkLayouts.nlmsgSpace(payloadSize);
        if (totalMsgLen > Integer.MAX_VALUE) {
            lastValidationError = "Netlink message exceeds maximum size: " + totalMsgLen;
            return -1L;
        }
        return totalMsgLen;
    }

    private void writeMessage(MemorySegment buffer, long totalMsgLen, boolean zeroPadding) {
        buffer.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET, (int) totalMsgLen);
        buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_TYPE_OFFSET, messageType);
        buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_FLAGS_OFFSET, flags);
        buffer.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_SEQ_OFFSET, sequence);
        buffer.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_PID_OFFSET, portId);

        long cursor = NetlinkLayouts.NLMSG_HDRLEN;
        switch (subHeaderKind) {
            case SUBHEADER_GENERIC -> {
                buffer.set(ValueLayout.JAVA_BYTE, cursor + NetlinkLayouts.GENL_CMD_OFFSET, subByte0);
                buffer.set(ValueLayout.JAVA_BYTE, cursor + NetlinkLayouts.GENL_VERSION_OFFSET, subByte1);
                buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, cursor + NetlinkLayouts.GENL_RESERVED_OFFSET, subShort0);
                cursor += NetlinkLayouts.GENL_HDRLEN;
            }
            case SUBHEADER_NFGEN -> {
                buffer.set(ValueLayout.JAVA_BYTE, cursor, subByte0);
                buffer.set(ValueLayout.JAVA_BYTE, cursor + 1, subByte1);
                buffer.set(BE_SHORT_UNALIGNED, cursor + 2, subShort0);
                cursor += NetlinkLayouts.NFGENMSG_HDRLEN;
            }
            case SUBHEADER_RAW -> {
                long subSize = rawSubHeader.byteSize();
                MemorySegment.copy(rawSubHeader, 0, buffer, cursor, subSize);
                cursor += subSize;
            }
            default -> {
                // No sub-header
            }
        }

        cursor = rootAttrs.writeAll(buffer, cursor, zeroPadding);

        if (zeroPadding) {
            for (long p = cursor; p < totalMsgLen; p++) {
                buffer.set(ValueLayout.JAVA_BYTE, p, (byte) 0);
            }
        }
    }
}
