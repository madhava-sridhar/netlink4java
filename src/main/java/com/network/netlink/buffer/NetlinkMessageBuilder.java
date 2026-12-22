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
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class NetlinkMessageBuilder {

    private static final byte[] EMPTY_BYTES = new byte[0];
    private static final int INITIAL_ATTR_CAPACITY = 8;

    private static final byte SUBHEADER_NONE = 0;
    private static final byte SUBHEADER_GENERIC = 1;
    private static final byte SUBHEADER_NFGEN = 2;
    private static final byte SUBHEADER_RAW = 3;

    private static final byte ATTR_BYTES = 0;
    private static final byte ATTR_STRING = 1;
    private static final byte ATTR_INT = 2;
    private static final byte ATTR_SHORT = 3;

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

    // Lazily allocated parallel arrays (zero array allocations for header-only messages)
    private short[] attrTypes;
    private byte[] attrKinds;
    private int[] attrPrimitives;
    private byte[][] attrPayloads;
    private int attrCount = 0;

    private String lastValidationError;

    private NetlinkMessageBuilder(short messageType) {
        this.messageType = messageType;
    }

    public static NetlinkMessageBuilder create(short messageType) {
        return new NetlinkMessageBuilder(messageType);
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
        if (attrPayloads != null && attrCount > 0) {
            Arrays.fill(attrPayloads, 0, attrCount, null);
        }
        this.attrCount = 0;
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
        ensureAttrCapacity();
        attrTypes[attrCount] = type;
        attrKinds[attrCount] = ATTR_BYTES;
        attrPayloads[attrCount] = data == null ? EMPTY_BYTES : data;
        attrCount++;
        return this;
    }

    public NetlinkMessageBuilder attrString(short type, String value) {
        ensureAttrCapacity();
        attrTypes[attrCount] = type;
        attrKinds[attrCount] = ATTR_STRING;
        attrPayloads[attrCount] = (value == null || value.isEmpty())
            ? EMPTY_BYTES
            : value.getBytes(StandardCharsets.UTF_8);
        attrCount++;
        return this;
    }

    public NetlinkMessageBuilder attrInt(short type, int value) {
        ensureAttrCapacity();
        attrTypes[attrCount] = type;
        attrKinds[attrCount] = ATTR_INT;
        attrPrimitives[attrCount] = value;
        attrPayloads[attrCount] = null;
        attrCount++;
        return this;
    }

    public NetlinkMessageBuilder attrShort(short type, short value) {
        ensureAttrCapacity();
        attrTypes[attrCount] = type;
        attrKinds[attrCount] = ATTR_SHORT;
        attrPrimitives[attrCount] = value;
        attrPayloads[attrCount] = null;
        attrCount++;
        return this;
    }

    private void ensureAttrCapacity() {
        if (attrTypes == null) {
            attrTypes = new short[INITIAL_ATTR_CAPACITY];
            attrKinds = new byte[INITIAL_ATTR_CAPACITY];
            attrPrimitives = new int[INITIAL_ATTR_CAPACITY];
            attrPayloads = new byte[INITIAL_ATTR_CAPACITY][];
        } else if (attrCount == attrTypes.length) {
            int newCap = attrTypes.length << 1;
            attrTypes = Arrays.copyOf(attrTypes, newCap);
            attrKinds = Arrays.copyOf(attrKinds, newCap);
            attrPrimitives = Arrays.copyOf(attrPrimitives, newCap);
            attrPayloads = Arrays.copyOf(attrPayloads, newCap);
        }
    }

    private long subHeaderByteSize() {
        return switch (subHeaderKind) {
            case SUBHEADER_GENERIC -> NetlinkLayouts.GENL_HDRLEN;
            case SUBHEADER_NFGEN -> NetlinkLayouts.NFGENMSG_HDRLEN;
            case SUBHEADER_RAW -> rawSubHeader.byteSize();
            default -> 0L;
        };
    }

    private int attrPayloadLen(int index) {
        return switch (attrKinds[index]) {
            case ATTR_BYTES -> attrPayloads[index].length;
            case ATTR_STRING -> attrPayloads[index].length + 1; // NUL-terminated UTF-8
            case ATTR_INT -> Integer.BYTES;
            case ATTR_SHORT -> Short.BYTES;
            default -> 0;
        };
    }

    /**
     * Computes the total 4-byte aligned size required to serialize this message.
     */
    public long requiredSize() {
        long payloadSize = subHeaderByteSize();
        for (int i = 0; i < attrCount; i++) {
            payloadSize += NetlinkLayouts.nlaTotalSize(attrPayloadLen(i));
        }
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
        long payloadSize = subHeaderByteSize();
        for (int i = 0; i < attrCount; i++) {
            long totalAttrSize = NetlinkLayouts.nlaTotalSize(attrPayloadLen(i));
            if (totalAttrSize > Short.MAX_VALUE * 2L) {
                lastValidationError = "Attribute length exceeds Netlink nla_len bounds: " + totalAttrSize;
                return -1L;
            }
            payloadSize += totalAttrSize;
        }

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
                buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, cursor + 2, subShort0);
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

        long attrHdrSize = NetlinkLayouts.NLA_HDRLEN;
        for (int i = 0; i < attrCount; i++) {
            int valLen = attrPayloadLen(i);
            long attrTotal = NetlinkLayouts.nlaTotalSize(valLen);
            int rawAttrLen = (int) (attrHdrSize + valLen);

            buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, cursor + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawAttrLen);
            buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, cursor + NetlinkLayouts.NLA_TYPE_OFFSET, attrTypes[i]);

            long valOffset = cursor + attrHdrSize;
            switch (attrKinds[i]) {
                case ATTR_BYTES -> {
                    byte[] bytes = attrPayloads[i];
                    if (bytes.length > 0) {
                        MemorySegment.copy(bytes, 0, buffer, ValueLayout.JAVA_BYTE, valOffset, bytes.length);
                    }
                }
                case ATTR_STRING -> {
                    byte[] utf8 = attrPayloads[i];
                    if (utf8.length > 0) {
                        MemorySegment.copy(utf8, 0, buffer, ValueLayout.JAVA_BYTE, valOffset, utf8.length);
                    }
                    if (zeroPadding) {
                        buffer.set(ValueLayout.JAVA_BYTE, valOffset + utf8.length, (byte) 0);
                    }
                }
                case ATTR_INT -> buffer.set(ValueLayout.JAVA_INT_UNALIGNED, valOffset, attrPrimitives[i]);
                case ATTR_SHORT -> buffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, valOffset, (short) attrPrimitives[i]);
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

        if (zeroPadding) {
            for (long p = cursor; p < totalMsgLen; p++) {
                buffer.set(ValueLayout.JAVA_BYTE, p, (byte) 0);
            }
        }
    }
}
