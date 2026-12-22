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

package com.network.netlink.protocol.generic;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkConstants;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * Reusable client for any Linux Generic Netlink ({@code NETLINK_GENERIC}) family,
 * handling sequence numbering, {@code genlmsghdr} framing, TLV extraction, and
 * dynamic multicast group subscriptions.
 */
public final class GenericNetlinkManager implements AutoCloseable {

    public static final int NETLINK_GENERIC = 16;
    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;
    public static final short NLM_F_DUMP = 0x0300;

    private final GenlFamilySpec spec;
    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);
    private final ReentrantLock subscriptionLock = new ReentrantLock();
    private final Set<Integer> subscribedGroups = ConcurrentHashMap.newKeySet();

    GenericNetlinkManager(GenlFamilySpec spec, NetlinkSocket socket) {
        this.spec = spec;
        this.socket = socket;
    }

    public static Result<GenericNetlinkManager, String> open(GenlFamilySpec spec) {
        if (spec == null) {
            return Result.failure("GenlFamilySpec must not be null");
        }

        Result<NetlinkSocket, String> sockRes = NetlinkSocket.newSocket(
            NetlinkConstants.SOCK_RAW,
            NETLINK_GENERIC
        );
        if (sockRes instanceof Result.Failure<NetlinkSocket, String>(var err)) {
            return Result.failure("Failed to open NETLINK_GENERIC socket for " + spec.familyName() + ": " + err);
        }

        NetlinkSocket sock = sockRes.getOrThrow();
        Result<Void, String> bindRes = sock.bind(0, 0);
        if (bindRes instanceof Result.Failure<Void, String>(var bindErr)) {
            sock.close();
            return Result.failure("Failed to bind NETLINK_GENERIC socket for " + spec.familyName() + ": " + bindErr);
        }

        return Result.success(new GenericNetlinkManager(spec, sock));
    }

    public Result<Void, String> subscribeGroup(String groupName) {
        return spec.groupId(groupName).flatMap(this::subscribeGroupId);
    }

    public Result<Void, String> subscribeGroupId(int groupId) {
        if (socket == null) {
            return Result.failure("Socket is not initialized");
        }
        subscriptionLock.lock();
        try {
            return socket.joinMulticastGroup(groupId).map(ignored -> {
                subscribedGroups.add(groupId);
                return null;
            });
        } finally {
            subscriptionLock.unlock();
        }
    }

    public Result<Void, String> unsubscribeGroupId(int groupId) {
        if (socket == null) {
            return Result.failure("Socket is not initialized");
        }
        subscriptionLock.lock();
        try {
            return socket.leaveMulticastGroup(groupId).map(ignored -> {
                subscribedGroups.remove(groupId);
                return null;
            });
        } finally {
            subscriptionLock.unlock();
        }
    }

    /**
     * Returns an unmodifiable live view of currently subscribed multicast group IDs.
     */
    public Set<Integer> subscribedGroups() {
        return Collections.unmodifiableSet(subscribedGroups);
    }

    /**
     * Builds a Generic Netlink command with no TLV attributes directly into {@code targetArena}
     * (zero builder, lambda, or array allocations).
     */
    public Result<MemorySegment, String> buildCommand(byte cmd, short extraFlags, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        long totalLen = NetlinkLayouts.nlmsgSpace((long) NetlinkLayouts.GENL_HDRLEN);
        try {
            MemorySegment seg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            writeGenlHeaders(seg, totalLen, cmd, extraFlags);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to allocate command segment: " + t.getMessage());
        }
    }

    /**
     * Builds a Generic Netlink command with a single 32-bit integer TLV attribute directly into
     * {@code targetArena} (zero builder, lambda, or array allocations).
     */
    public Result<MemorySegment, String> buildCommandWithIntAttr(
        byte cmd,
        short extraFlags,
        short attrType,
        int attrValue,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        long attrSize = NetlinkLayouts.nlaTotalSize(Integer.BYTES);
        long totalLen = NetlinkLayouts.nlmsgSpace((long) NetlinkLayouts.GENL_HDRLEN + attrSize);
        try {
            MemorySegment seg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            writeGenlHeaders(seg, totalLen, cmd, extraFlags);
            long attrOffset = NetlinkLayouts.NLMSG_HDRLEN + NetlinkLayouts.GENL_HDRLEN;
            seg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_LEN_OFFSET,
                (short) (NetlinkLayouts.NLA_HDRLEN + Integer.BYTES));
            seg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_TYPE_OFFSET, attrType);
            seg.set(ValueLayout.JAVA_INT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_HDRLEN, attrValue);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to allocate int-attribute command segment: " + t.getMessage());
        }
    }

    /**
     * Builds a Generic Netlink command with a single NUL-terminated UTF-8 string TLV attribute
     * directly into {@code targetArena} (zero builder/array allocations, and zero {@code byte[]} copy for ASCII).
     */
    public Result<MemorySegment, String> buildCommandWithStringAttr(
        byte cmd,
        short extraFlags,
        short attrType,
        String attrValue,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (attrValue == null) {
            return Result.failure("String attribute value must not be null");
        }
        boolean ascii = isAscii(attrValue);
        byte[] utf8 = ascii ? null : attrValue.getBytes(StandardCharsets.UTF_8);
        int payloadLen = (ascii ? attrValue.length() : utf8.length) + 1;
        long rawAttrLen = (long) NetlinkLayouts.NLA_HDRLEN + payloadLen;
        if (rawAttrLen > 0xFFFFL) {
            return Result.failure("Attribute length exceeds 16-bit nla_len maximum: " + rawAttrLen);
        }
        long alignedAttrLen = NetlinkLayouts.align4(rawAttrLen);
        long totalLen = NetlinkLayouts.nlmsgSpace((long) NetlinkLayouts.GENL_HDRLEN + alignedAttrLen);
        try {
            MemorySegment seg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            writeGenlHeaders(seg, totalLen, cmd, extraFlags);
            long attrOffset = NetlinkLayouts.NLMSG_HDRLEN + NetlinkLayouts.GENL_HDRLEN;
            seg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawAttrLen);
            seg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_TYPE_OFFSET, attrType);
            long valOffset = attrOffset + NetlinkLayouts.NLA_HDRLEN;
            if (ascii) {
                int strLen = attrValue.length();
                for (int i = 0; i < strLen; i++) {
                    seg.set(ValueLayout.JAVA_BYTE, valOffset + i, (byte) attrValue.charAt(i));
                }
            } else {
                MemorySegment.copy(utf8, 0, seg, ValueLayout.JAVA_BYTE, valOffset, utf8.length);
            }
            // Arena.allocate already zero-initializes NUL terminator and alignment padding bytes
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to allocate string-attribute command segment: " + t.getMessage());
        }
    }

    public Result<MemorySegment, String> buildCommand(
        byte cmd,
        short extraFlags,
        Consumer<NetlinkMessageBuilder> attributeConfigurer,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }

        NetlinkMessageBuilder builder = newCommandBuilder(cmd, extraFlags);
        if (attributeConfigurer != null) {
            attributeConfigurer.accept(builder);
        }

        return builder.build(targetArena);
    }

    /**
     * Builds a Generic Netlink command directly into a caller-owned reusable {@code targetBuffer}
     * with zero builder or array allocations, returning a slice of exact message length.
     */
    public Result<MemorySegment, String> buildCommandInto(byte cmd, short extraFlags, MemorySegment targetBuffer) {
        if (targetBuffer == null) {
            return Result.failure("Target buffer must not be null");
        }
        long totalLen = NetlinkLayouts.nlmsgSpace((long) NetlinkLayouts.GENL_HDRLEN);
        if (targetBuffer.byteSize() < totalLen) {
            return Result.failure(
                "Target buffer (" + targetBuffer.byteSize() + " bytes) too small for message (" + totalLen + " bytes)"
            );
        }
        writeGenlHeaders(targetBuffer, totalLen, cmd, extraFlags);
        return Result.success(targetBuffer.asSlice(0L, totalLen));
    }

    /**
     * Builds a Generic Netlink command with a single 32-bit integer attribute directly into a reusable
     * {@code targetBuffer} with zero builder or array allocations.
     */
    public Result<MemorySegment, String> buildCommandWithIntAttrInto(
        byte cmd,
        short extraFlags,
        short attrType,
        int attrValue,
        MemorySegment targetBuffer
    ) {
        if (targetBuffer == null) {
            return Result.failure("Target buffer must not be null");
        }
        long attrSize = NetlinkLayouts.nlaTotalSize(Integer.BYTES);
        long totalLen = NetlinkLayouts.nlmsgSpace((long) NetlinkLayouts.GENL_HDRLEN + attrSize);
        if (targetBuffer.byteSize() < totalLen) {
            return Result.failure(
                "Target buffer (" + targetBuffer.byteSize() + " bytes) too small for message (" + totalLen + " bytes)"
            );
        }
        writeGenlHeaders(targetBuffer, totalLen, cmd, extraFlags);
        long attrOffset = NetlinkLayouts.NLMSG_HDRLEN + NetlinkLayouts.GENL_HDRLEN;
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_LEN_OFFSET,
            (short) (NetlinkLayouts.NLA_HDRLEN + Integer.BYTES));
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_TYPE_OFFSET, attrType);
        targetBuffer.set(ValueLayout.JAVA_INT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_HDRLEN, attrValue);
        return Result.success(targetBuffer.asSlice(0L, totalLen));
    }

    /**
     * Builds a Generic Netlink command with a single UTF-8 C-string attribute directly into a reusable
     * {@code targetBuffer} with zero builder or array allocations (and zero {@code byte[]} copy for ASCII).
     */
    public Result<MemorySegment, String> buildCommandWithStringAttrInto(
        byte cmd,
        short extraFlags,
        short attrType,
        String attrValue,
        MemorySegment targetBuffer
    ) {
        if (targetBuffer == null) {
            return Result.failure("Target buffer must not be null");
        }
        if (attrValue == null) {
            return Result.failure("String attribute value must not be null");
        }
        boolean ascii = isAscii(attrValue);
        byte[] utf8 = ascii ? null : attrValue.getBytes(StandardCharsets.UTF_8);
        int payloadLen = (ascii ? attrValue.length() : utf8.length) + 1;
        long rawAttrLen = (long) NetlinkLayouts.NLA_HDRLEN + payloadLen;
        if (rawAttrLen > 0xFFFFL) {
            return Result.failure("Attribute length exceeds 16-bit nla_len maximum: " + rawAttrLen);
        }
        long alignedAttrLen = NetlinkLayouts.align4(rawAttrLen);
        long totalLen = NetlinkLayouts.nlmsgSpace((long) NetlinkLayouts.GENL_HDRLEN + alignedAttrLen);
        if (targetBuffer.byteSize() < totalLen) {
            return Result.failure(
                "Target buffer (" + targetBuffer.byteSize() + " bytes) too small for message (" + totalLen + " bytes)"
            );
        }
        writeGenlHeaders(targetBuffer, totalLen, cmd, extraFlags);
        long attrOffset = NetlinkLayouts.NLMSG_HDRLEN + NetlinkLayouts.GENL_HDRLEN;
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawAttrLen);
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_TYPE_OFFSET, attrType);
        long valOffset = attrOffset + NetlinkLayouts.NLA_HDRLEN;
        if (ascii) {
            int strLen = attrValue.length();
            for (int i = 0; i < strLen; i++) {
                targetBuffer.set(ValueLayout.JAVA_BYTE, valOffset + i, (byte) attrValue.charAt(i));
            }
            targetBuffer.set(ValueLayout.JAVA_BYTE, valOffset + strLen, (byte) 0);
        } else {
            MemorySegment.copy(utf8, 0, targetBuffer, ValueLayout.JAVA_BYTE, valOffset, utf8.length);
            targetBuffer.set(ValueLayout.JAVA_BYTE, valOffset + utf8.length, (byte) 0);
        }
        for (long pad = rawAttrLen; pad < alignedAttrLen; pad++) {
            targetBuffer.set(ValueLayout.JAVA_BYTE, attrOffset + pad, (byte) 0);
        }
        return Result.success(targetBuffer.asSlice(0L, totalLen));
    }

    private void writeGenlHeaders(MemorySegment targetBuffer, long totalLen, byte cmd, short extraFlags) {
        targetBuffer.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET, (int) totalLen);
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_TYPE_OFFSET, spec.familyId());
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_FLAGS_OFFSET,
            (short) (NLM_F_REQUEST | NLM_F_ACK | extraFlags));
        targetBuffer.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_SEQ_OFFSET, sequence.getAndIncrement());
        targetBuffer.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_PID_OFFSET, 0);

        long genlOffset = NetlinkLayouts.NLMSG_HDRLEN;
        targetBuffer.set(ValueLayout.JAVA_BYTE, genlOffset + NetlinkLayouts.GENL_CMD_OFFSET, cmd);
        targetBuffer.set(ValueLayout.JAVA_BYTE, genlOffset + NetlinkLayouts.GENL_VERSION_OFFSET, spec.version());
        targetBuffer.set(ValueLayout.JAVA_SHORT_UNALIGNED, genlOffset + NetlinkLayouts.GENL_RESERVED_OFFSET, (short) 0);
    }

    private static boolean isAscii(String s) {
        int n = s.length();
        for (int i = 0; i < n; i++) {
            if (s.charAt(i) > 0x7F) {
                return false;
            }
        }
        return true;
    }

    /**
     * Builds a Generic Netlink command with custom attributes directly into a reusable {@code targetBuffer}.
     */
    public Result<MemorySegment, String> buildCommandInto(
        byte cmd,
        short extraFlags,
        Consumer<NetlinkMessageBuilder> attributeConfigurer,
        MemorySegment targetBuffer
    ) {
        if (targetBuffer == null) {
            return Result.failure("Target buffer must not be null");
        }

        NetlinkMessageBuilder builder = newCommandBuilder(cmd, extraFlags);
        if (attributeConfigurer != null) {
            attributeConfigurer.accept(builder);
        }

        return builder.buildInto(targetBuffer);
    }

    private NetlinkMessageBuilder newCommandBuilder(byte cmd, short extraFlags) {
        return NetlinkMessageBuilder.create(spec.familyId())
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | extraFlags))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .genericHeader(cmd, spec.version(), (short) 0);
    }

    public Result<List<NetlinkMessageParser.TlvAttribute>, String> extractAttributes(
        NetlinkMessageParser.ParsedMessage message
    ) {
        if (message == null) {
            return Result.failure("ParsedMessage must not be null");
        }
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;
        MemorySegment payload = message.payload();
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() <= genlHdrSize) {
            return Result.success(List.of());
        }
        MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
        return NetlinkMessageParser.parseAttributes(attrSlice);
    }

    public Result<List<NetlinkMessageParser.ParsedMessage>, String> parseStream(
        MemorySegment buffer,
        long bytesRead
    ) {
        return NetlinkMessageParser.parseMessages(buffer, bytesRead);
    }

    public GenlFamilySpec spec() {
        return spec;
    }

    public int nextSequence() {
        return sequence.getAndIncrement();
    }

    public int getFileDescriptor() {
        if (socket == null) {
            return -1;
        }
        return socket.getFileDescriptor();
    }

    /**
     * Exposes the underlying {@link NetlinkSocket} so callers can send/receive directly or attach a
     * {@link com.network.netlink.core.NetlinkReader} without opening a duplicate socket.
     */
    public NetlinkSocket socket() {
        return socket;
    }

    @Override
    public void close() {
        subscriptionLock.lock();
        try {
            subscribedGroups.clear();
        } finally {
            subscriptionLock.unlock();
        }
        if (socket != null) {
            socket.close();
        }
    }
}
