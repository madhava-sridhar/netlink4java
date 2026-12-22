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
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public final class AuditManager implements AutoCloseable {

    public static final int NETLINK_AUDIT = 9;

    // Standard Linux audit message types (<linux/audit.h>)
    public static final short AUDIT_GET = 1000;
    public static final short AUDIT_SET = 1001;
    public static final short AUDIT_USER = 1005;
    public static final short AUDIT_FIRST_USER_MSG = 1100;

    // AUDIT_SET bitmask flags
    public static final int AUDIT_STATUS_ENABLED = 0x0001;
    public static final int AUDIT_STATUS_FAILURE = 0x0002;
    public static final int AUDIT_STATUS_PID = 0x0004;
    public static final int AUDIT_STATUS_RATE_LIMIT = 0x0008;
    public static final int AUDIT_STATUS_BACKLOG_LIMIT = 0x0010;

    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;

    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);

    AuditManager(NetlinkSocket socket) {
        this.socket = socket;
    }

    public record AuditStatus(
        int mask,
        int enabled,
        int failure,
        int pid,
        int rateLimit,
        int backlogLimit
    ) {
        public static final int BYTE_SIZE = 24;

        public static AuditStatus fromSegment(MemorySegment segment) {
            return new AuditStatus(
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 0),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 4),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 8),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 12),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 16),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 20)
            );
        }

        public void writeTo(MemorySegment target, long offset) {
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset, mask);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 4, enabled);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 8, failure);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 12, pid);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 16, rateLimit);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 20, backlogLimit);
        }

        public MemorySegment toSegment(Arena arena) {
            MemorySegment seg = arena.allocate(BYTE_SIZE, 4);
            writeTo(seg, 0L);
            return seg;
        }
    }

    public static Result<AuditManager, String> open() {
        Result<NetlinkSocket, String> sockResult = NetlinkSocket.newSocket(
            NetlinkConstants.SOCK_RAW,
            NETLINK_AUDIT
        );
        if (sockResult instanceof Result.Failure<NetlinkSocket, String>(var err)) {
            return Result.failure("Failed to open NETLINK_AUDIT socket: " + err);
        }

        NetlinkSocket sock = sockResult.getOrThrow();
        Result<Void, String> bindResult = sock.bind(0, 0);
        if (bindResult instanceof Result.Failure<Void, String>(var bindErr)) {
            sock.close();
            return Result.failure("Failed to bind NETLINK_AUDIT socket: " + bindErr);
        }

        return Result.success(new AuditManager(sock));
    }

    public Result<MemorySegment, String> buildGetStatusRequest(Arena targetArena) {
        return NetlinkMessageBuilder.create(AUDIT_GET)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .build(targetArena);
    }

    public Result<MemorySegment, String> buildSetStatusRequest(AuditStatus status, Arena targetArena) {
        if (status == null) {
            return Result.failure("AuditStatus must not be null");
        }
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }

        // Write nlmsghdr + AuditStatus directly into targetArena without a scratch Arena or double copy
        long totalLen = NetlinkLayouts.nlmsgSpace((long) AuditStatus.BYTE_SIZE);
        try {
            MemorySegment buffer = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            NetlinkLayouts.NLMSG_LEN.set(buffer, (int) totalLen);
            NetlinkLayouts.NLMSG_TYPE.set(buffer, AUDIT_SET);
            NetlinkLayouts.NLMSG_FLAGS.set(buffer, (short) (NLM_F_REQUEST | NLM_F_ACK));
            NetlinkLayouts.NLMSG_SEQ.set(buffer, sequence.getAndIncrement());
            NetlinkLayouts.NLMSG_PID.set(buffer, 0);
            status.writeTo(buffer, NetlinkLayouts.NLMSG_HDRLEN);
            return Result.success(buffer);
        } catch (Throwable t) {
            return Result.failure("Failed to encode AUDIT_SET payload: " + t.getMessage());
        }
    }

    public Result<MemorySegment, String> buildUserAuditMessage(short msgType, String message, Arena targetArena) {
        if (message == null || message.isBlank()) {
            return Result.failure("Audit message must not be blank");
        }
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (msgType < AUDIT_USER && msgType < AUDIT_FIRST_USER_MSG) {
            return Result.failure("User audit message type must be in user audit range: " + msgType);
        }

        byte[] payloadBytes = message.getBytes(StandardCharsets.UTF_8);
        long totalLen = NetlinkLayouts.nlmsgSpace((long) payloadBytes.length);
        try {
            MemorySegment buffer = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            NetlinkLayouts.NLMSG_LEN.set(buffer, (int) totalLen);
            NetlinkLayouts.NLMSG_TYPE.set(buffer, msgType);
            NetlinkLayouts.NLMSG_FLAGS.set(buffer, (short) (NLM_F_REQUEST | NLM_F_ACK));
            NetlinkLayouts.NLMSG_SEQ.set(buffer, sequence.getAndIncrement());
            NetlinkLayouts.NLMSG_PID.set(buffer, 0);
            MemorySegment.copy(payloadBytes, 0, buffer, ValueLayout.JAVA_BYTE, NetlinkLayouts.NLMSG_HDRLEN, payloadBytes.length);
            return Result.success(buffer);
        } catch (Throwable t) {
            return Result.failure("Failed to encode user audit payload: " + t.getMessage());
        }
    }

    public Result<List<NetlinkMessageParser.ParsedMessage>, String> parseIncomingStream(
        MemorySegment buffer,
        long bytesRead
    ) {
        return NetlinkMessageParser.parseMessages(buffer, bytesRead);
    }

    /**
     * Streaming zero-list visitor over incoming Netlink audit messages.
     */
    public Result<Void, String> forEachIncomingMessage(
        MemorySegment buffer,
        long bytesRead,
        NetlinkMessageParser.MessageVisitor visitor
    ) {
        return NetlinkMessageParser.forEachMessage(buffer, bytesRead, visitor);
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
