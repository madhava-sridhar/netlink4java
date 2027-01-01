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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Classic Netlink facade for the Linux kernel Audit subsystem ({@code NETLINK_AUDIT}, protocol
 * {@code 9}, {@code <linux/audit.h>}).
 *
 * <p><b>Linux context:</b> The Linux Audit framework (used by {@code auditd} and {@code auditctl})
 * tracks security-relevant kernel events such as syscalls, SELinux/AppArmor policy violations,
 * authentication events, and user-space audit records. Configuring audit status, features, or
 * syscall/watch rules typically requires {@code CAP_AUDIT_CONTROL}, emitting user-space audit
 * records requires {@code CAP_AUDIT_WRITE}, and subscribing read-only to the audit multicast
 * group ({@link #AUDIT_NLGRP_READLOG}) requires {@code CAP_AUDIT_READ}.
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a non-blocking {@code AF_NETLINK} / {@code SOCK_RAW} socket for
 *       {@code NETLINK_AUDIT} via {@link #open()} or read-only multicast monitoring via
 *       {@link #openReadOnly()} ({@link #subscribeReadLog}, {@link #unsubscribeReadLog}).</li>
 *   <li>Encodes and decodes both the compact 24-byte {@link AuditStatus} and full 44-byte
 *       {@link ExtendedAuditStatus} ({@code struct audit_status}), kernel feature flags
 *       ({@link AuditFeatures}, {@code AUDIT_GET_FEATURE}/{@code AUDIT_SET_FEATURE}), and
 *       syscall/file filter rules ({@link AuditRuleData}, {@code AUDIT_LIST_RULES}/
 *       {@code AUDIT_ADD_RULE}/{@code AUDIT_DEL_RULE}).</li>
 *   <li>Builds user-space audit records ({@link #buildUserAuditMessage}) and convenience status
 *       updates ({@link #buildEnableRequest}, {@link #buildRegisterDaemonPidRequest},
 *       {@link #buildSetRateLimitRequest}, {@link #buildSetBacklogLimitRequest}).</li>
 *   <li>Decodes incoming audit event streams into typed {@link AuditEvent} records
 *       ({@link #parseEvents}) or raw messages ({@link #parseIncomingStream},
 *       {@link #forEachIncomingMessage}), and provides live query helpers ({@link #getStatus},
 *       {@link #setStatus}, {@link #getFeatures}, {@link #listRules}).</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * Result<AuditManager, String> openRes = AuditManager.open();
 * if (openRes instanceof Result.Success<AuditManager, String>(var audit)) {
 *     try (audit) {
 *         AuditManager.ExtendedAuditStatus status = audit.getStatus(2000).getOrThrow();
 *         System.out.println("Audit enabled=" + status.enabled()
 *             + ", pid=" + status.pid() + ", backlog=" + status.backlog());
 *     }
 * }
 * }</pre>
 */
public final class AuditManager implements AutoCloseable {

    public static final int NETLINK_AUDIT = 9;

    /** Read-only multicast group for {@code CAP_AUDIT_READ} consumers ({@code <linux/audit.h>}). */
    public static final int AUDIT_NLGRP_READLOG = 1;

    // Standard Linux audit control & user message types (<linux/audit.h>)
    public static final short AUDIT_GET = 1000;
    public static final short AUDIT_SET = 1001;
    public static final short AUDIT_USER = 1005;
    public static final short AUDIT_SIGNAL_INFO = 1010;
    public static final short AUDIT_ADD_RULE = 1011;
    public static final short AUDIT_DEL_RULE = 1012;
    public static final short AUDIT_LIST_RULES = 1013;
    public static final short AUDIT_TRIM = 1014;
    public static final short AUDIT_MAKE_EQUIV = 1015;
    public static final short AUDIT_TTY_GET = 1016;
    public static final short AUDIT_TTY_SET = 1017;
    public static final short AUDIT_SET_FEATURE = 1018;
    public static final short AUDIT_GET_FEATURE = 1019;

    public static final short AUDIT_FIRST_USER_MSG = 1100;
    public static final short AUDIT_LAST_USER_MSG = 1199;
    public static final short AUDIT_FIRST_USER_MSG2 = 2100;
    public static final short AUDIT_LAST_USER_MSG2 = 2999;

    // Common kernel audit event types (<linux/audit.h>)
    public static final short AUDIT_SYSCALL = 1300;
    public static final short AUDIT_PATH = 1302;
    public static final short AUDIT_EXECVE = 1309;
    public static final short AUDIT_AVC = 1400;

    // AUDIT_SET bitmask flags
    public static final int AUDIT_STATUS_ENABLED = 0x0001;
    public static final int AUDIT_STATUS_FAILURE = 0x0002;
    public static final int AUDIT_STATUS_PID = 0x0004;
    public static final int AUDIT_STATUS_RATE_LIMIT = 0x0008;
    public static final int AUDIT_STATUS_BACKLOG_LIMIT = 0x0010;
    public static final int AUDIT_STATUS_BACKLOG_WAIT_TIME = 0x0020;
    public static final int AUDIT_STATUS_LOST = 0x0040;
    public static final int AUDIT_STATUS_BACKLOG_WAIT_TIME_ACTUAL = 0x0080;

    // Audit failure actions
    public static final int AUDIT_FAIL_SILENT = 0;
    public static final int AUDIT_FAIL_PRINTK = 1;
    public static final int AUDIT_FAIL_PANIC = 2;

    // Audit feature indices & version (<linux/audit.h>)
    public static final int AUDIT_FEATURE_VERSION = 1;
    public static final int AUDIT_FEATURE_ONLY_UNSET_LOGINUID = 0;
    public static final int AUDIT_FEATURE_LOGINUID_IMMUTABLE = 1;

    // Audit rule filter lists & actions (<linux/audit.h>)
    public static final int AUDIT_FILTER_USER = 0x00;
    public static final int AUDIT_FILTER_TASK = 0x01;
    public static final int AUDIT_FILTER_EXIT = 0x04;
    public static final int AUDIT_FILTER_EXCLUDE = 0x05;
    public static final int AUDIT_FILTER_FS = 0x06;
    public static final int AUDIT_FILTER_PREPEND = 0x10;

    public static final int AUDIT_NEVER = 0;
    public static final int AUDIT_POSSIBLE = 1;
    public static final int AUDIT_ALWAYS = 2;

    public static final int AUDIT_BITMASK_SIZE = 64;
    public static final int AUDIT_MAX_FIELDS = 64;

    // Common audit rule field identifiers & comparison operators
    public static final int AUDIT_PID = 0;
    public static final int AUDIT_UID = 1;
    public static final int AUDIT_EUID = 2;
    public static final int AUDIT_ARCH = 11;
    public static final int AUDIT_WATCH = 105;
    public static final int AUDIT_DIR = 107;
    public static final int AUDIT_FILTERKEY = 210;

    public static final int AUDIT_EQUAL = 0x40000000;
    public static final int AUDIT_NOT_EQUAL = 0x30000000;
    public static final int AUDIT_GREATER_THAN = 0x20000000;
    public static final int AUDIT_LESS_THAN = 0x10000000;

    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;

    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);

    AuditManager(NetlinkSocket socket) {
        this.socket = socket;
    }

    /** Compact 24-byte prefix of {@code struct audit_status} used for {@code AUDIT_SET} requests. */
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

    /**
     * Full 44-byte {@code struct audit_status} decoded from {@code AUDIT_GET} replies, gracefully
     * defaulting extended fields to {@code 0} when returned by older kernels.
     */
    public record ExtendedAuditStatus(
        int mask,
        int enabled,
        int failure,
        int pid,
        int rateLimit,
        int backlogLimit,
        int lost,
        int backlog,
        int featureBitmap,
        int backlogWaitTime,
        int backlogWaitTimeActual
    ) {
        public static final int FULL_BYTE_SIZE = 44;

        public static Result<ExtendedAuditStatus, String> fromSegment(MemorySegment segment) {
            if (segment == null || segment.equals(MemorySegment.NULL) || segment.byteSize() < AuditStatus.BYTE_SIZE) {
                return Result.failure("audit_status payload too small (need >= " + AuditStatus.BYTE_SIZE + " bytes)");
            }
            long sz = segment.byteSize();
            return Result.success(new ExtendedAuditStatus(
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 0),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 4),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 8),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 12),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 16),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 20),
                sz >= 28 ? segment.get(ValueLayout.JAVA_INT_UNALIGNED, 24) : 0,
                sz >= 32 ? segment.get(ValueLayout.JAVA_INT_UNALIGNED, 28) : 0,
                sz >= 36 ? segment.get(ValueLayout.JAVA_INT_UNALIGNED, 32) : 0,
                sz >= 40 ? segment.get(ValueLayout.JAVA_INT_UNALIGNED, 36) : 0,
                sz >= 44 ? segment.get(ValueLayout.JAVA_INT_UNALIGNED, 40) : 0
            ));
        }

        public void writeTo(MemorySegment target, long offset) {
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset, mask);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 4, enabled);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 8, failure);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 12, pid);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 16, rateLimit);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 20, backlogLimit);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 24, lost);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 28, backlog);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 32, featureBitmap);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 36, backlogWaitTime);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 40, backlogWaitTimeActual);
        }
    }

    /** 16-byte {@code struct audit_features} used by {@code AUDIT_GET_FEATURE} / {@code AUDIT_SET_FEATURE}. */
    public record AuditFeatures(
        int vers,
        int mask,
        int features,
        int lock
    ) {
        public static final int BYTE_SIZE = 16;

        public static Result<AuditFeatures, String> fromSegment(MemorySegment segment) {
            if (segment == null || segment.equals(MemorySegment.NULL) || segment.byteSize() < BYTE_SIZE) {
                return Result.failure("audit_features payload too small (need >= " + BYTE_SIZE + " bytes)");
            }
            return Result.success(new AuditFeatures(
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 0),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 4),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 8),
                segment.get(ValueLayout.JAVA_INT_UNALIGNED, 12)
            ));
        }

        public void writeTo(MemorySegment target, long offset) {
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset, vers);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 4, mask);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 8, features);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 12, lock);
        }
    }

    /**
     * Representation of {@code struct audit_rule_data} (1040-byte fixed header + variable string buffer)
     * used by {@code AUDIT_ADD_RULE}, {@code AUDIT_DEL_RULE}, and {@code AUDIT_LIST_RULES}.
     */
    public record AuditRuleData(
        int flags,
        int action,
        int[] syscallMask,
        int[] fields,
        int[] values,
        int[] fieldFlags,
        byte[] stringBuf
    ) {
        public static final int HEADER_BYTE_SIZE = 1040;
        private static final long OFFSET_MASK = 12L;
        private static final long OFFSET_FIELDS = 268L;
        private static final long OFFSET_VALUES = 524L;
        private static final long OFFSET_FIELDFLAGS = 780L;
        private static final long OFFSET_BUFLEN = 1036L;

        public AuditRuleData {
            syscallMask = syscallMask == null ? new int[AUDIT_BITMASK_SIZE]
                : Arrays.copyOf(syscallMask, AUDIT_BITMASK_SIZE);
            fields = fields == null ? new int[0] : Arrays.copyOf(fields, fields.length);
            values = values == null ? new int[0] : Arrays.copyOf(values, values.length);
            fieldFlags = fieldFlags == null ? new int[0] : Arrays.copyOf(fieldFlags, fieldFlags.length);
            stringBuf = stringBuf == null ? new byte[0] : Arrays.copyOf(stringBuf, stringBuf.length);
            if (fields.length > AUDIT_MAX_FIELDS || values.length != fields.length || fieldFlags.length != fields.length) {
                throw new IllegalArgumentException("fields, values, and fieldFlags must have identical length <= " + AUDIT_MAX_FIELDS);
            }
        }

        /** Returns a copy of this rule with syscall {@code syscallNr} enabled in {@code mask[]}. */
        public AuditRuleData withSyscall(int syscallNr) {
            if (syscallNr < 0 || syscallNr >= AUDIT_BITMASK_SIZE * 32) {
                throw new IllegalArgumentException("Syscall number out of bitmask range: " + syscallNr);
            }
            int[] nextMask = Arrays.copyOf(syscallMask, AUDIT_BITMASK_SIZE);
            nextMask[syscallNr / 32] |= (1 << (syscallNr % 32));
            return new AuditRuleData(flags, action, nextMask, fields, values, fieldFlags, stringBuf);
        }

        public boolean matchesSyscall(int syscallNr) {
            if (syscallNr < 0 || syscallNr >= AUDIT_BITMASK_SIZE * 32) {
                return false;
            }
            return (syscallMask[syscallNr / 32] & (1 << (syscallNr % 32))) != 0;
        }

        public int byteSize() {
            return HEADER_BYTE_SIZE + stringBuf.length;
        }

        public void writeTo(MemorySegment target, long offset) {
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset, flags);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 4, action);
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + 8, fields.length);
            for (int i = 0; i < AUDIT_BITMASK_SIZE; i++) {
                target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + OFFSET_MASK + (i * 4L), syscallMask[i]);
            }
            for (int i = 0; i < fields.length; i++) {
                target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + OFFSET_FIELDS + (i * 4L), fields[i]);
                target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + OFFSET_VALUES + (i * 4L), values[i]);
                target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + OFFSET_FIELDFLAGS + (i * 4L), fieldFlags[i]);
            }
            target.set(ValueLayout.JAVA_INT_UNALIGNED, offset + OFFSET_BUFLEN, stringBuf.length);
            if (stringBuf.length > 0) {
                MemorySegment.copy(stringBuf, 0, target, ValueLayout.JAVA_BYTE, offset + HEADER_BYTE_SIZE, stringBuf.length);
            }
        }

        public static Result<AuditRuleData, String> fromSegment(MemorySegment segment) {
            if (segment == null || segment.equals(MemorySegment.NULL) || segment.byteSize() < HEADER_BYTE_SIZE) {
                return Result.failure("audit_rule_data payload too small (need >= " + HEADER_BYTE_SIZE + " bytes)");
            }
            int flags = segment.get(ValueLayout.JAVA_INT_UNALIGNED, 0);
            int action = segment.get(ValueLayout.JAVA_INT_UNALIGNED, 4);
            int fieldCount = segment.get(ValueLayout.JAVA_INT_UNALIGNED, 8);
            if (fieldCount < 0 || fieldCount > AUDIT_MAX_FIELDS) {
                return Result.failure("Invalid audit_rule_data field_count: " + fieldCount);
            }
            int[] mask = new int[AUDIT_BITMASK_SIZE];
            for (int i = 0; i < AUDIT_BITMASK_SIZE; i++) {
                mask[i] = segment.get(ValueLayout.JAVA_INT_UNALIGNED, OFFSET_MASK + (i * 4L));
            }
            int[] fields = new int[fieldCount];
            int[] values = new int[fieldCount];
            int[] fieldFlags = new int[fieldCount];
            for (int i = 0; i < fieldCount; i++) {
                fields[i] = segment.get(ValueLayout.JAVA_INT_UNALIGNED, OFFSET_FIELDS + (i * 4L));
                values[i] = segment.get(ValueLayout.JAVA_INT_UNALIGNED, OFFSET_VALUES + (i * 4L));
                fieldFlags[i] = segment.get(ValueLayout.JAVA_INT_UNALIGNED, OFFSET_FIELDFLAGS + (i * 4L));
            }
            int buflen = segment.get(ValueLayout.JAVA_INT_UNALIGNED, OFFSET_BUFLEN);
            if (buflen < 0 || HEADER_BYTE_SIZE + (long) buflen > segment.byteSize()) {
                return Result.failure("Invalid audit_rule_data buflen: " + buflen);
            }
            byte[] buf = new byte[buflen];
            if (buflen > 0) {
                MemorySegment.copy(segment, ValueLayout.JAVA_BYTE, HEADER_BYTE_SIZE, buf, 0, buflen);
            }
            return Result.success(new AuditRuleData(flags, action, mask, fields, values, fieldFlags, buf));
        }
    }

    /** Decoded audit event record from kernel or user-space Netlink audit streams. */
    public record AuditEvent(short type, int sequence, int pid, String text) {}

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

    /**
     * Opens a {@code NETLINK_AUDIT} socket and subscribes to {@link #AUDIT_NLGRP_READLOG} so
     * {@code CAP_AUDIT_READ} consumers can passively monitor audit events without replacing {@code auditd}.
     */
    public static Result<AuditManager, String> openReadOnly() {
        Result<AuditManager, String> openRes = open();
        if (openRes instanceof Result.Failure<AuditManager, String>(var err)) {
            return Result.failure(err);
        }
        AuditManager manager = openRes.getOrThrow();
        Result<Void, String> subRes = manager.subscribeReadLog();
        if (subRes instanceof Result.Failure<Void, String>(var subErr)) {
            manager.close();
            return Result.failure("Failed to subscribe to AUDIT_NLGRP_READLOG: " + subErr);
        }
        return Result.success(manager);
    }

    public Result<Void, String> subscribeReadLog() {
        if (socket == null) {
            return Result.failure("AuditManager socket is not initialized");
        }
        return socket.joinMulticastGroup(AUDIT_NLGRP_READLOG);
    }

    public Result<Void, String> unsubscribeReadLog() {
        if (socket == null) {
            return Result.failure("AuditManager socket is not initialized");
        }
        return socket.leaveMulticastGroup(AUDIT_NLGRP_READLOG);
    }

    // -------------------------------------------------------------------------
    // Status, Feature, Rule, and Event request builders
    // -------------------------------------------------------------------------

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

    public Result<MemorySegment, String> buildEnableRequest(boolean enable, Arena targetArena) {
        return buildSetStatusRequest(
            new AuditStatus(AUDIT_STATUS_ENABLED, enable ? 1 : 0, 0, 0, 0, 0),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildRegisterDaemonPidRequest(int pid, Arena targetArena) {
        if (pid < 0) {
            return Result.failure("Audit daemon PID must be non-negative: " + pid);
        }
        return buildSetStatusRequest(
            new AuditStatus(AUDIT_STATUS_PID, 0, 0, pid, 0, 0),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildSetRateLimitRequest(int rateLimit, Arena targetArena) {
        if (rateLimit < 0) {
            return Result.failure("Rate limit must be non-negative: " + rateLimit);
        }
        return buildSetStatusRequest(
            new AuditStatus(AUDIT_STATUS_RATE_LIMIT, 0, 0, 0, rateLimit, 0),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildSetBacklogLimitRequest(int backlogLimit, Arena targetArena) {
        if (backlogLimit < 0) {
            return Result.failure("Backlog limit must be non-negative: " + backlogLimit);
        }
        return buildSetStatusRequest(
            new AuditStatus(AUDIT_STATUS_BACKLOG_LIMIT, 0, 0, 0, 0, backlogLimit),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildGetFeaturesRequest(Arena targetArena) {
        return NetlinkMessageBuilder.create(AUDIT_GET_FEATURE)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .build(targetArena);
    }

    public Result<MemorySegment, String> buildSetFeaturesRequest(AuditFeatures features, Arena targetArena) {
        if (features == null) {
            return Result.failure("AuditFeatures must not be null");
        }
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        long totalLen = NetlinkLayouts.nlmsgSpace((long) AuditFeatures.BYTE_SIZE);
        try {
            MemorySegment buffer = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            NetlinkLayouts.NLMSG_LEN.set(buffer, (int) totalLen);
            NetlinkLayouts.NLMSG_TYPE.set(buffer, AUDIT_SET_FEATURE);
            NetlinkLayouts.NLMSG_FLAGS.set(buffer, (short) (NLM_F_REQUEST | NLM_F_ACK));
            NetlinkLayouts.NLMSG_SEQ.set(buffer, sequence.getAndIncrement());
            NetlinkLayouts.NLMSG_PID.set(buffer, 0);
            features.writeTo(buffer, NetlinkLayouts.NLMSG_HDRLEN);
            return Result.success(buffer);
        } catch (Throwable t) {
            return Result.failure("Failed to encode AUDIT_SET_FEATURE payload: " + t.getMessage());
        }
    }

    public Result<MemorySegment, String> buildListRulesRequest(Arena targetArena) {
        return NetlinkMessageBuilder.create(AUDIT_LIST_RULES)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .build(targetArena);
    }

    public Result<MemorySegment, String> buildAddRuleRequest(AuditRuleData rule, Arena targetArena) {
        return buildRuleMessage(AUDIT_ADD_RULE, rule, targetArena);
    }

    public Result<MemorySegment, String> buildDeleteRuleRequest(AuditRuleData rule, Arena targetArena) {
        return buildRuleMessage(AUDIT_DEL_RULE, rule, targetArena);
    }

    public Result<MemorySegment, String> buildGetSignalInfoRequest(Arena targetArena) {
        return NetlinkMessageBuilder.create(AUDIT_SIGNAL_INFO)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .build(targetArena);
    }

    private Result<MemorySegment, String> buildRuleMessage(short msgType, AuditRuleData rule, Arena targetArena) {
        if (rule == null) {
            return Result.failure("AuditRuleData must not be null");
        }
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        long totalLen = NetlinkLayouts.nlmsgSpace((long) rule.byteSize());
        try {
            MemorySegment buffer = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
            NetlinkLayouts.NLMSG_LEN.set(buffer, (int) totalLen);
            NetlinkLayouts.NLMSG_TYPE.set(buffer, msgType);
            NetlinkLayouts.NLMSG_FLAGS.set(buffer, (short) (NLM_F_REQUEST | NLM_F_ACK));
            NetlinkLayouts.NLMSG_SEQ.set(buffer, sequence.getAndIncrement());
            NetlinkLayouts.NLMSG_PID.set(buffer, 0);
            rule.writeTo(buffer, NetlinkLayouts.NLMSG_HDRLEN);
            return Result.success(buffer);
        } catch (Throwable t) {
            return Result.failure("Failed to encode audit rule payload: " + t.getMessage());
        }
    }

    public Result<MemorySegment, String> buildUserAuditMessage(short msgType, String message, Arena targetArena) {
        if (message == null || message.isBlank()) {
            return Result.failure("Audit message must not be blank");
        }
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        boolean validUserType = msgType == AUDIT_USER
            || (msgType >= AUDIT_FIRST_USER_MSG && msgType <= AUDIT_LAST_USER_MSG)
            || (msgType >= AUDIT_FIRST_USER_MSG2 && msgType <= AUDIT_LAST_USER_MSG2);
        if (!validUserType) {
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

    // -------------------------------------------------------------------------
    // Typed reply & event stream decoders
    // -------------------------------------------------------------------------

    public Result<ExtendedAuditStatus, String> parseStatusReply(MemorySegment buffer, long bytesRead) {
        Result<ExtendedAuditStatus, String> matched =
            matchReplyInDatagram(buffer, bytesRead, AUDIT_GET, null, ExtendedAuditStatus::fromSegment);
        return matched != null ? matched : Result.failure("No AUDIT_GET reply found in buffer");
    }

    public Result<AuditFeatures, String> parseFeaturesReply(MemorySegment buffer, long bytesRead) {
        Result<AuditFeatures, String> matched =
            matchReplyInDatagram(buffer, bytesRead, AUDIT_GET_FEATURE, null, AuditFeatures::fromSegment);
        return matched != null ? matched : Result.failure("No AUDIT_GET_FEATURE reply found in buffer");
    }

    static <T> Result<T, String> matchReplyInDatagram(
        MemorySegment buffer,
        long bytesRead,
        short expectedType,
        Integer expectedSeq,
        java.util.function.Function<MemorySegment, Result<T, String>> payloadDecoder
    ) {
        final var outcome = new Object() {
            Result<T, String> value;
        };
        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
                        outcome.value = Result.failure(pErr);
                        return false;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (expectedSeq != null && seq != expectedSeq && nlErr.originalSequence() != expectedSeq) {
                        return true;
                    }
                    if (!nlErr.isAck()) {
                        outcome.value = Result.failure("Audit netlink error: errno=" + nlErr.errorCode());
                        return false;
                    }
                    return true;
                }
                if (type == expectedType) {
                    if (expectedSeq != null && seq != expectedSeq) {
                        return true;
                    }
                    outcome.value = payloadDecoder.apply(payload);
                    return false;
                }
                return true;
            }
        );
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return outcome.value;
    }

    public Result<List<AuditRuleData>, String> parseRulesReply(MemorySegment buffer, long bytesRead) {
        return parseRulesReply(buffer, bytesRead, null);
    }

    public Result<List<AuditRuleData>, String> parseRulesReply(
        MemorySegment buffer,
        long bytesRead,
        Integer expectedSeq
    ) {
        List<AuditRuleData> rules = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
                        errorBox.message = pErr;
                        return false;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (expectedSeq != null && seq != expectedSeq && nlErr.originalSequence() != expectedSeq) {
                        return true;
                    }
                    if (!nlErr.isAck()) {
                        errorBox.message = "Audit netlink error: errno=" + nlErr.errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == AUDIT_LIST_RULES) {
                    if (expectedSeq != null && seq != expectedSeq) {
                        return true;
                    }
                    Result<AuditRuleData, String> ruleRes = AuditRuleData.fromSegment(payload);
                    if (ruleRes instanceof Result.Failure<AuditRuleData, String>(var err)) {
                        errorBox.message = err;
                        return false;
                    }
                    rules.add(ruleRes.getOrThrow());
                }
                return true;
            }
        );
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(rules));
    }

    /**
     * Decodes audit event messages from a raw Netlink buffer into typed {@link AuditEvent} records.
     *
     * <p>Handles both standard Netlink framing (multicast {@code AUDIT_NLGRP_READLOG} records,
     * ACKs, errors, and control replies) and the Linux {@code kauditd} unicast quirk where
     * {@code nlmsg_len} stores only the payload length ({@code nlmsg_len + NLMSG_HDRLEN == bytesRead}).
     */
    public Result<List<AuditEvent>, String> parseEvents(MemorySegment buffer, long bytesRead) {
        if (buffer == null || bytesRead < 0) {
            return Result.failure("Buffer must not be null and bytesRead must be non-negative");
        }
        if (bytesRead > buffer.byteSize()) {
            return Result.failure("bytesRead (" + bytesRead + ") exceeds buffer size (" + buffer.byteSize() + ")");
        }
        long hdrSize = NetlinkLayouts.NLMSG_HDRLEN;
        if (bytesRead >= hdrSize) {
            int msgLen = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET);
            short msgType = buffer.get(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_TYPE_OFFSET);
            if (isUnicastAuditFrame(buffer, bytesRead, msgLen, msgType)) {
                int msgSeq = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_SEQ_OFFSET);
                int msgPid = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_PID_OFFSET);
                MemorySegment payload = msgLen > 0 ? buffer.asSlice(hdrSize, msgLen) : MemorySegment.NULL;
                return Result.success(List.of(new AuditEvent(msgType, msgSeq, msgPid, decodeAuditText(payload))));
            }
        }

        List<AuditEvent> events = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
                        errorBox.message = pErr;
                        return false;
                    }
                    if (!errRes.getOrThrow().isAck()) {
                        errorBox.message = "Audit netlink error: errno=" + errRes.getOrThrow().errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE) {
                    return true;
                }
                events.add(new AuditEvent(type, seq, pid, decodeAuditText(payload)));
                return true;
            }
        );
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(events));
    }

    private static boolean isUnicastAuditFrame(
        MemorySegment buffer,
        long bytesRead,
        int msgLen,
        short msgType
    ) {
        long hdrSize = NetlinkLayouts.NLMSG_HDRLEN;
        if (msgLen < 0 || (long) msgLen + hdrSize != bytesRead) {
            return false;
        }
        if (msgType == NetlinkMessageParser.NLMSG_NOOP
            || msgType == NetlinkMessageParser.NLMSG_ERROR
            || msgType == NetlinkMessageParser.NLMSG_DONE
            || msgType == NetlinkMessageParser.NLMSG_OVERRUN) {
            return false;
        }
        if (msgLen >= hdrSize && NetlinkLayouts.align4((long) msgLen) + hdrSize == bytesRead) {
            long nextOff = NetlinkLayouts.align4((long) msgLen);
            int nextLen = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, nextOff + NetlinkLayouts.NLMSG_LEN_OFFSET);
            short nextType = buffer.get(ValueLayout.JAVA_SHORT_UNALIGNED, nextOff + NetlinkLayouts.NLMSG_TYPE_OFFSET);
            if (nextLen == hdrSize
                && (nextType == NetlinkMessageParser.NLMSG_DONE || nextType == NetlinkMessageParser.NLMSG_NOOP)) {
                return false;
            }
        }
        return true;
    }

    private static String decodeAuditText(MemorySegment payload) {
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() == 0) {
            return "";
        }
        byte[] raw = payload.toArray(ValueLayout.JAVA_BYTE);
        int actualLen = raw.length;
        while (actualLen > 0 && raw[actualLen - 1] == 0) {
            actualLen--;
        }
        return new String(raw, 0, actualLen, StandardCharsets.UTF_8);
    }

    // -------------------------------------------------------------------------
    // Live query/update helpers
    // -------------------------------------------------------------------------

    public Result<ExtendedAuditStatus, String> getStatus(int timeoutMs) {
        return queryMatchingReply(
            this::buildGetStatusRequest,
            AUDIT_GET,
            "AUDIT_GET",
            ExtendedAuditStatus::fromSegment,
            timeoutMs
        );
    }

    public Result<Void, String> setStatus(AuditStatus status, int timeoutMs) {
        if (socket == null) {
            return Result.failure("AuditManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> req = buildSetStatusRequest(status, arena);
            if (req instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            Result<Long, String> sendRes = socket.send(req.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(timeoutMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            var datagram = recvRes.getOrThrow();
            if (datagram.isEmpty()) {
                return Result.failure("Timed out waiting for AUDIT_SET ACK");
            }
            return parseEvents(datagram.data(), datagram.bytesRead()).map(ignored -> null);
        }
    }

    public Result<AuditFeatures, String> getFeatures(int timeoutMs) {
        return queryMatchingReply(
            this::buildGetFeaturesRequest,
            AUDIT_GET_FEATURE,
            "AUDIT_GET_FEATURE",
            AuditFeatures::fromSegment,
            timeoutMs
        );
    }

    private <T> Result<T, String> queryMatchingReply(
        java.util.function.Function<Arena, Result<MemorySegment, String>> reqFactory,
        short expectedType,
        String replyName,
        java.util.function.Function<MemorySegment, Result<T, String>> payloadDecoder,
        int timeoutMs
    ) {
        if (socket == null) {
            return Result.failure("AuditManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> req = reqFactory.apply(arena);
            if (req instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            MemorySegment reqMsg = req.getOrThrow();
            int expectedSeq = (int) NetlinkLayouts.NLMSG_SEQ.get(reqMsg);
            Result<Long, String> sendRes = socket.send(reqMsg);
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            long deadlineNanos = timeoutMs > 0
                ? System.nanoTime() + (long) timeoutMs * 1_000_000L
                : 0L;
            while (true) {
                int waitMs = timeoutMs;
                if (timeoutMs > 0) {
                    long remNanos = deadlineNanos - System.nanoTime();
                    if (remNanos <= 0L) {
                        return Result.failure("Timed out waiting for " + replyName + " reply");
                    }
                    waitMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                }
                Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(waitMs);
                if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                    return Result.failure(err);
                }
                var datagram = recvRes.getOrThrow();
                if (datagram.isEmpty()) {
                    return Result.failure("Timed out waiting for " + replyName + " reply");
                }
                if (datagram.bytesRead() >= NetlinkLayouts.NLMSG_HDRLEN) {
                    int msgLen = datagram.data().get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET);
                    short msgType = datagram.data().get(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_TYPE_OFFSET);
                    if (isUnicastAuditFrame(datagram.data(), datagram.bytesRead(), msgLen, msgType)) {
                        continue;
                    }
                }
                Result<T, String> matched = matchReplyInDatagram(
                    datagram.data(),
                    datagram.bytesRead(),
                    expectedType,
                    expectedSeq,
                    payloadDecoder
                );
                if (matched != null) {
                    return matched;
                }
            }
        }
    }

    public Result<List<AuditRuleData>, String> listRules(int timeoutMs) {
        if (socket == null) {
            return Result.failure("AuditManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> req = buildListRulesRequest(arena);
            if (req instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            MemorySegment reqMsg = req.getOrThrow();
            int expectedSeq = (int) NetlinkLayouts.NLMSG_SEQ.get(reqMsg);
            Result<Long, String> sendRes = socket.send(reqMsg);
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            List<AuditRuleData> all = new ArrayList<>();
            long deadlineNanos = timeoutMs > 0
                ? System.nanoTime() + (long) timeoutMs * 1_000_000L
                : 0L;
            while (true) {
                int waitMs = timeoutMs;
                if (timeoutMs > 0) {
                    long remNanos = deadlineNanos - System.nanoTime();
                    if (remNanos <= 0L) {
                        return Result.failure(
                            "Timed out waiting for AUDIT_LIST_RULES completion after " + timeoutMs + " ms"
                        );
                    }
                    waitMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                }
                Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(waitMs);
                if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                    return Result.failure(err);
                }
                var datagram = recvRes.getOrThrow();
                if (datagram.isEmpty()) {
                    return Result.failure(
                        "Timed out waiting for AUDIT_LIST_RULES completion after " + timeoutMs + " ms"
                    );
                }
                if (datagram.bytesRead() >= NetlinkLayouts.NLMSG_HDRLEN) {
                    int msgLen = datagram.data().get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET);
                    short msgType = datagram.data().get(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.NLMSG_TYPE_OFFSET);
                    if (isUnicastAuditFrame(datagram.data(), datagram.bytesRead(), msgLen, msgType)) {
                        continue;
                    }
                }
                Result<List<AuditRuleData>, String> batch =
                    parseRulesReply(datagram.data(), datagram.bytesRead(), expectedSeq);
                if (batch instanceof Result.Failure<List<AuditRuleData>, String>(var err)) {
                    return Result.failure(err);
                }
                all.addAll(batch.getOrThrow());
                if (containsMatchingDone(datagram.data(), datagram.bytesRead(), expectedSeq)) {
                    return Result.success(Collections.unmodifiableList(all));
                }
            }
        }
    }

    static boolean containsMatchingDone(MemorySegment data, long bytesRead, int expectedSeq) {
        boolean[] done = { false };
        NetlinkMessageParser.forEachMessage(
            data,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_DONE && seq == expectedSeq) {
                    done[0] = true;
                    return false;
                }
                return true;
            }
        );
        return done[0];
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
