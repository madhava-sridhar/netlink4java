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

package com.network.netlink.facade.networking;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Generic Netlink facade for the Linux {@code psample} packet-sampling subsystem
 * ({@code NETLINK_GENERIC}, family {@value #FAMILY_NAME}, {@code <linux/psample.h>}).
 *
 * <p><b>Linux context:</b> The {@code psample} kernel module lets networking subsystems (such as
 * {@code tc act_sample} and hardware-offloaded switches) export sampled packets and ingress/egress
 * metadata (interface indices, original packet length, sample rate, timestamp, latency, egress
 * traffic class, user cookie, and raw payload bytes) to user-space collectors over the
 * {@value #MULTICAST_GROUP_PACKETS} multicast group, and group lifecycle changes over
 * {@value #MULTICAST_GROUP_CONFIG}. Its numeric family ID and multicast group IDs are assigned
 * dynamically by the kernel and must be resolved via
 * {@link com.network.netlink.protocol.generic.GenlController#parseFamilySpecResponse}.
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a {@code NETLINK_GENERIC} socket for {@code "psample"} via
 *       {@link #open(short, byte, Map)} or {@link #open(GenlFamilySpec)}.</li>
 *   <li>Joins/leaves the {@value #MULTICAST_GROUP_PACKETS} and {@value #MULTICAST_GROUP_CONFIG}
 *       multicast groups via {@link #subscribePacketSamples}, {@link #unsubscribePacketSamples},
 *       {@link #subscribeConfigEvents}, and {@link #unsubscribeConfigEvents}.</li>
 *   <li>Builds sample-group query ({@link #buildGetSampleGroup}) and full group-dump
 *       ({@link #buildDumpSampleGroups}) requests and provides {@link #listSampleGroups}.</li>
 *   <li>Decodes incoming sampled packets into typed {@link SamplePacket} records
 *       ({@link #parseSamplePackets}, {@link #parseSamplePacket}), group metadata into
 *       {@link SampleGroupInfo} records ({@link #parseSampleGroups}), or raw TLVs via
 *       {@link #parseSampleAttributes} and the zero-allocation streaming visitor
 *       {@link #forEachSampleAttribute}.</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * // Resolve the live "psample" GenlFamilySpec via GenlController.parseFamilySpecResponse(...)
 * // in production; familyId and multicast group ID below are illustrative placeholders.
 * Result<PsampleManager, String> openRes = PsampleManager.open(
 *     (short) 28, (byte) 1,
 *     Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1, PsampleManager.MULTICAST_GROUP_CONFIG, 2)
 * );
 * if (openRes instanceof Result.Success<PsampleManager, String>(var psample)) {
 *     try (psample) {
 *         psample.subscribePacketSamples().getOrThrow();
 *         var datagram = psample.socket().receive(2000).getOrThrow();
 *         if (!datagram.isEmpty()) {
 *             var samples = psample.parseSamplePackets(datagram.data(), datagram.bytesRead()).getOrThrow();
 *             for (PsampleManager.SamplePacket pkt : samples) {
 *                 System.out.println("group=" + pkt.sampleGroup() + " rate=" + pkt.sampleRate()
 *                     + " bytes=" + pkt.data().length);
 *             }
 *         }
 *     }
 * }
 * }</pre>
 */
public final class PsampleManager implements AutoCloseable {

    public static final String FAMILY_NAME = "psample";
    public static final String MULTICAST_GROUP_PACKETS = "packets";
    public static final String MULTICAST_GROUP_CONFIG = "config";

    // psample commands & attributes (<linux/psample.h>)
    public static final byte PSAMPLE_CMD_SAMPLE = 0;
    public static final byte PSAMPLE_CMD_GET_GROUP = 1;
    public static final byte PSAMPLE_CMD_NEW_GROUP = 2;
    public static final byte PSAMPLE_CMD_DEL_GROUP = 3;

    // <linux/psample.h> enum starts at 0 (no UNSPEC entry)
    public static final short PSAMPLE_ATTR_IIFINDEX = 0;
    public static final short PSAMPLE_ATTR_OIFINDEX = 1;
    public static final short PSAMPLE_ATTR_ORIGSIZE = 2;
    public static final short PSAMPLE_ATTR_SAMPLE_GROUP = 3;
    public static final short PSAMPLE_ATTR_GROUP_SEQ = 4;
    public static final short PSAMPLE_ATTR_SAMPLE_RATE = 5;
    public static final short PSAMPLE_ATTR_DATA = 6;
    public static final short PSAMPLE_ATTR_GROUP_REFCOUNT = 7;
    public static final short PSAMPLE_ATTR_TUNNEL = 8;
    public static final short PSAMPLE_ATTR_PAD = 9;
    public static final short PSAMPLE_ATTR_OUT_TC = 10;
    public static final short PSAMPLE_ATTR_OUT_TC_OCC = 11;
    public static final short PSAMPLE_ATTR_LATENCY = 12;
    public static final short PSAMPLE_ATTR_TIMESTAMP = 13;
    public static final short PSAMPLE_ATTR_PROTO = 14;
    public static final short PSAMPLE_ATTR_USER_COOKIE = 15;

    private final GenericNetlinkManager genl;

    PsampleManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    /** Typed representation of a sampled packet delivered via {@code PSAMPLE_CMD_SAMPLE}. */
    public record SamplePacket(
        int iifIndex,
        int oifIndex,
        int origSize,
        int sampleGroup,
        int groupSeq,
        int sampleRate,
        byte[] data,
        int outTc,
        long outTcOcc,
        long latencyNs,
        long timestampNs,
        int proto,
        byte[] userCookie
    ) {}

    /** Typed representation of a sample group from {@code PSAMPLE_CMD_GET_GROUP} / {@code NEW_GROUP} / {@code DEL_GROUP}. */
    public record SampleGroupInfo(
        int groupId,
        int refCount,
        int seq
    ) {}

    public static Result<PsampleManager, String> open(GenlFamilySpec spec) {
        if (spec == null) {
            return Result.failure("GenlFamilySpec must not be null");
        }
        return GenericNetlinkManager.open(spec).map(PsampleManager::new);
    }

    public static Result<PsampleManager, String> open(short familyId, byte version, Map<String, Integer> mcGroups) {
        try {
            GenlFamilySpec spec = new GenlFamilySpec(FAMILY_NAME, familyId, version, mcGroups);
            return GenericNetlinkManager.open(spec).map(PsampleManager::new);
        } catch (IllegalArgumentException e) {
            return Result.failure("Invalid psample family spec: " + e.getMessage());
        }
    }

    public Result<Void, String> subscribePacketSamples() {
        return genl.subscribeGroup(MULTICAST_GROUP_PACKETS);
    }

    public Result<Void, String> unsubscribePacketSamples() {
        return genl.spec().groupId(MULTICAST_GROUP_PACKETS).flatMap(genl::unsubscribeGroupId);
    }

    public Result<Void, String> subscribeConfigEvents() {
        return genl.subscribeGroup(MULTICAST_GROUP_CONFIG);
    }

    public Result<Void, String> unsubscribeConfigEvents() {
        return genl.spec().groupId(MULTICAST_GROUP_CONFIG).flatMap(genl::unsubscribeGroupId);
    }

    public Result<MemorySegment, String> buildGetSampleGroup(int sampleGroupId, Arena targetArena) {
        if (sampleGroupId < 0) {
            return Result.failure("Sample group ID must be non-negative: " + sampleGroupId);
        }
        return genl.buildCommandWithIntAttr(
            PSAMPLE_CMD_GET_GROUP,
            (short) 0,
            PSAMPLE_ATTR_SAMPLE_GROUP,
            sampleGroupId,
            targetArena
        );
    }

    /** Builds a {@code PSAMPLE_CMD_GET_GROUP} dump request ({@code NLM_F_DUMP}) listing all active sample groups. */
    public Result<MemorySegment, String> buildDumpSampleGroups(Arena targetArena) {
        return genl.buildCommand(PSAMPLE_CMD_GET_GROUP, GenericNetlinkManager.NLM_F_DUMP, targetArena);
    }

    public Result<List<NetlinkMessageParser.TlvAttribute>, String> parseSampleAttributes(
        NetlinkMessageParser.ParsedMessage message
    ) {
        return genl.extractAttributes(message);
    }

    /** Decodes a single parsed {@code psample} message into a typed {@link SamplePacket}. */
    public Result<SamplePacket, String> parseSamplePacket(NetlinkMessageParser.ParsedMessage message) {
        if (message == null) {
            return Result.failure("ParsedMessage must not be null");
        }
        MemorySegment payload = message.payload();
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() < NetlinkLayouts.GENL_HDRLEN) {
            return Result.failure("psample message payload too small for genlmsghdr");
        }
        byte cmd = payload.get(ValueLayout.JAVA_BYTE, NetlinkLayouts.GENL_CMD_OFFSET);
        if (cmd != PSAMPLE_CMD_SAMPLE) {
            return Result.failure("Expected PSAMPLE_CMD_SAMPLE (" + PSAMPLE_CMD_SAMPLE + "), got cmd=" + Byte.toUnsignedInt(cmd));
        }
        return genl.extractAttributes(message).flatMap(PsampleManager::decodeSamplePacket);
    }

    /** Decodes all sampled packet messages in a raw Netlink receive buffer. */
    public Result<List<SamplePacket>, String> parseSamplePackets(MemorySegment buffer, long bytesRead) {
        List<SamplePacket> packets = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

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
                        errorBox.message = "psample netlink error: errno=" + errRes.getOrThrow().errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE) {
                    String doneErr = doneStatusError(payload);
                    if (doneErr != null) {
                        errorBox.message = doneErr;
                        return false;
                    }
                    return true;
                }
                if (payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() <= genlHdrSize) {
                    return true;
                }
                byte cmd = payload.get(ValueLayout.JAVA_BYTE, NetlinkLayouts.GENL_CMD_OFFSET);
                if (cmd != PSAMPLE_CMD_SAMPLE) {
                    return true;
                }
                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(attrSlice);
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var attrErr)) {
                    errorBox.message = attrErr;
                    return false;
                }
                Result<SamplePacket, String> decodedRes = decodeSamplePacket(attrsRes.getOrThrow());
                if (decodedRes instanceof Result.Failure<SamplePacket, String>(var decErr)) {
                    errorBox.message = decErr;
                    return false;
                }
                packets.add(decodedRes.getOrThrow());
                return true;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(packets));
    }

    /** Decodes {@code PSAMPLE_CMD_GET_GROUP} / {@code NEW_GROUP} / {@code DEL_GROUP} messages into {@link SampleGroupInfo}. */
    public Result<List<SampleGroupInfo>, String> parseSampleGroups(MemorySegment buffer, long bytesRead) {
        return parseSampleGroups(buffer, bytesRead, null);
    }

    /** Decodes group messages matching {@code expectedSeq} (or all group messages when {@code expectedSeq} is {@code null}). */
    public Result<List<SampleGroupInfo>, String> parseSampleGroups(
        MemorySegment buffer,
        long bytesRead,
        Integer expectedSeq
    ) {
        List<SampleGroupInfo> groups = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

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
                        errorBox.message = "psample netlink error: errno=" + nlErr.errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE) {
                    if (expectedSeq != null && seq != expectedSeq) {
                        return true;
                    }
                    String doneErr = doneStatusError(payload);
                    if (doneErr != null) {
                        errorBox.message = doneErr;
                        return false;
                    }
                    return true;
                }
                if (expectedSeq != null && seq != expectedSeq) {
                    return true;
                }
                if (payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() <= genlHdrSize) {
                    return true;
                }
                byte cmd = payload.get(ValueLayout.JAVA_BYTE, NetlinkLayouts.GENL_CMD_OFFSET);
                if (cmd != PSAMPLE_CMD_GET_GROUP
                    && cmd != PSAMPLE_CMD_NEW_GROUP
                    && cmd != PSAMPLE_CMD_DEL_GROUP) {
                    return true;
                }
                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(attrSlice);
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var attrErr)) {
                    errorBox.message = attrErr;
                    return false;
                }
                Result<SampleGroupInfo, String> decodedRes = decodeSampleGroup(attrsRes.getOrThrow());
                if (decodedRes instanceof Result.Failure<SampleGroupInfo, String>(var decErr)) {
                    errorBox.message = decErr;
                    return false;
                }
                groups.add(decodedRes.getOrThrow());
                return true;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(groups));
    }

    /** Sends a {@code PSAMPLE_CMD_GET_GROUP} dump request and returns all active kernel sample groups. */
    public Result<List<SampleGroupInfo>, String> listSampleGroups(int timeoutMs) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("PsampleManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = buildDumpSampleGroups(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            MemorySegment reqMsg = reqRes.getOrThrow();
            int expectedSeq = (int) NetlinkLayouts.NLMSG_SEQ.get(reqMsg);
            Result<Long, String> sendRes = sock.send(reqMsg);
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            List<SampleGroupInfo> all = new ArrayList<>();
            long deadlineNanos = timeoutMs > 0
                ? System.nanoTime() + (long) timeoutMs * 1_000_000L
                : 0L;
            while (true) {
                int waitMs = timeoutMs;
                if (timeoutMs > 0) {
                    long remNanos = deadlineNanos - System.nanoTime();
                    if (remNanos <= 0L) {
                        return Result.failure(
                            "Timed out waiting for psample group dump completion after " + timeoutMs + " ms"
                        );
                    }
                    waitMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                }
                Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(waitMs);
                if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                    return Result.failure(err);
                }
                NetlinkSocket.ReceivedDatagram datagram = recvRes.getOrThrow();
                if (datagram.isEmpty()) {
                    return Result.failure(
                        "Timed out waiting for psample group dump completion after " + timeoutMs + " ms"
                    );
                }
                Result<GroupDumpMatch, String> matchRes =
                    inspectGroupDumpDatagram(datagram.data(), datagram.bytesRead(), expectedSeq);
                if (matchRes instanceof Result.Failure<GroupDumpMatch, String>(var err)) {
                    return Result.failure(err);
                }
                GroupDumpMatch match = matchRes.getOrThrow();
                if (!match.hasMatching()) {
                    // Ignore seq=0 multicast packet/config notifications or unrelated replies
                    continue;
                }
                Result<List<SampleGroupInfo>, String> batch =
                    parseSampleGroups(datagram.data(), datagram.bytesRead(), expectedSeq);
                if (batch instanceof Result.Failure<List<SampleGroupInfo>, String>(var err)) {
                    return Result.failure(err);
                }
                all.addAll(batch.getOrThrow());
                if (match.finished()) {
                    return Result.success(Collections.unmodifiableList(all));
                }
            }
        }
    }

    record GroupDumpMatch(boolean hasMatching, boolean finished) {}

    static Result<GroupDumpMatch, String> inspectGroupDumpDatagram(
        MemorySegment data,
        long bytesRead,
        int expectedSeq
    ) {
        boolean[] state = new boolean[2]; // [hasMatching, finished]
        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            data,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>) {
                        if (seq == expectedSeq) {
                            state[0] = true;
                            state[1] = true;
                        }
                        return true;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (seq == expectedSeq || nlErr.originalSequence() == expectedSeq) {
                        state[0] = true;
                        if (!nlErr.isAck()) {
                            state[1] = true;
                        }
                    }
                    return true;
                }
                if (seq == expectedSeq) {
                    state[0] = true;
                    if (type == NetlinkMessageParser.NLMSG_DONE) {
                        state[1] = true;
                    }
                }
                return true;
            }
        );
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return Result.success(new GroupDumpMatch(state[0], state[1]));
    }

    /**
     * Streaming zero-list visitor for high-rate {@code psample} packet attributes.
     */
    public Result<Void, String> forEachSampleAttribute(
        MemorySegment payload,
        NetlinkMessageParser.AttributeVisitor visitor
    ) {
        if (visitor == null) {
            return Result.failure("AttributeVisitor must not be null");
        }
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() <= genlHdrSize) {
            return Result.success(null);
        }
        MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
        return NetlinkMessageParser.forEachAttribute(attrSlice, visitor);
    }

    public NetlinkSocket socket() {
        return genl != null ? genl.socket() : null;
    }

    @Override
    public void close() {
        if (genl != null) {
            genl.close();
        }
    }

    private static String doneStatusError(MemorySegment payload) {
        if (payload != null
            && !payload.equals(MemorySegment.NULL)
            && payload.byteSize() >= Integer.BYTES) {
            int doneStatus = payload.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
            if (doneStatus != 0) {
                return "psample dump failed (NLMSG_DONE): errno=" + doneStatus;
            }
        }
        return null;
    }

    private static Result<SamplePacket, String> decodeSamplePacket(List<NetlinkMessageParser.TlvAttribute> attrs) {
        int iifIndex = 0;
        int oifIndex = 0;
        int origSize = 0;
        int sampleGroup = 0;
        int groupSeq = 0;
        int sampleRate = 0;
        byte[] data = new byte[0];
        int outTc = 0;
        long outTcOcc = 0;
        long latencyNs = 0;
        long timestampNs = 0;
        int proto = 0;
        byte[] userCookie = new byte[0];

        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            short attrType = a.maskedType();
            long size = a.value().byteSize();
            switch (attrType) {
                case PSAMPLE_ATTR_IIFINDEX -> {
                    if (size < Short.BYTES) {
                        return undersizedAttr(attrType, Short.BYTES, size);
                    }
                    iifIndex = readUnsignedShortOrInt(a);
                }
                case PSAMPLE_ATTR_OIFINDEX -> {
                    if (size < Short.BYTES) {
                        return undersizedAttr(attrType, Short.BYTES, size);
                    }
                    oifIndex = readUnsignedShortOrInt(a);
                }
                case PSAMPLE_ATTR_ORIGSIZE -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    origSize = a.asInt();
                }
                case PSAMPLE_ATTR_SAMPLE_GROUP -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    sampleGroup = a.asInt();
                }
                case PSAMPLE_ATTR_GROUP_SEQ -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    groupSeq = a.asInt();
                }
                case PSAMPLE_ATTR_SAMPLE_RATE -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    sampleRate = a.asInt();
                }
                case PSAMPLE_ATTR_DATA -> data = a.asBytes();
                case PSAMPLE_ATTR_OUT_TC -> {
                    if (size < Short.BYTES) {
                        return undersizedAttr(attrType, Short.BYTES, size);
                    }
                    outTc = readUnsignedShortOrInt(a);
                }
                case PSAMPLE_ATTR_OUT_TC_OCC -> {
                    if (size < Long.BYTES) {
                        return undersizedAttr(attrType, Long.BYTES, size);
                    }
                    outTcOcc = a.asLong();
                }
                case PSAMPLE_ATTR_LATENCY -> {
                    if (size < Long.BYTES) {
                        return undersizedAttr(attrType, Long.BYTES, size);
                    }
                    latencyNs = a.asLong();
                }
                case PSAMPLE_ATTR_TIMESTAMP -> {
                    if (size < Long.BYTES) {
                        return undersizedAttr(attrType, Long.BYTES, size);
                    }
                    timestampNs = a.asLong();
                }
                case PSAMPLE_ATTR_PROTO -> {
                    if (size < Short.BYTES) {
                        return undersizedAttr(attrType, Short.BYTES, size);
                    }
                    proto = readUnsignedShortOrInt(a);
                }
                case PSAMPLE_ATTR_USER_COOKIE -> userCookie = a.asBytes();
                default -> { }
            }
        }
        return Result.success(new SamplePacket(
            iifIndex, oifIndex, origSize, sampleGroup, groupSeq, sampleRate,
            data, outTc, outTcOcc, latencyNs, timestampNs, proto, userCookie
        ));
    }

    private static Result<SampleGroupInfo, String> decodeSampleGroup(List<NetlinkMessageParser.TlvAttribute> attrs) {
        int groupId = 0;
        int refCount = 0;
        int groupSeq = 0;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            short attrType = a.maskedType();
            long size = a.value().byteSize();
            switch (attrType) {
                case PSAMPLE_ATTR_SAMPLE_GROUP -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    groupId = a.asInt();
                }
                case PSAMPLE_ATTR_GROUP_REFCOUNT -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    refCount = a.asInt();
                }
                case PSAMPLE_ATTR_GROUP_SEQ -> {
                    if (size < Integer.BYTES) {
                        return undersizedAttr(attrType, Integer.BYTES, size);
                    }
                    groupSeq = a.asInt();
                }
                default -> { }
            }
        }
        return Result.success(new SampleGroupInfo(groupId, refCount, groupSeq));
    }

    private static <T> Result<T, String> undersizedAttr(short attrType, int expectedBytes, long actualBytes) {
        return Result.failure(
            "Malformed psample attribute " + Short.toUnsignedInt(attrType)
                + ": expected at least " + expectedBytes + " bytes, got " + actualBytes
        );
    }

    private static int readUnsignedShortOrInt(NetlinkMessageParser.TlvAttribute attr) {
        long size = attr.value().byteSize();
        if (size >= Integer.BYTES) {
            return attr.asInt();
        }
        if (size >= Short.BYTES) {
            return Short.toUnsignedInt(attr.asShort());
        }
        return 0;
    }
}
