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
import com.network.netlink.core.NetlinkConstants;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicInteger;

public final class RouteManager implements AutoCloseable {

    public static final int NETLINK_ROUTE = 0;
    public static final int DEFAULT_ACK_TIMEOUT_MS = 2000;

    // Standard rtnetlink message types & flags
    public static final short RTM_NEWLINK = 16;
    public static final short RTM_DELLINK = 17;
    public static final short RTM_GETLINK = 18;
    public static final short RTM_NEWADDR = 20;
    public static final short RTM_DELADDR = 21;
    public static final short RTM_NEWROUTE = 24;
    public static final short RTM_DELROUTE = 25;

    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;
    public static final short NLM_F_CREATE = 0x0400;
    public static final short NLM_F_EXCL = 0x0200;

    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);

    RouteManager(NetlinkSocket socket) {
        this.socket = socket;
    }

    public static Result<RouteManager, String> open() {
        return NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, NETLINK_ROUTE)
            .flatMap(sock -> sock.bind(0, 0)
                .map(ignored -> new RouteManager(sock))
                .mapFailure(err -> {
                    sock.close();
                    return "Failed to bind NETLINK_ROUTE socket: " + err;
                }));
    }

    public Result<MemorySegment, String> buildSetInterfaceUpRequest(int ifIndex, boolean up, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        long totalLen = NetlinkLayouts.nlmsgSpace(16L);
        MemorySegment msg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
        int seq = sequence.getAndIncrement();
        writeSetInterfaceUp(msg, totalLen, seq, ifIndex, up);
        return Result.success(msg);
    }

    /**
     * Brings an interface up or down synchronously and awaits the kernel {@code NLMSG_ERROR} ACK.
     *
     * <p><b>Virtual thread note:</b> {@code awaitAck} calls native {@code poll(2)} on the calling
     * thread. For virtual-thread workloads, prefer {@link #buildSetInterfaceUpRequest} with
     * {@link com.network.netlink.core.NetlinkReader} attached to {@link #socket()}.
     */
    public Result<Void, String> setInterfaceUp(int ifIndex, boolean up) {
        long totalLen = NetlinkLayouts.nlmsgSpace(16L);
        int seq = sequence.getAndIncrement();
        if (socket == null) {
            try (Arena tmp = Arena.ofConfined()) {
                writeSetInterfaceUp(tmp.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO), totalLen, seq, ifIndex, up);
            }
            return Result.success(null);
        }
        Result<Long, String> sendRes = socket.sendStaged(
            totalLen,
            buf -> writeSetInterfaceUp(buf, totalLen, seq, ifIndex, up)
        );
        if (sendRes instanceof Result.Failure<Long, String>(var err)) {
            return Result.failure(err);
        }
        return socket.awaitAck(seq, DEFAULT_ACK_TIMEOUT_MS);
    }

    private static void writeSetInterfaceUp(MemorySegment msg, long totalLen, int seq, int ifIndex, boolean up) {
        short flags = (short) (NLM_F_REQUEST | NLM_F_ACK);
        NetlinkLayouts.NLMSG_LEN.set(msg, (int) totalLen);
        NetlinkLayouts.NLMSG_TYPE.set(msg, RTM_NEWLINK);
        NetlinkLayouts.NLMSG_FLAGS.set(msg, flags);
        NetlinkLayouts.NLMSG_SEQ.set(msg, seq);
        NetlinkLayouts.NLMSG_PID.set(msg, 0);

        long hdrOffset = NetlinkLayouts.NLMSG_HDRLEN;
        int ifFlags = up ? 0x1 : 0x0; // IFF_UP = 0x1
        int ifChange = 0x1;

        msg.set(ValueLayout.JAVA_BYTE, hdrOffset, (byte) 0);       // ifi_family (AF_UNSPEC)
        msg.set(ValueLayout.JAVA_INT, hdrOffset + 4, ifIndex);    // ifi_index
        msg.set(ValueLayout.JAVA_INT, hdrOffset + 8, ifFlags);    // ifi_flags
        msg.set(ValueLayout.JAVA_INT, hdrOffset + 12, ifChange);  // ifi_change
    }

    public Result<MemorySegment, String> buildAddIpAddressRequest(
        int ifIndex,
        String ipAddress,
        int prefixLen,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        Result<byte[], String> ipRes = parseIpLiteral(ipAddress);
        if (ipRes instanceof Result.Failure<byte[], String>(var err)) {
            return Result.failure(err);
        }
        byte[] rawIp = ipRes.getOrThrow();
        long totalLen = NetlinkLayouts.nlmsgSpace(8L + NetlinkLayouts.nlaTotalSize(rawIp.length));
        MemorySegment msg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
        int seq = sequence.getAndIncrement();
        writeAddIpAddress(msg, totalLen, seq, ifIndex, rawIp, prefixLen);
        return Result.success(msg);
    }

    /**
     * Adds an IP address literal to an interface synchronously and awaits the kernel ACK.
     *
     * <p><b>Virtual thread note:</b> {@code awaitAck} calls native {@code poll(2)} on the calling
     * thread. For virtual-thread workloads, prefer {@link #buildAddIpAddressRequest} with
     * {@link com.network.netlink.core.NetlinkReader} attached to {@link #socket()}.
     */
    public Result<Void, String> addIpAddress(int ifIndex, String ipAddress, int prefixLen) {
        Result<byte[], String> ipRes = parseIpLiteral(ipAddress);
        if (ipRes instanceof Result.Failure<byte[], String>(var err)) {
            return Result.failure(err);
        }
        byte[] rawIp = ipRes.getOrThrow();
        long totalLen = NetlinkLayouts.nlmsgSpace(8L + NetlinkLayouts.nlaTotalSize(rawIp.length));
        int seq = sequence.getAndIncrement();

        if (socket == null) {
            try (Arena tmp = Arena.ofConfined()) {
                writeAddIpAddress(
                    tmp.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO), totalLen, seq, ifIndex, rawIp, prefixLen
                );
            }
            return Result.success(null);
        }
        Result<Long, String> sendRes = socket.sendStaged(
            totalLen,
            buf -> writeAddIpAddress(buf, totalLen, seq, ifIndex, rawIp, prefixLen)
        );
        if (sendRes instanceof Result.Failure<Long, String>(var err)) {
            return Result.failure(err);
        }
        return socket.awaitAck(seq, DEFAULT_ACK_TIMEOUT_MS);
    }

    /**
     * Exposes the underlying {@link NetlinkSocket} so callers can attach a
     * {@link com.network.netlink.core.NetlinkReader} or perform custom I/O without opening a second socket.
     */
    public NetlinkSocket socket() {
        return socket;
    }

    private static Result<byte[], String> parseIpLiteral(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return Result.failure("IP address literal must not be blank");
        }
        try {
            return Result.success(InetAddress.ofLiteral(ipAddress.trim()).getAddress());
        } catch (IllegalArgumentException e) {
            return Result.failure("Invalid IP address literal '" + ipAddress + "': " + e.getMessage());
        }
    }

    private static void writeAddIpAddress(
        MemorySegment msg,
        long totalLen,
        int seq,
        int ifIndex,
        byte[] rawIp,
        int prefixLen
    ) {
        byte family = (byte) (rawIp.length == 4 ? 2 : 10); // AF_INET = 2, AF_INET6 = 10
        short flags = (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);

        NetlinkLayouts.NLMSG_LEN.set(msg, (int) totalLen);
        NetlinkLayouts.NLMSG_TYPE.set(msg, RTM_NEWADDR);
        NetlinkLayouts.NLMSG_FLAGS.set(msg, flags);
        NetlinkLayouts.NLMSG_SEQ.set(msg, seq);
        NetlinkLayouts.NLMSG_PID.set(msg, 0);

        long addrHdrOffset = NetlinkLayouts.NLMSG_HDRLEN;
        msg.set(ValueLayout.JAVA_BYTE, addrHdrOffset, family);
        msg.set(ValueLayout.JAVA_BYTE, addrHdrOffset + 1, (byte) prefixLen);
        msg.set(ValueLayout.JAVA_INT, addrHdrOffset + 4, ifIndex);

        // IFA_LOCAL = 2
        long attrOffset = addrHdrOffset + 8L;
        int rawAttrLen = NetlinkLayouts.NLA_HDRLEN + rawIp.length;
        msg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawAttrLen);
        msg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_TYPE_OFFSET, (short) 2);
        MemorySegment.copy(rawIp, 0, msg, ValueLayout.JAVA_BYTE, attrOffset + NetlinkLayouts.NLA_HDRLEN, rawIp.length);
    }

    @Override
    public void close() {
        if (socket != null) {
            socket.close();
        }
    }
}
