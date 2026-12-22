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
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

public final class NftablesManager implements AutoCloseable {

    public static final int NETLINK_NETFILTER = 12;
    public static final int DEFAULT_ACK_TIMEOUT_MS = 2000;

    // nf_tables subsystem & commands
    public static final int NFNL_SUBSYS_NFTABLES = 10;
    public static final int NFT_MSG_NEWTABLE = 0;
    public static final int NFT_MSG_NEWCHAIN = 3;

    // Address families for nfgenmsg
    public static final byte NFPROTO_IPV4 = 2;
    public static final byte NFPROTO_INET = 1;
    public static final byte NFPROTO_IPV6 = 10;

    // NFTA_TABLE_NAME attribute type
    public static final short NFTA_TABLE_NAME = 1;

    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;
    public static final short NLM_F_CREATE = 0x0400;

    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);

    NftablesManager(NetlinkSocket socket) {
        this.socket = socket;
    }

    public static Result<NftablesManager, String> open() {
        return NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, NETLINK_NETFILTER)
            .flatMap(sock -> sock.bind(0, 0)
                .map(ignored -> new NftablesManager(sock))
                .mapFailure(err -> {
                    sock.close();
                    return "Failed to bind NETLINK_NETFILTER socket: " + err;
                }));
    }

    public static short nftMsgType(int subsystem, int cmd) {
        return (short) ((subsystem << 8) | (cmd & 0xFF));
    }

    public Result<MemorySegment, String> buildCreateTableRequest(byte family, String tableName, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }

        byte[] nameBytes = tableName.getBytes(StandardCharsets.UTF_8);
        long totalLen = computeCreateTableLength(nameBytes.length);
        MemorySegment msg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
        int seq = sequence.getAndIncrement();
        writeCreateTable(msg, totalLen, seq, family, nameBytes);
        return Result.success(msg);
    }

    /**
     * Creates an {@code nf_tables} table synchronously and awaits the kernel {@code NLMSG_ERROR} ACK.
     *
     * <p><b>Virtual thread note:</b> {@code awaitAck} calls native {@code poll(2)} on the calling
     * thread. For virtual-thread workloads, prefer {@link #buildCreateTableRequest} with
     * {@link com.network.netlink.core.NetlinkReader} attached to {@link #socket()}.
     */
    public Result<Void, String> createTable(byte family, String tableName) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }

        byte[] nameBytes = tableName.getBytes(StandardCharsets.UTF_8);
        long totalLen = computeCreateTableLength(nameBytes.length);
        int seq = sequence.getAndIncrement();

        if (socket == null) {
            try (Arena tmp = Arena.ofConfined()) {
                writeCreateTable(tmp.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO), totalLen, seq, family, nameBytes);
            }
            return Result.success(null);
        }
        Result<Long, String> sendRes = socket.sendStaged(
            totalLen,
            buf -> writeCreateTable(buf, totalLen, seq, family, nameBytes)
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

    private static long computeCreateTableLength(int nameByteLen) {
        long attrLen = NetlinkLayouts.nlaTotalSize(nameByteLen + 1L);
        return NetlinkLayouts.nlmsgSpace(NetlinkLayouts.NFGENMSG_HDRLEN + attrLen);
    }

    private static void writeCreateTable(
        MemorySegment msg,
        long totalLen,
        int seq,
        byte family,
        byte[] nameBytes
    ) {
        short msgType = nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWTABLE);
        short flags = (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE);

        NetlinkLayouts.NLMSG_LEN.set(msg, (int) totalLen);
        NetlinkLayouts.NLMSG_TYPE.set(msg, msgType);
        NetlinkLayouts.NLMSG_FLAGS.set(msg, flags);
        NetlinkLayouts.NLMSG_SEQ.set(msg, seq);
        NetlinkLayouts.NLMSG_PID.set(msg, 0);

        long nfgenOffset = NetlinkLayouts.NLMSG_HDRLEN;
        msg.set(ValueLayout.JAVA_BYTE, nfgenOffset, family);
        msg.set(ValueLayout.JAVA_BYTE, nfgenOffset + 1, NetlinkLayouts.NFNETLINK_V0);
        msg.set(ValueLayout.JAVA_SHORT_UNALIGNED, nfgenOffset + 2, (short) 0);

        long attrOffset = nfgenOffset + NetlinkLayouts.NFGENMSG_HDRLEN;
        int rawAttrLen = NetlinkLayouts.NLA_HDRLEN + nameBytes.length + 1;
        msg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawAttrLen);
        msg.set(ValueLayout.JAVA_SHORT_UNALIGNED, attrOffset + NetlinkLayouts.NLA_TYPE_OFFSET, NFTA_TABLE_NAME);
        MemorySegment.copy(
            nameBytes,
            0,
            msg,
            ValueLayout.JAVA_BYTE,
            attrOffset + NetlinkLayouts.NLA_HDRLEN,
            nameBytes.length
        );
    }

    @Override
    public void close() {
        if (socket != null) {
            socket.close();
        }
    }
}
