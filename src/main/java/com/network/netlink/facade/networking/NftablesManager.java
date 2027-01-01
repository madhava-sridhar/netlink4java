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
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkConstants;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Classic Netlink facade for the Linux {@code nf_tables} packet-filtering subsystem over
 * {@code NETLINK_NETFILTER} (protocol {@code 12}, {@code <linux/netfilter/nfnetlink.h>} and
 * {@code <linux/netfilter/nf_tables.h>}).
 *
 * <p><b>Linux context:</b> {@code nftables} is the Linux kernel's modern firewall, NAT, and packet
 * classification framework (superseding legacy {@code iptables}). Control-plane requests travel
 * over {@code NETLINK_NETFILTER} with {@code nlmsg_type} packed as
 * {@code (subsystem << 8) | (cmd & 0xFF)} (see {@link #nftMsgType(int, int)}) followed by a
 * {@code struct nfgenmsg} header and subsystem-specific TLV attributes (whose integer/handle fields
 * use network byte order / big-endian). All {@code nf_tables} state mutations are committed inside
 * atomic transactions wrapped by {@link #NFNL_MSG_BATCH_BEGIN} and {@link #NFNL_MSG_BATCH_END}.
 * Mutating tables, chains, rules, or sets typically requires {@code CAP_NET_ADMIN} (or root).
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a non-blocking {@code AF_NETLINK} / {@code SOCK_RAW} socket for
 *       {@code NETLINK_NETFILTER} (failing fast with {@link Result.Failure} on non-Linux
 *       systems).</li>
 *   <li>Wraps mutations in atomic {@code nfnetlink} transaction batches via
 *       {@link #buildBatch(Arena, List)} and {@link #executeBatch(List)}.</li>
 *   <li>Provides CRUD builders, live execution methods, and typed reply parsers for:
 *       <ul>
 *         <li><b>Tables:</b> {@link #createTable}, {@link #deleteTable}, {@link #listTables},
 *             {@link #parseTables}</li>
 *         <li><b>Chains (regular &amp; base chains):</b> {@link #createChain},
 *             {@link #createBaseChain}, {@link #deleteChain}, {@link #listChains},
 *             {@link #parseChains}</li>
 *         <li><b>Rules &amp; typed expressions:</b> {@link #addRule}, {@link #deleteRule},
 *             {@link #listRules}, {@link #parseRules}, plus typed {@link RuleExpression} helpers
 *             ({@link RuleExpression#payload}, {@link RuleExpression#cmp},
 *             {@link RuleExpression#verdict}, {@link RuleExpression#counter},
 *             {@link RuleExpression#nat})</li>
 *         <li><b>Sets &amp; Set Elements:</b> {@link #createSet}, {@link #deleteSet},
 *             {@link #listSets}, {@link #parseSets}, {@link #addSetElements},
 *             {@link #deleteSetElements}, {@link #listSetElements}, {@link #parseSetElements}</li>
 *         <li><b>Named Objects &amp; Counters:</b> {@link #createCounterObject},
 *             {@link #deleteObject}, {@link #listObjects}, {@link #parseObjects}</li>
 *         <li><b>Flowtables:</b> {@link #createFlowtable}, {@link #deleteFlowtable},
 *             {@link #listFlowtables}, {@link #parseFlowtables}</li>
 *         <li><b>Generation ID:</b> {@link #getGeneration}, {@link #parseGeneration}</li>
 *       </ul>
 *   </li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * Result<NftablesManager, String> openRes = NftablesManager.open();
 * if (openRes instanceof Result.Success<NftablesManager, String>(var nft)) {
 *     try (nft; Arena arena = Arena.ofConfined()) {
 *         // Create table + base input chain atomically in a single kernel batch
 *         MemorySegment tableMsg =
 *             nft.buildCreateTableRequest(NftablesManager.NFPROTO_INET, "filter", arena).getOrThrow();
 *         MemorySegment chainMsg = nft.buildCreateBaseChainRequest(
 *             NftablesManager.NFPROTO_INET,
 *             "filter",
 *             "input",
 *             "filter",
 *             new NftablesManager.ChainHook(NftablesManager.NF_INET_LOCAL_IN, 0, null),
 *             NftablesManager.NF_ACCEPT,
 *             arena
 *         ).getOrThrow();
 *         Result<Void, String> committed = nft.executeBatch(List.of(tableMsg, chainMsg));
 *         System.out.println("Batch committed: " + committed.isSuccess());
 *     }
 * }
 * }</pre>
 */
public final class NftablesManager implements AutoCloseable {

    public static final int NETLINK_NETFILTER = 12;
    public static final int DEFAULT_ACK_TIMEOUT_MS = 2000;
    private static final int DEFAULT_DUMP_TIMEOUT_MS = 2000;

    // Netfilter Netlink batch control messages (<linux/netfilter/nfnetlink.h>)
    public static final int NFNL_SUBSYS_NONE = 0;
    public static final short NFNL_MSG_BATCH_BEGIN = 0x10;
    public static final short NFNL_MSG_BATCH_END = 0x11;

    // nf_tables subsystem & commands (<linux/netfilter/nf_tables.h>)
    public static final int NFNL_SUBSYS_NFTABLES = 10;
    public static final int NFT_MSG_NEWTABLE = 0;
    public static final int NFT_MSG_GETTABLE = 1;
    public static final int NFT_MSG_DELTABLE = 2;
    public static final int NFT_MSG_NEWCHAIN = 3;
    public static final int NFT_MSG_GETCHAIN = 4;
    public static final int NFT_MSG_DELCHAIN = 5;
    public static final int NFT_MSG_NEWRULE = 6;
    public static final int NFT_MSG_GETRULE = 7;
    public static final int NFT_MSG_DELRULE = 8;
    public static final int NFT_MSG_NEWSET = 9;
    public static final int NFT_MSG_GETSET = 10;
    public static final int NFT_MSG_DELSET = 11;
    public static final int NFT_MSG_NEWSETELEM = 12;
    public static final int NFT_MSG_GETSETELEM = 13;
    public static final int NFT_MSG_DELSETELEM = 14;
    public static final int NFT_MSG_NEWGEN = 15;
    public static final int NFT_MSG_GETGEN = 16;
    public static final int NFT_MSG_NEWOBJ = 18;
    public static final int NFT_MSG_GETOBJ = 19;
    public static final int NFT_MSG_DELOBJ = 20;
    public static final int NFT_MSG_GETOBJ_RESET = 21;
    public static final int NFT_MSG_NEWFLOWTABLE = 22;
    public static final int NFT_MSG_GETFLOWTABLE = 23;
    public static final int NFT_MSG_DELFLOWTABLE = 24;

    // Address families for nfgenmsg
    public static final byte NFPROTO_UNSPEC = 0;
    public static final byte NFPROTO_INET = 1;
    public static final byte NFPROTO_IPV4 = 2;
    public static final byte NFPROTO_ARP = 3;
    public static final byte NFPROTO_NETDEV = 5;
    public static final byte NFPROTO_BRIDGE = 7;
    public static final byte NFPROTO_IPV6 = 10;

    // Netfilter base-chain hooks & verdicts (<linux/netfilter.h>)
    public static final int NF_INET_PRE_ROUTING = 0;
    public static final int NF_INET_LOCAL_IN = 1;
    public static final int NF_INET_FORWARD = 2;
    public static final int NF_INET_LOCAL_OUT = 3;
    public static final int NF_INET_POST_ROUTING = 4;
    public static final int NF_DROP = 0;
    public static final int NF_ACCEPT = 1;

    // Table attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_TABLE_NAME = 1;
    public static final short NFTA_TABLE_FLAGS = 2;
    public static final short NFTA_TABLE_USE = 3;
    public static final short NFTA_TABLE_HANDLE = 4;

    // Chain attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_CHAIN_TABLE = 1;
    public static final short NFTA_CHAIN_HANDLE = 2;
    public static final short NFTA_CHAIN_NAME = 3;
    public static final short NFTA_CHAIN_HOOK = 4;
    public static final short NFTA_CHAIN_POLICY = 5;
    public static final short NFTA_CHAIN_USE = 6;
    public static final short NFTA_CHAIN_TYPE = 7;

    // Hook attributes nested inside NFTA_CHAIN_HOOK
    public static final short NFTA_HOOK_HOOKNUM = 1;
    public static final short NFTA_HOOK_PRIORITY = 2;
    public static final short NFTA_HOOK_DEV = 3;

    // Rule & expression attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_RULE_TABLE = 1;
    public static final short NFTA_RULE_CHAIN = 2;
    public static final short NFTA_RULE_HANDLE = 3;
    public static final short NFTA_RULE_EXPRESSIONS = 4;
    public static final short NFTA_RULE_POSITION = 6;
    public static final short NFTA_LIST_ELEM = 1;
    public static final short NFTA_EXPR_NAME = 1;
    public static final short NFTA_EXPR_DATA = 2;

    // Set attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_SET_TABLE = 1;
    public static final short NFTA_SET_NAME = 2;
    public static final short NFTA_SET_FLAGS = 3;
    public static final short NFTA_SET_KEY_TYPE = 4;
    public static final short NFTA_SET_KEY_LEN = 5;
    public static final short NFTA_SET_DATA_TYPE = 6;
    public static final short NFTA_SET_DATA_LEN = 7;
    public static final short NFTA_SET_ID = 10;
    public static final short NFTA_SET_HANDLE = 16;

    // Set element list & element attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_SET_ELEM_LIST_TABLE = 1;
    public static final short NFTA_SET_ELEM_LIST_SET = 2;
    public static final short NFTA_SET_ELEM_LIST_ELEMENTS = 3;
    public static final short NFTA_SET_ELEM_LIST_SET_ID = 4;
    public static final short NFTA_SET_ELEM_KEY = 1;
    public static final short NFTA_SET_ELEM_DATA = 2;
    public static final short NFTA_SET_ELEM_FLAGS = 3;
    public static final short NFTA_SET_ELEM_TIMEOUT = 4;
    public static final short NFTA_SET_ELEM_EXPIRATION = 5;

    // Named stateful object & counter attributes (<linux/netfilter/nf_tables.h>)
    public static final int NFT_OBJECT_COUNTER = 1;
    public static final int NFT_OBJECT_QUOTA = 2;
    public static final int NFT_OBJECT_CT_HELPER = 3;
    public static final int NFT_OBJECT_LIMIT = 4;
    public static final short NFTA_OBJ_TABLE = 1;
    public static final short NFTA_OBJ_NAME = 2;
    public static final short NFTA_OBJ_TYPE = 3;
    public static final short NFTA_OBJ_DATA = 4;
    public static final short NFTA_OBJ_USE = 5;
    public static final short NFTA_OBJ_HANDLE = 6;
    public static final short NFTA_COUNTER_BYTES = 1;
    public static final short NFTA_COUNTER_PACKETS = 2;

    // Flowtable attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_FLOWTABLE_TABLE = 1;
    public static final short NFTA_FLOWTABLE_NAME = 2;
    public static final short NFTA_FLOWTABLE_HOOK = 3;
    public static final short NFTA_FLOWTABLE_USE = 4;
    public static final short NFTA_FLOWTABLE_HANDLE = 5;
    public static final short NFTA_FLOWTABLE_FLAGS = 7;
    public static final short NFTA_FLOWTABLE_HOOK_NUM = 1;
    public static final short NFTA_FLOWTABLE_HOOK_PRIORITY = 2;
    public static final short NFTA_FLOWTABLE_HOOK_DEVS = 3;
    public static final short NFTA_DEVICE_NAME = 1;

    // Generation attributes (<linux/netfilter/nf_tables.h>)
    public static final short NFTA_GEN_ID = 1;
    public static final short NFTA_GEN_PROC_PID = 2;
    public static final short NFTA_GEN_PROC_NAME = 3;

    // Registers, data/verdict containers, and typed expression attributes (<linux/netfilter/nf_tables.h>)
    public static final int NFT_REG_VERDICT = 0;
    public static final int NFT_REG_1 = 1;
    public static final int NFT_REG_2 = 2;
    public static final int NFT_REG_3 = 3;
    public static final int NFT_REG_4 = 4;
    public static final short NFTA_DATA_VALUE = 1;
    public static final short NFTA_DATA_VERDICT = 2;
    public static final short NFTA_VERDICT_CODE = 1;
    public static final short NFTA_VERDICT_CHAIN = 2;
    public static final int NFT_CONTINUE = -1;
    public static final int NFT_BREAK = -2;
    public static final int NFT_JUMP = -3;
    public static final int NFT_GOTO = -4;
    public static final int NFT_RETURN = -5;

    // Payload expression constants
    public static final int NFT_PAYLOAD_LL_HEADER = 0;
    public static final int NFT_PAYLOAD_NETWORK_HEADER = 1;
    public static final int NFT_PAYLOAD_TRANSPORT_HEADER = 2;
    public static final int NFT_PAYLOAD_INNER_HEADER = 3;
    public static final short NFTA_PAYLOAD_DREG = 1;
    public static final short NFTA_PAYLOAD_BASE = 2;
    public static final short NFTA_PAYLOAD_OFFSET = 3;
    public static final short NFTA_PAYLOAD_LEN = 4;

    // Comparison expression constants
    public static final int NFT_CMP_EQ = 0;
    public static final int NFT_CMP_NEQ = 1;
    public static final int NFT_CMP_LT = 2;
    public static final int NFT_CMP_LTE = 3;
    public static final int NFT_CMP_GT = 4;
    public static final int NFT_CMP_GTE = 5;
    public static final short NFTA_CMP_SREG = 1;
    public static final short NFTA_CMP_OP = 2;
    public static final short NFTA_CMP_DATA = 3;

    // Immediate expression constants
    public static final short NFTA_IMMEDIATE_DREG = 1;
    public static final short NFTA_IMMEDIATE_DATA = 2;

    // NAT expression constants
    public static final int NFT_NAT_SNAT = 0;
    public static final int NFT_NAT_DNAT = 1;
    public static final short NFTA_NAT_TYPE = 1;
    public static final short NFTA_NAT_FAMILY = 2;
    public static final short NFTA_NAT_REG_ADDR_MIN = 3;
    public static final short NFTA_NAT_REG_ADDR_MAX = 4;
    public static final short NFTA_NAT_REG_PROTO_MIN = 5;
    public static final short NFTA_NAT_REG_PROTO_MAX = 6;
    public static final short NFTA_NAT_FLAGS = 7;

    // Netlink flags
    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;
    public static final short NLM_F_DUMP = 0x0300;
    public static final short NLM_F_CREATE = 0x0400;
    public static final short NLM_F_EXCL = 0x0200;
    public static final short NLM_F_APPEND = (short) 0x0800;

    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);

    /** Base-chain hook attachment specification encoded inside nested {@link #NFTA_CHAIN_HOOK}. */
    public record ChainHook(int hookNum, int priority, String device) {}

    /** Single expression element encoded inside nested {@link #NFTA_RULE_EXPRESSIONS}. */
    public record RuleExpression(
        String name,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> dataConfigurer
    ) {
        public RuleExpression(String name) {
            this(name, null);
        }

        /** Builds a {@code payload} expression loading {@code len} packet bytes into {@code dreg}. */
        public static RuleExpression payload(int dreg, int base, int offset, int len) {
            return new RuleExpression("payload", data -> data
                .attrBeInt(NFTA_PAYLOAD_DREG, dreg)
                .attrBeInt(NFTA_PAYLOAD_BASE, base)
                .attrBeInt(NFTA_PAYLOAD_OFFSET, offset)
                .attrBeInt(NFTA_PAYLOAD_LEN, len)
            );
        }

        /** Builds a {@code cmp} expression comparing register {@code sreg} against {@code value}. */
        public static RuleExpression cmp(int sreg, int op, byte[] value) {
            byte[] copy = value == null ? new byte[0] : Arrays.copyOf(value, value.length);
            return new RuleExpression("cmp", data -> data
                .attrBeInt(NFTA_CMP_SREG, sreg)
                .attrBeInt(NFTA_CMP_OP, op)
                .attrNested(NFTA_CMP_DATA, d -> d.attrBytes(NFTA_DATA_VALUE, copy))
            );
        }

        /** Builds an {@code immediate} verdict expression (e.g., {@code NF_DROP}, {@code NF_ACCEPT}, {@code NFT_JUMP}). */
        public static RuleExpression verdict(int verdictCode, String targetChain) {
            return new RuleExpression("immediate", data -> data
                .attrBeInt(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)
                .attrNested(NFTA_IMMEDIATE_DATA, d -> d.attrNested(NFTA_DATA_VERDICT, v -> {
                    v.attrBeInt(NFTA_VERDICT_CODE, verdictCode);
                    if (targetChain != null && !targetChain.isBlank()) {
                        v.attrString(NFTA_VERDICT_CHAIN, targetChain);
                    }
                }))
            );
        }

        /** Builds an {@code immediate} expression loading raw {@code value} bytes into {@code dreg}. */
        public static RuleExpression immediateData(int dreg, byte[] value) {
            byte[] copy = value == null ? new byte[0] : Arrays.copyOf(value, value.length);
            return new RuleExpression("immediate", data -> data
                .attrBeInt(NFTA_IMMEDIATE_DREG, dreg)
                .attrNested(NFTA_IMMEDIATE_DATA, d -> d.attrBytes(NFTA_DATA_VALUE, copy))
            );
        }

        /** Builds an inline {@code counter} expression initialized with packet and byte counts. */
        public static RuleExpression counter(long initialPackets, long initialBytes) {
            return new RuleExpression("counter", data -> data
                .attrBeLong(NFTA_COUNTER_PACKETS, initialPackets)
                .attrBeLong(NFTA_COUNTER_BYTES, initialBytes)
            );
        }

        /** Builds a {@code nat} expression ({@link #NFT_NAT_SNAT} or {@link #NFT_NAT_DNAT}). */
        public static RuleExpression nat(
            int natType,
            int family,
            int regAddrMin,
            int regAddrMax,
            int regProtoMin,
            int regProtoMax,
            int flags
        ) {
            return new RuleExpression("nat", data -> {
                data.attrBeInt(NFTA_NAT_TYPE, natType);
                data.attrBeInt(NFTA_NAT_FAMILY, family);
                if (regAddrMin > 0) data.attrBeInt(NFTA_NAT_REG_ADDR_MIN, regAddrMin);
                if (regAddrMax > 0) data.attrBeInt(NFTA_NAT_REG_ADDR_MAX, regAddrMax);
                if (regProtoMin > 0) data.attrBeInt(NFTA_NAT_REG_PROTO_MIN, regProtoMin);
                if (regProtoMax > 0) data.attrBeInt(NFTA_NAT_REG_PROTO_MAX, regProtoMax);
                if (flags != 0) data.attrBeInt(NFTA_NAT_FLAGS, flags);
            });
        }
    }

    /** Set element entry for {@code NFT_MSG_NEWSETELEM} / {@code DELSETELEM} / {@code GETSETELEM}. */
    public record SetElement(byte[] key, byte[] data, int flags, long timeoutMs) {
        public SetElement {
            key = key == null ? new byte[0] : Arrays.copyOf(key, key.length);
            data = data == null ? new byte[0] : Arrays.copyOf(data, data.length);
        }

        public SetElement(byte[] key) {
            this(key, new byte[0], 0, 0L);
        }

        public byte[] key() {
            return Arrays.copyOf(key, key.length);
        }

        public byte[] data() {
            return Arrays.copyOf(data, data.length);
        }
    }

    /** Decoded {@code NFT_MSG_NEWOBJ} / {@code NFT_MSG_GETOBJ} stateful object entry (including counter metrics). */
    public record ObjectInfo(
        byte family,
        String table,
        String name,
        int type,
        long handle,
        int use,
        long counterPackets,
        long counterBytes
    ) {}

    /** Decoded {@code NFT_MSG_NEWFLOWTABLE} / {@code NFT_MSG_GETFLOWTABLE} entry. */
    public record FlowtableInfo(
        byte family,
        String table,
        String name,
        long handle,
        int hookNum,
        int priority,
        int flags,
        int use,
        List<String> devices
    ) {}

    /** Decoded {@code NFT_MSG_NEWGEN} / {@code NFT_MSG_GETGEN} ruleset generation metadata. */
    public record GenerationInfo(int generationId, int procPid, String procName) {}

    /** Decoded {@code NFT_MSG_NEWTABLE} / {@code NFT_MSG_GETTABLE} table metadata. */
    public record TableInfo(byte family, String name, int flags, int use, long handle) {}

    /** Decoded {@code NFT_MSG_NEWCHAIN} / {@code NFT_MSG_GETCHAIN} chain metadata. */
    public record ChainInfo(
        byte family,
        String table,
        String name,
        long handle,
        String type,
        Integer hookNum,
        Integer priority,
        Integer policy,
        int use
    ) {}

    /** Decoded {@code NFT_MSG_NEWRULE} / {@code NFT_MSG_GETRULE} rule metadata. */
    public record RuleInfo(
        byte family,
        String table,
        String chain,
        long handle,
        List<String> expressionNames
    ) {}

    /** Decoded {@code NFT_MSG_NEWSET} / {@code NFT_MSG_GETSET} set metadata. */
    public record SetInfo(
        byte family,
        String table,
        String name,
        int flags,
        int keyType,
        int keyLen,
        long handle
    ) {}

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

    // =========================================================================
    // Atomic Batch Framing (NFNL_MSG_BATCH_BEGIN / NFNL_MSG_BATCH_END)
    // =========================================================================

    /**
     * Builds an {@code NFNL_MSG_BATCH_BEGIN} control message for {@link #NFNL_SUBSYS_NFTABLES}.
     */
    public Result<MemorySegment, String> buildBatchBegin(Arena targetArena) {
        return buildBatchBegin(sequence.getAndIncrement(), targetArena);
    }

    private Result<MemorySegment, String> buildBatchBegin(int seq, Arena targetArena) {
        return NetlinkMessageBuilder.create(NFNL_MSG_BATCH_BEGIN)
            .flags(NLM_F_REQUEST)
            .sequence(seq)
            .portId(0)
            .nfgenHeader(NFPROTO_UNSPEC, NetlinkLayouts.NFNETLINK_V0, (short) NFNL_SUBSYS_NFTABLES)
            .build(targetArena);
    }

    /**
     * Builds an {@code NFNL_MSG_BATCH_END} control message for {@link #NFNL_SUBSYS_NFTABLES}
     * requesting a kernel ACK once the atomic batch commits.
     */
    public Result<MemorySegment, String> buildBatchEnd(Arena targetArena) {
        return buildBatchEnd(sequence.getAndIncrement(), targetArena);
    }

    private Result<MemorySegment, String> buildBatchEnd(int seq, Arena targetArena) {
        return NetlinkMessageBuilder.create(NFNL_MSG_BATCH_END)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(seq)
            .portId(0)
            .nfgenHeader(NFPROTO_UNSPEC, NetlinkLayouts.NFNETLINK_V0, (short) NFNL_SUBSYS_NFTABLES)
            .build(targetArena);
    }

    record PreparedBatch(MemorySegment buffer, int beginSeq, int endSeq) { }

    /**
     * Wraps one or more {@code nf_tables} mutation messages inside an atomic
     * {@code NFNL_MSG_BATCH_BEGIN ... NFNL_MSG_BATCH_END} transaction buffer.
     */
    public Result<MemorySegment, String> buildBatch(Arena targetArena, List<MemorySegment> operations) {
        return prepareBatch(targetArena, operations).map(PreparedBatch::buffer);
    }

    Result<PreparedBatch, String> prepareBatch(Arena targetArena, List<MemorySegment> operations) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (operations == null || operations.isEmpty()) {
            return Result.failure("Batch operations list must not be null or empty");
        }
        Result<Set<Integer>, String> opSeqRes = collectOperationSequences(operations);
        if (opSeqRes instanceof Result.Failure<Set<Integer>, String>(var err)) {
            return Result.failure(err);
        }
        Set<Integer> excluded = opSeqRes.getOrThrow();
        int beginSeq = allocateDistinctSequence(excluded);
        excluded.add(beginSeq);
        int endSeq = allocateDistinctSequence(excluded);
        Result<MemorySegment, String> batchRes = buildBatchInternal(targetArena, operations, beginSeq, endSeq);
        if (batchRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return Result.success(new PreparedBatch(batchRes.getOrThrow(), beginSeq, endSeq));
    }

    private int allocateDistinctSequence(Set<Integer> excluded) {
        int candidate = sequence.getAndIncrement();
        while (excluded.contains(candidate)) {
            candidate = sequence.getAndIncrement();
        }
        return candidate;
    }

    private static Result<Set<Integer>, String> collectOperationSequences(List<MemorySegment> operations) {
        Set<Integer> usedSequences = new HashSet<>();
        long hdrSize = NetlinkLayouts.NLMSG_HDRLEN;
        for (MemorySegment op : operations) {
            if (op == null || op.equals(MemorySegment.NULL) || op.byteSize() < hdrSize) {
                return Result.failure("Each message in batch must be at least " + hdrSize + " bytes");
            }
            long totalLen = op.byteSize();
            long offset = 0L;
            while (offset < totalLen) {
                long remaining = totalLen - offset;
                if (remaining < hdrSize) {
                    return Result.failure("Truncated Netlink message header in batch operation at offset " + offset);
                }
                int msgLen = op.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_LEN_OFFSET);
                if (msgLen < hdrSize || msgLen > remaining) {
                    return Result.failure(
                        "Invalid nlmsg_len (" + msgLen + ") in batch operation at offset " + offset
                    );
                }
                int msgSeq = op.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_SEQ_OFFSET);
                usedSequences.add(msgSeq);
                long alignedStep = NetlinkLayouts.align4((long) msgLen);
                if (alignedStep >= remaining) {
                    break;
                }
                offset += alignedStep;
            }
        }
        return Result.success(usedSequences);
    }

    private Result<MemorySegment, String> buildBatchInternal(
        Arena targetArena,
        List<MemorySegment> operations,
        int beginSeq,
        int endSeq
    ) {
        Result<MemorySegment, String> beginRes = buildBatchBegin(beginSeq, targetArena);
        if (beginRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        Result<MemorySegment, String> endRes = buildBatchEnd(endSeq, targetArena);
        if (endRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        List<MemorySegment> all = new ArrayList<>(operations.size() + 2);
        all.add(beginRes.getOrThrow());
        all.addAll(operations);
        all.add(endRes.getOrThrow());
        return NetlinkMessageBuilder.concat(targetArena, all);
    }

    /**
     * Wraps {@code operations} in an atomic {@code NFNL_MSG_BATCH_BEGIN}/{@code END} transaction,
     * transmits the batch to the kernel, and awaits the {@code NLMSG_ERROR} ACK.
     */
    public Result<Void, String> executeBatch(List<MemorySegment> operations) {
        if (operations == null || operations.isEmpty()) {
            return Result.failure("Batch operations list must not be null or empty");
        }
        try (Arena batchArena = Arena.ofConfined()) {
            Result<PreparedBatch, String> batchRes = prepareBatch(batchArena, operations);
            if (batchRes instanceof Result.Failure<PreparedBatch, String>(var err)) {
                return Result.failure(err);
            }
            PreparedBatch prepared = batchRes.getOrThrow();
            if (socket == null) {
                return Result.success(null);
            }
            Result<Long, String> sendRes = socket.send(prepared.buffer());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            return socket.awaitAck(prepared.endSeq(), DEFAULT_ACK_TIMEOUT_MS);
        }
    }

    private Result<Void, String> executeSingleBatchedMutation(
        java.util.function.Function<Arena, Result<MemorySegment, String>> messageFactory
    ) {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> msgRes = messageFactory.apply(arena);
            if (msgRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            return executeBatch(List.of(msgRes.getOrThrow()));
        }
    }

    // =========================================================================
    // Tables CRUD & Parser
    // =========================================================================

    public Result<MemorySegment, String> buildCreateTableRequest(byte family, String tableName, Arena targetArena) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWTABLE))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_TABLE_NAME, tableName)
            .build(targetArena);
    }

    /**
     * Creates an {@code nf_tables} table inside an atomic batch and awaits the kernel ACK.
     */
    public Result<Void, String> createTable(byte family, String tableName) {
        return executeSingleBatchedMutation(arena -> buildCreateTableRequest(family, tableName, arena));
    }

    public Result<MemorySegment, String> buildGetTablesRequest(byte family, Arena targetArena) {
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETTABLE))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .build(targetArena);
    }

    public Result<MemorySegment, String> buildGetTableRequest(byte family, String tableName, Arena targetArena) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETTABLE))
            .flags(NLM_F_REQUEST)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_TABLE_NAME, tableName)
            .build(targetArena);
    }

    public Result<MemorySegment, String> buildDeleteTableRequest(byte family, String tableName, Arena targetArena) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELTABLE))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_TABLE_NAME, tableName)
            .build(targetArena);
    }

    public Result<Void, String> deleteTable(byte family, String tableName) {
        return executeSingleBatchedMutation(arena -> buildDeleteTableRequest(family, tableName, arena));
    }

    public Result<List<TableInfo>, String> listTables(byte family) {
        return dumpAndCollect(arena -> buildGetTablesRequest(family, arena), NftablesManager::parseTables);
    }

    public static Result<List<TableInfo>, String> parseTables(MemorySegment buffer, long bytesRead) {
        List<TableInfo> tables = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            String name = "";
            int flags = 0;
            int use = 0;
            long handle = 0L;
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_TABLE_NAME -> name = attr.asCString();
                    case NFTA_TABLE_FLAGS -> {
                        if (attr.value().byteSize() >= Integer.BYTES) flags = attr.asBeInt();
                    }
                    case NFTA_TABLE_USE -> {
                        if (attr.value().byteSize() >= Integer.BYTES) use = attr.asBeInt();
                    }
                    case NFTA_TABLE_HANDLE -> {
                        if (attr.value().byteSize() >= Long.BYTES) handle = attr.asBeLong();
                    }
                    default -> {
                    }
                }
            }
            if (!name.isEmpty()) {
                tables.add(new TableInfo(family, name, flags, use, handle));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(tables));
    }

    // =========================================================================
    // Chains CRUD & Parser
    // =========================================================================

    public Result<MemorySegment, String> buildCreateChainRequest(
        byte family,
        String tableName,
        String chainName,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (chainName == null || chainName.isBlank()) {
            return Result.failure("Chain name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWCHAIN))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_CHAIN_TABLE, tableName)
            .attrString(NFTA_CHAIN_NAME, chainName)
            .build(targetArena);
    }

    public Result<MemorySegment, String> buildCreateBaseChainRequest(
        byte family,
        String tableName,
        String chainName,
        String chainType,
        ChainHook hook,
        int policy,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (chainName == null || chainName.isBlank()) {
            return Result.failure("Chain name must not be blank");
        }
        if (chainType == null || chainType.isBlank()) {
            return Result.failure("Chain type must not be blank (e.g. 'filter', 'nat', 'route')");
        }
        if (hook == null) {
            return Result.failure("ChainHook must not be null for a base chain");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWCHAIN))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_CHAIN_TABLE, tableName)
            .attrString(NFTA_CHAIN_NAME, chainName)
            .attrString(NFTA_CHAIN_TYPE, chainType)
            .attrBeInt(NFTA_CHAIN_POLICY, policy)
            .attrNested(NFTA_CHAIN_HOOK, h -> {
                h.attrBeInt(NFTA_HOOK_HOOKNUM, hook.hookNum());
                h.attrBeInt(NFTA_HOOK_PRIORITY, hook.priority());
                if (hook.device() != null && !hook.device().isBlank()) {
                    h.attrString(NFTA_HOOK_DEV, hook.device());
                }
            })
            .build(targetArena);
    }

    public Result<Void, String> createChain(byte family, String tableName, String chainName) {
        return executeSingleBatchedMutation(arena -> buildCreateChainRequest(family, tableName, chainName, arena));
    }

    public Result<Void, String> createBaseChain(
        byte family,
        String tableName,
        String chainName,
        String chainType,
        ChainHook hook,
        int policy
    ) {
        return executeSingleBatchedMutation(
            arena -> buildCreateBaseChainRequest(family, tableName, chainName, chainType, hook, policy, arena)
        );
    }

    public Result<MemorySegment, String> buildGetChainsRequest(byte family, String tableName, Arena targetArena) {
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETCHAIN))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0);
        if (tableName != null && !tableName.isBlank()) {
            builder.attrString(NFTA_CHAIN_TABLE, tableName);
        }
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildDeleteChainRequest(
        byte family,
        String tableName,
        String chainName,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (chainName == null || chainName.isBlank()) {
            return Result.failure("Chain name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELCHAIN))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_CHAIN_TABLE, tableName)
            .attrString(NFTA_CHAIN_NAME, chainName)
            .build(targetArena);
    }

    public Result<Void, String> deleteChain(byte family, String tableName, String chainName) {
        return executeSingleBatchedMutation(arena -> buildDeleteChainRequest(family, tableName, chainName, arena));
    }

    public Result<List<ChainInfo>, String> listChains(byte family, String tableName) {
        return dumpAndCollect(arena -> buildGetChainsRequest(family, tableName, arena), NftablesManager::parseChains)
            .map(chains -> filterChainsByTable(chains, tableName));
    }

    static List<ChainInfo> filterChainsByTable(List<ChainInfo> chains, String tableName) {
        if (tableName == null || tableName.isBlank()) {
            return chains;
        }
        return chains.stream()
            .filter(chain -> tableName.equals(chain.table()))
            .toList();
    }

    public static Result<List<ChainInfo>, String> parseChains(MemorySegment buffer, long bytesRead) {
        List<ChainInfo> chains = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            String table = "";
            String name = "";
            long handle = 0L;
            String type = null;
            Integer hookNum = null;
            Integer priority = null;
            Integer policy = null;
            int use = 0;
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_CHAIN_TABLE -> table = attr.asCString();
                    case NFTA_CHAIN_NAME -> name = attr.asCString();
                    case NFTA_CHAIN_HANDLE -> {
                        if (attr.value().byteSize() >= Long.BYTES) handle = attr.asBeLong();
                    }
                    case NFTA_CHAIN_TYPE -> type = attr.asCString();
                    case NFTA_CHAIN_POLICY -> {
                        if (attr.value().byteSize() >= Integer.BYTES) policy = attr.asBeInt();
                    }
                    case NFTA_CHAIN_USE -> {
                        if (attr.value().byteSize() >= Integer.BYTES) use = attr.asBeInt();
                    }
                    case NFTA_CHAIN_HOOK -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> hookAttrs = attr.parseNested();
                        if (hookAttrs instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return err;
                        }
                        for (NetlinkMessageParser.TlvAttribute ha : hookAttrs.getOrThrow()) {
                            if (ha.maskedType() == NFTA_HOOK_HOOKNUM && ha.value().byteSize() >= Integer.BYTES) {
                                hookNum = ha.asBeInt();
                            } else if (ha.maskedType() == NFTA_HOOK_PRIORITY && ha.value().byteSize() >= Integer.BYTES) {
                                priority = ha.asBeInt();
                            }
                        }
                    }
                    default -> {
                    }
                }
            }
            if (!name.isEmpty()) {
                chains.add(new ChainInfo(family, table, name, handle, type, hookNum, priority, policy, use));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(chains));
    }

    // =========================================================================
    // Rules CRUD & Parser
    // =========================================================================

    public Result<MemorySegment, String> buildAddRuleRequest(
        byte family,
        String tableName,
        String chainName,
        List<RuleExpression> expressions,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (chainName == null || chainName.isBlank()) {
            return Result.failure("Chain name must not be blank");
        }
        if (expressions == null || expressions.isEmpty()) {
            return Result.failure("Rule expressions must not be null or empty");
        }
        for (RuleExpression expr : expressions) {
            if (expr == null || expr.name() == null || expr.name().isBlank()) {
                return Result.failure("Rule expression name must not be blank");
            }
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_RULE_TABLE, tableName)
            .attrString(NFTA_RULE_CHAIN, chainName)
            .attrNested(NFTA_RULE_EXPRESSIONS, list -> {
                for (RuleExpression expr : expressions) {
                    list.attrNested(NFTA_LIST_ELEM, elem -> {
                        elem.attrString(NFTA_EXPR_NAME, expr.name());
                        if (expr.dataConfigurer() != null) {
                            elem.attrNested(NFTA_EXPR_DATA, expr.dataConfigurer());
                        }
                    });
                }
            })
            .build(targetArena);
    }

    public Result<Void, String> addRule(
        byte family,
        String tableName,
        String chainName,
        List<RuleExpression> expressions
    ) {
        return executeSingleBatchedMutation(
            arena -> buildAddRuleRequest(family, tableName, chainName, expressions, arena)
        );
    }

    public Result<MemorySegment, String> buildGetRulesRequest(
        byte family,
        String tableName,
        String chainName,
        Arena targetArena
    ) {
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETRULE))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0);
        if (tableName != null && !tableName.isBlank()) {
            builder.attrString(NFTA_RULE_TABLE, tableName);
        }
        if (chainName != null && !chainName.isBlank()) {
            builder.attrString(NFTA_RULE_CHAIN, chainName);
        }
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildDeleteRuleRequest(
        byte family,
        String tableName,
        String chainName,
        long ruleHandle,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (chainName == null || chainName.isBlank()) {
            return Result.failure("Chain name must not be blank");
        }
        if (ruleHandle <= 0L) {
            return Result.failure("Rule handle must be positive: " + ruleHandle);
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELRULE))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_RULE_TABLE, tableName)
            .attrString(NFTA_RULE_CHAIN, chainName)
            .attrBeLong(NFTA_RULE_HANDLE, ruleHandle)
            .build(targetArena);
    }

    public Result<Void, String> deleteRule(byte family, String tableName, String chainName, long ruleHandle) {
        return executeSingleBatchedMutation(
            arena -> buildDeleteRuleRequest(family, tableName, chainName, ruleHandle, arena)
        );
    }

    public Result<List<RuleInfo>, String> listRules(byte family, String tableName, String chainName) {
        return dumpAndCollect(
            arena -> buildGetRulesRequest(family, tableName, chainName, arena),
            NftablesManager::parseRules
        );
    }

    public static Result<List<RuleInfo>, String> parseRules(MemorySegment buffer, long bytesRead) {
        List<RuleInfo> rules = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            String table = "";
            String chain = "";
            long handle = 0L;
            List<String> exprNames = new ArrayList<>();
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_RULE_TABLE -> table = attr.asCString();
                    case NFTA_RULE_CHAIN -> chain = attr.asCString();
                    case NFTA_RULE_HANDLE -> {
                        if (attr.value().byteSize() >= Long.BYTES) handle = attr.asBeLong();
                    }
                    case NFTA_RULE_EXPRESSIONS -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> listElems = attr.parseNested();
                        if (listElems instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return err;
                        }
                        for (NetlinkMessageParser.TlvAttribute elem : listElems.getOrThrow()) {
                            Result<List<NetlinkMessageParser.TlvAttribute>, String> fields = elem.parseNested();
                            if (fields instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                                return err;
                            }
                            for (NetlinkMessageParser.TlvAttribute f : fields.getOrThrow()) {
                                if (f.maskedType() == NFTA_EXPR_NAME) {
                                    exprNames.add(f.asCString());
                                }
                            }
                        }
                    }
                    default -> {
                    }
                }
            }
            if (!table.isEmpty() || !chain.isEmpty()) {
                rules.add(new RuleInfo(family, table, chain, handle, Collections.unmodifiableList(exprNames)));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(rules));
    }

    // =========================================================================
    // Sets CRUD & Parser
    // =========================================================================

    public Result<MemorySegment, String> buildCreateSetRequest(
        byte family,
        String tableName,
        String setName,
        int keyType,
        int keyLen,
        int flags,
        int setId,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (setName == null || setName.isBlank()) {
            return Result.failure("Set name must not be blank");
        }
        if (keyLen <= 0) {
            return Result.failure("Set key length must be positive: " + keyLen);
        }
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWSET))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_SET_TABLE, tableName)
            .attrString(NFTA_SET_NAME, setName)
            .attrBeInt(NFTA_SET_KEY_TYPE, keyType)
            .attrBeInt(NFTA_SET_KEY_LEN, keyLen)
            .attrBeInt(NFTA_SET_ID, setId);
        if (flags != 0) {
            builder.attrBeInt(NFTA_SET_FLAGS, flags);
        }
        return builder.build(targetArena);
    }

    public Result<Void, String> createSet(
        byte family,
        String tableName,
        String setName,
        int keyType,
        int keyLen,
        int flags,
        int setId
    ) {
        return executeSingleBatchedMutation(
            arena -> buildCreateSetRequest(family, tableName, setName, keyType, keyLen, flags, setId, arena)
        );
    }

    public Result<MemorySegment, String> buildGetSetsRequest(byte family, String tableName, Arena targetArena) {
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETSET))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0);
        if (tableName != null && !tableName.isBlank()) {
            builder.attrString(NFTA_SET_TABLE, tableName);
        }
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildDeleteSetRequest(
        byte family,
        String tableName,
        String setName,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (setName == null || setName.isBlank()) {
            return Result.failure("Set name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELSET))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_SET_TABLE, tableName)
            .attrString(NFTA_SET_NAME, setName)
            .build(targetArena);
    }

    public Result<Void, String> deleteSet(byte family, String tableName, String setName) {
        return executeSingleBatchedMutation(arena -> buildDeleteSetRequest(family, tableName, setName, arena));
    }

    public Result<List<SetInfo>, String> listSets(byte family, String tableName) {
        return dumpAndCollect(arena -> buildGetSetsRequest(family, tableName, arena), NftablesManager::parseSets);
    }

    public static Result<List<SetInfo>, String> parseSets(MemorySegment buffer, long bytesRead) {
        List<SetInfo> sets = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            String table = "";
            String name = "";
            int flags = 0;
            int keyType = 0;
            int keyLen = 0;
            long handle = 0L;
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_SET_TABLE -> table = attr.asCString();
                    case NFTA_SET_NAME -> name = attr.asCString();
                    case NFTA_SET_FLAGS -> {
                        if (attr.value().byteSize() >= Integer.BYTES) flags = attr.asBeInt();
                    }
                    case NFTA_SET_KEY_TYPE -> {
                        if (attr.value().byteSize() >= Integer.BYTES) keyType = attr.asBeInt();
                    }
                    case NFTA_SET_KEY_LEN -> {
                        if (attr.value().byteSize() >= Integer.BYTES) keyLen = attr.asBeInt();
                    }
                    case NFTA_SET_HANDLE -> {
                        if (attr.value().byteSize() >= Long.BYTES) handle = attr.asBeLong();
                    }
                    default -> {
                    }
                }
            }
            if (!name.isEmpty()) {
                sets.add(new SetInfo(family, table, name, flags, keyType, keyLen, handle));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(sets));
    }

    // =========================================================================
    // Set Elements CRUD & Parser (NFT_MSG_NEWSETELEM / GETSETELEM / DELSETELEM)
    // =========================================================================

    public Result<MemorySegment, String> buildAddSetElementsRequest(
        byte family,
        String tableName,
        String setName,
        List<SetElement> elements,
        Arena targetArena
    ) {
        return buildSetElementsMutationRequest(
            NFT_MSG_NEWSETELEM,
            (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE),
            family,
            tableName,
            setName,
            elements,
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteSetElementsRequest(
        byte family,
        String tableName,
        String setName,
        List<SetElement> elements,
        Arena targetArena
    ) {
        return buildSetElementsMutationRequest(
            NFT_MSG_DELSETELEM,
            (short) (NLM_F_REQUEST | NLM_F_ACK),
            family,
            tableName,
            setName,
            elements,
            targetArena
        );
    }

    private Result<MemorySegment, String> buildSetElementsMutationRequest(
        int cmd,
        short flags,
        byte family,
        String tableName,
        String setName,
        List<SetElement> elements,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (setName == null || setName.isBlank()) {
            return Result.failure("Set name must not be blank");
        }
        if (elements == null || elements.isEmpty()) {
            return Result.failure("Set elements list must not be null or empty");
        }
        for (SetElement elem : elements) {
            if (elem == null || elem.key().length == 0) {
                return Result.failure("Each set element must have a non-empty key");
            }
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, cmd))
            .flags(flags)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_SET_ELEM_LIST_TABLE, tableName)
            .attrString(NFTA_SET_ELEM_LIST_SET, setName)
            .attrNested(NFTA_SET_ELEM_LIST_ELEMENTS, list -> {
                for (SetElement elem : elements) {
                    list.attrNested(NFTA_LIST_ELEM, e -> {
                        e.attrNested(NFTA_SET_ELEM_KEY, k -> k.attrBytes(NFTA_DATA_VALUE, elem.key()));
                        byte[] val = elem.data();
                        if (val.length > 0) {
                            e.attrNested(NFTA_SET_ELEM_DATA, d -> d.attrBytes(NFTA_DATA_VALUE, val));
                        }
                        if (elem.flags() != 0) {
                            e.attrBeInt(NFTA_SET_ELEM_FLAGS, elem.flags());
                        }
                        if (elem.timeoutMs() > 0L) {
                            e.attrBeLong(NFTA_SET_ELEM_TIMEOUT, elem.timeoutMs());
                        }
                    });
                }
            })
            .build(targetArena);
    }

    public Result<Void, String> addSetElements(
        byte family,
        String tableName,
        String setName,
        List<SetElement> elements
    ) {
        return executeSingleBatchedMutation(
            arena -> buildAddSetElementsRequest(family, tableName, setName, elements, arena)
        );
    }

    public Result<Void, String> deleteSetElements(
        byte family,
        String tableName,
        String setName,
        List<SetElement> elements
    ) {
        return executeSingleBatchedMutation(
            arena -> buildDeleteSetElementsRequest(family, tableName, setName, elements, arena)
        );
    }

    public Result<MemorySegment, String> buildGetSetElementsRequest(
        byte family,
        String tableName,
        String setName,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (setName == null || setName.isBlank()) {
            return Result.failure("Set name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETSETELEM))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_SET_ELEM_LIST_TABLE, tableName)
            .attrString(NFTA_SET_ELEM_LIST_SET, setName)
            .build(targetArena);
    }

    public Result<List<SetElement>, String> listSetElements(byte family, String tableName, String setName) {
        return dumpAndCollect(
            arena -> buildGetSetElementsRequest(family, tableName, setName, arena),
            NftablesManager::parseSetElements
        );
    }

    public static Result<List<SetElement>, String> parseSetElements(MemorySegment buffer, long bytesRead) {
        List<SetElement> elements = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                if (attr.maskedType() != NFTA_SET_ELEM_LIST_ELEMENTS) {
                    continue;
                }
                Result<List<NetlinkMessageParser.TlvAttribute>, String> listRes = attr.parseNested();
                if (listRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute item : listRes.getOrThrow()) {
                    Result<List<NetlinkMessageParser.TlvAttribute>, String> fieldsRes = item.parseNested();
                    if (fieldsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                        return err;
                    }
                    byte[] key = new byte[0];
                    byte[] data = new byte[0];
                    int flags = 0;
                    long timeout = 0L;
                    for (NetlinkMessageParser.TlvAttribute f : fieldsRes.getOrThrow()) {
                        switch (f.maskedType()) {
                            case NFTA_SET_ELEM_KEY -> {
                                Result<byte[], String> keyRes = extractNftDataValue(f);
                                if (keyRes instanceof Result.Failure<byte[], String>(var err)) {
                                    return err;
                                }
                                key = keyRes.getOrThrow();
                            }
                            case NFTA_SET_ELEM_DATA -> {
                                Result<byte[], String> dataRes = extractNftDataValue(f);
                                if (dataRes instanceof Result.Failure<byte[], String>(var err)) {
                                    return err;
                                }
                                data = dataRes.getOrThrow();
                            }
                            case NFTA_SET_ELEM_FLAGS -> {
                                if (f.value().byteSize() >= Integer.BYTES) flags = f.asBeInt();
                            }
                            case NFTA_SET_ELEM_TIMEOUT -> {
                                if (f.value().byteSize() >= Long.BYTES) timeout = f.asBeLong();
                            }
                            default -> {
                            }
                        }
                    }
                    if (key.length > 0) {
                        elements.add(new SetElement(key, data, flags, timeout));
                    }
                }
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(elements));
    }

    private static Result<byte[], String> extractNftDataValue(NetlinkMessageParser.TlvAttribute container) {
        Result<List<NetlinkMessageParser.TlvAttribute>, String> nested = container.parseNested();
        if (nested instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
            return Result.failure(err);
        }
        for (NetlinkMessageParser.TlvAttribute attr : nested.getOrThrow()) {
            if (attr.maskedType() == NFTA_DATA_VALUE) {
                return Result.success(attr.asBytes());
            }
        }
        return Result.success(new byte[0]);
    }

    // =========================================================================
    // Named Stateful Objects & Counters (NFT_MSG_NEWOBJ / GETOBJ / DELOBJ)
    // =========================================================================

    public Result<MemorySegment, String> buildCreateObjectRequest(
        byte family,
        String tableName,
        String objectName,
        int objectType,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> dataConfigurer,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (objectName == null || objectName.isBlank()) {
            return Result.failure("Object name must not be blank");
        }
        if (objectType <= 0) {
            return Result.failure("Object type must be positive: " + objectType);
        }
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWOBJ))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_OBJ_TABLE, tableName)
            .attrString(NFTA_OBJ_NAME, objectName)
            .attrBeInt(NFTA_OBJ_TYPE, objectType);
        if (dataConfigurer != null) {
            builder.attrNested(NFTA_OBJ_DATA, dataConfigurer);
        }
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildCreateCounterObjectRequest(
        byte family,
        String tableName,
        String counterName,
        long initialPackets,
        long initialBytes,
        Arena targetArena
    ) {
        return buildCreateObjectRequest(
            family,
            tableName,
            counterName,
            NFT_OBJECT_COUNTER,
            data -> data
                .attrBeLong(NFTA_COUNTER_PACKETS, initialPackets)
                .attrBeLong(NFTA_COUNTER_BYTES, initialBytes),
            targetArena
        );
    }

    public Result<Void, String> createCounterObject(
        byte family,
        String tableName,
        String counterName,
        long initialPackets,
        long initialBytes
    ) {
        return executeSingleBatchedMutation(
            arena -> buildCreateCounterObjectRequest(family, tableName, counterName, initialPackets, initialBytes, arena)
        );
    }

    public Result<MemorySegment, String> buildGetObjectsRequest(
        byte family,
        String tableName,
        int objectType,
        Arena targetArena
    ) {
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETOBJ))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0);
        if (tableName != null && !tableName.isBlank()) {
            builder.attrString(NFTA_OBJ_TABLE, tableName);
        }
        if (objectType > 0) {
            builder.attrBeInt(NFTA_OBJ_TYPE, objectType);
        }
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildDeleteObjectRequest(
        byte family,
        String tableName,
        String objectName,
        int objectType,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (objectName == null || objectName.isBlank()) {
            return Result.failure("Object name must not be blank");
        }
        if (objectType <= 0) {
            return Result.failure("Object type must be positive: " + objectType);
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELOBJ))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_OBJ_TABLE, tableName)
            .attrString(NFTA_OBJ_NAME, objectName)
            .attrBeInt(NFTA_OBJ_TYPE, objectType)
            .build(targetArena);
    }

    public Result<Void, String> deleteObject(byte family, String tableName, String objectName, int objectType) {
        return executeSingleBatchedMutation(
            arena -> buildDeleteObjectRequest(family, tableName, objectName, objectType, arena)
        );
    }

    public Result<List<ObjectInfo>, String> listObjects(byte family, String tableName, int objectType) {
        return dumpAndCollect(
            arena -> buildGetObjectsRequest(family, tableName, objectType, arena),
            NftablesManager::parseObjects
        );
    }

    public static Result<List<ObjectInfo>, String> parseObjects(MemorySegment buffer, long bytesRead) {
        List<ObjectInfo> objects = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            String table = "";
            String name = "";
            int type = 0;
            long handle = 0L;
            int use = 0;
            long packets = 0L;
            long bytes = 0L;
            NetlinkMessageParser.TlvAttribute dataAttr = null;
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_OBJ_TABLE -> table = attr.asCString();
                    case NFTA_OBJ_NAME -> name = attr.asCString();
                    case NFTA_OBJ_TYPE -> {
                        if (attr.value().byteSize() >= Integer.BYTES) type = attr.asBeInt();
                    }
                    case NFTA_OBJ_HANDLE -> {
                        if (attr.value().byteSize() >= Long.BYTES) handle = attr.asBeLong();
                    }
                    case NFTA_OBJ_USE -> {
                        if (attr.value().byteSize() >= Integer.BYTES) use = attr.asBeInt();
                    }
                    case NFTA_OBJ_DATA -> dataAttr = attr;
                    default -> {
                    }
                }
            }
            if (dataAttr != null && type == NFT_OBJECT_COUNTER) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> dataRes = dataAttr.parseNested();
                if (dataRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute d : dataRes.getOrThrow()) {
                    if (d.maskedType() == NFTA_COUNTER_PACKETS && d.value().byteSize() >= Long.BYTES) {
                        packets = d.asBeLong();
                    } else if (d.maskedType() == NFTA_COUNTER_BYTES && d.value().byteSize() >= Long.BYTES) {
                        bytes = d.asBeLong();
                    }
                }
            }
            if (!name.isEmpty()) {
                objects.add(new ObjectInfo(family, table, name, type, handle, use, packets, bytes));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(objects));
    }

    // =========================================================================
    // Flowtables CRUD & Parser (NFT_MSG_NEWFLOWTABLE / GETFLOWTABLE / DELFLOWTABLE)
    // =========================================================================

    public Result<MemorySegment, String> buildCreateFlowtableRequest(
        byte family,
        String tableName,
        String flowtableName,
        int hookNum,
        int priority,
        List<String> devices,
        int flags,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (flowtableName == null || flowtableName.isBlank()) {
            return Result.failure("Flowtable name must not be blank");
        }
        if (devices == null || devices.isEmpty()) {
            return Result.failure("Flowtable must specify at least one network device");
        }
        for (String dev : devices) {
            if (dev == null || dev.isBlank()) {
                return Result.failure("Flowtable device name must not be blank");
            }
        }
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(
                nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWFLOWTABLE))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_FLOWTABLE_TABLE, tableName)
            .attrString(NFTA_FLOWTABLE_NAME, flowtableName)
            .attrNested(NFTA_FLOWTABLE_HOOK, h -> {
                h.attrBeInt(NFTA_FLOWTABLE_HOOK_NUM, hookNum);
                h.attrBeInt(NFTA_FLOWTABLE_HOOK_PRIORITY, priority);
                h.attrNested(NFTA_FLOWTABLE_HOOK_DEVS, devs -> {
                    for (String dev : devices) {
                        devs.attrString(NFTA_DEVICE_NAME, dev);
                    }
                });
            });
        if (flags != 0) {
            builder.attrBeInt(NFTA_FLOWTABLE_FLAGS, flags);
        }
        return builder.build(targetArena);
    }

    public Result<Void, String> createFlowtable(
        byte family,
        String tableName,
        String flowtableName,
        int hookNum,
        int priority,
        List<String> devices,
        int flags
    ) {
        return executeSingleBatchedMutation(
            arena -> buildCreateFlowtableRequest(family, tableName, flowtableName, hookNum, priority, devices, flags, arena)
        );
    }

    public Result<MemorySegment, String> buildGetFlowtablesRequest(
        byte family,
        String tableName,
        Arena targetArena
    ) {
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(
                nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETFLOWTABLE))
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0);
        if (tableName != null && !tableName.isBlank()) {
            builder.attrString(NFTA_FLOWTABLE_TABLE, tableName);
        }
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildDeleteFlowtableRequest(
        byte family,
        String tableName,
        String flowtableName,
        Arena targetArena
    ) {
        if (tableName == null || tableName.isBlank()) {
            return Result.failure("Table name must not be blank");
        }
        if (flowtableName == null || flowtableName.isBlank()) {
            return Result.failure("Flowtable name must not be blank");
        }
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_DELFLOWTABLE))
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(family, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .attrString(NFTA_FLOWTABLE_TABLE, tableName)
            .attrString(NFTA_FLOWTABLE_NAME, flowtableName)
            .build(targetArena);
    }

    public Result<Void, String> deleteFlowtable(byte family, String tableName, String flowtableName) {
        return executeSingleBatchedMutation(
            arena -> buildDeleteFlowtableRequest(family, tableName, flowtableName, arena)
        );
    }

    public Result<List<FlowtableInfo>, String> listFlowtables(byte family, String tableName) {
        return dumpAndCollect(
            arena -> buildGetFlowtablesRequest(family, tableName, arena),
            NftablesManager::parseFlowtables
        );
    }

    public static Result<List<FlowtableInfo>, String> parseFlowtables(MemorySegment buffer, long bytesRead) {
        List<FlowtableInfo> flowtables = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            String table = "";
            String name = "";
            long handle = 0L;
            int hookNum = 0;
            int priority = 0;
            int flags = 0;
            int use = 0;
            List<String> devices = new ArrayList<>();
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_FLOWTABLE_TABLE -> table = attr.asCString();
                    case NFTA_FLOWTABLE_NAME -> name = attr.asCString();
                    case NFTA_FLOWTABLE_HANDLE -> {
                        if (attr.value().byteSize() >= Long.BYTES) handle = attr.asBeLong();
                    }
                    case NFTA_FLOWTABLE_FLAGS -> {
                        if (attr.value().byteSize() >= Integer.BYTES) flags = attr.asBeInt();
                    }
                    case NFTA_FLOWTABLE_USE -> {
                        if (attr.value().byteSize() >= Integer.BYTES) use = attr.asBeInt();
                    }
                    case NFTA_FLOWTABLE_HOOK -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> hookRes = attr.parseNested();
                        if (hookRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return err;
                        }
                        for (NetlinkMessageParser.TlvAttribute h : hookRes.getOrThrow()) {
                            switch (h.maskedType()) {
                                case NFTA_FLOWTABLE_HOOK_NUM -> {
                                    if (h.value().byteSize() >= Integer.BYTES) hookNum = h.asBeInt();
                                }
                                case NFTA_FLOWTABLE_HOOK_PRIORITY -> {
                                    if (h.value().byteSize() >= Integer.BYTES) priority = h.asBeInt();
                                }
                                case NFTA_FLOWTABLE_HOOK_DEVS -> {
                                    Result<List<NetlinkMessageParser.TlvAttribute>, String> devRes = h.parseNested();
                                    if (devRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                                        return err;
                                    }
                                    for (NetlinkMessageParser.TlvAttribute d : devRes.getOrThrow()) {
                                        if (d.maskedType() == NFTA_DEVICE_NAME) {
                                            devices.add(d.asCString());
                                        }
                                    }
                                }
                                default -> {
                                }
                            }
                        }
                    }
                    default -> {
                    }
                }
            }
            if (!name.isEmpty()) {
                flowtables.add(new FlowtableInfo(
                    family, table, name, handle, hookNum, priority, flags, use, Collections.unmodifiableList(devices)
                ));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(flowtables));
    }

    // =========================================================================
    // Generation ID (NFT_MSG_GETGEN)
    // =========================================================================

    public Result<MemorySegment, String> buildGetGenerationRequest(Arena targetArena) {
        return NetlinkMessageBuilder.create(nftMsgType(NFNL_SUBSYS_NFTABLES, NFT_MSG_GETGEN))
            .flags(NLM_F_REQUEST)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .nfgenHeader(NFPROTO_UNSPEC, NetlinkLayouts.NFNETLINK_V0, (short) 0)
            .build(targetArena);
    }

    public Result<GenerationInfo, String> getGeneration() {
        Result<List<GenerationInfo>, String> res = dumpAndCollect(
            this::buildGetGenerationRequest,
            NftablesManager::parseGenerationList
        );
        if (res instanceof Result.Failure<List<GenerationInfo>, String>(var err)) {
            return Result.failure(err);
        }
        List<GenerationInfo> gens = res.getOrThrow();
        if (gens.isEmpty()) {
            return Result.failure("No NFT_MSG_NEWGEN generation reply received");
        }
        return Result.success(gens.getFirst());
    }

    public static Result<GenerationInfo, String> parseGeneration(MemorySegment buffer, long bytesRead) {
        Result<List<GenerationInfo>, String> res = parseGenerationList(buffer, bytesRead);
        if (res instanceof Result.Failure<List<GenerationInfo>, String>(var err)) {
            return Result.failure(err);
        }
        List<GenerationInfo> gens = res.getOrThrow();
        if (gens.isEmpty()) {
            return Result.failure("NFTA_GEN_ID not found in generation reply");
        }
        return Result.success(gens.getFirst());
    }

    private static Result<List<GenerationInfo>, String> parseGenerationList(MemorySegment buffer, long bytesRead) {
        List<GenerationInfo> gens = new ArrayList<>();
        Result<Void, String> res = forEachNftMessage(buffer, bytesRead, (family, attrs) -> {
            Integer genId = null;
            int pid = 0;
            String procName = "";
            for (NetlinkMessageParser.TlvAttribute attr : attrs) {
                switch (attr.maskedType()) {
                    case NFTA_GEN_ID -> {
                        if (attr.value().byteSize() >= Integer.BYTES) genId = attr.asBeInt();
                    }
                    case NFTA_GEN_PROC_PID -> {
                        if (attr.value().byteSize() >= Integer.BYTES) pid = attr.asBeInt();
                    }
                    case NFTA_GEN_PROC_NAME -> procName = attr.asCString();
                    default -> {
                    }
                }
            }
            if (genId != null) {
                gens.add(new GenerationInfo(genId, pid, procName));
            }
            return null;
        });
        return res.map(ignored -> Collections.unmodifiableList(gens));
    }

    // =========================================================================
    // Shared Dump & Parsing Helpers
    // =========================================================================

    @FunctionalInterface
    private interface NftMessageHandler {
        String onMessage(byte family, List<NetlinkMessageParser.TlvAttribute> attrs);
    }

    @FunctionalInterface
    private interface ChunkParser<T> {
        Result<List<T>, String> parse(MemorySegment data, long bytesRead);
    }

    private <T> Result<List<T>, String> dumpAndCollect(
        java.util.function.Function<Arena, Result<MemorySegment, String>> reqFactory,
        ChunkParser<T> chunkParser
    ) {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = reqFactory.apply(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            if (socket == null) {
                return Result.success(List.of());
            }
            Result<Long, String> sendRes = socket.send(reqRes.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            List<T> all = new ArrayList<>();
            long deadlineNanos = System.nanoTime() + (long) DEFAULT_DUMP_TIMEOUT_MS * 1_000_000L;
            while (true) {
                long remNanos = deadlineNanos - System.nanoTime();
                if (remNanos <= 0L) {
                    return Result.failure(
                        "Timed out waiting for nf_tables dump completion after " + DEFAULT_DUMP_TIMEOUT_MS + " ms"
                    );
                }
                int remainingMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(remainingMs);
                if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                    return Result.failure(err);
                }
                NetlinkSocket.ReceivedDatagram dg = recvRes.getOrThrow();
                if (dg.isEmpty()) {
                    return Result.failure(
                        "Timed out waiting for nf_tables dump completion after " + DEFAULT_DUMP_TIMEOUT_MS + " ms"
                    );
                }
                Result<List<T>, String> parsed = chunkParser.parse(dg.data(), dg.bytesRead());
                if (parsed instanceof Result.Failure<List<T>, String>(var err)) {
                    return Result.failure(err);
                }
                all.addAll(parsed.getOrThrow());
                if (containsDoneOrSingleNonMultipart(dg.data(), dg.bytesRead())) {
                    return Result.success(Collections.unmodifiableList(all));
                }
            }
        }
    }

    private static boolean containsDoneOrSingleNonMultipart(MemorySegment data, long bytesRead) {
        final boolean[] finished = { false };
        NetlinkMessageParser.forEachMessage(data, bytesRead, (len, type, flags, seq, pid, payload) -> {
            if (type == NetlinkMessageParser.NLMSG_DONE
                || type == NetlinkMessageParser.NLMSG_ERROR
                || (flags & NetlinkMessageParser.NLM_F_MULTI) == 0) {
                finished[0] = true;
                return false;
            }
            return true;
        });
        return finished[0];
    }

    private static Result<Void, String> forEachNftMessage(
        MemorySegment buffer,
        long bytesRead,
        NftMessageHandler handler
    ) {
        final var errorBox = new Object() {
            String message;
        };
        long nfgenLen = NetlinkLayouts.NFGENMSG_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var err)) {
                        errorBox.message = err;
                        return false;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (!nlErr.isAck()) {
                        errorBox.message = "nf_tables kernel error: errno=" + nlErr.errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE
                    || type == NFNL_MSG_BATCH_BEGIN
                    || type == NFNL_MSG_BATCH_END
                    || payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() < nfgenLen) {
                    return true;
                }
                byte family = payload.get(ValueLayout.JAVA_BYTE, 0L);
                MemorySegment attrSlice = payload.byteSize() > nfgenLen
                    ? payload.asSlice(nfgenLen, payload.byteSize() - nfgenLen)
                    : MemorySegment.NULL;
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(attrSlice);
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var attrErr)) {
                    errorBox.message = attrErr;
                    return false;
                }
                String err = handler.onMessage(family, attrsRes.getOrThrow());
                if (err != null) {
                    errorBox.message = err;
                    return false;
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
        return Result.success(null);
    }

    /**
     * Exposes the underlying {@link NetlinkSocket} so callers can attach a
     * {@link com.network.netlink.core.NetlinkReader} or perform custom I/O without opening a second socket.
     */
    public NetlinkSocket socket() {
        return socket;
    }

    @Override
    public void close() {
        if (socket != null) {
            socket.close();
        }
    }
}
