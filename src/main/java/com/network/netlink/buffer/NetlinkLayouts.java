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

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.util.Locale;

/**
 * Defines Panama {@link MemoryLayout} definitions, field offsets, {@link VarHandle} accessors,
 * and alignment calculations for standard Linux Netlink headers and structures.
 *
 * <p>Supported layouts:
 * <ul>
 *   <li>{@code nlmsghdr} - Netlink message header (16 bytes)</li>
 *   <li>{@code genlmsghdr} - Generic Netlink message header (4 bytes)</li>
 *   <li>{@code nlattr} - Netlink attribute header (4 bytes)</li>
 *   <li>{@code nfgenmsg} - Netfilter Netlink message header (4 bytes)</li>
 *   <li>{@code nlmsgerr} - Netlink error/ack header (20 bytes)</li>
 * </ul>
 */
public final class NetlinkLayouts {

    private static final boolean IS_MACOS =
        System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");

    // =========================================================================
    // Alignment Constants
    // =========================================================================

    /** Netlink message alignment (NLMSG_ALIGNTO = 4). */
    public static final int NLMSG_ALIGNTO = 4;

    /** Netlink attribute alignment (NLA_ALIGNTO = 4). */
    public static final int NLA_ALIGNTO = 4;

    // =========================================================================
    // MemoryLayout Definitions
    // =========================================================================

    /**
     * Panama {@link StructLayout} for {@code struct nlmsghdr} (&lt;linux/netlink.h&gt;):
     * <pre>{@code
     * struct nlmsghdr {
     *     __u32 nlmsg_len;    // Length of message including header (offset 0, 4 bytes)
     *     __u16 nlmsg_type;   // Message content / type            (offset 4, 2 bytes)
     *     __u16 nlmsg_flags;  // Additional flags                  (offset 6, 2 bytes)
     *     __u32 nlmsg_seq;    // Sequence number                   (offset 8, 4 bytes)
     *     __u32 nlmsg_pid;    // Sending process port ID           (offset 12, 4 bytes)
     * };
     * }</pre>
     * Total size: 16 bytes.
     */
    public static final StructLayout NLMSGHDR_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_INT.withName("nlmsg_len"),
        ValueLayout.JAVA_SHORT.withName("nlmsg_type"),
        ValueLayout.JAVA_SHORT.withName("nlmsg_flags"),
        ValueLayout.JAVA_INT.withName("nlmsg_seq"),
        ValueLayout.JAVA_INT.withName("nlmsg_pid")
    ).withName("nlmsghdr");

    /**
     * Panama {@link StructLayout} for {@code struct genlmsghdr} (&lt;linux/genetlink.h&gt;):
     * <pre>{@code
     * struct genlmsghdr {
     *     __u8  cmd;          // Generic Netlink command identifier (offset 0, 1 byte)
     *     __u8  version;      // Interface version                  (offset 1, 1 byte)
     *     __u16 reserved;     // Reserved field, must be 0          (offset 2, 2 bytes)
     * };
     * }</pre>
     * Total size: 4 bytes.
     */
    public static final StructLayout GENLMSGHDR_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("cmd"),
        ValueLayout.JAVA_BYTE.withName("version"),
        ValueLayout.JAVA_SHORT.withName("reserved")
    ).withName("genlmsghdr");

    /**
     * Panama {@link StructLayout} for {@code struct nlattr} (&lt;linux/netlink.h&gt;):
     * <pre>{@code
     * struct nlattr {
     *     __u16 nla_len;       // Attribute length including header (offset 0, 2 bytes)
     *     __u16 nla_type;      // Attribute type and flags          (offset 2, 2 bytes)
     * };
     * }</pre>
     * Total size: 4 bytes.
     */
    public static final StructLayout NLATTR_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_SHORT.withName("nla_len"),
        ValueLayout.JAVA_SHORT.withName("nla_type")
    ).withName("nlattr");

    /**
     * Panama {@link StructLayout} for {@code struct nfgenmsg} (&lt;linux/netfilter/nfnetlink.h&gt;):
     * <pre>{@code
     * struct nfgenmsg {
     *     __u8   nfgen_family; // Address family (AF_INET, etc.)    (offset 0, 1 byte)
     *     __u8   version;      // Netfilter Netlink version         (offset 1, 1 byte)
     *     __be16 res_id;       // Big-endian resource ID            (offset 2, 2 bytes)
     * };
     * }</pre>
     * Total size: 4 bytes.
     */
    public static final StructLayout NFGENMSG_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("nfgen_family"),
        ValueLayout.JAVA_BYTE.withName("version"),
        ValueLayout.JAVA_SHORT.withOrder(ByteOrder.BIG_ENDIAN).withName("res_id")
    ).withName("nfgenmsg");

    /**
     * Panama {@link StructLayout} for {@code struct nlmsgerr} (&lt;linux/netlink.h&gt;):
     * <pre>{@code
     * struct nlmsgerr {
     *     int error;           // Negative errno or 0 for ACK       (offset 0, 4 bytes)
     *     struct nlmsghdr msg; // Request message header            (offset 4, 16 bytes)
     * };
     * }</pre>
     * Total size: 20 bytes.
     */
    public static final StructLayout NLMSGERR_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_INT.withName("error"),
        NLMSGHDR_LAYOUT.withName("msg")
    ).withName("nlmsgerr");

    /**
     * Panama {@link StructLayout} for {@code struct sockaddr_nl} (&lt;linux/netlink.h&gt;):
     * 12 bytes ({@code nl_family}, {@code nl_pad}, {@code nl_pid}, {@code nl_groups}).
     */
    public static final StructLayout SOCKADDR_NL_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_SHORT.withName("nl_family"),
        ValueLayout.JAVA_SHORT.withName("nl_pad"),
        ValueLayout.JAVA_INT.withName("nl_pid"),
        ValueLayout.JAVA_INT.withName("nl_groups")
    ).withName("sockaddr_nl");

    /**
     * Panama {@link StructLayout} for POSIX {@code struct iovec} (&lt;sys/uio.h&gt;):
     * 16 bytes on 64-bit platforms ({@code void *iov_base}, {@code size_t iov_len}).
     */
    public static final StructLayout IOVEC_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("iov_base"),
        ValueLayout.JAVA_LONG.withName("iov_len")
    ).withName("iovec");

    /**
     * Panama {@link StructLayout} for POSIX {@code struct pollfd} (&lt;poll.h&gt;):
     * 8 bytes ({@code int fd}, {@code short events}, {@code short revents}).
     */
    public static final StructLayout POLLFD_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_INT.withName("fd"),
        ValueLayout.JAVA_SHORT.withName("events"),
        ValueLayout.JAVA_SHORT.withName("revents")
    ).withName("pollfd");

    /**
     * Panama {@link StructLayout} for POSIX {@code struct msghdr} (&lt;sys/socket.h&gt;).
     * Matches Linux 64-bit ABI (56 bytes, 64-bit {@code size_t} for {@code msg_iovlen}/{@code msg_controllen})
     * on Linux and Darwin 64-bit ABI (48 bytes, 32-bit {@code int}/{@code socklen_t}) on macOS.
     */
    public static final StructLayout MSGHDR_LAYOUT = IS_MACOS
        ? MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("msg_name"),
            ValueLayout.JAVA_INT.withName("msg_namelen"),
            MemoryLayout.paddingLayout(4),
            ValueLayout.ADDRESS.withName("msg_iov"),
            ValueLayout.JAVA_INT.withName("msg_iovlen"),
            MemoryLayout.paddingLayout(4),
            ValueLayout.ADDRESS.withName("msg_control"),
            ValueLayout.JAVA_INT.withName("msg_controllen"),
            ValueLayout.JAVA_INT.withName("msg_flags")
        ).withName("msghdr")
        : MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("msg_name"),
            ValueLayout.JAVA_INT.withName("msg_namelen"),
            MemoryLayout.paddingLayout(4),
            ValueLayout.ADDRESS.withName("msg_iov"),
            ValueLayout.JAVA_LONG.withName("msg_iovlen"),
            ValueLayout.ADDRESS.withName("msg_control"),
            ValueLayout.JAVA_LONG.withName("msg_controllen"),
            ValueLayout.JAVA_INT.withName("msg_flags"),
            MemoryLayout.paddingLayout(4)
        ).withName("msghdr");

    // =========================================================================
    // Short Layout Aliases
    // =========================================================================

    public static final StructLayout NLMSGHDR = NLMSGHDR_LAYOUT;
    public static final StructLayout GENLMSGHDR = GENLMSGHDR_LAYOUT;
    public static final StructLayout NLATTR = NLATTR_LAYOUT;
    public static final StructLayout NFGENMSG = NFGENMSG_LAYOUT;
    public static final StructLayout NLMSGERR = NLMSGERR_LAYOUT;

    // =========================================================================
    // Header Length Constants
    // =========================================================================

    /** Length of {@code struct nlmsghdr} in bytes (16 bytes). */
    public static final int NLMSG_HDRLEN = (int) NLMSGHDR_LAYOUT.byteSize();

    /** Length of {@code struct genlmsghdr} in bytes (4 bytes). */
    public static final int GENL_HDRLEN = (int) GENLMSGHDR_LAYOUT.byteSize();

    /** Length of {@code struct nlattr} in bytes (4 bytes). */
    public static final int NLA_HDRLEN = (int) NLATTR_LAYOUT.byteSize();

    /** Length of {@code struct nfgenmsg} in bytes (4 bytes). */
    public static final int NFGENMSG_HDRLEN = (int) NFGENMSG_LAYOUT.byteSize();

    /** Length of {@code struct nlmsgerr} in bytes (20 bytes). */
    public static final int NLMSGERR_HDRLEN = (int) NLMSGERR_LAYOUT.byteSize();

    /** Length of {@code struct sockaddr_nl} in bytes (12 bytes). */
    public static final int SOCKADDR_NL_LEN = (int) SOCKADDR_NL_LAYOUT.byteSize();

    // =========================================================================
    // Field Byte Offsets
    // =========================================================================

    // nlmsghdr offsets
    public static final long NLMSG_LEN_OFFSET = NLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("nlmsg_len"));
    public static final long NLMSG_TYPE_OFFSET = NLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("nlmsg_type"));
    public static final long NLMSG_FLAGS_OFFSET = NLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("nlmsg_flags"));
    public static final long NLMSG_SEQ_OFFSET = NLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("nlmsg_seq"));
    public static final long NLMSG_PID_OFFSET = NLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("nlmsg_pid"));

    // genlmsghdr offsets
    public static final long GENL_CMD_OFFSET = GENLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("cmd"));
    public static final long GENL_VERSION_OFFSET = GENLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("version"));
    public static final long GENL_RESERVED_OFFSET = GENLMSGHDR_LAYOUT.byteOffset(PathElement.groupElement("reserved"));

    // nlattr offsets
    public static final long NLA_LEN_OFFSET = NLATTR_LAYOUT.byteOffset(PathElement.groupElement("nla_len"));
    public static final long NLA_TYPE_OFFSET = NLATTR_LAYOUT.byteOffset(PathElement.groupElement("nla_type"));

    // nfgenmsg offsets
    public static final long NFGEN_FAMILY_OFFSET = NFGENMSG_LAYOUT.byteOffset(PathElement.groupElement("nfgen_family"));
    public static final long NFGEN_VERSION_OFFSET = NFGENMSG_LAYOUT.byteOffset(PathElement.groupElement("version"));
    public static final long NFGEN_RES_ID_OFFSET = NFGENMSG_LAYOUT.byteOffset(PathElement.groupElement("res_id"));

    // nlmsgerr offsets
    public static final long NLMSGERR_ERROR_OFFSET = NLMSGERR_LAYOUT.byteOffset(PathElement.groupElement("error"));
    public static final long NLMSGERR_MSG_OFFSET = NLMSGERR_LAYOUT.byteOffset(PathElement.groupElement("msg"));

    // =========================================================================
    // VarHandles for Fast Off-Heap Segment Access
    // =========================================================================

    // nlmsghdr VarHandles
    public static final VarHandle NLMSG_LEN_HANDLE = NLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("nlmsg_len"));
    public static final VarHandle NLMSG_TYPE_HANDLE = NLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("nlmsg_type"));
    public static final VarHandle NLMSG_FLAGS_HANDLE = NLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("nlmsg_flags"));
    public static final VarHandle NLMSG_SEQ_HANDLE = NLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("nlmsg_seq"));
    public static final VarHandle NLMSG_PID_HANDLE = NLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("nlmsg_pid"));

    // genlmsghdr VarHandles
    public static final VarHandle GENL_CMD_HANDLE = GENLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("cmd"));
    public static final VarHandle GENL_VERSION_HANDLE = GENLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("version"));
    public static final VarHandle GENL_RESERVED_HANDLE = GENLMSGHDR_LAYOUT.varHandle(PathElement.groupElement("reserved"));

    // nlattr VarHandles
    public static final VarHandle NLA_LEN_HANDLE = NLATTR_LAYOUT.varHandle(PathElement.groupElement("nla_len"));
    public static final VarHandle NLA_TYPE_HANDLE = NLATTR_LAYOUT.varHandle(PathElement.groupElement("nla_type"));

    // nfgenmsg VarHandles
    public static final VarHandle NFGEN_FAMILY_HANDLE = NFGENMSG_LAYOUT.varHandle(PathElement.groupElement("nfgen_family"));
    public static final VarHandle NFGEN_VERSION_HANDLE = NFGENMSG_LAYOUT.varHandle(PathElement.groupElement("version"));
    public static final VarHandle NFGEN_RES_ID_HANDLE = NFGENMSG_LAYOUT.varHandle(PathElement.groupElement("res_id"));

    // =========================================================================
    // Zero-Offset Bound VarHandles (accepting only MemorySegment)
    // =========================================================================

    public static final VarHandle NLMSG_LEN = MethodHandles.insertCoordinates(NLMSG_LEN_HANDLE, 1, 0L);
    public static final VarHandle NLMSG_TYPE = MethodHandles.insertCoordinates(NLMSG_TYPE_HANDLE, 1, 0L);
    public static final VarHandle NLMSG_FLAGS = MethodHandles.insertCoordinates(NLMSG_FLAGS_HANDLE, 1, 0L);
    public static final VarHandle NLMSG_SEQ = MethodHandles.insertCoordinates(NLMSG_SEQ_HANDLE, 1, 0L);
    public static final VarHandle NLMSG_PID = MethodHandles.insertCoordinates(NLMSG_PID_HANDLE, 1, 0L);

    public static final VarHandle GENL_CMD = MethodHandles.insertCoordinates(GENL_CMD_HANDLE, 1, 0L);
    public static final VarHandle GENL_VERSION = MethodHandles.insertCoordinates(GENL_VERSION_HANDLE, 1, 0L);
    public static final VarHandle GENL_RESERVED = MethodHandles.insertCoordinates(GENL_RESERVED_HANDLE, 1, 0L);

    public static final VarHandle NLA_LEN = MethodHandles.insertCoordinates(NLA_LEN_HANDLE, 1, 0L);
    public static final VarHandle NLA_TYPE = MethodHandles.insertCoordinates(NLA_TYPE_HANDLE, 1, 0L);

    public static final VarHandle NFGEN_FAMILY = MethodHandles.insertCoordinates(NFGEN_FAMILY_HANDLE, 1, 0L);
    public static final VarHandle NFGEN_VERSION = MethodHandles.insertCoordinates(NFGEN_VERSION_HANDLE, 1, 0L);
    public static final VarHandle NFGEN_RES_ID = MethodHandles.insertCoordinates(NFGEN_RES_ID_HANDLE, 1, 0L);

    // sockaddr_nl bound VarHandles
    public static final VarHandle SOCKADDR_NL_FAMILY = MethodHandles.insertCoordinates(
        SOCKADDR_NL_LAYOUT.varHandle(PathElement.groupElement("nl_family")), 1, 0L);
    public static final VarHandle SOCKADDR_NL_PAD = MethodHandles.insertCoordinates(
        SOCKADDR_NL_LAYOUT.varHandle(PathElement.groupElement("nl_pad")), 1, 0L);
    public static final VarHandle SOCKADDR_NL_PID = MethodHandles.insertCoordinates(
        SOCKADDR_NL_LAYOUT.varHandle(PathElement.groupElement("nl_pid")), 1, 0L);
    public static final VarHandle SOCKADDR_NL_GROUPS = MethodHandles.insertCoordinates(
        SOCKADDR_NL_LAYOUT.varHandle(PathElement.groupElement("nl_groups")), 1, 0L);

    // iovec bound VarHandles
    public static final VarHandle IOV_BASE = MethodHandles.insertCoordinates(
        IOVEC_LAYOUT.varHandle(PathElement.groupElement("iov_base")), 1, 0L);
    public static final VarHandle IOV_LEN = MethodHandles.insertCoordinates(
        IOVEC_LAYOUT.varHandle(PathElement.groupElement("iov_len")), 1, 0L);

    // pollfd bound VarHandles
    public static final VarHandle POLLFD_FD = MethodHandles.insertCoordinates(
        POLLFD_LAYOUT.varHandle(PathElement.groupElement("fd")), 1, 0L);
    public static final VarHandle POLLFD_EVENTS = MethodHandles.insertCoordinates(
        POLLFD_LAYOUT.varHandle(PathElement.groupElement("events")), 1, 0L);
    public static final VarHandle POLLFD_REVENTS = MethodHandles.insertCoordinates(
        POLLFD_LAYOUT.varHandle(PathElement.groupElement("revents")), 1, 0L);

    // msghdr bound VarHandles
    public static final VarHandle MSG_NAME = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_name")), 1, 0L);
    public static final VarHandle MSG_NAMELEN = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_namelen")), 1, 0L);
    public static final VarHandle MSG_IOV = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_iov")), 1, 0L);
    private static final VarHandle MSG_IOVLEN_RAW = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_iovlen")), 1, 0L);
    public static final VarHandle MSG_CONTROL = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_control")), 1, 0L);
    private static final VarHandle MSG_CONTROLLEN_RAW = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_controllen")), 1, 0L);
    public static final VarHandle MSG_FLAGS = MethodHandles.insertCoordinates(
        MSGHDR_LAYOUT.varHandle(PathElement.groupElement("msg_flags")), 1, 0L);

    /**
     * Populates a {@code struct msghdr} segment across both Linux (64-bit {@code size_t})
     * and macOS (32-bit {@code int}/{@code socklen_t}) ABIs.
     */
    public static void initMsgHdr(
        MemorySegment msgHdr,
        MemorySegment nameAddr,
        int nameLen,
        MemorySegment iovAddr,
        int iovLen
    ) {
        MSG_NAME.set(msgHdr, nameAddr);
        MSG_NAMELEN.set(msgHdr, nameLen);
        MSG_IOV.set(msgHdr, iovAddr);
        MSG_CONTROL.set(msgHdr, MemorySegment.NULL);
        MSG_FLAGS.set(msgHdr, 0);
        if (IS_MACOS) {
            MSG_IOVLEN_RAW.set(msgHdr, iovLen);
            MSG_CONTROLLEN_RAW.set(msgHdr, 0);
        } else {
            MSG_IOVLEN_RAW.set(msgHdr, (long) iovLen);
            MSG_CONTROLLEN_RAW.set(msgHdr, 0L);
        }
    }

    /**
     * Reads {@code msg_flags} from a populated {@code struct msghdr} segment.
     */
    public static int getMsgFlags(MemorySegment msgHdr) {
        return (int) MSG_FLAGS.get(msgHdr);
    }

    // =========================================================================
    // Standard Netlink Message Types (nlmsg_type)
    // =========================================================================

    public static final short NLMSG_NOOP = 1;
    public static final short NLMSG_ERROR = 2;
    public static final short NLMSG_DONE = 3;
    public static final short NLMSG_OVERRUN = 4;
    public static final short NLMSG_MIN_TYPE = 0x10;

    // =========================================================================
    // Standard Netlink Message Flags (nlmsg_flags)
    // =========================================================================

    public static final short NLM_F_REQUEST = 0x01;
    public static final short NLM_F_MULTI = 0x02;
    public static final short NLM_F_ACK = 0x04;
    public static final short NLM_F_ECHO = 0x08;
    public static final short NLM_F_DUMP_INTR = 0x10;
    public static final short NLM_F_DUMP_FILTERED = 0x20;

    // Modifiers to GET request
    public static final short NLM_F_ROOT = 0x100;
    public static final short NLM_F_MATCH = 0x200;
    public static final short NLM_F_ATOMIC = 0x400;
    public static final short NLM_F_DUMP = (NLM_F_ROOT | NLM_F_MATCH);

    // Modifiers to NEW request
    public static final short NLM_F_REPLACE = 0x100;
    public static final short NLM_F_EXCL = 0x200;
    public static final short NLM_F_CREATE = 0x400;
    public static final short NLM_F_APPEND = (short) 0x800;

    // =========================================================================
    // Netlink Attribute Flags (nla_type)
    // =========================================================================

    /** Flag indicating that this attribute contains nested attributes. */
    public static final int NLA_F_NESTED = 0x8000;

    /** Flag indicating that this attribute's payload is stored in network byte order. */
    public static final int NLA_F_NET_BYTEORDER = 0x4000;

    /** Mask used to extract the pure attribute type, ignoring nested/byte-order flags. */
    public static final int NLA_TYPE_MASK = ~(NLA_F_NESTED | NLA_F_NET_BYTEORDER) & 0xFFFF;

    // =========================================================================
    // Netfilter & Generic Netlink Constants
    // =========================================================================

    /** Netfilter Netlink version 0. */
    public static final byte NFNETLINK_V0 = 0;

    // =========================================================================
    // Alignment and Size Calculation Helper Methods
    // =========================================================================

    /**
     * Aligns a byte length to a 4-byte boundary.
     *
     * @param len raw byte length
     * @return 4-byte aligned length
     */
    public static int align4(int len) {
        return (len + NLMSG_ALIGNTO - 1) & ~(NLMSG_ALIGNTO - 1);
    }

    /**
     * Aligns a byte length to a 4-byte boundary.
     *
     * @param len raw byte length
     * @return 4-byte aligned length
     */
    public static long align4(long len) {
        return (len + NLMSG_ALIGNTO - 1L) & ~(NLMSG_ALIGNTO - 1L);
    }

    /**
     * Aligns a Netlink message length to the 4-byte boundary (NLMSG_ALIGNTO).
     * Equivalent to Linux kernel macro {@code NLMSG_ALIGN(len)}.
     *
     * @param len raw message length
     * @return 4-byte aligned length
     */
    public static int nlmsgAlign(int len) {
        return align4(len);
    }

    /**
     * Calculates the message length given a payload length.
     * Equivalent to Linux kernel macro {@code NLMSG_LENGTH(len)}.
     *
     * @param payloadLen length of payload following the {@code nlmsghdr}
     * @return total message length including {@code nlmsghdr}
     */
    public static int nlmsgLength(int payloadLen) {
        return NLMSG_HDRLEN + payloadLen;
    }

    /**
     * Calculates the total aligned memory space required for a message with the given payload length.
     * Equivalent to Linux kernel macro {@code NLMSG_SPACE(len)}.
     *
     * @param payloadLen length of payload
     * @return 4-byte aligned total message size
     */
    public static int nlmsgSpace(int payloadLen) {
        return nlmsgAlign(nlmsgLength(payloadLen));
    }

    /**
     * Calculates the total aligned memory space required for a message with the given payload length.
     *
     * @param payloadLen length of payload
     * @return 4-byte aligned total message size
     */
    public static long nlmsgSpace(long payloadLen) {
        return align4((long) NLMSG_HDRLEN + payloadLen);
    }

    /**
     * Aligns an attribute length to the 4-byte boundary (NLA_ALIGNTO).
     * Equivalent to Linux kernel macro {@code NLA_ALIGN(len)}.
     *
     * @param len raw attribute length
     * @return 4-byte aligned attribute length
     */
    public static int nlaAlign(int len) {
        return (len + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1);
    }

    /**
     * Calculates the total attribute length including {@code nlattr} header.
     * Equivalent to Linux kernel macro {@code NLA_LENGTH(len)}.
     *
     * @param payloadLen length of attribute payload
     * @return total attribute length including {@code nlattr} header
     */
    public static int nlaLength(int payloadLen) {
        return NLA_HDRLEN + payloadLen;
    }

    /**
     * Calculates the total aligned memory space required for an attribute with the given payload length.
     * Equivalent to Linux kernel macro {@code NLA_SPACE(len)}.
     *
     * @param payloadLen length of attribute payload
     * @return 4-byte aligned total attribute size
     */
    public static int nlaSpace(int payloadLen) {
        return nlaAlign(nlaLength(payloadLen));
    }

    /**
     * Calculates the total aligned byte size of a Netlink TLV attribute with the given payload length.
     *
     * @param payloadLen length of attribute payload
     * @return 4-byte aligned total attribute size
     */
    public static long nlaTotalSize(long payloadLen) {
        return align4((long) NLA_HDRLEN + payloadLen);
    }

    private NetlinkLayouts() {
        // Prevent instantiation of utility layout class
    }
}
