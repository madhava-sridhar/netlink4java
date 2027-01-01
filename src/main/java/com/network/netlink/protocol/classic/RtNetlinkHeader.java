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

package com.network.netlink.protocol.classic;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

public final class RtNetlinkHeader {

    public static final byte AF_UNSPEC = 0;
    public static final byte AF_INET = 2;
    public static final byte AF_INET6 = 10;

    public static final int IFF_UP = 0x1;

    // Standard routing tables, protocols, scopes, and types (<linux/rtnetlink.h>)
    public static final byte RT_TABLE_UNSPEC = 0;
    public static final byte RT_TABLE_MAIN = (byte) 254;
    public static final byte RTPROT_UNSPEC = 0;
    public static final byte RTPROT_BOOT = 3;
    public static final byte RTPROT_STATIC = 4;
    public static final byte RT_SCOPE_UNIVERSE = 0;
    public static final byte RT_SCOPE_LINK = (byte) 253;
    public static final byte RT_SCOPE_HOST = (byte) 254;
    public static final byte RT_SCOPE_NOWHERE = (byte) 255;
    public static final byte RTN_UNSPEC = 0;
    public static final byte RTN_UNICAST = 1;

    // Policy routing rule actions (<linux/fib_rules.h>)
    public static final byte FR_ACT_UNSPEC = 0;
    public static final byte FR_ACT_TO_TBL = 1;
    public static final byte FR_ACT_GOTO = 2;
    public static final byte FR_ACT_NOP = 3;
    public static final byte FR_ACT_BLACKHOLE = 6;
    public static final byte FR_ACT_UNREACHABLE = 7;
    public static final byte FR_ACT_PROHIBIT = 8;

    // Neighbor NUD state bitmasks (<linux/neighbour.h>)
    public static final short NUD_NONE = 0x00;
    public static final short NUD_INCOMPLETE = 0x01;
    public static final short NUD_REACHABLE = 0x02;
    public static final short NUD_STALE = 0x04;
    public static final short NUD_DELAY = 0x08;
    public static final short NUD_PROBE = 0x10;
    public static final short NUD_FAILED = 0x20;
    public static final short NUD_NOARP = 0x40;
    public static final short NUD_PERMANENT = 0x80;

    // Standard TC handle constants (<linux/pkt_sched.h>)
    public static final int TC_H_UNSPEC = 0;
    public static final int TC_H_ROOT = 0xFFFFFFFF;
    public static final int TC_H_INGRESS = 0xFFFFFFF1;
    public static final int TC_H_CLSACT = TC_H_INGRESS;
    public static final int TC_H_MIN_INGRESS = 0xFFF2;
    public static final int TC_H_MIN_EGRESS = 0xFFF3;

    // struct ifinfomsg (16 bytes: family u8, pad u8, type u16, index i32, flags u32, change u32)
    public static final StructLayout IFINFO_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("ifi_family"),
        ValueLayout.JAVA_BYTE.withName("ifi_pad"),
        ValueLayout.JAVA_SHORT_UNALIGNED.withName("ifi_type"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("ifi_index"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("ifi_flags"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("ifi_change")
    );

    public static final VarHandle IFI_FAMILY = MethodHandles.insertCoordinates(
        IFINFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifi_family")), 1, 0L);
    public static final VarHandle IFI_PAD = MethodHandles.insertCoordinates(
        IFINFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifi_pad")), 1, 0L);
    public static final VarHandle IFI_TYPE = MethodHandles.insertCoordinates(
        IFINFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifi_type")), 1, 0L);
    public static final VarHandle IFI_INDEX = MethodHandles.insertCoordinates(
        IFINFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifi_index")), 1, 0L);
    public static final VarHandle IFI_FLAGS = MethodHandles.insertCoordinates(
        IFINFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifi_flags")), 1, 0L);
    public static final VarHandle IFI_CHANGE = MethodHandles.insertCoordinates(
        IFINFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifi_change")), 1, 0L);

    // struct ifaddrmsg (8 bytes: family u8, prefixlen u8, flags u8, scope u8, index i32)
    public static final StructLayout IFADDR_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("ifa_family"),
        ValueLayout.JAVA_BYTE.withName("ifa_prefixlen"),
        ValueLayout.JAVA_BYTE.withName("ifa_flags"),
        ValueLayout.JAVA_BYTE.withName("ifa_scope"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("ifa_index")
    );

    public static final VarHandle IFA_FAMILY = MethodHandles.insertCoordinates(
        IFADDR_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifa_family")), 1, 0L);
    public static final VarHandle IFA_PREFIXLEN = MethodHandles.insertCoordinates(
        IFADDR_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifa_prefixlen")), 1, 0L);
    public static final VarHandle IFA_FLAGS = MethodHandles.insertCoordinates(
        IFADDR_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifa_flags")), 1, 0L);
    public static final VarHandle IFA_SCOPE = MethodHandles.insertCoordinates(
        IFADDR_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifa_scope")), 1, 0L);
    public static final VarHandle IFA_INDEX = MethodHandles.insertCoordinates(
        IFADDR_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ifa_index")), 1, 0L);

    // struct rtmsg (12 bytes: family u8, dst_len u8, src_len u8, tos u8, table u8, protocol u8, scope u8, type u8, flags u32)
    public static final StructLayout RTMSG_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("rtm_family"),
        ValueLayout.JAVA_BYTE.withName("rtm_dst_len"),
        ValueLayout.JAVA_BYTE.withName("rtm_src_len"),
        ValueLayout.JAVA_BYTE.withName("rtm_tos"),
        ValueLayout.JAVA_BYTE.withName("rtm_table"),
        ValueLayout.JAVA_BYTE.withName("rtm_protocol"),
        ValueLayout.JAVA_BYTE.withName("rtm_scope"),
        ValueLayout.JAVA_BYTE.withName("rtm_type"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("rtm_flags")
    );

    public static final VarHandle RTM_FAMILY = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_family")), 1, 0L);
    public static final VarHandle RTM_DST_LEN = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_dst_len")), 1, 0L);
    public static final VarHandle RTM_SRC_LEN = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_src_len")), 1, 0L);
    public static final VarHandle RTM_TOS = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_tos")), 1, 0L);
    public static final VarHandle RTM_TABLE = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_table")), 1, 0L);
    public static final VarHandle RTM_PROTOCOL = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_protocol")), 1, 0L);
    public static final VarHandle RTM_SCOPE = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_scope")), 1, 0L);
    public static final VarHandle RTM_TYPE = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_type")), 1, 0L);
    public static final VarHandle RTM_FLAGS = MethodHandles.insertCoordinates(
        RTMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("rtm_flags")), 1, 0L);

    // struct ndmsg (12 bytes: family u8, pad1 u8, pad2 u16, ifindex i32, state u16, flags u8, type u8)
    public static final StructLayout NDMSG_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("ndm_family"),
        ValueLayout.JAVA_BYTE.withName("ndm_pad1"),
        ValueLayout.JAVA_SHORT_UNALIGNED.withName("ndm_pad2"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("ndm_ifindex"),
        ValueLayout.JAVA_SHORT_UNALIGNED.withName("ndm_state"),
        ValueLayout.JAVA_BYTE.withName("ndm_flags"),
        ValueLayout.JAVA_BYTE.withName("ndm_type")
    );

    public static final VarHandle NDM_FAMILY = MethodHandles.insertCoordinates(
        NDMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ndm_family")), 1, 0L);
    public static final VarHandle NDM_IFINDEX = MethodHandles.insertCoordinates(
        NDMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ndm_ifindex")), 1, 0L);
    public static final VarHandle NDM_STATE = MethodHandles.insertCoordinates(
        NDMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ndm_state")), 1, 0L);
    public static final VarHandle NDM_FLAGS = MethodHandles.insertCoordinates(
        NDMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ndm_flags")), 1, 0L);
    public static final VarHandle NDM_TYPE = MethodHandles.insertCoordinates(
        NDMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ndm_type")), 1, 0L);

    // struct fib_rule_hdr (12 bytes: family u8, dst_len u8, src_len u8, tos u8, table u8, res1 u8, res2 u8, action u8, flags u32)
    public static final StructLayout FIB_RULE_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("family"),
        ValueLayout.JAVA_BYTE.withName("dst_len"),
        ValueLayout.JAVA_BYTE.withName("src_len"),
        ValueLayout.JAVA_BYTE.withName("tos"),
        ValueLayout.JAVA_BYTE.withName("table"),
        ValueLayout.JAVA_BYTE.withName("res1"),
        ValueLayout.JAVA_BYTE.withName("res2"),
        ValueLayout.JAVA_BYTE.withName("action"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("flags")
    );

    public static final VarHandle FIB_FAMILY = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("family")), 1, 0L);
    public static final VarHandle FIB_DST_LEN = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("dst_len")), 1, 0L);
    public static final VarHandle FIB_SRC_LEN = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("src_len")), 1, 0L);
    public static final VarHandle FIB_TOS = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("tos")), 1, 0L);
    public static final VarHandle FIB_TABLE = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("table")), 1, 0L);
    public static final VarHandle FIB_ACTION = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("action")), 1, 0L);
    public static final VarHandle FIB_FLAGS = MethodHandles.insertCoordinates(
        FIB_RULE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("flags")), 1, 0L);

    // struct tcmsg (20 bytes: family u8, pad1 u8, pad2 u16, ifindex i32, handle u32, parent u32, info u32)
    public static final StructLayout TCMSG_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("tcm_family"),
        ValueLayout.JAVA_BYTE.withName("tcm_pad1"),
        ValueLayout.JAVA_SHORT_UNALIGNED.withName("tcm_pad2"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("tcm_ifindex"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("tcm_handle"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("tcm_parent"),
        ValueLayout.JAVA_INT_UNALIGNED.withName("tcm_info")
    );

    public static final VarHandle TCM_FAMILY = MethodHandles.insertCoordinates(
        TCMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("tcm_family")), 1, 0L);
    public static final VarHandle TCM_IFINDEX = MethodHandles.insertCoordinates(
        TCMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("tcm_ifindex")), 1, 0L);
    public static final VarHandle TCM_HANDLE = MethodHandles.insertCoordinates(
        TCMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("tcm_handle")), 1, 0L);
    public static final VarHandle TCM_PARENT = MethodHandles.insertCoordinates(
        TCMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("tcm_parent")), 1, 0L);
    public static final VarHandle TCM_INFO = MethodHandles.insertCoordinates(
        TCMSG_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("tcm_info")), 1, 0L);

    public record LinkHeader(
        byte family,
        short type,
        int index,
        int flags,
        int change
    ) {}

    public record AddressHeader(
        byte family,
        byte prefixLen,
        byte flags,
        byte scope,
        int index
    ) {}

    public record RouteHeader(
        byte family,
        byte dstLen,
        byte srcLen,
        byte tos,
        byte table,
        byte protocol,
        byte scope,
        byte type,
        int flags
    ) {}

    public record NeighborHeader(
        byte family,
        int ifIndex,
        short state,
        byte flags,
        byte type
    ) {}

    public record FibRuleHeader(
        byte family,
        byte dstLen,
        byte srcLen,
        byte tos,
        byte table,
        byte action,
        int flags
    ) {}

    public record TcHeader(
        byte family,
        int ifIndex,
        int handle,
        int parent,
        int info
    ) {}

    private RtNetlinkHeader() {
        // Prevent instantiation
    }

    public static Result<MemorySegment, String> linkToSegment(
        Arena arena,
        byte family,
        short type,
        int index,
        int flags,
        int change
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(IFINFO_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            IFI_FAMILY.set(seg, family);
            IFI_PAD.set(seg, (byte) 0);
            IFI_TYPE.set(seg, type);
            IFI_INDEX.set(seg, index);
            IFI_FLAGS.set(seg, flags);
            IFI_CHANGE.set(seg, change);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize ifinfomsg header: " + t.getMessage());
        }
    }

    public static Result<LinkHeader, String> linkFromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("ifinfomsg segment must not be null");
        }
        if (segment.byteSize() < IFINFO_LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct ifinfomsg: expected " + IFINFO_LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new LinkHeader(
                (byte) IFI_FAMILY.get(segment),
                (short) IFI_TYPE.get(segment),
                (int) IFI_INDEX.get(segment),
                (int) IFI_FLAGS.get(segment),
                (int) IFI_CHANGE.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse ifinfomsg header: " + t.getMessage());
        }
    }

    public static Result<MemorySegment, String> addressToSegment(
        Arena arena,
        byte family,
        byte prefixLen,
        byte flags,
        byte scope,
        int index
    ) {
        return addressToSegment(arena, family, Byte.toUnsignedInt(prefixLen), flags, scope, index);
    }

    public static Result<MemorySegment, String> addressToSegment(
        Arena arena,
        byte family,
        int prefixLen,
        byte flags,
        byte scope,
        int index
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        int maxPrefix = family == AF_INET ? 32 : 128;
        if (prefixLen < 0 || prefixLen > maxPrefix) {
            return Result.failure("Prefix length out of range (0.." + maxPrefix + "): " + prefixLen);
        }
        try {
            MemorySegment seg = arena.allocate(IFADDR_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            IFA_FAMILY.set(seg, family);
            IFA_PREFIXLEN.set(seg, (byte) prefixLen);
            IFA_FLAGS.set(seg, flags);
            IFA_SCOPE.set(seg, scope);
            IFA_INDEX.set(seg, index);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize ifaddrmsg header: " + t.getMessage());
        }
    }

    public static Result<AddressHeader, String> addressFromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("ifaddrmsg segment must not be null");
        }
        if (segment.byteSize() < IFADDR_LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct ifaddrmsg: expected " + IFADDR_LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new AddressHeader(
                (byte) IFA_FAMILY.get(segment),
                (byte) IFA_PREFIXLEN.get(segment),
                (byte) IFA_FLAGS.get(segment),
                (byte) IFA_SCOPE.get(segment),
                (int) IFA_INDEX.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse ifaddrmsg header: " + t.getMessage());
        }
    }

    public static Result<MemorySegment, String> routeToSegment(
        Arena arena,
        byte family,
        byte dstLen,
        byte srcLen,
        byte tos,
        byte table,
        byte protocol,
        byte scope,
        byte type,
        int flags
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(RTMSG_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            RTM_FAMILY.set(seg, family);
            RTM_DST_LEN.set(seg, dstLen);
            RTM_SRC_LEN.set(seg, srcLen);
            RTM_TOS.set(seg, tos);
            RTM_TABLE.set(seg, table);
            RTM_PROTOCOL.set(seg, protocol);
            RTM_SCOPE.set(seg, scope);
            RTM_TYPE.set(seg, type);
            RTM_FLAGS.set(seg, flags);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize rtmsg header: " + t.getMessage());
        }
    }

    public static Result<RouteHeader, String> routeFromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("rtmsg segment must not be null");
        }
        if (segment.byteSize() < RTMSG_LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct rtmsg: expected " + RTMSG_LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new RouteHeader(
                (byte) RTM_FAMILY.get(segment),
                (byte) RTM_DST_LEN.get(segment),
                (byte) RTM_SRC_LEN.get(segment),
                (byte) RTM_TOS.get(segment),
                (byte) RTM_TABLE.get(segment),
                (byte) RTM_PROTOCOL.get(segment),
                (byte) RTM_SCOPE.get(segment),
                (byte) RTM_TYPE.get(segment),
                (int) RTM_FLAGS.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse rtmsg header: " + t.getMessage());
        }
    }

    public static Result<MemorySegment, String> neighborToSegment(
        Arena arena,
        byte family,
        int ifIndex,
        short state,
        byte flags,
        byte type
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(NDMSG_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            NDM_FAMILY.set(seg, family);
            NDM_IFINDEX.set(seg, ifIndex);
            NDM_STATE.set(seg, state);
            NDM_FLAGS.set(seg, flags);
            NDM_TYPE.set(seg, type);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize ndmsg header: " + t.getMessage());
        }
    }

    public static Result<NeighborHeader, String> neighborFromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("ndmsg segment must not be null");
        }
        if (segment.byteSize() < NDMSG_LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct ndmsg: expected " + NDMSG_LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new NeighborHeader(
                (byte) NDM_FAMILY.get(segment),
                (int) NDM_IFINDEX.get(segment),
                (short) NDM_STATE.get(segment),
                (byte) NDM_FLAGS.get(segment),
                (byte) NDM_TYPE.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse ndmsg header: " + t.getMessage());
        }
    }

    public static Result<MemorySegment, String> fibRuleToSegment(
        Arena arena,
        byte family,
        byte dstLen,
        byte srcLen,
        byte tos,
        byte table,
        byte action,
        int flags
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(FIB_RULE_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            FIB_FAMILY.set(seg, family);
            FIB_DST_LEN.set(seg, dstLen);
            FIB_SRC_LEN.set(seg, srcLen);
            FIB_TOS.set(seg, tos);
            FIB_TABLE.set(seg, table);
            FIB_ACTION.set(seg, action);
            FIB_FLAGS.set(seg, flags);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize fib_rule_hdr header: " + t.getMessage());
        }
    }

    public static Result<FibRuleHeader, String> fibRuleFromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("fib_rule_hdr segment must not be null");
        }
        if (segment.byteSize() < FIB_RULE_LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct fib_rule_hdr: expected " + FIB_RULE_LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new FibRuleHeader(
                (byte) FIB_FAMILY.get(segment),
                (byte) FIB_DST_LEN.get(segment),
                (byte) FIB_SRC_LEN.get(segment),
                (byte) FIB_TOS.get(segment),
                (byte) FIB_TABLE.get(segment),
                (byte) FIB_ACTION.get(segment),
                (int) FIB_FLAGS.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse fib_rule_hdr header: " + t.getMessage());
        }
    }

    public static Result<MemorySegment, String> tcToSegment(
        Arena arena,
        byte family,
        int ifIndex,
        int handle,
        int parent,
        int info
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(TCMSG_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            TCM_FAMILY.set(seg, family);
            TCM_IFINDEX.set(seg, ifIndex);
            TCM_HANDLE.set(seg, handle);
            TCM_PARENT.set(seg, parent);
            TCM_INFO.set(seg, info);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize tcmsg header: " + t.getMessage());
        }
    }

    public static Result<TcHeader, String> tcFromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("tcmsg segment must not be null");
        }
        if (segment.byteSize() < TCMSG_LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct tcmsg: expected " + TCMSG_LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new TcHeader(
                (byte) TCM_FAMILY.get(segment),
                (int) TCM_IFINDEX.get(segment),
                (int) TCM_HANDLE.get(segment),
                (int) TCM_PARENT.get(segment),
                (int) TCM_INFO.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse tcmsg header: " + t.getMessage());
        }
    }

    /** Packs TC major and minor 16-bit numbers into a 32-bit TC handle ({@code TC_H_MAKE}). */
    public static int tcMakeHandle(int major, int minor) {
        return ((major & 0xFFFF) << 16) | (minor & 0xFFFF);
    }

    /**
     * Packs TC filter priority and Ethernet protocol (host-order {@code ETH_P_*}, converted to
     * network byte order) into {@code tcm_info} ({@code TC_H_MAKE(prio << 16, htons(protocol))}).
     */
    public static int tcMakeInfo(int priority, short ethProtocol) {
        short protoNet = ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN
            ? Short.reverseBytes(ethProtocol)
            : ethProtocol;
        return ((priority & 0xFFFF) << 16) | Short.toUnsignedInt(protoNet);
    }
}
