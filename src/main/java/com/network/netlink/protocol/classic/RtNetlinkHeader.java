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

public final class RtNetlinkHeader {

    public static final byte AF_UNSPEC = 0;
    public static final byte AF_INET = 2;
    public static final byte AF_INET6 = 10;

    public static final int IFF_UP = 0x1;

    // struct ifinfomsg (16 bytes: family u8, pad u8, type u16, index i32, flags u32, change u32)
    public static final StructLayout IFINFO_LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("ifi_family"),
        ValueLayout.JAVA_BYTE.withName("ifi_pad"),
        ValueLayout.JAVA_SHORT.withByteAlignment(2).withName("ifi_type"),
        ValueLayout.JAVA_INT.withByteAlignment(4).withName("ifi_index"),
        ValueLayout.JAVA_INT.withByteAlignment(4).withName("ifi_flags"),
        ValueLayout.JAVA_INT.withByteAlignment(4).withName("ifi_change")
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
        ValueLayout.JAVA_INT.withByteAlignment(4).withName("ifa_index")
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
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        if (prefixLen < 0) {
            return Result.failure("Prefix length must not be negative: " + prefixLen);
        }
        try {
            MemorySegment seg = arena.allocate(IFADDR_LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            IFA_FAMILY.set(seg, family);
            IFA_PREFIXLEN.set(seg, prefixLen);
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
}
