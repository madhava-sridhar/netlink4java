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
import java.lang.foreign.MemorySegment;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

public final class NfNetlinkHeader {

    public static final byte NFNETLINK_V0 = 0;

    // Common address families for nfgen_family
    public static final byte AF_UNSPEC = 0;
    public static final byte NFPROTO_INET = 1;
    public static final byte NFPROTO_IPV4 = 2;
    public static final byte NFPROTO_ARP = 3;
    public static final byte NFPROTO_NETDEV = 5;
    public static final byte NFPROTO_BRIDGE = 7;
    public static final byte NFPROTO_IPV6 = 10;

    // struct nfgenmsg: nfgen_family (u8), version (u8), res_id (__be16) = 4 bytes
    public static final StructLayout LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("nfgen_family"),
        ValueLayout.JAVA_BYTE.withName("version"),
        ValueLayout.JAVA_SHORT.withByteAlignment(2)
            .withOrder(ByteOrder.BIG_ENDIAN)
            .withName("res_id")
    );

    public static final VarHandle FAMILY = MethodHandles.insertCoordinates(
        LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("nfgen_family")), 1, 0L);
    public static final VarHandle VERSION = MethodHandles.insertCoordinates(
        LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("version")), 1, 0L);
    public static final VarHandle RES_ID = MethodHandles.insertCoordinates(
        LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("res_id")), 1, 0L);

    public record HeaderData(
        byte family,
        byte version,
        short resId
    ) {}

    private NfNetlinkHeader() {
        // Prevent instantiation
    }

    public static Result<MemorySegment, String> toSegment(
        Arena arena,
        byte family,
        byte version,
        short resId
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            FAMILY.set(seg, family);
            VERSION.set(seg, version);
            RES_ID.set(seg, resId);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize nfgenmsg header: " + t.getMessage());
        }
    }

    public static Result<HeaderData, String> fromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("nfgenmsg segment must not be null");
        }
        if (segment.byteSize() < LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct nfgenmsg: expected " + LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            byte family = (byte) FAMILY.get(segment);
            byte version = (byte) VERSION.get(segment);
            short resId = (short) RES_ID.get(segment);
            return Result.success(new HeaderData(family, version, resId));
        } catch (Throwable t) {
            return Result.failure("Failed to parse nfgenmsg header: " + t.getMessage());
        }
    }
}
