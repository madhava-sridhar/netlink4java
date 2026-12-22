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

package com.network.netlink.protocol.generic;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;

public final class GenlHeader {

    public static final byte GENL_VERSION_1 = 1;
    public static final short GENL_RESERVED_ZERO = 0;

    // struct genlmsghdr: cmd (u8), version (u8), reserved (u16) = 4 bytes
    public static final StructLayout LAYOUT = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("cmd"),
        ValueLayout.JAVA_BYTE.withName("version"),
        ValueLayout.JAVA_SHORT.withByteAlignment(2).withName("reserved")
    );

    public static final VarHandle CMD = MethodHandles.insertCoordinates(
        LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("cmd")), 1, 0L);
    public static final VarHandle VERSION = MethodHandles.insertCoordinates(
        LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("version")), 1, 0L);
    public static final VarHandle RESERVED = MethodHandles.insertCoordinates(
        LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("reserved")), 1, 0L);

    public record HeaderData(
        byte cmd,
        byte version,
        short reserved
    ) {}

    private GenlHeader() {
        // Prevent instantiation
    }

    public static Result<MemorySegment, String> toSegment(
        Arena arena,
        byte cmd,
        byte version,
        short reserved
    ) {
        if (arena == null) {
            return Result.failure("Arena must not be null");
        }
        try {
            MemorySegment seg = arena.allocate(LAYOUT.byteSize(), NetlinkLayouts.NLMSG_ALIGNTO);
            CMD.set(seg, cmd);
            VERSION.set(seg, version);
            RESERVED.set(seg, reserved);
            return Result.success(seg);
        } catch (Throwable t) {
            return Result.failure("Failed to serialize genlmsghdr header: " + t.getMessage());
        }
    }

    public static Result<HeaderData, String> fromSegment(MemorySegment segment) {
        if (segment == null || segment.equals(MemorySegment.NULL)) {
            return Result.failure("genlmsghdr segment must not be null");
        }
        if (segment.byteSize() < LAYOUT.byteSize()) {
            return Result.failure(
                "Insufficient bytes for struct genlmsghdr: expected " + LAYOUT.byteSize() +
                ", got " + segment.byteSize()
            );
        }
        try {
            return Result.success(new HeaderData(
                (byte) CMD.get(segment),
                (byte) VERSION.get(segment),
                (short) RESERVED.get(segment)
            ));
        } catch (Throwable t) {
            return Result.failure("Failed to parse genlmsghdr header: " + t.getMessage());
        }
    }
}
