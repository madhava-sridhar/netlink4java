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

import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GenlHeaderTest {

    @Test
    @DisplayName("should verify struct genlmsghdr layout size and constants")
    void shouldVerifyLayoutAndConstants() {
        assertEquals(4L, GenlHeader.LAYOUT.byteSize());
        assertEquals((byte) 1, GenlHeader.GENL_VERSION_1);
        assertEquals((short) 0, GenlHeader.GENL_RESERVED_ZERO);
    }

    @Test
    @DisplayName("should round-trip struct genlmsghdr header")
    void shouldRoundTripGenlHeader() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> segRes = GenlHeader.toSegment(
                arena,
                (byte) 3,
                GenlHeader.GENL_VERSION_1,
                GenlHeader.GENL_RESERVED_ZERO
            );
            assertTrue(segRes.isSuccess());

            MemorySegment seg = segRes.getOrThrow();
            assertEquals(4L, seg.byteSize());

            Result<GenlHeader.HeaderData, String> parsedRes = GenlHeader.fromSegment(seg);
            assertTrue(parsedRes.isSuccess());

            GenlHeader.HeaderData data = parsedRes.getOrThrow();
            assertEquals((byte) 3, data.cmd());
            assertEquals(GenlHeader.GENL_VERSION_1, data.version());
            assertEquals(GenlHeader.GENL_RESERVED_ZERO, data.reserved());
        }
    }

    @Test
    @DisplayName("should fail for null arena, null segment, or undersized segment")
    void shouldFailOnInvalidInputs() {
        assertTrue(GenlHeader.toSegment(null, (byte) 1, (byte) 1, (short) 0).isFailure());
        assertTrue(GenlHeader.fromSegment(null).isFailure());
        assertTrue(GenlHeader.fromSegment(MemorySegment.NULL).isFailure());

        try (Arena arena = Arena.ofConfined()) {
            assertTrue(GenlHeader.fromSegment(arena.allocate(3)).isFailure());
        }
    }
}
