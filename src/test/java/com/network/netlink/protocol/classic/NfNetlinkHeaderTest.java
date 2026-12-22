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

import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NfNetlinkHeaderTest {

    @Test
    @DisplayName("should verify struct nfgenmsg layout size and constants")
    void shouldVerifyLayoutAndConstants() {
        assertEquals(4L, NfNetlinkHeader.LAYOUT.byteSize());
        assertEquals((byte) 0, NfNetlinkHeader.NFNETLINK_V0);
        assertEquals((byte) 1, NfNetlinkHeader.NFPROTO_INET);
        assertEquals((byte) 2, NfNetlinkHeader.NFPROTO_IPV4);
        assertEquals((byte) 10, NfNetlinkHeader.NFPROTO_IPV6);
    }

    @Test
    @DisplayName("should round-trip nfgenmsg header with big-endian res_id")
    void shouldRoundTripNfNetlinkHeader() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> segRes = NfNetlinkHeader.toSegment(
                arena,
                NfNetlinkHeader.NFPROTO_INET,
                NfNetlinkHeader.NFNETLINK_V0,
                (short) 0x1234
            );
            assertTrue(segRes.isSuccess());

            MemorySegment seg = segRes.getOrThrow();
            assertEquals(4L, seg.byteSize());
            assertEquals((byte) 0x12, seg.get(ValueLayout.JAVA_BYTE, 2));
            assertEquals((byte) 0x34, seg.get(ValueLayout.JAVA_BYTE, 3));

            Result<NfNetlinkHeader.HeaderData, String> parsedRes = NfNetlinkHeader.fromSegment(seg);
            assertTrue(parsedRes.isSuccess());

            NfNetlinkHeader.HeaderData data = parsedRes.getOrThrow();
            assertEquals(NfNetlinkHeader.NFPROTO_INET, data.family());
            assertEquals(NfNetlinkHeader.NFNETLINK_V0, data.version());
            assertEquals((short) 0x1234, data.resId());
        }
    }

    @Test
    @DisplayName("should fail for null arena, null segment, or undersized segment")
    void shouldFailOnInvalidInputs() {
        assertTrue(NfNetlinkHeader.toSegment(null, (byte) 1, (byte) 0, (short) 0).isFailure());
        assertTrue(NfNetlinkHeader.fromSegment(null).isFailure());
        assertTrue(NfNetlinkHeader.fromSegment(MemorySegment.NULL).isFailure());

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment tooSmall = arena.allocate(3);
            assertTrue(NfNetlinkHeader.fromSegment(tooSmall).isFailure());
        }
    }
}
