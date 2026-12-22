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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RtNetlinkHeaderTest {

    @Test
    @DisplayName("should verify struct ifinfomsg and ifaddrmsg layout sizes")
    void shouldVerifyLayoutSizes() {
        assertEquals(16L, RtNetlinkHeader.IFINFO_LAYOUT.byteSize());
        assertEquals(8L, RtNetlinkHeader.IFADDR_LAYOUT.byteSize());
    }

    @Test
    @DisplayName("should round-trip struct ifinfomsg header")
    void shouldRoundTripLinkHeader() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> segRes = RtNetlinkHeader.linkToSegment(
                arena,
                RtNetlinkHeader.AF_UNSPEC,
                (short) 1,
                3,
                RtNetlinkHeader.IFF_UP,
                RtNetlinkHeader.IFF_UP
            );
            assertTrue(segRes.isSuccess());

            MemorySegment seg = segRes.getOrThrow();
            assertEquals(16L, seg.byteSize());
            assertEquals((byte) 0, (byte) RtNetlinkHeader.IFI_PAD.get(seg));

            Result<RtNetlinkHeader.LinkHeader, String> parsedRes = RtNetlinkHeader.linkFromSegment(seg);
            assertTrue(parsedRes.isSuccess());

            RtNetlinkHeader.LinkHeader header = parsedRes.getOrThrow();
            assertEquals(RtNetlinkHeader.AF_UNSPEC, header.family());
            assertEquals((short) 1, header.type());
            assertEquals(3, header.index());
            assertEquals(RtNetlinkHeader.IFF_UP, header.flags());
            assertEquals(RtNetlinkHeader.IFF_UP, header.change());
        }
    }

    @Test
    @DisplayName("should round-trip struct ifaddrmsg header")
    void shouldRoundTripAddressHeader() {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> segRes = RtNetlinkHeader.addressToSegment(
                arena,
                RtNetlinkHeader.AF_INET,
                (byte) 24,
                (byte) 0x80,
                (byte) 254,
                5
            );
            assertTrue(segRes.isSuccess());

            MemorySegment seg = segRes.getOrThrow();
            assertEquals(8L, seg.byteSize());

            Result<RtNetlinkHeader.AddressHeader, String> parsedRes = RtNetlinkHeader.addressFromSegment(seg);
            assertTrue(parsedRes.isSuccess());

            RtNetlinkHeader.AddressHeader header = parsedRes.getOrThrow();
            assertEquals(RtNetlinkHeader.AF_INET, header.family());
            assertEquals((byte) 24, header.prefixLen());
            assertEquals((byte) 0x80, header.flags());
            assertEquals((byte) 254, header.scope());
            assertEquals(5, header.index());
        }
    }

    @Test
    @DisplayName("should fail for invalid inputs on link and address headers")
    void shouldFailOnInvalidInputs() {
        assertTrue(RtNetlinkHeader.linkToSegment(null, (byte) 0, (short) 0, 1, 0, 0).isFailure());
        assertTrue(RtNetlinkHeader.linkFromSegment(null).isFailure());
        assertTrue(RtNetlinkHeader.linkFromSegment(MemorySegment.NULL).isFailure());

        assertTrue(RtNetlinkHeader.addressToSegment(null, (byte) 2, (byte) 24, (byte) 0, (byte) 0, 1).isFailure());
        assertTrue(RtNetlinkHeader.addressFromSegment(null).isFailure());
        assertTrue(RtNetlinkHeader.addressFromSegment(MemorySegment.NULL).isFailure());

        try (Arena arena = Arena.ofConfined()) {
            assertTrue(RtNetlinkHeader.addressToSegment(arena, (byte) 2, (byte) -1, (byte) 0, (byte) 0, 1).isFailure());
            assertTrue(RtNetlinkHeader.linkFromSegment(arena.allocate(15)).isFailure());
            assertTrue(RtNetlinkHeader.addressFromSegment(arena.allocate(7)).isFailure());
        }
    }
}
