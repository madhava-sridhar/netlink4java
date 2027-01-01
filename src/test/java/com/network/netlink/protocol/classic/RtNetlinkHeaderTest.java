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
    @DisplayName("should verify struct ifinfomsg, ifaddrmsg, rtmsg, ndmsg, fib_rule_hdr, and tcmsg layout sizes")
    void shouldVerifyLayoutSizes() {
        assertEquals(16L, RtNetlinkHeader.IFINFO_LAYOUT.byteSize());
        assertEquals(8L, RtNetlinkHeader.IFADDR_LAYOUT.byteSize());
        assertEquals(12L, RtNetlinkHeader.RTMSG_LAYOUT.byteSize());
        assertEquals(12L, RtNetlinkHeader.NDMSG_LAYOUT.byteSize());
        assertEquals(12L, RtNetlinkHeader.FIB_RULE_LAYOUT.byteSize());
        assertEquals(20L, RtNetlinkHeader.TCMSG_LAYOUT.byteSize());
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
    @DisplayName("should round-trip struct rtmsg header")
    void shouldRoundTripRouteHeader() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seg = RtNetlinkHeader.routeToSegment(
                arena,
                RtNetlinkHeader.AF_INET,
                (byte) 24,
                (byte) 0,
                (byte) 0,
                RtNetlinkHeader.RT_TABLE_MAIN,
                RtNetlinkHeader.RTPROT_STATIC,
                RtNetlinkHeader.RT_SCOPE_UNIVERSE,
                RtNetlinkHeader.RTN_UNICAST,
                0x10
            ).getOrThrow();
            assertEquals(12L, seg.byteSize());

            RtNetlinkHeader.RouteHeader header = RtNetlinkHeader.routeFromSegment(seg).getOrThrow();
            assertEquals(RtNetlinkHeader.AF_INET, header.family());
            assertEquals((byte) 24, header.dstLen());
            assertEquals(RtNetlinkHeader.RT_TABLE_MAIN, header.table());
            assertEquals(RtNetlinkHeader.RTPROT_STATIC, header.protocol());
            assertEquals(RtNetlinkHeader.RT_SCOPE_UNIVERSE, header.scope());
            assertEquals(RtNetlinkHeader.RTN_UNICAST, header.type());
            assertEquals(0x10, header.flags());

            assertTrue(RtNetlinkHeader.routeToSegment(null, (byte) 2, (byte) 0, (byte) 0, (byte) 0,
                (byte) 0, (byte) 0, (byte) 0, (byte) 0, 0).isFailure());
            assertTrue(RtNetlinkHeader.routeFromSegment(arena.allocate(11)).isFailure());
        }
    }

    @Test
    @DisplayName("should round-trip ndmsg, fib_rule_hdr, and tcmsg headers")
    void shouldRoundTripNeighborFibRuleAndTcHeaders() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment ndSeg = RtNetlinkHeader.neighborToSegment(
                arena, RtNetlinkHeader.AF_INET, 4, RtNetlinkHeader.NUD_PERMANENT, (byte) 0x02, RtNetlinkHeader.RTN_UNICAST
            ).getOrThrow();
            assertEquals(12L, ndSeg.byteSize());
            RtNetlinkHeader.NeighborHeader nd = RtNetlinkHeader.neighborFromSegment(ndSeg).getOrThrow();
            assertEquals(RtNetlinkHeader.AF_INET, nd.family());
            assertEquals(4, nd.ifIndex());
            assertEquals(RtNetlinkHeader.NUD_PERMANENT, nd.state());
            assertEquals((byte) 0x02, nd.flags());
            assertEquals(RtNetlinkHeader.RTN_UNICAST, nd.type());

            MemorySegment fibSeg = RtNetlinkHeader.fibRuleToSegment(
                arena, RtNetlinkHeader.AF_INET6, (byte) 64, (byte) 48, (byte) 0,
                RtNetlinkHeader.RT_TABLE_MAIN, RtNetlinkHeader.FR_ACT_TO_TBL, 0x04
            ).getOrThrow();
            assertEquals(12L, fibSeg.byteSize());
            RtNetlinkHeader.FibRuleHeader fib = RtNetlinkHeader.fibRuleFromSegment(fibSeg).getOrThrow();
            assertEquals(RtNetlinkHeader.AF_INET6, fib.family());
            assertEquals((byte) 64, fib.dstLen());
            assertEquals((byte) 48, fib.srcLen());
            assertEquals(RtNetlinkHeader.RT_TABLE_MAIN, fib.table());
            assertEquals(RtNetlinkHeader.FR_ACT_TO_TBL, fib.action());
            assertEquals(0x04, fib.flags());

            int handle = RtNetlinkHeader.tcMakeHandle(1, 0);
            assertEquals(0x00010000, handle);
            int info = RtNetlinkHeader.tcMakeInfo(100, (short) 0x0800);
            assertEquals(100, info >>> 16);

            MemorySegment tcSeg = RtNetlinkHeader.tcToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, 3, handle, RtNetlinkHeader.TC_H_ROOT, info
            ).getOrThrow();
            assertEquals(20L, tcSeg.byteSize());
            RtNetlinkHeader.TcHeader tc = RtNetlinkHeader.tcFromSegment(tcSeg).getOrThrow();
            assertEquals(3, tc.ifIndex());
            assertEquals(handle, tc.handle());
            assertEquals(RtNetlinkHeader.TC_H_ROOT, tc.parent());
            assertEquals(info, tc.info());

            assertTrue(RtNetlinkHeader.neighborFromSegment(arena.allocate(11)).isFailure());
            assertTrue(RtNetlinkHeader.fibRuleFromSegment(arena.allocate(11)).isFailure());
            assertTrue(RtNetlinkHeader.tcFromSegment(arena.allocate(19)).isFailure());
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
            assertTrue(RtNetlinkHeader.addressToSegment(arena, RtNetlinkHeader.AF_INET, 33, (byte) 0, (byte) 0, 1).isFailure());
            assertTrue(RtNetlinkHeader.addressToSegment(arena, RtNetlinkHeader.AF_INET6, 129, (byte) 0, (byte) 0, 1).isFailure());
            assertTrue(RtNetlinkHeader.addressToSegment(arena, RtNetlinkHeader.AF_INET6, -1, (byte) 0, (byte) 0, 1).isFailure());
            MemorySegment v6Prefix128 = RtNetlinkHeader.addressToSegment(
                arena, RtNetlinkHeader.AF_INET6, 128, (byte) 0, (byte) 0, 1
            ).getOrThrow();
            assertEquals(128, Byte.toUnsignedInt(RtNetlinkHeader.addressFromSegment(v6Prefix128).getOrThrow().prefixLen()));
            assertTrue(RtNetlinkHeader.linkFromSegment(arena.allocate(15)).isFailure());
            assertTrue(RtNetlinkHeader.addressFromSegment(arena.allocate(7)).isFailure());
        }
    }

    @Test
    @DisplayName("should decode all rtnetlink headers safely from unaligned heap/odd-offset segments")
    void shouldDecodeHeadersFromUnalignedSegments() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment linkSeg = RtNetlinkHeader.linkToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, (short) 1, 7, RtNetlinkHeader.IFF_UP, 0
            ).getOrThrow();
            MemorySegment addrSeg = RtNetlinkHeader.addressToSegment(
                arena, RtNetlinkHeader.AF_INET6, 128, (byte) 0x80, RtNetlinkHeader.RT_SCOPE_UNIVERSE, 7
            ).getOrThrow();
            MemorySegment routeSeg = RtNetlinkHeader.routeToSegment(
                arena, RtNetlinkHeader.AF_INET, (byte) 24, (byte) 0, (byte) 0,
                RtNetlinkHeader.RT_TABLE_MAIN, RtNetlinkHeader.RTPROT_STATIC,
                RtNetlinkHeader.RT_SCOPE_UNIVERSE, RtNetlinkHeader.RTN_UNICAST, 0x10
            ).getOrThrow();
            MemorySegment neighSeg = RtNetlinkHeader.neighborToSegment(
                arena, RtNetlinkHeader.AF_INET, 7, RtNetlinkHeader.NUD_REACHABLE, (byte) 0x02, RtNetlinkHeader.RTN_UNICAST
            ).getOrThrow();
            MemorySegment ruleSeg = RtNetlinkHeader.fibRuleToSegment(
                arena, RtNetlinkHeader.AF_INET, (byte) 24, (byte) 0, (byte) 0,
                RtNetlinkHeader.RT_TABLE_MAIN, RtNetlinkHeader.FR_ACT_TO_TBL, 0x04
            ).getOrThrow();
            MemorySegment tcSeg = RtNetlinkHeader.tcToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, 7, RtNetlinkHeader.tcMakeHandle(1, 0),
                RtNetlinkHeader.TC_H_ROOT, RtNetlinkHeader.tcMakeInfo(100, (short) 0x0800)
            ).getOrThrow();

            assertEquals(7, RtNetlinkHeader.linkFromSegment(unalignedCopy(linkSeg)).getOrThrow().index());
            assertEquals(128, Byte.toUnsignedInt(RtNetlinkHeader.addressFromSegment(unalignedCopy(addrSeg)).getOrThrow().prefixLen()));
            assertEquals(0x10, RtNetlinkHeader.routeFromSegment(unalignedCopy(routeSeg)).getOrThrow().flags());
            assertEquals(7, RtNetlinkHeader.neighborFromSegment(unalignedCopy(neighSeg)).getOrThrow().ifIndex());
            assertEquals(0x04, RtNetlinkHeader.fibRuleFromSegment(unalignedCopy(ruleSeg)).getOrThrow().flags());
            assertEquals(7, RtNetlinkHeader.tcFromSegment(unalignedCopy(tcSeg)).getOrThrow().ifIndex());
        }
    }

    private static MemorySegment unalignedCopy(MemorySegment src) {
        byte[] arr = new byte[(int) src.byteSize() + 1];
        MemorySegment.copy(src, java.lang.foreign.ValueLayout.JAVA_BYTE, 0L, arr, 1, (int) src.byteSize());
        return MemorySegment.ofArray(arr).asSlice(1L, src.byteSize());
    }
}
