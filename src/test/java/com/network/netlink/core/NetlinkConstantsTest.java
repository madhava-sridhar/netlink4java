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

package com.network.netlink.core;

import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkConstantsTest {

    @Test
    @DisplayName("should define standard Linux Netlink socket and multicast constants")
    void shouldDefineNetlinkConstants() {
        assertEquals(16, NetlinkConstants.AF_NETLINK);
        assertEquals(3, NetlinkConstants.SOCK_RAW);
        assertEquals(2, NetlinkConstants.SOCK_DGRAM);
        assertNotEquals(NetlinkConstants.SOCK_RAW, NetlinkConstants.SOCK_DGRAM);

        assertEquals(270, NetlinkConstants.SOL_NETLINK);
        assertEquals(1, NetlinkConstants.NETLINK_ADD_MEMBERSHIP);
        assertEquals(2, NetlinkConstants.NETLINK_DROP_MEMBERSHIP);

        assertEquals(32 * 1024, NetlinkConstants.DEFAULT_RECV_BUFFER_SIZE);
        assertEquals((short) 0x0001, NetlinkConstants.POLLIN);
        assertEquals((short) 0x0008, NetlinkConstants.POLLERR);
        assertEquals((short) 0x0010, NetlinkConstants.POLLHUP);
        assertEquals((short) 0x0020, NetlinkConstants.POLLNVAL);
        assertEquals(4, NetlinkConstants.EINTR);
        assertTrue(NetlinkConstants.MSG_DONTWAIT > 0);
        assertTrue(NetlinkConstants.MSG_TRUNC > 0);
        assertTrue(NetlinkConstants.EAGAIN > 0);
        assertEquals(NetlinkConstants.EAGAIN, NetlinkConstants.EWOULDBLOCK);
        assertTrue(NetlinkConstants.SOL_SOCKET > 0);
        assertTrue(NetlinkConstants.SO_RCVBUF > 0);
        assertTrue(NetlinkConstants.SOCK_CLOEXEC >= 0);
        assertTrue(NetlinkConstants.SOCK_NONBLOCK >= 0);
    }

    @Test
    @DisplayName("should detect Linux vs non-Linux operating systems and report unsupported OS error")
    void shouldDetectOsAndRequireLinux() {
        assertTrue(NetlinkConstants.isLinuxOs("Linux"));
        assertTrue(NetlinkConstants.isLinuxOs("linux"));
        assertFalse(NetlinkConstants.isLinuxOs("Mac OS X"));
        assertFalse(NetlinkConstants.isLinuxOs("Windows 11"));
        assertFalse(NetlinkConstants.isLinuxOs("FreeBSD"));
        assertFalse(NetlinkConstants.isLinuxOs(""));
        assertFalse(NetlinkConstants.isLinuxOs(null));

        assertTrue(NetlinkConstants.requireLinux("Linux").isSuccess());

        Result<Void, String> macRes = NetlinkConstants.requireLinux("Mac OS X");
        assertTrue(macRes.isFailure());
        if (macRes instanceof Result.Failure<Void, String>(var err)) {
            assertTrue(err.contains("Linux"), "Expected Linux mention: " + err);
            assertTrue(err.contains("Mac OS X"), "Expected detected OS name: " + err);
        }

        Result<Void, String> winRes = NetlinkConstants.requireLinux("Windows 11");
        assertTrue(winRes.isFailure());
        if (winRes instanceof Result.Failure<Void, String>(var err)) {
            assertTrue(err.contains("Windows 11"), "Expected detected OS name: " + err);
        }

        Result<Void, String> blankRes = NetlinkConstants.requireLinux(" ");
        assertTrue(blankRes.isFailure());
        if (blankRes instanceof Result.Failure<Void, String>(var err)) {
            assertTrue(err.contains("unknown"), "Expected fallback OS name: " + err);
        }

        assertFalse(NetlinkConstants.currentOsName().isBlank());
    }

    @Test
    @DisplayName("should declare NetlinkConstants as non-instantiable final utility class")
    void shouldBeFinalUtilityClass() throws NoSuchMethodException {
        assertTrue(Modifier.isFinal(NetlinkConstants.class.getModifiers()));
        var ctor = NetlinkConstants.class.getDeclaredConstructor();
        assertTrue(Modifier.isPrivate(ctor.getModifiers()));
    }
}
