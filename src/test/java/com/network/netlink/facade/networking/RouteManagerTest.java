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

package com.network.netlink.facade.networking;

import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RouteManagerTest {

    @Test
    @DisplayName("should verify RouteManager constants")
    void shouldVerifyConstants() {
        assertEquals(0, RouteManager.NETLINK_ROUTE);
        assertEquals((short) 16, RouteManager.RTM_NEWLINK);
        assertEquals((short) 20, RouteManager.RTM_NEWADDR);
        assertEquals((short) 24, RouteManager.RTM_NEWROUTE);
    }

    @Test
    @DisplayName("should encode interface state and IPv4/IPv6 address updates")
    void shouldEncodeRouteOperations() {
        try (RouteManager manager = new RouteManager(null)) {
            assertTrue(manager.setInterfaceUp(1, true).isSuccess());
            assertTrue(manager.setInterfaceUp(1, false).isSuccess());

            assertTrue(manager.addIpAddress(2, "192.168.1.10", 24).isSuccess());
            assertTrue(manager.addIpAddress(2, "2001:db8::1", 64).isSuccess());

            // Non-blocking literal parsing rejects hostnames and blank strings immediately without DNS
            assertTrue(manager.addIpAddress(2, "localhost", 24).isFailure());
            assertTrue(manager.addIpAddress(2, "not.a.valid.ip.address.invalid", 24).isFailure());
            assertTrue(manager.addIpAddress(2, "  ", 24).isFailure());
            assertTrue(manager.addIpAddress(2, null, 24).isFailure());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live NETLINK_ROUTE socket on Linux")
    void shouldOpenLiveRouteManagerOnLinux() {
        Result<RouteManager, String> openRes = RouteManager.open();
        assertTrue(openRes.isSuccess(), () -> "NETLINK_ROUTE failed: " + openRes);
        try (RouteManager manager = openRes.getOrThrow();
             Arena arena = Arena.ofConfined()) {
            assertTrue(manager.buildSetInterfaceUpRequest(1, true, arena).isSuccess());
        }
    }
}
