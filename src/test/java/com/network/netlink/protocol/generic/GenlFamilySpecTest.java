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

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GenlFamilySpecTest {

    @Test
    @DisplayName("should validate familyName and familyId on construction")
    void shouldValidateConstructorArguments() {
        assertThrows(IllegalArgumentException.class, () -> new GenlFamilySpec(null, (short) 20, (byte) 1, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new GenlFamilySpec("  ", (short) 20, (byte) 1, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new GenlFamilySpec("ethtool", (short) 0, (byte) 1, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new GenlFamilySpec("ethtool", (short) -1, (byte) 1, Map.of()));
    }

    @Test
    @DisplayName("should defensively copy multicastGroups and resolve group IDs")
    void shouldResolveMulticastGroupIds() {
        Map<String, Integer> mutable = new HashMap<>();
        mutable.put("monitor", 5);
        GenlFamilySpec spec = new GenlFamilySpec("ethtool", (short) 24, (byte) 1, mutable);
        mutable.put("extra", 99);

        assertEquals(1, spec.multicastGroups().size());
        Result<Integer, String> found = spec.groupId("monitor");
        assertTrue(found.isSuccess());
        assertEquals(5, found.getOrThrow());

        assertTrue(spec.groupId("extra").isFailure());
        assertTrue(spec.groupId("unknown").isFailure());
        assertTrue(spec.groupId("").isFailure());
        assertTrue(spec.groupId(null).isFailure());

        GenlFamilySpec nullGroups = new GenlFamilySpec("psample", (short) 28, (byte) 1, null);
        assertTrue(nullGroups.multicastGroups().isEmpty());
    }
}
