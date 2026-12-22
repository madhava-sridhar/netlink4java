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
import java.util.Map;

/**
 * Reusable descriptor for a Generic Netlink family, encapsulating its resolved
 * family ID, interface version, and named multicast groups.
 */
public record GenlFamilySpec(
    String familyName,
    short familyId,
    byte version,
    Map<String, Integer> multicastGroups
) {
    public GenlFamilySpec {
        if (familyName == null || familyName.isBlank()) {
            throw new IllegalArgumentException("familyName must not be blank");
        }
        if (familyId <= 0) {
            throw new IllegalArgumentException("familyId must be positive");
        }
        multicastGroups = multicastGroups == null ? Map.of() : Map.copyOf(multicastGroups);
    }

    public Result<Integer, String> groupId(String groupName) {
        if (groupName == null || groupName.isBlank()) {
            return Result.failure("Multicast group name must not be blank");
        }
        Integer id = multicastGroups.get(groupName);
        if (id == null) {
            return Result.failure("Unknown multicast group '" + groupName + "' for family '" + familyName + "'");
        }
        return Result.success(id);
    }
}
