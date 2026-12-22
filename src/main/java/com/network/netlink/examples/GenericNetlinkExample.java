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

package com.network.netlink.examples;

import com.network.netlink.facade.networking.EthtoolManager;
import com.network.netlink.facade.networking.OpenVSwitchManager;
import com.network.netlink.facade.networking.PsampleManager;
import com.network.netlink.protocol.generic.GenlController;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Map;

/**
 * Demonstrates Generic Netlink ({@code NETLINK_GENERIC}) family resolution, dynamic multicast
 * group subscriptions via {@link GenericNetlinkManager}, and subsystem facades for
 * {@code ethtool}, Open vSwitch, and {@code psample}.
 *
 * <p>Requires a Linux kernel with {@code AF_NETLINK} support and {@code --enable-native-access=ALL-UNNAMED}.
 */
public final class GenericNetlinkExample {

    private GenericNetlinkExample() {
    }

    public static void main(String[] args) {
        // 1. Build a family resolution request with GenlController
        Result<GenlController, String> ctrlRes = GenlController.open();
        if (ctrlRes instanceof Result.Failure<GenlController, String>(var err)) {
            System.err.println("Could not open GenlController: " + err);
            return;
        }

        try (GenlController controller = ctrlRes.getOrThrow();
             Arena arena = Arena.ofConfined()) {

            MemorySegment lookupReq = controller.buildGetFamilyRequest(EthtoolManager.FAMILY_NAME, arena).getOrThrow();
            System.out.println("Built nlctrl GETFAMILY request for 'ethtool': " + lookupReq.byteSize() + " bytes");

            // 2. Use GenericNetlinkManager directly for any custom Generic Netlink family
            GenlFamilySpec customSpec = new GenlFamilySpec("my_custom_genl", (short) 42, (byte) 1, Map.of("events", 1));
            Result<MemorySegment, String> customCmd = GenericNetlinkManager.open(customSpec)
                .flatMap(genl -> {
                    try (genl) {
                        return genl.buildCommand(
                            (byte) 1,
                            (short) 0,
                            builder -> builder.attrString((short) 1, "hello"),
                            arena
                        );
                    }
                });
            System.out.println("Custom GenericNetlinkManager command built: " + customCmd.isSuccess());

            // 3. Use EthtoolManager
            Result<MemorySegment, String> ethtoolReq = EthtoolManager.open((short) 24, (byte) 1, Map.of("monitor", 2))
                .flatMap(ethtool -> {
                    try (ethtool) {
                        return ethtool.buildRingsGetByDevName("eth0", arena);
                    }
                });
            System.out.println("Ethtool rings request built: " + ethtoolReq.isSuccess());

            // 4. Use OpenVSwitchManager
            Result<MemorySegment, String> ovsReq = OpenVSwitchManager.open(
                    OpenVSwitchManager.FAMILY_FLOW, (short) 31, (byte) 1, Map.of("ovs_flow", 5))
                .flatMap(ovs -> {
                    try (ovs) {
                        return ovs.buildDumpFlows(arena);
                    }
                });
            System.out.println("OVS dump-flows request built: " + ovsReq.isSuccess());

            // 5. Use PsampleManager and subscribe to packet sample multicast group
            Result<Void, String> psampleSub = PsampleManager.open(
                    (short) 28, (byte) 1, Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1))
                .flatMap(psample -> {
                    try (psample) {
                        return psample.subscribePacketSamples();
                    }
                });
            System.out.println("Psample multicast subscription result: " + psampleSub);
        }
    }
}
