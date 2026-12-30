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
 * End-to-end walkthrough of Linux Generic Netlink ({@code NETLINK_GENERIC}, protocol {@code 16}).
 *
 * <p>Unlike Classic Netlink subsystems (which have fixed protocol numbers such as
 * {@code NETLINK_ROUTE}), Generic Netlink multiplexes many kernel subsystems over a single
 * protocol and assigns numeric <em>family IDs</em> and <em>multicast group IDs</em> dynamically
 * at boot or module-load time. Applications first query the kernel controller ({@code nlctrl},
 * fixed ID {@link GenlController#GENL_ID_CTRL}) to resolve those IDs, then open subsystem
 * managers using the resolved metadata.
 *
 * <p>This example demonstrates five stages:
 * <ol>
 *   <li><b>Family discovery ({@link GenlController}):</b> Opens a {@code NETLINK_GENERIC} socket
 *       for {@code nlctrl} and builds an off-heap {@code CTRL_CMD_GETFAMILY} request to resolve
 *       the {@code "ethtool"} family ID.</li>
 *   <li><b>Custom Generic Netlink family ({@link GenericNetlinkManager}):</b> Describes an
 *       arbitrary family via {@link GenlFamilySpec}, opens a bound socket, and builds a custom
 *       command containing a 4-byte aligned string TLV attribute.</li>
 *   <li><b>{@code ethtool} facade ({@link EthtoolManager}):</b> Opens the typed {@code ethtool}
 *       manager and constructs an {@code ETHTOOL_MSG_RINGS_GET} request for interface
 *       {@code "eth0"}.</li>
 *   <li><b>Open vSwitch facade ({@link OpenVSwitchManager}):</b> Opens the {@code ovs_flow}
 *       manager and constructs a multi-part dump request ({@code OVS_FLOW_CMD_GET} with
 *       {@code NLM_F_DUMP}).</li>
 *   <li><b>{@code psample} multicast subscription ({@link PsampleManager}):</b> Opens the
 *       {@code psample} facade and joins its {@code "packets"} multicast group via
 *       {@code setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP)}.</li>
 * </ol>
 *
 * <p><b>Note on placeholder IDs:</b> Steps 2–5 use illustrative family IDs ({@code 42},
 * {@code 24}, {@code 31}, {@code 28}) and multicast group IDs so each manager can be demonstrated
 * independently. In production, send the {@code CTRL_CMD_GETFAMILY} request from Step 1 over
 * {@code controller.socket().send(...)} and parse the kernel response via
 * {@link GenlController#parseFamilyIdResponse} to obtain the live IDs for your kernel.
 *
 * <p><b>Requirements:</b> Linux kernel with {@code AF_NETLINK} support and JVM flag
 * {@code --enable-native-access=ALL-UNNAMED}. On non-Linux systems, {@link GenlController#open()}
 * fails fast with an unsupported-OS {@link Result.Failure}.
 *
 * <pre>{@code
 * mvn compile
 * java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.GenericNetlinkExample
 * }</pre>
 */
public final class GenericNetlinkExample {

    private GenericNetlinkExample() {
    }

    /**
     * Runs the Generic Netlink example sequence on Linux.
     *
     * @param args unused command-line arguments
     */
    public static void main(String[] args) {
        // -----------------------------------------------------------------------------------------
        // Step 1: Open the Generic Netlink controller ("nlctrl", fixed family ID 16) and build a
        // CTRL_CMD_GETFAMILY request for the "ethtool" subsystem.
        //
        // GenlController.open() checks that we are running on Linux, creates a non-blocking
        // AF_NETLINK / SOCK_RAW / NETLINK_GENERIC socket, and binds it to an auto-assigned port ID.
        // -----------------------------------------------------------------------------------------
        Result<GenlController, String> ctrlRes = GenlController.open();
        if (ctrlRes instanceof Result.Failure<GenlController, String>(var err)) {
            System.err.println("Could not open GenlController: " + err);
            return;
        }

        // Arena.ofConfined() owns the off-heap MemorySegments built below and frees them
        // deterministically when the try-with-resources block exits.
        try (GenlController controller = ctrlRes.getOrThrow();
             Arena arena = Arena.ofConfined()) {

            // Builds an off-heap frame: [nlmsghdr (type=GENL_ID_CTRL=16, NLM_F_REQUEST|NLM_F_ACK)]
            //                         + [genlmsghdr (cmd=CTRL_CMD_GETFAMILY=3, version=1)]
            //                         + [nlattr (CTRL_ATTR_FAMILY_NAME=2, "ethtool\0")]
            // To resolve the live ID against the kernel, transmit this segment with
            // controller.socket().send(lookupReq), receive the reply, and decode it with
            // controller.parseFamilyIdResponse(EthtoolManager.FAMILY_NAME, replyBuf, bytesRead).
            MemorySegment lookupReq = controller.buildGetFamilyRequest(EthtoolManager.FAMILY_NAME, arena).getOrThrow();
            System.out.println("Built nlctrl GETFAMILY request for 'ethtool': " + lookupReq.byteSize() + " bytes");

            // -------------------------------------------------------------------------------------
            // Step 2: Interact with any custom Generic Netlink family using GenericNetlinkManager.
            //
            // GenlFamilySpec captures the kernel-assigned metadata for a family:
            //   - familyName:      "my_custom_genl"
            //   - familyId:        42 (illustrative placeholder; normally resolved via nlctrl)
            //   - version:         1  (family protocol version written into genlmsghdr.version)
            //   - multicastGroups: map of symbolic group name -> kernel-assigned group ID
            //
            // GenericNetlinkManager.open() opens & binds a dedicated NETLINK_GENERIC socket.
            // buildCommand() serializes nlmsghdr + genlmsghdr (cmd=1, extraFlags=0) and appends
            // a NUL-terminated string TLV attribute (attrType=1, value="hello") into `arena`.
            // The nested try (genl) closes the socket FD as soon as the request buffer is built.
            // -------------------------------------------------------------------------------------
            GenlFamilySpec customSpec = new GenlFamilySpec("my_custom_genl", (short) 42, (byte) 1, Map.of("events", 1));
            Result<MemorySegment, String> customCmd = GenericNetlinkManager.open(customSpec)
                .flatMap(genl -> {
                    try (genl) {
                        return genl.buildCommand(
                            (byte) 1,   // family-specific command ID (genlmsghdr.cmd)
                            (short) 0,  // extra nlmsghdr flags beyond NLM_F_REQUEST | NLM_F_ACK
                            builder -> builder.attrString((short) 1, "hello"), // TLV attr type 1
                            arena
                        );
                    }
                });
            System.out.println("Custom GenericNetlinkManager command built: " + customCmd.isSuccess());

            // -------------------------------------------------------------------------------------
            // Step 3: Build an ethtool ring-parameter query using EthtoolManager.
            //
            // Opens a NETLINK_GENERIC socket for the "ethtool" family (using illustrative family
            // ID 24, version 1, and multicast group "monitor" -> 2) and serializes an
            // ETHTOOL_MSG_RINGS_GET request carrying ETHTOOL_A_HEADER_DEV_NAME = "eth0".
            // The returned MemorySegment is ready to send via ethtool.socket().send(...).
            // -------------------------------------------------------------------------------------
            Result<MemorySegment, String> ethtoolReq = EthtoolManager.open((short) 24, (byte) 1, Map.of("monitor", 2))
                .flatMap(ethtool -> {
                    try (ethtool) {
                        return ethtool.buildRingsGetByDevName("eth0", arena);
                    }
                });
            System.out.println("Ethtool rings request built: " + ethtoolReq.isSuccess());

            // -------------------------------------------------------------------------------------
            // Step 4: Build an Open vSwitch flow-table dump request using OpenVSwitchManager.
            //
            // Open vSwitch exposes separate Generic Netlink families ("ovs_datapath", "ovs_vport",
            // "ovs_flow"). Here we target FAMILY_FLOW (illustrative family ID 31, version 1,
            // multicast group "ovs_flow" -> 5) and build an OVS_FLOW_CMD_GET message with
            // NLM_F_DUMP so the kernel streams all matching flow entries as multi-part messages.
            // -------------------------------------------------------------------------------------
            Result<MemorySegment, String> ovsReq = OpenVSwitchManager.open(
                    OpenVSwitchManager.FAMILY_FLOW, (short) 31, (byte) 1, Map.of("ovs_flow", 5))
                .flatMap(ovs -> {
                    try (ovs) {
                        return ovs.buildDumpFlows(arena);
                    }
                });
            System.out.println("OVS dump-flows request built: " + ovsReq.isSuccess());

            // -------------------------------------------------------------------------------------
            // Step 5: Subscribe to kernel packet-sampling events using PsampleManager.
            //
            // Opens a NETLINK_GENERIC socket for the "psample" family (illustrative family ID 28,
            // version 1, multicast group "packets" -> 1) and calls subscribePacketSamples(), which
            // executes a live setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, groupId) syscall so
            // the kernel delivers sampled packet notifications to this socket.
            // -------------------------------------------------------------------------------------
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
