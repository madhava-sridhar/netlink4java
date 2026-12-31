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
 * at boot or module-load time. Applications must perform a separate {@code CTRL_CMD_GETFAMILY}
 * lookup against the kernel controller ({@code nlctrl}, fixed ID {@link GenlController#GENL_ID_CTRL})
 * for <b>each</b> Generic Netlink family they want to use, and parse both the family ID and the
 * controller's multicast-group metadata ({@link GenlController#CTRL_ATTR_MCAST_GROUPS}) before
 * opening subsystem managers.
 *
 * <p>This example demonstrates five stages:
 * <ol>
 *   <li><b>Family discovery ({@link GenlController}):</b> Opens a {@code NETLINK_GENERIC} socket
 *       for {@code nlctrl} and builds an off-heap {@code CTRL_CMD_GETFAMILY} request for
 *       {@code "ethtool"}. (In production, repeat this lookup once per target family.)</li>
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
 * <p><b>Note on placeholder IDs and multicast groups:</b> Steps 2–5 look up illustrative
 * {@link GenlFamilySpec} entries from {@link #EXAMPLE_PLACEHOLDER_FAMILIES} so each manager can
 * be demonstrated independently without live kernel round-trips. That map is strictly a
 * <b>non-exhaustive</b> set of placeholder examples—real family IDs, protocol versions, and
 * advertised multicast groups depend on the running kernel and loaded modules.
 *
 * <p>In production, perform a separate {@code CTRL_CMD_GETFAMILY} lookup for <b>each</b> family
 * ({@code "my_custom_genl"}, {@code "ethtool"}, {@code "ovs_flow"}, {@code "psample"}, etc.):
 * send the request from {@link GenlController#buildGetFamilyRequest(String, Arena)} via
 * {@code controller.socket().send(...)}, receive the kernel reply, and parse the full metadata—
 * including the multicast-group map from {@link GenlController#CTRL_ATTR_MCAST_GROUPS}—with
 * {@link GenlController#parseFamilySpecResponse(String, MemorySegment, long)} before replacing
 * any placeholder family ID or multicast-group map. (Note that
 * {@link GenlController#parseFamilyIdResponse(String, MemorySegment, long)} returns only the
 * numeric family ID and does not supply the multicast-group map.)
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

    private static final String CUSTOM_FAMILY_NAME = "my_custom_genl";

    /**
     * Illustrative, <b>non-exhaustive</b> placeholder descriptors (family ID, version, and sample
     * multicast-group map) used only for this offline-friendly walkthrough.
     *
     * <p><b>Do not hardcode these IDs in production:</b> Linux assigns Generic Netlink family IDs
     * and multicast group IDs dynamically per kernel/module load, and many families expose
     * additional multicast groups (or none at all) not listed here. Always issue a separate
     * {@code CTRL_CMD_GETFAMILY} request per family and parse its response via
     * {@link GenlController#parseFamilySpecResponse(String, MemorySegment, long)}.
     */
    static final Map<String, GenlFamilySpec> EXAMPLE_PLACEHOLDER_FAMILIES = Map.of(
        CUSTOM_FAMILY_NAME, new GenlFamilySpec(CUSTOM_FAMILY_NAME, (short) 42, (byte) 1, Map.of("events", 1)),
        EthtoolManager.FAMILY_NAME, new GenlFamilySpec(EthtoolManager.FAMILY_NAME, (short) 24, (byte) 1, Map.of("monitor", 2)),
        OpenVSwitchManager.FAMILY_FLOW, new GenlFamilySpec(OpenVSwitchManager.FAMILY_FLOW, (short) 31, (byte) 1, Map.of("ovs_flow", 5)),
        PsampleManager.FAMILY_NAME, new GenlFamilySpec(
            PsampleManager.FAMILY_NAME,
            (short) 28,
            (byte) 1,
            Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
        )
    );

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
            //
            // Each family requires its own CTRL_CMD_GETFAMILY lookup (this request only queries
            // "ethtool"; "my_custom_genl", "ovs_flow", and "psample" each need separate lookups).
            // To resolve a family's live ID, version, and multicast-group map against the kernel:
            //   1. Send `lookupReq` via controller.socket().send(lookupReq).
            //   2. Receive the kernel reply datagram into a buffer.
            //   3. Parse the full GenlFamilySpec (including CTRL_ATTR_MCAST_GROUPS metadata) via
            //      controller.parseFamilySpecResponse(familyName, replyBuf, bytesRead).
            //      (parseFamilyIdResponse() only returns the numeric family ID, not multicast groups.)
            MemorySegment lookupReq = controller.buildGetFamilyRequest(EthtoolManager.FAMILY_NAME, arena).getOrThrow();
            System.out.println("Built nlctrl GETFAMILY request for 'ethtool': " + lookupReq.byteSize() + " bytes");

            // -------------------------------------------------------------------------------------
            // Step 2: Interact with any custom Generic Netlink family using GenericNetlinkManager.
            //
            // Uses an illustrative entry from EXAMPLE_PLACEHOLDER_FAMILIES (non-exhaustive):
            //   - familyName:      "my_custom_genl"
            //   - familyId:        42 (placeholder; resolve via nlctrl in production)
            //   - version:         1  (family protocol version written into genlmsghdr.version)
            //   - multicastGroups: map of group name -> group ID (parse from CTRL_ATTR_MCAST_GROUPS)
            //
            // GenericNetlinkManager.open() opens & binds a dedicated NETLINK_GENERIC socket.
            // buildCommand() serializes nlmsghdr + genlmsghdr (cmd=1, extraFlags=0) and appends
            // a NUL-terminated string TLV attribute (attrType=1, value="hello") into `arena`.
            // The nested try (genl) closes the socket FD as soon as the request buffer is built.
            // -------------------------------------------------------------------------------------
            GenlFamilySpec customSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(CUSTOM_FAMILY_NAME);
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
            // Opens a NETLINK_GENERIC socket for "ethtool" using its placeholder spec from
            // EXAMPLE_PLACEHOLDER_FAMILIES (in production, replace with the GenlFamilySpec parsed
            // by controller.parseFamilySpecResponse(EthtoolManager.FAMILY_NAME, ...)) and
            // serializes an ETHTOOL_MSG_RINGS_GET request carrying ETHTOOL_A_HEADER_DEV_NAME="eth0".
            // The returned MemorySegment is ready to send via ethtool.socket().send(...).
            // -------------------------------------------------------------------------------------
            GenlFamilySpec ethtoolSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(EthtoolManager.FAMILY_NAME);
            Result<MemorySegment, String> ethtoolReq = EthtoolManager.open(
                    ethtoolSpec.familyId(), ethtoolSpec.version(), ethtoolSpec.multicastGroups())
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
            // "ovs_flow"), each requiring its own nlctrl lookup. Here we target FAMILY_FLOW using
            // its placeholder spec from EXAMPLE_PLACEHOLDER_FAMILIES and build an OVS_FLOW_CMD_GET
            // message with NLM_F_DUMP so the kernel streams matching flows as multi-part messages.
            // -------------------------------------------------------------------------------------
            GenlFamilySpec ovsFlowSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(OpenVSwitchManager.FAMILY_FLOW);
            Result<MemorySegment, String> ovsReq = OpenVSwitchManager.open(
                    ovsFlowSpec.familyName(), ovsFlowSpec.familyId(), ovsFlowSpec.version(), ovsFlowSpec.multicastGroups())
                .flatMap(ovs -> {
                    try (ovs) {
                        return ovs.buildDumpFlows(arena);
                    }
                });
            System.out.println("OVS dump-flows request built: " + ovsReq.isSuccess());

            // -------------------------------------------------------------------------------------
            // Step 5: Subscribe to kernel packet-sampling events using PsampleManager.
            //
            // Opens a NETLINK_GENERIC socket for "psample" using its placeholder spec from
            // EXAMPLE_PLACEHOLDER_FAMILIES (in production, resolve "psample" with its own
            // CTRL_CMD_GETFAMILY lookup and parse CTRL_ATTR_MCAST_GROUPS via
            // parseFamilySpecResponse() to obtain the live "packets" group ID). Calling
            // subscribePacketSamples() executes setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP)
            // so the kernel delivers sampled packet notifications to this socket.
            // -------------------------------------------------------------------------------------
            GenlFamilySpec psampleSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(PsampleManager.FAMILY_NAME);
            Result<Void, String> psampleSub = PsampleManager.open(
                    psampleSpec.familyId(), psampleSpec.version(), psampleSpec.multicastGroups())
                .flatMap(psample -> {
                    try (psample) {
                        return psample.subscribePacketSamples();
                    }
                });
            System.out.println("Psample multicast subscription result: " + psampleSub);
        }
    }
}
