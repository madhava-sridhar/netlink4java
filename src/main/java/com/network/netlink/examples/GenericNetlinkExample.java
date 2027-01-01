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
 * Shell-to-Netlink migration walkthrough for Linux Generic Netlink ({@code NETLINK_GENERIC},
 * protocol {@code 16}) subsystems: {@code genl}, {@code ethtool}, {@code ovs-dpctl}, and
 * {@code psample}.
 *
 * <p>Developers replacing {@link ProcessBuilder} invocations of {@code genl}, {@code ethtool}, or
 * {@code ovs-dpctl} can map each CLI command directly to its Generic Netlink facade:
 *
 * <table>
 *   <caption>Shell Command to netlink4java Mapping (Generic Netlink)</caption>
 *   <thead>
 *     <tr><th>Traditional Shell Command</th><th>netlink4java Equivalent</th></tr>
 *   </thead>
 *   <tbody>
 *     <tr><td>{@code genl ctrl get name ethtool}</td><td>{@link GenlController#buildGetFamilyRequest(String, Arena)} + {@link GenlController#parseFamilySpecResponse(String, MemorySegment, long)}</td></tr>
 *     <tr><td>{@code ethtool -g eth0} (query ring sizes)</td><td>{@link EthtoolManager#getRings(String, int)} / {@link EthtoolManager#buildRingsGetByDevName(String, Arena)}</td></tr>
 *     <tr><td>{@code ethtool -G eth0 rx 1024 tx 2048}</td><td>{@link EthtoolManager#setRings(String, Integer, Integer, Integer, Integer, int)}</td></tr>
 *     <tr><td>{@code ethtool eth0} (link state &amp; speed)</td><td>{@link EthtoolManager#getLinkState(String, int)} &amp; {@link EthtoolManager#getLinkModes(String, int)}</td></tr>
 *     <tr><td>{@code ethtool -K eth0 rx-gro off}</td><td>{@link EthtoolManager#setFeatures(String, Map, int)}</td></tr>
 *     <tr><td>{@code ovs-dpctl dump-dps}</td><td>{@link OpenVSwitchManager#listDatapaths(int)} / {@link OpenVSwitchManager#buildDumpDatapaths(Arena)}</td></tr>
 *     <tr><td>{@code ovs-dpctl dump-flows}</td><td>{@link OpenVSwitchManager#listFlows(int, int)} / {@link OpenVSwitchManager#buildDumpFlows(Arena)}</td></tr>
 *     <tr><td>{@code ovs-dpctl del-flows}</td><td>{@link OpenVSwitchManager#buildDeleteAllFlows(int, Arena)}</td></tr>
 *     <tr><td>{@code psample} CLI (subscribe packet samples)</td><td>{@link PsampleManager#subscribePacketSamples()} + {@link PsampleManager#parseSamplePackets(MemorySegment, long)}</td></tr>
 *   </tbody>
 * </table>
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
        // Step 1: Discover a Generic Netlink family ID & multicast groups.
        //
        // Before (shelling out):
        //   genl ctrl get name ethtool
        //
        // After (netlink4java):
        //   Open GenlController ("nlctrl", fixed family ID 16) and build CTRL_CMD_GETFAMILY.
        //   In production, send `lookupReq` via controller.socket().send(lookupReq), receive the
        //   reply, and call controller.parseFamilySpecResponse(familyName, buf, bytesRead) once
        //   per family ("ethtool", "ovs_flow", "psample", etc.) to get both the numeric family ID
        //   and CTRL_ATTR_MCAST_GROUPS metadata.
        // -----------------------------------------------------------------------------------------
        Result<GenlController, String> ctrlRes = GenlController.open();
        if (ctrlRes instanceof Result.Failure<GenlController, String>(var err)) {
            System.err.println("Could not open GenlController: " + err);
            return;
        }

        try (GenlController controller = ctrlRes.getOrThrow();
             Arena arena = Arena.ofConfined()) {

            MemorySegment lookupReq = controller.buildGetFamilyRequest(EthtoolManager.FAMILY_NAME, arena).getOrThrow();
            System.out.println("Built nlctrl GETFAMILY request for 'ethtool': " + lookupReq.byteSize() + " bytes");

            // -------------------------------------------------------------------------------------
            // Step 2: Target any custom Generic Netlink kernel module via GenericNetlinkManager.
            //
            // Replaces custom C/Python helper CLIs invoked via ProcessBuilder for in-house kernel
            // modules exposing a NETLINK_GENERIC family. Uses an illustrative placeholder entry
            // from EXAMPLE_PLACEHOLDER_FAMILIES (resolve via nlctrl in production).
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
            // Step 3: Query/configure NIC rings & offloads (replaces `ethtool -g` / `ethtool -G`).
            //
            // Before (shelling out + parsing multi-line text output):
            //   ethtool -g eth0
            //   ethtool -G eth0 rx 1024 tx 2048
            //   ethtool -K eth0 rx-gro off
            //
            // After (netlink4java):
            //   buildRingsGetByDevName("eth0", arena) / buildRingsSet("eth0", 1024, null, null, 2048, arena)
            //   (or live synchronous helpers: ethtool.getRings("eth0", 2000),
            //    ethtool.setRings("eth0", 1024, null, null, 2048, 2000),
            //    ethtool.setFeatures("eth0", Map.of("rx-gro", false), 2000)).
            // -------------------------------------------------------------------------------------
            GenlFamilySpec ethtoolSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(EthtoolManager.FAMILY_NAME);
            Result<MemorySegment, String> ethtoolGetRingsReq = EthtoolManager.open(
                    ethtoolSpec.familyId(), ethtoolSpec.version(), ethtoolSpec.multicastGroups())
                .flatMap(ethtool -> {
                    try (ethtool) {
                        // Equivalent to `ethtool -G eth0 rx 1024 tx 2048`:
                        //   ethtool.buildRingsSet("eth0", 1024, null, null, 2048, arena)
                        return ethtool.buildRingsGetByDevName("eth0", arena);
                    }
                });
            System.out.println("Ethtool rings request (`ethtool -g eth0`) built: " + ethtoolGetRingsReq.isSuccess());

            // -------------------------------------------------------------------------------------
            // Step 4: Dump Open vSwitch datapath flows (replaces `ovs-dpctl dump-flows`).
            //
            // Before (shelling out + parsing flow lines):
            //   ovs-dpctl dump-flows
            //   ovs-dpctl del-flows
            //
            // After (netlink4java):
            //   OpenVSwitchManager targeting FAMILY_FLOW (each OVS family — "ovs_datapath",
            //   "ovs_vport", "ovs_flow" — needs its own nlctrl lookup in production):
            //     ovs.buildDumpFlows(arena)       / ovs.listFlows(dpIfIndex, 2000)
            //     ovs.buildDeleteAllFlows(dp, a)  (flushes all flows in a datapath)
            // -------------------------------------------------------------------------------------
            GenlFamilySpec ovsFlowSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(OpenVSwitchManager.FAMILY_FLOW);
            Result<MemorySegment, String> ovsReq = OpenVSwitchManager.open(
                    ovsFlowSpec.familyName(), ovsFlowSpec.familyId(), ovsFlowSpec.version(), ovsFlowSpec.multicastGroups())
                .flatMap(ovs -> {
                    try (ovs) {
                        return ovs.buildDumpFlows(arena);
                    }
                });
            System.out.println("OVS dump-flows request (`ovs-dpctl dump-flows`) built: " + ovsReq.isSuccess());

            // -------------------------------------------------------------------------------------
            // Step 5: Stream kernel sampled packets (replaces `psample` CLI / tc sample monitor).
            //
            // Before (shelling out to a long-running CLI process and reading stdout):
            //   psample
            //
            // After (netlink4java):
            //   Join the "packets" multicast group via setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP)
            //   and decode incoming frames with psample.parseSamplePackets(buf, bytesRead) or
            //   zero-allocation psample.forEachSampleAttribute(...).
            //   (Resolve "psample" via nlctrl.parseFamilySpecResponse() in production.)
            // -------------------------------------------------------------------------------------
            GenlFamilySpec psampleSpec = EXAMPLE_PLACEHOLDER_FAMILIES.get(PsampleManager.FAMILY_NAME);
            Result<Void, String> psampleSub = PsampleManager.open(
                    psampleSpec.familyId(), psampleSpec.version(), psampleSpec.multicastGroups())
                .flatMap(psample -> {
                    try (psample) {
                        return psample.subscribePacketSamples();
                    }
                });
            System.out.println("Psample multicast subscription (`psample`) result: " + psampleSub);
        }
    }
}
