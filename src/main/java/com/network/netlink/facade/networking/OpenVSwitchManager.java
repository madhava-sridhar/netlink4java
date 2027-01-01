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

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Generic Netlink facade for the Linux kernel Open vSwitch (OVS) dataplane families
 * ({@code NETLINK_GENERIC}, families {@value #FAMILY_DATAPATH}, {@value #FAMILY_VPORT},
 * {@value #FAMILY_FLOW}, {@value #FAMILY_PACKET}, {@value #FAMILY_METER}, and
 * {@value #FAMILY_CT_LIMIT}, {@code <linux/openvswitch.h>}).
 *
 * <p><b>Linux context:</b> Open vSwitch splits its forwarding plane into a user-space daemon
 * ({@code ovs-vswitchd}) and an in-kernel datapath module ({@code openvswitch.ko}) that
 * communicates over separate Generic Netlink families for datapaths, virtual ports (vports),
 * flow tables, and packet upcalls/execution. Every OVS message frames a 4-byte
 * {@code struct ovs_header { int dp_ifindex; }} immediately after {@code struct genlmsghdr}.
 * Each OVS family has its own kernel-assigned family ID and multicast groups that must be
 * resolved via {@link com.network.netlink.protocol.generic.GenlController#parseFamilySpecResponse}.
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a {@code NETLINK_GENERIC} socket targeting a chosen OVS family via
 *       {@link #open(String, short, byte, Map)} or {@link #open(GenlFamilySpec)}.</li>
 *   <li>Builds off-heap CRUD and dump requests with proper {@code struct ovs_header} framing
 *       for datapaths ({@link #buildCreateDatapath}, {@link #buildDeleteDatapath},
 *       {@link #buildGetDatapath}, {@link #buildDumpDatapaths}, {@link #buildSetDatapath}),
 *       vports ({@link #buildCreateVport}, {@link #buildDeleteVportByName},
 *       {@link #buildDeleteVportByPortNo}, {@link #buildGetVportByName},
 *       {@link #buildGetVportByPortNo}, {@link #buildDumpVports}, {@link #buildSetVportUpcallPid}),
 *       flows ({@link #buildAddFlow}, {@link #buildSetFlow}, {@link #buildGetFlowByUfid},
 *       {@link #buildDeleteFlowByUfid}, {@link #buildDeleteAllFlows}, {@link #buildDumpFlows}),
 *       and packet execution ({@link #buildExecutePacket}).</li>
 *   <li>Decodes OVS replies and stats structures ({@code ovs_dp_stats}, {@code ovs_vport_stats},
 *       {@code ovs_flow_stats}) into typed records ({@link DatapathInfo}, {@link VportInfo},
 *       {@link FlowInfo}, {@link PacketUpcall}).</li>
 *   <li>Subscribes and unsubscribes OVS multicast notification groups ({@link #subscribeGroup},
 *       {@link #unsubscribeGroup}) and provides live query helpers.</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * // Resolve each OVS family's live GenlFamilySpec via GenlController.parseFamilySpecResponse(...)
 * // in production; familyId and multicast groups below are illustrative placeholders.
 * Result<OpenVSwitchManager, String> openRes = OpenVSwitchManager.open(
 *     OpenVSwitchManager.FAMILY_FLOW, (short) 31, (byte) 1, Map.of("ovs_flow", 5)
 * );
 * if (openRes instanceof Result.Success<OpenVSwitchManager, String>(var ovs)) {
 *     try (ovs) {
 *         var flows = ovs.listFlows(7, 2000).getOrThrow();
 *         System.out.println("Installed OVS flows: " + flows.size());
 *     }
 * }
 * }</pre>
 */
public final class OpenVSwitchManager implements AutoCloseable {

    public static final String FAMILY_DATAPATH = "ovs_datapath";
    public static final String FAMILY_VPORT = "ovs_vport";
    public static final String FAMILY_FLOW = "ovs_flow";
    public static final String FAMILY_PACKET = "ovs_packet";
    public static final String FAMILY_METER = "ovs_meter";
    public static final String FAMILY_CT_LIMIT = "ovs_ct_limit";

    /** Size of {@code struct ovs_header { int dp_ifindex; }} placed immediately after {@code genlmsghdr}. */
    public static final int OVS_HEADER_LEN = 4;

    /** Netlink dump-interrupted flag ({@code <linux/netlink.h>}). */
    public static final short NLM_F_DUMP_INTR = 0x0010;

    /** Byte size of {@code struct ovs_dp_stats} (4 x u64). */
    public static final int OVS_DP_STATS_LEN = 32;
    /** Byte size of {@code struct ovs_vport_stats} (8 x u64). */
    public static final int OVS_VPORT_STATS_LEN = 64;
    /** Byte size of {@code struct ovs_flow_stats} (2 x u64). */
    public static final int OVS_FLOW_STATS_LEN = 16;

    // Common OVS commands (<linux/openvswitch.h>)
    public static final byte OVS_DP_CMD_NEW = 1;
    public static final byte OVS_DP_CMD_DEL = 2;
    public static final byte OVS_DP_CMD_GET = 3;
    public static final byte OVS_DP_CMD_SET = 4;

    public static final byte OVS_VPORT_CMD_NEW = 1;
    public static final byte OVS_VPORT_CMD_DEL = 2;
    public static final byte OVS_VPORT_CMD_GET = 3;
    public static final byte OVS_VPORT_CMD_SET = 4;

    public static final byte OVS_FLOW_CMD_NEW = 1;
    public static final byte OVS_FLOW_CMD_DEL = 2;
    public static final byte OVS_FLOW_CMD_GET = 3;
    public static final byte OVS_FLOW_CMD_SET = 4;

    public static final byte OVS_PACKET_CMD_MISS = 1;
    public static final byte OVS_PACKET_CMD_ACTION = 2;
    public static final byte OVS_PACKET_CMD_EXECUTE = 3;

    // Datapath attributes (<linux/openvswitch.h>)
    public static final short OVS_DP_ATTR_NAME = 1;
    public static final short OVS_DP_ATTR_UPCALL_PID = 2;
    public static final short OVS_DP_ATTR_STATS = 3;
    public static final short OVS_DP_ATTR_MEGAFLOW_STATS = 4;
    public static final short OVS_DP_ATTR_USER_FEATURES = 5;
    public static final short OVS_DP_ATTR_MASKS_CACHE_SIZE = 7;

    // Vport types & attributes (<linux/openvswitch.h>)
    public static final int OVS_VPORT_TYPE_NETDEV = 1;
    public static final int OVS_VPORT_TYPE_INTERNAL = 2;
    public static final int OVS_VPORT_TYPE_GRE = 3;
    public static final int OVS_VPORT_TYPE_VXLAN = 4;
    public static final int OVS_VPORT_TYPE_GENEVE = 5;

    public static final short OVS_VPORT_ATTR_PORT_NO = 1;
    public static final short OVS_VPORT_ATTR_TYPE = 2;
    public static final short OVS_VPORT_ATTR_NAME = 3;
    public static final short OVS_VPORT_ATTR_OPTIONS = 4;
    public static final short OVS_VPORT_ATTR_UPCALL_PID = 5;
    public static final short OVS_VPORT_ATTR_STATS = 6;
    public static final short OVS_VPORT_ATTR_IFINDEX = 8;

    // Flow attributes (<linux/openvswitch.h>)
    public static final short OVS_FLOW_ATTR_KEY = 1;
    public static final short OVS_FLOW_ATTR_ACTIONS = 2;
    public static final short OVS_FLOW_ATTR_STATS = 3;
    public static final short OVS_FLOW_ATTR_TCP_FLAGS = 4;
    public static final short OVS_FLOW_ATTR_USED = 5;
    public static final short OVS_FLOW_ATTR_CLEAR = 6;
    public static final short OVS_FLOW_ATTR_MASK = 7;
    public static final short OVS_FLOW_ATTR_PROBE = 8;
    public static final short OVS_FLOW_ATTR_UFID = 9;
    public static final short OVS_FLOW_ATTR_UFID_FLAGS = 10;
    /** Maximum length in bytes of an OVS flow UFID ({@code MAX_UFID_LENGTH} in {@code <linux/openvswitch.h>}). */
    public static final int MAX_UFID_LENGTH = 16;

    // Common OVS key & action attributes (<linux/openvswitch.h>)
    public static final short OVS_KEY_ATTR_PRIORITY = 2;
    public static final short OVS_KEY_ATTR_IN_PORT = 3;
    public static final short OVS_KEY_ATTR_ETHERNET = 4;
    public static final short OVS_KEY_ATTR_VLAN = 5;
    public static final short OVS_KEY_ATTR_ETHERTYPE = 6;
    public static final short OVS_KEY_ATTR_IPV4 = 7;
    public static final short OVS_KEY_ATTR_IPV6 = 8;
    public static final short OVS_KEY_ATTR_TCP = 9;
    public static final short OVS_KEY_ATTR_UDP = 10;

    public static final short OVS_ACTION_ATTR_OUTPUT = 1;
    public static final short OVS_ACTION_ATTR_USERSPACE = 2;
    public static final short OVS_ACTION_ATTR_SET = 3;
    public static final short OVS_ACTION_ATTR_PUSH_VLAN = 4;
    public static final short OVS_ACTION_ATTR_POP_VLAN = 5;
    public static final short OVS_ACTION_ATTR_RECIRC = 7;

    // Packet attributes (<linux/openvswitch.h>)
    public static final short OVS_PACKET_ATTR_PACKET = 1;
    public static final short OVS_PACKET_ATTR_KEY = 2;
    public static final short OVS_PACKET_ATTR_ACTIONS = 3;
    public static final short OVS_PACKET_ATTR_USERDATA = 4;

    private final GenericNetlinkManager genl;

    OpenVSwitchManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    /** Decoded {@code ovs_datapath} entry including {@code struct ovs_dp_stats}. */
    public record DatapathInfo(
        int dpIfIndex,
        String name,
        int upcallPid,
        int userFeatures,
        long nHit,
        long nMissed,
        long nLost,
        long nFlows
    ) {}

    /** Decoded {@code ovs_vport} entry including {@code struct ovs_vport_stats}. */
    public record VportInfo(
        int dpIfIndex,
        int portNo,
        int type,
        String name,
        int upcallPid,
        int ifIndex,
        long rxPackets,
        long txPackets,
        long rxBytes,
        long txBytes,
        long rxErrors,
        long txErrors,
        long rxDropped,
        long txDropped
    ) {}

    /** Decoded {@code ovs_flow} entry including UFID, {@code struct ovs_flow_stats}, keys, masks, and actions. */
    public record FlowInfo(
        int dpIfIndex,
        byte[] ufid,
        long packets,
        long bytes,
        long usedMs,
        int tcpFlags,
        List<NetlinkMessageParser.TlvAttribute> keyAttributes,
        List<NetlinkMessageParser.TlvAttribute> maskAttributes,
        List<NetlinkMessageParser.TlvAttribute> actionAttributes
    ) {}

    /** Decoded {@code ovs_packet} upcall ({@code OVS_PACKET_CMD_MISS} or {@code OVS_PACKET_CMD_ACTION}). */
    public record PacketUpcall(
        int dpIfIndex,
        byte cmd,
        byte[] packetData,
        byte[] userData,
        List<NetlinkMessageParser.TlvAttribute> keyAttributes
    ) {}

    public static Result<OpenVSwitchManager, String> open(GenlFamilySpec spec) {
        if (spec == null) {
            return Result.failure("GenlFamilySpec must not be null");
        }
        return GenericNetlinkManager.open(spec).map(OpenVSwitchManager::new);
    }

    public static Result<OpenVSwitchManager, String> open(
        String familyName,
        short familyId,
        byte version,
        Map<String, Integer> mcGroups
    ) {
        try {
            GenlFamilySpec spec = new GenlFamilySpec(familyName, familyId, version, mcGroups);
            return GenericNetlinkManager.open(spec).map(OpenVSwitchManager::new);
        } catch (IllegalArgumentException e) {
            return Result.failure("Invalid OVS family spec: " + e.getMessage());
        }
    }

    public Result<Void, String> subscribeGroup(String groupName) {
        return genl.subscribeGroup(groupName);
    }

    public Result<Void, String> unsubscribeGroup(String groupName) {
        return genl.spec().groupId(groupName).flatMap(genl::unsubscribeGroupId);
    }

    // -------------------------------------------------------------------------
    // Datapath CRUD & Dump builders
    // -------------------------------------------------------------------------

    public Result<MemorySegment, String> buildCreateDatapath(
        String dpName,
        int upcallPid,
        int userFeatures,
        Arena targetArena
    ) {
        if (dpName == null || dpName.isBlank()) {
            return Result.failure("Datapath name must not be blank");
        }
        String trimmed = dpName.trim();
        return buildOvsCommand(
            OVS_DP_CMD_NEW,
            (short) 0,
            0,
            builder -> {
                builder.attrString(OVS_DP_ATTR_NAME, trimmed);
                builder.attrInt(OVS_DP_ATTR_UPCALL_PID, upcallPid);
                if (userFeatures != 0) {
                    builder.attrInt(OVS_DP_ATTR_USER_FEATURES, userFeatures);
                }
            },
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteDatapath(int dpIfIndex, String dpName, Arena targetArena) {
        if (dpIfIndex <= 0 && (dpName == null || dpName.isBlank())) {
            return Result.failure("Either positive dpIfIndex or non-blank dpName is required");
        }
        String trimmed = dpName != null ? dpName.trim() : null;
        return buildOvsCommand(
            OVS_DP_CMD_DEL,
            (short) 0,
            Math.max(0, dpIfIndex),
            builder -> {
                if (trimmed != null && !trimmed.isEmpty()) {
                    builder.attrString(OVS_DP_ATTR_NAME, trimmed);
                }
            },
            targetArena
        );
    }

    public Result<MemorySegment, String> buildSetDatapath(
        int dpIfIndex,
        String dpName,
        int userFeatures,
        Arena targetArena
    ) {
        if (dpIfIndex <= 0 && (dpName == null || dpName.isBlank())) {
            return Result.failure("Either positive dpIfIndex or non-blank dpName is required");
        }
        String trimmed = dpName != null ? dpName.trim() : null;
        return buildOvsCommand(
            OVS_DP_CMD_SET,
            (short) 0,
            Math.max(0, dpIfIndex),
            builder -> {
                if (trimmed != null && !trimmed.isEmpty()) {
                    builder.attrString(OVS_DP_ATTR_NAME, trimmed);
                }
                builder.attrInt(OVS_DP_ATTR_USER_FEATURES, userFeatures);
            },
            targetArena
        );
    }

    public Result<MemorySegment, String> buildGetDatapath(String dpName, Arena targetArena) {
        return buildGetDatapath(0, dpName, targetArena);
    }

    public Result<MemorySegment, String> buildGetDatapath(int dpIfIndex, String dpName, Arena targetArena) {
        if (dpName == null || dpName.isBlank()) {
            return Result.failure("Datapath name must not be blank");
        }
        String trimmed = dpName.trim();
        return buildOvsCommand(
            OVS_DP_CMD_GET,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrString(OVS_DP_ATTR_NAME, trimmed),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDumpDatapaths(Arena targetArena) {
        return buildOvsCommand(OVS_DP_CMD_GET, GenericNetlinkManager.NLM_F_DUMP, 0, null, targetArena);
    }

    // -------------------------------------------------------------------------
    // Vport CRUD & Dump builders
    // -------------------------------------------------------------------------

    public Result<MemorySegment, String> buildCreateVport(
        int dpIfIndex,
        String vportName,
        int vportType,
        int upcallPid,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> optionsConfigurer,
        Arena targetArena
    ) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (vportName == null || vportName.isBlank()) {
            return Result.failure("Vport name must not be blank");
        }
        if (vportType <= 0) {
            return Result.failure("Vport type must be positive: " + vportType);
        }
        String trimmed = vportName.trim();
        return buildOvsCommand(
            OVS_VPORT_CMD_NEW,
            (short) 0,
            dpIfIndex,
            builder -> {
                builder.attrString(OVS_VPORT_ATTR_NAME, trimmed);
                builder.attrInt(OVS_VPORT_ATTR_TYPE, vportType);
                builder.attrInt(OVS_VPORT_ATTR_UPCALL_PID, upcallPid);
                if (optionsConfigurer != null) {
                    builder.attrNested(OVS_VPORT_ATTR_OPTIONS, optionsConfigurer);
                }
            },
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteVportByName(int dpIfIndex, String vportName, Arena targetArena) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (vportName == null || vportName.isBlank()) {
            return Result.failure("Vport name must not be blank");
        }
        String trimmed = vportName.trim();
        return buildOvsCommand(
            OVS_VPORT_CMD_DEL,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrString(OVS_VPORT_ATTR_NAME, trimmed),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteVportByPortNo(int dpIfIndex, int portNo, Arena targetArena) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (portNo < 0) {
            return Result.failure("Vport port number must be non-negative: " + portNo);
        }
        return buildOvsCommand(
            OVS_VPORT_CMD_DEL,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrInt(OVS_VPORT_ATTR_PORT_NO, portNo),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildSetVportUpcallPid(
        int dpIfIndex,
        int portNo,
        int upcallPid,
        Arena targetArena
    ) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (portNo < 0) {
            return Result.failure("Vport port number must be non-negative: " + portNo);
        }
        return buildOvsCommand(
            OVS_VPORT_CMD_SET,
            (short) 0,
            dpIfIndex,
            builder -> {
                builder.attrInt(OVS_VPORT_ATTR_PORT_NO, portNo);
                builder.attrInt(OVS_VPORT_ATTR_UPCALL_PID, upcallPid);
            },
            targetArena
        );
    }

    public Result<MemorySegment, String> buildGetVportByName(String vportName, Arena targetArena) {
        return buildGetVportByName(0, vportName, targetArena);
    }

    public Result<MemorySegment, String> buildGetVportByName(int dpIfIndex, String vportName, Arena targetArena) {
        if (vportName == null || vportName.isBlank()) {
            return Result.failure("Vport name must not be blank");
        }
        String trimmed = vportName.trim();
        return buildOvsCommand(
            OVS_VPORT_CMD_GET,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrString(OVS_VPORT_ATTR_NAME, trimmed),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildGetVportByPortNo(int dpIfIndex, int portNo, Arena targetArena) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (portNo < 0) {
            return Result.failure("Vport port number must be non-negative: " + portNo);
        }
        return buildOvsCommand(
            OVS_VPORT_CMD_GET,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrInt(OVS_VPORT_ATTR_PORT_NO, portNo),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDumpVports(int dpIfIndex, Arena targetArena) {
        return buildOvsCommand(OVS_VPORT_CMD_GET, GenericNetlinkManager.NLM_F_DUMP, dpIfIndex, null, targetArena);
    }

    // -------------------------------------------------------------------------
    // Flow CRUD & Dump builders
    // -------------------------------------------------------------------------

    public Result<MemorySegment, String> buildAddFlow(
        int dpIfIndex,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> keyConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> maskConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> actionsConfigurer,
        byte[] ufid,
        Arena targetArena
    ) {
        return buildModifyFlow(OVS_FLOW_CMD_NEW, dpIfIndex, keyConfigurer, maskConfigurer, actionsConfigurer, ufid, false, targetArena);
    }

    public Result<MemorySegment, String> buildSetFlow(
        int dpIfIndex,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> keyConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> maskConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> actionsConfigurer,
        byte[] ufid,
        boolean clearStats,
        Arena targetArena
    ) {
        return buildModifyFlow(OVS_FLOW_CMD_SET, dpIfIndex, keyConfigurer, maskConfigurer, actionsConfigurer, ufid, clearStats, targetArena);
    }

    private Result<MemorySegment, String> buildModifyFlow(
        byte cmd,
        int dpIfIndex,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> keyConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> maskConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> actionsConfigurer,
        byte[] ufid,
        boolean clearStats,
        Arena targetArena
    ) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (ufid != null && ufid.length > MAX_UFID_LENGTH) {
            return Result.failure("UFID length must be between 1 and " + MAX_UFID_LENGTH + " bytes");
        }
        if (cmd == OVS_FLOW_CMD_NEW) {
            if (keyConfigurer == null) {
                return Result.failure("OVS_FLOW_CMD_NEW requires a flow key");
            }
            if (actionsConfigurer == null) {
                return Result.failure("OVS_FLOW_CMD_NEW requires flow actions");
            }
        } else {
            if (keyConfigurer == null && (ufid == null || ufid.length == 0)) {
                return Result.failure("Either flow key or UFID must be supplied");
            }
            if (actionsConfigurer != null && keyConfigurer == null) {
                return Result.failure("OVS_FLOW_CMD_SET requires a flow key when actions are supplied");
            }
        }
        return buildOvsCommand(
            cmd,
            (short) 0,
            dpIfIndex,
            builder -> {
                if (keyConfigurer != null) {
                    builder.attrNested(OVS_FLOW_ATTR_KEY, keyConfigurer);
                }
                if (maskConfigurer != null) {
                    builder.attrNested(OVS_FLOW_ATTR_MASK, maskConfigurer);
                }
                if (actionsConfigurer != null) {
                    builder.attrNested(OVS_FLOW_ATTR_ACTIONS, actionsConfigurer);
                }
                if (ufid != null && ufid.length > 0) {
                    builder.attrBytes(OVS_FLOW_ATTR_UFID, ufid);
                }
                if (clearStats) {
                    builder.attrFlag(OVS_FLOW_ATTR_CLEAR);
                }
            },
            targetArena
        );
    }

    public Result<MemorySegment, String> buildGetFlowByUfid(int dpIfIndex, byte[] ufid, Arena targetArena) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (ufid == null || ufid.length == 0) {
            return Result.failure("UFID must not be null or empty");
        }
        return buildOvsCommand(
            OVS_FLOW_CMD_GET,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrBytes(OVS_FLOW_ATTR_UFID, ufid),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteFlowByUfid(int dpIfIndex, byte[] ufid, Arena targetArena) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (ufid == null || ufid.length < 1 || ufid.length > MAX_UFID_LENGTH) {
            return Result.failure("UFID length must be between 1 and " + MAX_UFID_LENGTH + " bytes");
        }
        return buildOvsCommand(
            OVS_FLOW_CMD_DEL,
            (short) 0,
            dpIfIndex,
            builder -> builder.attrBytes(OVS_FLOW_ATTR_UFID, ufid),
            targetArena
        );
    }

    /** Builds an {@code OVS_FLOW_CMD_DEL} with no key/UFID to flush all flows in {@code dpIfIndex}. */
    public Result<MemorySegment, String> buildDeleteAllFlows(int dpIfIndex, Arena targetArena) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        return buildOvsCommand(OVS_FLOW_CMD_DEL, (short) 0, dpIfIndex, null, targetArena);
    }

    public Result<MemorySegment, String> buildDumpFlows(Arena targetArena) {
        return buildDumpFlows(0, targetArena);
    }

    public Result<MemorySegment, String> buildDumpFlows(int dpIfIndex, Arena targetArena) {
        return buildOvsCommand(
            OVS_FLOW_CMD_GET,
            GenericNetlinkManager.NLM_F_DUMP,
            dpIfIndex,
            null,
            targetArena
        );
    }

    // -------------------------------------------------------------------------
    // Packet execution builder ({@code ovs_packet} family)
    // -------------------------------------------------------------------------

    /**
     * Builds an {@code OVS_PACKET_CMD_EXECUTE} command instructing the kernel datapath to execute
     * {@code actionsConfigurer} on raw {@code packetBytes} with metadata described by {@code keyConfigurer}.
     */
    public Result<MemorySegment, String> buildExecutePacket(
        int dpIfIndex,
        byte[] packetBytes,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> keyConfigurer,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> actionsConfigurer,
        Arena targetArena
    ) {
        if (dpIfIndex <= 0) {
            return Result.failure("Datapath interface index must be positive: " + dpIfIndex);
        }
        if (packetBytes == null || packetBytes.length == 0) {
            return Result.failure("Packet bytes must not be null or empty");
        }
        if (keyConfigurer == null) {
            return Result.failure("Key configurer must not be null");
        }
        if (actionsConfigurer == null) {
            return Result.failure("Actions configurer must not be null");
        }
        return buildOvsCommand(
            OVS_PACKET_CMD_EXECUTE,
            (short) 0,
            dpIfIndex,
            builder -> {
                builder.attrBytes(OVS_PACKET_ATTR_PACKET, packetBytes);
                builder.attrNested(OVS_PACKET_ATTR_KEY, keyConfigurer);
                builder.attrNested(OVS_PACKET_ATTR_ACTIONS, actionsConfigurer);
            },
            targetArena
        );
    }

    /**
     * Builds an Open vSwitch Generic Netlink command framing
     * {@code nlmsghdr + genlmsghdr + struct ovs_header(dp_ifindex) + nlattr...}.
     */
    public Result<MemorySegment, String> buildOvsCommand(
        byte cmd,
        short extraFlags,
        int dpIfIndex,
        Consumer<NetlinkMessageBuilder> attributeConfigurer,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (dpIfIndex < 0) {
            return Result.failure("Datapath interface index must be non-negative: " + dpIfIndex);
        }

        // Combined 8-byte sub-header: struct genlmsghdr (4 B) + struct ovs_header (4 B)
        byte[] subHdr = new byte[NetlinkLayouts.GENL_HDRLEN + OVS_HEADER_LEN];
        MemorySegment subSeg = MemorySegment.ofArray(subHdr);
        subSeg.set(ValueLayout.JAVA_BYTE, NetlinkLayouts.GENL_CMD_OFFSET, cmd);
        subSeg.set(ValueLayout.JAVA_BYTE, NetlinkLayouts.GENL_VERSION_OFFSET, genl.spec().version());
        subSeg.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetlinkLayouts.GENL_RESERVED_OFFSET, (short) 0);
        subSeg.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.GENL_HDRLEN, dpIfIndex);

        short flags = (short) (GenericNetlinkManager.NLM_F_REQUEST | GenericNetlinkManager.NLM_F_ACK | extraFlags);
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(genl.spec().familyId())
            .flags(flags)
            .sequence(genl.nextSequence())
            .portId(0)
            .rawHeader(subSeg);
        if (attributeConfigurer != null) {
            attributeConfigurer.accept(builder);
        }
        return builder.build(targetArena);
    }

    // -------------------------------------------------------------------------
    // Typed reply decoders
    // -------------------------------------------------------------------------

    public Result<List<DatapathInfo>, String> parseDatapaths(MemorySegment buffer, long bytesRead) {
        return parseOvsStream(buffer, bytesRead, (dpIfIndex, cmd, attrs) -> {
            String name = "";
            int upcallPid = 0;
            int userFeatures = 0;
            long nHit = 0, nMissed = 0, nLost = 0, nFlows = 0;
            for (NetlinkMessageParser.TlvAttribute a : attrs) {
                switch (a.maskedType()) {
                    case OVS_DP_ATTR_NAME -> name = a.asCString();
                    case OVS_DP_ATTR_UPCALL_PID -> upcallPid = a.asInt();
                    case OVS_DP_ATTR_USER_FEATURES -> userFeatures = a.asInt();
                    case OVS_DP_ATTR_STATS -> {
                        if (a.value().byteSize() >= OVS_DP_STATS_LEN) {
                            nHit = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 0L);
                            nMissed = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 8L);
                            nLost = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 16L);
                            nFlows = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 24L);
                        }
                    }
                    default -> { }
                }
            }
            return Result.success(new DatapathInfo(dpIfIndex, name, upcallPid, userFeatures, nHit, nMissed, nLost, nFlows));
        });
    }

    public Result<List<VportInfo>, String> parseVports(MemorySegment buffer, long bytesRead) {
        return parseOvsStream(buffer, bytesRead, (dpIfIndex, cmd, attrs) -> {
            int portNo = 0;
            int type = 0;
            String name = "";
            int upcallPid = 0;
            int ifIndex = 0;
            long rxPkts = 0, txPkts = 0, rxBytes = 0, txBytes = 0;
            long rxErrs = 0, txErrs = 0, rxDrop = 0, txDrop = 0;
            for (NetlinkMessageParser.TlvAttribute a : attrs) {
                switch (a.maskedType()) {
                    case OVS_VPORT_ATTR_PORT_NO -> portNo = a.asInt();
                    case OVS_VPORT_ATTR_TYPE -> type = a.asInt();
                    case OVS_VPORT_ATTR_NAME -> name = a.asCString();
                    case OVS_VPORT_ATTR_UPCALL_PID -> {
                        if (a.value().byteSize() >= Integer.BYTES) {
                            upcallPid = a.asInt();
                        }
                    }
                    case OVS_VPORT_ATTR_IFINDEX -> ifIndex = a.asInt();
                    case OVS_VPORT_ATTR_STATS -> {
                        if (a.value().byteSize() >= OVS_VPORT_STATS_LEN) {
                            rxPkts = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 0L);
                            txPkts = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 8L);
                            rxBytes = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 16L);
                            txBytes = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 24L);
                            rxErrs = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 32L);
                            txErrs = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 40L);
                            rxDrop = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 48L);
                            txDrop = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 56L);
                        }
                    }
                    default -> { }
                }
            }
            return Result.success(new VportInfo(
                dpIfIndex, portNo, type, name, upcallPid, ifIndex,
                rxPkts, txPkts, rxBytes, txBytes, rxErrs, txErrs, rxDrop, txDrop
            ));
        });
    }

    public Result<List<FlowInfo>, String> parseFlows(MemorySegment buffer, long bytesRead) {
        return parseOvsStream(buffer, bytesRead, (dpIfIndex, cmd, attrs) -> {
            byte[] ufid = new byte[0];
            long packets = 0;
            long bytes = 0;
            long usedMs = 0;
            int tcpFlags = 0;
            List<NetlinkMessageParser.TlvAttribute> keys = List.of();
            List<NetlinkMessageParser.TlvAttribute> masks = List.of();
            List<NetlinkMessageParser.TlvAttribute> actions = List.of();
            for (NetlinkMessageParser.TlvAttribute a : attrs) {
                switch (a.maskedType()) {
                    case OVS_FLOW_ATTR_UFID -> ufid = a.asBytes();
                    case OVS_FLOW_ATTR_STATS -> {
                        if (a.value().byteSize() >= OVS_FLOW_STATS_LEN) {
                            packets = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 0L);
                            bytes = a.value().get(ValueLayout.JAVA_LONG_UNALIGNED, 8L);
                        }
                    }
                    case OVS_FLOW_ATTR_USED -> {
                        if (a.value().byteSize() >= Long.BYTES) {
                            usedMs = a.asLong();
                        }
                    }
                    case OVS_FLOW_ATTR_TCP_FLAGS -> tcpFlags = Byte.toUnsignedInt(a.asByte());
                    case OVS_FLOW_ATTR_KEY -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> parsed = a.parseNested();
                        if (parsed instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return Result.failure("Malformed OVS_FLOW_ATTR_KEY: " + err);
                        }
                        keys = detachAttributes(parsed.getOrThrow());
                    }
                    case OVS_FLOW_ATTR_MASK -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> parsed = a.parseNested();
                        if (parsed instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return Result.failure("Malformed OVS_FLOW_ATTR_MASK: " + err);
                        }
                        masks = detachAttributes(parsed.getOrThrow());
                    }
                    case OVS_FLOW_ATTR_ACTIONS -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> parsed = a.parseNested();
                        if (parsed instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return Result.failure("Malformed OVS_FLOW_ATTR_ACTIONS: " + err);
                        }
                        actions = detachAttributes(parsed.getOrThrow());
                    }
                    default -> { }
                }
            }
            return Result.success(new FlowInfo(dpIfIndex, ufid, packets, bytes, usedMs, tcpFlags, keys, masks, actions));
        });
    }

    public Result<List<PacketUpcall>, String> parsePacketUpcalls(MemorySegment buffer, long bytesRead) {
        return parseOvsStream(buffer, bytesRead, (dpIfIndex, cmd, attrs) -> {
            byte[] packetData = new byte[0];
            byte[] userData = new byte[0];
            List<NetlinkMessageParser.TlvAttribute> keys = List.of();
            for (NetlinkMessageParser.TlvAttribute a : attrs) {
                switch (a.maskedType()) {
                    case OVS_PACKET_ATTR_PACKET -> packetData = a.asBytes();
                    case OVS_PACKET_ATTR_USERDATA -> userData = a.asBytes();
                    case OVS_PACKET_ATTR_KEY -> {
                        Result<List<NetlinkMessageParser.TlvAttribute>, String> parsed = a.parseNested();
                        if (parsed instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                            return Result.failure("Malformed OVS_PACKET_ATTR_KEY: " + err);
                        }
                        keys = detachAttributes(parsed.getOrThrow());
                    }
                    default -> { }
                }
            }
            return Result.success(new PacketUpcall(dpIfIndex, cmd, packetData, userData, keys));
        });
    }

    private static List<NetlinkMessageParser.TlvAttribute> detachAttributes(
        List<NetlinkMessageParser.TlvAttribute> attrs
    ) {
        if (attrs.isEmpty()) {
            return List.of();
        }
        List<NetlinkMessageParser.TlvAttribute> detached = new ArrayList<>(attrs.size());
        for (NetlinkMessageParser.TlvAttribute attr : attrs) {
            detached.add(new NetlinkMessageParser.TlvAttribute(
                attr.type(),
                MemorySegment.ofArray(attr.asBytes())
            ));
        }
        return Collections.unmodifiableList(detached);
    }

    // -------------------------------------------------------------------------
    // Live query helpers
    // -------------------------------------------------------------------------

    public Result<List<DatapathInfo>, String> listDatapaths(int timeoutMs) {
        return dumpAndParse(this::buildDumpDatapaths, this::parseDatapaths, timeoutMs);
    }

    public Result<List<VportInfo>, String> listVports(int dpIfIndex, int timeoutMs) {
        return dumpAndParse(arena -> buildDumpVports(dpIfIndex, arena), this::parseVports, timeoutMs);
    }

    public Result<List<FlowInfo>, String> listFlows(int dpIfIndex, int timeoutMs) {
        return dumpAndParse(arena -> buildDumpFlows(dpIfIndex, arena), this::parseFlows, timeoutMs);
    }

    // -------------------------------------------------------------------------
    // Low-level OVS header/attribute helpers (existing API preserved)
    // -------------------------------------------------------------------------

    /**
     * Reads {@code dp_ifindex} from {@code struct ovs_header} inside an OVS Generic Netlink
     * message payload (offset {@link NetlinkLayouts#GENL_HDRLEN}).
     */
    public static Result<Integer, String> parseOvsHeaderDpIfIndex(MemorySegment payload) {
        long minLen = NetlinkLayouts.GENL_HDRLEN + OVS_HEADER_LEN;
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() < minLen) {
            return Result.failure("OVS payload too small for genlmsghdr + ovs_header");
        }
        return Result.success(payload.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.GENL_HDRLEN));
    }

    /**
     * Extracts TLV attributes following {@code genlmsghdr + struct ovs_header} from a parsed OVS
     * message payload.
     */
    public static Result<List<NetlinkMessageParser.TlvAttribute>, String> extractOvsAttributes(MemorySegment payload) {
        long hdrLen = NetlinkLayouts.GENL_HDRLEN + OVS_HEADER_LEN;
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() < hdrLen) {
            return Result.failure("OVS payload too small for genlmsghdr + ovs_header");
        }
        if (payload.byteSize() == hdrLen) {
            return Result.success(List.of());
        }
        return NetlinkMessageParser.parseAttributes(payload.asSlice(hdrLen, payload.byteSize() - hdrLen));
    }

    public NetlinkSocket socket() {
        return genl != null ? genl.socket() : null;
    }

    @Override
    public void close() {
        if (genl != null) {
            genl.close();
        }
    }

    @FunctionalInterface
    private interface OvsRecordDecoder<T> {
        Result<T, String> decode(int dpIfIndex, byte cmd, List<NetlinkMessageParser.TlvAttribute> attrs);
    }

    @FunctionalInterface
    private interface StreamListParser<T> {
        Result<List<T>, String> parse(MemorySegment buffer, long bytesRead);
    }

    private <T> Result<List<T>, String> parseOvsStream(
        MemorySegment buffer,
        long bytesRead,
        OvsRecordDecoder<T> decoder
    ) {
        List<T> items = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        long minLen = NetlinkLayouts.GENL_HDRLEN + OVS_HEADER_LEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
                        errorBox.message = pErr;
                        return false;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (!nlErr.isAck()) {
                        errorBox.message = "OVS netlink error: errno=" + nlErr.errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE) {
                    if (payload != null
                        && !payload.equals(MemorySegment.NULL)
                        && payload.byteSize() >= Integer.BYTES) {
                        int doneStatus = payload.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
                        if (doneStatus != 0) {
                            errorBox.message = "OVS dump failed (NLMSG_DONE): errno=" + doneStatus;
                            return false;
                        }
                    }
                    if ((flags & NLM_F_DUMP_INTR) != 0) {
                        errorBox.message = "OVS dump interrupted (NLM_F_DUMP_INTR); retry dump";
                        return false;
                    }
                    return true;
                }
                if ((flags & NLM_F_DUMP_INTR) != 0) {
                    errorBox.message = "OVS dump interrupted (NLM_F_DUMP_INTR); retry dump";
                    return false;
                }
                if (payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() < minLen) {
                    return true;
                }
                byte cmd = payload.get(ValueLayout.JAVA_BYTE, NetlinkLayouts.GENL_CMD_OFFSET);
                int dpIfIndex = payload.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.GENL_HDRLEN);
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrRes = extractOvsAttributes(payload);
                if (attrRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var attrErr)) {
                    errorBox.message = attrErr;
                    return false;
                }
                Result<T, String> decoded;
                try {
                    decoded = decoder.decode(dpIfIndex, cmd, attrRes.getOrThrow());
                } catch (IndexOutOfBoundsException e) {
                    errorBox.message = "Malformed OVS attribute payload: " + e.getMessage();
                    return false;
                }
                if (decoded instanceof Result.Failure<T, String>(var decErr)) {
                    errorBox.message = decErr;
                    return false;
                }
                items.add(decoded.getOrThrow());
                return true;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(items));
    }

    private <T> Result<List<T>, String> dumpAndParse(
        Function<Arena, Result<MemorySegment, String>> reqBuilder,
        StreamListParser<T> parser,
        int timeoutMs
    ) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("OpenVSwitchManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = reqBuilder.apply(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            MemorySegment reqMsg = reqRes.getOrThrow();
            int expectedSeq = (int) NetlinkLayouts.NLMSG_SEQ.get(reqMsg);
            Result<Long, String> sendRes = sock.send(reqMsg);
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            List<T> all = new ArrayList<>();
            long deadlineNanos = timeoutMs > 0
                ? System.nanoTime() + (long) timeoutMs * 1_000_000L
                : 0L;
            while (true) {
                int waitMs = timeoutMs;
                if (timeoutMs > 0) {
                    long remNanos = deadlineNanos - System.nanoTime();
                    if (remNanos <= 0L) {
                        return Result.failure(
                            "Timed out waiting for OVS dump completion after " + timeoutMs + " ms"
                        );
                    }
                    waitMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                }
                Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(waitMs);
                if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                    return Result.failure(err);
                }
                NetlinkSocket.ReceivedDatagram datagram = recvRes.getOrThrow();
                if (datagram.isEmpty()) {
                    return Result.failure(
                        "Timed out waiting for OVS dump completion after " + timeoutMs + " ms"
                    );
                }
                Result<DumpDatagramMatch, String> matchRes =
                    inspectDumpDatagram(datagram.data(), datagram.bytesRead(), expectedSeq);
                if (matchRes instanceof Result.Failure<DumpDatagramMatch, String>(var err)) {
                    return Result.failure(err);
                }
                DumpDatagramMatch match = matchRes.getOrThrow();
                if (!match.hasMatching()) {
                    continue;
                }
                if (timeoutMs > 0) {
                    deadlineNanos = System.nanoTime() + (long) timeoutMs * 1_000_000L;
                }

                Result<List<T>, String> batch;
                if (!match.hasNonMatching()) {
                    batch = parser.parse(datagram.data(), datagram.bytesRead());
                } else {
                    try (Arena filterArena = Arena.ofConfined()) {
                        MemorySegment filtered = filterDatagramBySequence(
                            datagram.data(), datagram.bytesRead(), expectedSeq, filterArena
                        );
                        batch = parser.parse(filtered, filtered.byteSize());
                    }
                }
                if (batch instanceof Result.Failure<List<T>, String>(var err)) {
                    if (!match.finished()) {
                        drainRemainingDumpFrames(sock, expectedSeq, timeoutMs);
                    }
                    return Result.failure(err);
                }
                all.addAll(batch.getOrThrow());
                if (match.finished()) {
                    return Result.success(Collections.unmodifiableList(all));
                }
            }
        }
    }

    private static void drainRemainingDumpFrames(NetlinkSocket sock, int expectedSeq, int timeoutMs) {
        long deadlineNanos = timeoutMs > 0
            ? System.nanoTime() + (long) timeoutMs * 1_000_000L
            : 0L;
        while (true) {
            int waitMs = timeoutMs;
            if (timeoutMs > 0) {
                long remNanos = deadlineNanos - System.nanoTime();
                if (remNanos <= 0L) {
                    return;
                }
                waitMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(waitMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>) {
                return;
            }
            NetlinkSocket.ReceivedDatagram dg = recvRes.getOrThrow();
            if (dg.isEmpty()) {
                return;
            }
            Result<DumpDatagramMatch, String> matchRes =
                inspectDumpDatagram(dg.data(), dg.bytesRead(), expectedSeq);
            if (matchRes instanceof Result.Failure<DumpDatagramMatch, String>) {
                return;
            }
            DumpDatagramMatch match = matchRes.getOrThrow();
            if (match.hasMatching() && match.finished()) {
                return;
            }
        }
    }

    record DumpDatagramMatch(boolean hasMatching, boolean hasNonMatching, boolean finished) {}

    static Result<DumpDatagramMatch, String> inspectDumpDatagram(
        MemorySegment data,
        long bytesRead,
        int expectedSeq
    ) {
        final boolean[] state = new boolean[3]; // [hasMatching, hasNonMatching, finished]
        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            data,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (matchesExpectedSequence(type, seq, payload, expectedSeq)) {
                    state[0] = true;
                    if (type == NetlinkMessageParser.NLMSG_DONE) {
                        state[2] = true;
                    } else if (type == NetlinkMessageParser.NLMSG_ERROR) {
                        // A standalone ACK (errno == 0) must not complete a dump; only a real error terminates it
                        Result<NetlinkMessageParser.NetlinkError, String> errRes =
                            NetlinkMessageParser.parseErrorPayload(payload);
                        if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>
                            || !errRes.getOrThrow().isAck()) {
                            state[2] = true;
                        }
                    } else if ((flags & NetlinkLayouts.NLM_F_MULTI) == 0) {
                        state[2] = true;
                    }
                } else {
                    state[1] = true;
                }
                return true;
            }
        );
        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return Result.success(new DumpDatagramMatch(state[0], state[1], state[2]));
    }

    static MemorySegment filterDatagramBySequence(
        MemorySegment buffer,
        long bytesRead,
        int expectedSeq,
        Arena targetArena
    ) {
        long hdrSize = NetlinkLayouts.NLMSG_HDRLEN;
        MemorySegment out = targetArena.allocate(NetlinkLayouts.align4(bytesRead), NetlinkLayouts.NLMSG_ALIGNTO);
        long offset = 0L;
        long outOffset = 0L;
        while (offset < bytesRead) {
            long remaining = bytesRead - offset;
            if (remaining < hdrSize) {
                break;
            }
            int msgLen = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_LEN_OFFSET);
            short msgType = buffer.get(ValueLayout.JAVA_SHORT_UNALIGNED, offset + NetlinkLayouts.NLMSG_TYPE_OFFSET);
            int msgSeq = buffer.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_SEQ_OFFSET);
            if (msgLen < hdrSize || msgLen > remaining) {
                break;
            }
            long payloadLen = msgLen - hdrSize;
            MemorySegment payload = payloadLen > 0
                ? buffer.asSlice(offset + hdrSize, payloadLen)
                : MemorySegment.NULL;
            long alignedStep = NetlinkLayouts.align4((long) msgLen);
            long copyLen = Math.min(alignedStep, remaining);
            if (matchesExpectedSequence(msgType, msgSeq, payload, expectedSeq)) {
                MemorySegment.copy(buffer, offset, out, outOffset, copyLen);
                outOffset += alignedStep;
            }
            if (alignedStep >= remaining) {
                break;
            }
            offset += alignedStep;
        }
        return out.asSlice(0L, outOffset);
    }

    private static boolean matchesExpectedSequence(
        short type,
        int seq,
        MemorySegment payload,
        int expectedSeq
    ) {
        if (seq == expectedSeq) {
            return true;
        }
        if (type == NetlinkMessageParser.NLMSG_ERROR && payload != null && !payload.equals(MemorySegment.NULL)) {
            Result<NetlinkMessageParser.NetlinkError, String> errRes =
                NetlinkMessageParser.parseErrorPayload(payload);
            if (errRes instanceof Result.Success<NetlinkMessageParser.NetlinkError, String>(var nlErr)) {
                return nlErr.originalSequence() == expectedSeq;
            }
        }
        return false;
    }
}
