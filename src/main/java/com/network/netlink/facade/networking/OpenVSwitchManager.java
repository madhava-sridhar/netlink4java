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

import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Map;

/**
 * Generic Netlink facade for Open vSwitch families ({@code ovs_datapath},
 * {@code ovs_vport}, {@code ovs_flow}).
 */
public final class OpenVSwitchManager implements AutoCloseable {

    public static final String FAMILY_DATAPATH = "ovs_datapath";
    public static final String FAMILY_VPORT = "ovs_vport";
    public static final String FAMILY_FLOW = "ovs_flow";

    // Common OVS commands
    public static final byte OVS_DP_CMD_GET = 3;
    public static final byte OVS_VPORT_CMD_GET = 3;
    public static final byte OVS_FLOW_CMD_GET = 3;

    // Common OVS attributes
    public static final short OVS_DP_ATTR_NAME = 1;
    public static final short OVS_VPORT_ATTR_PORT_NO = 1;
    public static final short OVS_VPORT_ATTR_NAME = 3;

    private final GenericNetlinkManager genl;

    OpenVSwitchManager(GenericNetlinkManager genl) {
        this.genl = genl;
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

    public Result<MemorySegment, String> buildGetDatapath(String dpName, Arena targetArena) {
        if (dpName == null || dpName.isBlank()) {
            return Result.failure("Datapath name must not be blank");
        }
        return genl.buildCommandWithStringAttr(
            OVS_DP_CMD_GET,
            (short) 0,
            OVS_DP_ATTR_NAME,
            dpName.trim(),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildGetVportByName(String vportName, Arena targetArena) {
        if (vportName == null || vportName.isBlank()) {
            return Result.failure("Vport name must not be blank");
        }
        return genl.buildCommandWithStringAttr(
            OVS_VPORT_CMD_GET,
            (short) 0,
            OVS_VPORT_ATTR_NAME,
            vportName.trim(),
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDumpFlows(Arena targetArena) {
        return genl.buildCommand(
            OVS_FLOW_CMD_GET,
            GenericNetlinkManager.NLM_F_DUMP,
            targetArena
        );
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
}
