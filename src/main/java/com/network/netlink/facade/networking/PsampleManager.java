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
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.protocol.generic.GenlFamilySpec;
import com.network.netlink.protocol.generic.GenericNetlinkManager;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Map;

/**
 * Generic Netlink facade for the Linux {@code psample} packet sampling subsystem.
 */
public final class PsampleManager implements AutoCloseable {

    public static final String FAMILY_NAME = "psample";
    public static final String MULTICAST_GROUP_PACKETS = "packets";

    // psample commands & attributes (<linux/psample.h>)
    public static final byte PSAMPLE_CMD_SAMPLE = 0;
    public static final byte PSAMPLE_CMD_GET_GROUP = 1;
    public static final byte PSAMPLE_CMD_NEW_GROUP = 2;
    public static final byte PSAMPLE_CMD_DEL_GROUP = 3;

    public static final short PSAMPLE_ATTR_IIFINDEX = 1;
    public static final short PSAMPLE_ATTR_OIFINDEX = 2;
    public static final short PSAMPLE_ATTR_ORIGSIZE = 3;
    public static final short PSAMPLE_ATTR_SAMPLE_GROUP = 4;
    public static final short PSAMPLE_ATTR_GROUP_SEQ = 5;
    public static final short PSAMPLE_ATTR_SAMPLE_RATE = 6;
    public static final short PSAMPLE_ATTR_DATA = 7;

    private final GenericNetlinkManager genl;

    PsampleManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    public static Result<PsampleManager, String> open(short familyId, byte version, Map<String, Integer> mcGroups) {
        try {
            GenlFamilySpec spec = new GenlFamilySpec(FAMILY_NAME, familyId, version, mcGroups);
            return GenericNetlinkManager.open(spec).map(PsampleManager::new);
        } catch (IllegalArgumentException e) {
            return Result.failure("Invalid psample family spec: " + e.getMessage());
        }
    }

    public Result<Void, String> subscribePacketSamples() {
        return genl.subscribeGroup(MULTICAST_GROUP_PACKETS);
    }

    public Result<MemorySegment, String> buildGetSampleGroup(int sampleGroupId, Arena targetArena) {
        if (sampleGroupId < 0) {
            return Result.failure("Sample group ID must be non-negative: " + sampleGroupId);
        }
        return genl.buildCommandWithIntAttr(
            PSAMPLE_CMD_GET_GROUP,
            (short) 0,
            PSAMPLE_ATTR_SAMPLE_GROUP,
            sampleGroupId,
            targetArena
        );
    }

    public Result<List<NetlinkMessageParser.TlvAttribute>, String> parseSampleAttributes(
        NetlinkMessageParser.ParsedMessage message
    ) {
        return genl.extractAttributes(message);
    }

    /**
     * Streaming zero-list visitor for high-rate {@code psample} packet attributes.
     */
    public Result<Void, String> forEachSampleAttribute(
        MemorySegment payload,
        NetlinkMessageParser.AttributeVisitor visitor
    ) {
        if (visitor == null) {
            return Result.failure("AttributeVisitor must not be null");
        }
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;
        if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() <= genlHdrSize) {
            return Result.success(null);
        }
        MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
        return NetlinkMessageParser.forEachAttribute(attrSlice, visitor);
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
