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
 * Generic Netlink facade for the Linux {@code ethtool} subsystem.
 */
public final class EthtoolManager implements AutoCloseable {

    public static final String FAMILY_NAME = "ethtool";

    // Common ethtool netlink commands
    public static final byte ETHTOOL_MSG_LINKINFO_GET = 4;
    public static final byte ETHTOOL_MSG_LINKMODES_GET = 7;
    public static final byte ETHTOOL_MSG_RINGS_GET = 16;

    // Header attribute types
    public static final short ETHTOOL_A_HEADER_DEV_INDEX = 1;
    public static final short ETHTOOL_A_HEADER_DEV_NAME = 2;

    private final GenericNetlinkManager genl;

    EthtoolManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    public static Result<EthtoolManager, String> open(short familyId, byte version, Map<String, Integer> mcGroups) {
        try {
            GenlFamilySpec spec = new GenlFamilySpec(FAMILY_NAME, familyId, version, mcGroups);
            return GenericNetlinkManager.open(spec).map(EthtoolManager::new);
        } catch (IllegalArgumentException e) {
            return Result.failure("Invalid ethtool family spec: " + e.getMessage());
        }
    }

    public Result<Void, String> subscribeNotifications(String groupName) {
        return genl.subscribeGroup(groupName);
    }

    public Result<MemorySegment, String> buildLinkModesGetByIfIndex(int ifIndex, Arena targetArena) {
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        return genl.buildCommandWithIntAttr(
            ETHTOOL_MSG_LINKMODES_GET,
            (short) 0,
            ETHTOOL_A_HEADER_DEV_INDEX,
            ifIndex,
            targetArena
        );
    }

    public Result<MemorySegment, String> buildRingsGetByDevName(String devName, Arena targetArena) {
        if (devName == null || devName.isBlank()) {
            return Result.failure("Device name must not be blank");
        }
        return genl.buildCommandWithStringAttr(
            ETHTOOL_MSG_RINGS_GET,
            (short) 0,
            ETHTOOL_A_HEADER_DEV_NAME,
            devName.trim(),
            targetArena
        );
    }

    public Result<List<NetlinkMessageParser.TlvAttribute>, String> parseReplyAttributes(
        MemorySegment buffer,
        long bytesRead
    ) {
        final var outcome = new Object() {
            Result<List<NetlinkMessageParser.TlvAttribute>, String> value;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    outcome.value = NetlinkMessageParser.parseErrorPayload(payload)
                        .flatMap(e -> Result.failure("ethtool netlink error: errno=" + e.errorCode()));
                    return false;
                }
                if (type != NetlinkMessageParser.NLMSG_DONE) {
                    if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() <= genlHdrSize) {
                        outcome.value = Result.success(List.of());
                    } else {
                        MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                        outcome.value = NetlinkMessageParser.parseAttributes(attrSlice);
                    }
                    return false;
                }
                return true;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        return outcome.value != null ? outcome.value : Result.success(List.of());
    }

    /**
     * Streaming zero-list visitor for ethtool reply TLV attributes.
     */
    public Result<Void, String> forEachReplyAttribute(
        MemorySegment buffer,
        long bytesRead,
        NetlinkMessageParser.AttributeVisitor visitor
    ) {
        if (visitor == null) {
            return Result.failure("AttributeVisitor must not be null");
        }
        final var errorBox = new Object() {
            Result<Void, String> failure;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    errorBox.failure = NetlinkMessageParser.parseErrorPayload(payload)
                        .flatMap(e -> Result.failure("ethtool netlink error: errno=" + e.errorCode()));
                    return false;
                }
                if (type != NetlinkMessageParser.NLMSG_DONE
                    && payload != null
                    && !payload.equals(MemorySegment.NULL)
                    && payload.byteSize() > genlHdrSize) {
                    MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                    Result<Void, String> attrRes = NetlinkMessageParser.forEachAttribute(attrSlice, visitor);
                    if (attrRes.isFailure()) {
                        errorBox.failure = attrRes;
                    }
                    return false;
                }
                return true;
            }
        );
        if (scanRes.isFailure()) {
            return scanRes;
        }
        return errorBox.failure != null ? errorBox.failure : Result.success(null);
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
