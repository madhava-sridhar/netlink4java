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
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Generic Netlink facade for the Linux {@code ethtool} network-device configuration and telemetry
 * subsystem ({@code NETLINK_GENERIC}, family {@code "ethtool"}, {@code <linux/ethtool_netlink.h>}).
 *
 * <p><b>Linux context:</b> Since Linux 5.6, the kernel exposes {@code ethtool} operations
 * (link info, link state, link modes/speeds, ring-buffer sizes, queue channels, pause frames,
 * interrupt coalescing, NIC offload features, and link-change notifications) via Generic Netlink
 * rather than legacy {@code ioctl(SIOCETHTOOL)} calls. Because {@code "ethtool"} is a Generic
 * Netlink family, its numeric family ID and multicast group IDs (such as {@code "monitor"}) are
 * assigned dynamically by the kernel and must be resolved via
 * {@link com.network.netlink.protocol.generic.GenlController#parseFamilySpecResponse}.
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a {@code NETLINK_GENERIC} socket for the resolved {@code "ethtool"}
 *       family metadata via {@link #open(short, byte, Map)} or {@link #open(GenlFamilySpec)}.</li>
 *   <li>Builds off-heap GET, DUMP, and SET requests for link info, link state, link modes,
 *       ring parameters, channels, pause frames, interrupt coalescing, and offload features
 *       (targeting by interface index or device name with nested {@code ETHTOOL_A_*_HEADER}).</li>
 *   <li>Decodes replies into typed records ({@link LinkInfo}, {@link LinkState},
 *       {@link LinkModes}, {@link RingParams}, {@link ChannelParams}, {@link PauseParams},
 *       {@link CoalesceParams}, {@link FeatureState}) as well as raw TLV lists
 *       ({@link #parseReplyAttributes}) and zero-list streaming visitors
 *       ({@link #forEachReplyAttribute}).</li>
 *   <li>Subscribes and unsubscribes {@code ethtool} kernel multicast notifications
 *       ({@link #subscribeNotifications}, {@link #unsubscribeNotifications}) and provides
 *       live send/receive helpers for querying and updating NIC settings.</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * // Resolve the live "ethtool" GenlFamilySpec via GenlController.parseFamilySpecResponse(...)
 * // in production; familyId and multicast groups below are illustrative placeholders.
 * Result<EthtoolManager, String> openRes =
 *     EthtoolManager.open((short) 24, (byte) 1, Map.of("monitor", 2));
 * if (openRes instanceof Result.Success<EthtoolManager, String>(var ethtool)) {
 *     try (ethtool) {
 *         EthtoolManager.RingParams rings = ethtool.getRings("eth0", 2000).getOrThrow();
 *         System.out.println("eth0 RX ring=" + rings.rx() + " / max=" + rings.rxMax());
 *         ethtool.setRings("eth0", 1024, null, null, 1024, 2000).getOrThrow();
 *     }
 * }
 * }</pre>
 */
public final class EthtoolManager implements AutoCloseable {

    public static final String FAMILY_NAME = "ethtool";
    public static final String MULTICAST_GROUP_MONITOR = "monitor";

    // Standard ethtool Generic Netlink user request commands (<linux/ethtool_netlink.h>)
    public static final byte ETHTOOL_MSG_STRSET_GET = 1;
    public static final byte ETHTOOL_MSG_LINKINFO_GET = 2;
    public static final byte ETHTOOL_MSG_LINKINFO_SET = 3;
    public static final byte ETHTOOL_MSG_LINKMODES_GET = 4;
    public static final byte ETHTOOL_MSG_LINKMODES_SET = 5;
    public static final byte ETHTOOL_MSG_LINKSTATE_GET = 6;
    public static final byte ETHTOOL_MSG_DEBUG_GET = 7;
    public static final byte ETHTOOL_MSG_DEBUG_SET = 8;
    public static final byte ETHTOOL_MSG_WOL_GET = 9;
    public static final byte ETHTOOL_MSG_WOL_SET = 10;
    public static final byte ETHTOOL_MSG_FEATURES_GET = 11;
    public static final byte ETHTOOL_MSG_FEATURES_SET = 12;
    public static final byte ETHTOOL_MSG_PRIVFLAGS_GET = 13;
    public static final byte ETHTOOL_MSG_PRIVFLAGS_SET = 14;
    public static final byte ETHTOOL_MSG_RINGS_GET = 15;
    public static final byte ETHTOOL_MSG_RINGS_SET = 16;
    public static final byte ETHTOOL_MSG_CHANNELS_GET = 17;
    public static final byte ETHTOOL_MSG_CHANNELS_SET = 18;
    public static final byte ETHTOOL_MSG_COALESCE_GET = 19;
    public static final byte ETHTOOL_MSG_COALESCE_SET = 20;
    public static final byte ETHTOOL_MSG_PAUSE_GET = 21;
    public static final byte ETHTOOL_MSG_PAUSE_SET = 22;
    public static final byte ETHTOOL_MSG_EEE_GET = 23;
    public static final byte ETHTOOL_MSG_EEE_SET = 24;
    public static final byte ETHTOOL_MSG_TSINFO_GET = 25;
    public static final byte ETHTOOL_MSG_FEC_GET = 29;
    public static final byte ETHTOOL_MSG_FEC_SET = 30;
    public static final byte ETHTOOL_MSG_STATS_GET = 32;

    // Nested request header attribute (type 1 | NLA_F_NESTED across ETHTOOL_A_*_HEADER enums)
    public static final short ETHTOOL_A_REQUEST_HEADER = 1;

    // Attributes nested inside ETHTOOL_A_*_HEADER (<linux/ethtool_netlink.h>)
    public static final short ETHTOOL_A_HEADER_DEV_INDEX = 1;
    public static final short ETHTOOL_A_HEADER_DEV_NAME = 2;
    public static final short ETHTOOL_A_HEADER_FLAGS = 3;

    // ETHTOOL_A_LINKINFO_* attributes
    public static final short ETHTOOL_A_LINKINFO_HEADER = 1;
    public static final short ETHTOOL_A_LINKINFO_PORT = 2;
    public static final short ETHTOOL_A_LINKINFO_PHYADDR = 3;
    public static final short ETHTOOL_A_LINKINFO_TP_MDIX = 4;
    public static final short ETHTOOL_A_LINKINFO_TP_MDIX_CTRL = 5;
    public static final short ETHTOOL_A_LINKINFO_TRANSCEIVER = 6;

    // ETHTOOL_A_LINKMODES_* attributes
    public static final short ETHTOOL_A_LINKMODES_HEADER = 1;
    public static final short ETHTOOL_A_LINKMODES_AUTONEG = 2;
    public static final short ETHTOOL_A_LINKMODES_OURS = 3;
    public static final short ETHTOOL_A_LINKMODES_PEER = 4;
    public static final short ETHTOOL_A_LINKMODES_SPEED = 5;
    public static final short ETHTOOL_A_LINKMODES_DUPLEX = 6;
    public static final short ETHTOOL_A_LINKMODES_LANES = 9;

    // ETHTOOL_A_LINKSTATE_* attributes
    public static final short ETHTOOL_A_LINKSTATE_HEADER = 1;
    public static final short ETHTOOL_A_LINKSTATE_LINK = 2;
    public static final short ETHTOOL_A_LINKSTATE_SQI = 3;
    public static final short ETHTOOL_A_LINKSTATE_SQI_MAX = 4;
    public static final short ETHTOOL_A_LINKSTATE_EXT_STATE = 5;
    public static final short ETHTOOL_A_LINKSTATE_EXT_SUBSTATE = 6;
    public static final short ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT = 7;

    // ETHTOOL_A_RINGS_* attributes
    public static final short ETHTOOL_A_RINGS_HEADER = 1;
    public static final short ETHTOOL_A_RINGS_RX_MAX = 2;
    public static final short ETHTOOL_A_RINGS_RX_MINI_MAX = 3;
    public static final short ETHTOOL_A_RINGS_RX_JUMBO_MAX = 4;
    public static final short ETHTOOL_A_RINGS_TX_MAX = 5;
    public static final short ETHTOOL_A_RINGS_RX = 6;
    public static final short ETHTOOL_A_RINGS_RX_MINI = 7;
    public static final short ETHTOOL_A_RINGS_RX_JUMBO = 8;
    public static final short ETHTOOL_A_RINGS_TX = 9;

    // ETHTOOL_A_CHANNELS_* attributes
    public static final short ETHTOOL_A_CHANNELS_HEADER = 1;
    public static final short ETHTOOL_A_CHANNELS_RX_MAX = 2;
    public static final short ETHTOOL_A_CHANNELS_TX_MAX = 3;
    public static final short ETHTOOL_A_CHANNELS_OTHER_MAX = 4;
    public static final short ETHTOOL_A_CHANNELS_COMBINED_MAX = 5;
    public static final short ETHTOOL_A_CHANNELS_RX_COUNT = 6;
    public static final short ETHTOOL_A_CHANNELS_TX_COUNT = 7;
    public static final short ETHTOOL_A_CHANNELS_OTHER_COUNT = 8;
    public static final short ETHTOOL_A_CHANNELS_COMBINED_COUNT = 9;

    // ETHTOOL_A_PAUSE_* attributes
    public static final short ETHTOOL_A_PAUSE_HEADER = 1;
    public static final short ETHTOOL_A_PAUSE_AUTONEG = 2;
    public static final short ETHTOOL_A_PAUSE_RX = 3;
    public static final short ETHTOOL_A_PAUSE_TX = 4;
    public static final short ETHTOOL_A_PAUSE_STATS = 5;

    // ETHTOOL_A_COALESCE_* attributes
    public static final short ETHTOOL_A_COALESCE_HEADER = 1;
    public static final short ETHTOOL_A_COALESCE_RX_USECS = 2;
    public static final short ETHTOOL_A_COALESCE_RX_MAX_FRAMES = 3;
    public static final short ETHTOOL_A_COALESCE_RX_USECS_IRQ = 4;
    public static final short ETHTOOL_A_COALESCE_RX_MAX_FRAMES_IRQ = 5;
    public static final short ETHTOOL_A_COALESCE_TX_USECS = 6;
    public static final short ETHTOOL_A_COALESCE_TX_MAX_FRAMES = 7;
    public static final short ETHTOOL_A_COALESCE_TX_USECS_IRQ = 8;
    public static final short ETHTOOL_A_COALESCE_TX_MAX_FRAMES_IRQ = 9;
    public static final short ETHTOOL_A_COALESCE_STATS_BLOCK_USECS = 10;
    public static final short ETHTOOL_A_COALESCE_USE_ADAPTIVE_RX = 11;
    public static final short ETHTOOL_A_COALESCE_USE_ADAPTIVE_TX = 12;

    // ETHTOOL_A_FEATURES_* & ETHTOOL_A_BITSET_* attributes
    public static final short ETHTOOL_A_FEATURES_HEADER = 1;
    public static final short ETHTOOL_A_FEATURES_HW = 2;
    public static final short ETHTOOL_A_FEATURES_WANTED = 3;
    public static final short ETHTOOL_A_FEATURES_ACTIVE = 4;
    public static final short ETHTOOL_A_FEATURES_NOCHANGE = 5;

    public static final short ETHTOOL_A_BITSET_NOMASK = 1;
    public static final short ETHTOOL_A_BITSET_SIZE = 2;
    public static final short ETHTOOL_A_BITSET_BITS = 3;
    public static final short ETHTOOL_A_BITSET_VALUE = 4;
    public static final short ETHTOOL_A_BITSET_MASK = 5;
    public static final short ETHTOOL_A_BITSET_BITS_BIT = 1;
    public static final short ETHTOOL_A_BITSET_BIT_INDEX = 1;
    public static final short ETHTOOL_A_BITSET_BIT_NAME = 2;
    public static final short ETHTOOL_A_BITSET_BIT_VALUE = 3;

    // Duplex constants (<linux/ethtool.h>)
    public static final byte DUPLEX_HALF = 0x00;
    public static final byte DUPLEX_FULL = 0x01;
    public static final byte DUPLEX_UNKNOWN = (byte) 0xFF;

    private final GenericNetlinkManager genl;

    EthtoolManager(GenericNetlinkManager genl) {
        this.genl = genl;
    }

    /** Device identity decoded from a nested {@code ETHTOOL_A_*_HEADER} attribute. */
    public record HeaderInfo(int devIndex, String devName) {}

    /** Decoded {@code ETHTOOL_MSG_LINKINFO_GET} reply. */
    public record LinkInfo(
        HeaderInfo header,
        int port,
        int phyAddr,
        int tpMdix,
        int tpMdixCtrl,
        int transceiver
    ) {}

    /** Decoded {@code ETHTOOL_MSG_LINKSTATE_GET} reply. */
    public record LinkState(
        HeaderInfo header,
        boolean linkUp,
        int sqi,
        int sqiMax,
        int extState,
        int extSubstate,
        int extDownCnt
    ) {}

    /** Decoded {@code ETHTOOL_MSG_LINKMODES_GET} reply. */
    public record LinkModes(
        HeaderInfo header,
        boolean autoneg,
        int speedMbps,
        int duplex,
        int lanes
    ) {}

    /** Decoded {@code ETHTOOL_MSG_RINGS_GET} reply. */
    public record RingParams(
        HeaderInfo header,
        int rxMax,
        int rxMiniMax,
        int rxJumboMax,
        int txMax,
        int rx,
        int rxMini,
        int rxJumbo,
        int tx
    ) {}

    /** Decoded {@code ETHTOOL_MSG_CHANNELS_GET} reply. */
    public record ChannelParams(
        HeaderInfo header,
        int rxMax,
        int txMax,
        int otherMax,
        int combinedMax,
        int rxCount,
        int txCount,
        int otherCount,
        int combinedCount
    ) {}

    /** Decoded {@code ETHTOOL_MSG_PAUSE_GET} reply. */
    public record PauseParams(
        HeaderInfo header,
        boolean autoneg,
        boolean rx,
        boolean tx
    ) {}

    /** Decoded {@code ETHTOOL_MSG_COALESCE_GET} reply. */
    public record CoalesceParams(
        HeaderInfo header,
        int rxUsecs,
        int rxMaxFrames,
        int txUsecs,
        int txMaxFrames,
        boolean adaptiveRx,
        boolean adaptiveTx
    ) {}

    /** Decoded {@code ETHTOOL_MSG_FEATURES_GET} reply (feature name -> enabled state). */
    public record FeatureState(
        HeaderInfo header,
        Map<String, Boolean> activeFeatures,
        Map<String, Boolean> wantedFeatures
    ) {}

    public static Result<EthtoolManager, String> open(GenlFamilySpec spec) {
        if (spec == null) {
            return Result.failure("GenlFamilySpec must not be null");
        }
        return GenericNetlinkManager.open(spec).map(EthtoolManager::new);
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

    public Result<Void, String> unsubscribeNotifications(String groupName) {
        return genl.spec().groupId(groupName).flatMap(genl::unsubscribeGroupId);
    }

    // -------------------------------------------------------------------------
    // GET & DUMP request builders
    // -------------------------------------------------------------------------

    public Result<MemorySegment, String> buildLinkInfoGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_LINKINFO_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildLinkInfoGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_LINKINFO_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildLinkInfoDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_LINKINFO_GET, targetArena);
    }

    public Result<MemorySegment, String> buildLinkStateGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_LINKSTATE_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildLinkStateGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_LINKSTATE_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildLinkStateDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_LINKSTATE_GET, targetArena);
    }

    public Result<MemorySegment, String> buildLinkModesGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_LINKMODES_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildLinkModesGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_LINKMODES_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildLinkModesDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_LINKMODES_GET, targetArena);
    }

    public Result<MemorySegment, String> buildRingsGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_RINGS_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildRingsGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_RINGS_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildRingsDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_RINGS_GET, targetArena);
    }

    public Result<MemorySegment, String> buildChannelsGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_CHANNELS_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildChannelsGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_CHANNELS_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildChannelsDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_CHANNELS_GET, targetArena);
    }

    public Result<MemorySegment, String> buildPauseGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_PAUSE_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildPauseGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_PAUSE_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildPauseDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_PAUSE_GET, targetArena);
    }

    public Result<MemorySegment, String> buildCoalesceGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_COALESCE_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildCoalesceGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_COALESCE_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildCoalesceDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_COALESCE_GET, targetArena);
    }

    public Result<MemorySegment, String> buildFeaturesGetByIfIndex(int ifIndex, Arena targetArena) {
        return buildHeaderOnlyByIfIndex(ETHTOOL_MSG_FEATURES_GET, ifIndex, targetArena);
    }

    public Result<MemorySegment, String> buildFeaturesGetByDevName(String devName, Arena targetArena) {
        return buildHeaderOnlyByDevName(ETHTOOL_MSG_FEATURES_GET, devName, targetArena);
    }

    public Result<MemorySegment, String> buildFeaturesDump(Arena targetArena) {
        return buildDumpRequest(ETHTOOL_MSG_FEATURES_GET, targetArena);
    }

    // -------------------------------------------------------------------------
    // SET (configuration) request builders
    // -------------------------------------------------------------------------

    /**
     * Builds an {@code ETHTOOL_MSG_LINKMODES_SET} request updating any non-null link mode
     * parameter ({@code autoneg}, {@code speedMbps}, {@code duplex}).
     */
    public Result<MemorySegment, String> buildLinkModesSet(
        String devName,
        Boolean autoneg,
        Integer speedMbps,
        Byte duplex,
        Arena targetArena
    ) {
        if (speedMbps != null && speedMbps < 0) {
            return Result.failure("Speed (Mbps) must be non-negative: " + speedMbps);
        }
        return buildSetByDevName(ETHTOOL_MSG_LINKMODES_SET, devName, builder -> {
            if (autoneg != null) {
                builder.attrByte(ETHTOOL_A_LINKMODES_AUTONEG, (byte) (autoneg ? 1 : 0));
            }
            if (speedMbps != null) {
                builder.attrInt(ETHTOOL_A_LINKMODES_SPEED, speedMbps);
            }
            if (duplex != null) {
                builder.attrByte(ETHTOOL_A_LINKMODES_DUPLEX, duplex);
            }
        }, targetArena);
    }

    /**
     * Builds an {@code ETHTOOL_MSG_RINGS_SET} request updating any non-null ring descriptor counts.
     */
    public Result<MemorySegment, String> buildRingsSet(
        String devName,
        Integer rx,
        Integer rxMini,
        Integer rxJumbo,
        Integer tx,
        Arena targetArena
    ) {
        if ((rx != null && rx < 0) || (rxMini != null && rxMini < 0)
            || (rxJumbo != null && rxJumbo < 0) || (tx != null && tx < 0)) {
            return Result.failure("Ring descriptor counts must be non-negative");
        }
        return buildSetByDevName(ETHTOOL_MSG_RINGS_SET, devName, builder -> {
            if (rx != null) {
                builder.attrInt(ETHTOOL_A_RINGS_RX, rx);
            }
            if (rxMini != null) {
                builder.attrInt(ETHTOOL_A_RINGS_RX_MINI, rxMini);
            }
            if (rxJumbo != null) {
                builder.attrInt(ETHTOOL_A_RINGS_RX_JUMBO, rxJumbo);
            }
            if (tx != null) {
                builder.attrInt(ETHTOOL_A_RINGS_TX, tx);
            }
        }, targetArena);
    }

    /**
     * Builds an {@code ETHTOOL_MSG_CHANNELS_SET} request updating any non-null queue channel counts.
     */
    public Result<MemorySegment, String> buildChannelsSet(
        String devName,
        Integer rxCount,
        Integer txCount,
        Integer otherCount,
        Integer combinedCount,
        Arena targetArena
    ) {
        if ((rxCount != null && rxCount < 0) || (txCount != null && txCount < 0)
            || (otherCount != null && otherCount < 0) || (combinedCount != null && combinedCount < 0)) {
            return Result.failure("Channel counts must be non-negative");
        }
        return buildSetByDevName(ETHTOOL_MSG_CHANNELS_SET, devName, builder -> {
            if (rxCount != null) {
                builder.attrInt(ETHTOOL_A_CHANNELS_RX_COUNT, rxCount);
            }
            if (txCount != null) {
                builder.attrInt(ETHTOOL_A_CHANNELS_TX_COUNT, txCount);
            }
            if (otherCount != null) {
                builder.attrInt(ETHTOOL_A_CHANNELS_OTHER_COUNT, otherCount);
            }
            if (combinedCount != null) {
                builder.attrInt(ETHTOOL_A_CHANNELS_COMBINED_COUNT, combinedCount);
            }
        }, targetArena);
    }

    /**
     * Builds an {@code ETHTOOL_MSG_PAUSE_SET} request updating pause frame flow-control settings.
     */
    public Result<MemorySegment, String> buildPauseSet(
        String devName,
        Boolean autoneg,
        Boolean rx,
        Boolean tx,
        Arena targetArena
    ) {
        return buildSetByDevName(ETHTOOL_MSG_PAUSE_SET, devName, builder -> {
            if (autoneg != null) {
                builder.attrByte(ETHTOOL_A_PAUSE_AUTONEG, (byte) (autoneg ? 1 : 0));
            }
            if (rx != null) {
                builder.attrByte(ETHTOOL_A_PAUSE_RX, (byte) (rx ? 1 : 0));
            }
            if (tx != null) {
                builder.attrByte(ETHTOOL_A_PAUSE_TX, (byte) (tx ? 1 : 0));
            }
        }, targetArena);
    }

    /**
     * Builds an {@code ETHTOOL_MSG_COALESCE_SET} request updating interrupt coalescing settings.
     */
    public Result<MemorySegment, String> buildCoalesceSet(
        String devName,
        Integer rxUsecs,
        Integer rxMaxFrames,
        Integer txUsecs,
        Integer txMaxFrames,
        Boolean adaptiveRx,
        Boolean adaptiveTx,
        Arena targetArena
    ) {
        if ((rxUsecs != null && rxUsecs < 0) || (rxMaxFrames != null && rxMaxFrames < 0)
            || (txUsecs != null && txUsecs < 0) || (txMaxFrames != null && txMaxFrames < 0)) {
            return Result.failure("Coalescing parameters must be non-negative");
        }
        return buildSetByDevName(ETHTOOL_MSG_COALESCE_SET, devName, builder -> {
            if (rxUsecs != null) {
                builder.attrInt(ETHTOOL_A_COALESCE_RX_USECS, rxUsecs);
            }
            if (rxMaxFrames != null) {
                builder.attrInt(ETHTOOL_A_COALESCE_RX_MAX_FRAMES, rxMaxFrames);
            }
            if (txUsecs != null) {
                builder.attrInt(ETHTOOL_A_COALESCE_TX_USECS, txUsecs);
            }
            if (txMaxFrames != null) {
                builder.attrInt(ETHTOOL_A_COALESCE_TX_MAX_FRAMES, txMaxFrames);
            }
            if (adaptiveRx != null) {
                builder.attrByte(ETHTOOL_A_COALESCE_USE_ADAPTIVE_RX, (byte) (adaptiveRx ? 1 : 0));
            }
            if (adaptiveTx != null) {
                builder.attrByte(ETHTOOL_A_COALESCE_USE_ADAPTIVE_TX, (byte) (adaptiveTx ? 1 : 0));
            }
        }, targetArena);
    }

    /**
     * Builds an {@code ETHTOOL_MSG_FEATURES_SET} request encoding {@code wantedFeatures}
     * (for example {@code Map.of("tx-checksumming", true, "rx-gro", false)}) into a named
     * {@code ETHTOOL_A_FEATURES_WANTED} bitset.
     */
    public Result<MemorySegment, String> buildFeaturesSet(
        String devName,
        Map<String, Boolean> wantedFeatures,
        Arena targetArena
    ) {
        if (wantedFeatures == null || wantedFeatures.isEmpty()) {
            return Result.failure("wantedFeatures must not be null or empty");
        }
        for (Map.Entry<String, Boolean> entry : wantedFeatures.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null) {
                return Result.failure("Feature names must not be blank and values must not be null");
            }
        }
        return buildSetByDevName(ETHTOOL_MSG_FEATURES_SET, devName, builder ->
            builder.attrNested(ETHTOOL_A_FEATURES_WANTED, bitset ->
                bitset.attrNested(ETHTOOL_A_BITSET_BITS, bits -> {
                    for (Map.Entry<String, Boolean> entry : wantedFeatures.entrySet()) {
                        String name = entry.getKey().trim();
                        boolean enabled = entry.getValue();
                        bits.attrNested(ETHTOOL_A_BITSET_BITS_BIT, bit -> {
                            bit.attrString(ETHTOOL_A_BITSET_BIT_NAME, name);
                            if (enabled) {
                                bit.attrFlag(ETHTOOL_A_BITSET_BIT_VALUE);
                            }
                        });
                    }
                })
            ),
            targetArena
        );
    }

    // -------------------------------------------------------------------------
    // Typed reply decoders
    // -------------------------------------------------------------------------

    public Result<List<LinkInfo>, String> parseLinkInfoReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeLinkInfo);
    }

    public Result<List<LinkState>, String> parseLinkStateReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeLinkState);
    }

    public Result<List<LinkModes>, String> parseLinkModesReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeLinkModes);
    }

    public Result<List<RingParams>, String> parseRingsReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeRingParams);
    }

    public Result<List<ChannelParams>, String> parseChannelsReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeChannelParams);
    }

    public Result<List<PauseParams>, String> parsePauseReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodePauseParams);
    }

    public Result<List<CoalesceParams>, String> parseCoalesceReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeCoalesceParams);
    }

    public Result<List<FeatureState>, String> parseFeaturesReplies(MemorySegment buffer, long bytesRead) {
        return parseReplies(buffer, bytesRead, EthtoolManager::decodeFeatureState);
    }

    // -------------------------------------------------------------------------
    // Live send/receive helpers
    // -------------------------------------------------------------------------

    public Result<LinkInfo, String> getLinkInfo(String devName, int timeoutMs) {
        return querySingle(arena -> buildLinkInfoGetByDevName(devName, arena), this::parseLinkInfoReplies, timeoutMs);
    }

    public Result<LinkState, String> getLinkState(String devName, int timeoutMs) {
        return querySingle(arena -> buildLinkStateGetByDevName(devName, arena), this::parseLinkStateReplies, timeoutMs);
    }

    public Result<LinkModes, String> getLinkModes(String devName, int timeoutMs) {
        return querySingle(arena -> buildLinkModesGetByDevName(devName, arena), this::parseLinkModesReplies, timeoutMs);
    }

    public Result<Void, String> setLinkModes(
        String devName,
        Boolean autoneg,
        Integer speedMbps,
        Byte duplex,
        int timeoutMs
    ) {
        return sendAndAwaitAck(arena -> buildLinkModesSet(devName, autoneg, speedMbps, duplex, arena), timeoutMs);
    }

    public Result<RingParams, String> getRings(String devName, int timeoutMs) {
        return querySingle(arena -> buildRingsGetByDevName(devName, arena), this::parseRingsReplies, timeoutMs);
    }

    public Result<Void, String> setRings(
        String devName,
        Integer rx,
        Integer rxMini,
        Integer rxJumbo,
        Integer tx,
        int timeoutMs
    ) {
        return sendAndAwaitAck(arena -> buildRingsSet(devName, rx, rxMini, rxJumbo, tx, arena), timeoutMs);
    }

    public Result<ChannelParams, String> getChannels(String devName, int timeoutMs) {
        return querySingle(arena -> buildChannelsGetByDevName(devName, arena), this::parseChannelsReplies, timeoutMs);
    }

    public Result<Void, String> setChannels(
        String devName,
        Integer rxCount,
        Integer txCount,
        Integer otherCount,
        Integer combinedCount,
        int timeoutMs
    ) {
        return sendAndAwaitAck(
            arena -> buildChannelsSet(devName, rxCount, txCount, otherCount, combinedCount, arena),
            timeoutMs
        );
    }

    public Result<PauseParams, String> getPause(String devName, int timeoutMs) {
        return querySingle(arena -> buildPauseGetByDevName(devName, arena), this::parsePauseReplies, timeoutMs);
    }

    public Result<Void, String> setPause(
        String devName,
        Boolean autoneg,
        Boolean rx,
        Boolean tx,
        int timeoutMs
    ) {
        return sendAndAwaitAck(arena -> buildPauseSet(devName, autoneg, rx, tx, arena), timeoutMs);
    }

    public Result<CoalesceParams, String> getCoalesce(String devName, int timeoutMs) {
        return querySingle(arena -> buildCoalesceGetByDevName(devName, arena), this::parseCoalesceReplies, timeoutMs);
    }

    public Result<Void, String> setCoalesce(
        String devName,
        Integer rxUsecs,
        Integer rxMaxFrames,
        Integer txUsecs,
        Integer txMaxFrames,
        Boolean adaptiveRx,
        Boolean adaptiveTx,
        int timeoutMs
    ) {
        return sendAndAwaitAck(
            arena -> buildCoalesceSet(devName, rxUsecs, rxMaxFrames, txUsecs, txMaxFrames, adaptiveRx, adaptiveTx, arena),
            timeoutMs
        );
    }

    public Result<FeatureState, String> getFeatures(String devName, int timeoutMs) {
        return querySingle(arena -> buildFeaturesGetByDevName(devName, arena), this::parseFeaturesReplies, timeoutMs);
    }

    public Result<Void, String> setFeatures(String devName, Map<String, Boolean> wantedFeatures, int timeoutMs) {
        return sendAndAwaitAck(arena -> buildFeaturesSet(devName, wantedFeatures, arena), timeoutMs);
    }

    // -------------------------------------------------------------------------
    // Raw TLV attribute parsers (existing API preserved)
    // -------------------------------------------------------------------------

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

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private Result<MemorySegment, String> buildHeaderOnlyByIfIndex(byte cmd, int ifIndex, Arena targetArena) {
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        return genl.buildCommand(
            cmd,
            (short) 0,
            builder -> builder.attrNested(
                ETHTOOL_A_REQUEST_HEADER,
                header -> header.attrInt(ETHTOOL_A_HEADER_DEV_INDEX, ifIndex)
            ),
            targetArena
        );
    }

    private Result<MemorySegment, String> buildHeaderOnlyByDevName(byte cmd, String devName, Arena targetArena) {
        if (devName == null || devName.isBlank()) {
            return Result.failure("Device name must not be blank");
        }
        String trimmed = devName.trim();
        return genl.buildCommand(
            cmd,
            (short) 0,
            builder -> builder.attrNested(
                ETHTOOL_A_REQUEST_HEADER,
                header -> header.attrString(ETHTOOL_A_HEADER_DEV_NAME, trimmed)
            ),
            targetArena
        );
    }

    private Result<MemorySegment, String> buildDumpRequest(byte cmd, Arena targetArena) {
        return genl.buildCommand(
            cmd,
            GenericNetlinkManager.NLM_F_DUMP,
            builder -> builder.attrNested(ETHTOOL_A_REQUEST_HEADER, header -> {}),
            targetArena
        );
    }

    private Result<MemorySegment, String> buildSetByDevName(
        byte cmd,
        String devName,
        Consumer<NetlinkMessageBuilder> attrConfigurer,
        Arena targetArena
    ) {
        if (devName == null || devName.isBlank()) {
            return Result.failure("Device name must not be blank");
        }
        String trimmed = devName.trim();
        return genl.buildCommand(
            cmd,
            (short) 0,
            builder -> {
                builder.attrNested(
                    ETHTOOL_A_REQUEST_HEADER,
                    header -> header.attrString(ETHTOOL_A_HEADER_DEV_NAME, trimmed)
                );
                if (attrConfigurer != null) {
                    attrConfigurer.accept(builder);
                }
            },
            targetArena
        );
    }

    @FunctionalInterface
    private interface ReplyListParser<T> {
        Result<List<T>, String> parse(MemorySegment buffer, long bytesRead);
    }

    private <T> Result<T, String> querySingle(
        Function<Arena, Result<MemorySegment, String>> reqBuilder,
        ReplyListParser<T> parser,
        int timeoutMs
    ) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("EthtoolManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = reqBuilder.apply(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            Result<Long, String> sendRes = sock.send(reqRes.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(timeoutMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            NetlinkSocket.ReceivedDatagram datagram = recvRes.getOrThrow();
            if (datagram.isEmpty()) {
                return Result.failure("Timed out waiting for ethtool reply");
            }
            Result<List<T>, String> parsed = parser.parse(datagram.data(), datagram.bytesRead());
            if (parsed instanceof Result.Failure<List<T>, String>(var err)) {
                return Result.failure(err);
            }
            List<T> items = parsed.getOrThrow();
            if (items.isEmpty()) {
                return Result.failure("Empty ethtool reply");
            }
            return Result.success(items.getFirst());
        }
    }

    private Result<Void, String> sendAndAwaitAck(
        Function<Arena, Result<MemorySegment, String>> reqBuilder,
        int timeoutMs
    ) {
        NetlinkSocket sock = socket();
        if (sock == null) {
            return Result.failure("EthtoolManager socket is not initialized");
        }
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = reqBuilder.apply(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            Result<Long, String> sendRes = sock.send(reqRes.getOrThrow());
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = sock.receive(timeoutMs);
            if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            NetlinkSocket.ReceivedDatagram datagram = recvRes.getOrThrow();
            if (datagram.isEmpty()) {
                return Result.failure("Timed out waiting for ethtool ACK");
            }
            final var errorBox = new Object() {
                String message;
            };
            Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
                datagram.data(),
                datagram.bytesRead(),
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
                            errorBox.message = "ethtool netlink error: errno=" + nlErr.errorCode();
                            return false;
                        }
                    }
                    return true;
                }
            );
            if (scanRes instanceof Result.Failure<Void, String>(var err)) {
                return Result.failure(err);
            }
            if (errorBox.message != null) {
                return Result.failure(errorBox.message);
            }
            return Result.success(null);
        }
    }

    private <T> Result<List<T>, String> parseReplies(
        MemorySegment buffer,
        long bytesRead,
        Function<List<NetlinkMessageParser.TlvAttribute>, Result<T, String>> decoder
    ) {
        List<T> results = new ArrayList<>();
        final var errorBox = new Object() {
            String message;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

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
                        errorBox.message = "ethtool netlink error: errno=" + nlErr.errorCode();
                        return false;
                    }
                    return true;
                }
                if (type == NetlinkMessageParser.NLMSG_DONE
                    || payload == null
                    || payload.equals(MemorySegment.NULL)
                    || payload.byteSize() <= genlHdrSize) {
                    return true;
                }
                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(attrSlice);
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var attrErr)) {
                    errorBox.message = attrErr;
                    return false;
                }
                Result<T, String> decoded;
                try {
                    decoded = decoder.apply(attrsRes.getOrThrow());
                } catch (IndexOutOfBoundsException e) {
                    errorBox.message = "Malformed ethtool attribute payload: " + e.getMessage();
                    return false;
                }
                if (decoded instanceof Result.Failure<T, String>(var decErr)) {
                    errorBox.message = decErr;
                    return false;
                }
                results.add(decoded.getOrThrow());
                return true;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (errorBox.message != null) {
            return Result.failure(errorBox.message);
        }
        return Result.success(Collections.unmodifiableList(results));
    }

    private static HeaderInfo decodeHeader(NetlinkMessageParser.TlvAttribute attr) {
        int devIndex = 0;
        String devName = "";
        Result<List<NetlinkMessageParser.TlvAttribute>, String> nested = attr.parseNested();
        if (nested instanceof Result.Success<List<NetlinkMessageParser.TlvAttribute>, String>(var fields)) {
            for (NetlinkMessageParser.TlvAttribute f : fields) {
                if (f.maskedType() == ETHTOOL_A_HEADER_DEV_INDEX && f.value().byteSize() >= Integer.BYTES) {
                    devIndex = f.asInt();
                } else if (f.maskedType() == ETHTOOL_A_HEADER_DEV_NAME) {
                    devName = f.asCString();
                }
            }
        }
        return new HeaderInfo(devIndex, devName);
    }

    private static Result<LinkInfo, String> decodeLinkInfo(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        int port = 0;
        int phyAddr = 0;
        int tpMdix = 0;
        int tpMdixCtrl = 0;
        int transceiver = 0;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_LINKINFO_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_LINKINFO_PORT -> port = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKINFO_PHYADDR -> phyAddr = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKINFO_TP_MDIX -> tpMdix = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKINFO_TP_MDIX_CTRL -> tpMdixCtrl = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKINFO_TRANSCEIVER -> transceiver = Byte.toUnsignedInt(a.asByte());
                default -> { }
            }
        }
        return Result.success(new LinkInfo(header, port, phyAddr, tpMdix, tpMdixCtrl, transceiver));
    }

    private static Result<LinkState, String> decodeLinkState(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        boolean linkUp = false;
        int sqi = 0;
        int sqiMax = 0;
        int extState = 0;
        int extSubstate = 0;
        int extDownCnt = 0;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_LINKSTATE_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_LINKSTATE_LINK -> linkUp = a.asByte() != 0;
                case ETHTOOL_A_LINKSTATE_SQI -> sqi = a.asInt();
                case ETHTOOL_A_LINKSTATE_SQI_MAX -> sqiMax = a.asInt();
                case ETHTOOL_A_LINKSTATE_EXT_STATE -> extState = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKSTATE_EXT_SUBSTATE -> extSubstate = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT -> extDownCnt = a.asInt();
                default -> { }
            }
        }
        return Result.success(new LinkState(header, linkUp, sqi, sqiMax, extState, extSubstate, extDownCnt));
    }

    private static Result<LinkModes, String> decodeLinkModes(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        boolean autoneg = false;
        int speedMbps = 0;
        int duplex = Byte.toUnsignedInt(DUPLEX_UNKNOWN);
        int lanes = 0;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_LINKMODES_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_LINKMODES_AUTONEG -> autoneg = a.asByte() != 0;
                case ETHTOOL_A_LINKMODES_SPEED -> speedMbps = a.asInt();
                case ETHTOOL_A_LINKMODES_DUPLEX -> duplex = Byte.toUnsignedInt(a.asByte());
                case ETHTOOL_A_LINKMODES_LANES -> lanes = a.asInt();
                default -> { }
            }
        }
        return Result.success(new LinkModes(header, autoneg, speedMbps, duplex, lanes));
    }

    private static Result<RingParams, String> decodeRingParams(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        int rxMax = 0, rxMiniMax = 0, rxJumboMax = 0, txMax = 0;
        int rx = 0, rxMini = 0, rxJumbo = 0, tx = 0;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_RINGS_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_RINGS_RX_MAX -> rxMax = a.asInt();
                case ETHTOOL_A_RINGS_RX_MINI_MAX -> rxMiniMax = a.asInt();
                case ETHTOOL_A_RINGS_RX_JUMBO_MAX -> rxJumboMax = a.asInt();
                case ETHTOOL_A_RINGS_TX_MAX -> txMax = a.asInt();
                case ETHTOOL_A_RINGS_RX -> rx = a.asInt();
                case ETHTOOL_A_RINGS_RX_MINI -> rxMini = a.asInt();
                case ETHTOOL_A_RINGS_RX_JUMBO -> rxJumbo = a.asInt();
                case ETHTOOL_A_RINGS_TX -> tx = a.asInt();
                default -> { }
            }
        }
        return Result.success(new RingParams(header, rxMax, rxMiniMax, rxJumboMax, txMax, rx, rxMini, rxJumbo, tx));
    }

    private static Result<ChannelParams, String> decodeChannelParams(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        int rxMax = 0, txMax = 0, otherMax = 0, combinedMax = 0;
        int rxCount = 0, txCount = 0, otherCount = 0, combinedCount = 0;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_CHANNELS_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_CHANNELS_RX_MAX -> rxMax = a.asInt();
                case ETHTOOL_A_CHANNELS_TX_MAX -> txMax = a.asInt();
                case ETHTOOL_A_CHANNELS_OTHER_MAX -> otherMax = a.asInt();
                case ETHTOOL_A_CHANNELS_COMBINED_MAX -> combinedMax = a.asInt();
                case ETHTOOL_A_CHANNELS_RX_COUNT -> rxCount = a.asInt();
                case ETHTOOL_A_CHANNELS_TX_COUNT -> txCount = a.asInt();
                case ETHTOOL_A_CHANNELS_OTHER_COUNT -> otherCount = a.asInt();
                case ETHTOOL_A_CHANNELS_COMBINED_COUNT -> combinedCount = a.asInt();
                default -> { }
            }
        }
        return Result.success(new ChannelParams(
            header, rxMax, txMax, otherMax, combinedMax, rxCount, txCount, otherCount, combinedCount
        ));
    }

    private static Result<PauseParams, String> decodePauseParams(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        boolean autoneg = false, rx = false, tx = false;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_PAUSE_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_PAUSE_AUTONEG -> autoneg = a.asByte() != 0;
                case ETHTOOL_A_PAUSE_RX -> rx = a.asByte() != 0;
                case ETHTOOL_A_PAUSE_TX -> tx = a.asByte() != 0;
                default -> { }
            }
        }
        return Result.success(new PauseParams(header, autoneg, rx, tx));
    }

    private static Result<CoalesceParams, String> decodeCoalesceParams(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        int rxUsecs = 0, rxMaxFrames = 0, txUsecs = 0, txMaxFrames = 0;
        boolean adaptiveRx = false, adaptiveTx = false;
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_COALESCE_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_COALESCE_RX_USECS -> rxUsecs = a.asInt();
                case ETHTOOL_A_COALESCE_RX_MAX_FRAMES -> rxMaxFrames = a.asInt();
                case ETHTOOL_A_COALESCE_TX_USECS -> txUsecs = a.asInt();
                case ETHTOOL_A_COALESCE_TX_MAX_FRAMES -> txMaxFrames = a.asInt();
                case ETHTOOL_A_COALESCE_USE_ADAPTIVE_RX -> adaptiveRx = a.asByte() != 0;
                case ETHTOOL_A_COALESCE_USE_ADAPTIVE_TX -> adaptiveTx = a.asByte() != 0;
                default -> { }
            }
        }
        return Result.success(new CoalesceParams(
            header, rxUsecs, rxMaxFrames, txUsecs, txMaxFrames, adaptiveRx, adaptiveTx
        ));
    }

    private static Result<FeatureState, String> decodeFeatureState(List<NetlinkMessageParser.TlvAttribute> attrs) {
        HeaderInfo header = new HeaderInfo(0, "");
        Map<String, Boolean> active = Map.of();
        Map<String, Boolean> wanted = Map.of();
        for (NetlinkMessageParser.TlvAttribute a : attrs) {
            switch (a.maskedType()) {
                case ETHTOOL_A_FEATURES_HEADER -> header = decodeHeader(a);
                case ETHTOOL_A_FEATURES_ACTIVE -> active = decodeNamedBitset(a);
                case ETHTOOL_A_FEATURES_WANTED -> wanted = decodeNamedBitset(a);
                default -> { }
            }
        }
        return Result.success(new FeatureState(header, active, wanted));
    }

    private static Map<String, Boolean> decodeNamedBitset(NetlinkMessageParser.TlvAttribute bitsetAttr) {
        Map<String, Boolean> map = new LinkedHashMap<>();
        Result<List<NetlinkMessageParser.TlvAttribute>, String> outerRes = bitsetAttr.parseNested();
        if (!(outerRes instanceof Result.Success<List<NetlinkMessageParser.TlvAttribute>, String>(var outer))) {
            return Map.of();
        }
        for (NetlinkMessageParser.TlvAttribute field : outer) {
            if (field.maskedType() == ETHTOOL_A_BITSET_BITS) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> bitsRes = field.parseNested();
                if (bitsRes instanceof Result.Success<List<NetlinkMessageParser.TlvAttribute>, String>(var bits)) {
                    for (NetlinkMessageParser.TlvAttribute bit : bits) {
                        if (bit.maskedType() == ETHTOOL_A_BITSET_BITS_BIT) {
                            Result<List<NetlinkMessageParser.TlvAttribute>, String> bitFieldsRes = bit.parseNested();
                            if (bitFieldsRes instanceof Result.Success<List<NetlinkMessageParser.TlvAttribute>, String>(var bitFields)) {
                                String name = null;
                                boolean value = false;
                                for (NetlinkMessageParser.TlvAttribute bf : bitFields) {
                                    if (bf.maskedType() == ETHTOOL_A_BITSET_BIT_NAME) {
                                        name = bf.asCString();
                                    } else if (bf.maskedType() == ETHTOOL_A_BITSET_BIT_VALUE) {
                                        value = true;
                                    }
                                }
                                if (name != null && !name.isBlank()) {
                                    map.put(name, value);
                                }
                            }
                        }
                    }
                }
            }
        }
        return Collections.unmodifiableMap(map);
    }
}
