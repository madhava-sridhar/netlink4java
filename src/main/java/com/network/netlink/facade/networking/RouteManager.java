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
import com.network.netlink.core.NetlinkConstants;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.protocol.classic.RtNetlinkHeader;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * Classic Netlink facade for the Linux {@code rtnetlink} routing and network-interface subsystem
 * ({@code NETLINK_ROUTE}, protocol {@code 0}, {@code <linux/rtnetlink.h>}).
 *
 * <p><b>Linux context:</b> {@code NETLINK_ROUTE} is the Linux kernel interface used by tools such
 * as {@code iproute2} ({@code ip link}, {@code ip addr}, {@code ip route}) to inspect and modify
 * network links, IPv4/IPv6 addresses, neighbor tables, and routing tables, and to subscribe to
 * live link/address/route change notifications. Mutating link state, IP addresses, or routes
 * typically requires {@code CAP_NET_ADMIN} (or root privileges).
 *
 * <p><b>What this manager does:</b>
 * <ul>
 *   <li>Opens and binds a non-blocking {@code AF_NETLINK} / {@code SOCK_RAW} socket for
 *       {@code NETLINK_ROUTE} (failing fast with {@link Result.Failure} on non-Linux systems).</li>
 *   <li><b>Links ({@code struct ifinfomsg}):</b> list/dump interfaces ({@link #listLinks},
 *       {@link #parseLinks}), bring interfaces up/down ({@link #setInterfaceUp}), update MTU
 *       ({@link #setInterfaceMtu}), MAC ({@link #setInterfaceMac}), bridge/master attachment
 *       ({@link #setInterfaceMaster}), network namespace ({@link #setInterfaceNetNsPid},
 *       {@link #setInterfaceNetNsFd}), create virtual links via {@code IFLA_LINKINFO}
 *       ({@link #createDummyLink}, {@link #createBridgeLink}, {@link #createVlanLink},
 *       {@link #createVethPair}, {@link #buildCreateVirtualLinkRequest}), and delete links
 *       ({@link #deleteLink}).</li>
 *   <li><b>Addresses ({@code struct ifaddrmsg}):</b> list/dump addresses ({@link #listAddresses},
 *       {@link #parseAddresses}), add IPv4/IPv6 addresses ({@link #addIpAddress}), and delete
 *       addresses ({@link #deleteIpAddress}).</li>
 *   <li><b>Routes ({@code struct rtmsg}):</b> list/dump routing tables ({@link #listRoutes},
 *       {@link #parseRoutes}), add/replace routes ({@link #addRoute}), and delete routes
 *       ({@link #deleteRoute}).</li>
 *   <li><b>Neighbors / ARP / NDP ({@code struct ndmsg}):</b> list ({@link #listNeighbors}), add
 *       ({@link #addNeighbor}), delete ({@link #deleteNeighbor}), and decode
 *       ({@link #parseNeighbors}) neighbor entries.</li>
 *   <li><b>Policy routing rules ({@code struct fib_rule_hdr}):</b> list ({@link #listRules}), add
 *       ({@link #addRule}), delete ({@link #deleteRule}), and decode ({@link #parseRules}) FIB
 *       policy rules.</li>
 *   <li><b>Traffic Control ({@code struct tcmsg}):</b> list/add/delete/decode qdiscs
 *       ({@link #listQdiscs}, {@link #addQdisc}, {@link #deleteQdisc}, {@link #parseQdiscs}) and
 *       filters ({@link #listFilters}, {@link #addFilter}, {@link #deleteFilter},
 *       {@link #parseFilters}).</li>
 *   <li><b>Multicast notifications:</b> join/leave {@code RTNLGRP_*} groups via
 *       {@link #subscribeGroup(int)} / {@link #unsubscribeGroup(int)} and expose {@link #socket()}
 *       for {@link com.network.netlink.core.NetlinkReader} event streaming.</li>
 * </ul>
 *
 * <p><b>Sample usage:</b>
 * <pre>{@code
 * Result<RouteManager, String> openRes = RouteManager.open();
 * if (openRes instanceof Result.Success<RouteManager, String>(var routes)) {
 *     try (routes) {
 *         routes.setInterfaceUp(2, true).getOrThrow();
 *         routes.addIpAddress(2, "10.0.0.10", 24).getOrThrow();
 *         routes.addRoute("10.1.0.0", 16, "10.0.0.1", 2, 100, 254).getOrThrow();
 *         List<RouteManager.RouteInfo> table = routes.listRoutes(RtNetlinkHeader.AF_INET).getOrThrow();
 *         System.out.println("IPv4 routes: " + table.size());
 *     }
 * }
 * }</pre>
 */
public final class RouteManager implements AutoCloseable {

    public static final int NETLINK_ROUTE = 0;
    public static final int DEFAULT_ACK_TIMEOUT_MS = 2000;
    private static final int DEFAULT_DUMP_TIMEOUT_MS = 2000;

    // Standard rtnetlink message types (<linux/rtnetlink.h>)
    public static final short RTM_NEWLINK = 16;
    public static final short RTM_DELLINK = 17;
    public static final short RTM_GETLINK = 18;
    public static final short RTM_NEWADDR = 20;
    public static final short RTM_DELADDR = 21;
    public static final short RTM_GETADDR = 22;
    public static final short RTM_NEWROUTE = 24;
    public static final short RTM_DELROUTE = 25;
    public static final short RTM_GETROUTE = 26;
    public static final short RTM_NEWNEIGH = 28;
    public static final short RTM_DELNEIGH = 29;
    public static final short RTM_GETNEIGH = 30;
    public static final short RTM_NEWRULE = 32;
    public static final short RTM_DELRULE = 33;
    public static final short RTM_GETRULE = 34;
    public static final short RTM_NEWQDISC = 36;
    public static final short RTM_DELQDISC = 37;
    public static final short RTM_GETQDISC = 38;
    public static final short RTM_NEWTFILTER = 44;
    public static final short RTM_DELTFILTER = 45;
    public static final short RTM_GETTFILTER = 46;

    // Link attribute types (<linux/if_link.h>)
    public static final short IFLA_ADDRESS = 1;
    public static final short IFLA_BROADCAST = 2;
    public static final short IFLA_IFNAME = 3;
    public static final short IFLA_MTU = 4;
    public static final short IFLA_LINK = 5;
    public static final short IFLA_MASTER = 10;
    public static final short IFLA_OPERSTATE = 16;
    public static final short IFLA_LINKINFO = 18;
    public static final short IFLA_NET_NS_PID = 19;
    public static final short IFLA_NET_NS_FD = 28;

    // Nested IFLA_LINKINFO & virtual link subtype attributes (<linux/if_link.h>, <linux/veth.h>)
    public static final short IFLA_INFO_KIND = 1;
    public static final short IFLA_INFO_DATA = 2;
    public static final short VETH_INFO_PEER = 1;
    public static final short IFLA_VLAN_ID = 1;
    public static final short IFLA_VLAN_PROTOCOL = 5;
    public static final short ETH_P_ALL = 0x0003;
    public static final short ETH_P_IP = 0x0800;
    public static final short ETH_P_8021Q = (short) 0x8100;
    public static final short ETH_P_IPV6 = (short) 0x86DD;
    public static final short ETH_P_8021AD = (short) 0x88A8;

    // Neighbor attribute types (<linux/neighbour.h>)
    public static final short NDA_DST = 1;
    public static final short NDA_LLADDR = 2;
    public static final short NDA_PROBES = 4;
    public static final short NDA_VLAN = 5;
    public static final short NDA_MASTER = 9;

    // Policy routing rule attribute types (<linux/fib_rules.h>)
    public static final short FRA_DST = 1;
    public static final short FRA_SRC = 2;
    public static final short FRA_IIFNAME = 3;
    public static final short FRA_GOTO = 4;
    public static final short FRA_PRIORITY = 6;
    public static final short FRA_FWMARK = 10;
    public static final short FRA_TABLE = 15;
    public static final short FRA_FWMASK = 16;
    public static final short FRA_OIFNAME = 17;

    // Traffic Control attribute types (<linux/rtnetlink.h>)
    public static final short TCA_KIND = 1;
    public static final short TCA_OPTIONS = 2;
    public static final short TCA_STATS = 3;
    public static final short TCA_XSTATS = 4;
    public static final short TCA_CHAIN = 11;

    // Address attribute types (<linux/if_addr.h>)
    public static final short IFA_ADDRESS = 1;
    public static final short IFA_LOCAL = 2;
    public static final short IFA_LABEL = 3;
    public static final short IFA_BROADCAST = 4;

    // Route attribute types (<linux/rtnetlink.h>)
    public static final short RTA_DST = 1;
    public static final short RTA_SRC = 2;
    public static final short RTA_IIF = 3;
    public static final short RTA_OIF = 4;
    public static final short RTA_GATEWAY = 5;
    public static final short RTA_PRIORITY = 6;
    public static final short RTA_PREFSRC = 7;
    public static final short RTA_TABLE = 15;

    // Multicast group IDs for NETLINK_ADD_MEMBERSHIP (<linux/rtnetlink.h>)
    public static final int RTNLGRP_LINK = 1;
    public static final int RTNLGRP_IPV4_IFADDR = 5;
    public static final int RTNLGRP_IPV4_ROUTE = 7;
    public static final int RTNLGRP_IPV6_IFADDR = 9;
    public static final int RTNLGRP_IPV6_ROUTE = 11;

    // Netlink flags
    public static final short NLM_F_REQUEST = 0x0001;
    public static final short NLM_F_ACK = 0x0004;
    public static final short NLM_F_DUMP_INTR = 0x0010;
    public static final short NLM_F_REPLACE = 0x0100;
    public static final short NLM_F_DUMP = 0x0300;
    public static final short NLM_F_CREATE = 0x0400;
    public static final short NLM_F_EXCL = 0x0200;

    private final NetlinkSocket socket;
    private final AtomicInteger sequence = new AtomicInteger(1);
    private final ReentrantLock exchangeLock = new ReentrantLock();

    /** Decoded {@code RTM_NEWLINK} network interface entry. */
    public record LinkInfo(
        int index,
        byte family,
        short type,
        int flags,
        String name,
        int mtu,
        byte[] macAddress,
        int operState
    ) {
        public LinkInfo {
            macAddress = macAddress == null ? new byte[0] : Arrays.copyOf(macAddress, macAddress.length);
        }

        public byte[] macAddress() {
            return Arrays.copyOf(macAddress, macAddress.length);
        }

        public boolean isUp() {
            return (flags & RtNetlinkHeader.IFF_UP) != 0;
        }
    }

    /** Decoded {@code RTM_NEWADDR} interface IP address entry. */
    public record AddressInfo(
        int ifIndex,
        byte family,
        int prefixLen,
        byte flags,
        byte scope,
        String localAddress,
        String address,
        String label
    ) {}

    /** Decoded {@code RTM_NEWROUTE} routing table entry. */
    public record RouteInfo(
        byte family,
        int dstPrefixLen,
        int table,
        byte protocol,
        byte scope,
        byte type,
        String destination,
        String gateway,
        int oifIndex,
        int priority
    ) {}

    /** Decoded {@code RTM_NEWNEIGH} ARP / NDP neighbor entry. */
    public record NeighborInfo(
        int ifIndex,
        byte family,
        short state,
        byte flags,
        byte type,
        String ipAddress,
        byte[] llAddress
    ) {
        public NeighborInfo {
            llAddress = llAddress == null ? new byte[0] : Arrays.copyOf(llAddress, llAddress.length);
        }

        public byte[] llAddress() {
            return Arrays.copyOf(llAddress, llAddress.length);
        }
    }

    /**
     * Policy routing rule specification for {@code RTM_NEWRULE} / {@code RTM_DELRULE}.
     * Pass {@code priority = null} to omit {@code FRA_PRIORITY} (automatic kernel priority on add
     * or wildcard on delete); pass {@code 0} or any non-negative integer for an explicit priority.
     */
    public record PolicyRuleSpec(
        byte family,
        Integer priority,
        byte action,
        int table,
        String srcIp,
        int srcPrefixLen,
        String dstIp,
        int dstPrefixLen,
        String iifName,
        String oifName,
        Integer fwmark,
        Integer fwmask
    ) {}

    /** Decoded {@code RTM_NEWRULE} policy routing rule entry. */
    public record PolicyRuleInfo(
        byte family,
        int priority,
        byte action,
        int table,
        int srcPrefixLen,
        int dstPrefixLen,
        String srcIp,
        String dstIp,
        String iifName,
        String oifName,
        Integer fwmark,
        Integer fwmask,
        int flags
    ) {}

    /** Decoded {@code RTM_NEWQDISC} or {@code RTM_NEWTFILTER} Traffic Control entry. */
    public record TcObjectInfo(
        int ifIndex,
        int handle,
        int parent,
        int info,
        String kind,
        int chain
    ) {}

    RouteManager(NetlinkSocket socket) {
        this.socket = socket;
    }

    public static Result<RouteManager, String> open() {
        return NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, NETLINK_ROUTE)
            .flatMap(sock -> sock.bind(0, 0)
                .map(ignored -> new RouteManager(sock))
                .mapFailure(err -> {
                    sock.close();
                    return "Failed to bind NETLINK_ROUTE socket: " + err;
                }));
    }

    // =========================================================================
    // Multicast Event Subscriptions
    // =========================================================================

    public Result<Void, String> subscribeGroup(int rtnlGroupId) {
        if (socket == null) {
            return Result.failure("RouteManager has no live socket");
        }
        return socket.joinMulticastGroup(rtnlGroupId);
    }

    public Result<Void, String> unsubscribeGroup(int rtnlGroupId) {
        if (socket == null) {
            return Result.failure("RouteManager has no live socket");
        }
        return socket.leaveMulticastGroup(rtnlGroupId);
    }

    // =========================================================================
    // Links CRUD & Parser (RTM_GETLINK / RTM_NEWLINK / RTM_DELLINK)
    // =========================================================================

    public Result<MemorySegment, String> buildSetInterfaceUpRequest(int ifIndex, boolean up, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        long totalLen = NetlinkLayouts.nlmsgSpace(16L);
        MemorySegment msg = targetArena.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO);
        int seq = sequence.getAndIncrement();
        writeSetInterfaceUp(msg, totalLen, seq, ifIndex, up);
        return Result.success(msg);
    }

    /**
     * Brings an interface up or down synchronously and awaits the kernel {@code NLMSG_ERROR} ACK.
     *
     * <p><b>Virtual thread note:</b> {@code awaitAck} calls native {@code poll(2)} on the calling
     * thread. For virtual-thread workloads, prefer {@link #buildSetInterfaceUpRequest} with
     * {@link com.network.netlink.core.NetlinkReader} attached to {@link #socket()}.
     */
    public Result<Void, String> setInterfaceUp(int ifIndex, boolean up) {
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        long totalLen = NetlinkLayouts.nlmsgSpace(16L);
        int seq = sequence.getAndIncrement();
        if (socket == null) {
            try (Arena tmp = Arena.ofConfined()) {
                writeSetInterfaceUp(tmp.allocate(totalLen, NetlinkLayouts.NLMSG_ALIGNTO), totalLen, seq, ifIndex, up);
            }
            return Result.success(null);
        }
        exchangeLock.lock();
        try {
            Result<Long, String> sendRes = socket.sendStaged(
                totalLen,
                buf -> writeSetInterfaceUp(buf, totalLen, seq, ifIndex, up)
            );
            if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                return Result.failure(err);
            }
            return socket.awaitAck(seq, DEFAULT_ACK_TIMEOUT_MS);
        } finally {
            exchangeLock.unlock();
        }
    }

    public Result<MemorySegment, String> buildSetInterfaceMtuRequest(int ifIndex, int mtu, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (mtu <= 0) {
            return Result.failure("MTU must be positive: " + mtu);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, ifIndex, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_NEWLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrInt(IFLA_MTU, mtu)
            .build(targetArena);
    }

    public Result<Void, String> setInterfaceMtu(int ifIndex, int mtu) {
        return sendAndAwaitAck(arena -> buildSetInterfaceMtuRequest(ifIndex, mtu, arena));
    }

    public Result<MemorySegment, String> buildSetInterfaceMacRequest(int ifIndex, byte[] macAddress, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (macAddress == null || macAddress.length != 6) {
            return Result.failure("MAC address must be exactly 6 bytes");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, ifIndex, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_NEWLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrBytes(IFLA_ADDRESS, macAddress)
            .build(targetArena);
    }

    public Result<Void, String> setInterfaceMac(int ifIndex, byte[] macAddress) {
        return sendAndAwaitAck(arena -> buildSetInterfaceMacRequest(ifIndex, macAddress, arena));
    }

    /**
     * Attaches an interface to a master device (such as a Linux bridge), or detaches it when
     * {@code masterIfIndex == 0}.
     */
    public Result<MemorySegment, String> buildSetInterfaceMasterRequest(
        int ifIndex,
        int masterIfIndex,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (masterIfIndex < 0) {
            return Result.failure("Master interface index must be non-negative: " + masterIfIndex);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, ifIndex, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_NEWLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrInt(IFLA_MASTER, masterIfIndex)
            .build(targetArena);
    }

    public Result<Void, String> setInterfaceMaster(int ifIndex, int masterIfIndex) {
        return sendAndAwaitAck(arena -> buildSetInterfaceMasterRequest(ifIndex, masterIfIndex, arena));
    }

    public Result<MemorySegment, String> buildSetInterfaceNetNsPidRequest(int ifIndex, int pid, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (pid <= 0) {
            return Result.failure("Target network namespace PID must be positive: " + pid);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, ifIndex, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_NEWLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrInt(IFLA_NET_NS_PID, pid)
            .build(targetArena);
    }

    public Result<Void, String> setInterfaceNetNsPid(int ifIndex, int pid) {
        return sendAndAwaitAck(arena -> buildSetInterfaceNetNsPidRequest(ifIndex, pid, arena));
    }

    public Result<MemorySegment, String> buildSetInterfaceNetNsFdRequest(int ifIndex, int netNsFd, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (netNsFd < 0) {
            return Result.failure("Target network namespace FD must be non-negative: " + netNsFd);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, ifIndex, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_NEWLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrInt(IFLA_NET_NS_FD, netNsFd)
            .build(targetArena);
    }

    public Result<Void, String> setInterfaceNetNsFd(int ifIndex, int netNsFd) {
        return sendAndAwaitAck(arena -> buildSetInterfaceNetNsFdRequest(ifIndex, netNsFd, arena));
    }

    /**
     * Generic builder for creating virtual network interfaces via {@code RTM_NEWLINK} with nested
     * {@code IFLA_LINKINFO} ({@code IFLA_INFO_KIND} + optional nested {@code IFLA_INFO_DATA}).
     */
    public Result<MemorySegment, String> buildCreateVirtualLinkRequest(
        String ifName,
        String linkKind,
        int parentIfIndex,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> infoDataConfigurer,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifName == null || ifName.isBlank()) {
            return Result.failure("Interface name must not be blank");
        }
        if (linkKind == null || linkKind.isBlank()) {
            return Result.failure("Virtual link kind must not be blank (e.g. 'dummy', 'bridge', 'vlan', 'veth')");
        }
        if (parentIfIndex < 0) {
            return Result.failure("Parent interface index must be non-negative: " + parentIfIndex);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, 0, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(RTM_NEWLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrString(IFLA_IFNAME, ifName.trim());
        if (parentIfIndex > 0) {
            builder.attrInt(IFLA_LINK, parentIfIndex);
        }
        builder.attrNested(IFLA_LINKINFO, info -> {
            info.attrString(IFLA_INFO_KIND, linkKind.trim());
            if (infoDataConfigurer != null) {
                info.attrNested(IFLA_INFO_DATA, infoDataConfigurer);
            }
        });
        return builder.build(targetArena);
    }

    public Result<MemorySegment, String> buildCreateDummyLinkRequest(String ifName, Arena targetArena) {
        return buildCreateVirtualLinkRequest(ifName, "dummy", 0, null, targetArena);
    }

    public Result<Void, String> createDummyLink(String ifName) {
        return sendAndAwaitAck(arena -> buildCreateDummyLinkRequest(ifName, arena));
    }

    public Result<MemorySegment, String> buildCreateBridgeLinkRequest(String ifName, Arena targetArena) {
        return buildCreateVirtualLinkRequest(ifName, "bridge", 0, null, targetArena);
    }

    public Result<Void, String> createBridgeLink(String ifName) {
        return sendAndAwaitAck(arena -> buildCreateBridgeLinkRequest(ifName, arena));
    }

    public Result<MemorySegment, String> buildCreateVlanLinkRequest(
        String ifName,
        int parentIfIndex,
        int vlanId,
        short vlanProtocol,
        Arena targetArena
    ) {
        if (parentIfIndex <= 0) {
            return Result.failure("Parent interface index must be positive for VLAN link: " + parentIfIndex);
        }
        if (vlanId < 1 || vlanId > 4094) {
            return Result.failure("VLAN ID must be between 1 and 4094: " + vlanId);
        }
        return buildCreateVirtualLinkRequest(
            ifName,
            "vlan",
            parentIfIndex,
            data -> {
                data.attrShort(IFLA_VLAN_ID, (short) vlanId);
                if (vlanProtocol != 0) {
                    data.attrBeShort(IFLA_VLAN_PROTOCOL, vlanProtocol);
                }
            },
            targetArena
        );
    }

    public Result<Void, String> createVlanLink(String ifName, int parentIfIndex, int vlanId, short vlanProtocol) {
        return sendAndAwaitAck(arena -> buildCreateVlanLinkRequest(ifName, parentIfIndex, vlanId, vlanProtocol, arena));
    }

    /**
     * Builds an {@code RTM_NEWLINK} request creating a {@code veth} pair ({@code ifName} &lt;-&gt;
     * {@code peerName}) using nested {@code IFLA_LINKINFO -> IFLA_INFO_DATA -> VETH_INFO_PEER}
     * carrying the peer's 16-byte {@code struct ifinfomsg} + {@code IFLA_IFNAME}.
     */
    public Result<MemorySegment, String> buildCreateVethPairRequest(
        String ifName,
        String peerName,
        Arena targetArena
    ) {
        if (peerName == null || peerName.isBlank()) {
            return Result.failure("Veth peer name must not be blank");
        }
        byte[] peerUtf8 = peerName.trim().getBytes(StandardCharsets.UTF_8);
        int rawNameAttrLen = NetlinkLayouts.NLA_HDRLEN + peerUtf8.length + 1;
        int alignedNameAttrLen = NetlinkLayouts.align4(rawNameAttrLen);
        int ifInfoLen = (int) RtNetlinkHeader.IFINFO_LAYOUT.byteSize();
        byte[] peerPayload = new byte[ifInfoLen + alignedNameAttrLen];
        MemorySegment peerSeg = MemorySegment.ofArray(peerPayload);
        // First 16 bytes are zero-initialized struct ifinfomsg, followed by IFLA_IFNAME
        peerSeg.set(ValueLayout.JAVA_SHORT_UNALIGNED, ifInfoLen + NetlinkLayouts.NLA_LEN_OFFSET, (short) rawNameAttrLen);
        peerSeg.set(ValueLayout.JAVA_SHORT_UNALIGNED, ifInfoLen + NetlinkLayouts.NLA_TYPE_OFFSET, IFLA_IFNAME);
        MemorySegment.copy(peerUtf8, 0, peerSeg, ValueLayout.JAVA_BYTE, ifInfoLen + NetlinkLayouts.NLA_HDRLEN, peerUtf8.length);

        short vethPeerType = (short) (VETH_INFO_PEER | NetlinkLayouts.NLA_F_NESTED);
        return buildCreateVirtualLinkRequest(
            ifName,
            "veth",
            0,
            data -> data.attrBytes(vethPeerType, peerPayload),
            targetArena
        );
    }

    public Result<Void, String> createVethPair(String ifName, String peerName) {
        return sendAndAwaitAck(arena -> buildCreateVethPairRequest(ifName, peerName, arena));
    }

    public Result<MemorySegment, String> buildGetLinksRequest(Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, 0, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<LinkInfo>, String> listLinks() {
        return dumpAndCollect(this::buildGetLinksRequest, RouteManager::parseLinks);
    }

    public Result<MemorySegment, String> buildDeleteLinkRequest(int ifIndex, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.linkToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, (short) 0, ifIndex, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_DELLINK)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<Void, String> deleteLink(int ifIndex) {
        return sendAndAwaitAck(arena -> buildDeleteLinkRequest(ifIndex, arena));
    }

    public static Result<List<LinkInfo>, String> parseLinks(MemorySegment buffer, long bytesRead) {
        List<LinkInfo> links = new ArrayList<>();
        long ifInfoLen = RtNetlinkHeader.IFINFO_LAYOUT.byteSize();
        Result<Void, String> scanRes = forEachRtMessage(buffer, bytesRead, (type, payload) -> {
            if (type != RTM_NEWLINK || payload.byteSize() < ifInfoLen) {
                return null;
            }
            Result<RtNetlinkHeader.LinkHeader, String> hdrRes = RtNetlinkHeader.linkFromSegment(payload);
            if (hdrRes instanceof Result.Failure<RtNetlinkHeader.LinkHeader, String>(var err)) {
                return err;
            }
            RtNetlinkHeader.LinkHeader hdr = hdrRes.getOrThrow();
            String name = "";
            int mtu = 0;
            byte[] mac = new byte[0];
            int operState = 0;
            if (payload.byteSize() > ifInfoLen) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(payload.asSlice(ifInfoLen, payload.byteSize() - ifInfoLen));
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute attr : attrsRes.getOrThrow()) {
                    switch (attr.maskedType()) {
                        case IFLA_IFNAME -> name = attr.asCString();
                        case IFLA_MTU -> {
                            if (attr.value().byteSize() >= Integer.BYTES) mtu = attr.asInt();
                        }
                        case IFLA_ADDRESS -> mac = attr.asBytes();
                        case IFLA_OPERSTATE -> {
                            if (attr.value().byteSize() >= Byte.BYTES) operState = Byte.toUnsignedInt(attr.asByte());
                        }
                        default -> {
                        }
                    }
                }
            }
            links.add(new LinkInfo(hdr.index(), hdr.family(), hdr.type(), hdr.flags(), name, mtu, mac, operState));
            return null;
        });
        return scanRes.map(ignored -> Collections.unmodifiableList(links));
    }

    private static void writeSetInterfaceUp(MemorySegment msg, long totalLen, int seq, int ifIndex, boolean up) {
        short flags = (short) (NLM_F_REQUEST | NLM_F_ACK);
        NetlinkLayouts.NLMSG_LEN.set(msg, (int) totalLen);
        NetlinkLayouts.NLMSG_TYPE.set(msg, RTM_NEWLINK);
        NetlinkLayouts.NLMSG_FLAGS.set(msg, flags);
        NetlinkLayouts.NLMSG_SEQ.set(msg, seq);
        NetlinkLayouts.NLMSG_PID.set(msg, 0);

        long hdrOffset = NetlinkLayouts.NLMSG_HDRLEN;
        int ifFlags = up ? 0x1 : 0x0; // IFF_UP = 0x1
        int ifChange = 0x1;

        msg.set(ValueLayout.JAVA_BYTE, hdrOffset, (byte) 0);       // ifi_family (AF_UNSPEC)
        msg.set(ValueLayout.JAVA_INT, hdrOffset + 4, ifIndex);    // ifi_index
        msg.set(ValueLayout.JAVA_INT, hdrOffset + 8, ifFlags);    // ifi_flags
        msg.set(ValueLayout.JAVA_INT, hdrOffset + 12, ifChange);  // ifi_change
    }

    // =========================================================================
    // Addresses CRUD & Parser (RTM_GETADDR / RTM_NEWADDR / RTM_DELADDR)
    // =========================================================================

    public Result<MemorySegment, String> buildAddIpAddressRequest(
        int ifIndex,
        String ipAddress,
        int prefixLen,
        Arena targetArena
    ) {
        return buildIpAddressMutationRequest(
            RTM_NEWADDR,
            (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL),
            ifIndex,
            ipAddress,
            prefixLen,
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteIpAddressRequest(
        int ifIndex,
        String ipAddress,
        int prefixLen,
        Arena targetArena
    ) {
        return buildIpAddressMutationRequest(
            RTM_DELADDR,
            (short) (NLM_F_REQUEST | NLM_F_ACK),
            ifIndex,
            ipAddress,
            prefixLen,
            targetArena
        );
    }

    private Result<MemorySegment, String> buildIpAddressMutationRequest(
        short msgType,
        short flags,
        int ifIndex,
        String ipAddress,
        int prefixLen,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        Result<byte[], String> ipRes = parseIpLiteral(ipAddress);
        if (ipRes instanceof Result.Failure<byte[], String>(var err)) {
            return Result.failure(err);
        }
        byte[] rawIp = ipRes.getOrThrow();
        int maxPrefix = rawIp.length == 4 ? 32 : 128;
        if (prefixLen < 0 || prefixLen > maxPrefix) {
            return Result.failure("Prefix length out of range (0.." + maxPrefix + "): " + prefixLen);
        }
        byte family = rawIp.length == 4 ? RtNetlinkHeader.AF_INET : RtNetlinkHeader.AF_INET6;
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.addressToSegment(
            targetArena, family, prefixLen, (byte) 0, (byte) 0, ifIndex
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(msgType)
            .flags(flags)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrBytes(IFA_LOCAL, rawIp)
            .attrBytes(IFA_ADDRESS, rawIp)
            .build(targetArena);
    }

    /**
     * Adds an IP address literal to an interface synchronously and awaits the kernel ACK.
     *
     * <p><b>Virtual thread note:</b> {@code awaitAck} calls native {@code poll(2)} on the calling
     * thread. For virtual-thread workloads, prefer {@link #buildAddIpAddressRequest} with
     * {@link com.network.netlink.core.NetlinkReader} attached to {@link #socket()}.
     */
    public Result<Void, String> addIpAddress(int ifIndex, String ipAddress, int prefixLen) {
        return sendAndAwaitAck(arena -> buildAddIpAddressRequest(ifIndex, ipAddress, prefixLen, arena));
    }

    public Result<Void, String> deleteIpAddress(int ifIndex, String ipAddress, int prefixLen) {
        return sendAndAwaitAck(arena -> buildDeleteIpAddressRequest(ifIndex, ipAddress, prefixLen, arena));
    }

    public Result<MemorySegment, String> buildGetAddressesRequest(byte family, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.addressToSegment(
            targetArena, family, (byte) 0, (byte) 0, (byte) 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETADDR)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<AddressInfo>, String> listAddresses(byte family) {
        return dumpAndCollect(arena -> buildGetAddressesRequest(family, arena), RouteManager::parseAddresses);
    }

    public static Result<List<AddressInfo>, String> parseAddresses(MemorySegment buffer, long bytesRead) {
        List<AddressInfo> addresses = new ArrayList<>();
        long ifAddrLen = RtNetlinkHeader.IFADDR_LAYOUT.byteSize();
        Result<Void, String> scanRes = forEachRtMessage(buffer, bytesRead, (type, payload) -> {
            if (type != RTM_NEWADDR || payload.byteSize() < ifAddrLen) {
                return null;
            }
            Result<RtNetlinkHeader.AddressHeader, String> hdrRes = RtNetlinkHeader.addressFromSegment(payload);
            if (hdrRes instanceof Result.Failure<RtNetlinkHeader.AddressHeader, String>(var err)) {
                return err;
            }
            RtNetlinkHeader.AddressHeader hdr = hdrRes.getOrThrow();
            String local = "";
            String addr = "";
            String label = "";
            if (payload.byteSize() > ifAddrLen) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(payload.asSlice(ifAddrLen, payload.byteSize() - ifAddrLen));
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute attr : attrsRes.getOrThrow()) {
                    switch (attr.maskedType()) {
                        case IFA_LOCAL -> local = formatIpBytes(attr.asBytes());
                        case IFA_ADDRESS -> addr = formatIpBytes(attr.asBytes());
                        case IFA_LABEL -> label = attr.asCString();
                        default -> {
                        }
                    }
                }
            }
            addresses.add(new AddressInfo(
                hdr.index(),
                hdr.family(),
                Byte.toUnsignedInt(hdr.prefixLen()),
                hdr.flags(),
                hdr.scope(),
                local,
                addr,
                label
            ));
            return null;
        });
        return scanRes.map(ignored -> Collections.unmodifiableList(addresses));
    }

    // =========================================================================
    // Routes CRUD & Parser (RTM_GETROUTE / RTM_NEWROUTE / RTM_DELROUTE)
    // =========================================================================

    public Result<MemorySegment, String> buildGetRoutesRequest(byte family, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.routeToSegment(
            targetArena,
            family,
            (byte) 0,
            (byte) 0,
            (byte) 0,
            RtNetlinkHeader.RT_TABLE_UNSPEC,
            RtNetlinkHeader.RTPROT_UNSPEC,
            RtNetlinkHeader.RT_SCOPE_UNIVERSE,
            RtNetlinkHeader.RTN_UNSPEC,
            0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETROUTE)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<RouteInfo>, String> listRoutes(byte family) {
        return dumpAndCollect(arena -> buildGetRoutesRequest(family, arena), RouteManager::parseRoutes);
    }

    /**
     * Builds an {@code RTM_NEWROUTE} request using {@code struct rtmsg} + {@code RTA_DST},
     * optional {@code RTA_GATEWAY}, optional {@code RTA_OIF}, optional {@code RTA_PRIORITY}, and
     * {@code RTA_TABLE} (when {@code table > 255}). Pass {@code dstIp = null} or {@code "0.0.0.0"}
     * with {@code dstPrefixLen = 0} for a default route.
     */
    public Result<MemorySegment, String> buildAddRouteRequest(
        String dstIp,
        int dstPrefixLen,
        String gatewayIp,
        int oifIndex,
        int metric,
        int table,
        Arena targetArena
    ) {
        return buildRouteMutationRequest(
            RTM_NEWROUTE,
            (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE),
            dstIp,
            dstPrefixLen,
            gatewayIp,
            oifIndex,
            metric,
            table,
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteRouteRequest(
        String dstIp,
        int dstPrefixLen,
        String gatewayIp,
        int oifIndex,
        int table,
        Arena targetArena
    ) {
        return buildRouteMutationRequest(
            RTM_DELROUTE,
            (short) (NLM_F_REQUEST | NLM_F_ACK),
            dstIp,
            dstPrefixLen,
            gatewayIp,
            oifIndex,
            0,
            table,
            targetArena
        );
    }

    private Result<MemorySegment, String> buildRouteMutationRequest(
        short msgType,
        short flags,
        String dstIp,
        int dstPrefixLen,
        String gatewayIp,
        int oifIndex,
        int metric,
        int table,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (table < 0) {
            return Result.failure("Routing table ID must be non-negative: " + table);
        }
        if (oifIndex < 0) {
            return Result.failure("Output interface index must be non-negative: " + oifIndex);
        }

        byte[] dstBytes = null;
        if (dstIp != null && !dstIp.isBlank()) {
            Result<byte[], String> dstRes = parseIpLiteral(dstIp);
            if (dstRes instanceof Result.Failure<byte[], String>(var err)) {
                return Result.failure(err);
            }
            dstBytes = dstRes.getOrThrow();
        }

        byte[] gwBytes = null;
        if (gatewayIp != null && !gatewayIp.isBlank()) {
            Result<byte[], String> gwRes = parseIpLiteral(gatewayIp);
            if (gwRes instanceof Result.Failure<byte[], String>(var err)) {
                return Result.failure(err);
            }
            gwBytes = gwRes.getOrThrow();
        }

        if (dstBytes == null && gwBytes == null) {
            return Result.failure("At least one of destination IP or gateway IP must be specified");
        }
        if (dstBytes != null && gwBytes != null && dstBytes.length != gwBytes.length) {
            return Result.failure("Destination IP and gateway IP must belong to the same address family");
        }

        int addrLen = dstBytes != null ? dstBytes.length : gwBytes.length;
        int maxPrefix = addrLen == 4 ? 32 : 128;
        if (dstPrefixLen < 0 || dstPrefixLen > maxPrefix) {
            return Result.failure("Destination prefix length out of range (0.." + maxPrefix + "): " + dstPrefixLen);
        }

        byte family = addrLen == 4 ? RtNetlinkHeader.AF_INET : RtNetlinkHeader.AF_INET6;
        byte rtmTable = (table == 0)
            ? RtNetlinkHeader.RT_TABLE_MAIN
            : (table <= 255 ? (byte) table : RtNetlinkHeader.RT_TABLE_UNSPEC);
        boolean isDelete = (msgType == RTM_DELROUTE);
        byte protocol = isDelete ? RtNetlinkHeader.RTPROT_UNSPEC : RtNetlinkHeader.RTPROT_STATIC;
        byte scope = isDelete
            ? RtNetlinkHeader.RT_SCOPE_NOWHERE
            : (gwBytes != null ? RtNetlinkHeader.RT_SCOPE_UNIVERSE : RtNetlinkHeader.RT_SCOPE_LINK);

        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.routeToSegment(
            targetArena,
            family,
            (byte) dstPrefixLen,
            (byte) 0,
            (byte) 0,
            rtmTable,
            protocol,
            scope,
            RtNetlinkHeader.RTN_UNICAST,
            0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }

        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(msgType)
            .flags(flags)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow());

        if (dstBytes != null && dstPrefixLen > 0) {
            builder.attrBytes(RTA_DST, dstBytes);
        }
        if (gwBytes != null) {
            builder.attrBytes(RTA_GATEWAY, gwBytes);
        }
        if (oifIndex > 0) {
            builder.attrInt(RTA_OIF, oifIndex);
        }
        if (metric > 0) {
            builder.attrInt(RTA_PRIORITY, metric);
        }
        if (table > 255) {
            builder.attrInt(RTA_TABLE, table);
        }
        return builder.build(targetArena);
    }

    public Result<Void, String> addRoute(
        String dstIp,
        int dstPrefixLen,
        String gatewayIp,
        int oifIndex,
        int metric,
        int table
    ) {
        return sendAndAwaitAck(
            arena -> buildAddRouteRequest(dstIp, dstPrefixLen, gatewayIp, oifIndex, metric, table, arena)
        );
    }

    public Result<Void, String> deleteRoute(
        String dstIp,
        int dstPrefixLen,
        String gatewayIp,
        int oifIndex,
        int table
    ) {
        return sendAndAwaitAck(
            arena -> buildDeleteRouteRequest(dstIp, dstPrefixLen, gatewayIp, oifIndex, table, arena)
        );
    }

    public static Result<List<RouteInfo>, String> parseRoutes(MemorySegment buffer, long bytesRead) {
        List<RouteInfo> routes = new ArrayList<>();
        long rtMsgLen = RtNetlinkHeader.RTMSG_LAYOUT.byteSize();
        Result<Void, String> scanRes = forEachRtMessage(buffer, bytesRead, (type, payload) -> {
            if (type != RTM_NEWROUTE || payload.byteSize() < rtMsgLen) {
                return null;
            }
            Result<RtNetlinkHeader.RouteHeader, String> hdrRes = RtNetlinkHeader.routeFromSegment(payload);
            if (hdrRes instanceof Result.Failure<RtNetlinkHeader.RouteHeader, String>(var err)) {
                return err;
            }
            RtNetlinkHeader.RouteHeader hdr = hdrRes.getOrThrow();
            int table = Byte.toUnsignedInt(hdr.table());
            String dst = "";
            String gw = "";
            int oif = 0;
            int priority = 0;
            if (payload.byteSize() > rtMsgLen) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(payload.asSlice(rtMsgLen, payload.byteSize() - rtMsgLen));
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute attr : attrsRes.getOrThrow()) {
                    switch (attr.maskedType()) {
                        case RTA_DST -> dst = formatIpBytes(attr.asBytes());
                        case RTA_GATEWAY -> gw = formatIpBytes(attr.asBytes());
                        case RTA_OIF -> {
                            if (attr.value().byteSize() >= Integer.BYTES) oif = attr.asInt();
                        }
                        case RTA_PRIORITY -> {
                            if (attr.value().byteSize() >= Integer.BYTES) priority = attr.asInt();
                        }
                        case RTA_TABLE -> {
                            if (attr.value().byteSize() >= Integer.BYTES) table = attr.asInt();
                        }
                        default -> {
                        }
                    }
                }
            }
            routes.add(new RouteInfo(
                hdr.family(),
                Byte.toUnsignedInt(hdr.dstLen()),
                table,
                hdr.protocol(),
                hdr.scope(),
                hdr.type(),
                dst,
                gw,
                oif,
                priority
            ));
            return null;
        });
        return scanRes.map(ignored -> Collections.unmodifiableList(routes));
    }

    // =========================================================================
    // Neighbors / ARP / NDP CRUD & Parser (RTM_GETNEIGH / RTM_NEWNEIGH / RTM_DELNEIGH)
    // =========================================================================

    public Result<MemorySegment, String> buildGetNeighborsRequest(byte family, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.neighborToSegment(
            targetArena, family, 0, RtNetlinkHeader.NUD_NONE, (byte) 0, (byte) 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETNEIGH)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<NeighborInfo>, String> listNeighbors(byte family) {
        return dumpAndCollect(arena -> buildGetNeighborsRequest(family, arena), RouteManager::parseNeighbors);
    }

    public Result<MemorySegment, String> buildAddNeighborRequest(
        int ifIndex,
        String ipAddress,
        byte[] macAddress,
        short nudState,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (macAddress == null || macAddress.length != 6) {
            return Result.failure("Neighbor MAC address must be exactly 6 bytes");
        }
        Result<byte[], String> ipRes = parseIpLiteral(ipAddress);
        if (ipRes instanceof Result.Failure<byte[], String>(var err)) {
            return Result.failure(err);
        }
        byte[] rawIp = ipRes.getOrThrow();
        byte family = rawIp.length == 4 ? RtNetlinkHeader.AF_INET : RtNetlinkHeader.AF_INET6;
        short state = nudState == 0 ? RtNetlinkHeader.NUD_PERMANENT : nudState;
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.neighborToSegment(
            targetArena, family, ifIndex, state, (byte) 0, RtNetlinkHeader.RTN_UNICAST
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_NEWNEIGH)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrBytes(NDA_DST, rawIp)
            .attrBytes(NDA_LLADDR, macAddress)
            .build(targetArena);
    }

    public Result<Void, String> addNeighbor(int ifIndex, String ipAddress, byte[] macAddress, short nudState) {
        return sendAndAwaitAck(arena -> buildAddNeighborRequest(ifIndex, ipAddress, macAddress, nudState, arena));
    }

    public Result<MemorySegment, String> buildDeleteNeighborRequest(
        int ifIndex,
        String ipAddress,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        Result<byte[], String> ipRes = parseIpLiteral(ipAddress);
        if (ipRes instanceof Result.Failure<byte[], String>(var err)) {
            return Result.failure(err);
        }
        byte[] rawIp = ipRes.getOrThrow();
        byte family = rawIp.length == 4 ? RtNetlinkHeader.AF_INET : RtNetlinkHeader.AF_INET6;
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.neighborToSegment(
            targetArena, family, ifIndex, RtNetlinkHeader.NUD_NONE, (byte) 0, (byte) 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_DELNEIGH)
            .flags((short) (NLM_F_REQUEST | NLM_F_ACK))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrBytes(NDA_DST, rawIp)
            .build(targetArena);
    }

    public Result<Void, String> deleteNeighbor(int ifIndex, String ipAddress) {
        return sendAndAwaitAck(arena -> buildDeleteNeighborRequest(ifIndex, ipAddress, arena));
    }

    public static Result<List<NeighborInfo>, String> parseNeighbors(MemorySegment buffer, long bytesRead) {
        List<NeighborInfo> neighbors = new ArrayList<>();
        long ndMsgLen = RtNetlinkHeader.NDMSG_LAYOUT.byteSize();
        Result<Void, String> scanRes = forEachRtMessage(buffer, bytesRead, (type, payload) -> {
            if (type != RTM_NEWNEIGH || payload.byteSize() < ndMsgLen) {
                return null;
            }
            Result<RtNetlinkHeader.NeighborHeader, String> hdrRes = RtNetlinkHeader.neighborFromSegment(payload);
            if (hdrRes instanceof Result.Failure<RtNetlinkHeader.NeighborHeader, String>(var err)) {
                return err;
            }
            RtNetlinkHeader.NeighborHeader hdr = hdrRes.getOrThrow();
            String ip = "";
            byte[] llAddr = new byte[0];
            if (payload.byteSize() > ndMsgLen) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(payload.asSlice(ndMsgLen, payload.byteSize() - ndMsgLen));
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute attr : attrsRes.getOrThrow()) {
                    switch (attr.maskedType()) {
                        case NDA_DST -> ip = formatIpBytes(attr.asBytes());
                        case NDA_LLADDR -> llAddr = attr.asBytes();
                        default -> {
                        }
                    }
                }
            }
            neighbors.add(new NeighborInfo(hdr.ifIndex(), hdr.family(), hdr.state(), hdr.flags(), hdr.type(), ip, llAddr));
            return null;
        });
        return scanRes.map(ignored -> Collections.unmodifiableList(neighbors));
    }

    // =========================================================================
    // Policy Routing Rules CRUD & Parser (RTM_GETRULE / RTM_NEWRULE / RTM_DELRULE)
    // =========================================================================

    public Result<MemorySegment, String> buildGetRulesRequest(byte family, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.fibRuleToSegment(
            targetArena, family, (byte) 0, (byte) 0, (byte) 0,
            RtNetlinkHeader.RT_TABLE_UNSPEC, RtNetlinkHeader.FR_ACT_UNSPEC, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETRULE)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<PolicyRuleInfo>, String> listRules(byte family) {
        return dumpAndCollect(arena -> buildGetRulesRequest(family, arena), RouteManager::parseRules);
    }

    public Result<MemorySegment, String> buildAddRuleRequest(PolicyRuleSpec rule, Arena targetArena) {
        return buildRuleMutationRequest(
            RTM_NEWRULE,
            (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL),
            rule,
            targetArena
        );
    }

    public Result<MemorySegment, String> buildDeleteRuleRequest(PolicyRuleSpec rule, Arena targetArena) {
        return buildRuleMutationRequest(
            RTM_DELRULE,
            (short) (NLM_F_REQUEST | NLM_F_ACK),
            rule,
            targetArena
        );
    }

    private Result<MemorySegment, String> buildRuleMutationRequest(
        short msgType,
        short flags,
        PolicyRuleSpec rule,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (rule == null) {
            return Result.failure("PolicyRuleSpec must not be null");
        }
        if (rule.family() != RtNetlinkHeader.AF_INET && rule.family() != RtNetlinkHeader.AF_INET6) {
            return Result.failure("Policy rule family must be AF_INET or AF_INET6: " + rule.family());
        }
        if (rule.table() < 0) {
            return Result.failure("Policy rule table ID must be non-negative: " + rule.table());
        }
        if (rule.priority() != null && rule.priority() < 0) {
            return Result.failure("Policy rule priority must be non-negative: " + rule.priority());
        }
        int expectedAddrLen = rule.family() == RtNetlinkHeader.AF_INET ? 4 : 16;
        int maxPrefix = expectedAddrLen == 4 ? 32 : 128;

        byte[] srcBytes = null;
        if (rule.srcIp() != null && !rule.srcIp().isBlank()) {
            Result<byte[], String> res = parseIpLiteral(rule.srcIp());
            if (res instanceof Result.Failure<byte[], String>(var err)) return Result.failure(err);
            srcBytes = res.getOrThrow();
            if (srcBytes.length != expectedAddrLen) {
                return Result.failure("Source IP family does not match rule family");
            }
            if (rule.srcPrefixLen() < 0 || rule.srcPrefixLen() > maxPrefix) {
                return Result.failure("Source prefix length out of range: " + rule.srcPrefixLen());
            }
        }

        byte[] dstBytes = null;
        if (rule.dstIp() != null && !rule.dstIp().isBlank()) {
            Result<byte[], String> res = parseIpLiteral(rule.dstIp());
            if (res instanceof Result.Failure<byte[], String>(var err)) return Result.failure(err);
            dstBytes = res.getOrThrow();
            if (dstBytes.length != expectedAddrLen) {
                return Result.failure("Destination IP family does not match rule family");
            }
            if (rule.dstPrefixLen() < 0 || rule.dstPrefixLen() > maxPrefix) {
                return Result.failure("Destination prefix length out of range: " + rule.dstPrefixLen());
            }
        }

        byte fibTable = (rule.table() <= 255) ? (byte) rule.table() : RtNetlinkHeader.RT_TABLE_UNSPEC;
        byte action = rule.action() == 0 ? RtNetlinkHeader.FR_ACT_TO_TBL : rule.action();

        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.fibRuleToSegment(
            targetArena,
            rule.family(),
            (byte) (dstBytes != null ? rule.dstPrefixLen() : 0),
            (byte) (srcBytes != null ? rule.srcPrefixLen() : 0),
            (byte) 0,
            fibTable,
            action,
            0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }

        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(msgType)
            .flags(flags)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow());

        if (rule.priority() != null) {
            builder.attrInt(FRA_PRIORITY, rule.priority());
        }
        if (srcBytes != null && rule.srcPrefixLen() > 0) {
            builder.attrBytes(FRA_SRC, srcBytes);
        }
        if (dstBytes != null && rule.dstPrefixLen() > 0) {
            builder.attrBytes(FRA_DST, dstBytes);
        }
        if (rule.iifName() != null && !rule.iifName().isBlank()) {
            builder.attrString(FRA_IIFNAME, rule.iifName().trim());
        }
        if (rule.oifName() != null && !rule.oifName().isBlank()) {
            builder.attrString(FRA_OIFNAME, rule.oifName().trim());
        }
        if (rule.fwmark() != null) {
            builder.attrInt(FRA_FWMARK, rule.fwmark());
        }
        if (rule.fwmask() != null) {
            builder.attrInt(FRA_FWMASK, rule.fwmask());
        }
        if (rule.table() > 255) {
            builder.attrInt(FRA_TABLE, rule.table());
        }
        return builder.build(targetArena);
    }

    public Result<Void, String> addRule(PolicyRuleSpec rule) {
        return sendAndAwaitAck(arena -> buildAddRuleRequest(rule, arena));
    }

    public Result<Void, String> deleteRule(PolicyRuleSpec rule) {
        return sendAndAwaitAck(arena -> buildDeleteRuleRequest(rule, arena));
    }

    public static Result<List<PolicyRuleInfo>, String> parseRules(MemorySegment buffer, long bytesRead) {
        List<PolicyRuleInfo> rules = new ArrayList<>();
        long fibLen = RtNetlinkHeader.FIB_RULE_LAYOUT.byteSize();
        Result<Void, String> scanRes = forEachRtMessage(buffer, bytesRead, (type, payload) -> {
            if (type != RTM_NEWRULE || payload.byteSize() < fibLen) {
                return null;
            }
            Result<RtNetlinkHeader.FibRuleHeader, String> hdrRes = RtNetlinkHeader.fibRuleFromSegment(payload);
            if (hdrRes instanceof Result.Failure<RtNetlinkHeader.FibRuleHeader, String>(var err)) {
                return err;
            }
            RtNetlinkHeader.FibRuleHeader hdr = hdrRes.getOrThrow();
            int table = Byte.toUnsignedInt(hdr.table());
            int priority = 0;
            String src = "";
            String dst = "";
            String iif = "";
            String oif = "";
            Integer fwmark = null;
            Integer fwmask = null;
            if (payload.byteSize() > fibLen) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(payload.asSlice(fibLen, payload.byteSize() - fibLen));
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute attr : attrsRes.getOrThrow()) {
                    switch (attr.maskedType()) {
                        case FRA_SRC -> src = formatIpBytes(attr.asBytes());
                        case FRA_DST -> dst = formatIpBytes(attr.asBytes());
                        case FRA_IIFNAME -> iif = attr.asCString();
                        case FRA_OIFNAME -> oif = attr.asCString();
                        case FRA_PRIORITY -> {
                            if (attr.value().byteSize() >= Integer.BYTES) priority = attr.asInt();
                        }
                        case FRA_FWMARK -> {
                            if (attr.value().byteSize() >= Integer.BYTES) fwmark = attr.asInt();
                        }
                        case FRA_FWMASK -> {
                            if (attr.value().byteSize() >= Integer.BYTES) fwmask = attr.asInt();
                        }
                        case FRA_TABLE -> {
                            if (attr.value().byteSize() >= Integer.BYTES) table = attr.asInt();
                        }
                        default -> {
                        }
                    }
                }
            }
            rules.add(new PolicyRuleInfo(
                hdr.family(),
                priority,
                hdr.action(),
                table,
                Byte.toUnsignedInt(hdr.srcLen()),
                Byte.toUnsignedInt(hdr.dstLen()),
                src,
                dst,
                iif,
                oif,
                fwmark,
                fwmask,
                hdr.flags()
            ));
            return null;
        });
        return scanRes.map(ignored -> Collections.unmodifiableList(rules));
    }

    // =========================================================================
    // Traffic Control Qdiscs & Filters (RTM_*QDISC / RTM_*TFILTER)
    // =========================================================================

    public Result<MemorySegment, String> buildGetQdiscsRequest(int ifIndex, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex < 0) {
            return Result.failure("Interface index must be non-negative: " + ifIndex);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.tcToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, ifIndex, 0, 0, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETQDISC)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<TcObjectInfo>, String> listQdiscs(int ifIndex) {
        return dumpAndCollect(arena -> buildGetQdiscsRequest(ifIndex, arena), RouteManager::parseQdiscs);
    }

    public Result<MemorySegment, String> buildAddQdiscRequest(
        int ifIndex,
        int parent,
        int handle,
        String kind,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> optionsConfigurer,
        Arena targetArena
    ) {
        return buildTcMutationRequest(
            RTM_NEWQDISC,
            (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE),
            ifIndex,
            parent,
            handle,
            0,
            kind,
            optionsConfigurer,
            targetArena
        );
    }

    public Result<Void, String> addQdisc(
        int ifIndex,
        int parent,
        int handle,
        String kind,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> optionsConfigurer
    ) {
        return sendAndAwaitAck(arena -> buildAddQdiscRequest(ifIndex, parent, handle, kind, optionsConfigurer, arena));
    }

    public Result<MemorySegment, String> buildDeleteQdiscRequest(
        int ifIndex,
        int parent,
        int handle,
        String kind,
        Arena targetArena
    ) {
        return buildTcMutationRequest(
            RTM_DELQDISC,
            (short) (NLM_F_REQUEST | NLM_F_ACK),
            ifIndex,
            parent,
            handle,
            0,
            kind,
            null,
            targetArena
        );
    }

    public Result<Void, String> deleteQdisc(int ifIndex, int parent, int handle, String kind) {
        return sendAndAwaitAck(arena -> buildDeleteQdiscRequest(ifIndex, parent, handle, kind, arena));
    }

    public Result<MemorySegment, String> buildGetFiltersRequest(int ifIndex, int parent, Arena targetArena) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive for TC filters: " + ifIndex);
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.tcToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, ifIndex, 0, parent, 0
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        return NetlinkMessageBuilder.create(RTM_GETTFILTER)
            .flags((short) (NLM_F_REQUEST | NLM_F_DUMP))
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .build(targetArena);
    }

    public Result<List<TcObjectInfo>, String> listFilters(int ifIndex, int parent) {
        return dumpAndCollect(arena -> buildGetFiltersRequest(ifIndex, parent, arena), RouteManager::parseFilters);
    }

    public Result<MemorySegment, String> buildAddFilterRequest(
        int ifIndex,
        int parent,
        int handle,
        int priority,
        short ethProtocol,
        String kind,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> optionsConfigurer,
        Arena targetArena
    ) {
        if (priority < 0 || priority > 0xFFFF) {
            return Result.failure("TC filter priority must be between 0 and 65535: " + priority);
        }
        int info = RtNetlinkHeader.tcMakeInfo(priority, ethProtocol);
        return buildTcMutationRequest(
            RTM_NEWTFILTER,
            (short) (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL),
            ifIndex,
            parent,
            handle,
            info,
            kind,
            optionsConfigurer,
            targetArena
        );
    }

    public Result<Void, String> addFilter(
        int ifIndex,
        int parent,
        int handle,
        int priority,
        short ethProtocol,
        String kind,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> optionsConfigurer
    ) {
        return sendAndAwaitAck(
            arena -> buildAddFilterRequest(ifIndex, parent, handle, priority, ethProtocol, kind, optionsConfigurer, arena)
        );
    }

    public Result<MemorySegment, String> buildDeleteFilterRequest(
        int ifIndex,
        int parent,
        int handle,
        int priority,
        short ethProtocol,
        String kind,
        Arena targetArena
    ) {
        if (priority < 0 || priority > 0xFFFF) {
            return Result.failure("TC filter priority must be between 0 and 65535: " + priority);
        }
        int info = RtNetlinkHeader.tcMakeInfo(priority, ethProtocol);
        return buildTcMutationRequest(
            RTM_DELTFILTER,
            (short) (NLM_F_REQUEST | NLM_F_ACK),
            ifIndex,
            parent,
            handle,
            info,
            kind,
            null,
            targetArena
        );
    }

    public Result<Void, String> deleteFilter(
        int ifIndex,
        int parent,
        int handle,
        int priority,
        short ethProtocol,
        String kind
    ) {
        return sendAndAwaitAck(
            arena -> buildDeleteFilterRequest(ifIndex, parent, handle, priority, ethProtocol, kind, arena)
        );
    }

    private Result<MemorySegment, String> buildTcMutationRequest(
        short msgType,
        short flags,
        int ifIndex,
        int parent,
        int handle,
        int info,
        String kind,
        Consumer<NetlinkMessageBuilder.NestedAttrBuilder> optionsConfigurer,
        Arena targetArena
    ) {
        if (targetArena == null) {
            return Result.failure("Target Arena must not be null");
        }
        if (ifIndex <= 0) {
            return Result.failure("Interface index must be positive: " + ifIndex);
        }
        if (kind == null || kind.isBlank()) {
            return Result.failure("TC kind must not be blank (e.g. 'fq_codel', 'clsact', 'flower', 'bpf')");
        }
        Result<MemorySegment, String> hdrRes = RtNetlinkHeader.tcToSegment(
            targetArena, RtNetlinkHeader.AF_UNSPEC, ifIndex, handle, parent, info
        );
        if (hdrRes instanceof Result.Failure<MemorySegment, String>(var err)) {
            return Result.failure(err);
        }
        NetlinkMessageBuilder builder = NetlinkMessageBuilder.create(msgType)
            .flags(flags)
            .sequence(sequence.getAndIncrement())
            .portId(0)
            .rawHeader(hdrRes.getOrThrow())
            .attrString(TCA_KIND, kind.trim());
        if (optionsConfigurer != null) {
            builder.attrNested(TCA_OPTIONS, optionsConfigurer);
        }
        return builder.build(targetArena);
    }

    public static Result<List<TcObjectInfo>, String> parseQdiscs(MemorySegment buffer, long bytesRead) {
        return parseTcObjects(RTM_NEWQDISC, buffer, bytesRead);
    }

    public static Result<List<TcObjectInfo>, String> parseFilters(MemorySegment buffer, long bytesRead) {
        return parseTcObjects(RTM_NEWTFILTER, buffer, bytesRead);
    }

    private static Result<List<TcObjectInfo>, String> parseTcObjects(
        short expectedType,
        MemorySegment buffer,
        long bytesRead
    ) {
        List<TcObjectInfo> objects = new ArrayList<>();
        long tcLen = RtNetlinkHeader.TCMSG_LAYOUT.byteSize();
        Result<Void, String> scanRes = forEachRtMessage(buffer, bytesRead, (type, payload) -> {
            if (type != expectedType || payload.byteSize() < tcLen) {
                return null;
            }
            Result<RtNetlinkHeader.TcHeader, String> hdrRes = RtNetlinkHeader.tcFromSegment(payload);
            if (hdrRes instanceof Result.Failure<RtNetlinkHeader.TcHeader, String>(var err)) {
                return err;
            }
            RtNetlinkHeader.TcHeader hdr = hdrRes.getOrThrow();
            String kind = "";
            int chain = 0;
            if (payload.byteSize() > tcLen) {
                Result<List<NetlinkMessageParser.TlvAttribute>, String> attrsRes =
                    NetlinkMessageParser.parseAttributes(payload.asSlice(tcLen, payload.byteSize() - tcLen));
                if (attrsRes instanceof Result.Failure<List<NetlinkMessageParser.TlvAttribute>, String>(var err)) {
                    return err;
                }
                for (NetlinkMessageParser.TlvAttribute attr : attrsRes.getOrThrow()) {
                    switch (attr.maskedType()) {
                        case TCA_KIND -> kind = attr.asCString();
                        case TCA_CHAIN -> {
                            if (attr.value().byteSize() >= Integer.BYTES) chain = attr.asInt();
                        }
                        default -> {
                        }
                    }
                }
            }
            objects.add(new TcObjectInfo(hdr.ifIndex(), hdr.handle(), hdr.parent(), hdr.info(), kind, chain));
            return null;
        });
        return scanRes.map(ignored -> Collections.unmodifiableList(objects));
    }

    // =========================================================================
    // Shared Transport & Parsing Helpers
    // =========================================================================

    @FunctionalInterface
    private interface RtMessageHandler {
        String onMessage(short type, MemorySegment payload);
    }

    @FunctionalInterface
    private interface ChunkParser<T> {
        Result<List<T>, String> parse(MemorySegment data, long bytesRead);
    }

    private Result<Void, String> sendAndAwaitAck(
        java.util.function.Function<Arena, Result<MemorySegment, String>> reqFactory
    ) {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = reqFactory.apply(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            if (socket == null) {
                return Result.success(null);
            }
            MemorySegment msg = reqRes.getOrThrow();
            int seq = (int) NetlinkLayouts.NLMSG_SEQ.get(msg);
            exchangeLock.lock();
            try {
                Result<Long, String> sendRes = socket.send(msg);
                if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                    return Result.failure(err);
                }
                return socket.awaitAck(seq, DEFAULT_ACK_TIMEOUT_MS);
            } finally {
                exchangeLock.unlock();
            }
        }
    }

    private <T> Result<List<T>, String> dumpAndCollect(
        java.util.function.Function<Arena, Result<MemorySegment, String>> reqFactory,
        ChunkParser<T> chunkParser
    ) {
        try (Arena arena = Arena.ofConfined()) {
            Result<MemorySegment, String> reqRes = reqFactory.apply(arena);
            if (reqRes instanceof Result.Failure<MemorySegment, String>(var err)) {
                return Result.failure(err);
            }
            if (socket == null) {
                return Result.success(List.of());
            }
            MemorySegment reqMsg = reqRes.getOrThrow();
            int expectedSeq = (int) NetlinkLayouts.NLMSG_SEQ.get(reqMsg);
            exchangeLock.lock();
            try {
                Result<Long, String> sendRes = socket.send(reqMsg);
                if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                    return Result.failure(err);
                }
                List<T> all = new ArrayList<>();
                long deadlineNanos = System.nanoTime() + (long) DEFAULT_DUMP_TIMEOUT_MS * 1_000_000L;
                while (true) {
                    long remNanos = deadlineNanos - System.nanoTime();
                    if (remNanos <= 0L) {
                        return Result.failure(
                            "Timed out waiting for rtnetlink dump completion after " + DEFAULT_DUMP_TIMEOUT_MS + " ms"
                        );
                    }
                    int remainingMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                    Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(remainingMs);
                    if (recvRes instanceof Result.Failure<NetlinkSocket.ReceivedDatagram, String>(var err)) {
                        return Result.failure(err);
                    }
                    NetlinkSocket.ReceivedDatagram dg = recvRes.getOrThrow();
                    if (dg.isEmpty()) {
                        return Result.failure(
                            "Timed out waiting for rtnetlink dump completion after " + DEFAULT_DUMP_TIMEOUT_MS + " ms"
                        );
                    }
                    Result<DumpDatagramMatch, String> matchRes =
                        inspectDumpDatagram(dg.data(), dg.bytesRead(), expectedSeq);
                    if (matchRes instanceof Result.Failure<DumpDatagramMatch, String>(var err)) {
                        return Result.failure(err);
                    }
                    DumpDatagramMatch match = matchRes.getOrThrow();
                    if (!match.hasMatching()) {
                        // Ignore unrelated multicast notifications (seq=0) or stale sequence replies
                        continue;
                    }
                    deadlineNanos = System.nanoTime() + (long) DEFAULT_DUMP_TIMEOUT_MS * 1_000_000L;

                    Result<List<T>, String> parsed;
                    if (!match.hasNonMatching()) {
                        parsed = chunkParser.parse(dg.data(), dg.bytesRead());
                    } else {
                        try (Arena filterArena = Arena.ofConfined()) {
                            MemorySegment filtered =
                                filterDatagramBySequence(dg.data(), dg.bytesRead(), expectedSeq, filterArena);
                            parsed = chunkParser.parse(filtered, filtered.byteSize());
                        }
                    }
                    if (parsed instanceof Result.Failure<List<T>, String>(var err)) {
                        if (!match.finished()) {
                            drainRemainingDumpFrames(expectedSeq);
                        }
                        return Result.failure(err);
                    }
                    all.addAll(parsed.getOrThrow());
                    if (match.finished()) {
                        break;
                    }
                }
                return Result.success(Collections.unmodifiableList(all));
            } finally {
                exchangeLock.unlock();
            }
        }
    }

    private void drainRemainingDumpFrames(int expectedSeq) {
        long deadlineNanos = System.nanoTime() + (long) DEFAULT_DUMP_TIMEOUT_MS * 1_000_000L;
        while (true) {
            long remNanos = deadlineNanos - System.nanoTime();
            if (remNanos <= 0L) {
                return;
            }
            int remainingMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
            Result<NetlinkSocket.ReceivedDatagram, String> recvRes = socket.receive(remainingMs);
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
            if (!match.hasMatching()) {
                continue;
            }
            if (match.finished()) {
                return;
            }
            deadlineNanos = System.nanoTime() + (long) DEFAULT_DUMP_TIMEOUT_MS * 1_000_000L;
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
                    if (type == NetlinkMessageParser.NLMSG_DONE
                        || type == NetlinkMessageParser.NLMSG_ERROR
                        || (flags & NetlinkMessageParser.NLM_F_MULTI) == 0) {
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

    private static Result<Void, String> forEachRtMessage(
        MemorySegment buffer,
        long bytesRead,
        RtMessageHandler handler
    ) {
        final var errorBox = new Object() {
            String message;
        };
        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    Result<NetlinkMessageParser.NetlinkError, String> errRes =
                        NetlinkMessageParser.parseErrorPayload(payload);
                    if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var err)) {
                        errorBox.message = err;
                        return false;
                    }
                    NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
                    if (!nlErr.isAck()) {
                        errorBox.message = "rtnetlink kernel error: errno=" + nlErr.errorCode();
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
                            errorBox.message = "rtnetlink dump failed (NLMSG_DONE): errno=" + doneStatus;
                            return false;
                        }
                    }
                    if ((flags & NLM_F_DUMP_INTR) != 0) {
                        errorBox.message = "rtnetlink dump interrupted (NLM_F_DUMP_INTR); retry dump";
                        return false;
                    }
                    return true;
                }
                if ((flags & NLM_F_DUMP_INTR) != 0) {
                    errorBox.message = "rtnetlink dump interrupted (NLM_F_DUMP_INTR); retry dump";
                    return false;
                }
                if (payload == null || payload.equals(MemorySegment.NULL)) {
                    return true;
                }
                String err = handler.onMessage(type, payload);
                if (err != null) {
                    errorBox.message = err;
                    return false;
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

    /**
     * Exposes the underlying {@link NetlinkSocket} so callers can attach a
     * {@link com.network.netlink.core.NetlinkReader} or perform custom I/O without opening a second socket.
     */
    public NetlinkSocket socket() {
        return socket;
    }

    private static Result<byte[], String> parseIpLiteral(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return Result.failure("IP address literal must not be blank");
        }
        try {
            return Result.success(InetAddress.ofLiteral(ipAddress.trim()).getAddress());
        } catch (IllegalArgumentException e) {
            return Result.failure("Invalid IP address literal '" + ipAddress + "': " + e.getMessage());
        }
    }

    private static String formatIpBytes(byte[] rawIp) {
        if (rawIp == null || (rawIp.length != 4 && rawIp.length != 16)) {
            return "";
        }
        try {
            return InetAddress.getByAddress(rawIp).getHostAddress();
        } catch (UnknownHostException e) {
            return "";
        }
    }

    @Override
    public void close() {
        if (socket != null) {
            socket.close();
        }
    }
}
