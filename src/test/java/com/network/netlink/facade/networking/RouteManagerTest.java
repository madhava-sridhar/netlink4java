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

import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.protocol.classic.RtNetlinkHeader;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RouteManagerTest {

    @Test
    @DisplayName("should verify RouteManager constants")
    void shouldVerifyConstants() {
        assertEquals(0, RouteManager.NETLINK_ROUTE);
        assertEquals((short) 16, RouteManager.RTM_NEWLINK);
        assertEquals((short) 17, RouteManager.RTM_DELLINK);
        assertEquals((short) 18, RouteManager.RTM_GETLINK);
        assertEquals((short) 20, RouteManager.RTM_NEWADDR);
        assertEquals((short) 21, RouteManager.RTM_DELADDR);
        assertEquals((short) 22, RouteManager.RTM_GETADDR);
        assertEquals((short) 24, RouteManager.RTM_NEWROUTE);
        assertEquals((short) 25, RouteManager.RTM_DELROUTE);
        assertEquals((short) 26, RouteManager.RTM_GETROUTE);
    }

    @Test
    @DisplayName("should encode Link, Address, and Route CRUD operations and decode typed replies")
    void shouldEncodeAndDecodeRouteOperations() {
        try (RouteManager manager = new RouteManager(null);
             Arena arena = Arena.ofConfined()) {

            // Link CRUD & validation
            assertTrue(manager.setInterfaceUp(1, true).isSuccess());
            assertTrue(manager.setInterfaceUp(1, false).isSuccess());
            assertTrue(manager.setInterfaceUp(0, true).isFailure());
            assertTrue(manager.setInterfaceMtu(2, 1500).isSuccess());
            assertTrue(manager.setInterfaceMtu(2, 0).isFailure());
            assertTrue(manager.deleteLink(2).isSuccess());
            assertTrue(manager.deleteLink(0).isFailure());
            assertTrue(manager.listLinks().getOrThrow().isEmpty());

            // Parse RTM_NEWLINK reply
            MemorySegment linkHdr = RtNetlinkHeader.linkToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, (short) 1, 2, RtNetlinkHeader.IFF_UP, 0
            ).getOrThrow();
            byte[] mac = new byte[] { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
            MemorySegment linkMsg = NetlinkMessageBuilder.create(RouteManager.RTM_NEWLINK)
                .rawHeader(linkHdr)
                .attrString(RouteManager.IFLA_IFNAME, "eth0")
                .attrInt(RouteManager.IFLA_MTU, 1500)
                .attrBytes(RouteManager.IFLA_ADDRESS, mac)
                .attrByte(RouteManager.IFLA_OPERSTATE, (byte) 6)
                .build(arena)
                .getOrThrow();
            List<RouteManager.LinkInfo> links = RouteManager.parseLinks(linkMsg, linkMsg.byteSize()).getOrThrow();
            assertEquals(1, links.size());
            assertEquals(2, links.getFirst().index());
            assertEquals("eth0", links.getFirst().name());
            assertEquals(1500, links.getFirst().mtu());
            assertTrue(links.getFirst().isUp());
            assertArrayEquals(mac, links.getFirst().macAddress());
            assertEquals(6, links.getFirst().operState());

            // Address CRUD & validation
            assertTrue(manager.addIpAddress(2, "192.168.1.10", 24).isSuccess());
            assertTrue(manager.addIpAddress(2, "2001:db8::1", 64).isSuccess());
            assertTrue(manager.addIpAddress(2, "2001:db8::1", 128).isSuccess());
            assertTrue(manager.deleteIpAddress(2, "2001:db8::1", 128).isSuccess());
            assertTrue(manager.deleteIpAddress(2, "192.168.1.10", 24).isSuccess());
            assertTrue(manager.listAddresses(RtNetlinkHeader.AF_INET).getOrThrow().isEmpty());

            MemorySegment v6HostAddrMsg =
                manager.buildAddIpAddressRequest(2, "2001:db8::1", 128, arena).getOrThrow();
            var v6HostAddrs = RouteManager.parseAddresses(v6HostAddrMsg, v6HostAddrMsg.byteSize()).getOrThrow();
            assertEquals(1, v6HostAddrs.size());
            assertEquals(128, v6HostAddrs.getFirst().prefixLen());

            // Non-blocking literal parsing rejects hostnames, invalid prefixes, and blank strings
            assertTrue(manager.addIpAddress(2, "localhost", 24).isFailure());
            assertTrue(manager.addIpAddress(2, "not.a.valid.ip.address.invalid", 24).isFailure());
            assertTrue(manager.addIpAddress(2, "192.168.1.10", 33).isFailure());
            assertTrue(manager.addIpAddress(2, "2001:db8::1", 129).isFailure());
            assertTrue(manager.addIpAddress(2, "2001:db8::1", -1).isFailure());
            assertTrue(manager.addIpAddress(2, "  ", 24).isFailure());
            assertTrue(manager.addIpAddress(2, null, 24).isFailure());

            // Parse RTM_NEWADDR reply
            MemorySegment addrMsg = manager.buildAddIpAddressRequest(2, "10.0.0.10", 24, arena).getOrThrow();
            List<RouteManager.AddressInfo> addrs = RouteManager.parseAddresses(addrMsg, addrMsg.byteSize()).getOrThrow();
            assertEquals(1, addrs.size());
            assertEquals(2, addrs.getFirst().ifIndex());
            assertEquals(RtNetlinkHeader.AF_INET, addrs.getFirst().family());
            assertEquals(24, addrs.getFirst().prefixLen());
            assertEquals("10.0.0.10", addrs.getFirst().localAddress());
            assertEquals("10.0.0.10", addrs.getFirst().address());

            // Route CRUD & validation (IPv4, IPv6, custom table > 255, default route)
            assertTrue(manager.addRoute("10.1.0.0", 16, "10.0.0.1", 2, 100, 254).isSuccess());
            assertTrue(manager.addRoute(null, 0, "10.0.0.1", 2, 50, 254).isSuccess());
            assertTrue(manager.addRoute("2001:db8:1::", 48, "2001:db8::1", 2, 10, 1000).isSuccess());
            assertTrue(manager.deleteRoute("10.1.0.0", 16, "10.0.0.1", 2, 254).isSuccess());
            assertTrue(manager.listRoutes(RtNetlinkHeader.AF_INET).getOrThrow().isEmpty());

            // Reject mismatched families, missing dst+gw, invalid prefix
            assertTrue(manager.addRoute("10.1.0.0", 16, "2001:db8::1", 2, 0, 254).isFailure());
            assertTrue(manager.addRoute(null, 0, null, 2, 0, 254).isFailure());
            assertTrue(manager.addRoute("10.1.0.0", 33, "10.0.0.1", 2, 0, 254).isFailure());

            // Parse RTM_NEWROUTE reply (including RTA_TABLE > 255)
            MemorySegment routeMsg =
                manager.buildAddRouteRequest("10.1.0.0", 16, "10.0.0.1", 2, 100, 1000, arena).getOrThrow();
            List<RouteManager.RouteInfo> routes = RouteManager.parseRoutes(routeMsg, routeMsg.byteSize()).getOrThrow();
            assertEquals(1, routes.size());
            assertEquals(RtNetlinkHeader.AF_INET, routes.getFirst().family());
            assertEquals(16, routes.getFirst().dstPrefixLen());
            assertEquals("10.1.0.0", routes.getFirst().destination());
            assertEquals("10.0.0.1", routes.getFirst().gateway());
            assertEquals(2, routes.getFirst().oifIndex());
            assertEquals(100, routes.getFirst().priority());
            assertEquals(1000, routes.getFirst().table());
            assertEquals(RtNetlinkHeader.RTPROT_STATIC, routes.getFirst().protocol());
            assertEquals(RtNetlinkHeader.RT_SCOPE_UNIVERSE, routes.getFirst().scope());

            MemorySegment linkRouteMsg =
                manager.buildAddRouteRequest("10.2.0.0", 24, null, 2, 0, 254, arena).getOrThrow();
            var linkRoute = RouteManager.parseRoutes(linkRouteMsg, linkRouteMsg.byteSize()).getOrThrow().getFirst();
            assertEquals(RtNetlinkHeader.RTPROT_STATIC, linkRoute.protocol());
            assertEquals(RtNetlinkHeader.RT_SCOPE_LINK, linkRoute.scope());

            // RTM_DELROUTE uses RTPROT_UNSPEC and RT_SCOPE_NOWHERE as delete-filter defaults
            MemorySegment delRouteMsg =
                manager.buildDeleteRouteRequest("10.1.0.0", 16, "10.0.0.1", 2, 254, arena).getOrThrow();
            var delRouteHdr = RtNetlinkHeader.routeFromSegment(
                NetlinkMessageParser.parseMessages(delRouteMsg, delRouteMsg.byteSize()).getOrThrow().getFirst().payload()
            ).getOrThrow();
            assertEquals(RtNetlinkHeader.RTPROT_UNSPEC, delRouteHdr.protocol());
            assertEquals(RtNetlinkHeader.RT_SCOPE_NOWHERE, delRouteHdr.scope());

            // Multicast group helpers fail cleanly without live socket
            assertTrue(manager.subscribeGroup(RouteManager.RTNLGRP_LINK).isFailure());
            assertTrue(manager.unsubscribeGroup(RouteManager.RTNLGRP_LINK).isFailure());
        }
    }

    @Test
    @DisplayName("should build virtual links (dummy, bridge, vlan, veth) and MAC/master/netns link updates")
    void shouldBuildVirtualLinksAndLinkMutations() {
        try (RouteManager manager = new RouteManager(null);
             Arena arena = Arena.ofConfined()) {

            // Dummy & bridge virtual links
            MemorySegment dummyMsg = manager.buildCreateDummyLinkRequest("dummy0", arena).getOrThrow();
            var dummyParsed = NetlinkMessageParser.parseMessages(dummyMsg, dummyMsg.byteSize()).getOrThrow().getFirst();
            var dummyAttrs = NetlinkMessageParser.parseAttributes(
                dummyParsed.payload().asSlice(16, dummyParsed.payload().byteSize() - 16)
            ).getOrThrow();
            assertEquals("dummy0", dummyAttrs.get(0).asCString());
            assertTrue(dummyAttrs.get(1).isNested());
            assertEquals(RouteManager.IFLA_LINKINFO, dummyAttrs.get(1).maskedType());
            assertEquals("dummy", dummyAttrs.get(1).parseNested().getOrThrow().getFirst().asCString());
            assertTrue(manager.createDummyLink("dummy0").isSuccess());
            assertTrue(manager.createBridgeLink("br0").isSuccess());

            // VLAN virtual link (IFLA_LINK + nested IFLA_LINKINFO -> IFLA_INFO_DATA -> VLAN_ID + BE VLAN_PROTOCOL)
            MemorySegment vlanMsg = manager.buildCreateVlanLinkRequest(
                "eth0.100", 2, 100, RouteManager.ETH_P_8021Q, arena
            ).getOrThrow();
            var vlanParsed = NetlinkMessageParser.parseMessages(vlanMsg, vlanMsg.byteSize()).getOrThrow().getFirst();
            var vlanAttrs = NetlinkMessageParser.parseAttributes(
                vlanParsed.payload().asSlice(16, vlanParsed.payload().byteSize() - 16)
            ).getOrThrow();
            assertEquals("eth0.100", vlanAttrs.get(0).asCString());
            assertEquals(2, vlanAttrs.get(1).asInt());
            var vlanInfo = vlanAttrs.get(2).parseNested().getOrThrow();
            assertEquals("vlan", vlanInfo.get(0).asCString());
            var vlanData = vlanInfo.get(1).parseNested().getOrThrow();
            assertEquals((short) 100, vlanData.get(0).asShort());
            assertEquals(RouteManager.ETH_P_8021Q, vlanData.get(1).asBeShort());
            assertTrue(manager.createVlanLink("eth0.100", 2, 100, RouteManager.ETH_P_8021Q).isSuccess());
            assertTrue(manager.createVlanLink("eth0.0", 2, 0, RouteManager.ETH_P_8021Q).isFailure());
            assertTrue(manager.createVlanLink("eth0.5000", 2, 5000, RouteManager.ETH_P_8021Q).isFailure());

            // Veth pair (IFLA_LINKINFO -> IFLA_INFO_DATA -> VETH_INFO_PEER -> 16B ifinfomsg + IFLA_IFNAME)
            MemorySegment vethMsg = manager.buildCreateVethPairRequest("veth0", "veth1", arena).getOrThrow();
            var vethParsed = NetlinkMessageParser.parseMessages(vethMsg, vethMsg.byteSize()).getOrThrow().getFirst();
            var vethAttrs = NetlinkMessageParser.parseAttributes(
                vethParsed.payload().asSlice(16, vethParsed.payload().byteSize() - 16)
            ).getOrThrow();
            assertEquals("veth0", vethAttrs.get(0).asCString());
            var vethInfo = vethAttrs.get(1).parseNested().getOrThrow();
            assertEquals("veth", vethInfo.get(0).asCString());
            var vethData = vethInfo.get(1).parseNested().getOrThrow();
            assertTrue(vethData.getFirst().isNested());
            assertEquals(RouteManager.VETH_INFO_PEER, vethData.getFirst().maskedType());
            MemorySegment peerPayload = vethData.getFirst().value();
            var peerAttrs = NetlinkMessageParser.parseAttributes(
                peerPayload.asSlice(16, peerPayload.byteSize() - 16)
            ).getOrThrow();
            assertEquals("veth1", peerAttrs.getFirst().asCString());
            assertTrue(manager.createVethPair("veth0", "veth1").isSuccess());
            assertTrue(manager.createVethPair("veth0", " ").isFailure());

            // MAC, master, and netns PID/FD mutations
            byte[] mac = new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
            assertTrue(manager.setInterfaceMac(2, mac).isSuccess());
            assertTrue(manager.setInterfaceMac(2, new byte[] { 1, 2, 3 }).isFailure());
            assertTrue(manager.setInterfaceMaster(2, 5).isSuccess());
            assertTrue(manager.setInterfaceMaster(2, 0).isSuccess()); // detach
            assertTrue(manager.setInterfaceMaster(2, -1).isFailure());
            assertTrue(manager.setInterfaceNetNsPid(2, 1234).isSuccess());
            assertTrue(manager.setInterfaceNetNsPid(2, 0).isFailure());
            assertTrue(manager.setInterfaceNetNsFd(2, 9).isSuccess());
            assertTrue(manager.setInterfaceNetNsFd(2, -1).isFailure());
        }
    }

    @Test
    @DisplayName("should encode and decode Neighbors (ARP/NDP), Policy Rules, and TC Qdiscs/Filters")
    void shouldEncodeAndDecodeNeighborsPolicyRulesAndTc() {
        try (RouteManager manager = new RouteManager(null);
             Arena arena = Arena.ofConfined()) {

            // Neighbors (RTM_NEWNEIGH / RTM_DELNEIGH / RTM_GETNEIGH)
            byte[] mac = new byte[] { 0x02, 0x10, 0x20, 0x30, 0x40, 0x50 };
            assertTrue(manager.addNeighbor(2, "10.0.0.1", mac, RtNetlinkHeader.NUD_PERMANENT).isSuccess());
            assertTrue(manager.addNeighbor(2, "fe80::1", mac, RtNetlinkHeader.NUD_REACHABLE).isSuccess());
            assertTrue(manager.deleteNeighbor(2, "10.0.0.1").isSuccess());
            assertTrue(manager.addNeighbor(2, "not-an-ip", mac, RtNetlinkHeader.NUD_PERMANENT).isFailure());
            assertTrue(manager.addNeighbor(2, "10.0.0.1", new byte[] { 1, 2 }, RtNetlinkHeader.NUD_PERMANENT).isFailure());
            assertTrue(manager.listNeighbors(RtNetlinkHeader.AF_INET).getOrThrow().isEmpty());

            MemorySegment neighMsg = manager.buildAddNeighborRequest(
                2, "10.0.0.1", mac, RtNetlinkHeader.NUD_PERMANENT, arena
            ).getOrThrow();
            var neighs = RouteManager.parseNeighbors(neighMsg, neighMsg.byteSize()).getOrThrow();
            assertEquals(1, neighs.size());
            assertEquals(2, neighs.getFirst().ifIndex());
            assertEquals(RtNetlinkHeader.AF_INET, neighs.getFirst().family());
            assertEquals(RtNetlinkHeader.NUD_PERMANENT, neighs.getFirst().state());
            assertEquals("10.0.0.1", neighs.getFirst().ipAddress());
            assertArrayEquals(mac, neighs.getFirst().llAddress());

            // Policy routing rules (RTM_NEWRULE / RTM_DELRULE / RTM_GETRULE)
            RouteManager.PolicyRuleSpec ruleSpec = new RouteManager.PolicyRuleSpec(
                RtNetlinkHeader.AF_INET,
                1000,
                RtNetlinkHeader.FR_ACT_TO_TBL,
                500,
                "10.0.0.0",
                24,
                "192.168.0.0",
                16,
                "eth0",
                "eth1",
                0x10,
                0xFF
            );
            assertTrue(manager.addRule(ruleSpec).isSuccess());
            assertTrue(manager.deleteRule(ruleSpec).isSuccess());
            assertTrue(manager.listRules(RtNetlinkHeader.AF_INET).getOrThrow().isEmpty());
            assertTrue(manager.addRule(null).isFailure());

            MemorySegment ruleMsg = manager.buildAddRuleRequest(ruleSpec, arena).getOrThrow();
            var rules = RouteManager.parseRules(ruleMsg, ruleMsg.byteSize()).getOrThrow();
            assertEquals(1, rules.size());
            assertEquals(RtNetlinkHeader.AF_INET, rules.getFirst().family());
            assertEquals(1000, rules.getFirst().priority());
            assertEquals(RtNetlinkHeader.FR_ACT_TO_TBL, rules.getFirst().action());
            assertEquals(500, rules.getFirst().table());
            assertEquals("10.0.0.0", rules.getFirst().srcIp());
            assertEquals(24, rules.getFirst().srcPrefixLen());
            assertEquals("192.168.0.0", rules.getFirst().dstIp());
            assertEquals(16, rules.getFirst().dstPrefixLen());
            assertEquals("eth0", rules.getFirst().iifName());
            assertEquals("eth1", rules.getFirst().oifName());
            assertEquals(0x10, rules.getFirst().fwmark());
            assertEquals(0xFF, rules.getFirst().fwmask());

            // Explicit priority 0 encodes FRA_PRIORITY; null omits FRA_PRIORITY (auto); negative fails
            RouteManager.PolicyRuleSpec zeroPrioSpec = new RouteManager.PolicyRuleSpec(
                RtNetlinkHeader.AF_INET, 0, RtNetlinkHeader.FR_ACT_TO_TBL, 254,
                null, 0, null, 0, null, null, null, null
            );
            MemorySegment zeroPrioMsg = manager.buildAddRuleRequest(zeroPrioSpec, arena).getOrThrow();
            var zeroPrioAttrs = NetlinkMessageParser.parseAttributes(
                NetlinkMessageParser.parseMessages(zeroPrioMsg, zeroPrioMsg.byteSize()).getOrThrow()
                    .getFirst().payload().asSlice(RtNetlinkHeader.FIB_RULE_LAYOUT.byteSize())
            ).getOrThrow();
            assertTrue(zeroPrioAttrs.stream().anyMatch(
                a -> a.maskedType() == RouteManager.FRA_PRIORITY && a.asInt() == 0
            ));

            RouteManager.PolicyRuleSpec autoPrioSpec = new RouteManager.PolicyRuleSpec(
                RtNetlinkHeader.AF_INET, null, RtNetlinkHeader.FR_ACT_TO_TBL, 254,
                null, 0, null, 0, null, null, null, null
            );
            MemorySegment autoPrioMsg = manager.buildAddRuleRequest(autoPrioSpec, arena).getOrThrow();
            var autoPrioPayload = NetlinkMessageParser.parseMessages(autoPrioMsg, autoPrioMsg.byteSize()).getOrThrow()
                .getFirst().payload();
            assertEquals(RtNetlinkHeader.FIB_RULE_LAYOUT.byteSize(), autoPrioPayload.byteSize());

            RouteManager.PolicyRuleSpec negPrioSpec = new RouteManager.PolicyRuleSpec(
                RtNetlinkHeader.AF_INET, -1, RtNetlinkHeader.FR_ACT_TO_TBL, 254,
                null, 0, null, 0, null, null, null, null
            );
            assertTrue(manager.buildAddRuleRequest(negPrioSpec, arena).isFailure());

            // TC Qdiscs (RTM_NEWQDISC / RTM_DELQDISC / RTM_GETQDISC)
            int qdiscHandle = RtNetlinkHeader.tcMakeHandle(1, 0);
            assertTrue(manager.addQdisc(2, RtNetlinkHeader.TC_H_ROOT, qdiscHandle, "fq_codel", null).isSuccess());
            assertTrue(manager.deleteQdisc(2, RtNetlinkHeader.TC_H_ROOT, qdiscHandle, "fq_codel").isSuccess());
            assertTrue(manager.addQdisc(0, RtNetlinkHeader.TC_H_ROOT, qdiscHandle, "fq_codel", null).isFailure());
            assertTrue(manager.listQdiscs(2).getOrThrow().isEmpty());

            MemorySegment qdiscMsg = manager.buildAddQdiscRequest(
                2, RtNetlinkHeader.TC_H_ROOT, qdiscHandle, "clsact", null, arena
            ).getOrThrow();
            var qdiscs = RouteManager.parseQdiscs(qdiscMsg, qdiscMsg.byteSize()).getOrThrow();
            assertEquals(1, qdiscs.size());
            assertEquals(2, qdiscs.getFirst().ifIndex());
            assertEquals(qdiscHandle, qdiscs.getFirst().handle());
            assertEquals(RtNetlinkHeader.TC_H_ROOT, qdiscs.getFirst().parent());
            assertEquals("clsact", qdiscs.getFirst().kind());

            // TC Filters (RTM_NEWTFILTER / RTM_DELTFILTER / RTM_GETTFILTER)
            int ingressParent = RtNetlinkHeader.tcMakeHandle(0xFFFF, RtNetlinkHeader.TC_H_MIN_INGRESS);
            assertTrue(manager.addFilter(
                2, ingressParent, 1, 100, RouteManager.ETH_P_IP, "flower", opts -> opts.attrBeInt((short) 1, 42)
            ).isSuccess());
            assertTrue(manager.deleteFilter(2, ingressParent, 1, 100, RouteManager.ETH_P_IP, "flower").isSuccess());
            assertTrue(manager.addFilter(2, ingressParent, 1, 70000, RouteManager.ETH_P_IP, "flower", null).isFailure());
            assertTrue(manager.listFilters(2, ingressParent).getOrThrow().isEmpty());

            MemorySegment filterMsg = manager.buildAddFilterRequest(
                2, ingressParent, 1, 100, RouteManager.ETH_P_IP, "flower", opts -> opts.attrInt((short) 1, 9), arena
            ).getOrThrow();
            var filters = RouteManager.parseFilters(filterMsg, filterMsg.byteSize()).getOrThrow();
            assertEquals(1, filters.size());
            assertEquals(2, filters.getFirst().ifIndex());
            assertEquals(1, filters.getFirst().handle());
            assertEquals(ingressParent, filters.getFirst().parent());
            assertEquals(RtNetlinkHeader.tcMakeInfo(100, RouteManager.ETH_P_IP), filters.getFirst().info());
            assertEquals("flower", filters.getFirst().kind());
        }
    }

    @Test
    @DisplayName("should propagate nonzero NLMSG_DONE status and reject NLM_F_DUMP_INTR dumps")
    void shouldHandleNlmsgDoneErrorsAndDumpInterrupts() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment linkHdr = RtNetlinkHeader.linkToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, (short) 1, 2, RtNetlinkHeader.IFF_UP, 0
            ).getOrThrow();
            MemorySegment linkMsg = NetlinkMessageBuilder.create(RouteManager.RTM_NEWLINK)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .rawHeader(linkHdr)
                .attrString(RouteManager.IFLA_IFNAME, "eth0")
                .build(arena)
                .getOrThrow();

            // 1. Successful uninterrupted dump ending in NLMSG_DONE with 0 status
            MemorySegment zeroStatus = arena.allocate(4, 4);
            zeroStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            MemorySegment doneOk = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .rawHeader(zeroStatus)
                .build(arena)
                .getOrThrow();
            MemorySegment okDump = NetlinkMessageBuilder.concat(arena, List.of(linkMsg, doneOk)).getOrThrow();
            List<RouteManager.LinkInfo> okLinks = RouteManager.parseLinks(okDump, okDump.byteSize()).getOrThrow();
            assertEquals(1, okLinks.size());
            assertEquals("eth0", okLinks.getFirst().name());

            // 2. Successful uninterrupted dump ending in empty-payload NLMSG_DONE
            MemorySegment doneEmpty = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .build(arena)
                .getOrThrow();
            MemorySegment emptyDoneDump = NetlinkMessageBuilder.concat(arena, List.of(linkMsg, doneEmpty)).getOrThrow();
            assertEquals(1, RouteManager.parseLinks(emptyDoneDump, emptyDoneDump.byteSize()).getOrThrow().size());

            // 3. Nonzero NLMSG_DONE status must fail and propagate errno
            MemorySegment errStatus = arena.allocate(4, 4);
            errStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, -12);
            MemorySegment doneErr = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .rawHeader(errStatus)
                .build(arena)
                .getOrThrow();
            MemorySegment errDump = NetlinkMessageBuilder.concat(arena, List.of(linkMsg, doneErr)).getOrThrow();
            Result<List<RouteManager.LinkInfo>, String> errRes = RouteManager.parseLinks(errDump, errDump.byteSize());
            assertTrue(errRes.isFailure());
            if (errRes instanceof Result.Failure<List<RouteManager.LinkInfo>, String>(var msg)) {
                assertTrue(msg.contains("-12"), "Expected errno in failure message: " + msg);
            }

            // 4. NLM_F_DUMP_INTR on NLMSG_DONE must fail
            MemorySegment doneIntr = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags((short) (NetlinkMessageParser.NLM_F_MULTI | RouteManager.NLM_F_DUMP_INTR))
                .rawHeader(zeroStatus)
                .build(arena)
                .getOrThrow();
            MemorySegment intrDoneDump = NetlinkMessageBuilder.concat(arena, List.of(linkMsg, doneIntr)).getOrThrow();
            assertTrue(RouteManager.parseLinks(intrDoneDump, intrDoneDump.byteSize()).isFailure());

            // 5. NLM_F_DUMP_INTR on a data frame must fail
            MemorySegment intrLink = NetlinkMessageBuilder.create(RouteManager.RTM_NEWLINK)
                .flags((short) (NetlinkMessageParser.NLM_F_MULTI | RouteManager.NLM_F_DUMP_INTR))
                .rawHeader(linkHdr)
                .attrString(RouteManager.IFLA_IFNAME, "eth0")
                .build(arena)
                .getOrThrow();
            assertTrue(RouteManager.parseLinks(intrLink, intrLink.byteSize()).isFailure());
        }
    }

    @Test
    @DisplayName("should match dump datagrams by sequence and filter unrelated multicast notifications")
    void shouldDemultiplexDumpFramesBySequence() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment linkHdr = RtNetlinkHeader.linkToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, (short) 1, 2, RtNetlinkHeader.IFF_UP, 0
            ).getOrThrow();

            // Unrelated multicast notification (seq=0, non-multipart) must NOT match or terminate dump
            MemorySegment mcastNotif = NetlinkMessageBuilder.create(RouteManager.RTM_NEWLINK)
                .sequence(0)
                .rawHeader(linkHdr)
                .attrString(RouteManager.IFLA_IFNAME, "veth_mcast")
                .build(arena)
                .getOrThrow();
            var mcastMatch = RouteManager.inspectDumpDatagram(mcastNotif, mcastNotif.byteSize(), 42).getOrThrow();
            assertEquals(false, mcastMatch.hasMatching());
            assertTrue(mcastMatch.hasNonMatching());
            assertEquals(false, mcastMatch.finished());

            // Matching multipart frame (seq=42, NLM_F_MULTI) matches and does NOT terminate dump
            MemorySegment dumpChunk = NetlinkMessageBuilder.create(RouteManager.RTM_NEWLINK)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .sequence(42)
                .rawHeader(linkHdr)
                .attrString(RouteManager.IFLA_IFNAME, "eth0")
                .build(arena)
                .getOrThrow();
            var chunkMatch = RouteManager.inspectDumpDatagram(dumpChunk, dumpChunk.byteSize(), 42).getOrThrow();
            assertTrue(chunkMatch.hasMatching());
            assertEquals(false, chunkMatch.hasNonMatching());
            assertEquals(false, chunkMatch.finished());

            // Mixed datagram containing unrelated multicast (seq=0) + matching dump chunk (seq=42)
            MemorySegment mixed = NetlinkMessageBuilder.concat(arena, List.of(mcastNotif, dumpChunk)).getOrThrow();
            var mixedMatch = RouteManager.inspectDumpDatagram(mixed, mixed.byteSize(), 42).getOrThrow();
            assertTrue(mixedMatch.hasMatching());
            assertTrue(mixedMatch.hasNonMatching());
            assertEquals(false, mixedMatch.finished());

            MemorySegment filtered = RouteManager.filterDatagramBySequence(mixed, mixed.byteSize(), 42, arena);
            List<RouteManager.LinkInfo> links = RouteManager.parseLinks(filtered, filtered.byteSize()).getOrThrow();
            assertEquals(1, links.size());
            assertEquals("eth0", links.getFirst().name());

            // Matching NLMSG_DONE (seq=42) finishes dump
            MemorySegment zeroStatus = arena.allocate(4, 4);
            zeroStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            MemorySegment done42 = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .sequence(42)
                .rawHeader(zeroStatus)
                .build(arena)
                .getOrThrow();
            var doneMatch = RouteManager.inspectDumpDatagram(done42, done42.byteSize(), 42).getOrThrow();
            assertTrue(doneMatch.hasMatching());
            assertTrue(doneMatch.finished());

            // Unaligned heap byte[] segments decode cleanly across RouteManager parsers
            byte[] heapLink = new byte[(int) dumpChunk.byteSize() + 1];
            MemorySegment.copy(dumpChunk, java.lang.foreign.ValueLayout.JAVA_BYTE, 0L, heapLink, 1, (int) dumpChunk.byteSize());
            MemorySegment unalignedLink = MemorySegment.ofArray(heapLink).asSlice(1L, dumpChunk.byteSize());
            assertEquals("eth0", RouteManager.parseLinks(unalignedLink, unalignedLink.byteSize()).getOrThrow().getFirst().name());
        }
    }

    @Test
    @DisplayName("should serialize concurrent dump and mutation exchanges so ACKs cannot be stolen")
    void shouldSerializeConcurrentDumpAndMutationExchanges() throws Throwable {
        java.lang.foreign.Linker linker = java.lang.foreign.Linker.nativeLinker();
        MemorySegment sym = linker.defaultLookup().find("socketpair").orElseThrow();
        java.lang.invoke.MethodHandle socketpair = linker.downcallHandle(
            sym,
            java.lang.foreign.FunctionDescriptor.of(
                java.lang.foreign.ValueLayout.JAVA_INT,
                java.lang.foreign.ValueLayout.JAVA_INT,
                java.lang.foreign.ValueLayout.JAVA_INT,
                java.lang.foreign.ValueLayout.JAVA_INT,
                java.lang.foreign.ValueLayout.ADDRESS
            )
        );
        int fd0;
        int fd1;
        try (Arena pairArena = Arena.ofConfined()) {
            MemorySegment fds = pairArena.allocate(java.lang.foreign.ValueLayout.JAVA_INT, 2);
            assertEquals(0, (int) socketpair.invokeExact(1, 2, 0, fds));
            fd0 = fds.getAtIndex(java.lang.foreign.ValueLayout.JAVA_INT, 0);
            fd1 = fds.getAtIndex(java.lang.foreign.ValueLayout.JAVA_INT, 1);
        }

        java.lang.reflect.Constructor<com.network.netlink.core.NetlinkSocket> sockCtor =
            com.network.netlink.core.NetlinkSocket.class.getDeclaredConstructor(int.class, int.class, boolean.class);
        sockCtor.setAccessible(true);

        try (com.network.netlink.core.NetlinkSocket peer = sockCtor.newInstance(fd0, 4096, false);
             com.network.netlink.core.NetlinkSocket local = sockCtor.newInstance(fd1, 4096, false);
             RouteManager manager = new RouteManager(local);
             Arena arena = Arena.ofConfined()) {

            var dumpResult = new java.util.concurrent.atomic.AtomicReference<Result<List<RouteManager.RouteInfo>, String>>();
            var mutResult = new java.util.concurrent.atomic.AtomicReference<Result<Void, String>>();

            Thread dumpThread = Thread.ofPlatform().start(() -> dumpResult.set(manager.listRoutes(RtNetlinkHeader.AF_INET)));
            com.network.netlink.core.NetlinkSocket.ReceivedDatagram dumpReqDg = peer.receive(2000).getOrThrow();
            assertTrue(!dumpReqDg.isEmpty());
            int dumpSeq = NetlinkMessageParser.parseMessages(dumpReqDg.data(), dumpReqDg.bytesRead())
                .getOrThrow().getFirst().sequence();

            // Launch concurrent setInterfaceUp while dump is awaiting replies
            Thread mutThread = Thread.ofPlatform().start(() -> mutResult.set(manager.setInterfaceUp(2, true)));
            Thread.sleep(30);
            // Mutation must wait for dump exchange to finish before transmitting
            assertTrue(peer.receiveNonBlocking().getOrThrow().isEmpty());

            // Complete dump with NLMSG_DONE
            MemorySegment zeroStatus = arena.allocate(4, 4);
            zeroStatus.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            MemorySegment doneMsg = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .flags(NetlinkMessageParser.NLM_F_MULTI)
                .sequence(dumpSeq)
                .rawHeader(zeroStatus)
                .build(arena).getOrThrow();
            assertTrue(peer.send(doneMsg).isSuccess());
            dumpThread.join(2000);
            assertTrue(dumpResult.get() != null && dumpResult.get().isSuccess(), () -> "Dump failed: " + dumpResult.get());

            // Now mutation transmits and receives its ACK cleanly
            com.network.netlink.core.NetlinkSocket.ReceivedDatagram mutReqDg = peer.receive(2000).getOrThrow();
            assertTrue(!mutReqDg.isEmpty());
            int mutSeq = NetlinkMessageParser.parseMessages(mutReqDg.data(), mutReqDg.bytesRead())
                .getOrThrow().getFirst().sequence();
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 12L, mutSeq);
            MemorySegment ackMsg = NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .sequence(mutSeq)
                .rawHeader(ackPayload)
                .build(arena).getOrThrow();
            assertTrue(peer.send(ackMsg).isSuccess());
            mutThread.join(2000);
            assertTrue(mutResult.get() != null && mutResult.get().isSuccess(), () -> "Mutation failed: " + mutResult.get());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live NETLINK_ROUTE socket on Linux")
    void shouldOpenLiveRouteManagerOnLinux() {
        Result<RouteManager, String> openRes = RouteManager.open();
        assertTrue(openRes.isSuccess(), () -> "NETLINK_ROUTE failed: " + openRes);
        try (RouteManager manager = openRes.getOrThrow();
             Arena arena = Arena.ofConfined()) {
            assertTrue(manager.buildSetInterfaceUpRequest(1, true, arena).isSuccess());
            assertTrue(manager.listLinks().isSuccess());
            assertTrue(manager.listRoutes(RtNetlinkHeader.AF_INET).isSuccess());
        }
    }
}
