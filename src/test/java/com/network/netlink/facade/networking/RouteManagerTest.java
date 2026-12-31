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
            assertTrue(manager.deleteIpAddress(2, "192.168.1.10", 24).isSuccess());
            assertTrue(manager.listAddresses(RtNetlinkHeader.AF_INET).getOrThrow().isEmpty());

            // Non-blocking literal parsing rejects hostnames, invalid prefixes, and blank strings
            assertTrue(manager.addIpAddress(2, "localhost", 24).isFailure());
            assertTrue(manager.addIpAddress(2, "not.a.valid.ip.address.invalid", 24).isFailure());
            assertTrue(manager.addIpAddress(2, "192.168.1.10", 33).isFailure());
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
