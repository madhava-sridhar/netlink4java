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

package com.network.netlink.protocol.generic;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GenericNetlinkManagerTest {

    @Test
    @DisplayName("should fail when opening with null GenlFamilySpec")
    void shouldFailOnNullSpec() {
        assertTrue(GenericNetlinkManager.open(null).isFailure());
    }

    @Test
    @DisplayName("should build commands, increment sequence numbers, and extract TLV attributes")
    void shouldBuildCommandsAndExtractAttributes() {
        GenlFamilySpec spec = new GenlFamilySpec("ethtool", (short) 25, (byte) 1, Map.of("monitor", 3));
        try (GenericNetlinkManager manager = new GenericNetlinkManager(spec, null);
             Arena arena = Arena.ofConfined()) {

            assertSame(spec, manager.spec());
            assertEquals(-1, manager.getFileDescriptor());

            assertTrue(manager.buildCommand((byte) 7, (short) 0, null, null).isFailure());
            assertTrue(manager.extractAttributes(null).isFailure());

            Result<MemorySegment, String> cmd1Res = manager.buildCommand(
                (byte) 7,
                GenericNetlinkManager.NLM_F_DUMP,
                builder -> builder.attrInt((short) 1, 42).attrString((short) 2, "eth0"),
                arena
            );
            assertTrue(cmd1Res.isSuccess());
            MemorySegment msg1 = cmd1Res.getOrThrow();

            List<NetlinkMessageParser.ParsedMessage> parsed =
                manager.parseStream(msg1, msg1.byteSize()).getOrThrow();
            assertEquals(1, parsed.size());

            NetlinkMessageParser.ParsedMessage first = parsed.getFirst();
            assertEquals((short) 25, first.type());
            assertEquals((short) (GenericNetlinkManager.NLM_F_REQUEST
                | GenericNetlinkManager.NLM_F_ACK
                | GenericNetlinkManager.NLM_F_DUMP), first.flags());
            assertEquals(1, first.sequence());
            assertEquals((byte) 7, (byte) NetlinkLayouts.GENL_CMD.get(first.payload()));
            assertEquals((byte) 1, (byte) NetlinkLayouts.GENL_VERSION.get(first.payload()));

            List<NetlinkMessageParser.TlvAttribute> attrs = manager.extractAttributes(first).getOrThrow();
            assertEquals(2, attrs.size());
            assertEquals(42, attrs.get(0).asInt());
            assertEquals("eth0", attrs.get(1).asCString());

            // Second command with no attributes increments sequence and returns empty attribute list
            MemorySegment msg2 = manager.buildCommand((byte) 4, (short) 0, null, arena).getOrThrow();
            NetlinkMessageParser.ParsedMessage second =
                manager.parseStream(msg2, msg2.byteSize()).getOrThrow().getFirst();
            assertEquals(2, second.sequence());
            assertTrue(manager.extractAttributes(second).getOrThrow().isEmpty());

            // Unknown multicast group fails cleanly before touching socket
            assertTrue(manager.subscribedGroups().isEmpty());
            assertTrue(manager.subscribeGroup("nonexistent").isFailure());
            assertTrue(manager.subscribeGroup("monitor").isFailure());
            assertTrue(manager.unsubscribeGroupId(3).isFailure());

            // Non-capturing convenience overloads
            MemorySegment noAttrMsg = manager.buildCommand((byte) 1, (short) 0, arena).getOrThrow();
            assertEquals(20L, noAttrMsg.byteSize());
            MemorySegment intAttrMsg = manager.buildCommandWithIntAttr((byte) 2, (short) 0, (short) 1, 77, arena).getOrThrow();
            var intParsed = manager.parseStream(intAttrMsg, intAttrMsg.byteSize()).getOrThrow().getFirst();
            assertEquals(77, manager.extractAttributes(intParsed).getOrThrow().getFirst().asInt());
            MemorySegment strAttrMsg = manager.buildCommandWithStringAttr((byte) 3, (short) 0, (short) 2, "eth1", arena).getOrThrow();
            var strParsed = manager.parseStream(strAttrMsg, strAttrMsg.byteSize()).getOrThrow().getFirst();
            assertEquals("eth1", manager.extractAttributes(strParsed).getOrThrow().getFirst().asCString());

            // Zero-allocation buildCommandInto overloads on a reusable buffer
            MemorySegment reusableBuf = arena.allocate(256L, NetlinkLayouts.NLMSG_ALIGNTO);
            assertTrue(manager.buildCommandInto((byte) 1, (short) 0, null).isFailure());
            MemorySegment intoNoAttr = manager.buildCommandInto((byte) 1, (short) 0, reusableBuf).getOrThrow();
            assertEquals(20L, intoNoAttr.byteSize());
            assertEquals(reusableBuf.address(), intoNoAttr.address());

            MemorySegment intoInt = manager.buildCommandWithIntAttrInto((byte) 2, (short) 0, (short) 1, 88, reusableBuf).getOrThrow();
            var intoIntParsed = manager.parseStream(intoInt, intoInt.byteSize()).getOrThrow().getFirst();
            assertEquals(88, manager.extractAttributes(intoIntParsed).getOrThrow().getFirst().asInt());

            MemorySegment intoStr = manager.buildCommandWithStringAttrInto((byte) 3, (short) 0, (short) 2, "eth2", reusableBuf).getOrThrow();
            var intoStrParsed = manager.parseStream(intoStr, intoStr.byteSize()).getOrThrow().getFirst();
            assertEquals("eth2", manager.extractAttributes(intoStrParsed).getOrThrow().getFirst().asCString());

            // Non-ASCII UTF-8 string path and buffer-too-small validation
            MemorySegment intoUtf8 = manager.buildCommandWithStringAttrInto((byte) 3, (short) 0, (short) 2, "eth-é", reusableBuf).getOrThrow();
            var intoUtf8Parsed = manager.parseStream(intoUtf8, intoUtf8.byteSize()).getOrThrow().getFirst();
            assertEquals("eth-é", manager.extractAttributes(intoUtf8Parsed).getOrThrow().getFirst().asCString());
            assertTrue(manager.buildCommandInto((byte) 1, (short) 0, arena.allocate(8L, 4)).isFailure());
            assertEquals(null, manager.socket());

            MemorySegment intoCustom = manager.buildCommandInto(
                (byte) 4,
                GenericNetlinkManager.NLM_F_DUMP,
                b -> b.attrInt((short) 1, 99),
                reusableBuf
            ).getOrThrow();
            var intoCustomParsed = manager.parseStream(intoCustom, intoCustom.byteSize()).getOrThrow().getFirst();
            assertEquals(99, manager.extractAttributes(intoCustomParsed).getOrThrow().getFirst().asInt());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live GenericNetlinkManager socket on Linux")
    void shouldOpenLiveGenericNetlinkManagerOnLinux() {
        GenlFamilySpec spec = new GenlFamilySpec("nlctrl", (short) 16, (byte) 1, Map.of("notify", 1));
        Result<GenericNetlinkManager, String> openRes = GenericNetlinkManager.open(spec);
        assertTrue(openRes.isSuccess(), () -> "NETLINK_GENERIC open failed: " + openRes);
        try (GenericNetlinkManager manager = openRes.getOrThrow()) {
            assertTrue(manager.getFileDescriptor() >= 0);
            assertTrue(manager.subscribeGroupId(-1).isFailure());
        }
    }
}
