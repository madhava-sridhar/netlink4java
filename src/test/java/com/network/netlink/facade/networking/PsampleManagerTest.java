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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.reflect.Constructor;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PsampleManagerTest {

    private static GenericNetlinkManager newOfflineGenl(GenlFamilySpec spec) throws Exception {
        Constructor<GenericNetlinkManager> ctor =
            GenericNetlinkManager.class.getDeclaredConstructor(GenlFamilySpec.class, NetlinkSocket.class);
        ctor.setAccessible(true);
        return ctor.newInstance(spec, null);
    }

    @Test
    @DisplayName("should fail open cleanly on invalid family ID")
    void shouldFailOnInvalidFamilyId() {
        assertTrue(PsampleManager.open((short) 0, (byte) 1, Map.of()).isFailure());
        assertTrue(PsampleManager.open((short) -1, (byte) 1, Map.of()).isFailure());
    }

    @Test
    @DisplayName("should build sample group requests and parse psample packet attributes")
    void shouldBuildGroupRequestAndParseSampleAttributes() throws Exception {
        GenlFamilySpec spec = new GenlFamilySpec(
            PsampleManager.FAMILY_NAME,
            (short) 28,
            (byte) 1,
            Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
        );
        try (PsampleManager manager = new PsampleManager(newOfflineGenl(spec));
             Arena arena = Arena.ofConfined()) {

            assertTrue(manager.buildGetSampleGroup(-1, arena).isFailure());

            MemorySegment groupReq = manager.buildGetSampleGroup(7, arena).getOrThrow();
            var parsedReq = NetlinkMessageParser.parseMessages(groupReq, groupReq.byteSize()).getOrThrow().getFirst();
            assertEquals((short) 28, parsedReq.type());
            assertEquals(PsampleManager.PSAMPLE_CMD_GET_GROUP, (byte) NetlinkLayouts.GENL_CMD.get(parsedReq.payload()));

            List<NetlinkMessageParser.TlvAttribute> reqAttrs = manager.parseSampleAttributes(parsedReq).getOrThrow();
            assertEquals(1, reqAttrs.size());
            assertEquals(PsampleManager.PSAMPLE_ATTR_SAMPLE_GROUP, reqAttrs.getFirst().type());
            assertEquals(7, reqAttrs.getFirst().asInt());

            // Simulate incoming sampled packet notification
            byte[] packetBytes = new byte[] { 0x45, 0x00, 0x00, 0x3c };
            MemorySegment sampleMsg = NetlinkMessageBuilder.create((short) 28)
                .genericHeader(PsampleManager.PSAMPLE_CMD_SAMPLE, (byte) 1, (short) 0)
                .attrInt(PsampleManager.PSAMPLE_ATTR_IIFINDEX, 2)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_GROUP, 7)
                .attrInt(PsampleManager.PSAMPLE_ATTR_SAMPLE_RATE, 100)
                .attrBytes(PsampleManager.PSAMPLE_ATTR_DATA, packetBytes)
                .build(arena)
                .getOrThrow();

            var parsedSample = NetlinkMessageParser.parseMessages(sampleMsg, sampleMsg.byteSize())
                .getOrThrow().getFirst();
            List<NetlinkMessageParser.TlvAttribute> sampleAttrs =
                manager.parseSampleAttributes(parsedSample).getOrThrow();
            assertEquals(4, sampleAttrs.size());
            assertEquals(2, sampleAttrs.get(0).asInt());
            assertEquals(7, sampleAttrs.get(1).asInt());
            assertEquals(100, sampleAttrs.get(2).asInt());
            assertArrayEquals(packetBytes, sampleAttrs.get(3).asBytes());

            // Streaming zero-list attribute visitor
            var streamedCount = new int[] { 0 };
            assertTrue(manager.forEachSampleAttribute(parsedSample.payload(), (t, v) -> {
                streamedCount[0]++;
                return true;
            }).isSuccess());
            assertEquals(4, streamedCount[0]);

            // Subscription with offline null socket fails cleanly
            assertTrue(manager.subscribePacketSamples().isFailure());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live PsampleManager socket on Linux")
    void shouldOpenLivePsampleManagerOnLinux() {
        Result<PsampleManager, String> openRes = PsampleManager.open(
            (short) 28,
            (byte) 1,
            Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
        );
        assertTrue(openRes.isSuccess(), () -> "psample open failed: " + openRes);
        try (PsampleManager manager = openRes.getOrThrow()) {
            assertTrue(manager.buildGetSampleGroup(0, Arena.ofAuto()).isSuccess());
        }
    }
}
