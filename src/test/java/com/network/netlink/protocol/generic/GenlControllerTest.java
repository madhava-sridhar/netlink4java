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
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GenlControllerTest {

    private static GenlController newOfflineController() {
        GenlFamilySpec spec = new GenlFamilySpec(
            GenlController.CTRL_FAMILY_NAME,
            GenlController.GENL_ID_CTRL,
            (byte) 1,
            Map.of()
        );
        return new GenlController(new GenericNetlinkManager(spec, null));
    }

    @Test
    @DisplayName("should build CTRL_CMD_GETFAMILY request and validate inputs")
    void shouldBuildGetFamilyRequest() {
        try (GenlController controller = newOfflineController();
             Arena arena = Arena.ofConfined()) {

            assertTrue(controller.buildGetFamilyRequest(null, arena).isFailure());
            assertTrue(controller.buildGetFamilyRequest("   ", arena).isFailure());
            assertTrue(controller.buildGetFamilyRequest("TASKSTATS", null).isFailure());

            Result<MemorySegment, String> reqRes = controller.buildGetFamilyRequest(" TASKSTATS ", arena);
            assertTrue(reqRes.isSuccess());

            MemorySegment msg = reqRes.getOrThrow();
            var parsed = NetlinkMessageParser.parseMessages(msg, msg.byteSize()).getOrThrow();
            assertEquals(1, parsed.size());
            assertEquals(GenlController.GENL_ID_CTRL, parsed.getFirst().type());
            assertEquals((short) (GenlController.NLM_F_REQUEST | GenlController.NLM_F_ACK),
                parsed.getFirst().flags());

            MemorySegment payload = parsed.getFirst().payload();
            assertEquals(GenlController.CTRL_CMD_GETFAMILY, (byte) NetlinkLayouts.GENL_CMD.get(payload));

            var attrs = NetlinkMessageParser.parseAttributes(
                payload.asSlice(NetlinkLayouts.GENL_HDRLEN, payload.byteSize() - NetlinkLayouts.GENL_HDRLEN)
            ).getOrThrow();
            assertEquals(1, attrs.size());
            assertEquals(GenlController.CTRL_ATTR_FAMILY_NAME, attrs.getFirst().type());
            assertEquals("TASKSTATS", attrs.getFirst().asCString());
        }
    }

    @Test
    @DisplayName("should parse and cache resolved family ID and reject errors or missing IDs")
    void shouldParseAndCacheFamilyIdResponse() {
        try (GenlController controller = newOfflineController();
             Arena arena = Arena.ofConfined()) {

            assertTrue(controller.cachedFamilyId("TASKSTATS").isFailure());
            assertTrue(controller.cachedFamilyId(" ").isFailure());

            MemorySegment validResp = NetlinkMessageBuilder.create(GenlController.GENL_ID_CTRL)
                .sequence(1)
                .genericHeader((byte) 1, (byte) 1, (short) 0)
                .attrString(GenlController.CTRL_ATTR_FAMILY_NAME, "TASKSTATS")
                .attrShort(GenlController.CTRL_ATTR_FAMILY_ID, (short) 29)
                .build(arena)
                .getOrThrow();

            Result<Short, String> idRes =
                controller.parseFamilyIdResponse("TASKSTATS", validResp, validResp.byteSize());
            assertTrue(idRes.isSuccess());
            assertEquals((short) 29, idRes.getOrThrow());
            assertEquals((short) 29, controller.cachedFamilyId("TASKSTATS").getOrThrow());

            // Manual caching validation
            controller.cacheFamilyId("nl80211", (short) 31);
            assertEquals((short) 31, controller.cachedFamilyId("nl80211").getOrThrow());
            controller.cacheFamilyId("invalid", (short) 0);
            assertTrue(controller.cachedFamilyId("invalid").isFailure());

            // Error response handling
            MemorySegment errPayload = arena.allocate(20, 4);
            errPayload.set(ValueLayout.JAVA_INT, 0, -2);
            MemorySegment errResp = NetlinkMessageBuilder.create(NetlinkLayouts.NLMSG_ERROR)
                .rawHeader(errPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(controller.parseFamilyIdResponse("TASKSTATS", errResp, errResp.byteSize()).isFailure());

            // Missing CTRL_ATTR_FAMILY_ID
            MemorySegment missingIdResp = NetlinkMessageBuilder.create(GenlController.GENL_ID_CTRL)
                .genericHeader((byte) 1, (byte) 1, (short) 0)
                .attrString(GenlController.CTRL_ATTR_FAMILY_NAME, "TASKSTATS")
                .build(arena)
                .getOrThrow();
            assertTrue(controller.parseFamilyIdResponse("TASKSTATS", missingIdResp, missingIdResp.byteSize()).isFailure());

            // Non-positive family ID
            MemorySegment zeroIdResp = NetlinkMessageBuilder.create(GenlController.GENL_ID_CTRL)
                .genericHeader((byte) 1, (byte) 1, (short) 0)
                .attrShort(GenlController.CTRL_ATTR_FAMILY_ID, (short) 0)
                .build(arena)
                .getOrThrow();
            assertTrue(controller.parseFamilyIdResponse("TASKSTATS", zeroIdResp, zeroIdResp.byteSize()).isFailure());

            // Blank family name
            assertTrue(controller.parseFamilyIdResponse(" ", validResp, validResp.byteSize()).isFailure());
        }
    }

    @Test
    @DisplayName("should enforce bounded lock-free familyCache and clear cache on close")
    void shouldBoundAndClearFamilyCache() {
        GenlFamilySpec spec = new GenlFamilySpec(GenlController.CTRL_FAMILY_NAME, GenlController.GENL_ID_CTRL, (byte) 1, Map.of());
        GenlController controller = new GenlController(new GenericNetlinkManager(spec, null), 2);

        controller.cacheFamilyId("fam1", (short) 20);
        controller.cacheFamilyId("fam2", (short) 21);
        assertEquals((short) 20, controller.cachedFamilyId("fam1").getOrThrow());
        controller.cacheFamilyId("fam3", (short) 22);

        assertTrue(controller.cachedFamilyId("fam2").isSuccess());
        assertTrue(controller.cachedFamilyId("fam3").isSuccess());
        assertTrue(controller.cachedFamilyId("fam1").isFailure(), "Oldest entry fam1 must be evicted");

        controller.close();
        assertTrue(controller.cachedFamilyId("fam2").isFailure(), "Cache must be cleared on close");
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live NETLINK_GENERIC controller socket on Linux")
    void shouldOpenLiveControllerOnLinux() {
        Result<GenlController, String> openRes = GenlController.open();
        assertTrue(openRes.isSuccess(), () -> "NETLINK_GENERIC failed: " + openRes);
        try (GenlController controller = openRes.getOrThrow()) {
            assertTrue(controller.getFileDescriptor() >= 0);
        }
    }
}
