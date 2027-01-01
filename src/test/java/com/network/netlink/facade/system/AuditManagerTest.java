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

package com.network.netlink.facade.system;

import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditManagerTest {

    @Test
    @DisplayName("should round-trip AuditStatus to and from MemorySegment")
    void shouldRoundTripAuditStatus() {
        try (Arena arena = Arena.ofConfined()) {
            AuditManager.AuditStatus original = new AuditManager.AuditStatus(
                AuditManager.AUDIT_STATUS_ENABLED | AuditManager.AUDIT_STATUS_PID,
                1,
                2,
                12345,
                100,
                8192
            );

            MemorySegment seg = original.toSegment(arena);
            assertEquals(24L, seg.byteSize());

            AuditManager.AuditStatus decoded = AuditManager.AuditStatus.fromSegment(seg);
            assertEquals(original, decoded);
        }
    }

    @Test
    @DisplayName("should build AUDIT_GET, AUDIT_SET, and user audit Netlink messages")
    void shouldBuildAuditRequestsAndParseStream() {
        try (AuditManager manager = new AuditManager(null);
             Arena arena = Arena.ofConfined()) {

            // AUDIT_GET
            Result<MemorySegment, String> getRes = manager.buildGetStatusRequest(arena);
            assertTrue(getRes.isSuccess());
            MemorySegment getMsg = getRes.getOrThrow();
            List<NetlinkMessageParser.ParsedMessage> parsedGet =
                manager.parseIncomingStream(getMsg, getMsg.byteSize()).getOrThrow();
            assertEquals(1, parsedGet.size());
            assertEquals(AuditManager.AUDIT_GET, parsedGet.getFirst().type());
            assertEquals(1, parsedGet.getFirst().sequence());

            // AUDIT_SET
            assertTrue(manager.buildSetStatusRequest(null, arena).isFailure());
            AuditManager.AuditStatus status = new AuditManager.AuditStatus(
                AuditManager.AUDIT_STATUS_ENABLED, 1, 0, 0, 0, 64
            );
            Result<MemorySegment, String> setRes = manager.buildSetStatusRequest(status, arena);
            assertTrue(setRes.isSuccess());
            var parsedSet = manager.parseIncomingStream(setRes.getOrThrow(), setRes.getOrThrow().byteSize())
                .getOrThrow();
            assertEquals(AuditManager.AUDIT_SET, parsedSet.getFirst().type());
            assertEquals(status, AuditManager.AuditStatus.fromSegment(parsedSet.getFirst().payload()));

            // User audit message validation & encoding
            assertTrue(manager.buildUserAuditMessage(AuditManager.AUDIT_USER, null, arena).isFailure());
            assertTrue(manager.buildUserAuditMessage(AuditManager.AUDIT_USER, "  ", arena).isFailure());
            assertTrue(manager.buildUserAuditMessage((short) 999, "bad type", arena).isFailure());

            Result<MemorySegment, String> userRes =
                manager.buildUserAuditMessage(AuditManager.AUDIT_FIRST_USER_MSG, "login=ok", arena);
            assertTrue(userRes.isSuccess());
            var parsedUser = manager.parseIncomingStream(userRes.getOrThrow(), userRes.getOrThrow().byteSize())
                .getOrThrow();
            assertEquals(AuditManager.AUDIT_FIRST_USER_MSG, parsedUser.getFirst().type());
            byte[] payloadBytes = parsedUser.getFirst().payload().toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
            String decoded = new String(payloadBytes, 0, "login=ok".length(), StandardCharsets.UTF_8);
            assertEquals("login=ok", decoded);

            // Reject out-of-range user audit type (1050 is not in 1005 / 1100..1199 / 2100..2999)
            assertTrue(manager.buildUserAuditMessage((short) 1050, "invalid", arena).isFailure());

            // Event stream decoder
            var events = manager.parseEvents(userRes.getOrThrow(), userRes.getOrThrow().byteSize()).getOrThrow();
            assertEquals(1, events.size());
            assertEquals("login=ok", events.getFirst().text());

            // Convenience status builders
            assertTrue(manager.buildEnableRequest(true, arena).isSuccess());
            assertTrue(manager.buildRegisterDaemonPidRequest(1234, arena).isSuccess());
            assertTrue(manager.buildSetRateLimitRequest(500, arena).isSuccess());
            assertTrue(manager.buildSetBacklogLimitRequest(8192, arena).isSuccess());
            assertTrue(manager.buildGetSignalInfoRequest(arena).isSuccess());

            // Extended 44-byte AuditStatus decode
            MemorySegment extStatusSeg = arena.allocate(AuditManager.ExtendedAuditStatus.FULL_BYTE_SIZE, 4);
            var extExpected = new AuditManager.ExtendedAuditStatus(
                AuditManager.AUDIT_STATUS_ENABLED, 1, AuditManager.AUDIT_FAIL_PRINTK,
                999, 100, 8192, 5, 12, 0x3, 60000, 15
            );
            extExpected.writeTo(extStatusSeg, 0L);
            MemorySegment extReply = com.network.netlink.buffer.NetlinkMessageBuilder.create(AuditManager.AUDIT_GET)
                .rawHeader(extStatusSeg)
                .build(arena).getOrThrow();
            assertEquals(extExpected, manager.parseStatusReply(extReply, extReply.byteSize()).getOrThrow());

            // Audit features round-trip
            assertTrue(manager.buildGetFeaturesRequest(arena).isSuccess());
            var features = new AuditManager.AuditFeatures(AuditManager.AUDIT_FEATURE_VERSION, 0x1, 0x1, 0x0);
            MemorySegment setFeat = manager.buildSetFeaturesRequest(features, arena).getOrThrow();
            var parsedFeatMsg = manager.parseIncomingStream(setFeat, setFeat.byteSize()).getOrThrow().getFirst();
            assertEquals(AuditManager.AUDIT_SET_FEATURE, parsedFeatMsg.type());
            assertEquals(features, AuditManager.AuditFeatures.fromSegment(parsedFeatMsg.payload()).getOrThrow());

            // Audit rule comparison operator constants match <linux/audit.h>
            assertEquals(0x40000000, AuditManager.AUDIT_EQUAL);
            assertEquals(0x30000000, AuditManager.AUDIT_NOT_EQUAL);
            assertEquals(0x20000000, AuditManager.AUDIT_GREATER_THAN);
            assertEquals(0x10000000, AuditManager.AUDIT_LESS_THAN);

            // Audit rules (AUDIT_ADD_RULE / AUDIT_DEL_RULE / AUDIT_LIST_RULES) round-trip
            assertTrue(manager.buildListRulesRequest(arena).isSuccess());
            byte[] keyBytes = "exec_monitor".getBytes(StandardCharsets.UTF_8);
            var rule = new AuditManager.AuditRuleData(
                AuditManager.AUDIT_FILTER_EXIT,
                AuditManager.AUDIT_ALWAYS,
                null,
                new int[] { AuditManager.AUDIT_UID, AuditManager.AUDIT_FILTERKEY },
                new int[] { 0, keyBytes.length },
                new int[] { AuditManager.AUDIT_EQUAL, AuditManager.AUDIT_EQUAL },
                keyBytes
            ).withSyscall(59); // execve on x86_64
            assertTrue(rule.matchesSyscall(59));

            MemorySegment addRuleMsg = manager.buildAddRuleRequest(rule, arena).getOrThrow();
            MemorySegment delRuleMsg = manager.buildDeleteRuleRequest(rule, arena).getOrThrow();
            assertEquals(AuditManager.AUDIT_DEL_RULE,
                manager.parseIncomingStream(delRuleMsg, delRuleMsg.byteSize()).getOrThrow().getFirst().type());

            // Verify rule decoding via AUDIT_LIST_RULES message
            MemorySegment rulePayload = arena.allocate(rule.byteSize(), 4);
            rule.writeTo(rulePayload, 0L);
            MemorySegment listRuleReply = com.network.netlink.buffer.NetlinkMessageBuilder.create(AuditManager.AUDIT_LIST_RULES)
                .sequence(42)
                .rawHeader(rulePayload)
                .build(arena).getOrThrow();
            var decodedRules = manager.parseRulesReply(listRuleReply, listRuleReply.byteSize(), 42).getOrThrow();
            assertEquals(1, decodedRules.size());
            assertTrue(decodedRules.getFirst().matchesSyscall(59));
            assertEquals(2, decodedRules.getFirst().fields().length);
            assertEquals("exec_monitor", new String(decodedRules.getFirst().stringBuf(), StandardCharsets.UTF_8));
            assertTrue(addRuleMsg.byteSize() > AuditManager.AuditRuleData.HEADER_BYTE_SIZE);

            // parseRulesReply skips AUDIT_LIST_RULES with a different sequence
            assertTrue(manager.parseRulesReply(listRuleReply, listRuleReply.byteSize(), 99).getOrThrow().isEmpty());

            // listRules completes ONLY on NLMSG_DONE matching expected sequence (never on standalone ACK or wrong seq)
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 12L, 42);
            MemorySegment ackMsg = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .sequence(42)
                .rawHeader(ackPayload)
                .build(arena).getOrThrow();
            assertEquals(false, AuditManager.containsMatchingDone(ackMsg, ackMsg.byteSize(), 42));
            assertEquals(false, AuditManager.containsMatchingDone(listRuleReply, listRuleReply.byteSize(), 42));

            MemorySegment doneWrongSeq = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .sequence(99)
                .build(arena).getOrThrow();
            assertEquals(false, AuditManager.containsMatchingDone(doneWrongSeq, doneWrongSeq.byteSize(), 42));

            MemorySegment doneMatchingSeq = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .sequence(42)
                .build(arena).getOrThrow();
            assertTrue(AuditManager.containsMatchingDone(doneMatchingSeq, doneMatchingSeq.byteSize(), 42));

            // Offline multicast helpers fail cleanly
            assertTrue(manager.subscribeReadLog().isFailure());
            assertTrue(manager.unsubscribeReadLog().isFailure());
        }
    }

    @Test
    @DisplayName("should decode unicast kauditd records, multicast records, ACKs, and control replies in parseEvents")
    void shouldDecodeUnicastAndStandardAuditEvents() {
        try (AuditManager manager = new AuditManager(null);
             Arena arena = Arena.ofConfined()) {

            // 1. Legacy unicast kauditd record: nlmsg_len == payload length (short < 16 bytes)
            byte[] shortPayload = "pid=42".getBytes(StandardCharsets.UTF_8);
            MemorySegment unicastShort = arena.allocate(16 + shortPayload.length, 4);
            unicastShort.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, shortPayload.length);
            unicastShort.set(java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED, 4L, AuditManager.AUDIT_SYSCALL);
            unicastShort.set(java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED, 6L, (short) 0);
            unicastShort.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 8L, 7);
            unicastShort.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 12L, 0);
            MemorySegment.copy(shortPayload, 0, unicastShort, java.lang.foreign.ValueLayout.JAVA_BYTE, 16L, shortPayload.length);

            var shortEvents = manager.parseEvents(unicastShort, unicastShort.byteSize()).getOrThrow();
            assertEquals(1, shortEvents.size());
            assertEquals(AuditManager.AUDIT_SYSCALL, shortEvents.getFirst().type());
            assertEquals(7, shortEvents.getFirst().sequence());
            assertEquals("pid=42", shortEvents.getFirst().text());

            // 2. Legacy unicast kauditd record: nlmsg_len == payload length (long >= 16 bytes, no truncation)
            String longText = "audit(1700000000.123:45): arch=c000003e syscall=59 success=yes";
            byte[] longPayload = longText.getBytes(StandardCharsets.UTF_8);
            MemorySegment unicastLong = arena.allocate(16 + longPayload.length, 4);
            unicastLong.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, longPayload.length);
            unicastLong.set(java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED, 4L, AuditManager.AUDIT_SYSCALL);
            unicastLong.set(java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED, 6L, (short) 0);
            unicastLong.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 8L, 8);
            unicastLong.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 12L, 0);
            MemorySegment.copy(longPayload, 0, unicastLong, java.lang.foreign.ValueLayout.JAVA_BYTE, 16L, longPayload.length);

            var longEvents = manager.parseEvents(unicastLong, unicastLong.byteSize()).getOrThrow();
            assertEquals(1, longEvents.size());
            assertEquals(longText, longEvents.getFirst().text());

            // 3. Standard multicast AUDIT_NLGRP_READLOG record (nlmsg_len includes NLMSG_HDRLEN)
            MemorySegment mcast = com.network.netlink.buffer.NetlinkMessageBuilder.create(AuditManager.AUDIT_AVC)
                .rawHeader(MemorySegment.ofArray(longPayload))
                .build(arena)
                .getOrThrow();
            var mcastEvents = manager.parseEvents(mcast, mcast.byteSize()).getOrThrow();
            assertEquals(1, mcastEvents.size());
            assertEquals(AuditManager.AUDIT_AVC, mcastEvents.getFirst().type());
            assertEquals(longText, mcastEvents.getFirst().text());

            // 4. Standard NLMSG_ERROR ACK (errno=0 -> empty event list) and error (errno=-1 -> Failure)
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, 0);
            MemorySegment ackMsg = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(manager.parseEvents(ackMsg, ackMsg.byteSize()).getOrThrow().isEmpty());

            MemorySegment errPayload = arena.allocate(20, 4);
            errPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, -1);
            MemorySegment errMsg = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .rawHeader(errPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(manager.parseEvents(errMsg, errMsg.byteSize()).isFailure());

            // 5. Standard control reply + empty NLMSG_DONE (ensures 16-byte trailing DONE is not misread as unicast)
            MemorySegment ctrlPayload = MemorySegment.ofArray("ctrl_ok_12345678".getBytes(StandardCharsets.UTF_8));
            MemorySegment ctrlMsg = com.network.netlink.buffer.NetlinkMessageBuilder.create(AuditManager.AUDIT_USER)
                .rawHeader(ctrlPayload)
                .build(arena)
                .getOrThrow();
            MemorySegment doneMsg = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_DONE)
                .build(arena)
                .getOrThrow();
            MemorySegment combined = com.network.netlink.buffer.NetlinkMessageBuilder.concat(
                arena, List.of(ctrlMsg, doneMsg)
            ).getOrThrow();
            var ctrlEvents = manager.parseEvents(combined, combined.byteSize()).getOrThrow();
            assertEquals(1, ctrlEvents.size());
            assertEquals("ctrl_ok_12345678", ctrlEvents.getFirst().text());

            // 6. Sequence-aware reply matching for getStatus / getFeatures skips ACKs, audit events, and wrong seqs
            assertEquals(null, AuditManager.matchReplyInDatagram(
                ackMsg, ackMsg.byteSize(), AuditManager.AUDIT_GET, 42, AuditManager.ExtendedAuditStatus::fromSegment
            ));
            assertEquals(null, AuditManager.matchReplyInDatagram(
                mcast, mcast.byteSize(), AuditManager.AUDIT_GET, 42, AuditManager.ExtendedAuditStatus::fromSegment
            ));

            // Error for a different sequence is skipped; error for matching sequence is returned
            MemorySegment wrongSeqErrPayload = arena.allocate(20, 4);
            wrongSeqErrPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 0L, -1);
            wrongSeqErrPayload.set(java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED, 12L, 99);
            MemorySegment wrongSeqErr = com.network.netlink.buffer.NetlinkMessageBuilder.create(NetlinkMessageParser.NLMSG_ERROR)
                .sequence(99)
                .rawHeader(wrongSeqErrPayload)
                .build(arena).getOrThrow();
            assertEquals(null, AuditManager.matchReplyInDatagram(
                wrongSeqErr, wrongSeqErr.byteSize(), AuditManager.AUDIT_GET_FEATURE, 42, AuditManager.AuditFeatures::fromSegment
            ));
            assertTrue(AuditManager.matchReplyInDatagram(
                wrongSeqErr, wrongSeqErr.byteSize(), AuditManager.AUDIT_GET_FEATURE, 99, AuditManager.AuditFeatures::fromSegment
            ).isFailure());

            // Matching AUDIT_GET_FEATURE reply succeeds only for its own sequence
            MemorySegment featSeg = arena.allocate(AuditManager.AuditFeatures.BYTE_SIZE, 4);
            var expectedFeat = new AuditManager.AuditFeatures(AuditManager.AUDIT_FEATURE_VERSION, 0x1, 0x1, 0x0);
            expectedFeat.writeTo(featSeg, 0L);
            MemorySegment featReply = com.network.netlink.buffer.NetlinkMessageBuilder.create(AuditManager.AUDIT_GET_FEATURE)
                .sequence(42)
                .rawHeader(featSeg)
                .build(arena).getOrThrow();
            assertEquals(null, AuditManager.matchReplyInDatagram(
                featReply, featReply.byteSize(), AuditManager.AUDIT_GET_FEATURE, 99, AuditManager.AuditFeatures::fromSegment
            ));
            assertEquals(expectedFeat, AuditManager.matchReplyInDatagram(
                featReply, featReply.byteSize(), AuditManager.AUDIT_GET_FEATURE, 42, AuditManager.AuditFeatures::fromSegment
            ).getOrThrow());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live NETLINK_AUDIT socket on Linux when permitted")
    void shouldOpenLiveAuditManagerOnLinux() {
        Result<AuditManager, String> openRes = AuditManager.open();
        Assumptions.assumeTrue(openRes.isSuccess(), () -> "NETLINK_AUDIT unavailable/unpermitted: " + openRes);
        try (AuditManager manager = openRes.getOrThrow()) {
            assertTrue(manager.getFileDescriptor() >= 0);
        }
    }
}
