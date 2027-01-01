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
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NftablesManagerTest {

    @Test
    @DisplayName("should compose Netfilter subsystem and command into nlmsg_type")
    void shouldComposeNftMsgType() {
        short newTableType = NftablesManager.nftMsgType(
            NftablesManager.NFNL_SUBSYS_NFTABLES,
            NftablesManager.NFT_MSG_NEWTABLE
        );
        assertEquals((short) (10 << 8), newTableType);

        short newChainType = NftablesManager.nftMsgType(
            NftablesManager.NFNL_SUBSYS_NFTABLES,
            NftablesManager.NFT_MSG_NEWCHAIN
        );
        assertEquals((short) ((10 << 8) | 3), newChainType);
        assertEquals((short) 6, NftablesManager.NFTA_RULE_POSITION);
    }

    @Test
    @DisplayName("should wrap mutations in atomic NFNL_MSG_BATCH_BEGIN/END framing with big-endian res_id")
    void shouldBuildAtomicNftBatch() {
        try (NftablesManager manager = new NftablesManager(null);
             Arena arena = Arena.ofConfined()) {

            MemorySegment tableMsg = manager.buildCreateTableRequest(
                NftablesManager.NFPROTO_INET, "filter", arena
            ).getOrThrow();
            MemorySegment chainMsg = manager.buildCreateBaseChainRequest(
                NftablesManager.NFPROTO_INET,
                "filter",
                "input",
                "filter",
                new NftablesManager.ChainHook(NftablesManager.NF_INET_LOCAL_IN, 0, "eth0"),
                NftablesManager.NF_ACCEPT,
                arena
            ).getOrThrow();

            MemorySegment batch = manager.buildBatch(arena, List.of(tableMsg, chainMsg)).getOrThrow();
            List<NetlinkMessageParser.ParsedMessage> msgs =
                NetlinkMessageParser.parseMessages(batch, batch.byteSize()).getOrThrow();

            assertEquals(4, msgs.size());
            assertEquals(NftablesManager.NFNL_MSG_BATCH_BEGIN, msgs.get(0).type());
            assertEquals(
                (short) NftablesManager.NFNL_SUBSYS_NFTABLES,
                msgs.get(0).payload().get(ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN), 2L)
            );
            assertEquals(
                NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWTABLE),
                msgs.get(1).type()
            );
            assertEquals(
                NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWCHAIN),
                msgs.get(2).type()
            );
            assertEquals(NftablesManager.NFNL_MSG_BATCH_END, msgs.get(3).type());
            assertTrue((msgs.get(3).flags() & NftablesManager.NLM_F_ACK) != 0);

            assertTrue(manager.buildBatch(arena, List.of()).isFailure());
            assertTrue(manager.executeBatch(List.of(tableMsg, chainMsg)).isSuccess());
        }
    }

    @Test
    @DisplayName("should assign distinct batch control sequences without mutating caller operation buffers")
    void shouldAssignDistinctBatchEndSeqAndPreserveOperationSequences() {
        try (NftablesManager freshManager = new NftablesManager(null);
             Arena arena = Arena.ofConfined()) {

            // External operation buffers whose sequences collide with freshManager's initial counter (1, 2)
            MemorySegment opSeq1 = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWTABLE))
                .flags((short) (NftablesManager.NLM_F_REQUEST | NftablesManager.NLM_F_ACK | NftablesManager.NLM_F_CREATE))
                .sequence(1)
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_TABLE_NAME, "t1")
                .build(arena).getOrThrow();
            MemorySegment opSeq2 = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWTABLE))
                .flags((short) (NftablesManager.NLM_F_REQUEST | NftablesManager.NLM_F_ACK | NftablesManager.NLM_F_CREATE))
                .sequence(2)
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_TABLE_NAME, "t2")
                .build(arena).getOrThrow();

            NftablesManager.PreparedBatch prepared = freshManager.prepareBatch(arena, List.of(opSeq1, opSeq2)).getOrThrow();
            List<NetlinkMessageParser.ParsedMessage> msgs =
                NetlinkMessageParser.parseMessages(prepared.buffer(), prepared.buffer().byteSize()).getOrThrow();

            assertEquals(4, msgs.size());
            // Operation buffer sequences are preserved unchanged
            assertEquals(1, opSeq1.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_SEQ_OFFSET));
            assertEquals(2, opSeq2.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_SEQ_OFFSET));
            assertEquals(1, msgs.get(1).sequence());
            assertEquals(2, msgs.get(2).sequence());

            // Control BEGIN/END sequences are distinct from every operation sequence and from each other
            assertEquals(prepared.beginSeq(), msgs.get(0).sequence());
            assertEquals(prepared.endSeq(), msgs.get(3).sequence());
            assertNotEquals(1, prepared.beginSeq());
            assertNotEquals(2, prepared.beginSeq());
            assertNotEquals(1, prepared.endSeq());
            assertNotEquals(2, prepared.endSeq());
            assertNotEquals(prepared.beginSeq(), prepared.endSeq());

            // Malformed operation buffer fails cleanly before transmission
            MemorySegment badOp = arena.allocate(16);
            badOp.set(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET, 4); // < NLMSG_HDRLEN
            assertTrue(freshManager.executeBatch(List.of(badOp)).isFailure());
        }
    }

    @Test
    @DisplayName("should support full Table, Chain, Rule, and Set CRUD builders and typed reply parsers")
    void shouldSupportFullCrudAndParsers() {
        try (NftablesManager manager = new NftablesManager(null);
             Arena arena = Arena.ofConfined()) {

            // Tables CRUD & validation
            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, null).isFailure());
            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, "   ").isFailure());
            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, "filter").isSuccess());
            assertTrue(manager.deleteTable(NftablesManager.NFPROTO_INET, "filter").isSuccess());
            assertTrue(manager.buildGetTablesRequest(NftablesManager.NFPROTO_INET, arena).isSuccess());
            assertTrue(manager.buildGetTableRequest(NftablesManager.NFPROTO_INET, "filter", arena).isSuccess());
            assertTrue(manager.listTables(NftablesManager.NFPROTO_INET).getOrThrow().isEmpty());
            assertNull(manager.socket());

            // Opaque kernel object names preserve leading/trailing whitespace verbatim (blank still rejected)
            MemorySegment spacedCreate = manager.buildCreateTableRequest(
                NftablesManager.NFPROTO_INET, " filter ", arena
            ).getOrThrow();
            assertEquals(" filter ", NftablesManager.parseTables(spacedCreate, spacedCreate.byteSize()).getOrThrow().getFirst().name());
            MemorySegment spacedDelete = manager.buildDeleteTableRequest(
                NftablesManager.NFPROTO_INET, " filter ", arena
            ).getOrThrow();
            assertEquals(" filter ", NftablesManager.parseTables(spacedDelete, spacedDelete.byteSize()).getOrThrow().getFirst().name());

            MemorySegment tableReply = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWTABLE))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_TABLE_NAME, "filter")
                .attrBeInt(NftablesManager.NFTA_TABLE_FLAGS, 1)
                .attrBeInt(NftablesManager.NFTA_TABLE_USE, 2)
                .attrBeLong(NftablesManager.NFTA_TABLE_HANDLE, 42L)
                .build(arena)
                .getOrThrow();
            var tables = NftablesManager.parseTables(tableReply, tableReply.byteSize()).getOrThrow();
            assertEquals(1, tables.size());
            assertEquals("filter", tables.getFirst().name());
            assertEquals(NftablesManager.NFPROTO_INET, tables.getFirst().family());
            assertEquals(1, tables.getFirst().flags());
            assertEquals(2, tables.getFirst().use());
            assertEquals(42L, tables.getFirst().handle());

            // Chains CRUD & parser (regular + base chain)
            assertTrue(manager.createChain(NftablesManager.NFPROTO_INET, "filter", "custom").isSuccess());
            assertTrue(manager.deleteChain(NftablesManager.NFPROTO_INET, "filter", "custom").isSuccess());
            assertTrue(manager.createBaseChain(
                NftablesManager.NFPROTO_INET,
                "filter",
                "input",
                "filter",
                new NftablesManager.ChainHook(NftablesManager.NF_INET_LOCAL_IN, -100, null),
                NftablesManager.NF_DROP
            ).isSuccess());
            assertTrue(manager.createBaseChain(
                NftablesManager.NFPROTO_INET, "filter", "input", "filter", null, NftablesManager.NF_ACCEPT
            ).isFailure());

            MemorySegment chainMsg = manager.buildCreateBaseChainRequest(
                NftablesManager.NFPROTO_INET,
                "filter",
                "input",
                "filter",
                new NftablesManager.ChainHook(NftablesManager.NF_INET_LOCAL_IN, -100, null),
                NftablesManager.NF_DROP,
                arena
            ).getOrThrow();
            var chains = NftablesManager.parseChains(chainMsg, chainMsg.byteSize()).getOrThrow();
            assertEquals(1, chains.size());
            assertEquals("filter", chains.getFirst().table());
            assertEquals("input", chains.getFirst().name());
            assertEquals("filter", chains.getFirst().type());
            assertEquals(NftablesManager.NF_INET_LOCAL_IN, chains.getFirst().hookNum());
            assertEquals(-100, chains.getFirst().priority());
            assertEquals(NftablesManager.NF_DROP, chains.getFirst().policy());

            // listChains table filtering preserves all tables when null/blank and filters by ChainInfo.table() otherwise
            MemorySegment natChainMsg = manager.buildCreateChainRequest(
                NftablesManager.NFPROTO_INET, "nat", "prerouting", arena
            ).getOrThrow();
            MemorySegment multiTableChains = NetlinkMessageBuilder.concat(arena, List.of(chainMsg, natChainMsg)).getOrThrow();
            var parsedMultiChains = NftablesManager.parseChains(multiTableChains, multiTableChains.byteSize()).getOrThrow();
            assertEquals(2, parsedMultiChains.size());
            assertEquals(2, NftablesManager.filterChainsByTable(parsedMultiChains, null).size());
            assertEquals(2, NftablesManager.filterChainsByTable(parsedMultiChains, "   ").size());
            var filterOnly = NftablesManager.filterChainsByTable(parsedMultiChains, "filter");
            assertEquals(1, filterOnly.size());
            assertEquals("filter", filterOnly.getFirst().table());
            assertEquals("input", filterOnly.getFirst().name());
            var natOnly = NftablesManager.filterChainsByTable(parsedMultiChains, "nat");
            assertEquals(1, natOnly.size());
            assertEquals("nat", natOnly.getFirst().table());
            assertEquals("prerouting", natOnly.getFirst().name());
            assertTrue(NftablesManager.filterChainsByTable(parsedMultiChains, "other").isEmpty());

            // Rules CRUD & parser
            var exprs = List.of(
                new NftablesManager.RuleExpression("counter"),
                new NftablesManager.RuleExpression("immediate", data -> data.attrBeInt((short) 1, 0))
            );
            assertTrue(manager.addRule(NftablesManager.NFPROTO_INET, "filter", "input", exprs).isSuccess());
            assertTrue(manager.addRule(NftablesManager.NFPROTO_INET, "filter", "input", List.of()).isFailure());
            assertTrue(manager.deleteRule(NftablesManager.NFPROTO_INET, "filter", "input", 7L).isSuccess());
            assertTrue(manager.deleteRule(NftablesManager.NFPROTO_INET, "filter", "input", 0L).isFailure());

            MemorySegment ruleMsg = manager.buildAddRuleRequest(
                NftablesManager.NFPROTO_INET, "filter", "input", exprs, arena
            ).getOrThrow();
            var rules = NftablesManager.parseRules(ruleMsg, ruleMsg.byteSize()).getOrThrow();
            assertEquals(1, rules.size());
            assertEquals("filter", rules.getFirst().table());
            assertEquals("input", rules.getFirst().chain());
            assertEquals(List.of("counter", "immediate"), rules.getFirst().expressionNames());

            // Sets CRUD & parser
            assertTrue(manager.createSet(NftablesManager.NFPROTO_INET, "filter", "blocklist", 7, 4, 0, 1).isSuccess());
            assertTrue(manager.createSet(NftablesManager.NFPROTO_INET, "filter", "blocklist", 7, 0, 0, 1).isFailure());
            assertTrue(manager.deleteSet(NftablesManager.NFPROTO_INET, "filter", "blocklist").isSuccess());

            MemorySegment setMsg = manager.buildCreateSetRequest(
                NftablesManager.NFPROTO_INET, "filter", "blocklist", 7, 4, 0x04, 1, arena
            ).getOrThrow();
            var sets = NftablesManager.parseSets(setMsg, setMsg.byteSize()).getOrThrow();
            assertEquals(1, sets.size());
            assertEquals("filter", sets.getFirst().table());
            assertEquals("blocklist", sets.getFirst().name());
            assertEquals(7, sets.getFirst().keyType());
            assertEquals(4, sets.getFirst().keyLen());
            assertEquals(0x04, sets.getFirst().flags());

            // Verify parseSets decodes NFTA_SET_HANDLE from literal kernel UAPI attr ID 16 (not 13 = USERDATA)
            MemorySegment wireSetReply = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWSET)
                )
                .nfgenHeader(NftablesManager.NFPROTO_INET, (byte) 0, (short) 0)
                .attrString((short) 1, "filter")                   // NFTA_SET_TABLE = 1
                .attrString((short) 2, "allowlist")                // NFTA_SET_NAME = 2
                .attrBeInt((short) 4, 7)                           // NFTA_SET_KEY_TYPE = 4
                .attrBeInt((short) 5, 4)                           // NFTA_SET_KEY_LEN = 5
                .attrBytes((short) 13, new byte[] { 1, 2, 3, 4 })  // NFTA_SET_USERDATA = 13
                .attrBeLong((short) 16, 0x1234_5678_9ABCL)         // NFTA_SET_HANDLE = 16
                .build(arena)
                .getOrThrow();
            var wireSets = NftablesManager.parseSets(wireSetReply, wireSetReply.byteSize()).getOrThrow();
            assertEquals(1, wireSets.size());
            assertEquals("allowlist", wireSets.getFirst().name());
            assertEquals(0x1234_5678_9ABCL, wireSets.getFirst().handle());
        }
    }

    @Test
    @DisplayName("should support Set Elements, Named Counter Objects, Flowtables, Generation ID, and typed RuleExpressions")
    void shouldSupportSetElementsObjectsFlowtablesGenIdAndTypedExpressions() {
        try (NftablesManager manager = new NftablesManager(null);
             Arena arena = Arena.ofConfined()) {

            // 1. Set elements CRUD & parser
            byte[] ipKey = new byte[] { 10, 0, 0, 1 };
            byte[] valData = new byte[] { 0, 80 };
            var elems = List.of(new NftablesManager.SetElement(ipKey, valData, 0x01, 60_000L));
            assertTrue(manager.addSetElements(NftablesManager.NFPROTO_INET, "filter", "blocklist", elems).isSuccess());
            assertTrue(manager.deleteSetElements(NftablesManager.NFPROTO_INET, "filter", "blocklist", elems).isSuccess());
            assertTrue(manager.addSetElements(NftablesManager.NFPROTO_INET, "filter", "blocklist", List.of()).isFailure());
            assertTrue(manager.listSetElements(NftablesManager.NFPROTO_INET, "filter", "blocklist").getOrThrow().isEmpty());

            MemorySegment elemMsg = manager.buildAddSetElementsRequest(
                NftablesManager.NFPROTO_INET, "filter", "blocklist", elems, arena
            ).getOrThrow();
            var parsedElems = NftablesManager.parseSetElements(elemMsg, elemMsg.byteSize()).getOrThrow();
            assertEquals(1, parsedElems.size());
            assertArrayEquals(ipKey, parsedElems.getFirst().key());
            assertArrayEquals(valData, parsedElems.getFirst().data());
            assertEquals(0x01, parsedElems.getFirst().flags());
            assertEquals(60_000L, parsedElems.getFirst().timeoutMs());

            // 2. Named stateful counter objects CRUD & parser
            assertTrue(manager.createCounterObject(NftablesManager.NFPROTO_INET, "filter", "http_cnt", 12L, 4096L).isSuccess());
            assertTrue(manager.deleteObject(NftablesManager.NFPROTO_INET, "filter", "http_cnt", NftablesManager.NFT_OBJECT_COUNTER).isSuccess());
            assertTrue(manager.deleteObject(NftablesManager.NFPROTO_INET, "filter", "http_cnt", 0).isFailure());
            assertTrue(manager.listObjects(NftablesManager.NFPROTO_INET, "filter", NftablesManager.NFT_OBJECT_COUNTER).getOrThrow().isEmpty());

            MemorySegment objMsg = manager.buildCreateCounterObjectRequest(
                NftablesManager.NFPROTO_INET, "filter", "http_cnt", 12L, 4096L, arena
            ).getOrThrow();
            var parsedObjs = NftablesManager.parseObjects(objMsg, objMsg.byteSize()).getOrThrow();
            assertEquals(1, parsedObjs.size());
            assertEquals("filter", parsedObjs.getFirst().table());
            assertEquals("http_cnt", parsedObjs.getFirst().name());
            assertEquals(NftablesManager.NFT_OBJECT_COUNTER, parsedObjs.getFirst().type());
            assertEquals(12L, parsedObjs.getFirst().counterPackets());
            assertEquals(4096L, parsedObjs.getFirst().counterBytes());

            // Counter object decodes even when NFTA_OBJ_DATA precedes NFTA_OBJ_TYPE
            MemorySegment dataBeforeTypeCounter = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWOBJ))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_OBJ_TABLE, "filter")
                .attrString(NftablesManager.NFTA_OBJ_NAME, "cnt_reordered")
                .attrNested(NftablesManager.NFTA_OBJ_DATA, data -> data
                    .attrBeLong(NftablesManager.NFTA_COUNTER_BYTES, 9000L)
                    .attrBeLong(NftablesManager.NFTA_COUNTER_PACKETS, 33L))
                .attrBeInt(NftablesManager.NFTA_OBJ_TYPE, NftablesManager.NFT_OBJECT_COUNTER)
                .build(arena)
                .getOrThrow();
            var reorderedCounter = NftablesManager.parseObjects(
                dataBeforeTypeCounter, dataBeforeTypeCounter.byteSize()
            ).getOrThrow().getFirst();
            assertEquals(33L, reorderedCounter.counterPackets());
            assertEquals(9000L, reorderedCounter.counterBytes());

            // Non-counter object (NFT_OBJECT_LIMIT) must NOT decode its data attributes as counter packets/bytes
            MemorySegment limitObj = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWOBJ))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_OBJ_TABLE, "filter")
                .attrString(NftablesManager.NFTA_OBJ_NAME, "rate_lim")
                .attrBeInt(NftablesManager.NFTA_OBJ_TYPE, NftablesManager.NFT_OBJECT_LIMIT)
                .attrNested(NftablesManager.NFTA_OBJ_DATA, data -> data
                    .attrBeLong((short) 1, 100L) // NFTA_LIMIT_RATE
                    .attrBeLong((short) 2, 1L))  // NFTA_LIMIT_UNIT
                .build(arena)
                .getOrThrow();
            var parsedLimit = NftablesManager.parseObjects(limitObj, limitObj.byteSize()).getOrThrow().getFirst();
            assertEquals(NftablesManager.NFT_OBJECT_LIMIT, parsedLimit.type());
            assertEquals(0L, parsedLimit.counterPackets());
            assertEquals(0L, parsedLimit.counterBytes());

            // 3. Flowtables CRUD & parser
            assertTrue(manager.createFlowtable(
                NftablesManager.NFPROTO_INET, "filter", "fastpath", 0, 10, List.of("eth0", "eth1"), 0
            ).isSuccess());
            assertTrue(manager.createFlowtable(
                NftablesManager.NFPROTO_INET, "filter", "fastpath", 0, 10, List.of(), 0
            ).isFailure());
            assertTrue(manager.deleteFlowtable(NftablesManager.NFPROTO_INET, "filter", "fastpath").isSuccess());
            assertTrue(manager.listFlowtables(NftablesManager.NFPROTO_INET, "filter").getOrThrow().isEmpty());

            MemorySegment ftMsg = manager.buildCreateFlowtableRequest(
                NftablesManager.NFPROTO_INET, "filter", "fastpath", 0, 10, List.of("eth0", "eth1"), 0x02, arena
            ).getOrThrow();
            var parsedFts = NftablesManager.parseFlowtables(ftMsg, ftMsg.byteSize()).getOrThrow();
            assertEquals(1, parsedFts.size());
            assertEquals("filter", parsedFts.getFirst().table());
            assertEquals("fastpath", parsedFts.getFirst().name());
            assertEquals(0, parsedFts.getFirst().hookNum());
            assertEquals(10, parsedFts.getFirst().priority());
            assertEquals(0x02, parsedFts.getFirst().flags());
            assertEquals(List.of("eth0", "eth1"), parsedFts.getFirst().devices());

            // 4. Generation ID (NFT_MSG_GETGEN / NFT_MSG_NEWGEN)
            MemorySegment genReq = manager.buildGetGenerationRequest(arena).getOrThrow();
            var genReqParsed = NetlinkMessageParser.parseMessages(genReq, genReq.byteSize()).getOrThrow().getFirst();
            assertEquals(
                NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_GETGEN),
                genReqParsed.type()
            );

            MemorySegment genReply = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWGEN))
                .nfgenHeader(NftablesManager.NFPROTO_UNSPEC, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrBeInt(NftablesManager.NFTA_GEN_ID, 77)
                .attrBeInt(NftablesManager.NFTA_GEN_PROC_PID, 1234)
                .attrString(NftablesManager.NFTA_GEN_PROC_NAME, "nft")
                .build(arena)
                .getOrThrow();
            NftablesManager.GenerationInfo genInfo = NftablesManager.parseGeneration(genReply, genReply.byteSize()).getOrThrow();
            assertEquals(77, genInfo.generationId());
            assertEquals(1234, genInfo.procPid());
            assertEquals("nft", genInfo.procName());

            // 5. Typed RuleExpression builders: payload, cmp, counter, verdict, immediateData, nat
            var typedExprs = List.of(
                NftablesManager.RuleExpression.payload(
                    NftablesManager.NFT_REG_1, NftablesManager.NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2),
                NftablesManager.RuleExpression.cmp(
                    NftablesManager.NFT_REG_1, NftablesManager.NFT_CMP_EQ, new byte[] { 0x00, 0x50 }),
                NftablesManager.RuleExpression.counter(0L, 0L),
                NftablesManager.RuleExpression.verdict(NftablesManager.NFT_JUMP, "web_in"),
                NftablesManager.RuleExpression.immediateData(NftablesManager.NFT_REG_2, new byte[] { 10, 0, 0, 5 }),
                NftablesManager.RuleExpression.nat(
                    NftablesManager.NFT_NAT_DNAT, NftablesManager.NFPROTO_IPV4, NftablesManager.NFT_REG_2, 0, 0, 0, 0)
            );
            MemorySegment typedRuleMsg = manager.buildAddRuleRequest(
                NftablesManager.NFPROTO_INET, "filter", "input", typedExprs, arena
            ).getOrThrow();
            var parsedRules = NftablesManager.parseRules(typedRuleMsg, typedRuleMsg.byteSize()).getOrThrow();
            assertEquals(1, parsedRules.size());
            assertEquals(
                List.of("payload", "cmp", "counter", "immediate", "immediate", "nat"),
                parsedRules.getFirst().expressionNames()
            );

            // Inspect wire-level nested payload & verdict attributes
            var rawRuleMsg = NetlinkMessageParser.parseMessages(typedRuleMsg, typedRuleMsg.byteSize()).getOrThrow().getFirst();
            var ruleAttrs = NetlinkMessageParser.parseAttributes(
                rawRuleMsg.payload().asSlice(4, rawRuleMsg.payload().byteSize() - 4)
            ).getOrThrow();
            var exprElems = ruleAttrs.get(2).parseNested().getOrThrow();
            assertEquals(6, exprElems.size());

            var payloadFields = exprElems.get(0).parseNested().getOrThrow();
            assertEquals("payload", payloadFields.get(0).asCString());
            var payloadData = payloadFields.get(1).parseNested().getOrThrow();
            assertEquals(NftablesManager.NFT_REG_1, payloadData.get(0).asBeInt());
            assertEquals(NftablesManager.NFT_PAYLOAD_TRANSPORT_HEADER, payloadData.get(1).asBeInt());
            assertEquals(2, payloadData.get(2).asBeInt());
            assertEquals(2, payloadData.get(3).asBeInt());

            var verdictFields = exprElems.get(3).parseNested().getOrThrow();
            assertEquals("immediate", verdictFields.get(0).asCString());
            var verdictData = verdictFields.get(1).parseNested().getOrThrow();
            assertEquals(NftablesManager.NFT_REG_VERDICT, verdictData.get(0).asBeInt());
            var verdictContainer = verdictData.get(1).parseNested().getOrThrow().getFirst().parseNested().getOrThrow();
            assertEquals(NftablesManager.NFT_JUMP, verdictContainer.get(0).asBeInt());
            assertEquals("web_in", verdictContainer.get(1).asCString());
        }
    }

    @Test
    @DisplayName("should propagate nested TLV parse failures across chain, rule, set-element, object, and flowtable parsers")
    void shouldPropagateNestedAttributeParseFailures() {
        try (Arena arena = Arena.ofConfined()) {
            byte[] truncatedNested = new byte[] { 0x04, 0x00 }; // 2-byte truncated nlattr header

            // 1. Chain with truncated NFTA_CHAIN_HOOK
            MemorySegment badChain = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWCHAIN))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_CHAIN_TABLE, "filter")
                .attrString(NftablesManager.NFTA_CHAIN_NAME, "input")
                .attrBytes((short) (NftablesManager.NFTA_CHAIN_HOOK | NetlinkLayouts.NLA_F_NESTED), truncatedNested)
                .build(arena).getOrThrow();
            assertTrue(NftablesManager.parseChains(badChain, badChain.byteSize()).isFailure());

            // 2. Rule with truncated NFTA_RULE_EXPRESSIONS
            MemorySegment badRule = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWRULE))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_RULE_TABLE, "filter")
                .attrString(NftablesManager.NFTA_RULE_CHAIN, "input")
                .attrBytes((short) (NftablesManager.NFTA_RULE_EXPRESSIONS | NetlinkLayouts.NLA_F_NESTED), truncatedNested)
                .build(arena).getOrThrow();
            assertTrue(NftablesManager.parseRules(badRule, badRule.byteSize()).isFailure());

            // 3. Set element with truncated nested key container
            MemorySegment badElem = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWSETELEM))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_SET_ELEM_LIST_TABLE, "filter")
                .attrString(NftablesManager.NFTA_SET_ELEM_LIST_SET, "s")
                .attrNested(NftablesManager.NFTA_SET_ELEM_LIST_ELEMENTS, list ->
                    list.attrNested(NftablesManager.NFTA_LIST_ELEM, item ->
                        item.attrBytes(NftablesManager.NFTA_SET_ELEM_KEY, truncatedNested)))
                .build(arena).getOrThrow();
            assertTrue(NftablesManager.parseSetElements(badElem, badElem.byteSize()).isFailure());

            // 4. Counter object with truncated NFTA_OBJ_DATA
            MemorySegment badObj = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWOBJ))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_OBJ_TABLE, "filter")
                .attrString(NftablesManager.NFTA_OBJ_NAME, "cnt")
                .attrBeInt(NftablesManager.NFTA_OBJ_TYPE, NftablesManager.NFT_OBJECT_COUNTER)
                .attrBytes((short) (NftablesManager.NFTA_OBJ_DATA | NetlinkLayouts.NLA_F_NESTED), truncatedNested)
                .build(arena).getOrThrow();
            assertTrue(NftablesManager.parseObjects(badObj, badObj.byteSize()).isFailure());

            // 5. Flowtable with truncated NFTA_FLOWTABLE_HOOK_DEVS
            MemorySegment badFt = NetlinkMessageBuilder.create(
                    NftablesManager.nftMsgType(NftablesManager.NFNL_SUBSYS_NFTABLES, NftablesManager.NFT_MSG_NEWFLOWTABLE))
                .nfgenHeader(NftablesManager.NFPROTO_INET, NetlinkLayouts.NFNETLINK_V0, (short) 0)
                .attrString(NftablesManager.NFTA_FLOWTABLE_TABLE, "filter")
                .attrString(NftablesManager.NFTA_FLOWTABLE_NAME, "ft")
                .attrNested(NftablesManager.NFTA_FLOWTABLE_HOOK, hook ->
                    hook.attrBytes(NftablesManager.NFTA_FLOWTABLE_HOOK_DEVS, truncatedNested))
                .build(arena).getOrThrow();
            assertTrue(NftablesManager.parseFlowtables(badFt, badFt.byteSize()).isFailure());
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open live NETLINK_NETFILTER socket on Linux")
    void shouldOpenLiveNftablesManagerOnLinux() {
        Result<NftablesManager, String> openRes = NftablesManager.open();
        assertTrue(openRes.isSuccess(), () -> "NETLINK_NETFILTER failed: " + openRes);
        try (NftablesManager manager = openRes.getOrThrow();
             Arena arena = Arena.ofConfined()) {
            assertTrue(manager.buildCreateTableRequest(NftablesManager.NFPROTO_INET, "filter", arena).isSuccess());
        }
    }
}
