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
