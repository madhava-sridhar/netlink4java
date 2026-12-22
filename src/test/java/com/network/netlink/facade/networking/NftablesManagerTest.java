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

import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
    @DisplayName("should validate table names and build nftables createTable message")
    void shouldCreateTableAndValidateNames() {
        try (NftablesManager manager = new NftablesManager(null)) {
            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, null).isFailure());
            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, "   ").isFailure());

            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, "filter").isSuccess());
            assertTrue(manager.createTable(NftablesManager.NFPROTO_IPV4, "nat").isSuccess());
            assertTrue(manager.createTable(NftablesManager.NFPROTO_IPV6, "mangle").isSuccess());
            assertTrue(manager.createTable(NftablesManager.NFPROTO_INET, "t".repeat(300)).isSuccess());
            assertEquals(null, manager.socket());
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
