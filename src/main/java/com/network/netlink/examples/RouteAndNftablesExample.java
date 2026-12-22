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

package com.network.netlink.examples;

import com.network.netlink.facade.NetlinkSystem;
import com.network.netlink.facade.networking.NftablesManager;
import com.network.netlink.facade.networking.RouteManager;
import com.network.netlink.util.Result;

/**
 * Demonstrates Classic Netlink networking managers ({@link RouteManager}, {@link NftablesManager})
 * and the unified {@link NetlinkSystem} container with automatic rollback on partial open failures.
 *
 * <p>Requires a Linux kernel with {@code AF_NETLINK} support and {@code --enable-native-access=ALL-UNNAMED}.
 */
public final class RouteAndNftablesExample {

    private RouteAndNftablesExample() {
    }

    public static void main(String[] args) {
        // Option 1: Open networking managers together via NetlinkSystem
        Result<NetlinkSystem, String> systemRes = NetlinkSystem.openNetworkingOnly();
        if (systemRes instanceof Result.Failure<NetlinkSystem, String>(var err)) {
            System.err.println("Could not open networking NetlinkSystem: " + err);
            return;
        }

        try (NetlinkSystem netlink = systemRes.getOrThrow()) {
            RouteManager routes = netlink.routes();
            NftablesManager nftables = netlink.nftables();

            Result<Void, String> linkUp = routes.setInterfaceUp(2, true);
            Result<Void, String> addIp = routes.addIpAddress(2, "10.0.0.10", 24);
            Result<Void, String> addTable = nftables.createTable(NftablesManager.NFPROTO_INET, "filter");

            System.out.println("setInterfaceUp success: " + linkUp.isSuccess());
            System.out.println("addIpAddress success: " + addIp.isSuccess());
            System.out.println("createTable success: " + addTable.isSuccess());
        }
    }
}
