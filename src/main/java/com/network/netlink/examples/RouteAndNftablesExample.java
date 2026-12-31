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
 * End-to-end walkthrough of Linux Classic Netlink networking facades ({@link RouteManager} over
 * {@code NETLINK_ROUTE} and {@link NftablesManager} over {@code NETLINK_NETFILTER}) managed
 * together through {@link NetlinkSystem}.
 *
 * <p>This example demonstrates:
 * <ol>
 *   <li><b>Atomic multi-socket startup ({@link NetlinkSystem#openNetworkingOnly()}):</b> Validates
 *       that the JVM is running on Linux, opens and binds both the {@code NETLINK_ROUTE} and
 *       {@code NETLINK_NETFILTER} sockets, and automatically closes already-opened sockets if a
 *       later open fails.</li>
 *   <li><b>Interface link state ({@link RouteManager#setInterfaceUp}):</b> Sends an
 *       {@code RTM_NEWLINK} ({@code ifinfomsg}) request for interface index {@code 2} and
 *       synchronously awaits the kernel {@code NLMSG_ERROR} ACK.</li>
 *   <li><b>IPv4 address assignment ({@link RouteManager#addIpAddress}):</b> Sends an
 *       {@code RTM_NEWADDR} ({@code ifaddrmsg} + {@code IFA_LOCAL}/{@code IFA_ADDRESS}) request
 *       to assign {@code 10.0.0.10/24} to interface index {@code 2} and awaits the kernel ACK.</li>
 *   <li><b>nftables table creation ({@link NftablesManager#createTable}):</b> Sends an
 *       {@code NFT_MSG_NEWTABLE} ({@code nfgenmsg} + {@code NFTA_TABLE_NAME}) request in the
 *       {@code inet} family to create table {@code "filter"} and awaits the kernel ACK.</li>
 * </ol>
 *
 * <p><b>Note on live kernel mutations:</b> Unlike message-building examples, these facade methods
 * transmit live requests to the Linux kernel and block briefly in {@code poll(2)} for the kernel
 * ACK. Modifying interfaces, IP addresses, or nftables rules typically requires
 * {@code CAP_NET_ADMIN} (or root privileges) and a valid target interface index (here {@code 2}
 * is an illustrative non-loopback index). For virtual-thread workloads, prefer the non-blocking
 * {@code build*Request(...)} methods paired with {@link com.network.netlink.core.NetlinkReader}.
 *
 * <p><b>Requirements:</b> Linux kernel with {@code AF_NETLINK} support and JVM flag
 * {@code --enable-native-access=ALL-UNNAMED}. On non-Linux systems,
 * {@link NetlinkSystem#openNetworkingOnly()} fails fast with an unsupported-OS
 * {@link Result.Failure}.
 *
 * <pre>{@code
 * mvn compile
 * java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.RouteAndNftablesExample
 * }</pre>
 */
public final class RouteAndNftablesExample {

    private RouteAndNftablesExample() {
    }

    /**
     * Runs the Classic Netlink networking example on Linux.
     *
     * @param args unused command-line arguments
     */
    public static void main(String[] args) {
        // -----------------------------------------------------------------------------------------
        // Step 1: Open RouteManager (NETLINK_ROUTE) and NftablesManager (NETLINK_NETFILTER) as a
        // single AutoCloseable unit via NetlinkSystem.openNetworkingOnly().
        //
        // Performs an upfront Linux OS check, creates and binds both AF_NETLINK sockets, and rolls
        // back (closes) RouteManager automatically if NftablesManager fails to open.
        // -----------------------------------------------------------------------------------------
        Result<NetlinkSystem, String> systemRes = NetlinkSystem.openNetworkingOnly();
        if (systemRes instanceof Result.Failure<NetlinkSystem, String>(var err)) {
            System.err.println("Could not open networking NetlinkSystem: " + err);
            return;
        }

        // Exiting the try-with-resources block closes both underlying sockets and off-heap buffers.
        try (NetlinkSystem netlink = systemRes.getOrThrow()) {
            RouteManager routes = netlink.routes();
            NftablesManager nftables = netlink.nftables();

            // -------------------------------------------------------------------------------------
            // Step 2: Bring interface index 2 UP via NETLINK_ROUTE (RTM_NEWLINK + ifinfomsg).
            // Sends NLM_F_REQUEST | NLM_F_ACK with IFF_UP set in both ifi_flags and ifi_change,
            // then waits for the kernel NLMSG_ERROR ACK (or errno such as -EPERM / -ENODEV).
            // -------------------------------------------------------------------------------------
            Result<Void, String> linkUp = routes.setInterfaceUp(2, true);

            // -------------------------------------------------------------------------------------
            // Step 3: Add IPv4 address 10.0.0.10/24 to interface index 2 via NETLINK_ROUTE
            // (RTM_NEWADDR + ifaddrmsg + TLV address attributes) and await the kernel ACK.
            // -------------------------------------------------------------------------------------
            Result<Void, String> addIp = routes.addIpAddress(2, "10.0.0.10", 24);

            // -------------------------------------------------------------------------------------
            // Step 4: Create an nftables table named "filter" in the dual-stack INET family
            // via NETLINK_NETFILTER (type = (NFNL_SUBSYS_NFTABLES << 8) | (NFT_MSG_NEWTABLE & 0xFF)
            // via NftablesManager.nftMsgType() + nfgenmsg + NFTA_TABLE_NAME="filter") with
            // NLM_F_CREATE | NLM_F_ACK and await the kernel ACK.
            // -------------------------------------------------------------------------------------
            Result<Void, String> addTable = nftables.createTable(NftablesManager.NFPROTO_INET, "filter");

            System.out.println("setInterfaceUp success: " + linkUp.isSuccess());
            System.out.println("addIpAddress success: " + addIp.isSuccess());
            System.out.println("createTable success: " + addTable.isSuccess());
        }
    }
}
