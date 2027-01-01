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
import com.network.netlink.protocol.classic.RtNetlinkHeader;
import com.network.netlink.util.Result;
import java.util.List;

/**
 * Shell-to-Netlink migration walkthrough for Linux networking ({@code ip}, {@code tc}, and
 * {@code nft}) using {@link RouteManager} ({@code NETLINK_ROUTE}) and {@link NftablesManager}
 * ({@code NETLINK_NETFILTER}) managed together via {@link NetlinkSystem}.
 *
 * <p>Java services commonly shell out via {@link ProcessBuilder} to {@code ip}, {@code tc}, and
 * {@code nft}, then parse stdout with regexes. Each step below pairs the traditional shell command
 * with its zero-fork, typed {@code netlink4java} equivalent:
 *
 * <table>
 *   <caption>Shell Command to netlink4java Mapping (Networking)</caption>
 *   <thead>
 *     <tr><th>Traditional Shell Command</th><th>netlink4java Equivalent</th></tr>
 *   </thead>
 *   <tbody>
 *     <tr><td>{@code ip link show}</td><td>{@link RouteManager#listLinks()}</td></tr>
 *     <tr><td>{@code ip link set dev eth0 up}</td><td>{@link RouteManager#setInterfaceUp(int, boolean)}</td></tr>
 *     <tr><td>{@code ip link set dev eth0 mtu 9000}</td><td>{@link RouteManager#setInterfaceMtu(int, int)}</td></tr>
 *     <tr><td>{@code ip link add br0 type bridge}</td><td>{@link RouteManager#createBridgeLink(String)}</td></tr>
 *     <tr><td>{@code ip addr add 10.0.0.10/24 dev eth0}</td><td>{@link RouteManager#addIpAddress(int, String, int)}</td></tr>
 *     <tr><td>{@code ip route add 192.168.100.0/24 via 10.0.0.1 dev eth0}</td><td>{@link RouteManager#addRoute(String, int, String, int, int, int)}</td></tr>
 *     <tr><td>{@code ip route show}</td><td>{@link RouteManager#listRoutes(byte)}</td></tr>
 *     <tr><td>{@code ip neigh show}</td><td>{@link RouteManager#listNeighbors(byte)}</td></tr>
 *     <tr><td>{@code ip rule add fwmark 0x10 table 100 priority 1000}</td><td>{@link RouteManager#addRule(RouteManager.PolicyRuleSpec)}</td></tr>
 *     <tr><td>{@code tc qdisc replace dev eth0 root handle 1: fq_codel}</td><td>{@link RouteManager#addQdisc(int, int, int, String, java.util.function.Consumer)} ({@code NLM_F_CREATE | NLM_F_REPLACE})</td></tr>
 *     <tr><td>{@code nft add table inet netlink4java_example}</td><td>{@link NftablesManager#createTable(byte, String)}</td></tr>
 *     <tr><td>{@code nft add chain inet netlink4java_example example_input '{ type filter hook input priority 0; policy accept; }'}</td><td>{@link NftablesManager#createBaseChain(byte, String, String, String, NftablesManager.ChainHook, int)}</td></tr>
 *     <tr><td>{@code nft add rule inet netlink4java_example example_input counter accept}</td><td>{@link NftablesManager#addRule(byte, String, String, List)}</td></tr>
 *     <tr><td>{@code nft list tables inet}</td><td>{@link NftablesManager#listTables(byte)}</td></tr>
 *   </tbody>
 * </table>
 *
 * <p><b>Warning — live kernel mutations:</b> These facade methods transmit live requests to the
 * Linux kernel and await kernel ACKs / multi-part dumps directly over {@code AF_NETLINK} sockets—no
 * child process forks, no shell quoting bugs, and no stdout text scraping. Modifying interfaces,
 * routes, qdiscs, or nftables rules typically requires {@code CAP_NET_ADMIN} (or root) and alters
 * host network state. Run this example only in an isolated test namespace/VM, pass an explicit
 * test interface name as {@code args[0]} (defaults to {@code "eth0"} and aborts if not found), and
 * note that nftables operations target a dedicated example-owned table
 * ({@code inet netlink4java_example} / {@code example_input}) rather than {@code inet filter} and
 * skip mutation if that table already exists. For high-concurrency virtual-thread single-response
 * requests, prefer the non-blocking {@code build*Request(...)} methods paired with
 * {@link com.network.netlink.core.NetlinkReader}.
 *
 * <p><b>Requirements:</b> Linux kernel with {@code AF_NETLINK} support and JVM flag
 * {@code --enable-native-access=ALL-UNNAMED}. On non-Linux systems,
 * {@link NetlinkSystem#openNetworkingOnly()} fails fast with an unsupported-OS
 * {@link Result.Failure}.
 *
 * <pre>{@code
 * mvn compile
 * java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.RouteAndNftablesExample eth0
 * }</pre>
 */
public final class RouteAndNftablesExample {

    private static final String EXAMPLE_NFT_TABLE = "netlink4java_example";
    private static final String EXAMPLE_NFT_CHAIN = "example_input";

    private RouteAndNftablesExample() {
    }

    /**
     * Runs the Classic Netlink networking migration example on Linux.
     *
     * @param args optional target interface name in {@code args[0]} (defaults to {@code "eth0"})
     */
    public static void main(String[] args) {
        String targetIfName = (args != null && args.length > 0 && !args[0].isBlank())
            ? args[0]
            : "eth0";
        // -----------------------------------------------------------------------------------------
        // Step 0: Open RouteManager (NETLINK_ROUTE) and NftablesManager (NETLINK_NETFILTER) as one
        // AutoCloseable unit. Rolls back RouteManager automatically if NftablesManager fails.
        // -----------------------------------------------------------------------------------------
        Result<NetlinkSystem, String> systemRes = NetlinkSystem.openNetworkingOnly();
        if (systemRes instanceof Result.Failure<NetlinkSystem, String>(var err)) {
            System.err.println("Could not open networking NetlinkSystem: " + err);
            return;
        }

        try (NetlinkSystem netlink = systemRes.getOrThrow()) {
            RouteManager routes = netlink.routes();
            NftablesManager nftables = netlink.nftables();

            // -------------------------------------------------------------------------------------
            // 1. List interfaces & look up an interface index (replaces `ip link show`)
            //
            // Before (shelling out + parsing stdout):
            //   new ProcessBuilder("ip", "-o", "link", "show").start()
            //   // parse "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 ..." with regex
            //
            // After (netlink4java): typed LinkInfo records directly from RTM_GETLINK dump.
            // -------------------------------------------------------------------------------------
            Result<List<RouteManager.LinkInfo>, String> linksRes = routes.listLinks();
            if (linksRes instanceof Result.Failure<List<RouteManager.LinkInfo>, String>(var err)) {
                System.err.println("Could not list interfaces (`ip link show`): " + err);
                return;
            }
            Integer resolvedIfIndex = null;
            for (RouteManager.LinkInfo link : linksRes.getOrThrow()) {
                System.out.printf("Link %d: %s mtu=%d up=%s%n",
                    link.index(), link.name(), link.mtu(), link.isUp());
                if (targetIfName.equals(link.name())) {
                    resolvedIfIndex = link.index();
                }
            }
            if (resolvedIfIndex == null) {
                System.err.println("Target interface '" + targetIfName + "' not found; skipping live link/route/qdisc mutations.");
                return;
            }
            int targetIfIndex = resolvedIfIndex;

            // -------------------------------------------------------------------------------------
            // 2. Interface state, MTU, and virtual links (replaces `ip link set` / `ip link add`)
            //
            // Before:
            //   ip link set dev eth0 up
            //   ip link set dev eth0 mtu 9000
            //   ip link add br0 type bridge
            //
            // After (netlink4java): RTM_NEWLINK requests with synchronous kernel ACK verification.
            // -------------------------------------------------------------------------------------
            Result<Void, String> linkUp = routes.setInterfaceUp(targetIfIndex, true);
            Result<Void, String> setMtu = routes.setInterfaceMtu(targetIfIndex, 9000);
            Result<Void, String> createBridge = routes.createBridgeLink("br0");

            // -------------------------------------------------------------------------------------
            // 3. IP addressing (replaces `ip addr add` / `ip addr show`)
            //
            // Before:
            //   ip addr add 10.0.0.10/24 dev eth0
            //
            // After (netlink4java): RTM_NEWADDR with ifaddrmsg + IFA_LOCAL/IFA_ADDRESS.
            // -------------------------------------------------------------------------------------
            Result<Void, String> addIp = routes.addIpAddress(targetIfIndex, "10.0.0.10", 24);

            // -------------------------------------------------------------------------------------
            // 4. Routing & neighbors (replaces `ip route add` / `ip route show` / `ip neigh show`)
            //
            // Before:
            //   ip route add 192.168.100.0/24 via 10.0.0.1 dev eth0 metric 100
            //   ip route show
            //   ip neigh show
            //
            // After (netlink4java): RTM_NEWROUTE / RTM_GETROUTE / RTM_GETNEIGH.
            // -------------------------------------------------------------------------------------
            Result<Void, String> addRoute = routes.addRoute(
                "192.168.100.0",
                24,
                "10.0.0.1",
                targetIfIndex,
                100,
                Byte.toUnsignedInt(RtNetlinkHeader.RT_TABLE_MAIN)
            );
            Result<List<RouteManager.RouteInfo>, String> routeList = routes.listRoutes(RtNetlinkHeader.AF_INET);
            Result<List<RouteManager.NeighborInfo>, String> neighList = routes.listNeighbors(RtNetlinkHeader.AF_INET);

            // -------------------------------------------------------------------------------------
            // 5. Policy routing rules (replaces `ip rule add`)
            //
            // Before:
            //   ip rule add fwmark 0x10 table 100 priority 1000
            //
            // After (netlink4java): RTM_NEWRULE with typed PolicyRuleSpec.
            // -------------------------------------------------------------------------------------
            RouteManager.PolicyRuleSpec ruleSpec = new RouteManager.PolicyRuleSpec(
                RtNetlinkHeader.AF_INET,
                1000,                           // explicit priority (null for kernel auto)
                RtNetlinkHeader.FR_ACT_TO_TBL,
                100,                            // target routing table
                null, 0,                        // src prefix (any)
                null, 0,                        // dst prefix (any)
                null, null,                     // iifName, oifName
                0x10, 0xFF                      // fwmark / fwmask
            );
            Result<Void, String> addPolicyRule = routes.addRule(ruleSpec);

            // -------------------------------------------------------------------------------------
            // 6. Traffic Control qdisc (replaces `tc qdisc replace`)
            //
            // Before:
            //   tc qdisc replace dev eth0 root handle 1: fq_codel
            //
            // After (netlink4java): RTM_NEWQDISC with NLM_F_CREATE | NLM_F_REPLACE (replaces any
            // existing root qdisc on targetIfIndex rather than failing if one already exists).
            // -------------------------------------------------------------------------------------
            Result<Void, String> addQdisc = routes.addQdisc(
                targetIfIndex,
                RtNetlinkHeader.TC_H_ROOT,
                RtNetlinkHeader.tcMakeHandle(1, 0),
                "fq_codel",
                null
            );

            // -------------------------------------------------------------------------------------
            // 7. nftables firewall rules (replaces `nft add table/chain/rule` & `nft list tables`)
            //
            // Targets a dedicated example-owned table/chain (inet netlink4java_example /
            // example_input) instead of modifying a host's existing `inet filter` table, and skips
            // mutation if that table already exists.
            //
            // Before:
            //   nft list tables inet
            //   nft add table inet netlink4java_example
            //   nft add chain inet netlink4java_example example_input \
            //       '{ type filter hook input priority 0; policy accept; }'
            //   nft add rule inet netlink4java_example example_input counter accept
            //
            // After (netlink4java): atomic NFNL_MSG_BATCH_BEGIN/END transactions over NETLINK_NETFILTER.
            // -------------------------------------------------------------------------------------
            Result<List<NftablesManager.TableInfo>, String> existingTables =
                nftables.listTables(NftablesManager.NFPROTO_INET);
            boolean exampleTableExists =
                existingTables instanceof Result.Success<List<NftablesManager.TableInfo>, String>(var list)
                    && list.stream().anyMatch(t -> EXAMPLE_NFT_TABLE.equals(t.name()));

            Result<Void, String> addTable = Result.failure("Skipped: " + EXAMPLE_NFT_TABLE + " already exists");
            Result<Void, String> addChain = addTable;
            Result<Void, String> addNftRule = addTable;
            if (existingTables.isSuccess() && !exampleTableExists) {
                addTable = nftables.createTable(NftablesManager.NFPROTO_INET, EXAMPLE_NFT_TABLE);
                addChain = nftables.createBaseChain(
                    NftablesManager.NFPROTO_INET,
                    EXAMPLE_NFT_TABLE,
                    EXAMPLE_NFT_CHAIN,
                    "filter",
                    new NftablesManager.ChainHook(NftablesManager.NF_INET_LOCAL_IN, 0, null),
                    NftablesManager.NF_ACCEPT
                );
                addNftRule = nftables.addRule(
                    NftablesManager.NFPROTO_INET,
                    EXAMPLE_NFT_TABLE,
                    EXAMPLE_NFT_CHAIN,
                    List.of(
                        NftablesManager.RuleExpression.counter(0L, 0L),
                        NftablesManager.RuleExpression.verdict(NftablesManager.NF_ACCEPT, null)
                    )
                );
            }
            Result<List<NftablesManager.TableInfo>, String> tables =
                nftables.listTables(NftablesManager.NFPROTO_INET);

            System.out.println("ip link set up:      " + linkUp.isSuccess());
            System.out.println("ip link set mtu:     " + setMtu.isSuccess());
            System.out.println("ip link add bridge:  " + createBridge.isSuccess());
            System.out.println("ip addr add:         " + addIp.isSuccess());
            System.out.println("ip route add:        " + addRoute.isSuccess());
            System.out.println("ip route show count: " + routeList.map(List::size));
            System.out.println("ip neigh show count: " + neighList.map(List::size));
            System.out.println("ip rule add:         " + addPolicyRule.isSuccess());
            System.out.println("tc qdisc replace:    " + addQdisc.isSuccess());
            System.out.println("nft add table:       " + addTable.isSuccess());
            System.out.println("nft add chain:       " + addChain.isSuccess());
            System.out.println("nft add rule:        " + addNftRule.isSuccess());
            System.out.println("nft list tables:     " + tables.map(List::size));
        }
    }
}
