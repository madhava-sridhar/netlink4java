# netlink4java

Pure Java implementation of the Linux Netlink protocol powered by Java's **Foreign Function & Memory (Panama) API** (`java.lang.foreign`), with zero JNI or native wrapper libraries.

Replace brittle `ProcessBuilder` / `Runtime.exec(...)` calls to `ip`, `tc`, `nft`, `ethtool`, `ovs-dpctl`, `auditctl`, `udevadm`, and `getdelays` with direct, zero-fork, strongly-typed kernel Netlink calls.

## Features

- **Zero-JNI Panama FFM Bindings**: Direct native downcalls to POSIX `socket`, `bind`, `setsockopt`, `sendmsg`, `recvmsg`, `poll`, `pipe`, and `close` via `java.lang.foreign.Linker`.
- **Off-Heap Memory Layouts**: Explicit `StructLayout` definitions and `VarHandle` accessors for `nlmsghdr`, `genlmsghdr`, `nlattr`, `nfgenmsg`, `nlmsgerr`, `ifinfomsg`, `ifaddrmsg`, `rtmsg`, `ndmsg`, `fib_rule_hdr`, and `tcmsg`, with 4-byte Linux Netlink alignment helpers (`NLMSG_ALIGN`, `NLA_ALIGN`).
- **Message Builder & Stream Parser**: Fluent `NetlinkMessageBuilder` (including nested TLVs and zero-allocation `buildInto`) paired with `NetlinkMessageParser` for multi-part streams (`NLM_F_MULTI` / `NLMSG_DONE`), `NLMSG_ERROR` ACK/errno decoding, and streaming TLV visitors.
- **Sync & Async Socket I/O**: `NetlinkSocket` for single-socket send/receive/ACK exchanges plus `NetlinkReader` for dedicated-reader request/response multiplexing and multicast event dispatching.
- **Dynamic Multicast Membership**: Join and leave Netlink multicast groups dynamically via `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP` / `NETLINK_DROP_MEMBERSHIP`).
- **Reusable Generic Netlink Client**: `GenlFamilySpec`, `GenlController` (`nlctrl`), and `GenericNetlinkManager` let you target any `NETLINK_GENERIC` family without repeating framing or multicast boilerplate.
- **Subsystem Facades**:
  - **Networking**: `RouteManager` (`NETLINK_ROUTE`), `NftablesManager` (`NETLINK_NETFILTER`), `EthtoolManager` (`ethtool`), `OpenVSwitchManager` (`ovs_datapath` / `ovs_vport` / `ovs_flow` / `ovs_packet`), and `PsampleManager` (`psample`).
  - **System**: `AuditManager` (`NETLINK_AUDIT`), `TaskStatsManager` (`TASKSTATS`), and `UeventManager` (`NETLINK_KOBJECT_UEVENT`).
  - **Unified Entry Point**: `NetlinkSystem` manages opening and closing multiple managers with automatic rollback on failure.
- **Functional Error Handling**: Operations return `Result<T, E>` (`Success` / `Failure`) supporting `map`, `flatMap`, `mapFailure`, and Java 25 record pattern matching.

## Requirements

- **Java 25+** (compiled with `--release 25`)
- **JVM Flag**: `--enable-native-access=ALL-UNNAMED` (required for Panama native downcalls)
- **OS**: Linux kernel for live `AF_NETLINK` sockets. Off-heap message building, header serialization, TLV/uevent parsing, and cross-platform unit tests run on macOS and Linux.

## Maven Dependency

```xml
<dependency>
    <groupId>io.github.madhava-sridhar</groupId>
    <artifactId>netlink4java</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

When running your application or tests, pass the native access flag to the JVM:

```bash
java --enable-native-access=ALL-UNNAMED -cp ... your.MainClass
```

## Migrating from Shell Commands (`ProcessBuilder`)

Most Java applications interacting with the Linux networking or system stack start by spawning CLI tools (`ip`, `tc`, `nft`, `ethtool`, `ovs-dpctl`, `auditctl`, `udevadm`) via `ProcessBuilder` and scraping stdout/stderr. Switching to `netlink4java` eliminates process forks, shell-injection risks, locale/format drift, and regex parsing while returning structured records and kernel `-errno` diagnostics.

### Before vs. After

**Before (shelling out with `ProcessBuilder`):**

```java
Process p1 = new ProcessBuilder("ip", "link", "set", "dev", "eth0", "up").start();
if (p1.waitFor() != 0) throw new RuntimeException("ip link failed");

Process p2 = new ProcessBuilder("ip", "addr", "add", "10.0.0.10/24", "dev", "eth0").start();
if (p2.waitFor() != 0) throw new RuntimeException("ip addr failed");

Process p3 = new ProcessBuilder("nft", "add", "table", "inet", "filter").start();
if (p3.waitFor() != 0) throw new RuntimeException("nft failed");
```

**After (`netlink4java`):**

```java
import com.network.netlink.facade.NetlinkSystem;
import com.network.netlink.facade.networking.NftablesManager;
import com.network.netlink.util.Result;

Result<NetlinkSystem, String> sysRes = NetlinkSystem.openNetworkingOnly();
if (sysRes instanceof Result.Failure<NetlinkSystem, String>(var err)) {
    throw new IllegalStateException("Failed to open NetlinkSystem: " + err);
}
try (NetlinkSystem sys = sysRes.getOrThrow()) {
    int eth0 = sys.routes().listLinks().getOrThrow().stream()
        .filter(link -> "eth0".equals(link.name()))
        .findFirst().orElseThrow().index();

    sys.routes().setInterfaceUp(eth0, true).getOrThrow();
    sys.routes().addIpAddress(eth0, "10.0.0.10", 24).getOrThrow();
    sys.nftables().createTable(NftablesManager.NFPROTO_INET, "filter").getOrThrow();
}
```

### Shell Command Cheat Sheet

| Traditional Shell Command | `netlink4java` Manager & Method | Example |
| :--- | :--- | :--- |
| `ip link show` | `RouteManager.listLinks()` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip link set dev eth0 up` | `RouteManager.setInterfaceUp(ifIndex, true)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip link set dev eth0 mtu 9000` | `RouteManager.setInterfaceMtu(ifIndex, 9000)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip link add br0 type bridge` (also `veth`, `vlan`, `dummy`) | `RouteManager.createBridgeLink("br0")` (`createVethPair`, `createVlanLink`, `createDummyLink`) | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip addr add 10.0.0.10/24 dev eth0` | `RouteManager.addIpAddress(ifIndex, "10.0.0.10", 24)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip route add 192.168.100.0/24 via 10.0.0.1 dev eth0` | `RouteManager.addRoute("192.168.100.0", 24, "10.0.0.1", ifIndex, metric, table)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip route show` / `ip neigh show` | `RouteManager.listRoutes(AF_INET)` / `RouteManager.listNeighbors(AF_INET)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `ip rule add fwmark 0x10 table 100 priority 1000` | `RouteManager.addRule(PolicyRuleSpec)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `tc qdisc replace dev eth0 root handle 1: fq_codel` | `RouteManager.addQdisc(ifIndex, TC_H_ROOT, handle, "fq_codel", null)` (`NLM_F_CREATE \| NLM_F_REPLACE`) | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `nft add table inet filter` | `NftablesManager.createTable(NFPROTO_INET, "filter")` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }'` | `NftablesManager.createBaseChain(...)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `nft add rule inet filter input counter accept` | `NftablesManager.addRule(NFPROTO_INET, "filter", "input", exprs)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `nft list tables inet` | `NftablesManager.listTables(NFPROTO_INET)` | [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) |
| `genl ctrl get name ethtool` | `GenlController.buildGetFamilyRequest("ethtool", arena)` + `parseFamilySpecResponse(...)` | [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) |
| `ethtool -g eth0` / `ethtool -G eth0 rx 1024 tx 2048` | `EthtoolManager.getRings("eth0", timeoutMs)` / `setRings(...)` | [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) |
| `ethtool eth0` / `ethtool -K eth0 rx-gro off` | `EthtoolManager.getLinkState(...)`, `getLinkModes(...)`, `setFeatures(...)` | [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) |
| `ovs-dpctl dump-dps` / `ovs-dpctl dump-flows` | `OpenVSwitchManager.listDatapaths(...)`, `listFlows(...)` | [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) |
| `ovs-dpctl del-flows` | Request builder `OpenVSwitchManager.buildDeleteAllFlows(dpIfIndex, arena)` (send with `ovs.socket().send(req)` and verify `ovs.socket().awaitAck(seq, timeoutMs)`) | [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) |
| `psample` CLI (packet sample stream) | `PsampleManager.subscribePacketSamples()` + `parseSamplePackets(...)` | [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) |
| `udevadm monitor --kernel --property` / `--udev` | `UeventManager.open()` / `openUdev()` + `receiveNextEvent(timeoutMs)` | [SystemMonitoringExample.java](src/main/java/com/network/netlink/examples/SystemMonitoringExample.java) |
| `auditctl -s` / `auditctl -e 1` / `auditctl -l` | `AuditManager.getStatus(timeoutMs)`, `setStatus(...)`, `listRules(timeoutMs)` | [SystemMonitoringExample.java](src/main/java/com/network/netlink/examples/SystemMonitoringExample.java) |
| `getdelays -d -p <pid>` / `iotop` | `TaskStatsManager.getPidStats(pid, timeoutMs)` | [SystemMonitoringExample.java](src/main/java/com/network/netlink/examples/SystemMonitoringExample.java) |

## Package Architecture

```text
com.network.netlink/
├── core/
│   ├── NetlinkConstants.java       # AF_NETLINK, SOCK_RAW, SOCK_DGRAM, SOL_NETLINK, multicast options
│   ├── NetlinkNative.java          # Panama downcalls (socket, bind, setsockopt, sendmsg, recvmsg, poll, close)
│   ├── NetlinkSocket.java          # Shared Arena socket lifecycle, send/receive, awaitAck, multicast groups
│   └── NetlinkReader.java          # Dedicated reader loop for multiplexed requests & multicast dispatch
├── buffer/
│   ├── NetlinkLayouts.java         # StructLayouts, offsets, VarHandles, 4-byte alignment helpers
│   ├── NetlinkMessageBuilder.java  # Fluent off-heap message, nested TLV, and batch builder
│   └── NetlinkMessageParser.java   # Multi-part stream, NLMSG_ERROR/DONE, and streaming TLV parser
├── protocol/
│   ├── classic/
│   │   ├── RtNetlinkHeader.java    # ifinfomsg, ifaddrmsg, rtmsg, ndmsg, fib_rule_hdr, tcmsg
│   │   └── NfNetlinkHeader.java    # struct nfgenmsg (big-endian res_id)
│   └── generic/
│       ├── GenlHeader.java         # struct genlmsghdr
│       ├── GenlFamilySpec.java     # Generic Netlink family descriptor & multicast groups
│       ├── GenlController.java     # nlctrl (GENL_ID_CTRL) family resolver & cache
│       └── GenericNetlinkManager.java # Reusable NETLINK_GENERIC client
├── facade/
│   ├── NetlinkSystem.java          # Unified AutoCloseable container with rollback
│   ├── networking/
│   │   ├── RouteManager.java       # NETLINK_ROUTE (links, addrs, routes, neighbors, rules, TC)
│   │   ├── NftablesManager.java    # NETLINK_NETFILTER (atomic batches, tables, chains, rules, sets, objects, flowtables)
│   │   ├── EthtoolManager.java     # Generic Netlink: "ethtool"
│   │   ├── OpenVSwitchManager.java # Generic Netlink: "ovs_datapath" / "ovs_vport" / "ovs_flow" / "ovs_packet"
│   │   └── PsampleManager.java     # Generic Netlink: "psample"
│   └── system/
│       ├── AuditManager.java       # NETLINK_AUDIT
│       ├── TaskStatsManager.java   # Generic Netlink: "TASKSTATS"
│       └── UeventManager.java      # NETLINK_KOBJECT_UEVENT (kernel & libudev monitor frames)
├── util/
│   └── Result.java                 # Sealed Result<T, E> monad (Success / Failure)
└── examples/
    ├── MessageFramingExample.java
    ├── RouteAndNftablesExample.java
    ├── GenericNetlinkExample.java
    └── SystemMonitoringExample.java
```

## Quick Start

### 1. Build and Parse a Netlink Message Off-Heap

```java
import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;

try (Arena arena = Arena.ofConfined()) {
    MemorySegment msg = NetlinkMessageBuilder.create((short) 16)
        .flags((short) (NetlinkLayouts.NLM_F_REQUEST | NetlinkLayouts.NLM_F_ACK))
        .sequence(1)
        .genericHeader((byte) 3, (byte) 1, (short) 0)
        .attrString((short) 2, "TASKSTATS")
        .build(arena)
        .getOrThrow();

    List<NetlinkMessageParser.ParsedMessage> parsed =
        NetlinkMessageParser.parseMessages(msg, msg.byteSize()).getOrThrow();

    MemorySegment payload = parsed.getFirst().payload();
    MemorySegment attrSlice = payload.asSlice(NetlinkLayouts.GENL_HDRLEN, payload.byteSize() - NetlinkLayouts.GENL_HDRLEN);
    List<NetlinkMessageParser.TlvAttribute> attrs =
        NetlinkMessageParser.parseAttributes(attrSlice).getOrThrow();

    System.out.println("Family name attr: " + attrs.getFirst().asCString());
}
```

### 2. Generic Netlink & Multicast Subscriptions (`psample` / `ethtool` / OVS)

```java
import com.network.netlink.facade.networking.PsampleManager;
import com.network.netlink.util.Result;
import java.util.Map;

Result<Void, String> result = PsampleManager.open(
        (short) 28,
        (byte) 1,
        Map.of(PsampleManager.MULTICAST_GROUP_PACKETS, 1)
    )
    .flatMap(psample -> {
        try (psample) {
            return psample.subscribePacketSamples();
        }
    });
```

### 3. Parse Kernel Uevents (Offline Parsing)

Decode a raw NUL-delimited kernel uevent payload without opening a socket. For a live replacement of `udevadm monitor --kernel --property` on Linux, open `UeventManager.open()` and loop on `receiveNextEvent(timeoutMs)`:

```java
import com.network.netlink.facade.system.UeventManager;
import java.nio.charset.StandardCharsets;

byte[] raw = "add@/devices/virtual/net/veth0\0ACTION=add\0SUBSYSTEM=net\0DEVNAME=veth0\0"
    .getBytes(StandardCharsets.UTF_8);

UeventManager.Uevent uevent = UeventManager.Uevent.fromBytes(raw).getOrThrow();
System.out.println(uevent.action() + " " + uevent.subsystem() + " " + uevent.devName());
```

## Examples

Runnable sample programs in `src/main/java/com/network/netlink/examples/` pair traditional Linux shell commands with their `netlink4java` replacements:

- [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) — Replacing `ip link`, `ip addr`, `ip route`, `ip neigh`, `ip rule`, `tc qdisc`, and `nft` shell commands using `NetlinkSystem`, `RouteManager`, and `NftablesManager` (Linux).
- [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) — Replacing `genl ctrl`, `ethtool`, `ovs-dpctl`, and `psample` shell commands using `GenlController`, `GenericNetlinkManager`, `EthtoolManager`, `OpenVSwitchManager`, and `PsampleManager` (Linux).
- [SystemMonitoringExample.java](src/main/java/com/network/netlink/examples/SystemMonitoringExample.java) — Replacing `udevadm monitor`, `auditctl`, and `getdelays`/`iotop` using `UeventManager`, `AuditManager`, and `TaskStatsManager` (codecs run on any OS; live socket step runs on Linux).
- [MessageFramingExample.java](src/main/java/com/network/netlink/examples/MessageFramingExample.java) — Low-level off-heap message building, header serialization (`genlmsghdr`, `ifinfomsg`, `nfgenmsg`), TLV parsing, `NLMSG_ERROR` decoding, and zero-allocation buffer reuse for custom Netlink protocols (runs on any OS).

Run the cross-platform examples after compiling:

```bash
mvn compile
java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.MessageFramingExample
java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.SystemMonitoringExample
```

## Building and Testing

```bash
# Run all tests (Linux-only live socket tests are automatically skipped on macOS/Windows)
mvn test

# Run only cross-platform tests
mvn test -DexcludedGroups=linux

# Run only Linux live-socket tests (on Linux)
mvn test -Dgroups=linux
```

Linux-only tests are annotated with JUnit 5 `@EnabledOnOs(OS.LINUX)` and `@Tag("linux")`.

## Releasing

Stable releases use a two-phase staged workflow (`.github/workflows/publish.yml`) so Maven Central is never published irreversibly before the release commit is verified and tagged on `main`:

1. **Prepare the release commit on `main`** (directly or via a CI-verified PR):
   - Set `<version>` in `pom.xml` to the release version `X.Y.Z` (e.g. `mvn versions:set -DnewVersion=1.0.0 -DgenerateBackupPoms=false`).
   - Update `<scm><tag>` in `pom.xml` to `vX.Y.Z` (e.g. `v1.0.0`).
   - Commit and merge to `main`.
2. **Stage and tag via GitHub Actions:**
   - Run **Stage Stable Release to Maven Central** (`workflow_dispatch`) from branch `main` (with `dry_run: false`).
   - The workflow validates that it is running on `main`, that `pom.xml`'s `<version>` and `<scm><tag>` match `vX.Y.Z`, and that the tag does not already exist.
   - It runs `mvn clean deploy -P release` with `autoPublish=false` and `waitUntil=validated`, then pushes annotated tag `vX.Y.Z` pointing to that exact `main` commit. If tagging fails, the staged deployment is automatically dropped.
3. **Manually publish (or drop) in Sonatype Central Portal:**
   - Open the deployment URL and `deploymentId` logged in the workflow summary (`https://central.sonatype.com/publishing/deployments`).
   - Verify the staged artifacts and click **Publish** to release `X.Y.Z` permanently to Maven Central.
   - If you click **Drop** instead, also remove the unpublished git tag: `git push --delete origin vX.Y.Z`.
4. **Reset `main` for ongoing development:**
   - Update `<version>` in `pom.xml` to a development `-SNAPSHOT` (e.g. `1.0.1-SNAPSHOT`) and reset `<scm><tag>` to `HEAD`, then commit and push/merge to `main`.
   - **Nightly snapshot versioning:** `.github/workflows/publish-snapshot.yml` publishes nightly snapshots at 00:00 UTC (when `main` has commits in the last 24 hours) under `<latest-release-tag>-SNAPSHOT` (e.g. `1.0.0-SNAPSHOT` while `v1.0.0` is the latest reachable tag on `main`, falling back to `<pom-version>-SNAPSHOT` before any release tag exists)—not under the bumped `pom.xml` next-version snapshot coordinate.

## Notes

- **Concurrency & virtual threads:** Synchronous facade query/mutation helpers block in native `poll(2)` while awaiting kernel ACKs or dumps. For high-concurrency virtual-thread workloads, pair `NetlinkReader` with single-response / ACK requests (`build*Request(...)` + `sendAndReceive(...)`) and multicast event streams; multi-part `NLM_F_DUMP` queries should use the synchronous dump helpers (or dedicated sockets) rather than `NetlinkReader.sendAndReceive(...)`.
- **Generic Netlink IDs:** Linux assigns Generic Netlink family IDs and multicast group IDs dynamically per kernel/module load. Always resolve each family via `GenlController` (`CTRL_CMD_GETFAMILY` + `parseFamilySpecResponse(...)`) in production rather than hardcoding IDs from examples.
- **Kernel headers:** Subsystem command IDs, attribute IDs, and struct offsets (such as `ethtool`, Open vSwitch, `psample`, and `taskstats`) follow standard Linux UAPI conventions—verify exact constants against your target kernel headers (`include/uapi/linux/*.h`) before production use.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
