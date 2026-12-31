# netlink4java

Pure Java implementation of the Linux Netlink protocol powered by Java's **Foreign Function & Memory (Panama) API** (`java.lang.foreign`), with zero JNI or native wrapper libraries.

## Features

- **Zero-JNI Panama FFM Bindings**: Direct native downcalls to POSIX `socket`, `bind`, `setsockopt`, `sendmsg`, `recvmsg`, and `close` via `java.lang.foreign.Linker`.
- **Off-Heap Memory Layouts**: Explicit `StructLayout` definitions and `VarHandle` accessors for `nlmsghdr`, `genlmsghdr`, `nlattr`, `nfgenmsg`, `nlmsgerr`, `ifinfomsg`, and `ifaddrmsg`, with 4-byte Linux Netlink alignment helpers (`NLMSG_ALIGN`, `NLA_ALIGN`).
- **Message Builder & Stream Parser**: Fluent `NetlinkMessageBuilder` for headers + 4-byte aligned TLV attributes, paired with `NetlinkMessageParser` for multi-part streams (`NLM_F_MULTI` / `NLMSG_DONE`), `NLMSG_ERROR` ACK/errno decoding, and TLV extraction.
- **Dynamic Multicast Membership**: Join and leave Netlink multicast groups dynamically via `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP` / `NETLINK_DROP_MEMBERSHIP`).
- **Reusable Generic Netlink Client**: `GenlFamilySpec`, `GenlController` (`nlctrl`), and `GenericNetlinkManager` let you target any `NETLINK_GENERIC` family without repeating framing or multicast boilerplate.
- **Subsystem Facades**:
  - **Networking**: `RouteManager` (`NETLINK_ROUTE`), `NftablesManager` (`NETLINK_NETFILTER`), `EthtoolManager` (`ethtool`), `OpenVSwitchManager` (`ovs_datapath` / `ovs_vport` / `ovs_flow`), and `PsampleManager` (`psample`).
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

## Package Architecture

```text
com.network.netlink/
├── core/
│   ├── NetlinkConstants.java       # AF_NETLINK, SOCK_RAW, SOCK_DGRAM, SOL_NETLINK, multicast options
│   ├── NetlinkNative.java          # Panama downcalls (socket, bind, setsockopt, sendmsg, recvmsg, close)
│   └── NetlinkSocket.java          # Confined Arena socket lifecycle + join/leave multicast groups
├── buffer/
│   ├── NetlinkLayouts.java         # StructLayouts, offsets, VarHandles, 4-byte alignment helpers
│   ├── NetlinkMessageBuilder.java  # Fluent off-heap message & TLV builder
│   └── NetlinkMessageParser.java   # Multi-part stream, NLMSG_ERROR/DONE, and TLV parser
├── protocol/
│   ├── classic/
│   │   ├── RtNetlinkHeader.java    # struct ifinfomsg & struct ifaddrmsg
│   │   └── NfNetlinkHeader.java    # struct nfgenmsg (big-endian res_id)
│   └── generic/
│       ├── GenlHeader.java         # struct genlmsghdr
│       ├── GenlFamilySpec.java     # Generic Netlink family descriptor & multicast groups
│       ├── GenlController.java     # nlctrl (GENL_ID_CTRL) family resolver & cache
│       └── GenericNetlinkManager.java # Reusable NETLINK_GENERIC client
├── facade/
│   ├── NetlinkSystem.java          # Unified AutoCloseable container with rollback
│   ├── networking/
│   │   ├── RouteManager.java       # NETLINK_ROUTE
│   │   ├── NftablesManager.java    # NETLINK_NETFILTER (nf_tables)
│   │   ├── EthtoolManager.java     # Generic Netlink: "ethtool"
│   │   ├── OpenVSwitchManager.java # Generic Netlink: "ovs_datapath" / "ovs_vport" / "ovs_flow"
│   │   └── PsampleManager.java     # Generic Netlink: "psample"
│   └── system/
│       ├── AuditManager.java       # NETLINK_AUDIT
│       ├── TaskStatsManager.java   # Generic Netlink: "TASKSTATS"
│       └── UeventManager.java      # NETLINK_KOBJECT_UEVENT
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

### 3. Unified Networking Entry Point (`NetlinkSystem`)

```java
import com.network.netlink.facade.NetlinkSystem;
import com.network.netlink.facade.networking.NftablesManager;
import com.network.netlink.util.Result;

Result<NetlinkSystem, String> sysRes = NetlinkSystem.openNetworkingOnly();
if (sysRes instanceof Result.Success<NetlinkSystem, String>(var sys)) {
    try (sys) {
        sys.routes().setInterfaceUp(2, true);
        sys.routes().addIpAddress(2, "10.0.0.10", 24);
        sys.nftables().createTable(NftablesManager.NFPROTO_INET, "filter");
    }
}
```

### 4. Parse Kernel Uevents

```java
import com.network.netlink.facade.system.UeventManager;
import java.nio.charset.StandardCharsets;

byte[] raw = "add@/devices/virtual/net/veth0\0ACTION=add\0SUBSYSTEM=net\0DEVNAME=veth0\0"
    .getBytes(StandardCharsets.UTF_8);

UeventManager.Uevent uevent = UeventManager.Uevent.fromBytes(raw).getOrThrow();
System.out.println(uevent.action() + " " + uevent.subsystem() + " " + uevent.devName());
```

## Examples

Runnable sample programs live in `src/main/java/com/network/netlink/examples/`:

- [MessageFramingExample.java](src/main/java/com/network/netlink/examples/MessageFramingExample.java) — Off-heap message building, header serialization (`genlmsghdr`, `ifinfomsg`, `nfgenmsg`), TLV parsing, and `NLMSG_ERROR` decoding (runs on any OS).
- [RouteAndNftablesExample.java](src/main/java/com/network/netlink/examples/RouteAndNftablesExample.java) — `NetlinkSystem`, `RouteManager`, and `NftablesManager` usage (Linux).
- [GenericNetlinkExample.java](src/main/java/com/network/netlink/examples/GenericNetlinkExample.java) — `GenlController`, `GenericNetlinkManager`, `EthtoolManager`, `OpenVSwitchManager`, and `PsampleManager` (Linux).
- [SystemMonitoringExample.java](src/main/java/com/network/netlink/examples/SystemMonitoringExample.java) — `UeventManager`, `AuditManager`, and `TaskStatsManager` payload encoding/decoding and socket setup.

Run the cross-platform framing example after compiling:

```bash
mvn compile
java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.MessageFramingExample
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

- Native `sendmsg` and `recvmsg` downcalls are bound in `NetlinkNative`; higher-level send/receive I/O transport helpers can be wired directly over the `MemorySegment` buffers produced by `NetlinkMessageBuilder` and the facade managers.
- Subsystem command IDs, attribute IDs, and struct offsets (such as `ethtool`, Open vSwitch, `psample`, and `taskstats`) follow standard Linux UAPI conventions—verify exact constants against your target kernel headers (`include/uapi/linux/*.h`) before production use.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
