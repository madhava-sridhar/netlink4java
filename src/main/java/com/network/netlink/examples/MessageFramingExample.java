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

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.protocol.classic.NfNetlinkHeader;
import com.network.netlink.protocol.classic.RtNetlinkHeader;
import com.network.netlink.protocol.generic.GenlHeader;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.List;

/**
 * Walkthrough of low-level off-heap Netlink message construction, protocol header serialization,
 * and stream/TLV parsing using Java's Foreign Function &amp; Memory (Panama) API
 * ({@link Arena} and {@link MemorySegment}).
 *
 * <p><b>When to use this layer while migrating off shell commands:</b> For common Linux tools
 * ({@code ip}, {@code tc}, {@code nft}, {@code ethtool}, {@code ovs-dpctl}, {@code auditctl},
 * {@code udevadm}, {@code getdelays}), start with the typed facade managers shown in
 * {@link RouteAndNftablesExample}, {@link GenericNetlinkExample}, and
 * {@link SystemMonitoringExample}. Drop down to {@link NetlinkMessageBuilder} and
 * {@link NetlinkMessageParser} when replacing a custom CLI or targeting a kernel Netlink subsystem
 * that does not yet have a dedicated facade—every shell tool below builds these exact wire frames
 * under the hood:
 * <ul>
 *   <li>{@code genl ctrl get name TASKSTATS} &rarr; {@code nlmsghdr} + {@code genlmsghdr} +
 *       {@code CTRL_ATTR_FAMILY_NAME} TLV (Steps 1–2)</li>
 *   <li>{@code ip link set dev eth0 up} &rarr; {@code struct ifinfomsg} via
 *       {@link RtNetlinkHeader#linkToSegment} (Step 3)</li>
 *   <li>{@code nft ...} &rarr; {@code struct nfgenmsg} via {@link NfNetlinkHeader#toSegment}
 *       (Step 3)</li>
 *   <li>Kernel exit status (replaces shell exit code + stderr) &rarr; {@code NLMSG_ERROR} ACK /
 *       {@code -errno} via {@link NetlinkMessageParser#parseError} (Step 4)</li>
 *   <li>Zero-allocation hot-path TX framing &rarr; {@link NetlinkMessageBuilder#buildInto}
 *       (Step 5)</li>
 * </ul>
 *
 * <p>Unlike live-socket examples, every operation here runs purely against off-heap native
 * memory buffers with zero kernel syscalls, so it executes identically on Linux, macOS, and
 * Windows.
 *
 * <pre>{@code
 * mvn compile
 * java --enable-native-access=ALL-UNNAMED -cp target/classes com.network.netlink.examples.MessageFramingExample
 * }</pre>
 */
public final class MessageFramingExample {

    private MessageFramingExample() {
    }

    /**
     * Runs the cross-platform off-heap message framing and parsing walkthrough.
     *
     * @param args unused command-line arguments
     */
    public static void main(String[] args) {
        // Arena.ofConfined() owns every off-heap MemorySegment allocated below and releases
        // all native memory deterministically when the try-with-resources block exits.
        try (Arena arena = Arena.ofConfined()) {
            // -------------------------------------------------------------------------------------
            // Step 1: Build a Generic Netlink message with 4-byte aligned TLV attributes.
            //
            // Wire equivalent of `genl ctrl get name TASKSTATS`:
            //   - nlmsghdr   (16 B): type=16 (GENL_ID_CTRL), flags=NLM_F_REQUEST|NLM_F_ACK,
            //                        seq=1, pid=0 (kernel)
            //   - genlmsghdr ( 4 B): cmd=3 (CTRL_CMD_GETFAMILY), version=1, reserved=0
            //   - nlattr #0  (16 B): type=2 (CTRL_ATTR_FAMILY_NAME), "TASKSTATS\0" + 2 B padding
            //   - nlattr #1  ( 8 B): type=1 (CTRL_ATTR_FAMILY_ID), int32 value 1024
            // Total = 44 bytes, all padded to 4-byte Netlink alignment boundaries (NLMSG_ALIGN).
            // -------------------------------------------------------------------------------------
            Result<MemorySegment, String> built = NetlinkMessageBuilder.create((short) 16)
                .flags((short) (NetlinkLayouts.NLM_F_REQUEST | NetlinkLayouts.NLM_F_ACK))
                .sequence(1)
                .portId(0)
                .genericHeader((byte) 3, GenlHeader.GENL_VERSION_1, GenlHeader.GENL_RESERVED_ZERO)
                .attrString((short) 2, "TASKSTATS")
                .attrInt((short) 1, 1024)
                .build(arena);

            MemorySegment wireBuffer = built.getOrThrow();
            System.out.println("Built Netlink message: " + wireBuffer.byteSize() + " bytes");

            // -------------------------------------------------------------------------------------
            // Step 2: Parse the Netlink message stream and extract TLV attributes.
            //
            // Replaces regex-scraping stdout from `genl ctrl get`: parseMessages() walks 4-byte
            // aligned nlmsghdr frames and extracts typed C-string / int32 TLV attributes directly.
            // -------------------------------------------------------------------------------------
            List<NetlinkMessageParser.ParsedMessage> messages =
                NetlinkMessageParser.parseMessages(wireBuffer, wireBuffer.byteSize()).getOrThrow();

            for (NetlinkMessageParser.ParsedMessage msg : messages) {
                GenlHeader.HeaderData genlHdr = GenlHeader.fromSegment(msg.payload()).getOrThrow();
                System.out.printf(
                    "Parsed nlmsghdr: type=%d seq=%d genlCmd=%d genlVersion=%d%n",
                    msg.type(), msg.sequence(), genlHdr.cmd(), genlHdr.version()
                );

                // Slice past the 4-byte genlmsghdr to obtain the contiguous TLV attribute region
                MemorySegment attrSlice = msg.payload().asSlice(
                    NetlinkLayouts.GENL_HDRLEN,
                    msg.payload().byteSize() - NetlinkLayouts.GENL_HDRLEN
                );
                List<NetlinkMessageParser.TlvAttribute> attrs =
                    NetlinkMessageParser.parseAttributes(attrSlice).getOrThrow();

                System.out.println("  Attr[0] type=" + attrs.get(0).type() + " value=" + attrs.get(0).asCString());
                System.out.println("  Attr[1] type=" + attrs.get(1).type() + " value=" + attrs.get(1).asInt());
            }

            // -------------------------------------------------------------------------------------
            // Step 3: Serialize and decode classic protocol headers (rtnetlink & nfnetlink).
            //
            // - RtNetlinkHeader.linkToSegment(): the 16-byte `struct ifinfomsg` carried by
            //   `ip link set dev eth0 up` (AF_UNSPEC, ARPHRD_ETHER, ifIndex=2, IFF_UP).
            // - NfNetlinkHeader.toSegment(): the 4-byte `struct nfgenmsg` carried by `nft`
            //   commands (NFPROTO_INET, NFNETLINK_V0, big-endian res_id=0x0001).
            // -------------------------------------------------------------------------------------
            MemorySegment linkSeg = RtNetlinkHeader.linkToSegment(
                arena, RtNetlinkHeader.AF_UNSPEC, (short) 1, 2, RtNetlinkHeader.IFF_UP, RtNetlinkHeader.IFF_UP
            ).getOrThrow();
            RtNetlinkHeader.LinkHeader linkHdr = RtNetlinkHeader.linkFromSegment(linkSeg).getOrThrow();
            System.out.println("Decoded ifinfomsg: ifIndex=" + linkHdr.index() + ", flags=" + linkHdr.flags());

            MemorySegment nfSeg = NfNetlinkHeader.toSegment(
                arena, NfNetlinkHeader.NFPROTO_INET, NfNetlinkHeader.NFNETLINK_V0, (short) 0x0001
            ).getOrThrow();
            NfNetlinkHeader.HeaderData nfHdr = NfNetlinkHeader.fromSegment(nfSeg).getOrThrow();
            System.out.println("Decoded nfgenmsg: family=" + nfHdr.family() + ", resId=" + nfHdr.resId());

            // -------------------------------------------------------------------------------------
            // Step 4: Build and decode a synthetic NLMSG_ERROR ACK frame.
            //
            // Replaces checking Process.exitValue() + stderr text: the Linux kernel acknowledges
            // NLM_F_ACK requests with an NLMSG_ERROR (type=2) carrying `struct nlmsgerr` (20 bytes).
            // error == 0 means success (ACK); negative values are standard Linux -errno codes.
            // -------------------------------------------------------------------------------------
            MemorySegment ackPayload = arena.allocate(NetlinkLayouts.NLMSGERR_HDRLEN, NetlinkLayouts.NLMSG_ALIGNTO);
            ackPayload.set(ValueLayout.JAVA_INT, 0, 0); // 0 == kernel ACK (non-zero == -errno)
            MemorySegment ackMsg = NetlinkMessageBuilder.create(NetlinkLayouts.NLMSG_ERROR)
                .sequence(1)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();

            NetlinkMessageParser.ParsedMessage parsedAck =
                NetlinkMessageParser.parseMessages(ackMsg, ackMsg.byteSize()).getOrThrow().getFirst();
            NetlinkMessageParser.NetlinkError nlErr = NetlinkMessageParser.parseError(parsedAck).getOrThrow();
            System.out.println("Parsed NLMSG_ERROR: isAck=" + nlErr.isAck() + ", errorCode=" + nlErr.errorCode());

            // -------------------------------------------------------------------------------------
            // Step 5: Reuse a pre-allocated off-heap buffer via buildInto() (zero allocation).
            //
            // For hot transmit paths, allocate a reusable MemorySegment once and pass it to
            // buildInto(). The returned segment is a slice of exact message length (24 bytes here:
            // 16-byte nlmsghdr + 8-byte int32 nlattr) backed by `reusableTxBuf`.
            // -------------------------------------------------------------------------------------
            MemorySegment reusableTxBuf = arena.allocate(256, NetlinkLayouts.NLMSG_ALIGNTO);
            MemorySegment reusedMsg = NetlinkMessageBuilder.create((short) 16)
                .flags(NetlinkLayouts.NLM_F_REQUEST)
                .sequence(2)
                .attrInt((short) 1, 2048)
                .buildInto(reusableTxBuf)
                .getOrThrow();
            System.out.println("Built into reusable buffer: " + reusedMsg.byteSize() + " bytes");
        }
    }
}
