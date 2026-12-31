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
 * Walkthrough of off-heap Netlink message construction, protocol header serialization,
 * and stream/TLV parsing using Java's Foreign Function &amp; Memory (Panama) API
 * ({@link Arena} and {@link MemorySegment}).
 *
 * <p>Unlike live-socket examples, every operation here runs purely against off-heap native
 * memory buffers with zero kernel syscalls, so it executes identically on Linux, macOS, and
 * Windows.
 *
 * <p>This example demonstrates five stages:
 * <ol>
 *   <li><b>Message framing ({@link NetlinkMessageBuilder}):</b> Builds a Generic Netlink
 *       {@code nlctrl} request ({@code nlmsghdr} + {@code genlmsghdr} + 4-byte aligned
 *       {@code nlattr} TLV attributes) into an off-heap segment.</li>
 *   <li><b>Stream &amp; TLV parsing ({@link NetlinkMessageParser}):</b> Walks the serialized
 *       byte buffer, decodes the {@code nlmsghdr} and {@code genlmsghdr}, and extracts the
 *       C-string and 32-bit integer attributes.</li>
 *   <li><b>Classic protocol headers ({@link RtNetlinkHeader}, {@link NfNetlinkHeader}):</b>
 *       Round-trips {@code struct ifinfomsg} ({@code rtnetlink}) and {@code struct nfgenmsg}
 *       ({@code nfnetlink}, with big-endian {@code res_id}) through off-heap segments.</li>
 *   <li><b>{@code NLMSG_ERROR} ACK decoding:</b> Constructs a synthetic kernel ACK frame
 *       (errno {@code 0}) and decodes it via {@link NetlinkMessageParser#parseError}.</li>
 *   <li><b>Zero-allocation buffer reuse:</b> Serializes a new message directly into a
 *       pre-allocated off-heap TX buffer using {@link NetlinkMessageBuilder#buildInto}.</li>
 * </ol>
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
            // Wire layout produced in `wireBuffer`:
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
            // parseMessages() walks one or more 4-byte aligned nlmsghdr frames in the buffer.
            // Each ParsedMessage.payload() is a zero-copy slice starting right after the 16-byte
            // nlmsghdr: the first 4 bytes are genlmsghdr, followed immediately by nlattr TLVs.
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
            // - RtNetlinkHeader.linkToSegment(): writes a 16-byte `struct ifinfomsg`
            //   (AF_UNSPEC, type=1/ARPHRD_ETHER, ifIndex=2, flags=IFF_UP, change=IFF_UP).
            // - NfNetlinkHeader.toSegment(): writes a 4-byte `struct nfgenmsg`
            //   (NFPROTO_INET, NFNETLINK_V0, big-endian res_id=0x0001).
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
            // The Linux kernel acknowledges NLM_F_ACK requests by replying with an NLMSG_ERROR
            // (type=2) message carrying `struct nlmsgerr` (20 bytes: int32 error + echoed nlmsghdr).
            // An error field of 0 indicates success (ACK); negative values are -errno.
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
