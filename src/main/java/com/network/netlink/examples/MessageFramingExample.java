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
 * Demonstrates off-heap Netlink message construction, protocol header serialization,
 * and multi-part/TLV parsing using Panama {@link Arena} and {@link MemorySegment}.
 *
 * <p>This example operates purely on off-heap memory buffers and runs on any OS (Linux or macOS).
 */
public final class MessageFramingExample {

    private MessageFramingExample() {
    }

    public static void main(String[] args) {
        try (Arena arena = Arena.ofConfined()) {
            // 1. Build a Generic Netlink message with 4-byte aligned TLV attributes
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

            // 2. Parse the Netlink message stream and extract TLV attributes
            List<NetlinkMessageParser.ParsedMessage> messages =
                NetlinkMessageParser.parseMessages(wireBuffer, wireBuffer.byteSize()).getOrThrow();

            for (NetlinkMessageParser.ParsedMessage msg : messages) {
                GenlHeader.HeaderData genlHdr = GenlHeader.fromSegment(msg.payload()).getOrThrow();
                System.out.printf(
                    "Parsed nlmsghdr: type=%d seq=%d genlCmd=%d genlVersion=%d%n",
                    msg.type(), msg.sequence(), genlHdr.cmd(), genlHdr.version()
                );

                MemorySegment attrSlice = msg.payload().asSlice(
                    NetlinkLayouts.GENL_HDRLEN,
                    msg.payload().byteSize() - NetlinkLayouts.GENL_HDRLEN
                );
                List<NetlinkMessageParser.TlvAttribute> attrs =
                    NetlinkMessageParser.parseAttributes(attrSlice).getOrThrow();

                System.out.println("  Attr[0] type=" + attrs.get(0).type() + " value=" + attrs.get(0).asCString());
                System.out.println("  Attr[1] type=" + attrs.get(1).type() + " value=" + attrs.get(1).asInt());
            }

            // 3. Serialize and inspect classic protocol headers (rtnetlink & nfnetlink)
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

            // 4. Parse a synthetic NLMSG_ERROR ACK frame
            MemorySegment ackPayload = arena.allocate(NetlinkLayouts.NLMSGERR_HDRLEN, NetlinkLayouts.NLMSG_ALIGNTO);
            ackPayload.set(ValueLayout.JAVA_INT, 0, 0); // 0 == ACK
            MemorySegment ackMsg = NetlinkMessageBuilder.create(NetlinkLayouts.NLMSG_ERROR)
                .sequence(1)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();

            NetlinkMessageParser.ParsedMessage parsedAck =
                NetlinkMessageParser.parseMessages(ackMsg, ackMsg.byteSize()).getOrThrow().getFirst();
            NetlinkMessageParser.NetlinkError nlErr = NetlinkMessageParser.parseError(parsedAck).getOrThrow();
            System.out.println("Parsed NLMSG_ERROR: isAck=" + nlErr.isAck() + ", errorCode=" + nlErr.errorCode());

            // 5. Reuse a single pre-allocated buffer across messages using buildInto (zero off-heap growth)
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
