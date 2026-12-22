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

package com.network.netlink.core;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageBuilder;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.util.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkReaderTest {

    private static int[] createUnixDatagramPair() throws Throwable {
        Linker linker = Linker.nativeLinker();
        MethodHandle socketpair = NetlinkNative.lookupSymbol(
            linker,
            linker.defaultLookup(),
            "socketpair",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS
            )
        ).orElseThrow();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment fds = arena.allocate(ValueLayout.JAVA_INT, 2);
            int rc = (int) socketpair.invokeExact(1, 2, 0, fds);
            assertEquals(0, rc, "socketpair(AF_UNIX, SOCK_DGRAM) must succeed");
            return new int[] {
                fds.getAtIndex(ValueLayout.JAVA_INT, 0),
                fds.getAtIndex(ValueLayout.JAVA_INT, 1)
            };
        }
    }

    @Test
    @DisplayName("should dispatch burst of unsolicited datagrams on a dedicated platform thread")
    void shouldDispatchBurstOnDedicatedPlatformThread() throws Throwable {
        int[] fds = createUnixDatagramPair();
        int burstCount = 5;
        CountDownLatch receivedLatch = new CountDownLatch(burstCount);
        AtomicReference<byte[]> lastPayload = new AtomicReference<>();
        AtomicBoolean ranOnVirtualThread = new AtomicBoolean(true);
        AtomicInteger seen = new AtomicInteger();

        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket local = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.start(local, dg -> {
                 ranOnVirtualThread.set(Thread.currentThread().isVirtual());
                 lastPayload.set(dg.copyBytes());
                 seen.incrementAndGet();
                 receivedLatch.countDown();
             })) {

            assertTrue(reader.isRunning());
            assertFalse(reader.hasSendSlotPool(), "Receive-only reader must not allocate sendSlotPool eagerly");
            // awaitAck must fail fast (not spin for 2s) when a NetlinkReader is attached to the socket
            long ackStart = System.nanoTime();
            assertTrue(local.awaitAck(123, 2000).isFailure());
            long ackMs = (System.nanoTime() - ackStart) / 1_000_000L;
            assertTrue(ackMs < 200, "awaitAck must fail fast when NetlinkReader is attached: took " + ackMs + "ms");
            byte[] expected = "multicast-event".getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < burstCount; i++) {
                assertEquals((long) expected.length, peer.send(MemorySegment.ofArray(expected)).getOrThrow());
            }

            assertTrue(receivedLatch.await(2, TimeUnit.SECONDS), "Timed out waiting for burst callbacks");
            assertEquals(burstCount, seen.get());
            assertFalse(ranOnVirtualThread.get(), "Reader loop must execute on a platform thread");
            assertArrayEquals(expected, lastPayload.get());
        }
    }

    @Test
    @DisplayName("should dispatch sequence-matched response asynchronously to virtual thread off readerThread")
    void shouldDispatchSequenceMatchedResponseToVirtualThread() throws Throwable {
        int[] fds = createUnixDatagramPair();

        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket client = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.start(client, null)) {

            int seq = 77;
            // Simulate kernel peer echoing back a response with the same nlmsg_seq
            Thread responder = Thread.ofPlatform().daemon(true).start(() -> {
                NetlinkSocket.ReceivedDatagram incoming = peer.receive(2000).getOrThrow();
                if (!incoming.isEmpty()) {
                    try (Arena respArena = Arena.ofConfined()) {
                        MemorySegment reply = NetlinkMessageBuilder.create((short) 16)
                            .sequence(seq)
                            .attrString((short) 2, "resolved-ok")
                            .build(respArena)
                            .getOrThrow();
                        peer.send(reply);
                    }
                }
            });

            // Invoke sendAndReceive from a virtual thread using its own confined Arena
            AtomicReference<Result<MemorySegment, String>> vtResult = new AtomicReference<>();
            AtomicReference<String> continuationThreadName = new AtomicReference<>();
            Thread vt = Thread.ofVirtual().start(() -> {
                try (Arena vtArena = Arena.ofConfined()) {
                    MemorySegment req = NetlinkMessageBuilder.create((short) 16)
                        .flags(NetlinkLayouts.NLM_F_REQUEST)
                        .sequence(seq)
                        .attrInt((short) 1, 123)
                        .build(vtArena)
                        .getOrThrow();
                    CompletableFuture<Result<MemorySegment, String>> fut = reader.sendAndReceive(seq, req);
                    fut.thenAccept(r -> continuationThreadName.set(Thread.currentThread().getName()));
                    vtResult.set(fut.get(2, TimeUnit.SECONDS));
                } catch (Exception e) {
                    vtResult.set(Result.failure("Unexpected exception: " + e.getMessage()));
                }
            });

            vt.join(3000);
            responder.join(3000);

            Result<MemorySegment, String> res = vtResult.get();
            assertTrue(res != null && res.isSuccess(), "Expected sequence-matched response: " + res);
            assertFalse(
                continuationThreadName.get() != null && continuationThreadName.get().startsWith("netlink-reader-"),
                "CompletableFuture continuation must not run on readerThread"
            );

            MemorySegment replyBuf = res.getOrThrow();
            assertFalse(replyBuf.isNative(), "Response copy should be heap-backed to avoid per-response Arena.ofAuto()");
            var parsed = NetlinkMessageParser.parseMessages(replyBuf, replyBuf.byteSize()).getOrThrow().getFirst();
            assertEquals(seq, parsed.sequence());
            var attrs = NetlinkMessageParser.parseAttributes(parsed.payload()).getOrThrow();
            assertEquals("resolved-ok", attrs.getFirst().asCString());
        }
    }

    @Test
    @DisplayName("should evict cancelled waiters, fail pending waiters on close, and validate config")
    void shouldEvictCancelledWaitersAndFailPendingOnClose() throws Throwable {
        int[] fds = createUnixDatagramPair();
        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket client = new NetlinkSocket(fds[1], 4096, false);
             Arena arena = Arena.ofConfined()) {

            assertFalse(peer.isClosed());
            assertThrows(IllegalArgumentException.class, () -> NetlinkReader.start(client, null, null, 0));

            NetlinkReader reader = NetlinkReader.start(client, null);
            MemorySegment req = NetlinkMessageBuilder.create((short) 16).sequence(99).build(arena).getOrThrow();

            // Cancelled future must be evicted immediately from pendingBySeq
            CompletableFuture<Result<MemorySegment, String>> cancelled = reader.sendAndReceive(98, req);
            cancelled.cancel(true);
            assertEquals(0, reader.pendingCount(), "Cancelled waiter must be evicted immediately");

            CompletableFuture<Result<MemorySegment, String>> pending = reader.sendAndReceive(99, req);
            Arena slotArena = reader.sendSlotArenaForTest();
            assertTrue(slotArena != null && slotArena.scope().isAlive(), "SendSlotPool Arena.ofShared() should be alive");
            // Duplicate in-flight sequence rejected immediately
            assertTrue(reader.sendAndReceive(99, req).join().isFailure());

            reader.close();
            assertFalse(reader.isRunning());
            assertFalse(slotArena.scope().isAlive(), "SendSlotPool Arena.ofShared() must be closed deterministically on close()");
            assertTrue(pending.get(2, TimeUnit.SECONDS).isFailure());
            assertEquals(0, reader.pendingCount());
            assertTrue(reader.sendAndReceive(100, req).join().isFailure());
        }
    }

    @Test
    @DisplayName("should timeout unanswered requests and auto-evict pendingBySeq entries")
    void shouldTimeoutAndAutoEvictUnansweredRequests() throws Throwable {
        int[] fds = createUnixDatagramPair();
        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket client = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.start(client, null);
             Arena arena = Arena.ofConfined()) {

            assertFalse(peer.isClosed());
            MemorySegment req = NetlinkMessageBuilder.create((short) 16).sequence(501).build(arena).getOrThrow();
            CompletableFuture<Result<MemorySegment, String>> fut = reader.sendAndReceive(501, req, 80L);

            Result<MemorySegment, String> res = fut.get(2, TimeUnit.SECONDS);
            assertTrue(res.isFailure(), "Expected timeout failure");
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500);
            while (reader.pendingCount() > 0 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(0, reader.pendingCount(), "Timed-out waiter must be evicted from pendingBySeq");
        }
    }

    @Test
    @DisplayName("should isolate uncaught onDatagram exceptions without killing readerThread")
    void shouldIsolateCallbackExceptionsWithoutKillingReader() throws Throwable {
        int[] fds = createUnixDatagramPair();
        AtomicInteger callCount = new AtomicInteger();
        AtomicReference<String> lastErr = new AtomicReference<>();
        CountDownLatch secondReceived = new CountDownLatch(1);

        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket local = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.start(
                 local,
                 dg -> {
                     if (callCount.incrementAndGet() == 1) {
                         throw new RuntimeException("boom in user callback");
                     }
                     secondReceived.countDown();
                 },
                 lastErr::set,
                 500
             )) {

            byte[] payload = "event-payload".getBytes(StandardCharsets.UTF_8);
            assertTrue(peer.send(MemorySegment.ofArray(payload)).isSuccess());
            assertTrue(peer.send(MemorySegment.ofArray(payload)).isSuccess());

            assertTrue(secondReceived.await(2, TimeUnit.SECONDS), "Reader must survive first callback exception");
            assertTrue(reader.isRunning());
            assertTrue(lastErr.get() != null && lastErr.get().contains("boom in user callback"));
        }
    }

    @Test
    @DisplayName("should shut down cleanly and fail waiters when underlying socket is closed externally")
    void shouldShutdownCleanlyOnExternalSocketClose() throws Throwable {
        int[] fds = createUnixDatagramPair();
        NetlinkSocket client = new NetlinkSocket(fds[1], 4096, false);
        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkReader reader = NetlinkReader.start(client, null);
             Arena arena = Arena.ofConfined()) {

            assertFalse(peer.isClosed());
            MemorySegment req = NetlinkMessageBuilder.create((short) 16).sequence(601).build(arena).getOrThrow();
            CompletableFuture<Result<MemorySegment, String>> pending = reader.sendAndReceive(601, req, 0L);

            // Close underlying socket externally without calling reader.close()
            client.close();

            Result<MemorySegment, String> res = pending.get(2, TimeUnit.SECONDS);
            assertTrue(res.isFailure(), "Pending waiter must fail when socket closes externally");

            // Give readerThread a moment to finish shutdownAfterLoopExit
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (reader.isRunning() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertFalse(reader.isRunning(), "Reader must stop cleanly when socket closes externally");
            assertEquals(0, reader.pendingCount());
            assertTrue(reader.sendAndReceive(602, req).join().isFailure());
        } finally {
            client.close();
        }
    }

    @Test
    @DisplayName("should deliver copied bytes off readerThread when using startAsync")
    void shouldDeliverBytesAsyncOffReaderThread() throws Throwable {
        int[] fds = createUnixDatagramPair();
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<byte[]> received = new AtomicReference<>();
        AtomicReference<String> callbackThreadName = new AtomicReference<>();

        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket local = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.startAsync(local, bytes -> {
                 callbackThreadName.set(Thread.currentThread().getName());
                 received.set(bytes);
                 latch.countDown();
             })) {

            assertTrue(reader.isRunning());
            byte[] expected = "async-multicast-event".getBytes(StandardCharsets.UTF_8);
            assertTrue(peer.send(MemorySegment.ofArray(expected)).isSuccess());

            assertTrue(latch.await(2, TimeUnit.SECONDS), "Timed out waiting for async byte callback");
            assertArrayEquals(expected, received.get());
            assertFalse(
                callbackThreadName.get() != null && callbackThreadName.get().startsWith("netlink-reader-"),
                "startAsync callback must not run on readerThread"
            );
        }
    }

    @Test
    @DisplayName("should dispatch coalesced multi-frame datagrams to multiple waiters and allow -1 pollIntervalMs with onError")
    void shouldDispatchCoalescedMultiFrameDatagramsAndAllowInfinitePollWithOnError() throws Throwable {
        int[] fds = createUnixDatagramPair();
        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket client = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.start(client, null, err -> {}, NetlinkReader.DEFAULT_POLL_INTERVAL_MS);
             Arena arena = Arena.ofConfined()) {

            assertTrue(reader.isRunning());
            MemorySegment req1 = NetlinkMessageBuilder.create((short) 16).sequence(701).build(arena).getOrThrow();
            MemorySegment req2 = NetlinkMessageBuilder.create((short) 16).sequence(702).build(arena).getOrThrow();

            CompletableFuture<Result<MemorySegment, String>> fut1 = reader.sendAndReceive(701, req1, 2000L);
            CompletableFuture<Result<MemorySegment, String>> fut2 = reader.sendAndReceive(702, req2, 2000L);

            // Drain client requests on peer, then send ONE coalesced datagram containing BOTH replies
            assertFalse(peer.receive(1000).getOrThrow().isEmpty());
            assertFalse(peer.receive(1000).getOrThrow().isEmpty());

            MemorySegment reply1 = NetlinkMessageBuilder.create((short) 16)
                .sequence(701).attrString((short) 1, "first").build(arena).getOrThrow();
            MemorySegment reply2 = NetlinkMessageBuilder.create((short) 16)
                .sequence(702).attrString((short) 1, "second").build(arena).getOrThrow();

            long combinedLen = NetlinkLayouts.align4(reply1.byteSize()) + reply2.byteSize();
            MemorySegment coalesced = arena.allocate(combinedLen, NetlinkLayouts.NLMSG_ALIGNTO);
            MemorySegment.copy(reply1, 0L, coalesced, 0L, reply1.byteSize());
            MemorySegment.copy(reply2, 0L, coalesced, NetlinkLayouts.align4(reply1.byteSize()), reply2.byteSize());
            assertTrue(peer.send(coalesced).isSuccess());

            MemorySegment res1 = fut1.get(2, TimeUnit.SECONDS).getOrThrow();
            MemorySegment res2 = fut2.get(2, TimeUnit.SECONDS).getOrThrow();
            var m1 = NetlinkMessageParser.parseMessages(res1, res1.byteSize()).getOrThrow().getFirst();
            var m2 = NetlinkMessageParser.parseMessages(res2, res2.byteSize()).getOrThrow().getFirst();
            assertEquals(701, m1.sequence());
            assertEquals(702, m2.sequence());
            assertEquals("first", NetlinkMessageParser.parseAttributes(m1.payload()).getOrThrow().getFirst().asCString());
            assertEquals("second", NetlinkMessageParser.parseAttributes(m2.payload()).getOrThrow().getFirst().asCString());
        }
    }

    @Test
    @DisplayName("should preserve FIFO order in startAsync and complete timeouts on callback pool instead of Delayer")
    void shouldPreserveFifoOrderAndCompleteTimeoutsOffDelayer() throws Throwable {
        int[] fds = createUnixDatagramPair();
        int count = 6;
        CountDownLatch fifoLatch = new CountDownLatch(count);
        java.util.List<Integer> observedOrder = new java.util.concurrent.CopyOnWriteArrayList<>();

        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket local = new NetlinkSocket(fds[1], 4096, false);
             NetlinkReader reader = NetlinkReader.startAsync(local, bytes -> {
                 observedOrder.add((int) bytes[0]);
                 fifoLatch.countDown();
             });
             Arena arena = Arena.ofConfined()) {

            for (int i = 0; i < count; i++) {
                assertTrue(peer.send(MemorySegment.ofArray(new byte[] { (byte) i })).isSuccess());
            }
            assertTrue(fifoLatch.await(2, TimeUnit.SECONDS));
            assertEquals(java.util.List.of(0, 1, 2, 3, 4, 5), observedOrder);

            // Timeout completion must run on reader's callback thread, NOT CompletableFutureDelayScheduler
            AtomicReference<String> timeoutThread = new AtomicReference<>();
            MemorySegment req = NetlinkMessageBuilder.create((short) 16).sequence(801).build(arena).getOrThrow();
            CompletableFuture<Result<MemorySegment, String>> fut = reader.sendAndReceive(801, req, 60L);
            fut.thenAccept(r -> timeoutThread.set(Thread.currentThread().getName()));
            assertTrue(fut.get(2, TimeUnit.SECONDS).isFailure());
            assertTrue(
                timeoutThread.get() == null || !timeoutThread.get().contains("CompletableFutureDelayScheduler"),
                "Timeout should not run on JVM-global CompletableFutureDelayScheduler: " + timeoutThread.get()
            );
        }
    }

    @Test
    @DisplayName("should close immediately without startup race, expire out-of-order deadlines, and avoid startAsync RPC deadlock")
    void shouldHandleImmediateCloseOutOfOrderDeadlinesAndReentrantStartAsyncRpc() throws Throwable {
        int[] fds = createUnixDatagramPair();
        try (NetlinkSocket peer = new NetlinkSocket(fds[0], 4096, false);
             NetlinkSocket client = new NetlinkSocket(fds[1], 4096, false);
             Arena arena = Arena.ofConfined()) {

            // 1. Rapid start() + immediate close() must never drop startup wakeup or stall for 2s
            long closeStart = System.nanoTime();
            for (int i = 0; i < 8; i++) {
                NetlinkReader r = NetlinkReader.start(client, null);
                r.close();
                assertFalse(r.isRunning());
            }
            long closeElapsedMs = (System.nanoTime() - closeStart) / 1_000_000L;
            assertTrue(closeElapsedMs < 1500, "Repeated immediate start/close must not stall: " + closeElapsedMs + "ms");

            // 2. Calling sendAndReceive().join() inside startAsync's onDatagramBytes must not deadlock
            AtomicReference<NetlinkReader> readerRef = new AtomicReference<>();
            CountDownLatch rpcFromCallbackDone = new CountDownLatch(1);
            AtomicReference<Result<MemorySegment, String>> nestedRpcRes = new AtomicReference<>();

            try (NetlinkReader reader = NetlinkReader.startAsync(client, bytes -> {
                if (bytes.length == 4 && bytes[0] == 0x55) {
                    try (Arena cbArena = Arena.ofConfined()) {
                        MemorySegment req = NetlinkMessageBuilder.create((short) 16)
                            .sequence(950).build(cbArena).getOrThrow();
                        nestedRpcRes.set(readerRef.get().sendAndReceive(950, req, 2000L).join());
                    } finally {
                        rpcFromCallbackDone.countDown();
                    }
                }
            })) {
                readerRef.set(reader);

                // Peer responder answers seq=950 once the async callback triggers it
                Thread responder = Thread.ofPlatform().daemon(true).start(() -> {
                    NetlinkSocket.ReceivedDatagram incoming = peer.receive(2000).getOrThrow();
                    if (!incoming.isEmpty()) {
                        try (Arena respArena = Arena.ofConfined()) {
                            MemorySegment reply = NetlinkMessageBuilder.create((short) 16)
                                .sequence(950).attrInt((short) 1, 42).build(respArena).getOrThrow();
                            peer.send(reply);
                        }
                    }
                });

                // Trigger onDatagramBytes
                assertTrue(peer.send(MemorySegment.ofArray(new byte[] { 0x55, 0, 0, 0 })).isSuccess());
                assertTrue(rpcFromCallbackDone.await(2, TimeUnit.SECONDS), "Re-entrant RPC inside startAsync deadlocked");
                responder.join(2000);
                assertTrue(nestedRpcRes.get() != null && nestedRpcRes.get().isSuccess());

                // 3. Min-heap out-of-order deadlines: long timeout (901) followed by short timeout (902)
                MemorySegment reqLong = NetlinkMessageBuilder.create((short) 16).sequence(901).build(arena).getOrThrow();
                MemorySegment reqShort = NetlinkMessageBuilder.create((short) 16).sequence(902).build(arena).getOrThrow();
                CompletableFuture<Result<MemorySegment, String>> longFut = reader.sendAndReceive(901, reqLong, 10_000L);
                CompletableFuture<Result<MemorySegment, String>> shortFut = reader.sendAndReceive(902, reqShort, 60L);

                long t0 = System.nanoTime();
                assertTrue(shortFut.get(1, TimeUnit.SECONDS).isFailure());
                long shortMs = (System.nanoTime() - t0) / 1_000_000L;
                assertTrue(shortMs < 600, "Shorter deadline must expire promptly ahead of longer deadline: " + shortMs + "ms");
                assertFalse(longFut.isDone(), "Longer deadline must remain pending");
                longFut.cancel(true);
            }
        }
    }
}
