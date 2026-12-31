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

import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkSocketTest {

    @Test
    @EnabledOnOs(OS.LINUX)
    @Tag("linux")
    @DisplayName("should open, bind, and close Netlink socket on Linux")
    void shouldManageSocketLifecycleOnLinux() {
        Result<NetlinkSocket, String> socketResult =
            NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, 0);

        assertTrue(NetlinkNative.isInitialized());
        assertTrue(socketResult.isSuccess(), "Expected AF_NETLINK socket to open on Linux: " + socketResult);

        try (NetlinkSocket socket = socketResult.getOrThrow()) {
            assertTrue(socket.getFileDescriptor() >= 0);
            Result<Void, String> bindRes = socket.bind(0, 0);
            assertTrue(bindRes.isSuccess());
            assertTrue(socket.joinMulticastGroup(-1).isFailure());
            assertTrue(socket.leaveMulticastGroup(-1).isFailure());
            assertTrue(socket.joinMulticastGroup(1).isSuccess());
            assertTrue(socket.leaveMulticastGroup(1).isSuccess());
        }
    }

    @Test
    @DisabledOnOs(OS.LINUX)
    @DisplayName("should report unsupported OS error without opening socket on non-Linux OS")
    void shouldFailCleanlyOnNonLinuxOs() {
        Result<NetlinkSocket, String> socketResult =
            NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, 0);

        assertTrue(socketResult.isFailure(), "Expected AF_NETLINK to fail cleanly on non-Linux OS");
        if (socketResult instanceof Result.Failure<NetlinkSocket, String>(var err)) {
            assertTrue(err.contains("Linux"), "Expected unsupported OS error mentioning Linux: " + err);
            assertTrue(
                err.contains(NetlinkConstants.currentOsName()),
                "Expected error to include detected OS name: " + err
            );
        }
    }

    @Test
    @DisplayName("should return Result.Failure for invalid socket type")
    void shouldFailForInvalidSocketType() {
        Result<NetlinkSocket, String> result = NetlinkSocket.newSocket(-999, 0);
        assertTrue(result.isFailure());
    }

    @Test
    @DisplayName("should verify Result map, flatMap, and mapFailure behavior")
    void shouldVerifyResultCombinators() {
        Result<Integer, String> ok = Result.success(10);
        assertTrue(ok.isSuccess());
        assertFalse(ok.isFailure());
        assertEquals(20, ok.map(v -> v * 2).getOrThrow());
        assertEquals(15, ok.flatMap(v -> Result.success(v + 5)).getOrThrow());
        assertEquals(10, ok.mapFailure(err -> "ignored").getOrThrow());

        Result<Integer, String> err = Result.failure("bad");
        assertTrue(err.isFailure());
        assertFalse(err.isSuccess());
        assertTrue(err.map(v -> v * 2).isFailure());
        assertTrue(err.flatMap(v -> Result.success(v + 5)).isFailure());

        Result<Integer, String> mappedErr = err.mapFailure(e -> "wrapped: " + e);
        assertTrue(mappedErr.isFailure());
        if (mappedErr instanceof Result.Failure<Integer, String>(var msg)) {
            assertEquals("wrapped: bad", msg);
        }
    }

    @Test
    @DisplayName("should actually close fd, be idempotent, and allow cross-thread close")
    void shouldCloseFdOnceAndBeIdempotentAcrossThreads() throws Throwable {
        // AF_UNIX (1), SOCK_DGRAM (2) works on both macOS and Linux to obtain a real OS socket fd
        int fd = (int) NetlinkNative.socket().invokeExact(1, 2, 0);
        assertTrue(fd >= 0, "Expected valid POSIX socket fd");

        NetlinkSocket socket = new NetlinkSocket(fd);
        assertFalse(socket.isClosed());

        // Close from a separate thread to confirm no confined-arena WrongThreadException
        Thread closer = new Thread(socket::close);
        closer.start();
        closer.join();

        assertTrue(socket.isClosed());

        // Proves the underlying OS fd was genuinely closed (second OS close returns -1 / EBADF)
        int secondOsClose = (int) NetlinkNative.close().invokeExact(fd);
        assertEquals(-1, secondOsClose, "Expected fd to already be closed by NetlinkSocket.close()");

        // Calling NetlinkSocket.close() again must be an idempotent no-op
        assertDoesNotThrow(socket::close);

        // Operations on a closed socket must fail cleanly
        assertTrue(socket.bind(0, 0).isFailure());
        assertTrue(socket.joinMulticastGroup(1).isFailure());
        assertTrue(socket.leaveMulticastGroup(1).isFailure());
    }

    @Test
    @DisplayName("should surface error when closing an invalid file descriptor")
    void shouldSurfaceCloseErrorForInvalidFd() {
        NetlinkSocket invalid = new NetlinkSocket(-1);
        assertThrows(IllegalStateException.class, invalid::close);
        assertTrue(invalid.isClosed());
        assertDoesNotThrow(invalid::close);
    }

    @Test
    @DisplayName("should reject non-positive receive buffer size")
    void shouldRejectInvalidReceiveBufferSize() {
        assertTrue(NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, 0, 0).isFailure());
        assertTrue(NetlinkSocket.newSocket(NetlinkConstants.SOCK_RAW, 0, -1024).isFailure());
    }

    @Test
    @DisplayName("should send, poll, receive non-blocking (MSG_DONTWAIT), and reuse the 32KB receive buffer")
    void shouldSendReceiveNonBlockingAndReuseBuffer() throws Throwable {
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

        int fd0;
        int fd1;
        try (Arena pairArena = Arena.ofConfined()) {
            MemorySegment fds = pairArena.allocate(ValueLayout.JAVA_INT, 2);
            // AF_UNIX (1), SOCK_DGRAM (2)
            int rc = (int) socketpair.invokeExact(1, 2, 0, fds);
            assertEquals(0, rc, "socketpair(AF_UNIX, SOCK_DGRAM) must succeed");
            fd0 = fds.getAtIndex(ValueLayout.JAVA_INT, 0);
            fd1 = fds.getAtIndex(ValueLayout.JAVA_INT, 1);
        }

        try (NetlinkSocket sender = new NetlinkSocket(fd0, NetlinkConstants.DEFAULT_RECV_BUFFER_SIZE, false);
             NetlinkSocket receiver = new NetlinkSocket(fd1, NetlinkConstants.DEFAULT_RECV_BUFFER_SIZE, false);
             Arena msgArena = Arena.ofConfined()) {

            assertEquals(32 * 1024, receiver.getReceiveBufferSize());

            // Non-blocking receive on empty socket returns EMPTY immediately (EAGAIN/EWOULDBLOCK)
            NetlinkSocket.ReceivedDatagram empty1 = receiver.receiveNonBlocking().getOrThrow();
            assertTrue(empty1.isEmpty());
            assertEquals(0L, empty1.bytesRead());

            // Timed poll on empty socket times out cleanly with EMPTY
            NetlinkSocket.ReceivedDatagram empty2 = receiver.receive(20).getOrThrow();
            assertTrue(empty2.isEmpty());

            // Send first datagram (off-heap native segment)
            byte[] payload1 = "first-netlink-frame".getBytes(StandardCharsets.UTF_8);
            MemorySegment seg1 = msgArena.allocate(payload1.length, 4);
            MemorySegment.copy(payload1, 0, seg1, ValueLayout.JAVA_BYTE, 0, payload1.length);

            assertEquals((long) payload1.length, sender.send(seg1).getOrThrow());

            NetlinkSocket.ReceivedDatagram dg1 = receiver.receive(500).getOrThrow();
            assertFalse(dg1.isEmpty());
            assertFalse(dg1.truncated());
            assertArrayEquals(payload1, dg1.copyBytes());
            long baseAddr1 = dg1.data().address();

            // Send second datagram (heap segment path) and verify the exact same off-heap receive buffer is reused
            byte[] payload2 = "second-datagram-payload".getBytes(StandardCharsets.UTF_8);
            assertEquals((long) payload2.length, sender.send(MemorySegment.ofArray(payload2)).getOrThrow());

            NetlinkSocket.ReceivedDatagram dg2 = receiver.receiveNonBlocking().getOrThrow();
            assertFalse(dg2.isEmpty());
            assertArrayEquals(payload2, dg2.copyBytes());
            assertEquals(baseAddr1, dg2.data().address(), "Receive buffer address must be reused across calls");

            // Invalid sends fail cleanly
            assertTrue(sender.send(null).isFailure());
            assertTrue(sender.send(MemorySegment.NULL).isFailure());

            // SO_RCVBUF & SO_SNDBUF configuration succeeds on live POSIX socket and rejects non-positive sizes
            assertTrue(receiver.setSocketReceiveBufferSize(0).isFailure());
            assertTrue(receiver.setSocketReceiveBufferSize(-1).isFailure());
            assertTrue(receiver.setSocketReceiveBufferSize(64 * 1024).isSuccess());
            assertTrue(sender.setSocketSendBufferSize(0).isFailure());
            assertTrue(sender.setSocketSendBufferSize(-1).isFailure());
            assertTrue(sender.setSocketSendBufferSize(64 * 1024).isSuccess());
        }
    }

    @Test
    @DisplayName("should safely unblock concurrent receive when closed and never block receiveNonBlocking")
    void shouldUnblockReceiveSafelyOnConcurrentClose() throws Throwable {
        int fd = (int) NetlinkNative.socket().invokeExact(1, 2, 0);
        assertTrue(fd >= 0);

        NetlinkSocket socket = new NetlinkSocket(fd, 4096, false);
        var recvResult = new java.util.concurrent.atomic.AtomicReference<Result<NetlinkSocket.ReceivedDatagram, String>>();
        Thread receiverThread = Thread.ofPlatform().start(() -> recvResult.set(socket.receive(5000)));

        Thread.sleep(30);
        // receiveNonBlocking must return immediately (never block for 5000ms) while receive() holds recvLock
        long startNs = System.nanoTime();
        Result<NetlinkSocket.ReceivedDatagram, String> concurrentNb = socket.receiveNonBlocking();
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertTrue(concurrentNb.isFailure());
        assertTrue(elapsedMs < 500, "receiveNonBlocking must not block waiting on receive(): took " + elapsedMs + "ms");

        long closeStartNs = System.nanoTime();
        socket.close();
        receiverThread.join(1000);
        long closeElapsedMs = (System.nanoTime() - closeStartNs) / 1_000_000L;

        assertFalse(receiverThread.isAlive(), "receive() must exit promptly after concurrent close()");
        assertTrue(closeElapsedMs < 500, "Wakeup pipe should unblock poll promptly: took " + closeElapsedMs + "ms");
        assertTrue(recvResult.get() != null && recvResult.get().isFailure());
        assertTrue(socket.setSocketReceiveBufferSize(64 * 1024).isFailure());
    }

    @Test
    @DisplayName("should await and validate NLMSG_ERROR ACK and errno responses via awaitAck")
    void shouldAwaitAckAndSurfaceKernelError() throws Throwable {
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

        int fd0;
        int fd1;
        try (Arena pairArena = Arena.ofConfined()) {
            MemorySegment fds = pairArena.allocate(ValueLayout.JAVA_INT, 2);
            assertEquals(0, (int) socketpair.invokeExact(1, 2, 0, fds));
            fd0 = fds.getAtIndex(ValueLayout.JAVA_INT, 0);
            fd1 = fds.getAtIndex(ValueLayout.JAVA_INT, 1);
        }

        try (NetlinkSocket peer = new NetlinkSocket(fd0, 4096, false);
             NetlinkSocket local = new NetlinkSocket(fd1, 4096, false);
             Arena arena = Arena.ofConfined()) {

            // Send ACK (errorCode = 0) for seq 42
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(ValueLayout.JAVA_INT, 0, 0);
            MemorySegment ackMsg = com.network.netlink.buffer.NetlinkMessageBuilder
                .create(com.network.netlink.buffer.NetlinkLayouts.NLMSG_ERROR)
                .sequence(42)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(peer.send(ackMsg).isSuccess());
            assertTrue(local.awaitAck(42, 1000).isSuccess());

            // Send kernel error (errno = -1 / EPERM) for seq 43
            ackPayload.set(ValueLayout.JAVA_INT, 0, -1);
            MemorySegment errMsg = com.network.netlink.buffer.NetlinkMessageBuilder
                .create(com.network.netlink.buffer.NetlinkLayouts.NLMSG_ERROR)
                .sequence(43)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();
            assertTrue(peer.send(errMsg).isSuccess());
            assertTrue(local.awaitAck(43, 1000).isFailure());
        }
    }

    @Test
    @DisplayName("should grow heap staging buffer geometrically and handle rapid repeated wakeups")
    void shouldGrowStagingBufferGeometricallyAndHandleRepeatedWakeups() throws Throwable {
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

        int fd0;
        int fd1;
        try (Arena pairArena = Arena.ofConfined()) {
            MemorySegment fds = pairArena.allocate(ValueLayout.JAVA_INT, 2);
            assertEquals(0, (int) socketpair.invokeExact(1, 2, 0, fds));
            fd0 = fds.getAtIndex(ValueLayout.JAVA_INT, 0);
            fd1 = fds.getAtIndex(ValueLayout.JAVA_INT, 1);
        }

        try (NetlinkSocket sender = new NetlinkSocket(fd0, 4096, false);
             NetlinkSocket receiver = new NetlinkSocket(fd1, 4096, false)) {

            // Send progressively larger heap-backed payloads to exercise replaceable Arena.ofAuto() growth
            assertFalse(receiver.isWakeupPipeInitialized(), "Wakeup pipe must stay lazy until first blocking poll");
            for (int size : new int[] { 64, 300, 900, 2000 }) {
                byte[] payload = new byte[size];
                payload[0] = (byte) (size & 0xFF);
                payload[size - 1] = (byte) ((size >>> 8) & 0xFF);

                assertEquals((long) size, sender.send(MemorySegment.ofArray(payload)).getOrThrow());
                NetlinkSocket.ReceivedDatagram dg = receiver.receive(500).getOrThrow();
                assertFalse(dg.isEmpty());
                assertArrayEquals(payload, dg.copyBytes());
            }
            assertEquals(2048L, sender.stagingBufferCapacity());

            // First blocking poll initializes wakeup pipe lazily
            assertTrue(receiver.receive(10).getOrThrow().isEmpty());
            assertTrue(receiver.isWakeupPipeInitialized(), "Wakeup pipe should be initialized after blocking poll");

            // Rapid repeated wakeup() calls must never block or lose subsequent wakeups
            for (int i = 0; i < 16; i++) {
                receiver.wakeup();
            }
            NetlinkSocket.ReceivedDatagram woke = receiver.receive(500).getOrThrow();
            assertTrue(woke.isEmpty());

            // Subsequent wakeup must still promptly wake an infinite poll(-1)
            Thread waker = Thread.ofPlatform().start(() -> {
                try {
                    Thread.sleep(30);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                receiver.wakeup();
            });
            long startNs = System.nanoTime();
            NetlinkSocket.ReceivedDatagram woke2 = receiver.receive(-1).getOrThrow();
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
            waker.join(1000);
            assertTrue(woke2.isEmpty());
            assertTrue(elapsedMs < 1000, "Wakeup after drain should unblock poll(-1) promptly: " + elapsedMs + "ms");
        }
    }

    @Test
    @DisplayName("should demultiplex out-of-order concurrent awaitAck calls without ACK stealing and clear staging on close")
    void shouldDemultiplexConcurrentOutOfOrderAcksAndClearStagingOnClose() throws Throwable {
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

        int fd0;
        int fd1;
        try (Arena pairArena = Arena.ofConfined()) {
            MemorySegment fds = pairArena.allocate(ValueLayout.JAVA_INT, 2);
            assertEquals(0, (int) socketpair.invokeExact(1, 2, 0, fds));
            fd0 = fds.getAtIndex(ValueLayout.JAVA_INT, 0);
            fd1 = fds.getAtIndex(ValueLayout.JAVA_INT, 1);
        }

        NetlinkSocket peer = new NetlinkSocket(fd0, 4096, false);
        NetlinkSocket local = new NetlinkSocket(fd1, 4096, false);
        try (Arena arena = Arena.ofConfined()) {
            // Send ACKs in reverse order: seq 200 first, then seq 100
            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(ValueLayout.JAVA_INT, 0, 0);

            MemorySegment ack200 = com.network.netlink.buffer.NetlinkMessageBuilder
                .create(com.network.netlink.buffer.NetlinkLayouts.NLMSG_ERROR)
                .sequence(200)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();
            MemorySegment ack100 = com.network.netlink.buffer.NetlinkMessageBuilder
                .create(com.network.netlink.buffer.NetlinkLayouts.NLMSG_ERROR)
                .sequence(100)
                .rawHeader(ackPayload)
                .build(arena)
                .getOrThrow();

            assertTrue(peer.send(ack200).isSuccess());
            assertTrue(peer.send(ack100).isSuccess());

            // Caller waiting for seq 100 reads seq 200 first and stashes it instead of dropping it
            assertTrue(local.awaitAck(100, 1000).isSuccess());
            // Caller waiting for seq 200 immediately receives the stashed ACK without timing out
            long startNs = System.nanoTime();
            assertTrue(local.awaitAck(200, 1000).isSuccess());
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
            assertTrue(elapsedMs < 200, "Stashed ACK should return immediately: took " + elapsedMs + "ms");

            // sendStaged works end-to-end and close() releases retained staging buffer + IoBuffers
            assertTrue(peer.hasIoBuffers());
            assertTrue(peer.isIoArenaAlive());
            assertTrue(peer.isWakeSignalArenaAlive());
            assertTrue(peer.sendStaged(16, buf -> buf.set(ValueLayout.JAVA_INT, 0, 1234)).isSuccess());
            var consumed = new java.util.concurrent.atomic.AtomicInteger();
            assertTrue(local.receiveAndConsume(500, dg -> consumed.set(dg.data().get(ValueLayout.JAVA_INT, 0))).getOrThrow());
            assertEquals(1234, consumed.get());
            assertTrue(peer.stagingBufferCapacity() >= 256L);
        } finally {
            peer.close();
            local.close();
        }
        assertEquals(0L, peer.stagingBufferCapacity(), "Staging buffer must be cleared on close()");
        assertFalse(peer.hasIoBuffers(), "IoBuffers must be cleared immediately on close()");
        assertFalse(peer.isIoArenaAlive(), "IoBuffers Arena.ofShared() must be closed deterministically on close()");
        assertFalse(peer.isWakeSignalArenaAlive(), "wakeSignalArena Arena.ofShared() must be closed deterministically on close()");
    }

    @Test
    @DisplayName("should deliver coalesced ACKs to concurrent awaitAck callers without hang and replay pre-pipe wakeups")
    void shouldDeliverCoalescedAcksToConcurrentCallersAndReplayPrePipeWakeup() throws Throwable {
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

        int fd0;
        int fd1;
        try (Arena pairArena = Arena.ofConfined()) {
            MemorySegment fds = pairArena.allocate(ValueLayout.JAVA_INT, 2);
            assertEquals(0, (int) socketpair.invokeExact(1, 2, 0, fds));
            fd0 = fds.getAtIndex(ValueLayout.JAVA_INT, 0);
            fd1 = fds.getAtIndex(ValueLayout.JAVA_INT, 1);
        }

        try (NetlinkSocket peer = new NetlinkSocket(fd0, 4096, false);
             NetlinkSocket local = new NetlinkSocket(fd1, 4096, false);
             Arena arena = Arena.ofConfined()) {

            // Pre-pipe wakeup must be replayed once the pipe is lazily created (never lost)
            assertFalse(local.isWakeupPipeInitialized());
            local.wakeup();
            long wakeStart = System.nanoTime();
            assertTrue(local.receive(-1).getOrThrow().isEmpty());
            long wakeElapsedMs = (System.nanoTime() - wakeStart) / 1_000_000L;
            assertTrue(wakeElapsedMs < 500, "Pre-pipe wakeup must unblock poll(-1) immediately: " + wakeElapsedMs + "ms");

            // Two concurrent awaitAck callers must both finish promptly from ONE coalesced datagram
            var resA = new java.util.concurrent.atomic.AtomicReference<Result<Void, String>>();
            var resB = new java.util.concurrent.atomic.AtomicReference<Result<Void, String>>();
            Thread tA = Thread.ofPlatform().start(() -> resA.set(local.awaitAck(301, 2000)));
            Thread tB = Thread.ofPlatform().start(() -> resB.set(local.awaitAck(302, 2000)));
            Thread.sleep(30);

            MemorySegment ackPayload = arena.allocate(20, 4);
            ackPayload.set(ValueLayout.JAVA_INT, 0, 0);
            MemorySegment ack301 = com.network.netlink.buffer.NetlinkMessageBuilder
                .create(com.network.netlink.buffer.NetlinkLayouts.NLMSG_ERROR)
                .sequence(301).rawHeader(ackPayload).build(arena).getOrThrow();
            MemorySegment ack302 = com.network.netlink.buffer.NetlinkMessageBuilder
                .create(com.network.netlink.buffer.NetlinkLayouts.NLMSG_ERROR)
                .sequence(302).rawHeader(ackPayload).build(arena).getOrThrow();

            long combinedLen = com.network.netlink.buffer.NetlinkLayouts.align4(ack301.byteSize()) + ack302.byteSize();
            MemorySegment coalesced = arena.allocate(combinedLen, 4);
            MemorySegment.copy(ack301, 0L, coalesced, 0L, ack301.byteSize());
            MemorySegment.copy(ack302, 0L, coalesced, com.network.netlink.buffer.NetlinkLayouts.align4(ack301.byteSize()), ack302.byteSize());

            long sendStart = System.nanoTime();
            assertTrue(peer.send(coalesced).isSuccess());
            tA.join(1000);
            tB.join(1000);
            long ackElapsedMs = (System.nanoTime() - sendStart) / 1_000_000L;

            assertFalse(tA.isAlive());
            assertFalse(tB.isAlive());
            assertTrue(resA.get() != null && resA.get().isSuccess(), "Caller A should receive ACK: " + resA.get());
            assertTrue(resB.get() != null && resB.get().isSuccess(), "Caller B should receive coalesced ACK: " + resB.get());
            assertTrue(ackElapsedMs < 500, "Both callers must complete promptly: took " + ackElapsedMs + "ms");
        }
    }
}
