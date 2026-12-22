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
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

public class NetlinkSocket implements AutoCloseable {

    // Shared package-private Cleaner so NetlinkSocket and NetlinkReader reuse one daemon thread
    static final Cleaner CLEANER = Cleaner.create();

    static final int MAX_DRAIN_BATCH = 64;
    private static final long POLLFD_SIZE = NetlinkLayouts.POLLFD_LAYOUT.byteSize();
    private static final long WAKE_DRAIN_BUF_SIZE = 64L;
    private static final long MAX_RETAINED_STAGING_BYTES = 64L * 1024L; // 64 KB high-water cap
    private static final int MAX_EARLY_ACKS = 256;

    private static final Result<ReceivedDatagram, String> EMPTY_RESULT = Result.success(ReceivedDatagram.EMPTY);

    private final int sockFd;
    private final int recvBufferSize;
    private final boolean useNetlinkPeerAddr;
    private final CleanupState cleanupState;
    private final Cleaner.Cleanable cleanable;

    // Separate send/receive locks serialize concurrent sends and concurrent receives independently
    private final ReentrantLock sendLock = new ReentrantLock();
    private final ReentrantLock recvLock = new ReentrantLock();
    private final AtomicInteger attachedReaders = new AtomicInteger(0);

    // Single-lock O(1) leader/follower coordinator for concurrent awaitAck() callers.
    // All four fields below are guarded exclusively by ackLock (zero cross-structure races,
    // zero signalAll() thundering herd, zero 50ms polling cap).
    private final ReentrantLock ackLock = new ReentrantLock();
    private boolean ackLeaderActive = false;
    private final HashMap<Integer, AckWaiter> ackWaiters = new HashMap<>();
    private final ArrayDeque<AckWaiter> followerQueue = new ArrayDeque<>();
    private final LinkedHashMap<Integer, Result<Void, String>> earlyAcks =
        new LinkedHashMap<>(16, 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Integer, Result<Void, String>> eldest) {
                return size() > MAX_EARLY_ACKS;
            }
        };

    private static final class AckWaiter {
        final int seq;
        final Condition cond;
        Result<Void, String> result;
        boolean promoted;

        AckWaiter(int seq, Condition cond) {
            this.seq = seq;
            this.cond = cond;
        }
    }

    // Grouped I/O off-heap buffers backed by a deterministic Arena.ofShared(), closed in close()
    // after fdLock.writeLock(), sendLock, and recvLock drain all in-flight operations.
    private volatile IoBuffers io;

    // Resizable staging buffer (capped at 64 KB) backed by a deterministic Arena.ofShared()
    // replaced and closed immediately under sendLock on resize and on close().
    private MemorySegment sendStagingBuf = MemorySegment.NULL;

    private static final class IoBuffers {
        final Arena arena;
        final MemorySegment recvBuffer;
        final MemorySegment recvAddr;
        final MemorySegment recvIov;
        final MemorySegment recvMsgHdr;
        final MemorySegment recvPollFds; // [0] = sockFd, [1] = wakeReadFd
        final MemorySegment recvErrnoState;
        final MemorySegment wakeDrainBuf;

        final MemorySegment sendAddr;
        final MemorySegment sendIov;
        final MemorySegment sendMsgHdr;
        final MemorySegment sendErrnoState;

        IoBuffers(int sockFd, int recvBufferSize, boolean useNetlinkPeerAddr) {
            Arena shared = Arena.ofShared();
            try {
                this.arena = shared;
                this.recvBuffer = shared.allocate(recvBufferSize, NetlinkLayouts.NLMSG_ALIGNTO);
                this.recvAddr = shared.allocate(NetlinkLayouts.SOCKADDR_NL_LAYOUT);
                this.recvIov = shared.allocate(NetlinkLayouts.IOVEC_LAYOUT);
                this.recvMsgHdr = shared.allocate(NetlinkLayouts.MSGHDR_LAYOUT);
                this.recvPollFds = shared.allocate(POLLFD_SIZE * 2L, NetlinkLayouts.POLLFD_LAYOUT.byteAlignment());
                this.recvErrnoState = shared.allocate(NetlinkNative.captureStateLayout());
                this.wakeDrainBuf = shared.allocate(WAKE_DRAIN_BUF_SIZE, 1L);

                this.sendAddr = shared.allocate(NetlinkLayouts.SOCKADDR_NL_LAYOUT);
                this.sendIov = shared.allocate(NetlinkLayouts.IOVEC_LAYOUT);
                this.sendMsgHdr = shared.allocate(NetlinkLayouts.MSGHDR_LAYOUT);
                this.sendErrnoState = shared.allocate(NetlinkNative.captureStateLayout());

                NetlinkLayouts.IOV_BASE.set(recvIov, recvBuffer);
                NetlinkLayouts.IOV_LEN.set(recvIov, (long) recvBufferSize);

                MemorySegment recvPeer = useNetlinkPeerAddr ? recvAddr : MemorySegment.NULL;
                int recvPeerLen = useNetlinkPeerAddr ? NetlinkLayouts.SOCKADDR_NL_LEN : 0;
                NetlinkLayouts.initMsgHdr(recvMsgHdr, recvPeer, recvPeerLen, recvIov, 1);

                recvPollFds.set(ValueLayout.JAVA_INT, 0L, sockFd);
                recvPollFds.set(ValueLayout.JAVA_SHORT, 4L, NetlinkConstants.POLLIN);
                recvPollFds.set(ValueLayout.JAVA_SHORT, 6L, (short) 0);

                recvPollFds.set(ValueLayout.JAVA_INT, POLLFD_SIZE, -1);
                recvPollFds.set(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 4L, NetlinkConstants.POLLIN);
                recvPollFds.set(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 6L, (short) 0);

                NetlinkLayouts.SOCKADDR_NL_FAMILY.set(sendAddr, (short) NetlinkConstants.AF_NETLINK);
                NetlinkLayouts.SOCKADDR_NL_PAD.set(sendAddr, (short) 0);
                NetlinkLayouts.SOCKADDR_NL_PID.set(sendAddr, 0);
                NetlinkLayouts.SOCKADDR_NL_GROUPS.set(sendAddr, 0);

                MemorySegment sendPeer = useNetlinkPeerAddr ? sendAddr : MemorySegment.NULL;
                int sendPeerLen = useNetlinkPeerAddr ? NetlinkLayouts.SOCKADDR_NL_LEN : 0;
                NetlinkLayouts.initMsgHdr(sendMsgHdr, sendPeer, sendPeerLen, sendIov, 1);
            } catch (Throwable t) {
                shared.close();
                throw t;
            }
        }
    }

    /**
     * Static cleanup state registered with {@link Cleaner}. Holds no reference to {@link NetlinkSocket},
     * ensuring abandoned sockets deterministically close their kernel FDs and all {@link Arena#ofShared()}
     * native allocations.
     */
    private static final class CleanupState implements Runnable {
        final int sockFd;
        final AtomicBoolean closed = new AtomicBoolean(false);
        final AtomicBoolean ioArenaClosed = new AtomicBoolean(false);
        final ReentrantReadWriteLock fdLock = new ReentrantReadWriteLock();
        final ReentrantLock wakeLock = new ReentrantLock();
        final Arena wakeSignalArena;
        final MemorySegment wakeSignalByte;
        final Arena ioArena;
        volatile Arena stagingArena;
        volatile int wakeReadFd = -1;
        volatile int wakeWriteFd = -1;
        volatile boolean wakePipeAttempted = false;
        volatile boolean wakePipeBroken = false;
        boolean wakePendingBeforePipe = false;

        CleanupState(int sockFd, Arena ioArena) {
            this.sockFd = sockFd;
            this.ioArena = ioArena;
            Arena wakeArena = Arena.ofShared();
            try {
                this.wakeSignalArena = wakeArena;
                this.wakeSignalByte = wakeArena.allocate(1L, 1L);
                this.wakeSignalByte.set(ValueLayout.JAVA_BYTE, 0L, (byte) 1);
            } catch (Throwable t) {
                wakeArena.close();
                throw t;
            }
        }

        /** Caller MUST hold {@code sendLock}. Replaces and immediately closes any previous staging arena. */
        void replaceStagingArena(Arena nextArena) {
            Arena prev = this.stagingArena;
            this.stagingArena = nextArena;
            if (prev != null) {
                prev.close();
            }
        }

        /** Closes the staging arena (under {@code sendLock} during close(), or from Cleaner after GC). */
        void closeStagingArena() {
            Arena prev = this.stagingArena;
            this.stagingArena = null;
            if (prev != null) {
                prev.close();
            }
        }

        /** Closes the I/O shared arena exactly once (under {@code recvLock} during close(), or from Cleaner). */
        void closeIoArena() {
            if (ioArenaClosed.compareAndSet(false, true)) {
                ioArena.close();
            }
        }

        /**
         * Lazily creates the non-blocking CLOEXEC wakeup pipe on first blocking poll (or eagerly
         * when {@link NetlinkReader} attaches). Replays any wakeup signaled prior to pipe creation
         * so a concurrent wakeup or {@code NetlinkReader.close()} can never be lost.
         */
        int ensureWakeupPipe(MemorySegment recvPollFds) {
            if (wakePipeBroken) {
                return -1;
            }
            int existing = wakeReadFd;
            if (existing >= 0 || wakePipeAttempted) {
                return existing;
            }
            wakeLock.lock();
            try {
                if (closed.get() || wakePipeAttempted) {
                    return wakeReadFd;
                }
                wakePipeAttempted = true;
                int[] pipe = createNonBlockingCloexecPipe();
                wakeReadFd = pipe[0];
                wakeWriteFd = pipe[1];
                if (wakeReadFd >= 0) {
                    if (recvPollFds != null) {
                        recvPollFds.set(ValueLayout.JAVA_INT, POLLFD_SIZE, wakeReadFd);
                        recvPollFds.set(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 4L, NetlinkConstants.POLLIN);
                        recvPollFds.set(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 6L, (short) 0);
                    }
                    if (wakePendingBeforePipe) {
                        wakePendingBeforePipe = false;
                        writeWakeByte(wakeWriteFd);
                    }
                }
                return wakeReadFd;
            } finally {
                wakeLock.unlock();
            }
        }

        void signalWakeup() {
            if (wakePipeBroken) {
                return;
            }
            int writeFd = wakeWriteFd;
            if (writeFd >= 0) {
                writeWakeByte(writeFd);
                return;
            }
            // Record pending wakeup under wakeLock if pipe has not yet been created
            wakeLock.lock();
            try {
                if (closed.get() || wakePipeBroken) {
                    return;
                }
                int fd = wakeWriteFd;
                if (fd >= 0) {
                    writeWakeByte(fd);
                } else {
                    wakePendingBeforePipe = true;
                }
            } finally {
                wakeLock.unlock();
            }
        }

        private void writeWakeByte(int writeFd) {
            try {
                long ignored = (long) NetlinkNative.write().invokeExact(writeFd, wakeSignalByte, 1L);
            } catch (Throwable ignored) {
            }
        }

        /**
         * Marks a wakeup pipe that reported {@code POLLERR}/{@code POLLHUP}/{@code POLLNVAL} as
         * disabled so {@code poll(2)} stops monitoring it (preventing a 100% CPU busy-spin).
         * Actual FD closure remains strictly inside {@link #closeInternal} under {@code fdLock.writeLock()}
         * so concurrent {@code signalWakeup()} calls can never touch a recycled FD.
         */
        void markWakeupPipeBroken() {
            wakePipeBroken = true;
        }

        @Override
        public void run() {
            closeInternal(false);
            closeStagingArena();
            closeIoArena();
        }

        void closeInternal(boolean throwOnError) {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            wakeLock.lock();
            try {
                wakePipeAttempted = true;
                if (wakeWriteFd >= 0) {
                    writeWakeByte(wakeWriteFd);
                }
            } finally {
                wakeLock.unlock();
            }

            RuntimeException closeError = null;
            fdLock.writeLock().lock();
            try {
                try {
                    int rc = (int) NetlinkNative.close().invokeExact(sockFd);
                    if (rc < 0) {
                        closeError = new IllegalStateException(
                            "Failed to close Netlink socket fd " + sockFd + ". Error code: " + rc
                        );
                    }
                } catch (Throwable t) {
                    closeError = (t instanceof RuntimeException re)
                        ? re
                        : new RuntimeException("Failed to close Netlink socket fd " + sockFd, t);
                } finally {
                    closeFdQuietly(wakeReadFd);
                    closeFdQuietly(wakeWriteFd);
                    wakeReadFd = -1;
                    wakeWriteFd = -1;
                    wakeSignalArena.close();
                }
            } finally {
                fdLock.writeLock().unlock();
            }
            if (throwOnError && closeError != null) {
                throw closeError;
            }
        }
    }

    /**
     * View over a datagram received into the socket's reused off-heap receive buffer.
     *
     * <p><b>Lifetime:</b> {@code data} is a zero-copy slice of the socket's reused receive buffer
     * and remains valid only while the caller holds exclusive access (e.g., inside
     * {@link #receiveAndConsume(int, Consumer)} or single-consumer {@link #receive(int)}).
     * Call {@link #copyBytes()} or parse the message before the next receive call.
     */
    public record ReceivedDatagram(
        MemorySegment data,
        long bytesRead,
        boolean truncated
    ) {
        public static final ReceivedDatagram EMPTY = new ReceivedDatagram(MemorySegment.NULL, 0L, false);

        public boolean isEmpty() {
            return bytesRead <= 0L;
        }

        public byte[] copyBytes() {
            if (bytesRead <= 0L) {
                return new byte[0];
            }
            return data.asSlice(0L, bytesRead).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    // Package-private constructors (also used by newSocket and unit tests)
    NetlinkSocket(int sockFd) {
        this(sockFd, NetlinkConstants.DEFAULT_RECV_BUFFER_SIZE, false);
    }

    NetlinkSocket(int sockFd, int recvBufferSize, boolean useNetlinkPeerAddr) {
        this.sockFd = sockFd;
        this.recvBufferSize = recvBufferSize;
        this.useNetlinkPeerAddr = useNetlinkPeerAddr;
        IoBuffers buffers = new IoBuffers(sockFd, recvBufferSize, useNetlinkPeerAddr);
        CleanupState state = null;
        try {
            state = new CleanupState(sockFd, buffers.arena);
            this.io = buffers;
            this.cleanupState = state;
            this.cleanable = CLEANER.register(this, state);
        } catch (Throwable t) {
            if (state != null) {
                state.wakeSignalArena.close();
            }
            buffers.arena.close();
            throw t;
        }
    }

    void attachReader() {
        attachedReaders.incrementAndGet();
        ensureWakeupPipeReady();
    }

    void detachReader() {
        attachedReaders.updateAndGet(v -> Math.max(0, v - 1));
    }

    /**
     * Eagerly initializes the wakeup pipe (called by {@link NetlinkReader} before starting
     * {@code readerThread} so startup wakeups and immediate {@code close()} are never lost).
     */
    void ensureWakeupPipeReady() {
        recvLock.lock();
        try {
            IoBuffers buffers = this.io;
            if (buffers != null && !cleanupState.closed.get()) {
                cleanupState.ensureWakeupPipe(buffers.recvPollFds);
            }
        } finally {
            recvLock.unlock();
        }
    }

    private static int[] createNonBlockingCloexecPipe() {
        int wakeRead = -1;
        int wakeWrite = -1;
        try (Arena tmp = Arena.ofConfined()) {
            MemorySegment pipeFds = tmp.allocate(ValueLayout.JAVA_INT, 2);
            var pipe2Opt = NetlinkNative.pipe2();
            if (pipe2Opt.isPresent()) {
                int rc = (int) pipe2Opt.get().invokeExact(
                    pipeFds,
                    NetlinkConstants.O_CLOEXEC | NetlinkConstants.O_NONBLOCK
                );
                if (rc == 0) {
                    return new int[] {
                        pipeFds.getAtIndex(ValueLayout.JAVA_INT, 0),
                        pipeFds.getAtIndex(ValueLayout.JAVA_INT, 1)
                    };
                }
            }
            int rc = (int) NetlinkNative.pipe().invokeExact(pipeFds);
            if (rc == 0) {
                wakeRead = pipeFds.getAtIndex(ValueLayout.JAVA_INT, 0);
                wakeWrite = pipeFds.getAtIndex(ValueLayout.JAVA_INT, 1);
                if (configurePipeFd(wakeRead) && configurePipeFd(wakeWrite)) {
                    return new int[] { wakeRead, wakeWrite };
                }
                closeFdQuietly(wakeRead);
                closeFdQuietly(wakeWrite);
            }
        } catch (Throwable ignored) {
            closeFdQuietly(wakeRead);
            closeFdQuietly(wakeWrite);
        }
        return new int[] { -1, -1 };
    }

    private static boolean configurePipeFd(int fd) throws Throwable {
        int fdRc = (int) NetlinkNative.fcntlInt().invokeExact(
            fd,
            NetlinkConstants.F_SETFD,
            NetlinkConstants.FD_CLOEXEC
        );
        if (fdRc < 0) {
            return false;
        }
        int flags = (int) NetlinkNative.fcntlInt().invokeExact(fd, NetlinkConstants.F_GETFL, 0);
        if (flags < 0) {
            return false;
        }
        int flRc = (int) NetlinkNative.fcntlInt().invokeExact(
            fd,
            NetlinkConstants.F_SETFL,
            flags | NetlinkConstants.O_NONBLOCK
        );
        return flRc >= 0;
    }

    public static Result<NetlinkSocket, String> newSocket(int socketType, int protocol) {
        return newSocket(socketType, protocol, NetlinkConstants.DEFAULT_RECV_BUFFER_SIZE);
    }

    public static Result<NetlinkSocket, String> newSocket(int socketType, int protocol, int recvBufferSize) {
        if (recvBufferSize <= 0) {
            return Result.failure("Receive buffer size must be positive: " + recvBufferSize);
        }
        Result<Void, String> osCheck = NetlinkConstants.requireLinux();
        if (osCheck instanceof Result.Failure<Void, String>(var osErr)) {
            return Result.failure(osErr);
        }
        if (!NetlinkNative.isInitialized()) {
            var initResult = NetlinkNative.init();
            if (!initResult.success()) {
                return Result.failure("Native initialization failed: " + initResult.message());
            }
        }

        int fd;
        try {
            fd = (int) NetlinkNative.socket().invokeExact(
                NetlinkConstants.AF_NETLINK,
                socketType | NetlinkConstants.SOCK_CLOEXEC | NetlinkConstants.SOCK_NONBLOCK,
                protocol
            );
        } catch (Throwable t) {
            return Result.failure("Failed to initialize Netlink socket: " + t.getMessage());
        }

        if (fd < 0) {
            return Result.failure("Failed to create Netlink socket. Error code: " + fd);
        }

        try {
            return Result.success(new NetlinkSocket(fd, recvBufferSize, true));
        } catch (Throwable t) {
            closeFdQuietly(fd);
            return Result.failure("Failed to initialize Netlink socket resources: " + t.getMessage());
        }
    }

    public Result<Void, String> bind(int portId, int groups) {
        var readLock = cleanupState.fdLock.readLock();
        readLock.lock();
        try {
            if (cleanupState.closed.get()) {
                return Result.failure("Netlink socket is closed");
            }
            try (Arena callArena = Arena.ofConfined()) {
                MemorySegment addr = callArena.allocate(NetlinkLayouts.SOCKADDR_NL_LAYOUT);
                NetlinkLayouts.SOCKADDR_NL_FAMILY.set(addr, (short) NetlinkConstants.AF_NETLINK);
                NetlinkLayouts.SOCKADDR_NL_PAD.set(addr, (short) 0);
                NetlinkLayouts.SOCKADDR_NL_PID.set(addr, portId);
                NetlinkLayouts.SOCKADDR_NL_GROUPS.set(addr, groups);

                int result = (int) NetlinkNative.bind().invokeExact(sockFd, addr, NetlinkLayouts.SOCKADDR_NL_LEN);
                if (result < 0) {
                    return Result.failure("Failed to bind Netlink socket. Error code: " + result);
                }
                return Result.success(null);
            }
        } catch (Throwable t) {
            return Result.failure("Bind operation exception: " + t.getMessage());
        } finally {
            readLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    public Result<Void, String> joinMulticastGroup(int groupId) {
        return setMembership(NetlinkConstants.NETLINK_ADD_MEMBERSHIP, groupId);
    }

    public Result<Void, String> leaveMulticastGroup(int groupId) {
        return setMembership(NetlinkConstants.NETLINK_DROP_MEMBERSHIP, groupId);
    }

    private Result<Void, String> setMembership(int optionName, int groupId) {
        if (groupId < 0) {
            return Result.failure("Multicast group ID must be non-negative: " + groupId);
        }
        return setIntSocketOption(NetlinkConstants.SOL_NETLINK, optionName, groupId, "Multicast membership");
    }

    public Result<Void, String> setSocketReceiveBufferSize(int bytes) {
        if (bytes <= 0) {
            return Result.failure("SO_RCVBUF size must be positive: " + bytes);
        }
        return setIntSocketOption(NetlinkConstants.SOL_SOCKET, NetlinkConstants.SO_RCVBUF, bytes, "SO_RCVBUF");
    }

    public Result<Void, String> setSocketSendBufferSize(int bytes) {
        if (bytes <= 0) {
            return Result.failure("SO_SNDBUF size must be positive: " + bytes);
        }
        return setIntSocketOption(NetlinkConstants.SOL_SOCKET, NetlinkConstants.SO_SNDBUF, bytes, "SO_SNDBUF");
    }

    private Result<Void, String> setIntSocketOption(int level, int optionName, int value, String label) {
        var readLock = cleanupState.fdLock.readLock();
        readLock.lock();
        try {
            if (cleanupState.closed.get()) {
                return Result.failure("Netlink socket is closed");
            }
            try (Arena callArena = Arena.ofConfined()) {
                MemorySegment optVal = callArena.allocate(ValueLayout.JAVA_INT);
                optVal.set(ValueLayout.JAVA_INT, 0, value);

                int status = (int) NetlinkNative.setsockopt().invokeExact(
                    sockFd,
                    level,
                    optionName,
                    optVal,
                    (int) ValueLayout.JAVA_INT.byteSize()
                );
                if (status < 0) {
                    return Result.failure("setsockopt(" + optionName + ") failed with code: " + status);
                }
                return Result.success(null);
            }
        } catch (Throwable t) {
            return Result.failure(label + " operation failed: " + t.getMessage());
        } finally {
            readLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Transmits a Netlink message via {@code sendmsg(2)} using {@code MSG_DONTWAIT}.
     * Zero-copy for native off-heap segments; heap segments up to 64 KB reuse a geometrically grown
     * staging buffer backed by a deterministic {@link Arena#ofShared()} (replaced and closed under
     * {@code sendLock} on resize and on {@link #close()}), while oversized (&gt;64 KB) heap segments
     * allocate and copy outside socket locks in a short-lived {@link Arena#ofConfined()}.
     */
    public Result<Long, String> send(MemorySegment message) {
        if (message == null || message.byteSize() == 0) {
            return Result.failure("Message segment must not be null or empty");
        }
        if (cleanupState.closed.get()) {
            return Result.failure("Netlink socket is closed");
        }

        // Oversized heap copy runs outside sendLock and fdLock so concurrent sends are never stalled
        if (!message.isNative() && message.byteSize() > MAX_RETAINED_STAGING_BYTES) {
            long len = message.byteSize();
            try (Arena oversized = Arena.ofConfined()) {
                MemorySegment tmp = oversized.allocate(len, NetlinkLayouts.NLMSG_ALIGNTO);
                MemorySegment.copy(message, 0L, tmp, 0L, len);
                return sendNativeWithLocks(tmp);
            } catch (Throwable t) {
                return Result.failure("sendmsg exception: " + t.getMessage());
            }
        }

        if (message.isNative()) {
            return sendNativeWithLocks(message);
        }

        sendLock.lock();
        try {
            if (cleanupState.closed.get()) {
                return Result.failure("Netlink socket is closed");
            }
            long len = message.byteSize();
            MemorySegment staged = acquireStagingSliceLocked(len, false);
            MemorySegment.copy(message, 0L, staged, 0L, len);
            return sendNativeUnderSendLock(staged);
        } catch (Throwable t) {
            return Result.failure("sendmsg exception: " + t.getMessage());
        } finally {
            sendLock.unlock();
            Reference.reachabilityFence(message);
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Zero-copy staged send helper that serializes directly into this socket's off-heap staging
     * buffer without holding {@code fdLock.readLock()} during {@code writer.accept(...)} (so
     * user writers can never deadlock {@link #close()}). Oversized (>64 KB) messages serialize
     * outside both {@code sendLock} and {@code fdLock}.
     */
    public Result<Long, String> sendStaged(long byteLength, Consumer<MemorySegment> writer) {
        if (byteLength <= 0L) {
            return Result.failure("Message length must be positive: " + byteLength);
        }
        if (writer == null) {
            return Result.failure("Message writer must not be null");
        }
        if (cleanupState.closed.get()) {
            return Result.failure("Netlink socket is closed");
        }

        if (byteLength > MAX_RETAINED_STAGING_BYTES) {
            try (Arena oversized = Arena.ofConfined()) {
                MemorySegment tmp = oversized.allocate(byteLength, NetlinkLayouts.NLMSG_ALIGNTO);
                writer.accept(tmp);
                return sendNativeWithLocks(tmp);
            } catch (Throwable t) {
                return Result.failure("sendmsg exception: " + t.getMessage());
            }
        }

        sendLock.lock();
        try {
            if (cleanupState.closed.get()) {
                return Result.failure("Netlink socket is closed");
            }
            MemorySegment staged = acquireStagingSliceLocked(byteLength, true);
            // Invoke writer WITHOUT holding fdLock.readLock() so close() is never starved or deadlocked
            writer.accept(staged);
            return sendNativeUnderSendLock(staged);
        } catch (Throwable t) {
            return Result.failure("sendmsg exception: " + t.getMessage());
        } finally {
            sendLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    private Result<Long, String> sendNativeWithLocks(MemorySegment nativeMsg) {
        sendLock.lock();
        try {
            return sendNativeUnderSendLock(nativeMsg);
        } catch (Throwable t) {
            return Result.failure("sendmsg exception: " + t.getMessage());
        } finally {
            sendLock.unlock();
            Reference.reachabilityFence(nativeMsg);
            Reference.reachabilityFence(this);
        }
    }

    private Result<Long, String> sendNativeUnderSendLock(MemorySegment nativeMsg) throws Throwable {
        var readLock = cleanupState.fdLock.readLock();
        readLock.lock();
        try {
            IoBuffers buffers = this.io;
            if (cleanupState.closed.get() || buffers == null) {
                return Result.failure("Netlink socket is closed");
            }
            return sendNativeLocked(buffers, nativeMsg);
        } finally {
            readLock.unlock();
        }
    }

    private MemorySegment acquireStagingSliceLocked(long len, boolean zeroFill) {
        if (sendStagingBuf.byteSize() < len) {
            long newCap = Math.min(MAX_RETAINED_STAGING_BYTES, nextPowerOfTwo(Math.max(256L, len)));
            Arena newArena = Arena.ofShared();
            MemorySegment newBuf;
            try {
                newBuf = newArena.allocate(newCap, NetlinkLayouts.NLMSG_ALIGNTO);
            } catch (Throwable t) {
                newArena.close();
                throw t;
            }
            sendStagingBuf = newBuf;
            cleanupState.replaceStagingArena(newArena);
            return newBuf.asSlice(0L, len);
        }
        MemorySegment slice = sendStagingBuf.asSlice(0L, len);
        if (zeroFill) {
            slice.fill((byte) 0);
        }
        return slice;
    }

    long stagingBufferCapacity() {
        sendLock.lock();
        try {
            return sendStagingBuf.byteSize();
        } finally {
            sendLock.unlock();
        }
    }

    private Result<Long, String> sendNativeLocked(IoBuffers buffers, MemorySegment nativeMsg) throws Throwable {
        NetlinkLayouts.IOV_BASE.set(buffers.sendIov, nativeMsg);
        NetlinkLayouts.IOV_LEN.set(buffers.sendIov, nativeMsg.byteSize());
        NetlinkLayouts.MSG_FLAGS.set(buffers.sendMsgHdr, 0);

        try {
            while (true) {
                long sent = (long) NetlinkNative.sendmsgWithErrno().invokeExact(
                    buffers.sendErrnoState,
                    sockFd,
                    buffers.sendMsgHdr,
                    NetlinkConstants.MSG_DONTWAIT
                );
                if (sent >= 0) {
                    return Result.success(sent);
                }
                int errno = NetlinkNative.readErrno(buffers.sendErrnoState);
                if (errno == NetlinkConstants.EINTR) {
                    if (cleanupState.closed.get()) {
                        return Result.failure("Netlink socket closed during sendmsg");
                    }
                    continue;
                }
                return Result.failure("sendmsg failed with errno=" + errno);
            }
        } finally {
            Reference.reachabilityFence(nativeMsg);
            Reference.reachabilityFence(buffers);
        }
    }

    public Result<ReceivedDatagram, String> receiveNonBlocking() {
        if (!recvLock.tryLock()) {
            return Result.failure("Socket receive is already in progress on another thread");
        }
        try {
            var readLock = cleanupState.fdLock.readLock();
            readLock.lock();
            try {
                IoBuffers buffers = this.io;
                if (cleanupState.closed.get() || buffers == null) {
                    return Result.failure("Netlink socket is closed");
                }
                return recvDontWaitLocked(buffers);
            } finally {
                readLock.unlock();
            }
        } catch (Throwable t) {
            return Result.failure("recvmsg exception: " + t.getMessage());
        } finally {
            recvLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    public Result<Boolean, String> receiveAndConsume(int timeoutMs, Consumer<ReceivedDatagram> consumer) {
        if (consumer == null) {
            return Result.failure("Consumer must not be null");
        }
        recvLock.lock();
        try {
            Result<ReceivedDatagram, String> res = pollAndRecvLocked(timeoutMs, false, null);
            if (res instanceof Result.Failure<ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            ReceivedDatagram dg = res.getOrThrow();
            if (dg.isEmpty()) {
                return Result.success(false);
            }
            consumer.accept(dg);
            return Result.success(true);
        } catch (Throwable t) {
            return Result.failure("receive exception: " + t.getMessage());
        } finally {
            recvLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Single-lock poll + bounded burst drain used by {@link NetlinkReader}. Caps draining at
     * {@link #MAX_DRAIN_BATCH} datagrams so pending RPC deadlines are never starved under sustained
     * multicast traffic, and skips redundant initial non-blocking {@code recvmsg(2)} when the
     * previous call already drained to {@code EAGAIN}.
     */
    Result<Integer, String> receiveAndDrain(
        int timeoutMs,
        boolean skipInitialNonBlocking,
        Consumer<ReceivedDatagram> consumer,
        BooleanSupplier shouldContinue
    ) {
        recvLock.lock();
        try {
            if (!shouldContinue.getAsBoolean()) {
                return Result.success(0);
            }
            Result<ReceivedDatagram, String> firstRes =
                pollAndRecvLocked(timeoutMs, skipInitialNonBlocking, shouldContinue);
            if (firstRes instanceof Result.Failure<ReceivedDatagram, String>(var err)) {
                return Result.failure(err);
            }
            ReceivedDatagram first = firstRes.getOrThrow();
            if (first.isEmpty()) {
                return Result.success(0);
            }
            int count = 1;
            consumer.accept(first);

            var readLock = cleanupState.fdLock.readLock();
            while (count < MAX_DRAIN_BATCH && !cleanupState.closed.get() && shouldContinue.getAsBoolean()) {
                Result<ReceivedDatagram, String> nextRes;
                readLock.lock();
                try {
                    IoBuffers buffers = this.io;
                    if (cleanupState.closed.get() || buffers == null) {
                        return Result.success(count);
                    }
                    nextRes = recvDontWaitLocked(buffers);
                } finally {
                    readLock.unlock();
                }

                if (nextRes instanceof Result.Failure<ReceivedDatagram, String>(var drainErr)) {
                    return Result.failure(drainErr);
                }
                ReceivedDatagram next = nextRes.getOrThrow();
                if (next.isEmpty()) {
                    break;
                }
                count++;
                consumer.accept(next);
            }
            return Result.success(count);
        } catch (Throwable t) {
            return Result.failure("receive drain exception: " + t.getMessage());
        } finally {
            recvLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    public Result<ReceivedDatagram, String> receive(int timeoutMs) {
        if (timeoutMs == 0) {
            return receiveNonBlocking();
        }
        recvLock.lock();
        try {
            return pollAndRecvLocked(timeoutMs, false, null);
        } catch (Throwable t) {
            return Result.failure("receive exception: " + t.getMessage());
        } finally {
            recvLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Caller MUST hold {@code recvLock}. Acquires and releases {@code fdLock.readLock()} strictly
     * around the native {@code poll(2)}/{@code recvmsg(2)} syscalls.
     */
    private Result<ReceivedDatagram, String> pollAndRecvLocked(
        int timeoutMs,
        boolean skipInitialNonBlocking,
        BooleanSupplier shouldContinue
    ) throws Throwable {
        IoBuffers buffers = this.io;
        if (cleanupState.closed.get() || buffers == null) {
            return Result.failure("Netlink socket is closed");
        }
        if (shouldContinue != null && !shouldContinue.getAsBoolean()) {
            return EMPTY_RESULT;
        }

        var readLock = cleanupState.fdLock.readLock();
        if (timeoutMs == 0) {
            readLock.lock();
            try {
                if (cleanupState.closed.get()) {
                    return Result.failure("Netlink socket is closed");
                }
                return recvDontWaitLocked(buffers);
            } finally {
                readLock.unlock();
            }
        }

        // Fast-path non-blocking check unless caller already drained to EAGAIN on previous cycle
        if (!skipInitialNonBlocking) {
            readLock.lock();
            try {
                if (cleanupState.closed.get()) {
                    return Result.failure("Netlink socket is closed");
                }
                Result<ReceivedDatagram, String> immediate = recvDontWaitLocked(buffers);
                if (immediate.isFailure() || !immediate.getOrThrow().isEmpty()) {
                    return immediate;
                }
            } finally {
                readLock.unlock();
            }
        }

        int wakeReadFd = cleanupState.ensureWakeupPipe(buffers.recvPollFds);
        long nfds = wakeReadFd >= 0 ? 2L : 1L;
        long deadlineNanos = timeoutMs > 0
            ? System.nanoTime() + (long) timeoutMs * 1_000_000L
            : 0L;

        while (true) {
            if (shouldContinue != null && !shouldContinue.getAsBoolean()) {
                return EMPTY_RESULT;
            }
            int remainingMs;
            if (timeoutMs < 0) {
                remainingMs = wakeReadFd >= 0 ? -1 : 50;
            } else {
                long remNanos = deadlineNanos - System.nanoTime();
                if (remNanos <= 0L) {
                    return EMPTY_RESULT;
                }
                int rem = (int) Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L);
                remainingMs = wakeReadFd >= 0 ? rem : Math.min(rem, 50);
            }

            readLock.lock();
            try {
                if (cleanupState.closed.get()) {
                    return Result.failure("Netlink socket is closed");
                }
                if (shouldContinue != null && !shouldContinue.getAsBoolean()) {
                    return EMPTY_RESULT;
                }

                buffers.recvPollFds.set(ValueLayout.JAVA_SHORT, 4L, NetlinkConstants.POLLIN);
                buffers.recvPollFds.set(ValueLayout.JAVA_SHORT, 6L, (short) 0);
                if (nfds == 2L) {
                    buffers.recvPollFds.set(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 4L, NetlinkConstants.POLLIN);
                    buffers.recvPollFds.set(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 6L, (short) 0);
                }

                int ready = (int) NetlinkNative.pollWithErrno().invokeExact(
                    buffers.recvErrnoState,
                    buffers.recvPollFds,
                    nfds,
                    remainingMs
                );

                if (ready == 0) {
                    if (timeoutMs > 0 && System.nanoTime() >= deadlineNanos) {
                        return EMPTY_RESULT;
                    }
                    continue;
                }
                if (ready < 0) {
                    int errno = NetlinkNative.readErrno(buffers.recvErrnoState);
                    if (errno == NetlinkConstants.EINTR) {
                        if (cleanupState.closed.get()) {
                            return Result.failure("Netlink socket closed during poll");
                        }
                        continue;
                    }
                    return Result.failure("poll failed with errno=" + errno);
                }

                short sockRevents = buffers.recvPollFds.get(ValueLayout.JAVA_SHORT, 6L);
                if (nfds == 2L) {
                    short wakeRevents = buffers.recvPollFds.get(ValueLayout.JAVA_SHORT, POLLFD_SIZE + 6L);
                    if ((wakeRevents & (NetlinkConstants.POLLERR | NetlinkConstants.POLLHUP | NetlinkConstants.POLLNVAL)) != 0) {
                        cleanupState.markWakeupPipeBroken();
                        wakeReadFd = -1;
                        nfds = 1L;
                        if (cleanupState.closed.get()) {
                            return Result.failure("Netlink socket is closed");
                        }
                        if (sockRevents == 0) {
                            continue;
                        }
                    } else if ((wakeRevents & NetlinkConstants.POLLIN) != 0) {
                        drainWakeupPipeLocked(buffers);
                        if (cleanupState.closed.get()) {
                            return Result.failure("Netlink socket is closed");
                        }
                        if (sockRevents == 0) {
                            return EMPTY_RESULT;
                        }
                    }
                }

                if ((sockRevents & NetlinkConstants.POLLNVAL) != 0) {
                    return Result.failure("Socket file descriptor is invalid or closed (POLLNVAL)");
                }
                if ((sockRevents & NetlinkConstants.POLLHUP) != 0
                    && (sockRevents & (NetlinkConstants.POLLIN | NetlinkConstants.POLLERR)) == 0) {
                    return Result.failure("Socket poll hangup: revents=0x" + Integer.toHexString(sockRevents & 0xFFFF));
                }

                // On POLLIN or POLLERR (e.g. multicast ENOBUFS), call recvmsg(2) so the kernel clears
                // sk_err and surfaces the exact errno once rather than re-firing POLLERR on next poll.
                return recvDontWaitLocked(buffers);
            } finally {
                readLock.unlock();
                Reference.reachabilityFence(buffers);
            }
        }
    }

    /**
     * Waits up to {@code timeoutMs} milliseconds for a kernel {@code NLMSG_ERROR} ACK matching
     * {@code expectedSeq} using an $O(1)$ per-waiter leader/follower coordinator:
     * <ul>
     *   <li>A single active leader holds {@code recvLock}, parses frames in place, and wakes only
     *       the specific follower whose sequence matched ({@code O(1)} wakeup, zero thundering herd).</li>
     *   <li>Followers sleep on their own {@link Condition} until their exact ACK arrives, leadership
     *       is handed directly to them on leader exit, or their deadline expires (0 Hz idle wakeups).</li>
     *   <li>Fails fast if a {@link NetlinkReader} is currently attached to this socket (use
     *       {@link NetlinkReader#sendAndReceive} instead).</li>
     * </ul>
     */
    public Result<Void, String> awaitAck(int expectedSeq, int timeoutMs) {
        if (cleanupState.closed.get()) {
            return Result.failure("Netlink socket is closed while awaiting ACK (seq=" + expectedSeq + ")");
        }
        if (attachedReaders.get() > 0) {
            return Result.failure(
                "Cannot call awaitAck() while a NetlinkReader is attached; use NetlinkReader.sendAndReceive() instead"
            );
        }

        AckWaiter me;
        boolean isInitialLeader;
        ackLock.lock();
        try {
            if (cleanupState.closed.get()) {
                return Result.failure("Netlink socket is closed while awaiting ACK (seq=" + expectedSeq + ")");
            }
            if (attachedReaders.get() > 0) {
                return Result.failure(
                    "Cannot call awaitAck() while a NetlinkReader is attached; use NetlinkReader.sendAndReceive() instead"
                );
            }
            Result<Void, String> early = earlyAcks.remove(expectedSeq);
            if (early != null) {
                return early;
            }
            if (ackWaiters.containsKey(expectedSeq)) {
                return Result.failure("Another thread is already awaiting ACK for seq=" + expectedSeq);
            }
            me = new AckWaiter(expectedSeq, ackLock.newCondition());
            ackWaiters.put(expectedSeq, me);
            if (!ackLeaderActive) {
                ackLeaderActive = true;
                me.promoted = true;
                isInitialLeader = true;
            } else {
                followerQueue.addLast(me);
                isInitialLeader = false;
            }
        } finally {
            ackLock.unlock();
        }

        long deadlineNanos = System.nanoTime() + Math.max(1L, (long) timeoutMs) * 1_000_000L;

        // Follower phase: wait on per-waiter Condition until ACK arrives, promoted to leader, or timeout
        if (!isInitialLeader) {
            ackLock.lock();
            try {
                while (me.result == null && !me.promoted) {
                    long remNanos = deadlineNanos - System.nanoTime();
                    if (remNanos <= 0L) {
                        ackWaiters.remove(expectedSeq, me);
                        followerQueue.remove(me);
                        return Result.failure("Timed out waiting for Netlink ACK (seq=" + expectedSeq + ")");
                    }
                    try {
                        me.cond.awaitNanos(remNanos);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        ackWaiters.remove(expectedSeq, me);
                        followerQueue.remove(me);
                        if (me.promoted) {
                            handoffLeadershipLocked();
                        }
                        return Result.failure("Interrupted while awaiting Netlink ACK (seq=" + expectedSeq + ")");
                    }
                }
                if (me.result != null) {
                    if (me.promoted) {
                        handoffLeadershipLocked();
                    }
                    return me.result;
                }
            } finally {
                ackLock.unlock();
            }
        }

        // Leader phase: single thread polls socket under recvLock and dispatches ACKs directly to waiters
        Result<Void, String> leaderError = null;
        Result<Void, String> receivedOutcome;
        try {
            recvLock.lock();
            try {
                leaderError = runAckLeaderLoop(me, deadlineNanos);
            } finally {
                recvLock.unlock();
            }
        } finally {
            ackLock.lock();
            try {
                ackWaiters.remove(expectedSeq, me);
                handoffLeadershipLocked();
                receivedOutcome = me.result;
            } finally {
                ackLock.unlock();
            }
        }

        if (receivedOutcome != null) {
            return receivedOutcome;
        }
        return leaderError != null
            ? leaderError
            : Result.failure("Timed out waiting for Netlink ACK (seq=" + expectedSeq + ")");
    }

    /** Caller MUST hold {@code ackLock}. Promotes exactly one waiting follower, or clears leader flag. */
    private void handoffLeadershipLocked() {
        while (!followerQueue.isEmpty()) {
            AckWaiter next = followerQueue.pollFirst();
            if (next.result == null && ackWaiters.get(next.seq) == next) {
                next.promoted = true;
                next.cond.signal();
                return;
            }
        }
        ackLeaderActive = false;
    }

    private Result<Void, String> runAckLeaderLoop(AckWaiter me, long deadlineNanos) {
        while (true) {
            ackLock.lock();
            try {
                if (me.result != null) {
                    return null;
                }
            } finally {
                ackLock.unlock();
            }

            long remNanos = deadlineNanos - System.nanoTime();
            if (remNanos <= 0L) {
                return null;
            }
            if (cleanupState.closed.get()) {
                return Result.failure("Netlink socket is closed while awaiting ACK (seq=" + me.seq + ")");
            }
            int remMs = (int) Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L);

            Result<ReceivedDatagram, String> recvRes;
            try {
                recvRes = pollAndRecvLocked(remMs, false, null);
            } catch (Throwable t) {
                return Result.failure("Failed receiving Netlink ACK: " + t.getMessage());
            }
            if (recvRes instanceof Result.Failure<ReceivedDatagram, String>(var err)) {
                return Result.failure("Failed receiving Netlink ACK: " + err);
            }
            ReceivedDatagram dg = recvRes.getOrThrow();
            if (dg.isEmpty()) {
                long left = deadlineNanos - System.nanoTime();
                if (left <= 0L) {
                    return null;
                }
                LockSupport.parkNanos(Math.min(1_000_000L, left));
                continue;
            }

            Result<Void, String> parseErr = dispatchAckDatagramLocked(dg.data(), dg.bytesRead());
            if (parseErr != null) {
                return parseErr;
            }
        }
    }

    private Result<Void, String> dispatchAckDatagramLocked(MemorySegment data, long bytesRead) {
        long offset = 0L;
        while (offset + NetlinkLayouts.NLMSG_HDRLEN <= bytesRead) {
            int msgLen = data.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_LEN_OFFSET);
            if (msgLen < NetlinkLayouts.NLMSG_HDRLEN || offset + msgLen > bytesRead) {
                return Result.failure("Malformed ACK frame: invalid nlmsg_len=" + msgLen);
            }
            short type = data.get(ValueLayout.JAVA_SHORT_UNALIGNED, offset + NetlinkLayouts.NLMSG_TYPE_OFFSET);
            int seq = data.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_SEQ_OFFSET);
            if (type == NetlinkMessageParser.NLMSG_ERROR) {
                long payloadLen = msgLen - NetlinkLayouts.NLMSG_HDRLEN;
                MemorySegment payload = data.asSlice(offset + NetlinkLayouts.NLMSG_HDRLEN, payloadLen);
                Result<Void, String> ackResult = decodeAckResult(seq, payload);

                ackLock.lock();
                try {
                    AckWaiter waiter = ackWaiters.remove(seq);
                    if (waiter != null) {
                        waiter.result = ackResult;
                        // Wake ONLY this specific waiter (O(1), zero thundering herd)
                        waiter.cond.signal();
                    } else {
                        earlyAcks.put(seq, ackResult);
                    }
                } finally {
                    ackLock.unlock();
                }
            }
            offset += NetlinkLayouts.align4((long) msgLen);
        }
        return null;
    }

    private static Result<Void, String> decodeAckResult(int seq, MemorySegment payload) {
        Result<NetlinkMessageParser.NetlinkError, String> errRes =
            NetlinkMessageParser.parseErrorPayload(payload);
        if (errRes instanceof Result.Failure<NetlinkMessageParser.NetlinkError, String>(var pErr)) {
            return Result.failure(pErr);
        }
        NetlinkMessageParser.NetlinkError nlErr = errRes.getOrThrow();
        return nlErr.isAck()
            ? Result.success(null)
            : Result.failure("Kernel rejected request (seq=" + seq + "): errno=" + nlErr.errorCode());
    }

    void wakeup() {
        var readLock = cleanupState.fdLock.readLock();
        readLock.lock();
        try {
            if (!cleanupState.closed.get()) {
                cleanupState.signalWakeup();
            }
        } finally {
            readLock.unlock();
            Reference.reachabilityFence(this);
        }
    }

    private void drainWakeupPipeLocked(IoBuffers buffers) throws Throwable {
        int readFd = cleanupState.wakeReadFd;
        if (readFd < 0) {
            return;
        }
        while (true) {
            long n = (long) NetlinkNative.read().invokeExact(readFd, buffers.wakeDrainBuf, WAKE_DRAIN_BUF_SIZE);
            if (n < WAKE_DRAIN_BUF_SIZE) {
                // Fewer than 64 bytes read (or EAGAIN <= 0) proves the pipe is drained in 1 syscall
                break;
            }
        }
    }

    private Result<ReceivedDatagram, String> recvDontWaitLocked(IoBuffers buffers) throws Throwable {
        NetlinkLayouts.MSG_NAMELEN.set(buffers.recvMsgHdr, useNetlinkPeerAddr ? NetlinkLayouts.SOCKADDR_NL_LEN : 0);
        NetlinkLayouts.MSG_FLAGS.set(buffers.recvMsgHdr, 0);

        while (true) {
            long n = (long) NetlinkNative.recvmsgWithErrno().invokeExact(
                buffers.recvErrnoState,
                sockFd,
                buffers.recvMsgHdr,
                NetlinkConstants.MSG_DONTWAIT
            );
            if (n >= 0) {
                boolean truncated = (NetlinkLayouts.getMsgFlags(buffers.recvMsgHdr) & NetlinkConstants.MSG_TRUNC) != 0;
                if (n == 0L) {
                    return EMPTY_RESULT;
                }
                return Result.success(new ReceivedDatagram(buffers.recvBuffer.asSlice(0L, n), n, truncated));
            }
            int errno = NetlinkNative.readErrno(buffers.recvErrnoState);
            if (errno == NetlinkConstants.EAGAIN || errno == NetlinkConstants.EWOULDBLOCK) {
                return EMPTY_RESULT;
            }
            if (errno == NetlinkConstants.EINTR) {
                if (cleanupState.closed.get()) {
                    return Result.failure("Netlink socket closed during recvmsg");
                }
                continue;
            }
            return Result.failure("recvmsg failed with errno=" + errno);
        }
    }

    boolean isWakeupPipeInitialized() {
        return cleanupState.wakeReadFd >= 0;
    }

    boolean hasIoBuffers() {
        return this.io != null;
    }

    boolean isIoArenaAlive() {
        return cleanupState.ioArena.scope().isAlive();
    }

    boolean isWakeSignalArenaAlive() {
        return cleanupState.wakeSignalArena.scope().isAlive();
    }

    private static long nextPowerOfTwo(long value) {
        if (value <= 1L) {
            return 1L;
        }
        long highest = Long.highestOneBit(value - 1L) << 1;
        return highest > 0L ? highest : value;
    }

    private static void closeFdQuietly(int fd) {
        if (fd < 0) {
            return;
        }
        try {
            int ignored = (int) NetlinkNative.close().invokeExact(fd);
        } catch (Throwable ignored) {
        }
    }

    public int getFileDescriptor() {
        return sockFd;
    }

    public int getReceiveBufferSize() {
        return recvBufferSize;
    }

    public boolean isClosed() {
        return cleanupState.closed.get();
    }

    @Override
    public void close() {
        // Close kernel FD and wakeup pipe first (sets closed=true, wakes poll(2), waits for syscalls)
        // so no new awaitAck() waiter can register after we drain ackWaiters below.
        RuntimeException closeErr = null;
        try {
            cleanupState.closeInternal(true);
        } catch (RuntimeException e) {
            closeErr = e;
        } finally {
            Result<Void, String> closedFailure = Result.failure("Netlink socket closed while awaiting ACK");
            ackLock.lock();
            try {
                earlyAcks.clear();
                followerQueue.clear();
                for (AckWaiter waiter : ackWaiters.values()) {
                    if (waiter.result == null) {
                        waiter.result = closedFailure;
                    }
                    waiter.cond.signal();
                }
                ackWaiters.clear();
            } finally {
                ackLock.unlock();
            }

            sendLock.lock();
            try {
                sendStagingBuf = MemorySegment.NULL;
                cleanupState.closeStagingArena();
            } finally {
                sendLock.unlock();
            }

            // Acquire recvLock so any active receiveAndConsume/receiveAndDrain callback finishes
            // reading recvBuffer before io.arena.close() frees the native memory deterministically.
            recvLock.lock();
            try {
                this.io = null;
                cleanupState.closeIoArena();
            } finally {
                recvLock.unlock();
            }
            cleanable.clean();
        }
        if (closeErr != null) {
            throw closeErr;
        }
    }
}
