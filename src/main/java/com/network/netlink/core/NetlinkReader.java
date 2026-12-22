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
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.Cleaner;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.PriorityQueue;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Dedicated daemon <b>platform</b> I/O driver for a {@link NetlinkSocket}.
 *
 * <p>Isolates all native {@code poll(2)}/{@code recvmsg(2)}/{@code sendmsg(2)} downcalls onto
 * dedicated platform threads so virtual threads calling {@link #sendAndReceive(int, MemorySegment)}
 * execute zero native downcalls and never pin carrier threads:
 * <ul>
 *   <li><b>0 Hz idle wakeups with eager wakeup pipe:</b> Initializes the socket's non-blocking
 *       wakeup pipe before starting {@code readerThread} so startup wakeups and immediate
 *       {@link #close()} calls are never lost.</li>
 *   <li><b>Bounded single-lock poll + drain:</b> Uses {@link NetlinkSocket#receiveAndDrain} capped at
 *       {@link NetlinkSocket#MAX_DRAIN_BATCH} datagrams per cycle (preventing timeout starvation under
 *       sustained bursts and skipping redundant {@code recvmsg(2)} calls after draining to {@code EAGAIN}).</li>
 *   <li><b>Unified min-heap deadline tracking:</b> A single {@code deadlineLock} owns both the
 *       deadline min-heap and {@code activePollDeadlineNanos}, eliminating cross-structure races,
 *       orphaned entries on queue saturation, and JVM-global {@code CompletableFuture.Delayer} contention.</li>
 *   <li><b>On-demand threads &amp; lazy off-heap send slots:</b> All worker pools enable
 *       {@code allowCoreThreadTimeOut(true)} and the 64-slot off-heap send slab is allocated lazily
 *       on first {@code sendAndReceive()}, so multicast-only readers allocate zero send buffers or
 *       idle sender/callback threads.</li>
 *   <li><b>Isolated executors:</b> {@link #startAsync} runs multicast {@code onDatagramBytes} on a
 *       dedicated single-worker bounded FIFO executor completely isolated from the multi-worker RPC
 *       completion pool, preventing head-of-line blocking and re-entrant deadlocks.</li>
 * </ul>
 *
 * <p><b>Lifecycle:</b> Always close {@code NetlinkReader} explicitly (e.g., {@code try-with-resources}).
 * A shared {@link Cleaner} stops abandoned readers as a safety net provided user callbacks do not
 * strongly capture the {@code NetlinkReader} reference. Closing {@code NetlinkReader} stops all
 * background threads and fails pending waiters without closing the underlying {@link NetlinkSocket}.
 */
public final class NetlinkReader implements AutoCloseable {

    public static final int DEFAULT_POLL_INTERVAL_MS = -1;
    public static final int DEFAULT_MAX_PENDING_SENDS = 1024;
    public static final int DEFAULT_MAX_ASYNC_QUEUE = 1024;
    public static final long DEFAULT_REQUEST_TIMEOUT_MS = 30_000L;

    private static final long INITIAL_BACKOFF_NANOS = 1_000_000L;   // 1 ms
    private static final long MAX_BACKOFF_NANOS = 100_000_000L;     // 100 ms
    private static final int SEND_SLOT_COUNT = 64;
    private static final long SEND_SLOT_SIZE = 1024L;

    private final ReaderState state;
    private final Cleaner.Cleanable cleanable;

    private record PendingRequest(
        int sequence,
        CompletableFuture<Result<MemorySegment, String>> future,
        long deadlineNanos
    ) {
    }

    /**
     * Reference-counted off-heap send slot slab backed by a deterministic {@link Arena#ofShared()}.
     * Ensures {@code arena.close()} runs immediately on {@code NetlinkReader.close()} when idle, or
     * automatically as soon as the final in-flight lease is released if a concurrent caller was
     * mid-copy during shutdown.
     */
    private static final class SendSlotPool {
        final Arena arena;
        final ArrayBlockingQueue<MemorySegment> slots = new ArrayBlockingQueue<>(SEND_SLOT_COUNT);
        final ReentrantLock lock = new ReentrantLock();
        int leased = 0;
        boolean closing = false;
        boolean closed = false;

        SendSlotPool() {
            Arena shared = Arena.ofShared();
            try {
                this.arena = shared;
                MemorySegment slab = shared.allocate(SEND_SLOT_COUNT * SEND_SLOT_SIZE, NetlinkLayouts.NLMSG_ALIGNTO);
                for (int i = 0; i < SEND_SLOT_COUNT; i++) {
                    this.slots.offer(slab.asSlice(i * SEND_SLOT_SIZE, SEND_SLOT_SIZE));
                }
            } catch (Throwable t) {
                shared.close();
                throw t;
            }
        }

        MemorySegment tryAcquire() {
            lock.lock();
            try {
                if (closing || closed) {
                    return null;
                }
                MemorySegment slot = slots.poll();
                if (slot != null) {
                    leased++;
                }
                return slot;
            } finally {
                lock.unlock();
            }
        }

        void release(MemorySegment slot) {
            if (slot == null) {
                return;
            }
            boolean closeNow = false;
            lock.lock();
            try {
                slots.offer(slot);
                leased--;
                if (closing && !closed && leased == 0) {
                    closed = true;
                    closeNow = true;
                }
            } finally {
                lock.unlock();
            }
            if (closeNow) {
                arena.close();
            }
        }

        void closeWhenIdle() {
            boolean closeNow = false;
            lock.lock();
            try {
                closing = true;
                if (!closed && leased == 0) {
                    closed = true;
                    closeNow = true;
                }
            } finally {
                lock.unlock();
            }
            if (closeNow) {
                arena.close();
            }
        }

        boolean isArenaAlive() {
            return arena.scope().isAlive();
        }
    }

    /**
     * Isolated runtime state owned by {@link NetlinkReader} and referenced by the {@link Cleaner}
     * and background threads. Holds NO reference back to {@link NetlinkReader}.
     */
    private static final class ReaderState {
        final NetlinkSocket socket;
        final Consumer<NetlinkSocket.ReceivedDatagram> onDatagram;
        final Consumer<byte[]> onDatagramBytes;
        final Consumer<String> onError;
        final int pollTimeoutMs;

        final Executor rpcCallbackExecutor;
        final boolean ownsRpcCallbackExecutor;
        final Executor asyncDatagramExecutor;
        final boolean ownsAsyncDatagramExecutor;
        final ExecutorService senderExecutor;

        final AtomicBoolean running = new AtomicBoolean(true);
        final AtomicBoolean detached = new AtomicBoolean(false);
        final ConcurrentHashMap<Integer, PendingRequest> pendingBySeq = new ConcurrentHashMap<>();

        // Single lock owns BOTH deadlineHeap and activePollDeadlineNanos (zero split-state races)
        final ReentrantLock deadlineLock = new ReentrantLock();
        final PriorityQueue<PendingRequest> deadlineHeap =
            new PriorityQueue<>(Comparator.comparingLong(PendingRequest::deadlineNanos));
        long activePollDeadlineNanos = Long.MAX_VALUE;

        // Lazily allocated on first sendAndReceive() so multicast-only readers pay 0 KB off-heap
        final ReentrantLock sendSlotInitLock = new ReentrantLock();
        volatile SendSlotPool sendSlotPool;
        boolean sendSlotPoolClosed = false;

        final Consumer<NetlinkSocket.ReceivedDatagram> dispatchAction;
        final BooleanSupplier keepRunning;
        final Thread readerThread;

        ReaderState(
            NetlinkSocket socket,
            Consumer<NetlinkSocket.ReceivedDatagram> onDatagram,
            Consumer<byte[]> onDatagramBytes,
            Consumer<String> onError,
            int pollTimeoutMs,
            Executor customCallbackExecutor,
            int maxPendingSends,
            int maxAsyncQueue
        ) {
            this.socket = socket;
            this.onDatagram = onDatagram;
            this.onDatagramBytes = onDatagramBytes;
            this.onError = onError;
            this.pollTimeoutMs = pollTimeoutMs;

            int fd = socket.getFileDescriptor();

            if (onDatagramBytes != null) {
                if (customCallbackExecutor != null) {
                    this.asyncDatagramExecutor = customCallbackExecutor;
                    this.ownsAsyncDatagramExecutor = false;
                } else {
                    ThreadPoolExecutor fifo = new ThreadPoolExecutor(
                        1,
                        1,
                        60L,
                        TimeUnit.SECONDS,
                        new ArrayBlockingQueue<>(maxAsyncQueue),
                        r -> Thread.ofPlatform().name("netlink-async-fd-" + fd).daemon(true).unstarted(r)
                    );
                    fifo.allowCoreThreadTimeOut(true);
                    this.asyncDatagramExecutor = fifo;
                    this.ownsAsyncDatagramExecutor = true;
                }
                this.rpcCallbackExecutor = createRpcCallbackPool(fd, maxPendingSends);
                this.ownsRpcCallbackExecutor = true;
            } else {
                this.asyncDatagramExecutor = null;
                this.ownsAsyncDatagramExecutor = false;
                if (customCallbackExecutor != null) {
                    this.rpcCallbackExecutor = customCallbackExecutor;
                    this.ownsRpcCallbackExecutor = false;
                } else {
                    this.rpcCallbackExecutor = createRpcCallbackPool(fd, maxPendingSends);
                    this.ownsRpcCallbackExecutor = true;
                }
            }

            ThreadPoolExecutor sender = new ThreadPoolExecutor(
                1,
                1,
                60L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(maxPendingSends),
                r -> Thread.ofPlatform().name("netlink-sender-fd-" + fd).daemon(true).unstarted(r)
            );
            sender.allowCoreThreadTimeOut(true);
            this.senderExecutor = sender;

            // Register reader ownership & eagerly initialize wakeup pipe BEFORE starting readerThread
            socket.attachReader();

            this.dispatchAction = this::dispatchDatagram;
            this.keepRunning = running::get;
            this.readerThread = Thread.ofPlatform()
                .name("netlink-reader-fd-" + fd)
                .daemon(true)
                .start(this::runLoop);
        }

        private static ThreadPoolExecutor createRpcCallbackPool(int fd, int maxPendingSends) {
            int maxWorkers = Math.min(4, Math.max(1, Runtime.getRuntime().availableProcessors()));
            int queueCapacity = Math.max(1024, Math.min(Integer.MAX_VALUE / 2, maxPendingSends * 2));
            ThreadPoolExecutor pool = new ThreadPoolExecutor(
                maxWorkers,
                maxWorkers,
                60L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(queueCapacity),
                r -> Thread.ofPlatform().name("netlink-cb-fd-" + fd).daemon(true).unstarted(r)
            );
            pool.allowCoreThreadTimeOut(true);
            return pool;
        }

        private SendSlotPool getOrInitSendSlotPool() {
            SendSlotPool pool = this.sendSlotPool;
            if (pool != null) {
                return pool;
            }
            sendSlotInitLock.lock();
            try {
                if (sendSlotPoolClosed || !running.get()) {
                    return null;
                }
                pool = this.sendSlotPool;
                if (pool != null) {
                    return pool;
                }
                SendSlotPool created = new SendSlotPool();
                this.sendSlotPool = created;
                return created;
            } finally {
                sendSlotInitLock.unlock();
            }
        }

        private void closeSendSlotPool() {
            SendSlotPool pool;
            sendSlotInitLock.lock();
            try {
                sendSlotPoolClosed = true;
                pool = this.sendSlotPool;
                this.sendSlotPool = null;
            } finally {
                sendSlotInitLock.unlock();
            }
            if (pool != null) {
                pool.closeWhenIdle();
            }
        }

        private final class SendTask implements Runnable {
            final int sequence;
            final PendingRequest entry;
            final CompletableFuture<Result<MemorySegment, String>> future;
            final SendSlotPool slotPool;
            final MemorySegment slotRef;
            final byte[] bytesRef;
            final long len;
            final AtomicBoolean slotReleased = new AtomicBoolean(false);

            SendTask(
                int sequence,
                PendingRequest entry,
                CompletableFuture<Result<MemorySegment, String>> future,
                SendSlotPool slotPool,
                MemorySegment slotRef,
                byte[] bytesRef,
                long len
            ) {
                this.sequence = sequence;
                this.entry = entry;
                this.future = future;
                this.slotPool = slotPool;
                this.slotRef = slotRef;
                this.bytesRef = bytesRef;
                this.len = len;
            }

            void releaseSlotOnce() {
                if (slotPool != null && slotRef != null && slotReleased.compareAndSet(false, true)) {
                    slotPool.release(slotRef);
                }
            }

            @Override
            public void run() {
                try {
                    if (!running.get() || socket.isClosed()) {
                        if (pendingBySeq.remove(sequence, entry)) {
                            completeAsync(future, Result.failure("NetlinkReader stopped"));
                        }
                        return;
                    }
                    MemorySegment payload = slotRef != null
                        ? slotRef.asSlice(0L, len)
                        : MemorySegment.ofArray(bytesRef);
                    Result<Long, String> sendRes = socket.send(payload);
                    if (sendRes instanceof Result.Failure<Long, String>(var err)) {
                        if (pendingBySeq.remove(sequence, entry)) {
                            completeAsync(future, Result.failure(err));
                        }
                    }
                } finally {
                    releaseSlotOnce();
                }
            }
        }

        private void shutdownSenderAndReleaseSlots() {
            for (Runnable dropped : senderExecutor.shutdownNow()) {
                if (dropped instanceof SendTask task) {
                    task.releaseSlotOnce();
                }
            }
        }

        CompletableFuture<Result<MemorySegment, String>> sendAndReceive(
            int sequence,
            MemorySegment request,
            long timeoutMs
        ) {
            if (request == null || request.byteSize() == 0) {
                return CompletableFuture.completedFuture(Result.failure("Request segment must not be null or empty"));
            }
            if (!running.get() || socket.isClosed()) {
                return CompletableFuture.completedFuture(Result.failure("NetlinkReader is not running"));
            }

            long len = request.byteSize();
            long deadlineNanos = timeoutMs > 0L
                ? System.nanoTime() + timeoutMs * 1_000_000L
                : 0L;

            SendSlotPool slotPool = len <= SEND_SLOT_SIZE ? getOrInitSendSlotPool() : null;
            MemorySegment pooledSlot = slotPool != null ? slotPool.tryAcquire() : null;
            byte[] fallbackBytes = null;
            if (pooledSlot != null) {
                try {
                    MemorySegment.copy(request, 0L, pooledSlot, 0L, len);
                } catch (Throwable t) {
                    slotPool.release(pooledSlot);
                    throw t;
                }
            } else {
                fallbackBytes = request.toArray(ValueLayout.JAVA_BYTE);
            }

            CompletableFuture<Result<MemorySegment, String>> future = new CompletableFuture<>();
            PendingRequest entry = new PendingRequest(sequence, future, deadlineNanos);
            future.whenComplete((res, ex) -> {
                if (future.isCancelled() || ex != null) {
                    pendingBySeq.remove(sequence, entry);
                }
            });

            boolean[] inserted = { false };
            pendingBySeq.compute(sequence, (k, existing) -> {
                if (existing == null || existing.future().isDone()) {
                    inserted[0] = true;
                    return entry;
                }
                return existing;
            });
            if (!inserted[0]) {
                if (slotPool != null) {
                    slotPool.release(pooledSlot);
                }
                return CompletableFuture.completedFuture(
                    Result.failure("A request with sequence " + sequence + " is already in flight")
                );
            }

            if (!running.get() || socket.isClosed()) {
                pendingBySeq.remove(sequence, entry);
                if (slotPool != null) {
                    slotPool.release(pooledSlot);
                }
                return CompletableFuture.completedFuture(Result.failure("NetlinkReader is not running"));
            }

            SendTask task = new SendTask(sequence, entry, future, slotPool, pooledSlot, fallbackBytes, len);
            try {
                senderExecutor.execute(task);
            } catch (RejectedExecutionException e) {
                pendingBySeq.remove(sequence, entry);
                task.releaseSlotOnce();
                String reason = running.get() && !socket.isClosed()
                    ? "NetlinkReader send queue full"
                    : "NetlinkReader sender is shut down";
                future.complete(Result.failure(reason));
                return future;
            }

            // Register deadline ONLY after enqueue succeeds so RejectedExecutionException never orphans heap entries
            if (deadlineNanos > 0L) {
                registerDeadline(entry);
            }

            return future;
        }

        private void registerDeadline(PendingRequest entry) {
            boolean shouldWake = false;
            deadlineLock.lock();
            try {
                if (entry.future().isDone() || !running.get()) {
                    return;
                }
                deadlineHeap.offer(entry);
                if (deadlineHeap.size() > pendingBySeq.size() * 2 + 64) {
                    deadlineHeap.removeIf(req -> req.future().isDone());
                }
                if (entry.deadlineNanos() < activePollDeadlineNanos) {
                    activePollDeadlineNanos = entry.deadlineNanos();
                    shouldWake = true;
                }
            } finally {
                deadlineLock.unlock();
            }
            if (shouldWake) {
                socket.wakeup();
            }
        }

        private void runLoop() {
            String exitReason = "NetlinkReader stopped";
            try {
                long backoffNanos = 0L;
                boolean drainedToEagain = false;

                while (running.get() && !socket.isClosed()) {
                    int effectivePollMs = expireAndComputePollTimeoutMs();
                    if (!running.get() || socket.isClosed()) {
                        break;
                    }
                    Result<Integer, String> res = socket.receiveAndDrain(
                        effectivePollMs,
                        drainedToEagain,
                        dispatchAction,
                        keepRunning
                    );
                    if (res instanceof Result.Failure<Integer, String>(var err)) {
                        drainedToEagain = false;
                        if (!running.get() || socket.isClosed()) {
                            break;
                        }
                        safeOnError(err);
                        if (isFatalError(err)) {
                            exitReason = "NetlinkReader stopped due to fatal error: " + err;
                            break;
                        }
                        backoffNanos = backoffNanos == 0L
                            ? INITIAL_BACKOFF_NANOS
                            : Math.min(MAX_BACKOFF_NANOS, backoffNanos << 1);
                        LockSupport.parkNanos(backoffNanos);
                        continue;
                    }
                    backoffNanos = 0L;
                    drainedToEagain = res.getOrThrow() < NetlinkSocket.MAX_DRAIN_BATCH;
                }
            } catch (Throwable t) {
                exitReason = "NetlinkReader terminated unexpectedly: " + t.getMessage();
                safeOnError(exitReason);
            } finally {
                shutdownAfterLoopExit(exitReason);
            }
        }

        /**
         * Single-lock $O(1)$ peek / $O(k \log N)$ expiration over {@code deadlineHeap}, updating
         * {@code activePollDeadlineNanos} atomically under {@code deadlineLock}.
         */
        private int expireAndComputePollTimeoutMs() {
            long now = System.nanoTime();
            long earliestDeadline = Long.MAX_VALUE;
            List<PendingRequest> expired = null;

            deadlineLock.lock();
            try {
                while (!deadlineHeap.isEmpty()) {
                    PendingRequest head = deadlineHeap.peek();
                    if (head.future().isDone()) {
                        deadlineHeap.poll();
                        continue;
                    }
                    if (now >= head.deadlineNanos()) {
                        deadlineHeap.poll();
                        if (expired == null) {
                            expired = new ArrayList<>(4);
                        }
                        expired.add(head);
                    } else {
                        earliestDeadline = head.deadlineNanos();
                        break;
                    }
                }
                activePollDeadlineNanos = earliestDeadline;
            } finally {
                deadlineLock.unlock();
            }

            if (expired != null) {
                for (PendingRequest req : expired) {
                    if (pendingBySeq.remove(req.sequence(), req)) {
                        completeAsync(
                            req.future(),
                            Result.failure("Netlink request timed out (seq=" + req.sequence() + ")")
                        );
                    }
                }
            }

            if (earliestDeadline == Long.MAX_VALUE) {
                return pollTimeoutMs;
            }
            long remNanos = earliestDeadline - now;
            int remMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
            return pollTimeoutMs > 0 ? Math.min(pollTimeoutMs, remMs) : remMs;
        }

        private void shutdownAfterLoopExit(String reason) {
            running.set(false);
            detachFromSocketOnce();
            shutdownSenderAndReleaseSlots();
            failPendingWaiters(reason);
            shutdownOwnedExecutors(false);
            closeSendSlotPool();
        }

        private void detachFromSocketOnce() {
            if (detached.compareAndSet(false, true)) {
                socket.detachReader();
            }
        }

        private void shutdownOwnedExecutors(boolean awaitTermination) {
            if (ownsAsyncDatagramExecutor && asyncDatagramExecutor instanceof ExecutorService exec) {
                shutdownExecutor(exec, awaitTermination);
            }
            if (ownsRpcCallbackExecutor && rpcCallbackExecutor instanceof ExecutorService exec) {
                shutdownExecutor(exec, awaitTermination);
            }
        }

        private static void shutdownExecutor(ExecutorService exec, boolean awaitTermination) {
            exec.shutdown();
            if (awaitTermination) {
                try {
                    if (!exec.awaitTermination(1000L, TimeUnit.MILLISECONDS)) {
                        exec.shutdownNow();
                    }
                } catch (InterruptedException e) {
                    exec.shutdownNow();
                    Thread.currentThread().interrupt();
                }
            }
        }

        private static boolean isFatalError(String err) {
            return err.contains("POLLNVAL")
                || err.contains("POLLHUP")
                || err.contains("socket is closed")
                || err.contains("errno=9"); // EBADF
        }

        private void safeOnError(String err) {
            if (onError != null) {
                try {
                    onError.accept(err);
                } catch (Throwable ignored) {
                }
            }
        }

        private void dispatchDatagram(NetlinkSocket.ReceivedDatagram datagram) {
            if (tryDispatchToSequenceWaiters(datagram)) {
                return;
            }
            deliverUnsolicited(datagram);
        }

        private void deliverUnsolicited(NetlinkSocket.ReceivedDatagram datagram) {
            if (onDatagramBytes != null) {
                byte[] copy = datagram.copyBytes();
                try {
                    asyncDatagramExecutor.execute(() -> {
                        try {
                            onDatagramBytes.accept(copy);
                        } catch (Throwable t) {
                            safeOnError("onDatagramBytes callback failed: " + t.getMessage());
                        }
                    });
                } catch (RejectedExecutionException e) {
                    if (running.get()) {
                        safeOnError("Async datagram queue full; dropping datagram (" + copy.length + " bytes)");
                    }
                }
                return;
            }
            if (onDatagram != null) {
                try {
                    onDatagram.accept(datagram);
                } catch (Throwable t) {
                    safeOnError("onDatagram callback failed: " + t.getMessage());
                }
            }
        }

        private boolean tryDispatchToSequenceWaiters(NetlinkSocket.ReceivedDatagram datagram) {
            long bytesRead = datagram.bytesRead();
            if (pendingBySeq.isEmpty() || bytesRead < NetlinkLayouts.NLMSG_HDRLEN) {
                return false;
            }

            MemorySegment data = datagram.data();
            int firstLen = data.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_LEN_OFFSET);
            long firstStep = firstLen >= NetlinkLayouts.NLMSG_HDRLEN
                ? NetlinkLayouts.align4((long) firstLen)
                : bytesRead;

            if (firstStep >= bytesRead) {
                int seq = data.get(ValueLayout.JAVA_INT_UNALIGNED, NetlinkLayouts.NLMSG_SEQ_OFFSET);
                PendingRequest waiter = pendingBySeq.remove(seq);
                if (waiter == null) {
                    return false;
                }
                MemorySegment copy = MemorySegment.ofArray(datagram.copyBytes());
                completeAsync(waiter.future(), Result.success(copy));
                return true;
            }

            boolean anyMatched = false;
            long offset = 0L;
            while (offset + NetlinkLayouts.NLMSG_HDRLEN <= bytesRead) {
                int msgLen = data.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_LEN_OFFSET);
                if (msgLen < NetlinkLayouts.NLMSG_HDRLEN || offset + msgLen > bytesRead) {
                    break;
                }
                int seq = data.get(ValueLayout.JAVA_INT_UNALIGNED, offset + NetlinkLayouts.NLMSG_SEQ_OFFSET);
                PendingRequest waiter = pendingBySeq.remove(seq);
                if (waiter != null) {
                    if (!anyMatched && offset > 0L) {
                        deliverFramesInRange(data, 0L, offset, datagram.truncated());
                    }
                    anyMatched = true;
                    byte[] frameCopy = data.asSlice(offset, msgLen).toArray(ValueLayout.JAVA_BYTE);
                    completeAsync(waiter.future(), Result.success(MemorySegment.ofArray(frameCopy)));
                } else if (anyMatched) {
                    deliverUnsolicited(new NetlinkSocket.ReceivedDatagram(
                        data.asSlice(offset, msgLen),
                        msgLen,
                        datagram.truncated()
                    ));
                }
                offset += NetlinkLayouts.align4((long) msgLen);
            }
            return anyMatched;
        }

        private void deliverFramesInRange(MemorySegment data, long start, long end, boolean truncated) {
            long pos = start;
            while (pos + NetlinkLayouts.NLMSG_HDRLEN <= end) {
                int msgLen = data.get(ValueLayout.JAVA_INT_UNALIGNED, pos + NetlinkLayouts.NLMSG_LEN_OFFSET);
                if (msgLen < NetlinkLayouts.NLMSG_HDRLEN || pos + msgLen > end) {
                    break;
                }
                deliverUnsolicited(new NetlinkSocket.ReceivedDatagram(
                    data.asSlice(pos, msgLen),
                    msgLen,
                    truncated
                ));
                pos += NetlinkLayouts.align4((long) msgLen);
            }
        }

        private void completeAsync(
            CompletableFuture<Result<MemorySegment, String>> waiter,
            Result<MemorySegment, String> result
        ) {
            try {
                rpcCallbackExecutor.execute(() -> waiter.complete(result));
            } catch (RejectedExecutionException e) {
                // Never run arbitrary user continuations inline on readerThread or senderExecutor,
                // and never spawn unbounded threads: offload to bounded ForkJoinPool.commonPool().
                ForkJoinPool.commonPool().execute(() -> waiter.complete(result));
            }
        }

        private void failPendingWaiters(String reason) {
            Result<MemorySegment, String> failure = Result.failure(reason);
            for (var entry : pendingBySeq.entrySet()) {
                if (pendingBySeq.remove(entry.getKey(), entry.getValue())) {
                    entry.getValue().future().complete(failure);
                }
            }
            deadlineLock.lock();
            try {
                deadlineHeap.clear();
                activePollDeadlineNanos = Long.MAX_VALUE;
            } finally {
                deadlineLock.unlock();
            }
        }

        void closeFromCleaner() {
            closeInternal(false);
        }

        void closeInternal(boolean awaitThreads) {
            boolean transitioned = running.compareAndSet(true, false);
            shutdownSenderAndReleaseSlots();

            if (transitioned) {
                socket.wakeup();
                readerThread.interrupt();
            }

            if (awaitThreads && Thread.currentThread() != readerThread) {
                try {
                    readerThread.join(2000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            detachFromSocketOnce();

            if (awaitThreads) {
                try {
                    senderExecutor.awaitTermination(1000L, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            failPendingWaiters("NetlinkReader closed");
            shutdownOwnedExecutors(awaitThreads);
            closeSendSlotPool();
        }
    }

    private NetlinkReader(
        NetlinkSocket socket,
        Consumer<NetlinkSocket.ReceivedDatagram> onDatagram,
        Consumer<byte[]> onDatagramBytes,
        Consumer<String> onError,
        int pollTimeoutMs,
        Executor callbackExecutor,
        int maxPendingSends,
        int maxAsyncQueue
    ) {
        Objects.requireNonNull(socket, "NetlinkSocket must not be null");
        if (maxPendingSends <= 0) {
            throw new IllegalArgumentException("maxPendingSends must be positive: " + maxPendingSends);
        }
        if (maxAsyncQueue <= 0) {
            throw new IllegalArgumentException("maxAsyncQueue must be positive: " + maxAsyncQueue);
        }
        this.state = new ReaderState(
            socket,
            onDatagram,
            onDatagramBytes,
            onError,
            pollTimeoutMs,
            callbackExecutor,
            maxPendingSends,
            maxAsyncQueue
        );
        this.cleanable = NetlinkSocket.CLEANER.register(this, state::closeFromCleaner);
    }

    public static NetlinkReader start(
        NetlinkSocket socket,
        Consumer<NetlinkSocket.ReceivedDatagram> onDatagram
    ) {
        return new NetlinkReader(
            socket, onDatagram, null, null, DEFAULT_POLL_INTERVAL_MS, null,
            DEFAULT_MAX_PENDING_SENDS, DEFAULT_MAX_ASYNC_QUEUE
        );
    }

    public static NetlinkReader start(
        NetlinkSocket socket,
        Consumer<NetlinkSocket.ReceivedDatagram> onDatagram,
        Consumer<String> onError,
        int pollIntervalMs
    ) {
        if (pollIntervalMs == 0) {
            throw new IllegalArgumentException(
                "pollIntervalMs must not be 0 (use -1 for infinite wakeup-pipe poll or a positive ms value)"
            );
        }
        return new NetlinkReader(
            socket, onDatagram, null, onError, pollIntervalMs, null,
            DEFAULT_MAX_PENDING_SENDS, DEFAULT_MAX_ASYNC_QUEUE
        );
    }

    public static NetlinkReader start(
        NetlinkSocket socket,
        Consumer<NetlinkSocket.ReceivedDatagram> onDatagram,
        Consumer<String> onError,
        Executor callbackExecutor
    ) {
        return new NetlinkReader(
            socket, onDatagram, null, onError, DEFAULT_POLL_INTERVAL_MS, callbackExecutor,
            DEFAULT_MAX_PENDING_SENDS, DEFAULT_MAX_ASYNC_QUEUE
        );
    }

    public static NetlinkReader startAsync(
        NetlinkSocket socket,
        Consumer<byte[]> onDatagramBytes
    ) {
        return new NetlinkReader(
            socket, null, onDatagramBytes, null, DEFAULT_POLL_INTERVAL_MS, null,
            DEFAULT_MAX_PENDING_SENDS, DEFAULT_MAX_ASYNC_QUEUE
        );
    }

    public static NetlinkReader startAsync(
        NetlinkSocket socket,
        Consumer<byte[]> onDatagramBytes,
        Consumer<String> onError
    ) {
        return new NetlinkReader(
            socket, null, onDatagramBytes, onError, DEFAULT_POLL_INTERVAL_MS, null,
            DEFAULT_MAX_PENDING_SENDS, DEFAULT_MAX_ASYNC_QUEUE
        );
    }

    public static NetlinkReader startAsync(
        NetlinkSocket socket,
        Consumer<byte[]> onDatagramBytes,
        Consumer<String> onError,
        Executor callbackExecutor
    ) {
        return new NetlinkReader(
            socket, null, onDatagramBytes, onError, DEFAULT_POLL_INTERVAL_MS, callbackExecutor,
            DEFAULT_MAX_PENDING_SENDS, DEFAULT_MAX_ASYNC_QUEUE
        );
    }

    static NetlinkReader startAsyncBounded(
        NetlinkSocket socket,
        Consumer<byte[]> onDatagramBytes,
        Consumer<String> onError,
        int maxAsyncQueue
    ) {
        return new NetlinkReader(
            socket, null, onDatagramBytes, onError, DEFAULT_POLL_INTERVAL_MS, null,
            DEFAULT_MAX_PENDING_SENDS, maxAsyncQueue
        );
    }

    public CompletableFuture<Result<MemorySegment, String>> sendAndReceive(int sequence, MemorySegment request) {
        return state.sendAndReceive(sequence, request, DEFAULT_REQUEST_TIMEOUT_MS);
    }

    public CompletableFuture<Result<MemorySegment, String>> sendAndReceive(
        int sequence,
        MemorySegment request,
        long timeoutMs
    ) {
        return state.sendAndReceive(sequence, request, timeoutMs);
    }

    public boolean isRunning() {
        return state.running.get() && state.readerThread.isAlive();
    }

    int pendingCount() {
        return state.pendingBySeq.size();
    }

    boolean hasSendSlotPool() {
        return state.sendSlotPool != null;
    }

    Arena sendSlotArenaForTest() {
        SendSlotPool pool = state.sendSlotPool;
        return pool != null ? pool.arena : null;
    }

    @Override
    public void close() {
        state.closeInternal(true);
        cleanable.clean();
    }
}
