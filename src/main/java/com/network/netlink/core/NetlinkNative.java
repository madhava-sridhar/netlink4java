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

/*
 * NetlinkNative contains:
 * Linker & SymbolLookup: Initializes Panama's native linker and binds to the system loader to locate C functions.
 * Method Handles: Lazily initialized static final MethodHandle constants for standard socket & pipe operations:
 *   socket, bind, setsockopt, sendmsg, recvmsg, poll, pipe, read, write, close.
 */
package com.network.netlink.core;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

public final class NetlinkNative {

    public record SymbolResult(String methodName, boolean result, String error) {}

    public record InitResult(boolean success, String message, List<SymbolResult> results) {}

    /**
     * Lazy initialization-on-demand holder storing all native downcall {@link MethodHandle}s
     * as {@code static final} constants so the JIT can constant-fold and inline {@code invokeExact}
     * downcalls with zero volatile reads on hot paths (such as {@code recvmsg} loops).
     */
    private static final class Handles {

        static final StructLayout CAPTURE_STATE_LAYOUT = Linker.Option.captureStateLayout();
        static final VarHandle ERRNO_HANDLE = MethodHandles.insertCoordinates(
            CAPTURE_STATE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("errno")),
            1,
            0L
        );

        static final MethodHandle SOCKET;
        static final MethodHandle BIND;
        static final MethodHandle SETSOCKOPT;
        static final MethodHandle SENDMSG;
        static final MethodHandle SENDMSG_ERRNO;
        static final MethodHandle RECVMSG;
        static final MethodHandle RECVMSG_ERRNO;
        static final MethodHandle POLL;
        static final MethodHandle POLL_ERRNO;
        static final MethodHandle PIPE;
        static final MethodHandle PIPE2; // optional (Linux-specific atomic O_CLOEXEC|O_NONBLOCK)
        static final MethodHandle FCNTL_INT;
        static final MethodHandle READ;
        static final MethodHandle WRITE;
        static final MethodHandle CLOSE;

        static final boolean INITIALIZED;
        static final InitResult INIT_RESULT;

        static {
            Linker linker = Linker.nativeLinker();
            SymbolLookup stdlib = linker.defaultLookup();
            Linker.Option captureErrno = Linker.Option.captureCallState("errno");

            FunctionDescriptor sendRecvDesc = FunctionDescriptor.of(
                ValueLayout.JAVA_LONG, // returns bytes sent/received
                ValueLayout.JAVA_INT,  // sockfd
                ValueLayout.ADDRESS,   // struct msghdr*
                ValueLayout.JAVA_INT   // flags
            );
            FunctionDescriptor pollDesc = FunctionDescriptor.of(
                ValueLayout.JAVA_INT,  // returns ready count, 0 on timeout, -1 on error
                ValueLayout.ADDRESS,   // struct pollfd*
                ValueLayout.JAVA_LONG, // nfds
                ValueLayout.JAVA_INT   // timeout (ms)
            );
            FunctionDescriptor readWriteDesc = FunctionDescriptor.of(
                ValueLayout.JAVA_LONG, // returns bytes read/written
                ValueLayout.JAVA_INT,  // fd
                ValueLayout.ADDRESS,   // buf
                ValueLayout.JAVA_LONG  // count
            );

            var socketOption = lookupSymbol(linker, stdlib, "socket", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT
            ));

            var bindOption = lookupSymbol(linker, stdlib, "bind", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT
            ));

            var setsockoptOption = lookupSymbol(linker, stdlib, "setsockopt", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT
            ));

            var sendmsgOption = lookupSymbol(linker, stdlib, "sendmsg", sendRecvDesc);
            var sendmsgErrnoOption = lookupSymbol(linker, stdlib, "sendmsg", sendRecvDesc, captureErrno);

            var recvmsgOption = lookupSymbol(linker, stdlib, "recvmsg", sendRecvDesc);
            var recvmsgErrnoOption = lookupSymbol(linker, stdlib, "recvmsg", sendRecvDesc, captureErrno);

            var pollOption = lookupSymbol(linker, stdlib, "poll", pollDesc);
            var pollErrnoOption = lookupSymbol(linker, stdlib, "poll", pollDesc, captureErrno);

            var pipeOption = lookupSymbol(linker, stdlib, "pipe", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS
            ));

            var pipe2Option = lookupSymbol(linker, stdlib, "pipe2", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT
            ));

            var fcntlIntOption = lookupSymbol(linker, stdlib, "fcntl", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT
            ), Linker.Option.firstVariadicArg(2));

            var readOption = lookupSymbol(linker, stdlib, "read", readWriteDesc);
            var writeOption = lookupSymbol(linker, stdlib, "write", readWriteDesc);

            var closeOption = lookupSymbol(linker, stdlib, "close", FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT
            ));

            List<SymbolResult> symbolResults = List.of(
                new SymbolResult("socket", socketOption.isPresent(), "socket not initialized"),
                new SymbolResult("bind", bindOption.isPresent(), "bind not initialized"),
                new SymbolResult("setsockopt", setsockoptOption.isPresent(), "setsockopt not initialized"),
                new SymbolResult("sendmsg", sendmsgOption.isPresent(), "sendmsg not initialized"),
                new SymbolResult("recvmsg", recvmsgOption.isPresent(), "recvmsg not initialized"),
                new SymbolResult("poll", pollOption.isPresent(), "poll not initialized"),
                new SymbolResult("pipe", pipeOption.isPresent(), "pipe not initialized"),
                new SymbolResult("fcntl", fcntlIntOption.isPresent(), "fcntl not initialized"),
                new SymbolResult("read", readOption.isPresent(), "read not initialized"),
                new SymbolResult("write", writeOption.isPresent(), "write not initialized"),
                new SymbolResult("close", closeOption.isPresent(), "close not initialized")
            );

            boolean allPresent = symbolResults.stream().allMatch(SymbolResult::result)
                && sendmsgErrnoOption.isPresent()
                && recvmsgErrnoOption.isPresent()
                && pollErrnoOption.isPresent();

            if (allPresent) {
                SOCKET = socketOption.get();
                BIND = bindOption.get();
                SETSOCKOPT = setsockoptOption.get();
                SENDMSG = sendmsgOption.get();
                SENDMSG_ERRNO = sendmsgErrnoOption.get();
                RECVMSG = recvmsgOption.get();
                RECVMSG_ERRNO = recvmsgErrnoOption.get();
                POLL = pollOption.get();
                POLL_ERRNO = pollErrnoOption.get();
                PIPE = pipeOption.get();
                PIPE2 = pipe2Option.orElse(null);
                FCNTL_INT = fcntlIntOption.get();
                READ = readOption.get();
                WRITE = writeOption.get();
                CLOSE = closeOption.get();
                INITIALIZED = true;
                INIT_RESULT = new InitResult(true, "Native symbols initialized", symbolResults);
            } else {
                SOCKET = null;
                BIND = null;
                SETSOCKOPT = null;
                SENDMSG = null;
                SENDMSG_ERRNO = null;
                RECVMSG = null;
                RECVMSG_ERRNO = null;
                POLL = null;
                POLL_ERRNO = null;
                PIPE = null;
                PIPE2 = null;
                FCNTL_INT = null;
                READ = null;
                WRITE = null;
                CLOSE = null;
                INITIALIZED = false;
                String failed = symbolResults.stream()
                    .filter(r -> !r.result())
                    .map(SymbolResult::error)
                    .collect(Collectors.joining(", "));
                INIT_RESULT = new InitResult(false, failed, symbolResults);
            }
        }
    }

    private NetlinkNative() {
        // Prevent instantiation
    }

    public static boolean isInitialized() {
        return Handles.INITIALIZED;
    }

    public static InitResult init() {
        return Handles.INIT_RESULT;
    }

    public static StructLayout captureStateLayout() {
        return Handles.CAPTURE_STATE_LAYOUT;
    }

    public static int readErrno(MemorySegment capturedState) {
        return (int) Handles.ERRNO_HANDLE.get(capturedState);
    }

    public static MethodHandle socket() {
        return requireHandle(Handles.SOCKET);
    }

    public static MethodHandle bind() {
        return requireHandle(Handles.BIND);
    }

    public static MethodHandle setsockopt() {
        return requireHandle(Handles.SETSOCKOPT);
    }

    public static MethodHandle sendmsg() {
        return requireHandle(Handles.SENDMSG);
    }

    public static MethodHandle sendmsgWithErrno() {
        return requireHandle(Handles.SENDMSG_ERRNO);
    }

    public static MethodHandle recvmsg() {
        return requireHandle(Handles.RECVMSG);
    }

    public static MethodHandle recvmsgWithErrno() {
        return requireHandle(Handles.RECVMSG_ERRNO);
    }

    public static MethodHandle poll() {
        return requireHandle(Handles.POLL);
    }

    public static MethodHandle pollWithErrno() {
        return requireHandle(Handles.POLL_ERRNO);
    }

    public static MethodHandle pipe() {
        return requireHandle(Handles.PIPE);
    }

    public static Optional<MethodHandle> pipe2() {
        if (!Handles.INITIALIZED) {
            return Optional.empty();
        }
        return Optional.ofNullable(Handles.PIPE2);
    }

    public static MethodHandle fcntlInt() {
        return requireHandle(Handles.FCNTL_INT);
    }

    public static MethodHandle read() {
        return requireHandle(Handles.READ);
    }

    public static MethodHandle write() {
        return requireHandle(Handles.WRITE);
    }

    public static MethodHandle close() {
        return requireHandle(Handles.CLOSE);
    }

    private static MethodHandle requireHandle(MethodHandle handle) {
        if (handle == null) {
            throw new IllegalStateException("NetlinkNative initialization failed: " + Handles.INIT_RESULT.message());
        }
        return handle;
    }

    public static Optional<MethodHandle> lookupSymbol(
        Linker linker,
        SymbolLookup lookup,
        String name,
        FunctionDescriptor desc,
        Linker.Option... options
    ) {
        return lookup.find(name).map(addr -> linker.downcallHandle(addr, desc, options));
    }

}
