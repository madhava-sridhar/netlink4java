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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetlinkNativeTest {

    @Test
    @DisplayName("should initialize native POSIX socket MethodHandles idempotently")
    void shouldInitializeNativeHandles() {
        NetlinkNative.InitResult first = NetlinkNative.init();
        assertTrue(first.success(), "Expected native init to succeed: " + first.message());
        assertTrue(NetlinkNative.isInitialized());
        assertEquals(11, first.results().size());
        assertTrue(first.results().stream().allMatch(NetlinkNative.SymbolResult::result));

        NetlinkNative.InitResult second = NetlinkNative.init();
        assertTrue(second.success());
        assertSame(first, second);

        assertNotNull(NetlinkNative.socket());
        assertNotNull(NetlinkNative.bind());
        assertNotNull(NetlinkNative.setsockopt());
        assertNotNull(NetlinkNative.sendmsg());
        assertNotNull(NetlinkNative.sendmsgWithErrno());
        assertNotNull(NetlinkNative.recvmsg());
        assertNotNull(NetlinkNative.recvmsgWithErrno());
        assertNotNull(NetlinkNative.poll());
        assertNotNull(NetlinkNative.pollWithErrno());
        assertNotNull(NetlinkNative.pipe());
        assertNotNull(NetlinkNative.fcntlInt());
        assertNotNull(NetlinkNative.read());
        assertNotNull(NetlinkNative.write());
        assertNotNull(NetlinkNative.close());
        assertNotNull(NetlinkNative.captureStateLayout());

        assertSame(NetlinkNative.socket(), NetlinkNative.socket());
        assertSame(NetlinkNative.recvmsg(), NetlinkNative.recvmsg());
        assertSame(NetlinkNative.recvmsgWithErrno(), NetlinkNative.recvmsgWithErrno());

        assertEquals(3, NetlinkNative.socket().type().parameterCount());
        assertEquals(int.class, NetlinkNative.socket().type().returnType());
        assertEquals(3, NetlinkNative.bind().type().parameterCount());
        assertEquals(int.class, NetlinkNative.bind().type().returnType());
        assertEquals(5, NetlinkNative.setsockopt().type().parameterCount());
        assertEquals(int.class, NetlinkNative.setsockopt().type().returnType());
        assertEquals(3, NetlinkNative.sendmsg().type().parameterCount());
        assertEquals(long.class, NetlinkNative.sendmsg().type().returnType());
        assertEquals(4, NetlinkNative.sendmsgWithErrno().type().parameterCount());
        assertEquals(long.class, NetlinkNative.sendmsgWithErrno().type().returnType());
        assertEquals(3, NetlinkNative.recvmsg().type().parameterCount());
        assertEquals(long.class, NetlinkNative.recvmsg().type().returnType());
        assertEquals(4, NetlinkNative.recvmsgWithErrno().type().parameterCount());
        assertEquals(long.class, NetlinkNative.recvmsgWithErrno().type().returnType());
        assertEquals(3, NetlinkNative.poll().type().parameterCount());
        assertEquals(int.class, NetlinkNative.poll().type().returnType());
        assertEquals(4, NetlinkNative.pollWithErrno().type().parameterCount());
        assertEquals(int.class, NetlinkNative.pollWithErrno().type().returnType());
        assertEquals(1, NetlinkNative.pipe().type().parameterCount());
        assertEquals(int.class, NetlinkNative.pipe().type().returnType());
        assertEquals(3, NetlinkNative.fcntlInt().type().parameterCount());
        assertEquals(int.class, NetlinkNative.fcntlInt().type().returnType());
        assertEquals(3, NetlinkNative.read().type().parameterCount());
        assertEquals(long.class, NetlinkNative.read().type().returnType());
        assertEquals(3, NetlinkNative.write().type().parameterCount());
        assertEquals(long.class, NetlinkNative.write().type().returnType());
        assertEquals(1, NetlinkNative.close().type().parameterCount());
        assertEquals(int.class, NetlinkNative.close().type().returnType());
    }

    @Test
    @DisplayName("should return empty Optional when looking up non-existent C symbol")
    void shouldReturnEmptyOptionalForUnknownSymbol() {
        Linker linker = Linker.nativeLinker();
        Optional<MethodHandle> present = NetlinkNative.lookupSymbol(
            linker,
            linker.defaultLookup(),
            "close",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)
        );
        assertTrue(present.isPresent());

        Optional<MethodHandle> absent = NetlinkNative.lookupSymbol(
            linker,
            linker.defaultLookup(),
            "netlink4java_nonexistent_symbol_xyz",
            FunctionDescriptor.ofVoid()
        );
        assertTrue(absent.isEmpty());
    }

    @Test
    @DisplayName("should store native MethodHandles as static final JIT constants")
    void shouldStoreHandlesAsStaticFinalConstants() throws ClassNotFoundException {
        Class<?> holder = Class.forName(NetlinkNative.class.getName() + "$Handles");
        int handleFields = 0;
        for (Field field : holder.getDeclaredFields()) {
            if (field.getType() == MethodHandle.class) {
                int mods = field.getModifiers();
                assertTrue(Modifier.isStatic(mods), field.getName() + " must be static");
                assertTrue(Modifier.isFinal(mods), field.getName() + " must be final");
                assertFalse(Modifier.isVolatile(mods), field.getName() + " must not be volatile");
                handleFields++;
            }
        }
        assertEquals(15, handleFields);
    }
}
