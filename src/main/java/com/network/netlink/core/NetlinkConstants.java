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
import java.util.Locale;

public final class NetlinkConstants {

    private static final boolean IS_MACOS =
        System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");

    /**
     * Returns the current operating system name reported by {@code os.name},
     * or {@code "unknown"} if the property is missing or blank.
     */
    public static String currentOsName() {
        String osName = System.getProperty("os.name");
        return (osName == null || osName.isBlank()) ? "unknown" : osName;
    }

    /**
     * Returns {@code true} if the current JVM is running on Linux.
     */
    public static boolean isLinux() {
        return isLinuxOs(System.getProperty("os.name"));
    }

    static boolean isLinuxOs(String osName) {
        return osName != null && osName.toLowerCase(Locale.ROOT).contains("linux");
    }

    /**
     * Validates that the current operating system is Linux.
     * Returns {@link Result.Failure} with a descriptive unsupported-OS error on non-Linux systems.
     */
    public static Result<Void, String> requireLinux() {
        return requireLinux(System.getProperty("os.name"));
    }

    static Result<Void, String> requireLinux(String osName) {
        if (isLinuxOs(osName)) {
            return Result.success(null);
        }
        String detected = (osName == null || osName.isBlank()) ? "unknown" : osName;
        return Result.failure(
            "Netlink sockets are only supported on Linux; unsupported operating system: " + detected
        );
    }

    /**
     * Address family constant for Netlink sockets (AF_NETLINK = 16).
     * Identifies the socket domain used for kernel-to-user-space communication.
     */
    public static final int AF_NETLINK = 16;

    /**
     * Socket type providing raw network protocol access (SOCK_RAW = 3).
     * <p>
     * <b>Distinction:</b> Gives the application absolute, unmediated control over 
     * the socket stream. The caller is fully responsible for manually constructing, 
     * padding, and parsing raw Netlink headers ({@code nlmsghdr}) and attributes off-heap.
     */
    public static final int SOCK_RAW = 3;

    /**
     * Socket type providing datagram-oriented service (SOCK_DGRAM = 2).
     * <p>
     * <b>Distinction:</b> Relies on the Linux kernel to assist with message framing, 
     * sequence tracking, and reply routing for standard request-response cycles 
     * without requiring manual header construction.
     */
    public static final int SOCK_DGRAM = 2;

    /**
     * Socket type flag setting close-on-exec atomically at socket creation
     * ({@code SOCK_CLOEXEC = 0x80000} on Linux; {@code 0} on macOS where it is unsupported).
     */
    public static final int SOCK_CLOEXEC = IS_MACOS ? 0 : 0x80000;

    /**
     * Socket type flag enabling non-blocking mode atomically at socket creation
     * ({@code SOCK_NONBLOCK = 0x800} on Linux; {@code 0} on macOS where it is unsupported).
     */
    public static final int SOCK_NONBLOCK = IS_MACOS ? 0 : 0x800;

    // Generic socket option level & buffer sizing (<sys/socket.h>)
    /** Generic socket option level ({@code SOL_SOCKET}: 1 on Linux, 0xFFFF on macOS). */
    public static final int SOL_SOCKET = IS_MACOS ? 0xFFFF : 1;

    /** Socket send buffer size option ({@code SO_SNDBUF}: 7 on Linux, 0x1001 on macOS). */
    public static final int SO_SNDBUF = IS_MACOS ? 0x1001 : 7;

    /** Socket receive buffer size option ({@code SO_RCVBUF}: 8 on Linux, 0x1002 on macOS). */
    public static final int SO_RCVBUF = IS_MACOS ? 0x1002 : 8;

    // fcntl(2) / pipe2(2) flags (<fcntl.h>)
    public static final int F_GETFD = 1;
    public static final int F_SETFD = 2;
    public static final int FD_CLOEXEC = 1;
    public static final int F_GETFL = 3;
    public static final int F_SETFL = 4;
    public static final int O_NONBLOCK = IS_MACOS ? 0x4 : 0x800;
    public static final int O_CLOEXEC = IS_MACOS ? 0x1000000 : 0x80000;


    // Socket level & Netlink multicast membership options (<linux/netlink.h>)
    /**
     * Socket option level for Netlink-specific configuration options ({@code SOL_NETLINK = 270}).
     * <p>
     * <b>Distinction:</b> Passed as the {@code level} argument to {@code setsockopt} so the kernel
     * routes Netlink control options (such as multicast group membership) to the Netlink protocol
     * layer rather than the generic {@code SOL_SOCKET} layer.
    */
    public static final int SOL_NETLINK = 270;

    /**
     * Socket option to join a Netlink multicast group ({@code NETLINK_ADD_MEMBERSHIP = 1}).
     * <p>
     * <b>Distinction:</b> Subscribes the socket to kernel multicast notifications for the specified
     * group ID dynamically after socket creation, avoiding the 32-bit group mask limit of {@code bind}
     * and enabling subscriptions to Generic Netlink multicast groups discovered at runtime.
    */
    public static final int NETLINK_ADD_MEMBERSHIP = 1;

    /**
     * Socket option to leave a previously joined Netlink multicast group
     * ({@code NETLINK_DROP_MEMBERSHIP = 2}).
     * <p>
     * <b>Distinction:</b> Unsubscribes the socket from receiving further kernel notifications for the
     * specified multicast group ID while keeping the underlying Netlink socket and other active group
     * memberships open.
    */
    public static final int NETLINK_DROP_MEMBERSHIP = 2;

    /**
     * Default per-socket reused receive buffer size (32 KB = 32,768 bytes).
     * Sized to accommodate typical Linux Netlink dump datagrams without per-call allocation.
     */
    public static final int DEFAULT_RECV_BUFFER_SIZE = 32 * 1024;

    // Socket message flags (<sys/socket.h>)
    /** Non-blocking I/O flag ({@code MSG_DONTWAIT}: 0x40 on Linux, 0x80 on macOS). */
    public static final int MSG_DONTWAIT = IS_MACOS ? 0x80 : 0x40;

    /** Truncated datagram indicator ({@code MSG_TRUNC}: 0x20 on Linux, 0x10 on macOS). */
    public static final int MSG_TRUNC = IS_MACOS ? 0x10 : 0x20;

    // poll(2) event masks (<poll.h>)
    /** Data other than high-priority data may be read without blocking ({@code POLLIN = 0x0001}). */
    public static final short POLLIN = 0x0001;

    /** Error condition on the file descriptor ({@code POLLERR = 0x0008}). */
    public static final short POLLERR = 0x0008;

    /** Hang up on the file descriptor ({@code POLLHUP = 0x0010}). */
    public static final short POLLHUP = 0x0010;

    /** Invalid polling request: fd not open ({@code POLLNVAL = 0x0020}). */
    public static final short POLLNVAL = 0x0020;

    // Common POSIX errno values (<errno.h>)
    /** Interrupted system call ({@code EINTR = 4}). */
    public static final int EINTR = 4;

    /** Resource temporarily unavailable ({@code EAGAIN}: 11 on Linux, 35 on macOS). */
    public static final int EAGAIN = IS_MACOS ? 35 : 11;

    /** Operation would block ({@code EWOULDBLOCK}: same as {@code EAGAIN} on Linux/macOS). */
    public static final int EWOULDBLOCK = EAGAIN;

    private NetlinkConstants() {
        // Prevent instantiation
    }
}
