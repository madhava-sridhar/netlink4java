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

package com.network.netlink.protocol.generic;

import com.network.netlink.buffer.NetlinkLayouts;
import com.network.netlink.buffer.NetlinkMessageParser;
import com.network.netlink.core.NetlinkSocket;
import com.network.netlink.util.Result;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayDeque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

public final class GenlController implements AutoCloseable {

    public static final int NETLINK_GENERIC = 16;
    public static final short GENL_ID_CTRL = 16;
    public static final String CTRL_FAMILY_NAME = "nlctrl";
    public static final int DEFAULT_MAX_CACHE_SIZE = 256;

    // nlctrl commands & attributes (<linux/genetlink.h>)
    public static final byte CTRL_CMD_GETFAMILY = 3;
    public static final short CTRL_ATTR_FAMILY_ID = 1;
    public static final short CTRL_ATTR_FAMILY_NAME = 2;
    public static final short CTRL_ATTR_VERSION = 3;
    public static final short CTRL_ATTR_MCAST_GROUPS = 7;

    // Nested attributes inside each CTRL_ATTR_MCAST_GROUPS entry (<linux/genetlink.h>)
    public static final short CTRL_ATTR_MCAST_GRP_NAME = 1;
    public static final short CTRL_ATTR_MCAST_GRP_ID = 2;

    public static final short NLM_F_REQUEST = GenericNetlinkManager.NLM_F_REQUEST;
    public static final short NLM_F_ACK = GenericNetlinkManager.NLM_F_ACK;

    private final GenericNetlinkManager genl;
    private final int maxCacheSize;
    private final ConcurrentHashMap<String, Short> familyCache = new ConcurrentHashMap<>();
    private final ArrayDeque<String> cacheInsertionOrder = new ArrayDeque<>();
    private final ReentrantLock cacheEvictionLock = new ReentrantLock();

    GenlController(GenericNetlinkManager genl) {
        this(genl, DEFAULT_MAX_CACHE_SIZE);
    }

    GenlController(GenericNetlinkManager genl, int maxCacheSize) {
        this.genl = genl;
        this.maxCacheSize = Math.max(1, maxCacheSize);
    }

    public static Result<GenlController, String> open() {
        GenlFamilySpec ctrlSpec = new GenlFamilySpec(CTRL_FAMILY_NAME, GENL_ID_CTRL, (byte) 1, Map.of());
        return GenericNetlinkManager.open(ctrlSpec).map(GenlController::new);
    }

    public Result<MemorySegment, String> buildGetFamilyRequest(String familyName, Arena targetArena) {
        if (familyName == null || familyName.isBlank()) {
            return Result.failure("Generic Netlink family name must not be blank");
        }
        return genl.buildCommandWithStringAttr(
            CTRL_CMD_GETFAMILY,
            (short) 0,
            CTRL_ATTR_FAMILY_NAME,
            familyName.trim(),
            targetArena
        );
    }

    /**
     * Parses a {@code CTRL_CMD_GETFAMILY} controller reply for {@code familyName} and returns
     * only the resolved numeric family ID ({@link #CTRL_ATTR_FAMILY_ID}).
     *
     * <p>Use {@link #parseFamilySpecResponse(String, MemorySegment, long)} when you also need
     * the family's interface version and multicast-group map ({@link #CTRL_ATTR_MCAST_GROUPS}).
     *
     * @param familyName requested Generic Netlink family name
     * @param buffer     received Netlink reply buffer
     * @param bytesRead  number of valid bytes in {@code buffer}
     * @return resolved positive family ID, or a failure description
     */
    public Result<Short, String> parseFamilyIdResponse(
        String familyName,
        MemorySegment buffer,
        long bytesRead
    ) {
        return parseFamilySpecResponse(familyName, buffer, bytesRead).map(GenlFamilySpec::familyId);
    }

    /**
     * Parses a {@code CTRL_CMD_GETFAMILY} controller reply for {@code familyName} into a
     * {@link GenlFamilySpec}, extracting {@link #CTRL_ATTR_FAMILY_ID}, optional
     * {@link #CTRL_ATTR_VERSION} (defaulting to {@code 1}), and the nested
     * {@link #CTRL_ATTR_MCAST_GROUPS} name-to-ID map.
     *
     * <p>Each Generic Netlink family requires its own {@code CTRL_CMD_GETFAMILY} lookup.
     * The parsed multicast-group map contains only the groups advertised by the running kernel
     * in that controller response and is <b>not exhaustive</b> across kernel versions, loaded
     * modules, or other families.
     *
     * @param familyName requested Generic Netlink family name
     * @param buffer     received Netlink reply buffer
     * @param bytesRead  number of valid bytes in {@code buffer}
     * @return resolved {@link GenlFamilySpec}, or a failure description
     */
    public Result<GenlFamilySpec, String> parseFamilySpecResponse(
        String familyName,
        MemorySegment buffer,
        long bytesRead
    ) {
        if (familyName == null || familyName.isBlank()) {
            return Result.failure("Generic Netlink family name must not be blank");
        }

        String trimmedName = familyName.trim();
        final var outcome = new Object() {
            Result<GenlFamilySpec, String> value;
        };
        long genlHdrSize = NetlinkLayouts.GENL_HDRLEN;

        Result<Void, String> scanRes = NetlinkMessageParser.forEachMessage(
            buffer,
            bytesRead,
            (len, type, flags, seq, pid, payload) -> {
                if (type == NetlinkMessageParser.NLMSG_ERROR) {
                    outcome.value = NetlinkMessageParser.parseErrorPayload(payload)
                        .flatMap(nlErr -> Result.failure(
                            "Controller error resolving '" + familyName + "': errno=" + nlErr.errorCode()
                        ));
                    return false;
                }
                if (payload == null || payload.equals(MemorySegment.NULL) || payload.byteSize() <= genlHdrSize) {
                    return true;
                }

                final var fields = new Object() {
                    short familyId = -1;
                    boolean sawFamilyId = false;
                    byte version = 1;
                    final Map<String, Integer> mcastGroups = new LinkedHashMap<>();
                    String error = null;
                };

                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<Void, String> attrScan = NetlinkMessageParser.forEachAttribute(attrSlice, (rawAttrType, val) -> {
                    int attrType = Short.toUnsignedInt(rawAttrType) & NetlinkLayouts.NLA_TYPE_MASK;
                    if (attrType == CTRL_ATTR_FAMILY_ID && val.byteSize() >= Short.BYTES) {
                        fields.familyId = val.get(ValueLayout.JAVA_SHORT_UNALIGNED, 0L);
                        fields.sawFamilyId = true;
                    } else if (attrType == CTRL_ATTR_VERSION) {
                        if (val.byteSize() >= Integer.BYTES) {
                            fields.version = (byte) val.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
                        } else if (val.byteSize() >= Byte.BYTES) {
                            fields.version = val.get(ValueLayout.JAVA_BYTE, 0L);
                        }
                    } else if (attrType == CTRL_ATTR_MCAST_GROUPS && val != null && !val.equals(MemorySegment.NULL)) {
                        Result<Void, String> mcastRes = parseMcastGroups(val, fields.mcastGroups);
                        if (mcastRes instanceof Result.Failure<Void, String>(var mcastErr)) {
                            fields.error = mcastErr;
                            return false;
                        }
                    }
                    return true;
                });

                if (attrScan instanceof Result.Failure<Void, String>(var attrErr)) {
                    outcome.value = Result.failure("Failed to parse controller attributes: " + attrErr);
                    return false;
                }
                if (fields.error != null) {
                    outcome.value = Result.failure("Failed to parse controller multicast groups: " + fields.error);
                    return false;
                }
                if (fields.sawFamilyId) {
                    if (fields.familyId <= 0) {
                        outcome.value = Result.failure(
                            "Invalid resolved family ID (" + fields.familyId + ") for '" + familyName + "'"
                        );
                    } else {
                        putCachedFamily(trimmedName, fields.familyId);
                        outcome.value = Result.success(
                            new GenlFamilySpec(trimmedName, fields.familyId, fields.version, fields.mcastGroups)
                        );
                    }
                    return false;
                }
                return true;
            }
        );

        if (scanRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure("Failed to parse controller response: " + err);
        }
        if (outcome.value != null) {
            return outcome.value;
        }
        return Result.failure("CTRL_ATTR_FAMILY_ID not found for family '" + familyName + "'");
    }

    private static Result<Void, String> parseMcastGroups(
        MemorySegment groupsSegment,
        Map<String, Integer> destination
    ) {
        final var nestedError = new Object() {
            String message;
        };

        Result<Void, String> outerRes = NetlinkMessageParser.forEachAttribute(groupsSegment, (indexType, entrySlice) -> {
            if (entrySlice == null || entrySlice.equals(MemorySegment.NULL) || entrySlice.byteSize() == 0L) {
                return true;
            }
            final var entry = new Object() {
                String name;
                Integer id;
            };
            Result<Void, String> innerRes = NetlinkMessageParser.forEachAttribute(entrySlice, (rawFieldType, fieldVal) -> {
                int fieldType = Short.toUnsignedInt(rawFieldType) & NetlinkLayouts.NLA_TYPE_MASK;
                if (fieldType == CTRL_ATTR_MCAST_GRP_NAME && fieldVal != null && !fieldVal.equals(MemorySegment.NULL)) {
                    entry.name = new NetlinkMessageParser.TlvAttribute(rawFieldType, fieldVal).asCString();
                } else if (fieldType == CTRL_ATTR_MCAST_GRP_ID && fieldVal != null && fieldVal.byteSize() >= Integer.BYTES) {
                    entry.id = fieldVal.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
                }
                return true;
            });
            if (innerRes instanceof Result.Failure<Void, String>(var err)) {
                nestedError.message = err;
                return false;
            }
            if (entry.name != null && !entry.name.isBlank() && entry.id != null && entry.id >= 0) {
                destination.put(entry.name, entry.id);
            }
            return true;
        });

        if (outerRes instanceof Result.Failure<Void, String>(var err)) {
            return Result.failure(err);
        }
        if (nestedError.message != null) {
            return Result.failure(nestedError.message);
        }
        return Result.success(null);
    }

    public Result<Short, String> cachedFamilyId(String familyName) {
        if (familyName == null || familyName.isBlank()) {
            return Result.failure("Generic Netlink family name must not be blank");
        }
        Short cached = familyCache.get(familyName.trim());
        if (cached == null) {
            return Result.failure("Family '" + familyName + "' has not been resolved yet");
        }
        return Result.success(cached);
    }

    public void cacheFamilyId(String familyName, short familyId) {
        if (familyName != null && !familyName.isBlank() && familyId > 0) {
            putCachedFamily(familyName.trim(), familyId);
        }
    }

    private void putCachedFamily(String key, short familyId) {
        cacheEvictionLock.lock();
        try {
            Short previous = familyCache.put(key, familyId);
            if (previous == null) {
                cacheInsertionOrder.offer(key);
                while (familyCache.size() > maxCacheSize) {
                    String oldest = cacheInsertionOrder.poll();
                    if (oldest == null) {
                        break;
                    }
                    familyCache.remove(oldest);
                }
            }
        } finally {
            cacheEvictionLock.unlock();
        }
    }

    public int getFileDescriptor() {
        return genl.getFileDescriptor();
    }

    public NetlinkSocket socket() {
        return genl != null ? genl.socket() : null;
    }

    @Override
    public void close() {
        cacheEvictionLock.lock();
        try {
            familyCache.clear();
            cacheInsertionOrder.clear();
        } finally {
            cacheEvictionLock.unlock();
        }
        if (genl != null) {
            genl.close();
        }
    }
}
