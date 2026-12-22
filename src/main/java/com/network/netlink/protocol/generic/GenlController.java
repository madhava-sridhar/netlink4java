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

    public Result<Short, String> parseFamilyIdResponse(
        String familyName,
        MemorySegment buffer,
        long bytesRead
    ) {
        if (familyName == null || familyName.isBlank()) {
            return Result.failure("Generic Netlink family name must not be blank");
        }

        final var outcome = new Object() {
            Result<Short, String> value;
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

                MemorySegment attrSlice = payload.asSlice(genlHdrSize, payload.byteSize() - genlHdrSize);
                Result<Void, String> attrScan = NetlinkMessageParser.forEachAttribute(attrSlice, (attrType, val) -> {
                    if (attrType == CTRL_ATTR_FAMILY_ID && val.byteSize() >= Short.BYTES) {
                        short familyId = val.get(ValueLayout.JAVA_SHORT_UNALIGNED, 0L);
                        if (familyId <= 0) {
                            outcome.value = Result.failure(
                                "Invalid resolved family ID (" + familyId + ") for '" + familyName + "'"
                            );
                        } else {
                            putCachedFamily(familyName.trim(), familyId);
                            outcome.value = Result.success(familyId);
                        }
                        return false;
                    }
                    return true;
                });

                if (attrScan instanceof Result.Failure<Void, String>(var attrErr)) {
                    outcome.value = Result.failure("Failed to parse controller attributes: " + attrErr);
                    return false;
                }
                return outcome.value == null;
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
