/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.ignite.internal.processors.rest.protocols;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Validates request-bound REST signatures and tracks recently used nonces. */
public final class GridRestProtocolSignature {
    /** Maximum accepted clock difference between the client and server. */
    public static final long MAX_TIMESTAMP_SKEW = 5 * 60 * 1000L;

    /** HMAC algorithm. */
    private static final String HMAC_ALGORITHM = "HmacSHA256";

    /** Secret key bytes. */
    private final byte[] secretKey;

    /** Accepted nonces and the last time their signatures can remain valid. */
    private final ConcurrentMap<String, Long> usedNonces = new ConcurrentHashMap<>();

    /**
     * @param secretKey REST secret key.
     */
    public GridRestProtocolSignature(String secretKey) {
        this.secretKey = secretKey.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Validates a signature and atomically records its nonce.
     *
     * @param tok Signature token.
     * @param reqDigest Digest returned by {@link #requestDigest(String, String, Map)}.
     * @param now Current server time in milliseconds.
     * @return {@code true} if the signature is valid, fresh, and has not been used.
     * @throws GeneralSecurityException If HMAC initialization fails.
     */
    public boolean authenticate(String tok, String reqDigest, long now) throws GeneralSecurityException {
        if (tok == null)
            return false;

        String[] parts = tok.split(":", -1);

        if (parts.length != 3 || !validNonce(parts[1]))
            return false;

        long timestamp;

        try {
            timestamp = Long.parseLong(parts[0]);
        }
        catch (NumberFormatException ignored) {
            return false;
        }

        if (timestamp < now - MAX_TIMESTAMP_SKEW || timestamp > now + MAX_TIMESTAMP_SKEW)
            return false;

        byte[] suppliedMac;

        try {
            suppliedMac = Base64.getDecoder().decode(parts[2]);
        }
        catch (IllegalArgumentException ignored) {
            return false;
        }

        Mac mac = Mac.getInstance(HMAC_ALGORITHM);

        mac.init(new SecretKeySpec(secretKey, HMAC_ALGORITHM));

        byte[] expectedMac = mac.doFinal((parts[0] + '\n' + parts[1] + '\n' + reqDigest)
            .getBytes(StandardCharsets.UTF_8));

        if (!MessageDigest.isEqual(expectedMac, suppliedMac))
            return false;

        long nonceExpiry = timestamp + MAX_TIMESTAMP_SKEW;
        boolean[] accepted = {false};

        usedNonces.compute(parts[1], (nonce, previousExpiry) -> {
            if (previousExpiry == null || previousExpiry < now) {
                accepted[0] = true;

                return nonceExpiry;
            }

            return previousExpiry;
        });

        if (usedNonces.size() > 1024)
            usedNonces.entrySet().removeIf(entry -> entry.getValue() < now);

        return accepted[0];
    }

    /**
     * Creates an unambiguous digest of the request method, normalized target, and decoded parameters.
     * Parameter names are sorted while repeated values retain their servlet-provided order.
     *
     * @param method HTTP method.
     * @param target Normalized request target without the query string.
     * @param params Decoded request parameters.
     * @return Base64-encoded SHA-256 request digest.
     */
    public static String requestDigest(String method, String target, Map<String, String[]> params) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            update(digest, method);
            update(digest, target);

            String[] names = params.keySet().toArray(new String[0]);

            Arrays.sort(names);

            for (String name : names) {
                update(digest, name);

                String[] vals = params.get(name);

                if (vals == null)
                    vals = new String[] {null};

                update(digest, Integer.toString(vals.length));

                for (String val : vals)
                    update(digest, val);
            }

            return Base64.getEncoder().encodeToString(digest.digest());
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available.", e);
        }
    }

    /** Adds a length-delimited value to a request digest. */
    private static void update(MessageDigest digest, String val) {
        if (val == null) {
            digest.update("-1:".getBytes(StandardCharsets.UTF_8));

            return;
        }

        byte[] bytes = val.getBytes(StandardCharsets.UTF_8);

        digest.update(Integer.toString(bytes.length).getBytes(StandardCharsets.UTF_8));
        digest.update((byte)':');
        digest.update(bytes);
    }

    /** Returns whether a nonce has the documented bounded ASCII representation. */
    private static boolean validNonce(String nonce) {
        if (nonce.length() < 16 || nonce.length() > 128)
            return false;

        for (int i = 0; i < nonce.length(); i++) {
            char c = nonce.charAt(i);

            if ((c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_')
                return false;
        }

        return true;
    }
}
