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
import java.util.Base64;
import java.util.Collections;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** Tests request-bound REST signature validation. */
public class GridRestProtocolSignatureTest {
    /** */
    private static final String SECRET = "secret-key";

    /** */
    private static final long NOW = 1_700_000_000_000L;

    /** */
    private static final String NONCE = "0123456789abcdef";

    /** Valid signatures are accepted once for their bound request. */
    @Test
    public void testValidSignatureAcceptedOnce() throws Exception {
        GridRestProtocolSignature auth = new GridRestProtocolSignature(SECRET);
        String reqDigest = requestDigest("top");
        String tok = signature(NOW, NONCE, reqDigest);

        assertTrue(auth.authenticate(tok, reqDigest, NOW));
        assertFalse(auth.authenticate(tok, reqDigest, NOW));
    }

    /** A future-dated signature remains replay-protected for its full validity period. */
    @Test
    public void testFutureSignatureReplayRejected() throws Exception {
        GridRestProtocolSignature auth = new GridRestProtocolSignature(SECRET);
        String reqDigest = requestDigest("top");
        long futureTimestamp = NOW + GridRestProtocolSignature.MAX_TIMESTAMP_SKEW;
        String tok = signature(futureTimestamp, NONCE, reqDigest);

        assertTrue(auth.authenticate(tok, reqDigest, NOW));
        assertFalse(auth.authenticate(tok, reqDigest, NOW + GridRestProtocolSignature.MAX_TIMESTAMP_SKEW + 1));
    }

    /** A signature cannot authorize different request parameters. */
    @Test
    public void testSignatureBoundToRequest() throws Exception {
        GridRestProtocolSignature auth = new GridRestProtocolSignature(SECRET);
        String tok = signature(NOW, NONCE, requestDigest("top"));

        assertFalse(auth.authenticate(tok, requestDigest("version"), NOW));
    }

    /** Signatures outside the clock-skew window are rejected. */
    @Test
    public void testExpiredSignatureRejected() throws Exception {
        GridRestProtocolSignature auth = new GridRestProtocolSignature(SECRET);
        String reqDigest = requestDigest("top");
        long expired = NOW - GridRestProtocolSignature.MAX_TIMESTAMP_SKEW - 1;

        assertFalse(auth.authenticate(signature(expired, NONCE, reqDigest), reqDigest, NOW));
    }

    /** The former replayable timestamp and SHA-1 format is not accepted. */
    @Test
    public void testLegacySignatureRejected() throws Exception {
        GridRestProtocolSignature auth = new GridRestProtocolSignature(SECRET);

        assertFalse(auth.authenticate(NOW + ":legacy-hash", requestDigest("top"), NOW));
    }

    /** Creates a request digest with one REST command parameter. */
    private static String requestDigest(String cmd) {
        return GridRestProtocolSignature.requestDigest("GET", "/ignite",
            Collections.singletonMap("cmd", new String[] {cmd}));
    }

    /** Creates a signature accepted by the production validator. */
    private static String signature(long timestamp, String nonce, String reqDigest) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");

        mac.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));

        String payload = timestamp + "\n" + nonce + "\n" + reqDigest;
        String hash = Base64.getEncoder().encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));

        return timestamp + ":" + nonce + ":" + hash;
    }
}
