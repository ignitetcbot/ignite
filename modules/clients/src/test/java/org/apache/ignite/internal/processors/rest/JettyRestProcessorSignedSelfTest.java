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

package org.apache.ignite.internal.processors.rest;

import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.ignite.configuration.IgniteConfiguration;
import org.apache.ignite.internal.processors.rest.protocols.GridRestProtocolSignature;
import org.apache.ignite.internal.util.typedef.internal.U;
import org.junit.Test;

/**
 *
 */
public class JettyRestProcessorSignedSelfTest extends JettyRestProcessorAbstractSelfTest {
    /** */
    protected static final String REST_SECRET_KEY = "secret-key";

    /** {@inheritDoc} */
    @Override protected IgniteConfiguration getConfiguration(String igniteInstanceName) throws Exception {
        IgniteConfiguration cfg = super.getConfiguration(igniteInstanceName);

        assert cfg.getConnectorConfiguration() != null;

        cfg.getConnectorConfiguration().setSecretKey(REST_SECRET_KEY);

        return cfg;
    }

    /** {@inheritDoc} */
    @Override protected int restPort() {
        return 8092;
    }

    /**
     * @throws Exception If failed.
     */
    @Test
    public void testUnauthorized() throws Exception {
        String addr = "http://" + LOC_HOST + ":" + restPort() + "/ignite?cacheName=default&cmd=top";

        URL url = new URL(addr);

        URLConnection conn = url.openConnection();

        // Request has not been signed.
        conn.connect();

        assert ((HttpURLConnection)conn).getResponseCode() == 401;

        // Request with authentication info.
        addr = "http://" + LOC_HOST + ":" + restPort() + "/ignite?cacheName=default&cmd=top";

        url = new URL(addr);

        conn = url.openConnection();

        conn.setRequestProperty("X-Signature", signature(url));

        conn.connect();

        assertEquals(200, ((HttpURLConnection)conn).getResponseCode());
    }

    /** {@inheritDoc} */
    @Override protected String signature() throws Exception {
        return null;
    }

    /** {@inheritDoc} */
    @Override protected String signature(URL url) throws Exception {
        long ts = U.currentTimeMillis();
        String nonce = UUID.randomUUID().toString();
        String reqDigest = GridRestProtocolSignature.requestDigest("GET", url.getPath(), parameters(url));
        Mac mac = Mac.getInstance("HmacSHA256");

        mac.init(new SecretKeySpec(REST_SECRET_KEY.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));

        String payload = ts + "\n" + nonce + "\n" + reqDigest;
        String hash = Base64.getEncoder().encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));

        return ts + ":" + nonce + ":" + hash;
    }

    /** Returns decoded URL parameters in servlet-compatible form. */
    private static Map<String, String[]> parameters(URL url) throws Exception {
        Map<String, String[]> params = new LinkedHashMap<>();

        for (String pair : url.getQuery().split("&")) {
            if (pair.isEmpty())
                continue;

            String[] parts = pair.split("=", 2);
            String name = URLDecoder.decode(parts[0], StandardCharsets.UTF_8.name());
            String val = URLDecoder.decode(parts.length == 2 ? parts[1] : "", StandardCharsets.UTF_8.name());
            String[] oldVals = params.get(name);

            if (oldVals == null)
                params.put(name, new String[] {val});
            else {
                String[] vals = new String[oldVals.length + 1];

                System.arraycopy(oldVals, 0, vals, 0, oldVals.length);
                vals[oldVals.length] = val;
                params.put(name, vals);
            }
        }

        return params;
    }
}
