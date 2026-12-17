/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test
    public void testSniValue() throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello("localhost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    /*
     * RFC 6066 does not permit a trailing period in the SNI host name. Such a
     * value is rejected rather than used to select an SSLHostConfig.
     */
    @Test(expected=IOException.class)
    public void testSniValueTrailingPeriod() throws IOException {
        new TLSClientHelloExtractor(createClientHello("localhost."));
    }


    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] name = sniHostName.getBytes(StandardCharsets.UTF_8);

        ByteBuffer sni = ByteBuffer.allocate(9 + name.length);
        // Extension type 0 (server_name) and size
        sni.putChar((char) 0);
        sni.putChar((char) (5 + name.length));
        // Server name list size, type 0 (host_name) and host name size
        sni.putChar((char) (3 + name.length));
        sni.put((byte) 0);
        sni.putChar((char) name.length);
        sni.put(name);

        ByteBuffer body = ByteBuffer.allocate(512);
        // TLS 1.2
        body.put((byte) 3);
        body.put((byte) 3);
        // Random
        body.put(new byte[32]);
        // Empty session ID
        body.put((byte) 0);
        // One cipher suite (TLS_RSA_WITH_AES_128_CBC_SHA)
        body.putChar((char) 2);
        body.putChar((char) 0x002F);
        // One compression method (null)
        body.put((byte) 1);
        body.put((byte) 0);
        // Extensions
        body.putChar((char) sni.capacity());
        body.put(sni.array());
        body.flip();

        ByteBuffer result = ByteBuffer.allocate(1024);
        // TLS handshake record, TLS 1.0, record length
        result.put((byte) 22);
        result.put((byte) 3);
        result.put((byte) 1);
        result.putChar((char) (4 + body.remaining()));
        // Client hello and its length (3 bytes)
        result.put((byte) 1);
        result.put((byte) 0);
        result.putChar((char) body.remaining());
        result.put(body);
        // The extractor expects the buffer in write mode
        return result;
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }
}
