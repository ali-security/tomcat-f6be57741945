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
package org.apache.coyote.http2;

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

public class TestHttp2Timeouts extends Http2TestBase {

    @Override
    @Before
    public void http2Connect() throws Exception {
        super.http2Connect();
    }


    /*
     * Simple request won't fill buffer so timeout will occur in Tomcat internal
     * code during response completion.
     */
    @Test
    public void testClientWithEmptyWindow() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendSimpleGetRequest(3);

        // Settings
        parser.readFrame(false);
        // Headers
        parser.readFrame(false);

        output.clearTrace();

        parser.readFrame(false);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Large request will fill buffer so timeout will occur in application code
     * during response write (when Tomcat commits the response and flushes the
     * buffer as a result of the buffer filling).
     */
    @Test
    public void testClientWithEmptyWindowLargeResponse() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendLargeGetRequest(3);

        // Settings
        parser.readFrame(false);
        // Headers
        parser.readFrame(false);

        output.clearTrace();

        parser.readFrame(false);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * The stream window is large enough for the response but the client never
     * sends a WINDOW_UPDATE for the connection so the connection window is
     * exhausted part way through the response. The thread writing the response
     * must not wait indefinitely for the connection window. Once the write
     * timeout expires the connection must be closed.
     */
    @Test
    public void testClientWithEmptyConnectionWindowLargeResponse() throws Exception {
        // Stream window larger than the response so only the connection window
        // can block the write
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 1024 * 1024));
        sendLargeGetRequest(3);

        long start = System.nanoTime();
        IOException closed = null;
        try {
            while (true) {
                parser.readFrame(true);
            }
        } catch (IOException ioe) {
            closed = ioe;
        }
        long durationMillis = (System.nanoTime() - start) / 1000000;

        // The client socket read times out after 30s if the server never
        // closes the connection
        Assert.assertFalse("The connection was not closed after the write timeout",
                closed instanceof SocketTimeoutException);
        Assert.assertTrue("Connection closed after [" + durationMillis + "] ms",
                durationMillis < 20000);
        // At least part of the response must have been written before the
        // connection window was exhausted
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-HeadersStart"));
        Assert.assertTrue(output.getTrace(), output.getTrace().contains("3-Body-"));
        Assert.assertFalse(output.getTrace(), output.getTrace().contains("3-EndOfStream"));
    }


    /*
     * Timeout with app reading request body directly.
     */
    @Test
    public void testClientPostsNoBody() throws Exception {
        sendSimplePostRequest(3,  null,  false);

        // Headers
        parser.readFrame(false);
        output.clearTrace();

        parser.readFrame(false);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Timeout with app processing parameters.
     */
    @Test
    public void testClientPostsNoParameters() throws Exception {
        sendParameterPostRequest(3, null, null, 10, false);

        // Headers
        parser.readFrame(false);
        output.clearTrace();

        parser.readFrame(false);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }
}
