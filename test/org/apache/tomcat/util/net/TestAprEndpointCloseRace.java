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
package org.apache.tomcat.util.net;

import java.lang.reflect.Field;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

/**
 * White-box regression test for CVE-2025-52434.
 *
 * The APR/native connector could crash the JVM when a socket was closed while
 * another thread was using it via native calls. The fix makes
 * {@code close()} and each {@code populate*()} method synchronize on the
 * socket wrapper itself, the same monitor {@link SocketProcessorBase#run()}
 * and the HTTP/2 socket reads and writes hold, so a close can never race an
 * in-progress native access on the same socket.
 *
 * This test exercises the locking contract without ever reaching JNI: it uses a
 * fresh {@link AprEndpoint} (no SSL) so no SSL output buffer is created, and it
 * forces the wrapper into the closed state before any guarded method runs past
 * its lock, so every {@code populate*()} returns at the {@code closed} guard and
 * {@code close()} returns before the poller is used. The native APR layer is
 * therefore never invoked.
 */
public class TestAprEndpointCloseRace {

    private AprEndpoint.AprSocketWrapper newWrapper() throws Exception {
        AprEndpoint endpoint = new AprEndpoint();
        // close() releases the processor associated with the socket
        endpoint.setHandler(new NoOpHandler());
        // Fresh endpoint => isSSLEnabled() is false => no SSL output buffer, so
        // constructing the wrapper touches no native code.
        return new AprEndpoint.AprSocketWrapper(Long.valueOf(1), endpoint);
    }


    private AprEndpoint.AprSocketWrapper newClosedWrapper() throws Exception {
        AprEndpoint.AprSocketWrapper wrapper = newWrapper();
        markClosed(wrapper);
        return wrapper;
    }


    private static void markClosed(AprEndpoint.AprSocketWrapper wrapper) throws Exception {
        // Marking the wrapper closed makes every populate*() bail at the closed
        // check and makes close() return before the poller is used, so JNI is
        // never reached.
        Field closed = AprEndpoint.AprSocketWrapper.class.getDeclaredField("closed");
        closed.setAccessible(true);
        closed.setBoolean(wrapper, true);
    }


    private static class NoOpHandler implements AbstractEndpoint.Handler<Long> {

        @Override
        public SocketState process(SocketWrapperBase<Long> socket, SocketEvent status) {
            return SocketState.CLOSED;
        }

        @Override
        public Object getGlobal() {
            return null;
        }

        @Override
        public Set<Long> getOpenSockets() {
            return Collections.emptySet();
        }

        @Override
        public void release(SocketWrapperBase<Long> socketWrapper) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public void recycle() {
            // NO-OP
        }
    }

    /**
     * close() must wait for in-flight socket processing: while a
     * SocketProcessorBase is inside doRun() for the wrapper, a concurrent
     * close() must block until processing completes.
     */
    @Test
    public void testCloseWaitsForSocketProcessing() throws Exception {
        final AprEndpoint.AprSocketWrapper wrapper = newWrapper();

        final CountDownLatch processing = new CountDownLatch(1);
        final CountDownLatch releaseProcessing = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);

        final SocketProcessorBase<Long> processor =
                new SocketProcessorBase<Long>(wrapper, SocketEvent.OPEN_READ) {
            @Override
            protected void doRun() {
                processing.countDown();
                try {
                    releaseProcessing.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        };
        Thread processorThread = new Thread(processor);
        processorThread.setDaemon(true);
        processorThread.start();
        Assert.assertTrue("Processor did not start",
                processing.await(5, TimeUnit.SECONDS));

        Thread closer = new Thread(new Runnable() {
            @Override
            public void run() {
                wrapper.close();
                closed.countDown();
            }
        });
        closer.setDaemon(true);
        try {
            closer.start();
            Assert.assertFalse("close() completed during socket processing",
                    closed.await(500, TimeUnit.MILLISECONDS));
            Assert.assertEquals("close() is not waiting for the socket processor's monitor",
                    Thread.State.BLOCKED, closer.getState());
            // Keep close() away from the native poller once it proceeds
            markClosed(wrapper);
        } finally {
            releaseProcessing.countDown();
        }

        Assert.assertTrue("close() did not complete after processing ended",
                closed.await(5, TimeUnit.SECONDS));
    }

    /**
     * Prove close() takes the wrapper monitor: while the main thread holds it,
     * a worker calling close() must block. Once the main thread releases it,
     * the worker proceeds.
     */
    @Test
    public void testCloseBlocksOnLock() throws Exception {
        assertContends(null);
    }

    @Test
    public void testPopulateRemoteAddrBlocksOnLock() throws Exception {
        assertContends(Op.REMOTE_ADDR);
    }

    @Test
    public void testPopulateRemoteHostBlocksOnLock() throws Exception {
        assertContends(Op.REMOTE_HOST);
    }

    @Test
    public void testPopulateRemotePortBlocksOnLock() throws Exception {
        assertContends(Op.REMOTE_PORT);
    }

    @Test
    public void testPopulateLocalNameBlocksOnLock() throws Exception {
        assertContends(Op.LOCAL_NAME);
    }

    @Test
    public void testPopulateLocalAddrBlocksOnLock() throws Exception {
        assertContends(Op.LOCAL_ADDR);
    }

    @Test
    public void testPopulateLocalPortBlocksOnLock() throws Exception {
        assertContends(Op.LOCAL_PORT);
    }

    private enum Op {
        REMOTE_ADDR, REMOTE_HOST, REMOTE_PORT, LOCAL_NAME, LOCAL_ADDR, LOCAL_PORT
    }

    /**
     * @param op the populate*() method to call, or {@code null} for close()
     */
    private void assertContends(final Op op) throws Exception {
        final AprEndpoint.AprSocketWrapper wrapper = newClosedWrapper();
        final String name = op == null ? "close()" : "populate " + op;

        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch finished = new CountDownLatch(1);

        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                started.countDown();
                if (op == null) {
                    wrapper.close();
                } else {
                    invoke(wrapper, op);
                }
                finished.countDown();
            }
        });
        worker.setDaemon(true);

        synchronized (wrapper) {
            worker.start();

            Assert.assertTrue("Worker did not start", started.await(5, TimeUnit.SECONDS));

            // The worker must block on the wrapper monitor we hold.
            Assert.assertFalse(name + " completed while the wrapper monitor was held",
                    finished.await(500, TimeUnit.MILLISECONDS));
            Assert.assertEquals(name + " is not waiting for the wrapper monitor",
                    Thread.State.BLOCKED, worker.getState());
        }

        // After releasing, the worker must be able to proceed.
        Assert.assertTrue(name + " did not complete after the monitor was released",
                finished.await(5, TimeUnit.SECONDS));
    }

    private static void invoke(AprEndpoint.AprSocketWrapper wrapper, Op op) {
        switch (op) {
        case REMOTE_ADDR:
            wrapper.populateRemoteAddr();
            break;
        case REMOTE_HOST:
            wrapper.populateRemoteHost();
            break;
        case REMOTE_PORT:
            wrapper.populateRemotePort();
            break;
        case LOCAL_NAME:
            wrapper.populateLocalName();
            break;
        case LOCAL_ADDR:
            wrapper.populateLocalAddr();
            break;
        case LOCAL_PORT:
            wrapper.populateLocalPort();
            break;
        default:
            throw new IllegalArgumentException(String.valueOf(op));
        }
    }
}
