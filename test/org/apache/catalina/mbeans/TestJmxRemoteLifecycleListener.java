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
package org.apache.catalina.mbeans;

import java.io.IOException;
import java.net.ServerSocket;
import java.rmi.Remote;
import java.rmi.RemoteException;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;
import java.util.Arrays;

import javax.management.remote.rmi.RMIServer;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Lifecycle;
import org.apache.catalina.LifecycleEvent;
import org.apache.catalina.core.StandardServer;

/*
 * The RMI registry created by the listener accepts bind, rebind and unbind
 * requests from the local host. A local attacker (without access to the Tomcat
 * process or its configuration) must not be able to use them to replace the
 * JMX server registered under "jmxrmi" with an object of their own and so
 * capture the credentials JMX clients use to connect (CVE-2019-12418).
 */
public class TestJmxRemoteLifecycleListener {

    private static final String JMX_NAME = "jmxrmi";

    private StandardServer server;
    private JmxRemoteLifecycleListener listener;
    private int registryPort;


    @Before
    public void startListener() throws Exception {
        registryPort = getFreePort();
        int serverPort = getFreePort();

        listener = new JmxRemoteLifecycleListener();
        listener.setRmiRegistryPortPlatform(registryPort);
        listener.setRmiServerPortPlatform(serverPort);
        listener.setRmiRegistrySSL(false);
        listener.setRmiServerSSL(false);
        listener.setAuthenticate(false);

        server = new StandardServer();
        listener.lifecycleEvent(new LifecycleEvent(server, Lifecycle.START_EVENT, null));
        Assert.assertNotNull("The JMX connector server was not created", listener.csPlatform);
    }


    @After
    public void stopListener() {
        if (listener != null) {
            listener.lifecycleEvent(new LifecycleEvent(server, Lifecycle.STOP_EVENT, null));
        }
    }


    @Test
    public void testRebindDoesNotReplaceJmxServer() throws Exception {
        Registry registry = LocateRegistry.getRegistry("localhost", registryPort);
        Assert.assertTrue(registry.lookup(JMX_NAME) instanceof RMIServer);

        TesterRemoteImpl attacker = new TesterRemoteImpl();
        Remote attackerStub = UnicastRemoteObject.exportObject(attacker, 0);
        try {
            try {
                registry.rebind(JMX_NAME, attackerStub);
            } catch (RemoteException e) {
                // Rejecting the request is also acceptable
            }

            Remote result = registry.lookup(JMX_NAME);
            Assert.assertFalse("The JMX server was replaced", result instanceof TesterRemote);
            Assert.assertTrue(result instanceof RMIServer);
        } finally {
            UnicastRemoteObject.unexportObject(attacker, true);
        }
    }


    @Test
    public void testUnbindThenBindDoesNotReplaceJmxServer() throws Exception {
        Registry registry = LocateRegistry.getRegistry("localhost", registryPort);
        Assert.assertTrue(registry.lookup(JMX_NAME) instanceof RMIServer);

        TesterRemoteImpl attacker = new TesterRemoteImpl();
        Remote attackerStub = UnicastRemoteObject.exportObject(attacker, 0);
        try {
            try {
                registry.unbind(JMX_NAME);
                registry.bind(JMX_NAME, attackerStub);
            } catch (Exception e) {
                // Rejecting the request is also acceptable
            }

            Remote result = registry.lookup(JMX_NAME);
            Assert.assertFalse("The JMX server was replaced", result instanceof TesterRemote);
            Assert.assertTrue(result instanceof RMIServer);
        } finally {
            UnicastRemoteObject.unexportObject(attacker, true);
        }
    }


    @Test
    public void testBindOfOtherNameIsIgnored() throws Exception {
        Registry registry = LocateRegistry.getRegistry("localhost", registryPort);

        TesterRemoteImpl other = new TesterRemoteImpl();
        Remote otherStub = UnicastRemoteObject.exportObject(other, 0);
        try {
            try {
                registry.bind("other", otherStub);
            } catch (Exception e) {
                // Rejecting the request is also acceptable
            }

            Assert.assertEquals(Arrays.asList(JMX_NAME), Arrays.asList(registry.list()));
            Assert.assertFalse(registry.lookup("other") instanceof TesterRemote);
        } finally {
            UnicastRemoteObject.unexportObject(other, true);
        }
    }


    private static int getFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }


    public interface TesterRemote extends Remote {
        String ping() throws RemoteException;
    }


    public static class TesterRemoteImpl implements TesterRemote {
        @Override
        public String ping() {
            return "pong";
        }
    }
}
