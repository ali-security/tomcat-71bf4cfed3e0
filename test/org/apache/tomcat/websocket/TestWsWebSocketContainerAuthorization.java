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
package org.apache.tomcat.websocket;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.ClientEndpointConfig;
import javax.websocket.ContainerProvider;
import javax.websocket.Session;
import javax.websocket.WebSocketContainer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.AuthenticatorBase;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.valves.ValveBase;
import org.apache.tomcat.util.buf.HexUtils;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.websocket.TesterMessageCountClient.BasicText;
import org.apache.tomcat.websocket.TesterMessageCountClient.TesterProgrammaticEndpoint;

/*
 * Tests that the WebSocket client does not expose the (proxy) authorization
 * header it generated in response to an authentication challenge to any host
 * other than the one that issued the challenge.
 */
public class TestWsWebSocketContainerAuthorization extends WebSocketBaseTest {

    private static final String USER = "Aladdin";
    private static final String PWD = "open sesame";
    private static final String ROLE = "role";

    private static final String PROXY_USER = "proxy";
    private static final String PROXY_PASSWORD = "proxy-pass";
    private static final String PROXY_REALM = "proxy-realm";
    private static final String PROXY_NONCE = "proxy-nonce";

    private static final String CONTEXT_PROTECTED = "/protected";
    private static final String CONTEXT_REDIRECT = "/redirect";
    private static final String CONTEXT_PROTECTED_REDIRECT = "/protected-redirect";
    private static final String CONTEXT_OPEN = "/open";

    private static final String MESSAGE = "Hello";


    @Test
    public void testAuthorizationNotSentToRedirectTarget() throws Exception {
        AuthorizationRecordingValve recorder = configureServer();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        // Authenticates against "localhost" which then redirects to a different host
        connectAndEcho(clientEndpointConfig,
                new URI("ws://localhost:" + getPort() + CONTEXT_PROTECTED_REDIRECT + "/"));

        List<String> received = recorder.getAuthorizationHeaders();
        Assert.assertFalse("Redirect target was not reached", received.isEmpty());
        for (String authorization : received) {
            Assert.assertNull("Authorization header exposed to redirect target", authorization);
        }
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    @Test
    public void testAuthorizationNotRetainedAfterUpgrade() throws Exception {
        AuthorizationRecordingValve recorder = configureServer();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        connectAndEcho(clientEndpointConfig,
                new URI("ws://localhost:" + getPort() + CONTEXT_PROTECTED + TesterEchoServer.Config.PATH_ASYNC));

        Assert.assertNull("Authorization header retained after successful upgrade",
                clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));

        // Re-use the configuration to connect to a different host
        connectAndEcho(clientEndpointConfig, new URI(
                "ws://" + getOtherHost() + ":" + getPort() + CONTEXT_OPEN + TesterEchoServer.Config.PATH_ASYNC));

        List<String> received = recorder.getAuthorizationHeaders();
        Assert.assertFalse("Second host was not reached", received.isEmpty());
        for (String authorization : received) {
            Assert.assertNull("Authorization header exposed to second host", authorization);
        }
    }


    @Test
    public void testProxyAuthorizationNotSentToRedirectProxy() throws Exception {
        configureServer();

        TesterConnectProxy authProxy = new TesterConnectProxy(BasicAuthenticator.schemeName);
        TesterConnectProxy otherProxy = new TesterConnectProxy(null);
        ProxySelector originalProxySelector = ProxySelector.getDefault();
        try {
            ProxySelector.setDefault(new TesterProxySelector(authProxy, otherProxy));

            ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PASSWORD);

            // Connects via the authenticating proxy and is redirected to a host
            // reached via a different proxy
            connectAndEcho(clientEndpointConfig, new URI("ws://localhost:" + getPort() + CONTEXT_REDIRECT + "/"));

            assertProxyAuthenticated(authProxy);
            assertProxyAuthorizationNotReceived(otherProxy);
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));
        } finally {
            ProxySelector.setDefault(originalProxySelector);
            authProxy.close();
            otherProxy.close();
        }
    }


    @Test
    public void testProxyAuthorizationNotRetainedAfterConnect() throws Exception {
        configureServer();

        TesterConnectProxy authProxy = new TesterConnectProxy(BasicAuthenticator.schemeName);
        TesterConnectProxy otherProxy = new TesterConnectProxy(null);
        ProxySelector originalProxySelector = ProxySelector.getDefault();
        try {
            ProxySelector.setDefault(new TesterProxySelector(authProxy, otherProxy));

            ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PASSWORD);

            connectAndEcho(clientEndpointConfig,
                    new URI("ws://localhost:" + getPort() + CONTEXT_OPEN + TesterEchoServer.Config.PATH_ASYNC));

            assertProxyAuthenticated(authProxy);
            Assert.assertNull("Proxy-Authorization header retained after successful CONNECT",
                    clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));

            // Re-use the configuration to connect to a host reached via a
            // different proxy
            connectAndEcho(clientEndpointConfig, new URI(
                    "ws://" + getOtherHost() + ":" + getPort() + CONTEXT_OPEN + TesterEchoServer.Config.PATH_ASYNC));

            assertProxyAuthorizationNotReceived(otherProxy);
        } finally {
            ProxySelector.setDefault(originalProxySelector);
            authProxy.close();
            otherProxy.close();
        }
    }


    @Test
    public void testProxyDigestAuthentication() throws Exception {
        configureServer();

        TesterConnectProxy authProxy = new TesterConnectProxy(DigestAuthenticator.schemeName);
        TesterConnectProxy otherProxy = new TesterConnectProxy(null);
        ProxySelector originalProxySelector = ProxySelector.getDefault();
        try {
            ProxySelector.setDefault(new TesterProxySelector(authProxy, otherProxy));

            ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PASSWORD);

            connectAndEcho(clientEndpointConfig,
                    new URI("ws://localhost:" + getPort() + CONTEXT_OPEN + TesterEchoServer.Config.PATH_ASYNC));

            assertProxyAuthenticated(authProxy);
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));
        } finally {
            ProxySelector.setDefault(originalProxySelector);
            authProxy.close();
            otherProxy.close();
        }
    }


    private static void assertProxyAuthenticated(TesterConnectProxy proxy) {
        List<String> received = proxy.getProxyAuthorizationHeaders();
        // Initial CONNECT is challenged, second CONNECT is authenticated
        Assert.assertTrue("Proxy authentication did not take place", received.size() >= 2);
        Assert.assertNull(received.get(0));
        Assert.assertNotNull(received.get(1));
    }


    private static void assertProxyAuthorizationNotReceived(TesterConnectProxy proxy) {
        List<String> received = proxy.getProxyAuthorizationHeaders();
        Assert.assertFalse("Second proxy was not used", received.isEmpty());
        for (String proxyAuthorization : received) {
            Assert.assertNull("Proxy-Authorization header exposed to second proxy", proxyAuthorization);
        }
    }


    private AuthorizationRecordingValve configureServer() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        String redirectHost = getOtherHost();
        String redirectPath = CONTEXT_OPEN + TesterEchoServer.Config.PATH_ASYNC;

        // WebSocket end point protected by BASIC authentication
        Context ctxProtected = tomcat.addContext(CONTEXT_PROTECTED, null);
        ctxProtected.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctxProtected, "default", new DefaultServlet());
        ctxProtected.addServletMappingDecoded("/", "default");
        addBasicAuthentication(tomcat, ctxProtected);

        // Resource protected by BASIC authentication that redirects to a different host
        Context ctxProtectedRedirect = tomcat.addContext(CONTEXT_PROTECTED_REDIRECT, null);
        Tomcat.addServlet(ctxProtectedRedirect, "redirect", new RedirectServlet(redirectHost, redirectPath));
        ctxProtectedRedirect.addServletMappingDecoded("/", "redirect");
        addBasicAuthentication(tomcat, ctxProtectedRedirect);

        // Unprotected resource that redirects to a different host
        Context ctxRedirect = tomcat.addContext(CONTEXT_REDIRECT, null);
        Tomcat.addServlet(ctxRedirect, "redirect", new RedirectServlet(redirectHost, redirectPath));
        ctxRedirect.addServletMappingDecoded("/", "redirect");

        // Unprotected WebSocket end point that records any Authorization header
        Context ctxOpen = tomcat.addContext(CONTEXT_OPEN, null);
        ctxOpen.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctxOpen, "default", new DefaultServlet());
        ctxOpen.addServletMappingDecoded("/", "default");
        AuthorizationRecordingValve recorder = new AuthorizationRecordingValve();
        ctxOpen.getPipeline().addValve(recorder);

        tomcat.addUser(USER, PWD);
        tomcat.addRole(USER, ROLE);

        tomcat.start();

        return recorder;
    }


    private static void addBasicAuthentication(Tomcat tomcat, Context ctx) {
        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/*");
        SecurityConstraint sc = new SecurityConstraint();
        sc.addAuthRole(ROLE);
        sc.addCollection(collection);
        ctx.addConstraint(sc);

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);

        AuthenticatorBase basicAuthenticator = new org.apache.catalina.authenticator.BasicAuthenticator();
        ctx.getPipeline().addValve(basicAuthenticator);
    }


    /*
     * The same server as "localhost" but addressed via a different host name.
     */
    private static String getOtherHost() throws IOException {
        String address = InetAddress.getByName("localhost").getHostAddress();
        if (address.indexOf(':') > -1) {
            return "[" + address + "]";
        }
        return address;
    }


    private static ClientEndpointConfig createClientEndpointConfig() {
        ClientEndpointConfig clientEndpointConfig = ClientEndpointConfig.Builder.create().build();
        // Increase default timeout from 5s to 10s to try and reduce errors on CI systems.
        clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");
        return clientEndpointConfig;
    }


    private static void connectAndEcho(ClientEndpointConfig clientEndpointConfig, URI uri) throws Exception {
        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

        Session wsSession = wsContainer.connectToServer(TesterProgrammaticEndpoint.class, clientEndpointConfig, uri);
        try {
            CountDownLatch latch = new CountDownLatch(1);
            BasicText handler = new BasicText(latch);
            wsSession.addMessageHandler(handler);
            wsSession.getBasicRemote().sendText(MESSAGE);

            boolean latchResult = handler.getLatch().await(10, TimeUnit.SECONDS);
            Assert.assertTrue(latchResult);

            Queue<String> messages = handler.getMessages();
            Assert.assertEquals(1, messages.size());
            Assert.assertEquals(MESSAGE, messages.peek());
        } finally {
            wsSession.close();
        }
    }


    private static class RedirectServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final String host;
        private final String path;

        RedirectServlet(String host, String path) {
            this.host = host;
            this.path = path;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            // Same server (port), different host name
            resp.setStatus(HttpServletResponse.SC_FOUND);
            resp.setHeader(Constants.LOCATION_HEADER_NAME, "ws://" + host + ":" + req.getLocalPort() + path);
        }
    }


    private static class AuthorizationRecordingValve extends ValveBase {

        private final List<String> authorizationHeaders = Collections.synchronizedList(new ArrayList<String>());

        AuthorizationRecordingValve() {
            super(true);
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            authorizationHeaders.add(request.getHeader(Constants.AUTHORIZATION_HEADER_NAME));
            getNext().invoke(request, response);
        }

        List<String> getAuthorizationHeaders() {
            synchronized (authorizationHeaders) {
                return new ArrayList<>(authorizationHeaders);
            }
        }
    }


    /*
     * Routes "localhost" via the first proxy and every other host via the
     * second proxy.
     */
    private static class TesterProxySelector extends ProxySelector {

        private final Proxy localhostProxy;
        private final Proxy otherProxy;

        TesterProxySelector(TesterConnectProxy localhostProxy, TesterConnectProxy otherProxy) {
            this.localhostProxy = localhostProxy.getProxy();
            this.otherProxy = otherProxy.getProxy();
        }

        @Override
        public List<Proxy> select(URI uri) {
            if ("localhost".equalsIgnoreCase(uri.getHost())) {
                return Collections.singletonList(localhostProxy);
            }
            return Collections.singletonList(otherProxy);
        }

        @Override
        public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
            // NO-OP
        }
    }


    /*
     * Minimal HTTP CONNECT proxy that optionally requires BASIC or DIGEST
     * authentication and records the Proxy-Authorization header (if any) of
     * every CONNECT request it receives.
     */
    private static class TesterConnectProxy implements Runnable {

        private static final Pattern AUTH_PARAM =
                Pattern.compile("(\\w+)\\s*=\\s*(\"([^\"]*)\"|([^,\\s\"]+))");

        private final String authScheme;
        private final ServerSocket serverSocket;
        private final List<String> proxyAuthorizationHeaders = Collections.synchronizedList(new ArrayList<String>());
        private final List<Socket> sockets = Collections.synchronizedList(new ArrayList<Socket>());
        private volatile boolean running = true;

        TesterConnectProxy(String authScheme) throws IOException {
            this.authScheme = authScheme;
            serverSocket = new ServerSocket(0, 50, InetAddress.getByName("localhost"));
            Thread t = new Thread(this, "TesterConnectProxy-" + serverSocket.getLocalPort());
            t.setDaemon(true);
            t.start();
        }

        Proxy getProxy() {
            return new Proxy(Proxy.Type.HTTP,
                    new InetSocketAddress(serverSocket.getInetAddress(), serverSocket.getLocalPort()));
        }

        List<String> getProxyAuthorizationHeaders() {
            synchronized (proxyAuthorizationHeaders) {
                return new ArrayList<>(proxyAuthorizationHeaders);
            }
        }

        void close() {
            running = false;
            closeQuietly(serverSocket);
            synchronized (sockets) {
                for (Socket socket : sockets) {
                    closeQuietly(socket);
                }
            }
        }

        @Override
        public void run() {
            while (running) {
                try {
                    final Socket client = serverSocket.accept();
                    sockets.add(client);
                    Thread t = new Thread(new Runnable() {
                        @Override
                        public void run() {
                            handle(client);
                        }
                    });
                    t.setDaemon(true);
                    t.start();
                } catch (IOException ioe) {
                    // Server socket closed
                }
            }
        }

        private void handle(Socket client) {
            try {
                InputStream clientIn = client.getInputStream();
                OutputStream clientOut = client.getOutputStream();

                List<String> lines = readRequestHead(clientIn);
                if (lines.isEmpty()) {
                    closeQuietly(client);
                    return;
                }
                String[] requestLine = lines.get(0).split(" ");
                String method = requestLine[0];
                String target = requestLine[1];

                String proxyAuthorization = null;
                for (int i = 1; i < lines.size(); i++) {
                    String line = lines.get(i);
                    int index = line.indexOf(':');
                    if (index > 0 && Constants.PROXY_AUTHORIZATION_HEADER_NAME
                            .equalsIgnoreCase(line.substring(0, index).trim())) {
                        proxyAuthorization = line.substring(index + 1).trim();
                    }
                }
                proxyAuthorizationHeaders.add(proxyAuthorization);

                if (authScheme != null && !isAuthorized(method, target, proxyAuthorization)) {
                    StringBuilder response = new StringBuilder();
                    response.append("HTTP/1.1 407 Proxy Authentication Required\r\n");
                    response.append(Constants.PROXY_AUTHENTICATE_HEADER_NAME);
                    response.append(": ");
                    if (BasicAuthenticator.schemeName.equals(authScheme)) {
                        response.append("Basic realm=\"").append(PROXY_REALM).append('"');
                    } else {
                        response.append("Digest realm=\"").append(PROXY_REALM).append("\", nonce=\"");
                        response.append(PROXY_NONCE).append("\", qop=\"auth\"");
                    }
                    response.append("\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    clientOut.write(response.toString().getBytes(StandardCharsets.ISO_8859_1));
                    clientOut.flush();
                    closeQuietly(client);
                    return;
                }

                int portIndex = target.lastIndexOf(':');
                String host = target.substring(0, portIndex);
                int port = Integer.parseInt(target.substring(portIndex + 1));
                final Socket server = new Socket(host, port);
                sockets.add(server);

                clientOut.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                clientOut.flush();

                final InputStream serverIn = server.getInputStream();
                final OutputStream serverOut = server.getOutputStream();
                final Socket finalClient = client;
                final OutputStream finalClientOut = clientOut;
                Thread t = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        pump(serverIn, finalClientOut, finalClient, server);
                    }
                });
                t.setDaemon(true);
                t.start();
                pump(clientIn, serverOut, client, server);
            } catch (IOException ioe) {
                closeQuietly(client);
            }
        }

        private boolean isAuthorized(String method, String target, String proxyAuthorization) {
            if (proxyAuthorization == null) {
                return false;
            }
            String[] parts = proxyAuthorization.split("\\s+", 2);
            if (parts.length < 2 || !authScheme.equalsIgnoreCase(parts[0])) {
                return false;
            }
            if (BasicAuthenticator.schemeName.equals(authScheme)) {
                String expected = PROXY_USER + ":" + PROXY_PASSWORD;
                String actual = new String(Base64.decodeBase64(parts[1].trim()), StandardCharsets.ISO_8859_1);
                return expected.equals(actual);
            }

            Map<String,String> params = new HashMap<>();
            Matcher m = AUTH_PARAM.matcher(parts[1]);
            while (m.find()) {
                params.put(m.group(1), m.group(3) != null ? m.group(3) : m.group(4));
            }
            // For CONNECT the digest-uri is the request target (authority form)
            if (!PROXY_USER.equals(params.get("username")) || !PROXY_REALM.equals(params.get("realm")) ||
                    !PROXY_NONCE.equals(params.get("nonce")) || !target.equals(params.get("uri"))) {
                return false;
            }
            String ha1 = md5(PROXY_USER + ":" + PROXY_REALM + ":" + PROXY_PASSWORD);
            String ha2 = md5(method + ":" + target);
            String expected = md5(ha1 + ":" + PROXY_NONCE + ":" + params.get("nc") + ":" + params.get("cnonce") + ":" +
                    params.get("qop") + ":" + ha2);
            return expected.equals(params.get("response"));
        }

        private static String md5(String value) {
            try {
                MessageDigest md = MessageDigest.getInstance("MD5");
                return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        private static List<String> readRequestHead(InputStream is) throws IOException {
            List<String> lines = new ArrayList<>();
            ByteArrayOutputStream line = new ByteArrayOutputStream();
            int previous = -1;
            int b;
            while ((b = is.read()) != -1) {
                if (previous == '\r' && b == '\n') {
                    byte[] bytes = line.toByteArray();
                    // Strip the trailing CR
                    String value = new String(bytes, 0, bytes.length - 1, StandardCharsets.ISO_8859_1);
                    if (value.isEmpty()) {
                        break;
                    }
                    lines.add(value);
                    line.reset();
                    previous = -1;
                    continue;
                }
                line.write(b);
                previous = b;
            }
            return lines;
        }

        private static void pump(InputStream in, OutputStream out, Socket a, Socket b) {
            byte[] buffer = new byte[8192];
            try {
                int read;
                while ((read = in.read(buffer)) != -1) {
                    out.write(buffer, 0, read);
                    out.flush();
                }
            } catch (IOException ioe) {
                // Ignore - connection closed
            } finally {
                closeQuietly(a);
                closeQuietly(b);
            }
        }

        private static void closeQuietly(ServerSocket socket) {
            try {
                socket.close();
            } catch (IOException ioe) {
                // Ignore
            }
        }

        private static void closeQuietly(Socket socket) {
            try {
                socket.close();
            } catch (IOException ioe) {
                // Ignore
            }
        }
    }
}
