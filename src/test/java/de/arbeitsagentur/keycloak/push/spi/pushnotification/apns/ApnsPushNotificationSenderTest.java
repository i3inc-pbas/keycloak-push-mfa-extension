/*
 * Copyright 2026 Bundesagentur für Arbeit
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

package de.arbeitsagentur.keycloak.push.spi.pushnotification.apns;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.theme.Theme;

class ApnsPushNotificationSenderTest {

    private static final String DEVICE_TOKEN = "ab".repeat(32);
    private static final Instant NOW = Instant.parse("2026-12-25T10:00:00Z");
    private static final Instant EXPIRES = NOW.plusSeconds(120);

    @TempDir
    Path dir;

    private record Seen(String method, String path, Headers headers, String body) {}

    private record Answer(int status, String body) {}

    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private final Deque<Answer> answers = new ConcurrentLinkedDeque<>();
    private HttpServer apple;
    private KeyPair keys;
    private Path keyFile;
    private MovingClock clock;

    @BeforeEach
    void start() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        keys = generator.generateKeyPair();
        keyFile = dir.resolve("AuthKey.p8");
        Files.writeString(
                keyFile,
                "-----BEGIN PRIVATE KEY-----\n"
                        + Base64.getMimeEncoder()
                                .encodeToString(keys.getPrivate().getEncoded())
                        + "\n-----END PRIVATE KEY-----\n");
        clock = new MovingClock(NOW);
        apple = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        apple.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(
                    exchange.getRequestMethod(),
                    exchange.getRequestURI().getPath(),
                    exchange.getRequestHeaders(),
                    body));
            Answer answer = answers.isEmpty() ? new Answer(200, "") : answers.poll();
            byte[] bytes = answer.body().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(answer.status(), bytes.length == 0 ? -1 : bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        apple.start();
    }

    @AfterEach
    void stop() {
        apple.stop(0);
    }

    @Test
    void sendsWhatAppleAsksFor() throws Exception {
        ApnsClient.Result result = client().send(DEVICE_TOKEN, "Title", "Body", "challenge-1", EXPIRES);

        assertTrue(result.sent());
        Seen request = seen.get(0);
        assertEquals("POST", request.method());
        assertEquals("/3/device/" + DEVICE_TOKEN, request.path());
        assertEquals("ca.example.app", request.headers().getFirst("apns-topic"));
        assertEquals("alert", request.headers().getFirst("apns-push-type"));
        assertEquals("10", request.headers().getFirst("apns-priority"));
        assertEquals("challenge-1", request.headers().getFirst("apns-collapse-id"));
        assertEquals(Long.toString(EXPIRES.getEpochSecond()), request.headers().getFirst("apns-expiration"));
        JsonNode aps = new ObjectMapper().readTree(request.body()).path("aps");
        assertEquals("Title", aps.path("alert").path("title").asText());
        assertEquals("Body", aps.path("alert").path("body").asText());
        assertEquals("default", aps.path("sound").asText());
        assertEquals("time-sensitive", aps.path("interruption-level").asText());
    }

    @Test
    void signsTheProviderTokenWithTheKey() throws Exception {
        client().send(DEVICE_TOKEN, "Title", "Body", "c", EXPIRES);

        SignedJWT jwt = SignedJWT.parse(bearer(0));
        assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keys.getPublic())));
        assertEquals("ES256", jwt.getHeader().getAlgorithm().getName());
        assertEquals("KEY1234567", jwt.getHeader().getKeyID());
        assertEquals("TEAM123456", jwt.getJWTClaimsSet().getIssuer());
        assertEquals(NOW, jwt.getJWTClaimsSet().getIssueTime().toInstant());
    }

    @Test
    void reusesTheProviderTokenUntilItIsOld() throws Exception {
        ApnsClient client = client();
        client.send(DEVICE_TOKEN, "t", "b", "c", EXPIRES);
        clock.now = NOW.plus(ApnsClient.TOKEN_LIFETIME).minusSeconds(1);
        client.send(DEVICE_TOKEN, "t", "b", "c", EXPIRES);
        clock.now = NOW.plus(ApnsClient.TOKEN_LIFETIME);
        client.send(DEVICE_TOKEN, "t", "b", "c", EXPIRES);

        assertEquals(bearer(0), bearer(1));
        assertNotEquals(bearer(1), bearer(2));
    }

    @Test
    void renewsATokenAppleCallsExpiredAndTriesOnceMore() throws Exception {
        ApnsClient client = client();
        client.send(DEVICE_TOKEN, "t", "b", "c", EXPIRES);
        clock.now = NOW.plusSeconds(60);
        answers.add(new Answer(403, "{\"reason\":\"ExpiredProviderToken\"}"));

        assertTrue(client.send(DEVICE_TOKEN, "t", "b", "c", EXPIRES).sent());
        assertEquals(3, seen.size());
        assertNotEquals(bearer(1), bearer(2));
    }

    @Test
    void reportsApplesReasonAndDoesNotRetry() throws Exception {
        answers.add(new Answer(410, "{\"reason\":\"Unregistered\",\"timestamp\":1}"));

        ApnsClient.Result result = client().send(DEVICE_TOKEN, "t", "b", "c", EXPIRES);

        assertFalse(result.sent());
        assertEquals(410, result.status());
        assertEquals("Unregistered", result.reason());
        assertEquals(1, seen.size());
    }

    @Test
    void sendsNothingForATokenThatIsNotFromApple() throws Exception {
        for (String token : new String[] {null, "", "abc", "../../x", DEVICE_TOKEN + "/..", "zz".repeat(32)}) {
            assertFalse(client().send(token, "t", "b", "c", EXPIRES).sent());
        }
        assertTrue(seen.isEmpty());
    }

    @Test
    void sendsNothingWithoutItsSettingsOrKey() throws Exception {
        ApnsSettings noKeyId = new ApnsSettings(host(), "ca.example.app", "TEAM123456", null, keyFile);
        assertFalse(new ApnsClient(noKeyId, clock)
                .send(DEVICE_TOKEN, "t", "b", "c", EXPIRES)
                .sent());

        ApnsSettings noFile =
                new ApnsSettings(host(), "ca.example.app", "TEAM123456", "KEY1234567", dir.resolve("none.p8"));
        assertFalse(new ApnsClient(noFile, clock)
                .send(DEVICE_TOKEN, "t", "b", "c", EXPIRES)
                .sent());

        Files.writeString(keyFile, "not-a-key");
        ApnsClient.Result result = client().send(DEVICE_TOKEN, "t", "b", "c", EXPIRES);
        assertFalse(result.sent());
        assertFalse(result.reason().contains("not-a-key"));
        assertTrue(seen.isEmpty());
    }

    @Test
    void senderUsesTheThemeTextAndTheRequestsOwnExpiry() throws Exception {
        Properties themed = new Properties();
        themed.setProperty(ApnsPushNotificationSender.TITLE_KEY, "Demande de connexion");
        String claims = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(("{\"exp\":" + EXPIRES.getEpochSecond() + "}").getBytes(StandardCharsets.UTF_8));

        sendThroughKeycloak(themed, "h." + claims + ".s");

        Seen request = seen.get(0);
        assertEquals(Long.toString(EXPIRES.getEpochSecond()), request.headers().getFirst("apns-expiration"));
        JsonNode alert = new ObjectMapper().readTree(request.body()).path("aps").path("alert");
        assertEquals("Demande de connexion", alert.path("title").asText());
        assertEquals(ApnsPushNotificationSender.BODY_DEFAULT, alert.path("body").asText());
        assertFalse(request.body().contains(claims), "the sign-in itself stays on the server");
    }

    @Test
    void aConfirmTokenWithoutAnExpiryStillExpiresSoon() {
        for (String token : new String[] {null, "", "x", "a.b.c", "h.e30.s"}) {
            Duration left = Duration.between(Instant.now(), ApnsPushNotificationSender.expiry(token));
            assertTrue(left.toSeconds() > 100 && left.toSeconds() <= 120);
        }
    }

    @Test
    void factoriesPointAtApplesTwoServices() {
        ApnsPushNotificationSenderFactory production = new ApnsPushNotificationSenderFactory();
        ApnsPushNotificationSenderFactory sandbox = new ApnsSandboxPushNotificationSenderFactory();
        assertEquals("apns", production.getId());
        assertEquals("apns-sandbox", sandbox.getId());
        assertEquals("https://api.push.apple.com", production.defaultHost());
        assertEquals("https://api.sandbox.push.apple.com", sandbox.defaultHost());
    }

    private void sendThroughKeycloak(Properties themed, String confirmToken) throws Exception {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        KeycloakSession session = mock(KeycloakSession.class, RETURNS_DEEP_STUBS);
        UserModel user = mock(UserModel.class);
        Theme theme = mock(Theme.class);
        ExecutorsProvider executors = mock(ExecutorsProvider.class);
        doReturn(executors).when(session).getProvider(ExecutorsProvider.class);
        when(executors.getExecutor(any())).thenReturn(executor);
        when(session.theme().getTheme(Theme.Type.LOGIN)).thenReturn(theme);
        when(session.getContext().resolveLocale(user)).thenReturn(Locale.CANADA_FRENCH);
        when(theme.getMessages(Locale.CANADA_FRENCH)).thenReturn(themed);

        new ApnsPushNotificationSender(client())
                .send(session, mock(RealmModel.class), user, confirmToken, "cred", "c", DEVICE_TOKEN, "client");
        executor.shutdown();
        assertTrue(executor.awaitTermination(20, TimeUnit.SECONDS));
    }

    private ApnsClient client() {
        return new ApnsClient(new ApnsSettings(host(), "ca.example.app", "TEAM123456", "KEY1234567", keyFile), clock);
    }

    private String host() {
        return "http://127.0.0.1:" + apple.getAddress().getPort();
    }

    private String bearer(int index) {
        return seen.get(index).headers().getFirst("authorization").substring("bearer ".length());
    }

    private static final class MovingClock extends Clock {
        private Instant now;

        MovingClock(Instant now) {
            this.now = now;
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
