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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Talks to the Apple Push Notification service: HTTP/2, authenticated with a provider token (a JWT signed with the
 * team's .p8 key). One instance per provider factory, so the connection and the token are reused between sign-ins.
 */
class ApnsClient {

    /** Apple refuses a token older than an hour, and one renewed more often than every 20 minutes. */
    static final Duration TOKEN_LIFETIME = Duration.ofMinutes(45);

    /** The token comes from the phone and becomes part of the URL: only what Apple issues is accepted. */
    private static final Pattern DEVICE_TOKEN = Pattern.compile("[0-9a-fA-F]{64,200}");

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final ApnsSettings settings;
    private final Clock clock;
    private final HttpClient http;
    private String providerToken;
    private Instant providerTokenIssuedAt;

    ApnsClient(ApnsSettings settings, Clock clock) {
        this.settings = settings;
        this.clock = clock;
        this.http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_2)
                .connectTimeout(TIMEOUT)
                .build();
    }

    /** The outcome of one notification; {@code reason} is Apple's own word for a refusal, or ours. */
    record Result(boolean sent, int status, String reason) {
        static Result notSent(String reason) {
            return new Result(false, 0, reason);
        }
    }

    Result send(String deviceToken, String title, String body, String collapseId, Instant expiresAt)
            throws InterruptedException {
        if (!settings.complete()) {
            return Result.notSent("not configured (team id, key id, key file and topic are all needed)");
        }
        if (deviceToken == null || !DEVICE_TOKEN.matcher(deviceToken).matches()) {
            return Result.notSent("the stored device token is not an APNs token");
        }
        try {
            String token = providerToken(null);
            Result result = post(deviceToken, title, body, collapseId, expiresAt, token);
            if ("ExpiredProviderToken".equals(result.reason())) {
                result = post(deviceToken, title, body, collapseId, expiresAt, providerToken(token));
            }
            return result;
        } catch (IOException e) {
            return Result.notSent(e.getClass().getSimpleName() + ": " + e.getMessage());
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            // Never the message: it could quote the key file.
            return Result.notSent(
                    "the key file is not a usable .p8 key (" + e.getClass().getSimpleName() + ")");
        }
    }

    private Result post(
            String deviceToken, String title, String body, String collapseId, Instant expiresAt, String token)
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(settings.host() + "/3/device/" + deviceToken))
                .timeout(TIMEOUT)
                .header("authorization", "bearer " + token)
                .header("apns-topic", settings.topic())
                .header("apns-push-type", "alert")
                .header("apns-priority", "10")
                .header("apns-expiration", Long.toString(expiresAt.getEpochSecond()))
                .header("apns-collapse-id", collapseId)
                .POST(HttpRequest.BodyPublishers.ofString(payload(title, body)))
                .build();
        HttpResponse<String> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            // Apple closes idle connections; the first request afterwards can fail. The collapse id keeps a
            // notification that did get through from showing twice.
            response = http.send(request, HttpResponse.BodyHandlers.ofString());
        }
        return response.statusCode() == 200
                ? new Result(true, 200, null)
                : new Result(false, response.statusCode(), reason(response.body()));
    }

    /**
     * The alert only. Lock-screen text is readable by anyone holding the phone, so it names no person, and the
     * sign-in itself is not included: the app asks the server for it once unlocked. Time-sensitive: someone is
     * waiting at a sign-in page, so it shows during a Focus too.
     */
    static String payload(String title, String body) throws JsonProcessingException {
        return JSON.writeValueAsString(Map.of(
                "aps",
                Map.of(
                        "alert",
                        Map.of("title", title, "body", body),
                        "sound",
                        "default",
                        "interruption-level",
                        "time-sensitive")));
    }

    private static String reason(String body) {
        try {
            String reason = JSON.readTree(body).path("reason").asText();
            return reason.isEmpty() ? "no reason given" : reason;
        } catch (JsonProcessingException e) {
            return "unreadable answer";
        }
    }

    /** The current token; a new one when it is old, or when it is the one Apple just {@code refused}. */
    synchronized String providerToken(String refused) throws IOException, GeneralSecurityException {
        Instant now = clock.instant();
        if (providerToken == null
                || providerToken.equals(refused)
                || !now.isBefore(providerTokenIssuedAt.plus(TOKEN_LIFETIME))) {
            providerToken = sign(now);
            providerTokenIssuedAt = now;
        }
        return providerToken;
    }

    private String sign(Instant now) throws IOException, GeneralSecurityException {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("kid", settings.keyId());
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", settings.teamId());
        claims.put("iat", now.getEpochSecond());
        String content = encode(JSON.writeValueAsBytes(header)) + "." + encode(JSON.writeValueAsBytes(claims));
        // The JWS form of an ECDSA signature (r and s side by side), not Java's default DER.
        Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
        signature.initSign(readKey());
        signature.update(content.getBytes(StandardCharsets.US_ASCII));
        return content + "." + encode(signature.sign());
    }

    /** Read at every renewal, so a replaced key file is picked up without a restart. */
    private PrivateKey readKey() throws IOException, GeneralSecurityException {
        String pem = Files.readString(settings.keyFile(), StandardCharsets.US_ASCII);
        String base64 = pem.replaceAll("-----(BEGIN|END) PRIVATE KEY-----", "").replaceAll("\\s", "");
        return KeyFactory.getInstance("EC")
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
