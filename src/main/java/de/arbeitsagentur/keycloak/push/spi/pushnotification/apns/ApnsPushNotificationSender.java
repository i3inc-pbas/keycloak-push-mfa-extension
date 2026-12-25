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

import com.fasterxml.jackson.databind.ObjectMapper;
import de.arbeitsagentur.keycloak.push.spi.PushNotificationSender;
import java.io.IOException;
import java.time.Instant;
import java.util.Base64;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import org.jboss.logging.Logger;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.theme.Theme;

/** Sends "a sign-in is waiting" to an iPhone, straight through Apple's push service. */
public class ApnsPushNotificationSender implements PushNotificationSender {

    static final String TITLE_KEY = "push-mfa-notification-title";
    static final String BODY_KEY = "push-mfa-notification-body";
    static final String TITLE_DEFAULT = "Sign-in request";
    static final String BODY_DEFAULT = "Open the app to approve or deny it.";

    private static final Logger LOG = Logger.getLogger(ApnsPushNotificationSender.class);
    private static final long DEFAULT_LIFETIME_SECONDS = 120;

    private final ApnsClient client;

    ApnsPushNotificationSender(ApnsClient client) {
        this.client = client;
    }

    @Override
    public void send(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            String confirmToken,
            String deviceCredentialId,
            String challengeId,
            String pushProviderId,
            String clientId) {
        // Everything that needs the session or the user is read here: both are gone once the request has ended.
        Properties messages = messages(session, user);
        String title = messages.getProperty(TITLE_KEY, TITLE_DEFAULT);
        String body = messages.getProperty(BODY_KEY, BODY_DEFAULT);
        String userId = user.getId();
        Instant expiresAt = expiry(confirmToken);

        // The browser's waiting page must not wait for Apple, and a failed notification must not fail the sign-in:
        // the member can still open the app and approve it there.
        CompletableFuture.runAsync(
                        () -> deliver(pushProviderId, title, body, challengeId, expiresAt, userId),
                        session.getProvider(ExecutorsProvider.class).getExecutor("apns-push"))
                .exceptionally(e -> {
                    LOG.errorf(e, "Push notification for user %s failed", userId);
                    return null;
                });
    }

    private void deliver(
            String deviceToken, String title, String body, String challengeId, Instant expiresAt, String userId) {
        try {
            ApnsClient.Result result = client.send(deviceToken, title, body, challengeId, expiresAt);
            if (result.sent()) {
                LOG.debugf("Apple accepted the push notification for user %s", userId);
            } else {
                LOG.warnf(
                        "Push notification for user %s not sent: status %d, %s",
                        userId, result.status(), result.reason());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.warnf("Push notification for user %s interrupted", userId);
        }
    }

    /** When the sign-in request runs out: Apple must not deliver a notification for it after that. */
    static Instant expiry(String confirmToken) {
        try {
            byte[] claims = Base64.getUrlDecoder().decode(confirmToken.split("\\.")[1]);
            long exp = new ObjectMapper().readTree(claims).path("exp").asLong();
            if (exp > 0) {
                return Instant.ofEpochSecond(exp);
            }
        } catch (IOException | RuntimeException e) {
            LOG.debug("No expiry in the confirm token", e);
        }
        return Instant.now().plusSeconds(DEFAULT_LIFETIME_SECONDS);
    }

    private static Properties messages(KeycloakSession session, UserModel user) {
        Properties messages = new Properties();
        try {
            Properties themed = session.theme()
                    .getTheme(Theme.Type.LOGIN)
                    .getMessages(session.getContext().resolveLocale(user));
            if (themed != null) {
                messages.putAll(themed);
            }
        } catch (IOException e) {
            LOG.warn("Could not read the login theme's messages", e);
        }
        return messages;
    }

    @Override
    public void close() {
        // The client belongs to the factory.
    }
}
