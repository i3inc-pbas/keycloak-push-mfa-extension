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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import de.arbeitsagentur.keycloak.push.support.AdminClient;
import de.arbeitsagentur.keycloak.push.support.BrowserSession;
import de.arbeitsagentur.keycloak.push.support.DeviceClient;
import de.arbeitsagentur.keycloak.push.support.DeviceKeyType;
import de.arbeitsagentur.keycloak.push.support.DeviceState;
import de.arbeitsagentur.keycloak.push.support.HtmlPage;
import de.arbeitsagentur.keycloak.push.support.KeycloakAdminBootstrap;
import de.arbeitsagentur.keycloak.push.support.KeycloakTestContainerSupport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.Transferable;

/**
 * A whole sign-in in a real Keycloak that ends in a request to Apple's sandbox. The key is made up here, so Apple must
 * refuse it by name ({@code InvalidProviderToken}): that answer proves the settings, the TLS and HTTP/2 connection and
 * the request itself. It needs the internet, so it runs only with {@code APNS_SANDBOX_TEST=1}.
 */
@EnabledIfEnvironmentVariable(named = "APNS_SANDBOX_TEST", matches = "1")
class ApnsPushNotificationIT {

    private static final String KEY_FILE = "/tmp/AuthKey.p8";
    private static final String SPI = "KC_SPI_PUSH_NOTIFICATION_SENDER__APNS_SANDBOX__";
    private static final String USER = "apns-user";
    private static final String PASSWORD = "apns-user";

    @Test
    void appleAnswersASignInFromKeycloak() throws Exception {
        try (GenericContainer<?> keycloak =
                KeycloakTestContainerSupport.newKeycloakContainer("ApnsPushNotificationIT.exec")) {
            keycloak.withCopyToContainer(Transferable.of(throwawayKey(), 0444), KEY_FILE)
                    .withEnv(SPI + "TEAM_ID", "TEAM123456")
                    .withEnv(SPI + "KEY_ID", "KEY1234567")
                    .withEnv(SPI + "KEY_FILE", KEY_FILE)
                    .withEnv(SPI + "TOPIC", "ca.example.app")
                    .start();
            KeycloakAdminBootstrap.allowHttpAdminLogin(keycloak);
            URI baseUri = KeycloakTestContainerSupport.baseUri(keycloak);
            new AdminClient(baseUri).ensureUser(USER, PASSWORD);

            DeviceClient phone = new DeviceClient(baseUri, DeviceState.create(DeviceKeyType.ECDSA));
            BrowserSession enrolment = new BrowserSession(baseUri);
            HtmlPage enrolmentPage = enrolment.submitLogin(enrolment.startAuthorization("test-app"), USER, PASSWORD);
            phone.completeEnrollment(enrolment.extractEnrollmentToken(enrolmentPage));
            enrolment.submitEnrollmentCheck(enrolmentPage);
            phone.updatePushProvider("ab".repeat(32), "apns-sandbox");

            BrowserSession browser = new BrowserSession(baseUri);
            HtmlPage waiting = browser.submitLogin(browser.startAuthorization("test-app"), USER, PASSWORD);
            browser.extractDeviceChallenge(waiting);

            String line = awaitLogLine(keycloak);
            assertTrue(line.contains("status 403, InvalidProviderToken"), line);
            assertFalse(keycloak.getLogs().contains("ab".repeat(32)), "device tokens stay out of the log");
        }
    }

    private static String awaitLogLine(GenericContainer<?> keycloak) throws InterruptedException {
        for (int i = 0; i < 60; i++) {
            for (String line : keycloak.getLogs().split("\n")) {
                if (line.contains("Push notification for user")) {
                    return line;
                }
            }
            Thread.sleep(500);
        }
        return "no answer logged";
    }

    private static byte[] throwawayKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        String base64 = Base64.getMimeEncoder()
                .encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        return ("-----BEGIN PRIVATE KEY-----\n" + base64 + "\n-----END PRIVATE KEY-----\n")
                .getBytes(StandardCharsets.US_ASCII);
    }
}
