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

package de.arbeitsagentur.keycloak.push.resource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import de.arbeitsagentur.keycloak.push.challenge.PushChallenge;
import de.arbeitsagentur.keycloak.push.challenge.PushChallengeStatus;
import de.arbeitsagentur.keycloak.push.spi.PushMfaConfigProvider;
import de.arbeitsagentur.keycloak.push.spi.PushMfaEventListener;
import de.arbeitsagentur.keycloak.push.spi.event.ChallengeResponseInvalidEvent;
import de.arbeitsagentur.keycloak.push.support.InMemorySingleUseObjectProvider;
import de.arbeitsagentur.keycloak.push.util.PushMfaConfig;
import de.arbeitsagentur.keycloak.push.util.PushMfaConstants;
import jakarta.ws.rs.ForbiddenException;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.mockito.Mockito;

class PushMfaResourceUserVerificationTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void verifyUserVerificationRejectsPinWithoutLeadingZeros() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        PushChallenge challenge = buildPinChallenge("0123");
        ObjectNode payload = MAPPER.createObjectNode().put("userVerification", "123");

        assertThrows(
                ForbiddenException.class,
                () -> resource.verifyUserVerification(session, challenge, payload, "cred-id", "test-client"));
    }

    @Test
    void verifyUserVerificationAcceptsCorrectPin() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        PushChallenge challenge = buildPinChallenge("0123");
        ObjectNode payload = MAPPER.createObjectNode().put("userVerification", "0123");

        // Should not throw any exception
        resource.verifyUserVerification(session, challenge, payload, "cred-id", "test-client");
    }

    @Test
    void buildUserVerificationInfoForPinOmitsValue() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        PushChallenge challenge = buildPinChallenge("012345");

        PushMfaResource.UserVerificationInfo info = resource.buildUserVerificationInfo(challenge);
        assertEquals(PushMfaConstants.USER_VERIFICATION_PIN, info.type());
        assertEquals(6, info.pinLength());
        assertNull(info.numbers());
    }

    // Drawbridge patch: a wrong number ends the attempt, so a second guess cannot approve it
    @Test
    void wrongNumberDeniesTheChallenge() {
        KeycloakSession session = buildMockSession();
        de.arbeitsagentur.keycloak.push.challenge.PushChallengeStore store =
                new de.arbeitsagentur.keycloak.push.challenge.PushChallengeStore(session);
        PushChallenge stored = store.create(
                "realm-id", "user-id", new byte[0], PushChallenge.Type.AUTHENTICATION,
                java.time.Duration.ofSeconds(120), "cred-1", "client-id", "watch-secret", "root-session",
                PushChallenge.UserVerificationMode.NUMBER_MATCH, "42", List.of("17", "42", "89"));
        PushMfaResource resource = new PushMfaResource(session);
        ObjectNode payload = MAPPER.createObjectNode().put("userVerification", "17");

        assertThrows(
                ForbiddenException.class,
                () -> resource.verifyUserVerification(session, stored, payload, "cred-id", "test-client"));
        assertEquals(PushChallengeStatus.DENIED, store.get(stored.getId()).orElseThrow().getStatus());
    }

    @Test
    void signInContextIsKeptAndRead() {
        KeycloakSession session = buildMockSession();
        de.arbeitsagentur.keycloak.push.challenge.SignInContext.save(
                session, "cid-1", "203.0.113.7", "Mozilla/5.0 (Windows NT 10.0) Firefox/146.0", java.time.Duration.ofSeconds(60));
        var notes = de.arbeitsagentur.keycloak.push.challenge.SignInContext.read(session, "cid-1");
        assertEquals("203.0.113.7", notes.get("ip"));
        assertEquals("Mozilla/5.0 (Windows NT 10.0) Firefox/146.0", notes.get("ua"));
        assertEquals(java.util.Map.of(), de.arbeitsagentur.keycloak.push.challenge.SignInContext.read(session, "other"));
    }

    private KeycloakSession buildMockSession() {
        KeycloakSession session = Mockito.mock(KeycloakSession.class);
        PushMfaConfigProvider configProvider = Mockito.mock(PushMfaConfigProvider.class);
        Mockito.when(session.singleUseObjects()).thenReturn(new InMemorySingleUseObjectProvider());
        Mockito.when(session.getProvider(PushMfaConfigProvider.class)).thenReturn(configProvider);
        Mockito.when(configProvider.getConfig()).thenReturn(PushMfaConfig.fromScope(null));
        return session;
    }

    @Test
    void verifyUserVerification_numberMatch_acceptsCorrectSelection() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        PushChallenge challenge = buildNumberMatchChallenge("42", List.of("17", "42", "89"));
        ObjectNode payload = MAPPER.createObjectNode().put("userVerification", "42");

        // Should not throw any exception
        resource.verifyUserVerification(session, challenge, payload, "cred-id", "test-client");
    }

    @Test
    void verifyUserVerification_numberMatch_rejectsWrongSelection() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        PushChallenge challenge = buildNumberMatchChallenge("42", List.of("17", "42", "89"));
        ObjectNode payload = MAPPER.createObjectNode().put("userVerification", "17");

        assertThrows(
                ForbiddenException.class,
                () -> resource.verifyUserVerification(session, challenge, payload, "cred-id", "test-client"));
    }

    @Test
    void buildUserVerificationInfo_numberMatch_returnsNumbersList() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        List<String> numbers = List.of("12", "56", "78");
        PushChallenge challenge = buildNumberMatchChallenge("56", numbers);

        PushMfaResource.UserVerificationInfo info = resource.buildUserVerificationInfo(challenge);
        assertEquals(PushMfaConstants.USER_VERIFICATION_NUMBER_MATCH, info.type());
        assertEquals(numbers, info.numbers());
        assertNull(info.pinLength());
    }

    @Test
    void verifyUserVerification_noneMode_skipsValidation() {
        KeycloakSession session = buildMockSession();
        PushMfaResource resource = new PushMfaResource(session);
        PushChallenge challenge = buildNoneChallenge();
        ObjectNode payload = MAPPER.createObjectNode();

        // Should not throw any exception even without userVerification in payload
        resource.verifyUserVerification(session, challenge, payload, "cred-id", "test-client");
    }

    @Test
    void verifyUserVerificationMismatchEventUsesPassedCredentialId() {
        // The challenge has a Keycloak CredentialModel ID as credentialId,
        // but the event should use the app-level credentialId passed as parameter
        String keycloakModelId = "keycloak-model-uuid";
        String appCredentialId = "app-credential-id";

        KeycloakSession session = buildMockSession();

        // Capture the ChallengeResponseInvalidEvent via a mock listener
        AtomicReference<ChallengeResponseInvalidEvent> capturedEvent = new AtomicReference<>();
        PushMfaEventListener listener = new CapturingListener(capturedEvent);
        Mockito.when(session.getAllProviders(PushMfaEventListener.class)).thenReturn(Set.of(listener));

        PushMfaResource resource = new PushMfaResource(session);
        // Build challenge with the Keycloak model UUID as its keycloakCredentialId
        PushChallenge challenge = buildPinChallengeWithKeycloakCredentialId("0123", keycloakModelId);
        ObjectNode payload = MAPPER.createObjectNode().put("userVerification", "wrong");

        assertThrows(
                ForbiddenException.class,
                () -> resource.verifyUserVerification(session, challenge, payload, appCredentialId, "test-client"));

        assertNotNull(capturedEvent.get(), "ChallengeResponseInvalidEvent should have been fired");
        assertEquals(
                appCredentialId,
                capturedEvent.get().deviceCredentialId(),
                "Event credentialId should be the app-level credential ID, not the Keycloak model UUID");
    }

    private PushChallenge buildPinChallengeWithKeycloakCredentialId(String pin, String keycloakCredentialId) {
        return new PushChallenge(
                "challenge-123",
                "realm-id",
                "user-id",
                new byte[] {1, 2, 3},
                keycloakCredentialId,
                "client-id",
                "watch-secret",
                "root-session",
                Instant.now().plusSeconds(300),
                PushChallenge.Type.AUTHENTICATION,
                PushChallengeStatus.PENDING,
                Instant.now(),
                null,
                PushChallenge.UserVerificationMode.PIN,
                pin,
                List.of());
    }

    private PushChallenge buildPinChallenge(String pin) {
        return new PushChallenge(
                "challenge-123",
                "realm-id",
                "user-id",
                new byte[] {1, 2, 3},
                "cred-1",
                "client-id",
                "watch-secret",
                "root-session",
                Instant.now().plusSeconds(300),
                PushChallenge.Type.AUTHENTICATION,
                PushChallengeStatus.PENDING,
                Instant.now(),
                null,
                PushChallenge.UserVerificationMode.PIN,
                pin,
                List.of());
    }

    private PushChallenge buildNumberMatchChallenge(String correctNumber, List<String> options) {
        return new PushChallenge(
                "challenge-123",
                "realm-id",
                "user-id",
                new byte[] {1, 2, 3},
                "cred-1",
                "client-id",
                "watch-secret",
                "root-session",
                Instant.now().plusSeconds(300),
                PushChallenge.Type.AUTHENTICATION,
                PushChallengeStatus.PENDING,
                Instant.now(),
                null,
                PushChallenge.UserVerificationMode.NUMBER_MATCH,
                correctNumber,
                options);
    }

    private PushChallenge buildNoneChallenge() {
        return new PushChallenge(
                "challenge-123",
                "realm-id",
                "user-id",
                new byte[] {1, 2, 3},
                "cred-1",
                "client-id",
                "watch-secret",
                "root-session",
                Instant.now().plusSeconds(300),
                PushChallenge.Type.AUTHENTICATION,
                PushChallengeStatus.PENDING,
                Instant.now(),
                null,
                PushChallenge.UserVerificationMode.NONE,
                null,
                List.of());
    }

    private static final class CapturingListener implements PushMfaEventListener {
        private final AtomicReference<ChallengeResponseInvalidEvent> capturedEvent;

        private CapturingListener(AtomicReference<ChallengeResponseInvalidEvent> capturedEvent) {
            this.capturedEvent = capturedEvent;
        }

        @Override
        public void onChallengeResponseInvalid(ChallengeResponseInvalidEvent event) {
            capturedEvent.set(event);
        }

        @Override
        public void close() {}
    }
}
