package de.arbeitsagentur.keycloak.push.challenge;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

/**
 * Drawbridge patch: where a sign-in comes from (the browser's IP and User-Agent), kept beside its challenge
 * for the challenge's lifetime, so the phone can show it before the member approves. Stored as a single-use
 * object (replicated across the cluster like the challenge store), read without removing it.
 */
public final class SignInContext {
    private static final String PREFIX = "push-mfa:ctx:";
    private static final int MAX = 300;

    private SignInContext() {}

    public static void save(KeycloakSession session, String challengeId, String ip, String userAgent, Duration ttl) {
        SingleUseObjectProvider store = session.singleUseObjects();
        if (store == null || challengeId == null) return;
        Map<String, String> notes = new HashMap<>();
        if (ip != null && !ip.isBlank()) notes.put("ip", cut(ip));
        if (userAgent != null && !userAgent.isBlank()) notes.put("ua", cut(userAgent));
        if (notes.isEmpty()) return;
        store.put(PREFIX + challengeId, Math.max(1, ttl.toSeconds()), notes);
    }

    public static Map<String, String> read(KeycloakSession session, String challengeId) {
        SingleUseObjectProvider store = session.singleUseObjects();
        if (store == null || challengeId == null) return Map.of();
        Map<String, String> notes = store.get(PREFIX + challengeId);
        return notes == null ? Map.of() : notes;
    }

    private static String cut(String value) {
        String v = value.trim();
        return v.length() > MAX ? v.substring(0, MAX) : v;
    }
}
