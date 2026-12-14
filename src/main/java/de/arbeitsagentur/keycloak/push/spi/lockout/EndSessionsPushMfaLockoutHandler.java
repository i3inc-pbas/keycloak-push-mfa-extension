package de.arbeitsagentur.keycloak.push.spi.lockout;

import de.arbeitsagentur.keycloak.push.credential.PushCredentialData;
import de.arbeitsagentur.keycloak.push.spi.PushMfaLockoutHandler;
import java.util.List;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

/**
 * Drawbridge patch: "This wasn't me, lock it down" from the phone ends every session of the member (online and
 * offline) and removes this phone as a sign-in method, instead of disabling the account. The account stays usable
 * with the password and the authenticator code, so the member is not left waiting for an administrator.
 */
final class EndSessionsPushMfaLockoutHandler implements PushMfaLockoutHandler {

    @Override
    public void lockoutUser(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            CredentialModel credential,
            PushCredentialData credentialData,
            String clientId) {
        List<UserSessionModel> online = session.sessions().getUserSessionsStream(realm, user).toList();
        for (UserSessionModel s : online) {
            session.sessions().removeUserSession(realm, s);
        }
        List<UserSessionModel> offline = session.sessions().getOfflineUserSessionsStream(realm, user).toList();
        for (UserSessionModel s : offline) {
            session.sessions().removeOfflineUserSession(realm, s);
        }
        if (credential != null) {
            user.credentialManager().removeStoredCredentialById(credential.getId());
        }
    }

    @Override
    public void close() {
        // no-op
    }
}
