package de.arbeitsagentur.keycloak.push.spi.lockout;

import de.arbeitsagentur.keycloak.push.spi.PushMfaLockoutHandler;
import de.arbeitsagentur.keycloak.push.spi.PushMfaLockoutHandlerFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Drawbridge patch: the lockout handler that ends sessions and removes the phone (see
 * {@link EndSessionsPushMfaLockoutHandler}). Its order makes it the default over the bundled "default" (disable the
 * account); select explicitly with {@code --spi-push-mfa-lockout-handler--provider=end-sessions}.
 */
public class EndSessionsPushMfaLockoutHandlerFactory implements PushMfaLockoutHandlerFactory {

    public static final String ID = "end-sessions";
    private static final EndSessionsPushMfaLockoutHandler SINGLETON = new EndSessionsPushMfaLockoutHandler();

    @Override
    public PushMfaLockoutHandler create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public void init(Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {}

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public int order() {
        return 10;
    }
}
