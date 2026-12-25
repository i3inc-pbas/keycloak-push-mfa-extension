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

import de.arbeitsagentur.keycloak.push.spi.PushNotificationSender;
import de.arbeitsagentur.keycloak.push.spi.PushNotificationSenderFactory;
import java.nio.file.Path;
import java.time.Clock;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.utils.StringUtil;

/** {@code apns}: phones with a TestFlight or App Store build, whose device tokens Apple's production service knows. */
public class ApnsPushNotificationSenderFactory implements PushNotificationSenderFactory {

    static final String ID = "apns";

    private ApnsClient client;

    @Override
    public PushNotificationSender create(KeycloakSession session) {
        return new ApnsPushNotificationSender(client);
    }

    @Override
    public void init(Config.Scope config) {
        client = new ApnsClient(settings(config), Clock.systemUTC());
    }

    protected String defaultHost() {
        return "https://api.push.apple.com";
    }

    ApnsSettings settings(Config.Scope config) {
        String keyFile = config.get("keyFile");
        return new ApnsSettings(
                config.get("host", defaultHost()),
                config.get("topic"),
                config.get("teamId"),
                config.get("keyId"),
                StringUtil.isBlank(keyFile) ? null : Path.of(keyFile));
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // post-init not needed
    }

    @Override
    public void close() {
        // close not needed
    }

    @Override
    public String getId() {
        return ID;
    }
}
