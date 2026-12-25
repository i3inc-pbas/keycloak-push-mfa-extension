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

/** {@code apns-sandbox}: phones with a development build, whose device tokens only Apple's sandbox service knows. */
public class ApnsSandboxPushNotificationSenderFactory extends ApnsPushNotificationSenderFactory {

    static final String ID = "apns-sandbox";

    @Override
    protected String defaultHost() {
        return "https://api.sandbox.push.apple.com";
    }

    @Override
    public String getId() {
        return ID;
    }
}
