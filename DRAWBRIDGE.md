# Drawbridge fork

Fork of [ba-itsys/keycloak-push-mfa-extension](https://github.com/ba-itsys/keycloak-push-mfa-extension) used by
the Drawbridge Keycloak image (`i3inc-pbas/keycloak-image`). Branch `drawbridge`, based on upstream release tags.

Changes from upstream:
- **Java 21** (`maven.compiler.release=21`): our Keycloak image runs Keycloak's own Java 21 runtime.
- **Sign-in context**: `GET /push-mfa/login/pending` also answers `ipAddress` and `userAgent` of the browser that
  started the sign-in, so the phone can show where it comes from (`SignInContext`).
- **A wrong number ends the sign-in attempt** (the challenge is denied), so a second guess cannot approve it.
- **Lockout handler `end-sessions`** (the default by order): the phone's "lock it down" ends every session of the
  user and removes that phone, instead of disabling the account.
- **Only for members with a paired phone**: the authenticator is a `CredentialValidator`, so Keycloak's "Try another
  way" lists push only to users who have a push credential.
- **A finished sign-in frees its request**: a pending challenge whose auth session is gone (the member used a code
  instead) is removed; upstream keeps it, which refused new requests until it expired (4 minutes).
- **Notifications to iPhones, straight through Apple** (`apns` and `apns-sandbox` senders): upstream sends only through
  Firebase. The text comes from the login theme (`push-mfa-notification-title`, `push-mfa-notification-body`); the
  notification carries nothing about the person or the sign-in, and expires with the request. A notification that cannot
  be sent is a warning in the log ("Push notification for user ... not sent") and never stops the sign-in.

- **One phone per person, the newest**: a sign-in goes to one phone only, and upstream picks the oldest. Setting up a phone
  again now removes the ones before it, or the new one would never be asked.

## Apple push settings

TestFlight and App Store builds use `apns`, development builds `apns-sandbox`; each needs its own four settings:

| Variable (`..._SENDER__APNS_SANDBOX__...` for the sandbox) | Value |
|---|---|
| `KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__TEAM_ID` | the Apple developer team id |
| `KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__KEY_ID` | the id of the APNs key |
| `KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__KEY_FILE` | path of the mounted `.p8` file (re-read when the token is renewed) |
| `KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__TOPIC` | the app's bundle id |

Keycloak must reach `api.push.apple.com` (and `api.sandbox.push.apple.com`) on 443. Test against Apple's sandbox with a
made-up key, which Apple must refuse: `APNS_SANDBOX_TEST=1 mvn -Dit.test=ApnsPushNotificationIT verify`. When Maven itself
runs in a container, set `TESTCONTAINERS_HOST_OVERRIDE=localhost` or every integration test fails on a redirect.

Build: `mvn -Dmaven.compiler.release=21 package` (Temurin 21). Tags: `drawbridge-<upstream version>-<n>`.
