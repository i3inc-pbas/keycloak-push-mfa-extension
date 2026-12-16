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

Build: `mvn -Dmaven.compiler.release=21 package` (Temurin 21). Tags: `drawbridge-<upstream version>-<n>`.
