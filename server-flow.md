# Passkey server flow

How to add passkeys to a server that **already has users and login**. It covers only the passkey part: add a passkey, sign in with it, list and delete. Your user table, sign-up, current login and sessions stay as they are.

It works for any language. For C#, see the complete code in [dotnet-framework.md](dotnet-framework.md).

**Contents:** [Basics](#basics) · [What you add](#what-you-add) · [Flow 1: add a passkey](#flow-1-add-a-passkey) · [Flow 2: sign in](#flow-2-sign-in-with-a-passkey) · [Flow 3: list and delete](#flow-3-list-and-delete) · [Verification rules](#verification-rules) · [Data to store](#data-to-store) · [Errors](#errors) · [Mobile apps](#mobile-apps) · [Libraries](#libraries) · [Test your server](#test-your-server) · [Using this repository's apps](#using-this-repositorys-apps)

## Basics

A passkey is a key pair. The device keeps the private key; the server stores only the public key. To sign in, the server sends a random **challenge**, the device signs it after a fingerprint, face or PIN check, and the server checks the signature with the public key.

Adding a passkey and signing in both take two requests:

1. **`options`**: the server creates a challenge, saves it, and sends it to the app.
2. **`verify`**: the app sends the device's answer, and the server checks it.

| Term | Meaning |
| --- | --- |
| **RP ID** | The domain a passkey belongs to, e.g. `example.com`. It can never be changed for an existing passkey. |
| **Origin** | Where the request came from: `https://example.com` for web and iOS, `android:apk-key-hash:...` for Android. |
| **Credential ID** | The passkey's ID, chosen by the device. |
| **User handle** | 32 random bytes per user, saved inside the passkey. Do not use the real user ID or email. |
| **base64url** | How all binary values are written in JSON: `-` and `_` instead of `+` and `/`, and no `=` at the end. Ordinary Base64 functions give wrong results. |

## What you add

**Endpoints** (JSON in and out)

| Method and path | User must be signed in | Request body | Success |
| --- | --- | --- | --- |
| `POST /auth/passkeys/options` | Yes | none | 200 `{challenge_id, options}` |
| `POST /auth/passkeys/verify` | Yes | `{challenge_id, credential, passkey_name?}` | 200 passkey |
| `GET /auth/passkeys` | Yes | – | 200 list of passkeys |
| `DELETE /auth/passkeys/{id}` | Yes | – | 204, no body |
| `POST /auth/login/options` | No | `{username?}` | 200 `{challenge_id, options}` |
| `POST /auth/login/verify` | No | `{challenge_id, credential}` | 200, your normal login response |

"Signed in" means your existing session or token. Mobile apps also need [two domain files](#mobile-apps).

**Database:** one new column on your user table and two new tables. See [Data to store](#data-to-store).

**Where it connects to your current system**

| Point | What your system does |
| --- | --- |
| `/auth/passkeys/*` | Tells the passkey code who is signed in. |
| `/auth/login/verify`, at the end | Checks that the user may sign in (not disabled or locked), then creates the same session as your current login. |

## Flow 1: add a passkey

The user signs in the usual way first, then chooses "Add a passkey".

```mermaid
sequenceDiagram
    participant App as Web / mobile app
    participant API as Your server
    participant DB as Database
    Note over App,API: User is already signed in
    App->>API: POST /auth/passkeys/options
    API->>DB: save challenge (5 minutes, single use)
    API-->>App: { challenge_id, options }
    Note over App: Device asks for fingerprint, face or PIN<br/>and creates the passkey
    App->>API: POST /auth/passkeys/verify { challenge_id, credential, passkey_name }
    API->>DB: read and delete challenge
    API->>API: verify credential
    API->>DB: save passkey for this user
    API-->>App: passkey
```

### `POST /auth/passkeys/options`

1. Get the signed-in user, or return 401.
2. If the user has no user handle yet, create one (32 random bytes) and save it. Never change it afterwards.
3. Choose the RP ID ([rules](#rp-id-and-allowed-origins)).
4. Create a 64-byte random challenge.
5. Save the challenge with: kind `registration`, RP ID, user ID, and expiry in 5 minutes.
6. Return the options:

```json
{
  "challenge_id": "1b9c9ec0-65e7-4880-9bcc-777e96555f06",
  "options": {
    "rp": { "name": "My App", "id": "example.com" },
    "user": { "id": "<user handle, base64url>", "name": "alice", "displayName": "Alice" },
    "challenge": "<base64url>",
    "pubKeyCredParams": [
      { "type": "public-key", "alg": -8 },
      { "type": "public-key", "alg": -7 },
      { "type": "public-key", "alg": -257 }
    ],
    "timeout": 300000,
    "excludeCredentials": [
      { "id": "<existing credential ID>", "type": "public-key", "transports": ["internal", "hybrid"] }
    ],
    "authenticatorSelection": {
      "residentKey": "required",
      "requireResidentKey": true,
      "userVerification": "required"
    },
    "attestation": "none"
  }
}
```

`excludeCredentials` lists the user's existing passkeys (`[]` if none), so the same device is not added twice. Leave out fields with no value instead of sending `null`; browsers reject some nulls. The [README](../../README.md#registration-options-explained) explains every field.

#### Credential ID and `transports`

Each entry in `excludeCredentials` describes a passkey the user already has. Both values come from the device, which sent them when that passkey was created:

- **`id`**: the credential ID (`credential.id`).
- **`transports`**: the ways the browser can reach the passkey (`credential.response.transports`). It is a hint that helps the browser look in the right place.

| Value | Meaning |
| --- | --- |
| `internal` | Built into the device: Face ID, Touch ID, fingerprint, Windows Hello |
| `hybrid` | On another phone or tablet: scan a QR code, connect over Bluetooth |
| `usb` | Security key plugged into USB |
| `nfc` | Security key or card tapped on the device |
| `ble` | Security key over Bluetooth |
| `smart-card` | Smart card in a reader |

For example, `["hybrid", "internal"]` is typical for a passkey saved in a phone or password manager: use it directly on that device, or from another device by scanning a QR code.

- Save the values as received. The order does not matter.
- Send them back in `excludeCredentials` here and in `allowCredentials` in [Flow 2](#flow-2-sign-in-with-a-passkey).
- If the device sent none, leave the field out. Do not send `null`.
- Do not use them for security decisions: they are not signed.

### `POST /auth/passkeys/verify`

The app sends:

```json
{
  "challenge_id": "1b9c9ec0-65e7-4880-9bcc-777e96555f06",
  "passkey_name": "Chrome on Windows",
  "credential": {
    "id": "<credential ID>",
    "rawId": "<credential ID>",
    "type": "public-key",
    "response": {
      "clientDataJSON": "<base64url>",
      "attestationObject": "<base64url>",
      "transports": ["internal", "hybrid"]
    },
    "clientExtensionResults": {}
  }
}
```

Browsers may add more fields. Ignore the ones you don't know. `passkey_name` is at most 64 characters and defaults to `Passkey`.

1. Get the signed-in user, or return 401.
2. Read and delete the challenge ([how](#challenge)). It must be of kind `registration` and belong to this user.
3. Verify the credential ([rules](#adding-a-passkey)).
4. If the credential ID is already stored for any user: 400 `This passkey is already registered`.
5. Save the passkey for this user and return it ([format](#flow-3-list-and-delete)).

## Flow 2: sign in with a passkey

```mermaid
sequenceDiagram
    participant App as Web / mobile app
    participant API as Your server
    participant DB as Database
    App->>API: POST /auth/login/options { username? }
    API->>DB: save challenge (5 minutes, single use)
    API-->>App: { challenge_id, options }
    Note over App: User picks a passkey,<br/>device signs the challenge
    App->>API: POST /auth/login/verify { challenge_id, credential }
    API->>DB: read and delete challenge
    API->>DB: find passkey by credential ID, then its owner
    API->>API: verify signature
    API->>API: your login: check the user may sign in, create session
    API-->>App: your normal login response
```

### `POST /auth/login/options`

1. Choose the RP ID and create a challenge as in Flow 1, with kind `authentication`. No user is linked to it.
2. Fill `allowCredentials`:
   - **No username sent (recommended):** `[]`. The device shows every passkey it has for this domain, so the user types nothing.
   - **Username sent:** list that user's passkeys, or `[]` if the user is unknown or has none. Do not return an error. A filled list still tells the caller that this user exists and has a passkey; if that matters to you, always send `[]`.

```json
{
  "challenge_id": "d73a91be-3c32-4a6e-82a4-07f0f488b55b",
  "options": {
    "challenge": "<base64url>",
    "timeout": 300000,
    "rpId": "example.com",
    "allowCredentials": [],
    "userVerification": "required"
  }
}
```

### `POST /auth/login/verify`

```json
{
  "challenge_id": "d73a91be-3c32-4a6e-82a4-07f0f488b55b",
  "credential": {
    "id": "<credential ID>",
    "rawId": "<credential ID>",
    "type": "public-key",
    "response": {
      "clientDataJSON": "<base64url>",
      "authenticatorData": "<base64url>",
      "signature": "<base64url>",
      "userHandle": "<base64url>"
    },
    "clientExtensionResults": {}
  }
}
```

1. Read and delete the challenge. It must be of kind `authentication`.
2. Find the passkey by credential ID. If there is none: 400 `Unknown passkey`.
3. Find the passkey's owner in your user table. If `userHandle` was sent, it must equal the owner's user handle.
4. Verify the credential ([rules](#signing-in)).
5. Update the passkey: sign count, `backed_up`, and `last_used_at`.
6. **Your login:** check that the owner is not disabled or locked, create your normal session, and return your normal login response.

The user always comes from the passkey, never from a username in the request.

## Flow 3: list and delete

**`GET /auth/passkeys`** returns the signed-in user's passkeys, oldest first:

```json
[
  {
    "id": "QTAAWA8x-jKAazuKClAPvg",
    "name": "Chrome on Windows",
    "device_type": "multi_device",
    "backed_up": true,
    "created_at": "2026-12-22T09:05:54.028446Z",
    "last_used_at": null
  }
]
```

**`DELETE /auth/passkeys/{id}`** deletes one and returns 204. If it does not exist or belongs to someone else: 404 `Passkey not found`.

If a user has no other way to sign in (no password, OTP or SSO), also refuse to delete their last passkey.

## Verification rules

A passkey library does the cryptography, but you must give it the right values and check what it skips. Use this as a checklist.

### Challenge

1. Read and delete it in **one atomic step**, before verifying. It is used up even if verification fails.
2. Not found, or wrong kind: 400 `Unknown or already used challenge`.
3. Older than 5 minutes: 400 `Challenge expired`.
4. Keep it on the server. Never trust a challenge or RP ID sent back by the app.

### Adding a passkey

| Check | Where the value is |
| --- | --- |
| `type` is `webauthn.create` | `clientDataJSON` |
| `challenge` equals the saved challenge | `clientDataJSON` |
| `origin` is in the allowed list | `clientDataJSON` |
| First 32 bytes equal SHA-256 of the **saved** RP ID | authenticator data |
| Flags UP (user present) and UV (user verified) are set | authenticator data |
| Key algorithm is one you offered (-8, -7, -257) | authenticator data |
| Credential ID is not stored yet | your database |

### Signing in

| Check | Where the value is |
| --- | --- |
| `type` is `webauthn.get` | `clientDataJSON` |
| `challenge`, `origin`, RP ID hash, UP and UV flags | as above |
| Signature is valid over `authenticatorData + SHA-256(clientDataJSON)`, using the stored public key | `signature` |
| Sign count: if the new or the stored value is above 0, the new one must be **greater** than the stored one | authenticator data |
| `userHandle`, if sent, belongs to the passkey's owner | your database |

A sign count that is always 0 is normal: synced passkeys (Google, iCloud) do not count.

### RP ID and allowed origins

Let `ORIGINS` be your configured list, with the main `https://` domain first.

- **RP ID for `options`:** if the request's `Origin` header is in `ORIGINS`, use its host name. If not, or if there is no header, use the host of the first `https://` entry. With one domain, this is always the same value.
- **RP ID for `verify`:** always the one saved with the challenge.
- **Allowed origins for `verify`:** every entry in `ORIGINS`, plus one `android:apk-key-hash:<hash>` per Android signing key. `<hash>` is the key's SHA-256 fingerprint: remove the `:`, convert hex to bytes, then encode as base64url.
- **iOS** sends `https://<RP ID>`, so that must be in `ORIGINS`.

## Data to store

**Your user table:** add one column.

| Field | Type | Notes |
| --- | --- | --- |
| `webauthn_user_id` | 32 bytes, unique, empty until needed | the user handle |

**Passkey** (new table; one user can have many)

| Field | Type | Notes |
| --- | --- | --- |
| `id` | text, primary key | Credential ID as base64url. **Case-sensitive** (SQL Server and MySQL ignore case by default). Up to 1364 characters. |
| `user_id` | same type as your user ID | owner |
| `public_key` | bytes | COSE format, saved exactly as the library returns it |
| `sign_count` | 64-bit integer | the value is an unsigned 32-bit number |
| `transports` | text | e.g. `internal,hybrid` ([meaning](#credential-id-and-transports)) |
| `device_type` | text | `multi_device` if the BE (backup eligible) flag is set, otherwise `single_device` |
| `backed_up` | boolean | the BS (backup state) flag |
| `name` | text | shown to the user |
| `created_at`, `last_used_at` | UTC time | |

**Challenge** (new table; delete expired rows regularly)

| Field | Notes |
| --- | --- |
| `id` | random UUID, sent as `challenge_id` |
| `kind` | `registration` or `authentication` |
| `challenge` | 64 random bytes from a secure generator |
| `rp_id` | RP ID used in the options |
| `user_id` | the signed-in user (Flow 1 only) |
| `expires_at` | now + 5 minutes |

Use a database or Redis for challenges, not process memory, if you run more than one server process. When you delete a user, delete their passkeys too.

## Errors

```json
{ "detail": "Unknown passkey" }
```

| Status | When |
| --- | --- |
| 400 | Challenge or passkey verification failed |
| 401 | User is not signed in |
| 403 | Passkey is correct, but the user is disabled or locked |
| 404 | Passkey not found |
| 422 | Request body is not valid |

## Mobile apps

Skip this if you only have a website. A browser already knows which domain the page is on. A mobile app has no domain, so the phone reads a file on your domain to confirm that the domain trusts the app.

| Client | File it needs | Who checks it | When |
| --- | --- | --- | --- |
| Android app | `/.well-known/assetlinks.json` | Google Play services, or another passkey provider | When the app creates or uses a passkey. The result can be cached. |
| iOS app | `/.well-known/apple-app-site-association` | iOS, usually through Apple's CDN | When the app is installed or updated. The CDN can keep an old copy for a while. |
| Web browser | none | The browser compares the page's domain with the RP ID | Every time |

**If the check fails**, the phone shows an error before the app calls `verify`, so nothing appears in your server logs for that step. Check these files first.

**Your server only serves these files.** It does not read them in `verify`; it checks the `origin` instead. So each Android signing key's fingerprint is needed in two places: in `assetlinks.json`, and in the [allowed origins](#rp-id-and-allowed-origins) as `android:apk-key-hash:...`.

### The two files

Serve them on the **RP ID domain**, over HTTPS, with `Content-Type: application/json`, no redirect and no login.

`/.well-known/assetlinks.json`, with one entry per Android app:

```json
[
  {
    "relation": [
      "delegate_permission/common.handle_all_urls",
      "delegate_permission/common.get_login_creds"
    ],
    "target": {
      "namespace": "android_app",
      "package_name": "net.ocsolution.passkey",
      "sha256_cert_fingerprints": ["AB:CD:..."]
    }
  }
]
```

`/.well-known/apple-app-site-association` (no file extension):

```json
{ "webcredentials": { "apps": ["<TEAMID>.net.ocsolution.passkey"] } }
```

- **Android:** list the fingerprint of every signing key you use: debug, upload, and Play App Signing.
- **iOS:** the app also needs `webcredentials:<domain>` in its entitlements. While testing, use `webcredentials:<domain>?mode=developer` to skip Apple's CDN.

### One passkey on different web domains

Browsers can also read `/.well-known/webauthn`, which lets one passkey work on unrelated domains such as `example.com` and `example.net`. You do not need it for one domain and its subdomains, and this project does not use it.

## Libraries

Do not write the cryptography yourself. Common choices:

| Stack | Library |
| --- | --- |
| .NET Framework 4.7.2+ | [`Fido2.NetFramework`](https://github.com/wzychla/Fido2.NetFramework) ([guide](dotnet-framework.md)) |
| .NET 8+ | [`Fido2`](https://github.com/passwordless-lib/fido2-net-lib) |
| Node.js | [`@simplewebauthn/server`](https://simplewebauthn.dev) |
| Java | [`java-webauthn-server`](https://github.com/Yubico/java-webauthn-server), [`webauthn4j`](https://github.com/webauthn4j/webauthn4j) |
| PHP | [`web-auth/webauthn-lib`](https://github.com/web-auth/webauthn-framework) |
| Go | [`go-webauthn/webauthn`](https://github.com/go-webauthn/webauthn) |
| Ruby | [`webauthn-ruby`](https://github.com/cedarcode/webauthn-ruby) |
| Python | [`webauthn`](https://github.com/duo-labs/py_webauthn) (used in [`backend/`](../../backend/)) |

Whatever you choose, compare its defaults with this document: challenge size, user verification, sign count, and extra or `null` fields in its JSON.

## Test your server

**1. Test the library with a real passkey.** These files are one matching set from an Android phone, so they work offline in any language:

| File | Use |
| --- | --- |
| [`create/options-mobile.json`](../create/options-mobile.json) | saved options for adding a passkey |
| [`create/credential-mobile.json`](../create/credential-mobile.json) | the device's answer |
| [`login/options-mobile.json`](../login/options-mobile.json) | saved sign-in options |
| [`login/credential-mobile.json`](../login/credential-mobile.json) | the device's answer |

RP ID: `passkey.sovanlabs.com`. Origin: `android:apk-key-hash:Tm9nyHPcg0jSDk1WbIHXhHq9f23gq4ES7dBVMXHnePk`. Sign count: 0.

Keep this RP ID exactly as it is, even though the project now uses `passkey.ocsolution.com`. It is part of what the phone signed, so changing it makes the check fail.

Verify the first pair, then verify the sign-in using the public key you got. Both must succeed. The web files in the same folders are only examples of the format: they come from different sessions and do not verify together.

**2. Test your endpoints.** Each of these must be rejected:

- [ ] Same `challenge_id` used twice
- [ ] Challenge older than 5 minutes
- [ ] Challenge from Flow 1 used in Flow 2, and the reverse
- [ ] Origin that is not in the list
- [ ] RP ID different from the one in the options
- [ ] Response without the UV flag
- [ ] Changed signature
- [ ] Sign count equal to or lower than the stored one (when not 0)
- [ ] User B completing a challenge created for user A
- [ ] User B deleting user A's passkey
- [ ] Adding, listing or deleting passkeys without being signed in
- [ ] A disabled or locked user signing in with a passkey

**3. Before production:** HTTPS, and rate limits on `/auth/login/*`. Tell the user (for example by email) when a passkey is added to their account.

## Using this repository's apps

Skip this if you have your own web or mobile app. The `web/` and `mobile/` apps here expect three more things:

| Endpoint | Must return |
| --- | --- |
| `POST /auth/login/verify` | `{access_token, token_type, expires_in, user}`. The apps send the token back as `Authorization: Bearer ...`. |
| `GET /auth/me` | The signed-in user: `{id, username, display_name, created_at}` |
| `POST /auth/login/pending` | Always **409** `{"detail": "Sign in with your passkey"}`. The apps then continue with passkey sign-in. |

> **Do not copy `/auth/login/pending` or `/auth/signup` from the Python server.** They treat a user without a passkey as an unfinished sign-up: the first signs them in with only a username, and the second can delete them. All your existing users start without a passkey.
