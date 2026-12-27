# About this fork

An unofficial build of [Frigate](https://github.com/blakeblackshear/frigate)
0.18.4 with sign-in through an OpenID Connect provider, beside the password
login. It is not affiliated with or supported by the Frigate project. Please do
not report problems of this build there.

## What differs

| Part | Files |
| --- | --- |
| Settings `auth.oidc` | `frigate/config/oidc.py`, `auth.py`, `__init__.py` |
| Provider client and routes `/api/oidc/login`, `/api/oidc/callback` | `frigate/api/oidc_client.py`, `oidc.py`, `auth.py`, `fastapi_app.py` |
| The two routes without a session | `docker/main/rootfs/usr/local/nginx/conf/nginx.conf` |
| Button and messages on the login page | `web/src/components/auth/AuthForm.tsx`, `web/public/locales/en/components/auth.json` |
| Settings page does not touch `auth.oidc` | `web/src/components/config-form/section-configs/auth.ts` |
| Tests | `frigate/test/http_api/test_http_oidc.py`, `frigate/test/fake_oidc_provider.py` |
| Image and CI | `docker/fork/`, `.github/workflows/fork.yaml` |

The upstream workflows and the Dependabot configuration are removed. There is no
new dependency and no database change.

The image is the upstream image, pinned by digest, with only these files and the
web bundle replaced. Only amd64 is built.

## Configuration

Register a confidential client at the provider: authorization code flow, PKCE
S256, `client_secret_basic`, ID tokens signed with ES256 or RS256, and the
callback URL `https://nvr.example.com/api/oidc/callback`. The groups must be in
the ID token, the userinfo endpoint is not used.

```yaml
auth:
  enabled: true
  cookie_secure: true # when Frigate is only used over https
  failed_login_rate_limit: "10/minute" # also covers the two OIDC routes
  oidc:
    enabled: true
    issuer: https://id.example.com/oauth2/frigate
    client_id: frigate
    display_name: Example ID
    redirect_uri: https://nvr.example.com/api/oidc/callback
    role_map:
      frigate-admins: admin
      frigate-users: viewer
```

Give the client secret as environment variable `FRIGATE_OIDC_CLIENT_SECRET` or
as docker secret with this name in `/run/secrets`. `client_secret:
"{FRIGATE_OTHER_NAME}"` reads another variable. Do not write the secret itself in
the config file, admins can read that file in the config editor.

| Setting | Default | Meaning |
| --- | --- | --- |
| `issuer` | | Exactly the `issuer` of the discovery document, https |
| `scopes` | `[openid, profile, groups]` | |
| `redirect_uri` | from the request | Set it behind a reverse proxy that ends TLS, with a base path, or with several addresses |
| `username_claim` | `preferred_username` | Name of a new Frigate user |
| `groups_claim` | `groups` | |
| `role_map` | | Group name to `admin`, `viewer` or a custom role. The highest wins: admin, viewer, then custom roles in the order of `auth.roles`. No mapped group means no access |
| `linked_users` | | Existing user with a password to the subject (`sub`) that may sign in as this user |

Changes need a restart. When a value is missing or does not fit, the button is
not shown and the Frigate log says why. The password login always stays
available. A misspelled setting name or a value of the wrong type (a list in
place of a mapping, for example) is an invalid config file for Frigate as
everywhere else, so check a change first:
`docker exec frigate python3 -m frigate --validate-config`.

For a provider with a certificate of a private CA, mount the CA bundle and set
`REQUESTS_CA_BUNDLE` to its path.

### Users

The first sign-in creates a Frigate user. Its password field holds a hash of
issuer and subject, which binds it to that account and which no password
matches. Later sign-ins find the user by this value, so a new name at the
provider changes nothing. The role is updated at each sign-in.

A sign-in is refused when the name belongs to another user, in any case of
letters. To use an existing user, take the subject from the log line of the
refused sign-in and link it. The password keeps working:

```yaml
auth:
  oidc:
    linked_users:
      admin: 00000000-0000-0000-0000-000000000000
```

Things to know:

- The Frigate session does not ask the provider again. Someone who loses the
  group keeps access as long as the session is renewed, which can be for good in
  an open browser. To end it, delete the user in Frigate as well. The session
  then ends after `session_length` at the latest.
- Signing out ends the Frigate session, not the one at the provider.
- When an admin sets a password for a user made by a sign-in, the user becomes a
  normal local user and has to be linked to sign in with the provider again.
- After a change of the issuer URL, delete the users made by a sign-in, or link
  them.

## Back to the stock image

1. Remove the whole `auth.oidc` section from the config file **first**. The stock
   release does not start with it, not even in safe mode.
2. Start the stock image with the same database.

Users made by a sign-in are still listed, but cannot sign in until an admin sets
a password for them. CI tests this way back.

## A new upstream release

1. `git fetch --depth 1 upstream tag vX.Y.Z && git switch -c fork/X.Y vX.Y.Z`
2. Cherry-pick the commits of the previous fork branch (`git log --oneline
   vOLD..fork/OLD`). Delete upstream workflows that come back.
3. Set the tag and the digest of the new image in `.github/workflows/fork.yaml`
   and `docker/fork/Dockerfile`, and the version in this file.
   `docker buildx imagetools inspect ghcr.io/blakeblackshear/frigate:X.Y.Z` shows
   the digest.
4. Look at upstream changes in `frigate/api/auth.py` (sessions, `verify_password`)
   and in the `User` model.
5. Push. CI tests, compares the files with upstream, signs in with a browser and
   pushes `ghcr.io/elsell/frigate:<commit>`.

For a variant such as `-tensorrt`, use its digest as `BASE_IMAGE`.
