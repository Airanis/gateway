# Airanis Gateway

The only public door of an Airanis installation. Apps, the web app and other clients never talk to the harness,
the store or the memory directly: those listen on the machine only. The gateway

- **authenticates** every request: an OpenID Connect token for apps (Authelia, Keycloak, authentik…), or a
  browser session already checked by the reverse proxy (forward auth);
- **derives one identity** whatever the path: a stable user id, a display name and a profile (`admin`, `user`,
  `child`) taken from the provider's verified groups;
- **relays** the request to the right service with that identity and the service's own token, and nothing else
  from the client (cookies, `Authorization`, identity headers a client tries to send are dropped);
- **limits** each route to some profiles and paths (a child account reaches only what you open to it);
- **gives each user their own memories**: memory names in requests are prefixed with the user's scope; a group
  listed in `[memory] shared_groups` also has memories its members share (`group.<group>.<name>`);
- serves the **web app** (PWA) if you give it the folder.

Apache-2.0. Part of [Airanis](https://github.com/airanis).
What comes next: the [roadmap](https://github.com/Airanis/harness/blob/main/ROADMAP.md).

## Quick start

```bash
pip install -r requirements.txt
cp gateway.example.toml gateway.toml      # set [oidc] issuer and audiences, and the routes
AIRANIS_TOKEN=… AIRANIS_STORE_TOKEN=… python -m airanis_gateway
curl -H "Authorization: Bearer $ID_TOKEN" http://127.0.0.1:8780/auth/me
```

Put a TLS reverse proxy (Caddy, nginx, Traefik) in front; the gateway itself listens on 127.0.0.1.

Ready-made Docker image: `ghcr.io/airanis/gateway:0.3` (amd64, arm64); see `docker-compose.example.yml`. A whole
home server, step by step: [airanis.org/install-server.html](https://airanis.org/install-server.html).

## Security model

- **Tokens**: signature checked against the provider's JWKS (cached 5 minutes), issuer, audience, expiry and
  issue time required. Only asymmetric algorithms are accepted: `none` and `HS*` are refused, so a public key
  can never be used as an HMAC secret.
- **Administrators**: with `admin_mfa = true` (default), an admin token must show a second factor in its `amr`
  claim (`otp`, `mfa`, `hwk`, `swk`). A token without `amr`, or obtained with a password alone, is refused, even
  when refreshed.
- **Forward auth**: the proxy's `Remote-User` header is believed only with a secret header the proxy strips from
  incoming requests and sets itself, compared in constant time, and only on requests without `Authorization`.
  The gateway refuses to start if forward auth is enabled without a secret of at least 24 characters.
- **Profiles** come from groups only, never from a display name or an email address.
- **Paths**: `.` and `..` segments are refused, routes match by longest prefix, and `allow` / `child_allow`
  narrow each route. With `scope_memories`, memory names are validated and prefixed, so nobody can name someone
  else's memory, and the memory route only allows one memory at a time (no listing, no wipe).
- **Sizes**: request bodies over `max_body_bytes` are refused; the API documentation pages are off.

## The web app's sessions

With `[web_session] url`, [Airanis Web](https://github.com/Airanis/web) signs in through the gateway, which must answer on
the same site. The gateway exchanges the code (PKCE), keeps the ID and refresh tokens and renews them; the browser gets a
cookie with a random number (`HttpOnly`, `Secure`, `SameSite=Strict`, `__Host-`). A script injected in the page cannot take the
session away. While the page is open it could still act as the person: keep the Content-Security-Policy strict.

- A session is used only for the app's own requests (`Sec-Fetch-Site`, and `Origin` for anything but a read): another site,
  even on the same domain, is refused.
- `sessions.sqlite3`, beside `[limits] state`, holds the number's hash and the tokens sealed with a key made from the
  number: the file alone opens nothing. Without a place to keep it, a restart signs everyone out.
- The provider's token endpoint needs no CORS any more. A confidential client (`client_secret_env`) is better still.
- The session ends after `idle_days` without use, `max_days` in any case, or when the provider refuses to renew it.

Apps go on sending `Authorization: Bearer <ID token>`.

## Limits and quotas

None by default. `[[limits.rules]]` sets, for each person, `per_minute`, `per_day` and `per_month` on a route, some of
its paths, some profiles (all of them when left out):

```toml
[limits]
state = "data/limits.sqlite3"           # a folder the gateway may write in (with Docker, a volume at /app/data)
timezone = "Europe/Paris"
[[limits.rules]]
name = "answers"
route = "harness"
paths = ["^/chat$", "^/ask$"]
profiles = ["user", "child"]
per_minute = 10
per_day = 200
```

Over a limit the answer is `429` with `Retry-After` and a sentence (`detail`) the apps show as it is. A refused request
and one whose service cannot be reached use up nothing. `GET /auth/limits` tells the caller where they stand. The file
holds counts only. On an `anonymous` route the address is counted: behind a proxy, that is the proxy's, so everyone
together. Extensions' own routes are not limited.

Administrators can change the rules from the apps (Settings, This server) once `state` is set: theirs apply at once, are kept in
`limits.json` beside it (`settings` for another place) and replace the ones of `gateway.toml`, until they go back to them.
`GET`, `PUT` (`{"rules": [...]}`, same keys as above) and `DELETE /admin/limits`, for the `admin` profile only. An installation
that wants its rules in the file only sets `settings = ""`.

## Cutting someone's access

Disabling an account at the sign-in provider is not always enough: Authelia, for one, goes on renewing the session of a
disabled account. From the apps (Settings › People), an administrator cuts someone's access: the gateway refuses every
request of theirs at once, whatever their token says, and tells the store, which stops what runs without them (scheduled
tasks, requests by email, notifications). It is given back the same way; nothing is deleted. What their devices already
hold stays there.

| Method | Path | |
|---|---|---|
| GET | `/admin/access` | `{"editable", "cut": [{"id", "at", "by"}]}` |
| PUT | `/admin/access/{user id}` | `{"cut": true}` or `false`. Never oneself. `"background": false` in the answer: the store could not be told, ask again. |

Kept in `access.json`, beside the counts of the limits (`[limits] state`), or where `[access] settings` says. `[access] tell`
is the name of the store's route (default `store`).

## Extensions: routes of your own

Same model as the harness's extensions: a module listed in `[extensions] enabled` defines `EXTENSION`, an
`airanis_gateway.extensions.Extension` with a name, a public prefix, its profiles and a FastAPI router made in
`setup(host)`. The gateway signs in every request and checks the profile before the handler runs (unless
`anonymous = True`); the handler reads the identity with `self.who(request)`, and `await host.call("store", "GET",
"/path", who)` reaches a service with the route's token and the identity headers, as the relay does. A prefix may
not collide with a route's, nor with `/auth`, `/app`, `/health`. Full example in `airanis_gateway/extensions.py`.

```toml
[extensions]
enabled = ["hello_extension"]     # modules defining EXTENSION
path = ["extensions"]             # folders added to the import path
[extensions.hello]                # settings of the extension named "hello" (host.config)
greeting = "Bonjour"
```

## With Authelia

OIDC client per app in Authelia (`authorization_policy: two_factor` for the admin group), the `groups` scope
requested by the apps, then:

```toml
[identity]
user_id_prefix = "authelia:"
[oidc]
issuer = "https://auth.example.org"     # JWKS at <issuer>/jwks.json
audiences = ["airanis-android"]
[profiles]
admin_groups = ["admins"]
child_groups = ["kids"]
```

For the web app behind Caddy's `forward_auth`:

```caddy
api.example.org {
    request_header -X-Airanis-Proxy-Secret          # never trust a client's copy
    @browser not header Authorization *
    forward_auth @browser localhost:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User Remote-Groups Remote-Name
    }
    request_header @browser X-Airanis-Proxy-Secret {$AIRANIS_PROXY_SECRET}
    reverse_proxy localhost:8780
}
```

and `[forward_auth] enabled = true`. Header names are configurable, so the gateway can take over from an
existing setup without changing the proxy.

## App updates

With `[updates] android_apk` set, the Android app checks `GET /app/android/version` when it comes to the foreground
(at most every 4 hours, or from Settings) and offers to install a newer version: download from `/app/android/apk`,
SHA-256 check, then Android's own install screen. Publishing an update is copying the new APK over that file.

Several apps from one gateway (for example the same project built under two names): `[updates] apps = { "<name>" =
"<apk>" }` publishes each at `/app/android/<name>/version` and `/apk`; the app sets `updates.path=/app/android/<name>`.

Models the apps download once, `[updates] models = { "<name>" = "<file>" }`: `GET /app/models` lists them with
their size, `/app/models/<name>` serves one (signed in), `/app/models/<name>/link` gives a link valid 24 hours for
the phone's download manager (a language model of several gigabytes outlives a sign-in token). The Android app
looks for `vosk-fr` (wake word) and `phone-llm` (its offline model, a MediaPipe `.task` file such as Gemma 3n).

### New versions of Airanis

Off by default. With `[updates] check_releases = true`, the gateway reads the public list of versions on GitHub at start
and then once a week, and `GET /app/releases` tells administrators which services are behind; the apps show it in
Settings. GitHub sees the server's address, never the phones; nothing about the installation is sent, nothing is
downloaded or installed. Only the published images know their version: a service built from source is left out.

## Texts

Messages shown to people are in `airanis_gateway/texts/<lang>.toml` (English and French). Choose with
`[texts] lang` or `AIRANIS_LANG`; your own `<lang>.toml` in `[texts] dirs` wins.

## Development

```bash
pip install -r requirements.txt pytest
python -m pytest -q tests
```

## Changelog

The changes of all the services: [CHANGELOG.md](https://github.com/Airanis/harness/blob/main/CHANGELOG.md) in harness.

## Disclaimer

Airanis is free software made by an individual, provided "as is", without warranty of any kind, as its
[license](LICENSE) states (sections 7 and 8). You run it, and you are responsible for how you use it.

- **An AI can be wrong.** Check important information, above all medical, legal or financial. Never rely on it in an
  emergency.
- **Third-party APIs.** With one, your messages go to that provider, under its terms and at your expense, with your own
  API key. Anonymization reduces what is sent; it is not infallible. The `child` profile is refused when the model is a
  third-party API.
- **Not affiliated.** Names such as Claude, Anthropic, OpenAI, Google or Android belong to their owners and are cited
  only to describe compatibility. Airanis is neither affiliated with nor endorsed by them.

Privacy: <https://airanis.org/legal.html#app-privacy>.

## License

Apache License 2.0, see `LICENSE` and `NOTICE`.
Copyright 2026 Vincent (airanis.org).
