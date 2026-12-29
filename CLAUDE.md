# wsj27-auth-api

Handles the browser login flow for the WSJ27 apps and sets the cookies they
read. Mounted under `/auth` on the host the apps share.

`README.md` covers usage and running it; this file covers the decisions behind
the code, so that changes don't accidentally undo them.

## The one thing to understand first

This service does **not** hand the identity provider's tokens to the browser.

The upstream Keycloak (ScoutID) is a generic platform for authenticating scout
members, and deliberately carries nothing project-specific — so it cannot hold
WSJ27's roles, and WSJ27 cannot add them there. Instead this service:

1. authenticates the user against Keycloak as usual,
2. looks up their roles, which the project API derives from Scoutnet data,
3. mints a **new** token with Keycloak's identity claims plus those roles,
4. signs it with **its own** key, and
5. publishes **its own** JWKS and discovery document.

Consumers therefore trust this service, not Keycloak. Keycloak is an
implementation detail they never see, and swapping it out does not invalidate a
single issued token.

Almost every non-obvious choice below follows from that.

## Invariants

Break these and things fail in ways that are hard to trace.

**One issuer, one JWKS, one verification path.** Browser sessions and machine
callers (`POST /token`, client-credentials) get the *same kind* of token — same
key, same issuer, same claim shape. A resource server verifies both with one
code path and needn't know which it is serving. Don't introduce a second token
type or a second issuer.

**Roles are emitted in Keycloak's claim shape** — `realm_access.roles` (bare)
and `resource_access.<client>.roles` (read as `client:role`) — even though we
mint the token ourselves. That's what lets any standard Keycloak-token consumer
read it unchanged. A bespoke `roles` claim would break every consumer.

**Nothing project-specific lives in this service.** We carry roles, we do not
define them: the project API serves a finished `member_no -> roles` map and this
service caches it. No member type, role name, or namespace string belongs in
this codebase — reusing it for another project must be a matter of pointing
`PROJECT_API_URL` elsewhere, not of editing code. Role *definitions* also belong
next to the API that enforces them; they lived here once, while project-api
matched them with hardcoded literals, and a namespace change here would silently
have changed who could read health data there.

**The signing key comes from configuration, never generated at startup.**
Restarts must not invalidate live cookies, and every replica must sign
identically. `SIGNING_KEY_PREVIOUS` is verify-only, so rotation doesn't log
everyone out. The `kid` is the RFC 7638 thumbprint, so it is stable and
identical across replicas.

**Every externally visible URL is built from `PUBLIC_URL`**, never from the
incoming request path. An ingress strips the `/auth` prefix before requests
arrive, so the app cannot see its own public path. In particular the
`redirect_uri` sent to the IdP must be byte-identical between `/login` and
`/callback`, which is why both derive it the same way.

`ROOT_PATH` is a *different* thing: it only affects generated links (OpenAPI /
Swagger UI). Conflating the two is a real trap — it looks like it should fix
redirect URLs and doesn't.

**Machine tokens still carry `preferred_username`** (`service-account-<id>`).
Consumers commonly model that field as required; a token without it produces a
confusing 500 rather than a clean 401.

**Service-account credentials live in this service's own config**, not in the
IdP — same reason as the roles. `SERVICE_CLIENT_ROLES` is ordinary config;
`SERVICE_CLIENT_SECRETS` is secret. A client needs an entry in both.

**Cookies set `Path=/` explicitly**, on both set and delete. The apps share one
host and read each other's cookies; without an explicit path the browser scopes
them to `/auth` and cross-app reads work only by accident.

**Impersonation replaces the session; it does not annotate it.** `POST
/impersonate` (dev only, `ALLOW_IMPERSONATION`) mints an ordinary token with
the target's `member_no`, roles and name. No `act` claim is added, so consumers
cannot tell and need nothing. Five details are deliberate:
- **Nothing of the caller's identity is carried over.** A claim we cannot fill
  for the target (email, `scouterna_email`, picture, locale) is left out, not
  kept. A token mixing two people lets a consumer show the target while acting
  on the caller's data. `picture` and `scouterna_email` would be worse still:
  project-api writes them back to the member record keyed by `member_no`.
- `sub` is synthetic, `impersonated:<member_no>`. The target's IdP subject is
  unknown, and consumers that key users by `sub` (the CMS) need one that is
  stable per target and cannot collide with a real account.
- The name comes from project-api's participant endpoint, called with the
  *caller's* token, not our service account's. The endpoint is
  access-controlled, and borrowing the caller's access means the service
  account needs no grant to every participant's data. The name is fetched once
  and carried in the impersonation token. A failed lookup leaves the name out
  rather than failing the switch.
- `preferred_username` follows the member number only where it holds that
  number once, as a whole number, so the IdP's format is never hardcoded.
  ScoutID has already moved the number from the end of the username to the
  start; a position-based match broke silently when it did. Without a match
  it is left out, which project-api then rejects: better than the caller's.
- The refresh cookie becomes a token *we* sign. Its `aud` is
  `<AUDIENCE>-impersonation`, so it can never pass as an access token. Its
  expiry is fixed and carried unchanged across refreshes.

`/refresh` must test for that token before the `FAKE_USER_ID` branch, or the
fake user silently replaces the impersonation. Logout is the only way back.

## Shared-host deployment

One frontend app-shell owns the base host; the other apps mount under path
prefixes of it. This service is one of those.

**Only the app-shell's ingress may declare `tls:`/`secretName` for that host.**
Every other ingress on it must omit the `tls:` block and contribute only `host`
+ `path` rules — two ingresses ordering a certificate for one host fight over
it. Where no shell exists yet, reuse an existing cert secret rather than
issuing a competing one.

Prefix stripping differs by ingress controller: nginx uses a `rewrite-target`
annotation with a regex path; Traefik needs a `stripPrefix` Middleware.

## Code conventions

- **Python 3.14, FastAPI, `uv`.** `src/` layout with no `__init__.py` and no
  build backend — the app is run, not packaged. `PYTHONPATH=src`.
- **Read config through the `Settings` object, never `os.getenv`.** Values set
  only in `.env` are invisible to `os.getenv`, so a bare call silently ignores
  them. This applies in `start.py` too.
- **Error messages must hold in every environment.** The same code runs locally
  and in a container; a hint that assumes one (e.g. "create a `.env`") is
  actively misleading in the other. Report what is actually known — pydantic's
  own missing-field list — rather than guessing a cause.
- **Fail loudly at startup** for anything that would otherwise fail obscurely
  later: an unusable signing key, a half-configured service account.
- **Never require another service at startup.** The IdP and project-api run in the
  same cluster, so a node switch can restart them together with us. We start
  without them and retry in the background; what needs them answers `503` with
  `Retry-After` until then, and the JWKS and `/token`, which need neither, work
  at once. `GET /` stays `200` meanwhile, since the probes use it.
- Comments explain *why*, not what. Several decisions here look wrong until you
  know the reason, which is what this file and those comments are for.
- Line length 120, ruff for lint and format.

## Do not reference J26

This service's client-facing behaviour was originally modelled on the earlier
J26 project's auth app, which is now EOL. WSJ27 stands alone: justify decisions
on their own terms, and don't add "like j26-auth does" comparisons in code,
comments, or docs. They will only age badly.

## Testing

Unit tests live in `tests/` and run with `uv run pytest`. CI does not run them —
it only builds and publishes the image — so run them before pushing.

They stub the network, so they do not replace an end-to-end check. Changes to
the token, cookie, or login paths should at minimum be exercised end to end —
the login round-trip, a refresh, a machine-token grant, and verifying an issued
token against the published JWKS the way a consumer would.

## Git workflow

The branch model, release steps and recipes are shared with wsj27-project-api and live
in the parent `../CLAUDE.md` ("Git workflow for wsj27-project-api and wsj27-auth-api"),
which Claude Code loads automatically. Work is tracked on the shared WSJ27 GitHub
project; how agents use it is in the `github-project` memory, imported by the same file.

What is specific to this repo:

- **When a branch goes into `dev`:** once an app's work that uses it is in progress,
  once an end-to-end check needs the dev environment (see "Testing"), or when Håkan
  asks. `dev` is where the apps meet this service against the real ScoutID.
- **Behaviour changes reach every app at once.** All apps on the shared host read this
  service's tokens and cookies, so a change to their shape (a claim renamed or dropped,
  a cookie's name or lifetime, an endpoint's response) is named in the issue's notes and
  told to the owners of every affected app (Joakim for Campfire) before the merge into
  `dev`. A new claim or endpoint that nothing reads yet is safe to release ahead of them.
- A hotfix example: a login that is broken in prod.
