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
  later: an unusable signing key, unreachable discovery, a half-configured
  service account.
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

The same model as wsj27-project-api. Currently only one maintainer (Håkan). Two
long-lived branches, no PRs yet (deliberately deferred — see "Later" below;
don't assume they're in place). Work is tracked on the shared WSJ27 GitHub
project; how agents use it is in the `github-project` memory of the WSJ27
parent store, imported by `../CLAUDE.md`.

### Branch model

The one rule everything else follows from: **`dev` is never promoted.** Code
reaches `main` one feature branch at a time, never as "whatever is in `dev`".

- **`main`** — production line. Receives only feature branches that were
  chosen for a release, and `hotfix/...` branches. **Anything that lands on
  `main` is released at once:** pushed, and tagged with the next `vX.Y.Z` (see
  "Release" below). `main` is never left ahead of `origin/main` or ahead of its
  latest tag. The exception is docs-only commits: they may sit on `main`
  unpushed and untagged, and go out with the next release.
- **`dev`** — the integration point, where the apps meet this service against
  the real ScoutID. A branch goes here once an app's work that uses it is in
  progress, once an end-to-end check needs the dev environment (see "Testing"),
  or when Håkan asks. Until then it stays on its local branch. Every push to
  `dev` makes CI publish `:dev`. In the dev environment, ArgoCD Image Updater
  notices the new image and rolls it out within a few minutes. Nothing else is
  needed, so no `rollout restart`.
  - `dev` only ever receives **merges**: of feature branches, and of `main`
    after a release. **Never commit directly on `dev`**, not even a small fix.
    A fix to a feature goes on that feature's branch, which is merged into `dev`
    again. A commit made on `dev` can't reach `main` without dragging everything
    under it along.
  - Taking something back out of `dev` (it isn't wanted after all, or must wait)
    is a `git revert` of its merge commit **on `dev` only**. That revert never
    reaches `main`, because `dev` is never promoted. If the feature returns
    later, revert the revert; merging the branch again would do nothing.
  - Merge into `dev` with `--no-ff`. When `dev` equals `main`, a plain merge
    fast-forwards and leaves no merge commit to find or revert.
- **`feat/<issue>-<slug>`** (or `fix/`) — for example `fix/13-roles-not-loaded`.
  The issue number in the name is what lets a release go from "issues #9 and
  #13" to branches. Cut from `main`, so each feature can be released on its own.
  **Work in progress stays local**: the branch is neither pushed nor merged into
  `dev` until one of the reasons above applies. From then on it is merged into
  `dev` again each time it gets more commits. **Keep the branch until it's
  released**: it is what gets merged into `main`.
- **Work that depends on unreleased work** — branch from the branch it depends
  on, not from `main` or `dev`, and say so in the issue's notes ("Needs #1").
  The dependency then shows in both places, and it's clear at release time that
  the second can't go without the first. If the dependency was not intended,
  that's the moment to cut it loose, not at release time.
- **`hotfix/<issue>-<slug>`** — cut from `main`, for changes that must reach
  prod without waiting on other work (e.g. a login that is broken in prod).
  Merged into `main` and released, then `main` is merged into `dev`.

**Changing existing behaviour.** Every app on the shared host reads this
service's tokens and cookies, so a change to their shape (a claim renamed or
dropped, a cookie's name or lifetime, an endpoint's response) reaches all of
them at once. Name such a change in the issue's notes and tell the owners of
the affected apps (Joakim for Campfire) before it's merged into `dev`, since it
reaches them there first. A new claim or endpoint that nothing reads yet is
safe to release ahead of them.

Prod runs the version pinned in `../wsj27-infra/k8s/prod/wsj27-auth-api.yaml`.
ArgoCD applies whatever is on wsj27-infra's `origin/main`. **Never commit or
push anything in wsj27-infra from this project.** A release only edits the image
tag there; Håkan commits and pushes it from the infra project, and his push is
what rolls staging or prod. Other sessions work in that tree at the same time, so
run no git command there that changes anything. Pushing to `dev`, or even to
`main`, never touches prod by itself.

### Release

A release is a list of issues. Each maps to its branch. A branch that was tried
in `dev` goes out from its own branch, not from `dev`. A branch that never needed
`dev` can be released straight from its branch once its tests pass, and staging
is where it is tried.

```bash
git fetch --all --tags
git branch -a --merged origin/dev --no-merged origin/main   # what dev has that main lacks
git branch --no-merged origin/main                          # local branches not yet released
git merge-base --is-ancestor fix/13-roles-not-loaded origin/dev && echo in dev
```

The first two commands also list branches without an issue that are waiting to
go out (see the `untracked-dev-work-gets-skipped` memory). Releasing them is a
question for Håkan, not automatic.

Merging or committing to `main` happens only when Håkan asks for it. Once he
has, these steps are part of the same job and need no separate go-ahead:

```bash
git checkout main && git pull --ff-only
git merge --no-edit fix/13-roles-not-loaded   # one merge per released branch,
git merge --no-edit feat/9-server-logout      # dependencies first
# run the tests
git push origin main
git describe --tags --abbrev=0            # last release, e.g. v1.2.0
git tag -a v1.3.0 -m v1.3.0               # next version, on the commit just pushed
git push origin v1.3.0
gh run watch                              # CI publishes :v1.3.0
git checkout dev && git pull
git merge --no-edit main && git push origin dev   # dev always contains main
```

Pick the version from the commits since the last tag. Any `feat` means a minor
bump, and only fixes or chores mean a patch bump. A major bump needs Håkan to
say so.

A released branch can be deleted once its tag is pushed.

Staging, the prod pin, and the board are in the `release-to-staging` skill:
staging gets the tag first, and prod gets the same pin once staging accepted it.
For a pin, change only the image tag in `k8s/staging/wsj27-auth-api.yaml` or
`k8s/prod/wsj27-auth-api.yaml` and **leave it uncommitted**. Tell Håkan the edit
is ready and suggest a one-line message (`chore(k8s): bump wsj27-auth-api to
v1.3.0`). He commits and pushes it from the infra project.

### Recipes

**Start a feature:**
```bash
git checkout main && git pull
git checkout -b feat/9-server-logout
# ...commit...
```

**Start one that needs an unreleased feature:**
```bash
git checkout feat/1-first && git pull
git checkout -b feat/2-second
# ...commit... and write "Needs #1" in #2's notes
```

**Bring it into dev once it needs to be there, and again after every new commit
on it:**
```bash
git checkout dev && git pull
git merge --no-edit --no-ff feat/9-server-logout
git push origin dev
```
CI publishes `:dev`, and the dev environment picks it up by itself.

**Take it back out of dev:**
```bash
git checkout dev && git pull
git log --merges --oneline --grep 'feat/9-server-logout'   # find its merges
git revert -m 1 <merge>          # newest first, if it was merged more than once
git push origin dev
```
When it returns: `git revert <that revert>` on `dev`, then merge the branch for
anything newer.

**Hotfix straight to prod:**
```bash
git checkout main && git pull
git checkout -b hotfix/40-login-thing
# ...commit...
git checkout main
git merge --no-edit hotfix/40-login-thing
```
Run "Release", which ends by merging `main` into `dev`.

### Later (not yet in place)

- Switch `feat/... → main` merges to GitHub PRs once things stabilize — no CI
  change needed, `pull_request` builds already run. The branch model above
  already has the shape PRs need: one feature branch per merge into `main`.
