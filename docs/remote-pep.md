# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person (the `Login` `handle_reply` returned) may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is the shared [`iya-pep`](https://github.com/rcbj/iya-pep-rust) crate; this library builds it from your configuration, turns its WS-Federation sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is `Permit`, `Deny` or `Unavailable`, and `Unavailable` (no policy held yet, iya-sts unreachable or answering badly, an engine fault, or a panic while deciding, which the PEP catches) must be treated as a refusal. Every PEP failure is a 403: `Decision::http_status()` is 200 for a Permit and 403 for a Deny and an `Unavailable` alike.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Cargo feature | `pep` | `local` |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is `Unavailable`, and a Permit cache is emptied | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes give the same answer for the same request: `local` maps the request through the realm's catalogue exactly as iya-sts does, and its engine is held to iya-sts's conformance corpus.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the application

Register the WS-Federation relying party in iya-sts as usual; `scripts/configure_iya_sts.py` does it for the demo. Note its identifier: it is the `application` the PEP is bound to (`realm` (the wtrealm) by default).

**For the demo, one command does steps 1 to 6**: `python3 scripts/configure_iya_sts.py --pep central` (or `local`); see *The demo* below.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person or as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

Console: **Users → New user** (tick **Service account**), then the `remote-peps` group's **Add member**.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine:

```bash
openssl ecparam -name prime256v1 -genkey -noout | \
  openssl pkcs8 -topk8 -nocrypt -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<application id>"}')"
```

`application` binds the PEP to the application in the same call (`POST /admin-api/xacml/set-pep-application` does it on its own). An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. **The key must be the PEP's own**: this library refuses a configuration where it is `privateKey` (the relying party's decryption key, which signs nothing in WS-Federation) and the receiver's TLS client key.

Console: **Protocols → XACML → Remote PEPs**, **Certify the key**, then the PEP's Overview, **Embedded in an application**.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue: a claim with no catalogue row is not sent (iya-sts would refuse the whole request). Add one row per claim your policy uses, on **Protocols → XACML → AuthZEN** or with `POST /admin-api/xacml/authzen/set-attribute`. For example, to make `acr` available as `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

which is the row

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

The same applies to `resource.properties`, `action.properties` and `context` members you put on an `Access`. iya-sts's [AuthZEN page](https://rcbj.github.io/iya-sts/v1.2.0/authzen.html), *The realm's conversion rules*, describes the rows.

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces fine-grained authorization, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references, and nothing else. The subject's id arrives as XACML's `subject-id`, the action's name as `action-id` and the resource's id as `resource-id`; anything else comes through the catalogue rows of step 4, or from iya-sts's PIP for attributes on the person's directory entry. The resource's type arrives as `urn:sts:xacml:authzen:resource-type`.

For an application that enforces no fine-grained authorization, a root that permits `read` on an `order` when the person's `acr` arrived, and denies everything else, can be written in ALFA (the console's **Policies** tab does the same):

```bash
api xacml/import-alfa "$(jq -n --arg alfa '
namespace orders {
    attribute act { category = actionCat
        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }
    attribute rtype { category = resourceCat
        id = "urn:sts:xacml:authzen:resource-type" type = string }
    attribute acr { category = subjectCat id = "urn:example:acr" type = string }
    policy ordersRoot {
        id = "urn:example:orders"
        apply firstApplicable
        rule readOrder {
            permit
            target clause act == "read"
            target clause rtype == "order"
            condition integerGreaterThan(stringBagSize(acr), 0)
        }
        rule otherwise { deny }
    }
}' '{name: "orders", alfa: $alfa}')"
api xacml/set-root '{"name":"orders"}'
```

Every change to that policy, or to which policy is the root, is sent to a `local` PEP as `pep-policies-changed` (step 6).

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its fallback poll, and the application's page in the console warns about it.

## Build with the feature

```toml
wsfed-caep = { version = "…", features = ["pep"] }    # central
wsfed-caep = { version = "…", features = ["local"] }  # local (includes central)
```

Without the feature a `pep` section is refused when the configuration is read, rather than silently ignored. A section that names no `mode` is `local`, so a build with `pep` alone must name `"mode": "central"`; otherwise it is refused the same way.

## Configure

Add a `pep` section to `wsfed.json`. The PEP is off unless it is present.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2). |
| `mode` | `local` | `local` (the PEP pulls its application's policies, caches them in memory and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key in PEM: a path (a `file:` prefix is allowed); a relative one is read from the configuration file's directory, like `privateKey`. The file is re-read when it changes. |
| `pdpUrl` | the identity provider's metadata entityID. iya-sts publishes its realm's issuer there, which is the service's base with the `/realm/<id>` prefix | iya-sts, with `/realm/<id>` for a realm. |
| `application` | `realm` (the wtrealm) | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | the library's `signals` | Whether a signal stream hands over policy-change events. With it on, the PEP starts as `down` until the receiver reports the stream. |
| `pollIntervalMs` | 15000 | `local`: the poll period while the stream does not carry the event (no stream, `down` or `excluded`). |
| `fallbackPollMs` | 300000 | `local`: the poll period while the stream carries the event (`requested`), in case one is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off) | `central` only: reuse a Permit for this long, at most 60000. The policy-change event clears it, and so does a failed evaluation or heartbeat: none is served again until iya-sts answers an evaluation. |
| `supportedObligations` | `[]` | The obligation types your application discharges (see *Obligations*). |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | `idpCa` | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

An unknown member is refused, so a misspelt one doesn't quietly fall back to a default. `RelyingParty::create` and `from_file` start the PEP.

## Decide

```rust
use wsfed_caep::pep::{Access, Decision};

let party = wsfed_caep::from_file("wsfed.json", None)?; // registers the PEP and, in local mode, pulls

// After `let login = party.handle_reply(...)?` and `receiver.track(&session_id, &login, expires_at)`:
let access = Access::new("read", "order", order_id);
let decision = party.decide_session(&receiver, &session_id, &login, &access);
let status = decision.http_status(); // 200 for a Permit, 403 for anything else
match decision {
    Decision::Permit { obligations, .. } => serve(obligations),
    Decision::Deny { why } => forbidden(status, &why),          // 403
    Decision::Unavailable { why } => forbidden(status, &why),   // 403: fail closed
}
// Without a receiver: party.decide(&login, &access)
```

Answer the request with `decision.http_status()` rather than your own mapping, so a failure can never become anything but a 403. Whether the person is signed in at all (a 401) is your question, asked before the PEP's.

`Access::new(action, resource_type, resource_id)` carries the AuthZEN action and resource. Add `resource_properties`, `action_properties` or `context` members as your policy needs them, each declared in the catalogue (step 4). The PEP always sets `context.application` to the bound application, whatever you put there.

**The subject** comes from the sign-in, never from a request header:

- **id:** the `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` claim, else the NameID. iya-sts puts the directory username in both. The `nameidentifier` claim is the opaque `sub` and is never the id.
- **properties:** each attribute keyed by its FriendlyName, else the last segment of its Name (`emailaddress`, `role`), because a catalogue property can't be a URI; plus `acr` (AuthnContextClassRef), `amr` (the `authenticationmethod` claim) and `auth_time` (AuthnInstant, epoch seconds).

Only the properties the catalogue declares are sent.

**Ended sessions.** `party.decide_session(&receiver, session_id, &login, &access)` is a Deny without asking when the session isn't tracked, is past its expiry, was ended by a Shared Signals event such as CAEP `session-revoked`, or is past the assertion's `SessionNotOnOrAfter`.

**Without a `pep` section**, every decision is `Unavailable` (a 403).

### Obligations

A `Permit` can carry obligations, which your application must carry out before it grants the access (for example a `step-up` to a stronger `acr`). The PEP only hands you obligations of types you list in `supportedObligations`. A Permit carrying any other obligation is turned into a Deny, so an obligation is never silently dropped. `advice` (local mode) can be ignored.

```json
"pep": { "name": "pep-orders", "assertionKey": "pep-key.pem", "supportedObligations": ["step-up"] }
```

## Receive policy-change events

In `local` mode, and in `central` mode with a Permit cache, the PEP wants to hear when the policies change. Give the receiver the PEP in `ReceiverOptions::pep`. It also refuses a PEP key that is its own TLS client key.

```rust
let receiver = SignalsReceiver::new(&transmitter_url, on_end, ReceiverOptions {
    pep: party.pep().cloned(),
    ..ReceiverOptions::default()
})?;
```

The receiver then asks its stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, verifies each SET like every other one, and hands the event to the PEP. A stream that already exists (made before the `pep` section was added, or while the PEP was `central`) is updated with `PATCH` to ask for the event too; if the transmitter refuses, the receiver still starts, the refusal goes to the receiver's log (`ReceiverOptions::log`, at `error`), and the PEP's heartbeat reports the event as `excluded`. The event is only a hint: the PEP pulls with its own credential and never trusts the event's contents. An event naming another PEP is ignored.

The same receiver tells the transmitter which people it cares about. When a local session starts it calls Add Subject, and when a person's last local session ends (sign-out, or a session an event ended) it calls Remove Subject. The calls follow SSF 1.0 §8.1.3.2–8.1.3.3 and are made only when the transmitter publishes those endpoints. A refusal is logged and never fails the sign-in. `ReceiverOptions::add_subjects` (default true) turns this off; the README's *Subjects* paragraph has the details. Because iya-sts narrows a stream that names subjects to those subjects, and `pep-policies-changed` is about the application, a receiver given the PEP also adds the application (`{format: opaque, id: <application>}`) when it starts. Otherwise the first sign-in would stop the policy events.

The receiver keeps the PEP's view of the stream current: `requested` (or `excluded`) when it starts and after each poll that succeeds, `down` after a poll that fails and once `stop()` is called. A `local` PEP polls at `pollIntervalMs` while the stream is not `requested`, so a change still arrives while the stream cannot carry it, and the heartbeat reports the state as `policyEvents`.

## Operate it

- **Health.** `pep().unwrap().status()` reports whether the PEP is registered and running, whether it holds a policy (and which sync token), its decision counters and its current problems. It holds no secret, so it's safe on a health page.
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind (`embedded`), application, mode, protocol version and whether its stream carries policy-change events. The application's page lists the PEPs bound to it.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential` (add `revokePrevious: true` to retire the old one), replace the file, and call `pep().unwrap().reload_key()` (or wait up to 30 s). The tokens bound to the old key are dropped.
- **Audit.** In `local` mode each decision becomes an audit row in iya-sts (`authzen.remote.decision`). In `central` mode iya-sts records its own.

## Credentials

The PEP's half of the README's [Credentials](../README.md#credentials) section, in more detail. The headings match the README's.

### The application's own credentials

The relying party's WS-Federation key pair (`privateKey`, `certificate`) and its Shared Signals client certificate (`ssf.clientCertificate`, `ssf.clientKey`, issued by the realm) belong to the application, not the PEP. The README's table lists them. The PEP uses neither, and the library makes sure it can't (below).

### The embedded PEP's credentials

**The service account.** The PEP signs in as a service account of its own (step 2): `pep-wsfed-caep-rust-demo` in the demo (`--pep-name`), with no password (`credential: none`), owned by `admin-write`, and a member of `remote-peps`. The install script creates it only when `GET /admin-api/users?user=` says it doesn't exist.

**The key.** `pep.assertionKey`, an EC P-256 private key in PEM (RSA of 2048 bits or more is accepted). In the demo it is `generated/pep-key.pem`, made on the host with `openssl genpkey` and created 0600. It is never printed and never in the image. Only its certificate request (`CN=<name>`) leaves the machine, to `POST /admin-api/xacml/issue-pep-credential` with `application` = the application's identifier. That certifies the key for the account and binds the PEP to the application in one call; `set-pep-application` binds it again on its own.

**What the key authenticates.** iya-pep signs an RFC 7523 self-assertion with it, through the client `sts-remote-pep` (`clientId`), at iya-sts's token endpoint (`grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer`). It receives DPoP-bound (RFC 9449) access tokens and signs every DPoP proof with the same key. There is one token per audience:

| Scope | Resource | Calls |
|---|---|---|
| `xacml:pep` | `<pdpUrl>/xacml/pep` | registration (`/xacml/pep/register`), heartbeat (`/xacml/pep/heartbeat`), the catalogue (`/xacml/pep/authzen-catalogue`), the policy pull (`/xacml/pep/policies?scope=bound-application`, `local`), and the PIP (`POST /xacml/pip`, `local`) |
| `xacml:pep-audit` | `<pdpUrl>/admin-api` | decision records (`POST /admin-api/pep-audit`, `local`) |
| `authzen:evaluate` | `<pdpUrl>/access/v1` | the evaluation (`POST /access/v1/evaluation`, `central`) |

Each token is used until 30 s before it expires. A changed key file drops every token. iya-pep logs and returns no token, key or proof.

**Separate from the application's keys.** `RelyingParty::create` refuses a `pep.assertionKey` that is `privateKey`, and `SignalsReceiver::new` refuses one that is the receiver's TLS client key (the realm-issued `ssf.clientKey`, or `privateKey` when that is absent). Both compare JWK thumbprints. The PEP's tokens are bound to its key, so a shared key would let whoever holds the application's key obtain the PEP's tokens and act as the PEP. Replacing one would also replace the other.

**Rotation.** The install script's `--pep` keeps an existing account and key and only binds them again, so it is safe to run as often as you like. To replace the key, delete `generated/pep-key.pem` and run `--pep <mode>` again (a new key is made and certified), then revoke the old certificate on **Protocols → XACML → Remote PEPs**. Done by hand, *Operate it* above has the steps (`issue-pep-credential` with `revokePrevious: true`). The PEP reads the file again when it changes (`reload_key()`, or within 30 s).

### Install-time only

The install script's management token comes from `sts-api-client`'s secret (`ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`, from the environment only, never stored or printed), with `admin:read admin:write`. Defining `attr1` alone uses a second token with `admin:read admin:security`. The PEP never sees either.

**Transaction identifiers.** In product mode iya-sts's `transactions.enforce` is `on`, and it refuses an `/admin-api` operation its index marks (`transaction: {"type":"api"}`, such as `roles/add-member` and `users/set-password`) unless the call carries an `Iya-Transaction-ID`. The install script reads `GET /admin-api` once and, before each marked call, creates a fresh identifier (`POST /admin-api/transactions` `{"operation":"<operationId>","type":"api"}`) with the same access token that makes the call, and sends it as that header; each identifier is used once and never printed. With no index, or a create iya-sts refuses (an older iya-sts answers 403 `transaction_forbidden`), the call goes without the header, which runs under `warn` or `off`. If it is then refused with `transaction_required`, the script stops and says what to do: run an iya-sts that lets a client-credentials token create an identifier (rcbj/iya-sts#2761), or set the realm's `transactions.enforce` to `warn`.

### Trust material

`pep.tlsCa` defaults to `idpCa`, the iya-sts listener CA chain the install script saves. The PEP verifies iya-sts's TLS with it on every call. A `local` PEP's policies, catalogue and PIP answers come over that verified connection with its own token. A `pep-policies-changed` event is only a hint, verified as a SET by the receiver, and the PEP pulls with its own credential.

### Development and product iya-sts

The PEP's credential is the same in both modes: the certified key and the `remote-peps` membership. Its TLS trust is the listener chain in `pep.tlsCa`, whatever the mode.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision `Unavailable`, `status().registered` false, a problem mentioning 403 | The PEP's entry has no binding, or is bound to another application (iya-sts `STS-XACML-0338`, `0339`). Repeat step 3 with the right `application`. |
| `Unavailable` and a problem naming the token endpoint (`invalid_grant`) | The key isn't certified for this account, or the account isn't in `remote-peps` (steps 2 and 3). |
| `Unavailable` with "no policy is held yet" (`local`) | The first pull hasn't succeeded. Check `status().last_error`: a 403 on the policy pull (`STS-XACML-0343`) means the PEP isn't registered as an embedded `local` PEP bound to that application. |
| A registration refused with 400 (`STS-XACML-0340`) | The iya-sts release doesn't support this PEP's protocol version. Upgrade iya-sts or this library. |
| `Deny` saying the evaluation was refused (`local`: "refused (STS-AUTHZEN-0004)"; `central`: "the service refused the evaluation: invalid_request …") | A resource, action or context property you sent has no catalogue row (step 4). Subject claims without a row are dropped, not refused. |
| `Deny` although the policy should permit | The policy reads a claim that has no catalogue row, so it never arrives (step 4). Or a Permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes to apply (`local`) | The stream is `requested` but the event never arrives, so only the `fallbackPollMs` poll brings the change. The stream doesn't carry the event: check the console's *policy-change events* column, `ssfAllowedEvents` (step 6), and the receiver's log (`ReceiverOptions::log`, at `error`) for a refused stream update. |
| The configuration is refused for the assertion key | It is one of this library's own keys. The PEP needs a key of its own. |

## The demo

Built with `local` (the Dockerfile does), the demo protects `GET /orders/<id>` with the PEP when `demo/wsfed.json` has a `pep` section: 401 without a sign-in, then the decision's `http_status()`: 200 on a Permit, and 403 on a Deny and on `Unavailable` (any PEP failure is a 403; the page says whether the PEP denied it or could not decide). A GET is `read` and any other method `write`. `GET /attribute-protected` is decided the same way on `Access::new("read", "attribute-protected", "attr1")`: the demo application's policy permits it when the person's directory attribute `attr1` is `abc123`, which the PEP asks iya-sts's PIP for (it is not in the assertion); 401, 200, or 403 with the page saying which. With a receiver running, both pages use `decide_session`, so a session an event ended is a Deny. Signed in, the top bar links Demo home, Attribute-protected and Order 42. `GET /live-status` carries the PEP's `status()` under `pep`.

Its signed-in page has three tabs, **Identity**, **CAEP & RISC events** (**Ask for a verification event**), and **Policy enforcement** (`/?tab=pep`). The policy tab shows what the PEP reports, refreshed every two seconds:

- **Decisions:** how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time per decision (plus the Permit cache in `central` mode).
- **Cached policy:** policies held, when the cached policy last changed, the last and the next scheduled pull, pulls (changed, failed), policy-change events, the catalogue claims sent, and the policy set's and catalogue's versions.
- **The PEP:** name, mode, application, iya-sts, registered, running and uptime, whether the stream carries policy-change events, the protocol version and the key's thumbprint.
- **Control plane:** heartbeats (last, next, failed), registrations, and decision records queued, sent and dropped.
- **Try it:** links to `/orders/42` and `/attribute-protected`; the counters move as you try them.

Each is a collapsible pane, and a pane you closed stays closed across the refresh (`demo/public/pep.js`, from `GET /pep-status.html`). `GET /pep-status` answers the same as JSON for a dashboard of your own. Both need a sign-in (401 otherwise) and carry nothing secret. Every number comes from `pep().unwrap().status()`, which your application can read the same way. Without a `pep` section the tab says there is no embedded PEP. *Policy-change events on the stream* is the state the receiver reports (see *Receive policy-change events*).

The install script sets the demo up with its PEP in one command, after registering the relying party:

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

It does steps 2 to 6 above through the management API (a bare `--pep` is `local`): the service account `pep-wsfed-caep-rust-demo` (`--pep-name` to choose another) in `remote-peps`; a P-256 key made with your `openssl` in `demo/generated/pep-key.pem` (0600, never printed, kept out of the image by `.dockerignore`), certified with `issue-pep-credential` and bound to the demo's application; the catalogue row `subject.acr` → `urn:example:acr`; the application's **own** policy, enforced (`fga-create-policy`, `import-alfa`, `fga-enable`), which permits `read` on an `order` when the sign-in carried an `acr`, and `read` on `attribute-protected` when the person's directory attribute `attr1` is `abc123`, and denies everything else; `pep-policies-changed` in `ssfAllowedEvents` if the application restricts its events. It never touches the realm root. Finally it writes the `pep` section (`name`, `mode`, `assertionKey: file:generated/pep-key.pem`) into `demo/wsfed.json`, keeping everything else. `--dry-run` lists the calls.

With a test user (the default, `wsfed-caep-rust-demo-user`; with or without `--pep`), the script also gives that user `attr1=abc123`. Defining the realm's custom attribute `attr1` is a Security Administrator's change, so the script makes that one call with a second token carrying `admin:security` (iya-sts seeds the management client in `SECURITY_ADMIN`); if that is refused and the value cannot be set, it says what to add on the console and carries on.

Run it again, for example with `--pep central` to switch modes: the account and the key are kept and the binding is set again. The application's policy is rewritten to the script's current version while its PolicyId is the script's own (`urn:example:wsfeddemo-orders`); a policy under any other PolicyId is left as it is, so your edits survive. Against a fresh iya-sts with the key file kept, the existing key is certified. Compose mounts `demo/generated` (with `pep-key.pem`) into the demo container read-only.

The demo's two protected pages are tested at three levels, each with real decisions from this policy. `cargo test` (`src/test_demo_decisions.rs`) signs people in through the demo's own routes with a `local` PEP holding the policy as iya-sts compiles it (`src/test_demo_policy.json`, written by `python3 scripts/live_authzen.py --compile` from the install script's ALFA) against a stub whose PIP answers `attr1`: `attr1=abc123` gets 200 on both pages, another value or none gets 403 on `/attribute-protected`, `POST /orders/42` is 403, and a sign-in without an `acr` gets 403 on the order. `python3 scripts/live_iya_sts.py --pep` adds a second user, `wsfed-caep-rust-demo-user-denied` with `attr1=not-abc123`, and checks `/attribute-protected` 200 and 403 in both modes. `python3 scripts/live_ui.py` does the same through a real headless browser (Playwright's image, in Docker): Sign in, iya-sts's sign-in page, the pages by address and by the top bar's links, Sign out from the menu, then the denied user, asserting each page response's HTTP status and heading.

## Testing that both modes agree

This library carries its own AuthZEN table (`src/test_authzen.json`): catalogue rows, policies, and sign-ins with the access asked for and the answer expected, covering Permit, Deny and NotApplicable, missing and undeclared claims, refused properties and wrong-typed values, bags, nested paths, context, a forged `context.application`, a directory attribute from iya-sts's PIP, handed and undeclared obligations, ended sessions, and an application that enforces fine-grained authorization with a policy that references another. `cargo test` runs it in `local` mode against a stub. `python3 scripts/live_authzen.py` runs it against a fresh iya-sts through a `central` and a `local` PEP and fails on any difference between them.

The table also holds the trusted facts both modes must write alike: the caller (`urn:sts:xacml:authzen:caller`, the PEP's entry DN) and, for an application that enforces fine-grained authorization, `urn:sts:xacml:fga:application` and `urn:sts:xacml:fga:stage`. Its first live run found two differences, both since fixed: central evaluated such an application's policy without the policies it references (iya-sts #2027), and `local` wrote the PEP's name as the caller where iya-sts writes its DN (iya-pep). With both fixes, every case answers the same in both modes and as the table expects (52 of 52).

## See also

- [`iya-pep`'s README](https://github.com/rcbj/iya-pep-rust#readme): the crate's own API and every configuration member.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html), *An embedded PEP's application*: the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
