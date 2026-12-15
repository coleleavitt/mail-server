# Porting the feat/dev-enterprise patches to v1.1.0

Branch `port/v1.3.0`, based on tag `v1.3.0` (0457bd74). Rebased from `port/v1.1.0` (base tag `v1.1.0`, e7cde9b3) on 2026-12-15; see "Rebase onto v1.3.0" at the end. Source branch: `feat/dev-enterprise` (based on v0.15.5).

Status codes:

- **a**: already fixed upstream.
- **b**: the code no longer exists in v1.1.0.
- **c**: still vulnerable; ported in the commit listed.

Line numbers refer to the `port/v1.1.0` head after these commits; the v1.3.0 rebase shifted some upstream line numbers.

## Commits not ported

| Commit | Reason |
|---|---|
| d59cbfe8, e3c07bef | `dev_enterprise` license-check bypass. Not ported: it violates the Stalwart Enterprise License. |
| 8f4e4cf5, 88e9900b | Anthropic OAuth PKCE and LLM spam classification. Not ported for now. Upstream has its own AI layer and AI spam classifier in SEL-licensed code (`crates/common/src/enterprise/ai/`). See "Claude OAuth on the upstream AI layer" below. |
| dc2481df | Clippy and deprecation cleanup. Nothing to port. `cargo check`/`clippy` of utils, common, smtp and jmap on v1.1.0 show no deprecation warnings. The deprecated calls it replaced (`set_tos`, `from_rsa_pem`, ...) are gone. The remaining clippy warnings are style lints in code we did not touch (`trc` bitsets, `jmap` telemetry, `calcard`). |

## Security fixes (78b7bea1, e860f2eb, ee4698b5)

| # | Fix | Status | Evidence (v1.1.0) | Commit |
|---|---|---|---|---|
| 1 | LLM API client must not follow redirects | **c** | `crates/common/src/enterprise/ai/config.rs:231` built the AI client with reqwest's default policy (follows up to 10 redirects). reqwest 0.13.5 `redirect.rs:239-252` strips only `Authorization`/`Cookie` on a cross-host redirect, so `x-api-key` (`config.rs:152`), `x-goog-api-key`, Azure `api-key` and custom headers, plus 307/308 bodies (the email being classified), went to the new host. | `7483428f` |
| 1b | Anthropic OAuth token client must not follow redirects | **b** | There is no Claude OAuth token client upstream (it came from 8f4e4cf5). | - |
| 2 | IdBimap: `Send`/`Sync` bounds | **c** | `crates/utils/src/bimap.rs` unchanged from 0.15.5: `Rc<T>` with `unsafe impl Send/Sync` for any `T`. The type has no users in the workspace, so the risk is latent. | `2ac61d58` |
| 2b | IdBimap: `by_id` lookup never hits | **c** | Reproduced on v1.1.0: a new unit test `bimap::tests::lookups` failed (`by_id(7)` returned `None`) before the fix and passes after it. | `2ac61d58` |
| 3 | `/api/store/uids` and `/api/store/quota` had no permission check | **a** | The REST endpoints are gone. They are now `x:Task` `AccountMaintenance` (`recalculateImapUid`, `recalculateQuota`, `crates/services/src/task_manager/tasks/maintenance.rs:428-431`). `task_set` checks `task.permission()` on every create, update and destroy (`crates/jmap/src/registry/mapping/task.rs:75,190,280`; MIR CFG: block B4 at :75 dominates every create path). The permission is `TaskAccountMaintenance` (`crates/registry/src/utils/task.rs:123`), which only the superuser role gets by default (`crates/common/src/auth/permissions.rs:367-368`, `task*` falls into the superuser-only branch). Residual risk: `task_set` does not scope `accountId` to the caller's tenant. This only matters if a server admin grants `taskAccountMaintenance` to a tenant. | - |
| 4 | Undelete: tenant scoping and arbitrary blob restore | **a** | The REST undelete API is gone. It is now `x:ArchivedItem/set`. Items are filtered to the request account unless the caller has `Impersonate` (`crates/jmap/src/registry/mapping/archived_item.rs:104,198,263`; `crates/jmap/src/registry/set.rs:774-775`). Tenant members never get `Impersonate` (`permissions.rs:99`, `set.rs:420`). The account must also pass `assert_is_member` (`crates/jmap/src/api/request.rs:632`). The restore task takes the blob from the stored item, not from the client (`archived_item.rs:168-175`). Clients cannot create `RestoreArchivedItem` tasks (`task.rs:116`). | - |
| 5 | Tenant admin resets the shared spam classifier | **a** | Training, reset and retrain are now `x:Task` `SpamFilterMaintenance`, gated by `TaskSpamFilterMaintenance` (`registry/src/utils/task.rs:125`, `task.rs:75`). The classifier settings are the `SpamClassifier` singleton (`sysSpamClassifier*`). Both permissions are superuser-only by default (`permissions.rs:367-368`). | - |
| 6 | Tenant admin pauses the shared queue | **a** | Now `x:Action` `PauseMtaQueue` (`crates/jmap/src/registry/mapping/action.rs:155`), gated by `ActionPauseMtaQueue` (`action.rs:69`, `registry/src/utils/task.rs:218`), which is superuser-only by default (`permissions.rs:367-368`). | - |
| 7 | DMARC/TLS report domain matched by suffix (`example.com` matched `badexample.com`) | **b** | `IncomingReport::has_domain` with `ends_with` is gone. Reports get one `member_tenant_id` from an exact domain lookup (`crates/smtp/src/reporting/analysis.rs:312,345,378,412-437`; ambiguous reports get no tenant). get, query and destroy filter on it (`crates/jmap/src/registry/mapping/report.rs:138,201,255,286`). The queue's `has_domain` uses exact equality (`crates/smtp/src/queue/spool.rs:1196`). | - |
| 8 | SSRF: JMAP PushSubscription URL | **a** | Validated with `OutboundPolicy::PublicOnly` (`crates/jmap/src/push/set.rs:426-427`). Delivery uses an `OutboundClient` with a public-only DNS resolver and same-organization redirects only, each checked again (`crates/services/src/state_manager/http.rs:260-264`; `crates/utils/src/outbound.rs:91,134,250`). | - |
| 9 | SSRF: domain/tenant logo fetch | **a** | `download_logo` uses `OutboundClient` (`crates/common/src/enterprise/logo.rs:152-158`). The policy is `PublicOnly` for tenant-owned domains and tenant logos (`crates/common/src/enterprise/mod.rs:319,333`), and `Trusted` only for objects saved by a server admin. URLs are checked on save (`crates/jmap/src/registry/set.rs:438`, `mapping/domain.rs:49-56`). Redirect hops are checked again (`outbound.rs:134`). The media type must be in an image allowlist (`logo.rs:201`). | - |
| 10 | Claude OAuth token sent only to api.anthropic.com | **b** | There is no OAuth token upstream. Upstream AI models use a static per-model API key (`ai/config.rs:331`). | - |
| 11 | Proxy trust: client IP taken from the client-controlled leftmost hop | **a** (residual) | `RemoteIpSource::resolve` takes the Nth entry from the right, with N = configured `forwardedHops` (`crates/common/src/network/forwarded.rs:51-71`; `config/network.rs:511`; used at `crates/http/src/request.rs:934`). Loopback claims are rejected (`forwarded.rs:122`). Residual risk: there is no peer allowlist (the fork's `http.trusted-proxies`). With `clientIpSource` set to `xForwardedFor`/`forwarded`, a client that reaches the listener directly can set its own IP. Keep that listener reachable only from the proxy. A peer allowlist would need a new `Http` registry field, so it was not ported. | - |
| 12 | Tenant can add a domain it does not own (e.g. gmail.com) | **c** | `validate_domain` (`crates/jmap/src/registry/mapping/domain.rs:38`) only checked name conflicts and ACME names. Tenant admins hold `sysDomain*` by default (`permissions.rs:349`). The tenant then got local delivery of mail to that domain from other tenants' users, plus `assign_tenants` (`crates/smtp/src/queue/tenant.rs:21`) and report scoping for it. Fix: a tenant admin's new name or alias must publish TXT `_stalwart-verification.<name>` = `stalwart-tenant=<tenant name>`. Public suffixes are refused (`domain.rs:153,275`). | `ecb65631` |
| 13 | Per-recipient queue scoping for tenants | **c** (partly upstream) | v1.1.0 scopes queued messages per message only. `tenant_ids` holds every tenant of the return path or of any recipient (`queue/tenant.rs:21-58`). `queued_message_set`/`_get` gate only on `has_tenant`, then expose and act on all recipients. MIR CFG before the fix: update B8 (`has_tenant`) goes straight to B10 `map_message` with every recipient. Destroy B77 (`has_tenant`) goes straight to B79 `remove_registry` of the whole message. So a recipient-only tenant saw other tenants' (Bcc) recipients and could cancel their delivery or delete the message. Fix: `tenant_recipients` (`queue/tenant.rs:63,84,100`). A tenant has full control only of messages it sent (authenticated return path in its domains). Otherwise get hides other recipients (`queued_message.rs:421`), update changes only its recipients and not `envId`/`priority` (`:91-132`), and destroy cancels only its pending recipients (`:310`). | `32a908cb` |
| 14 | LLM spam prompt fencing and Anthropic token refresh locking | **b** | This code came from 8f4e4cf5 and was not ported. Upstream's classifier already sends the email as JSON between `<email>` tags and marks it untrusted (`ai/verdict.rs:117,223`). | - |
| 15 | smtp unit tests did not compile (`mail-auth` `test` feature) | **b** | v1.1.0 moved unit tests to an external `stalwart-tests` tree (`#[cfg(all(test, stalwart_tests))]`). The in-repo `cargo test --lib` for smtp, jmap and common runs 0 tests. | - |

### Notes on the ported fixes

- Gates run: `cargo +rustc-master check` for utils, common, smtp and jmap (with and without `enterprise`); clippy on the same crates (no new warnings); `cargo test --lib` for utils (1 test, passes), common, smtp and jmap (0 in-repo tests); rustfmt check with the default config.
- Fixes 1, 12 and 13 change code under `LicenseRef-SEL` snippets. They only run with a valid Enterprise license.
- Fix 12 adds a requirement for tenant admins only. Before a tenant admin adds `example.org` (as a name, a rename or an alias), DNS must contain:
  `_stalwart-verification.example.org. TXT "stalwart-tenant=<tenant name>"`.
  The TXT value must be the only record at that name (mail-auth joins TXT strings with no separator). Existing tenant domains are not checked again.
- Fix 13 resolves "sent by the tenant" the same way `assign_tenants` does: the return path counts only for authenticated mail, and domains are looked up when the request runs. A recipient-only tenant can still download the message body (`crates/jmap/src/blob/download.rs:316,336`), because the message was addressed to it. Its query filters (`text`, `to`) still match other tenants' recipients, as before.

## Carried forward after decision (follow-up request)

After the first pass, the parent asked for two more groups. Outcome:

### Group A: `dev_enterprise` license bypass (d59cbfe8, e3c07bef): not ported

The Stalwart Enterprise License forbids this, also for personal builds:

- §3.2: "Licensee is required to use valid License Keys issued by Licensor to run the Software, including any modified versions. Any attempts to bypass the License Key requirement is a violation of this Agreement."
- §4.3: "Licensee is strictly prohibited from altering, removing, or in any way tampering with the License Key validation system within the Software."
- §4.5 lets you copy the source for development and testing without a subscription. It does not allow removing the key check.

Options: ask Stalwart Labs for a trial or development key (support.stalw.art, hello@stalw.art), or run without the Enterprise features.

### Group B: Claude subscription OAuth (8f4e4cf5, 88e9900b and the related hardening): not ported

The fork signs in with Claude Code's OAuth client (`9d1c250a-e61b-44d9-88ed-5944d1962f5e`, scope `user:sessions:claude_code`). It then routes the mail server's inference through a Claude Free, Pro or Max subscription. Anthropic's terms, revised in February 2026, do not allow subscription OAuth tokens in third-party tools. Anthropic has blocked this server-side since April 2026, so it would also stop working.

Upstream already supports Anthropic with a Console API key: `AiModel::Anthropic`, `x-api-key`, `ai/config.rs:152`. The redirect fix in `7483428f` covers it. Use an API key for the spam classifier.

### Group B: LLM spam classifier hardening (e860f2eb): status **a**, already upstream

| Fork protection | Upstream v1.1.0 equivalent |
|---|---|
| Subject and body fenced in nonce-tagged untrusted delimiters | The email is serialized as JSON between `<email>` and `</email>`. Every `<` is escaped to `\u003c` (`ai/verdict.rs:117-119,279-286`), so the content cannot close the fence. The system prompt marks it as untrusted (`ai/verdict.rs:221-224`). |
| Body capped at 8000 chars | Capped at `maxInputChars` characters, default 6000, cut on a character boundary (`spam-filter/src/analysis/ai/facts.rs:418-426,514`; `registry/src/schema/structs_impl.rs:63506`). |
| Multibyte-safe explanation length | `truncate_reason` uses `floor_char_boundary(MAX_REASON_LEN)` (`ai/verdict.rs:653-656`). |

### Other items in the request

- `x:Action` variants (`AnthropicOAuth*`, `AiModelTest`): not added. The OAuth actions fall with Group B. `AiModelTest` alone would mean adding an action to the generated registry schema. That can be a separate change if wanted.
- The fork's 37 unit tests cover the OAuth PKCE flow, the token store and the fork's own LLM request and response code. None of that code is on this branch, so they do not apply. The three `dev_enterprise` tests fall with Group A.

## Rebase onto v1.3.0 (2026-12-15)

`port/v1.1.0` was rebased onto tag `v1.3.0` (upstream/main, 9 commits past v1.1.0: ACME ECDSA P-384 keys, DNS-record publishing on `mailExchangers`/`publishRecords` changes, an IMAP `COPY`/`MOVE` race fix, an IMAP fix for concurrent sessions, version bumps) and renamed `port/v1.3.0`. Pre-rebase backup branch: `backup/port-v1.1.0-pre-v1.3`.

- `7483428f` (AI redirect policy) and `2ac61d58` (IdBimap) applied clean: upstream did not touch `enterprise/ai/config.rs`, `bimap.rs` or `queued_message.rs` between v1.1.0 and v1.3.0.
- `ecb65631` (tenant domain verification): one textual conflict in the `use` block of `crates/jmap/src/registry/mapping/domain.rs` (upstream added `sync::Arc` and the new `outbound` types). Resolved by keeping upstream's imports plus the enterprise `Tenant` import. The verification logic applied clean: upstream's v1.3.0 refactor moved logo validation out of `validate_domain` and dropped its `outbound_policy` parameter, which `verify_tenant_domain` never used.
- `32a908cb` (per-recipient queue scoping): auto-merged. Upstream v1.3.0 rewrote `assign_tenants` to store a single owner tenant (`owner_tenant()`: the authenticated return path's tenant, else the tenant shared by all recipients), so `tenant_ids` now holds 0 or 1 entries instead of every recipient tenant. The fork's `tenant_recipients` helpers and the get/update/destroy scoping in `queued_message.rs` sit behind the same `has_tenant` gates as before. A recipient-only tenant now fails `has_tenant` entirely under the owner model, which is stricter than the fork's hiding, and the fork code stays correct for the owner path (`tenant_recipients` returns `None` for the sender, `Some(flags)` otherwise).

Gates after the rebase: `cargo check --locked -p stalwart` (default features: rocks, enterprise, keep, exchange) passes; `cargo check --locked -p jmap -p smtp -p common -p utils` (no enterprise) passes; `cargo test --locked -p utils --lib` passes (bimap lookup test); `cargo clippy` reports no warnings in the five touched files. `rustfmt --check` flags formatting drift in pristine upstream v1.3.0 files too (local rustfmt is newer than upstream's), so the touched files keep upstream's own style and were not reformatted.
