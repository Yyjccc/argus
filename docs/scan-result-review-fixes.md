# Bounded HTTP follow-up and sentinel result review

## Scope

This document records the HTTP probing and Sentinel review behavior in the integration branch. It contains synthetic evidence only. Historical records remain in the database; probe behavior applies to newly deployed Scanner/Agent builds and review behavior to newly deployed Server builds.

## HTTP probing

Normal homepage probes now follow HTTP redirect responses synchronously through `ProbeSession`, emitting the original response and the destination separately. Each redirect keeps its Location evidence. Only the same scheme/hostname/effective port, the existing default HTTP-to-HTTPS upgrade, or an explicit same-port HTTP-to-HTTPS redirect is eligible. External destinations remain evidence, not new targets; new ports, URL credentials and unsupported schemes are rejected. The native redirect follower is not used by this path, so no intermediate response is lost.

Redirects, script jumps and protocol correction share the original timeout, cancellation and URL visit set. At most eight follow-ups are admitted per original input; at most one same-port protocol correction is admitted. Each runner keeps its existing retry and response-size limits. Favicon work is optional: it runs only for successful responses, on a cloned request, at the original endpoint, with at most one second or one quarter of the remaining input deadline (whichever is smaller). It cannot mutate the primary URL, fetch cross-origin icons or consume the entire remaining deadline and erase an otherwise usable response. This is a locally reproduced budget-starvation factor, not proof that every recorded HTTP timeout had that cause. The original target budget is not raised.

A bare 400/403 or generic timeout is not evidence of the wrong scheme. Only explicit plaintext-to-TLS response wording or an explicit TLS-to-plaintext transport error triggers correction. Hostname, path, query and destination port are preserved, keeping Host and TLS SNI aligned. Transport errors are never emitted as status-zero Web assets.

The HTTP probe phase omits a 400 result when the other scheme returns a different HTTP status for the same hostname, path and query. The comparison pairs responses on the same port or on the standard HTTP 80 and HTTPS 443 ports. Standalone 400 responses and pairs where both responses are 400 remain in the results.

## Sentinel review

The existing detect -> AI decide -> execute path is reused, rather than adding a second site or policy engine. Two matching ports can now form a candidate; evidence is collected even when a fingerprint exists. When AI is configured it reviews candidates before deterministic rules can act. An unavailable model leaves candidates pending with an explanatory reason; no assets change as an outage fallback.

Raw endpoint records are retained. The existing canonical-target / duplicate-observation mechanism excludes reviewed duplicate observations from trusted Web counts without deleting port evidence. Automatic duplicate handling requires successful non-error application responses, matching full-body hashes and corroborating TLS certificate evidence. A shared certificate, favicon, normalized preview, generic error page or a model assertion alone is insufficient. The representative must be a detector-supplied candidate in the same tenant/project. Cross-domain candidates still require the existing shared frontend/resolution scope; this is not arbitrary Internet-wide site matching.

Identical errors can still be quarantined as catch-all observations, not merged into a confirmed application. Successful normalized-only or near-match candidates remain suggestions. Existing RBAC, audit, confidence thresholds and human/auto-execute gates for bounded retry actions are retained. AI may recommend existing in-scope retries but cannot widen targets, ports, concurrency or authorization. No new autonomous policy expansion is introduced.

## Small samples and failure attribution

The default minimum is ten completed samples **per task, tenant, project and agent**, excluding canceled/nonterminal work; the deployed `DONE` status is included as success. Failure reasons distinguish explicit 429/block evidence, connection failures, scanner/lifecycle failures and unknown causes. Compiler/configuration errors, cancellation, heartbeat/lease issues and attempt budgets do not count as network failures. Unknown failures also do not support a ban.

A high aggregate failure ratio is only a candidate: at least ten usable network/success samples and the configured ratio are needed, plus two explicit rate-limit/block samples, or at least three connection failures and a sufficiently populated same-agent preceding-window baseline worsening by 0.3. Missing evidence/baselines are logged as insufficient, not a ban. Events remain pending for review; cooldown deduplication is per agent for task-scoped signals. The reported 2/3 case produces no incident even if those failures contain a 429.

## Verification and rollout

New probe behavior requires rebuilding/deploying scanner/agent components; sentinel behavior requires a server rebuild. Existing completed evidence is not retroactively re-probed. Full domain lineage reconstruction, historical dedup backfill, arbitrary cross-IP/CDN grouping and autonomous omission-driven policy changes are separate work.

Local verification covered Firefox-driven profile browsing, grouped members and port search; project XLSX export and import, invalid-file rejection and new-project import; and a loopback CLI probe that persisted one usable 200 result without a paired 400. A manually fixed vulnerability was changed to open before the workbook update was corrected; repeating the same import preserved fixed afterward. A synthetic database was initialized at 610 and a separate 607 baseline was upgraded through 608–610 with the repository migration script, preserving the seeded asset and candidate.

Rollback requires restoring the affected application and scanner/agent builds, with database rollback according to the migration runbook. Before deployment run the focused tests plus the broader repository validation matrix. These checks are concrete evidence for the listed paths, not a guarantee that all edge cases are bug-free.

## XLSX import disposition

Workbook import retains the status of an existing vulnerability in the destination project, including fixed and ignored states, while new findings use the status supplied by the workbook. This avoids changing an operator's review decision when importing updated scan evidence.

Offline regression cases were distilled from the read-only, sanitized ECS export sampled on 2026-11-24. No customer URLs, task IDs, raw bodies, credentials or full export were added to tests. The observed 400 samples lacked Host/SNI/TLS-error/body evidence and therefore must not trigger speculative scheme correction. Same-port HTTP-to-HTTPS 302s are explicit protocol evidence, while changed-host/port destinations remain evidence-only. Stored title hashes, certificate-subject DN hashes and observation hashes are not body hashes or certificate fingerprints.

The reported small window contained heartbeat-expired attempts and a separate successful `DONE` attempt, not confirmed HTTP blocking. Regression cases cover both this exact failure category and HTTP phase-budget exhaustion. Repeated detector log ticks are not evidence of multiple inserted incidents. Existing canceled tasks remain canceled; no replay sends customer requests.
