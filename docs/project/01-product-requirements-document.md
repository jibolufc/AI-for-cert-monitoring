# Product Requirements Document

## 1. Document control

| Field | Value |
|---|---|
| Product | AI-assisted Cryptographic Control Plane |
| Product version | 0.9.1 reference implementation |
| Document status | Baseline for review; proposed hardening addendum in Section 15 |
| Date | 2026-10-11 (original baseline); 2026-12-20 (proposed addendum) |
| Product owner | To be assigned |
| Technical owner | Repository owner |
| Implementation status | Milestones 1-6 implemented locally; Milestones 7-9 safe reference foundations; reproducible external-review findings D1-D4 remediated; external gates and D5-D6 open |

## 2. Product statement

The product is an evidence-backed cryptographic discovery and PQC migration
control plane. It collects bounded observations, normalises them into portable
contracts, creates a cryptographic inventory, classifies exposure using
deterministic policy, and will govern migration work through accountable human
decisions and verifiable completion evidence.

Certificate monitoring is the first sensor and reference vertical slice. It is
not the final product boundary.

## 3. Problem

PQC migration is not only an algorithm-replacement exercise. Organisations
need to know:

- where cryptography is used;
- which function each primitive performs;
- which assets, services, owners, data, suppliers, and relying parties depend
  on it;
- how reliable each observation is and what it does not prove;
- which systems require earlier action because protected data must remain
  confidential for a long period;
- whether products and protocols support an approved target state;
- how changes are approved, verified, rolled back, and evidenced.

Without those controls, an organisation can produce an inventory yet still be
unable to prioritise or prove a migration.

## 4. Standards context

The design uses the functional distinction established by the final NIST PQC
standards:

- FIPS 203 specifies ML-KEM for key establishment:
  <https://csrc.nist.gov/pubs/fips/203/final>
- FIPS 204 specifies ML-DSA for digital signatures:
  <https://csrc.nist.gov/pubs/fips/204/final>
- FIPS 205 specifies SLH-DSA for digital signatures:
  <https://csrc.nist.gov/pubs/fips/205/final>

NIST's PQC programme states that organisations should identify vulnerable
algorithm use and begin migration planning:
<https://csrc.nist.gov/projects/post-quantum-cryptography>

NIST IR 8547 is transition guidance and remains identified as an initial public
draft at this document date. Its proposed dates must therefore be treated as
planning inputs, not silently converted into universal legal deadlines:
<https://csrc.nist.gov/pubs/ir/8547/ipd>

## 5. Users and stakeholders

| Persona | Need |
|---|---|
| Cryptography or PKI lead | Evidence of algorithms, certificates, protocols, trust relationships, and migration state |
| Security architect | Dependency and target-state views with explicit assumptions |
| Asset or service owner | Assigned, understandable migration work and acceptance criteria |
| Risk and compliance reviewer | Traceable decisions, exceptions, approvals, evidence, and coverage gaps |
| SOC analyst | Actionable certificate anomalies with source evidence and playbooks |
| Platform or application engineer | Implementation-specific compatibility requirements and test results |
| Executive sponsor | Exposure, coverage, blockers, forecast, and residual-risk reporting |
| Auditor or independent reviewer | Immutable provenance, change history, control evidence, and reproducibility |

## 6. Goals

1. Build an evidence-backed, continuously reconcilable cryptographic inventory.
2. Preserve the distinction between observed fact, inference, recommendation,
   approval, execution, and verified outcome.
3. Prioritise PQC work using cryptographic exposure, data lifetime, business
   criticality, dependency, supplier, and readiness evidence.
4. Manage migration waves, blockers, exceptions, approvals, rollback criteria,
   and verification evidence.
5. Make coverage and unknowns visible rather than treating missing evidence as
   safety.
6. Keep AI advisory and bounded; deterministic policy and accountable humans
   retain authority for material decisions.

## 7. Non-goals

The current product is not:

- a certificate authority, KMS, HSM, secret manager, or trust store;
- an autonomous certificate or key lifecycle executor;
- a vulnerability scanner authorised to probe arbitrary networks;
- proof that any real organisation is quantum-safe;
- a replacement for protocol-specific interoperability testing;
- a compliance certification engine;
- a guarantee that every cryptographic use can be discovered automatically.

## 8. Product scope by capability

| Capability | Current state | Target state |
|---|---|---|
| Canonical certificate observations | Implemented | Multiple authenticated collectors |
| Schema and domain validation | Implemented | Contract compatibility and producer conformance programme |
| Certificate anomaly detection | Implemented | Governed rule catalogue and production SIEM delivery |
| Replay-safe fixture intake | Implemented | Distributed, authenticated intake with transactional delivery |
| Cryptographic inventory | Partially implemented | Multi-source CBOM with reconciliation and lineage |
| PQC exposure assessment | Partially implemented | Policy-versioned portfolio prioritisation |
| Real X.509 parsing | Implemented for controlled files | Sandboxed production parsing and chain verification |
| TLS evidence | Implemented for loopback lab | Authorised scoped collectors with protocol evidence |
| Dependency graph | Partially implemented with fictional catalogue | Reconciled service, protocol, supplier, and relying-party graph |
| Migration workflow | Partially implemented as local deterministic workflow | Durable waves, tasks, approvals, exceptions, rollback, verification |
| AI assistance | Deterministic explanation only | Evidence-grounded recommendation with evaluation and guardrails |
| Execution | Out of scope now | Optional isolated executor after governance gates |

## 9. Functional requirements

### Discovery and evidence

- **FR-001:** Accept only versioned, validated observation contracts.
- **FR-002:** Preserve source identity, collection time, payload digest,
  verification state, evidence level, and cursor where applicable.
- **FR-003:** Reject replay conflicts where a source identity is reused with
  different content.
- **FR-004:** Parse X.509 evidence to derive, not merely accept, algorithm and
  certificate properties.
- **FR-005:** Keep certificate, transport, code, key-store, and configuration
  observations distinct until correlation is supported by evidence.
- **FR-006:** Attach explicit scope and coverage limitations to inventory data.
- **FR-007:** Support future collectors for CT, TLS, cloud certificate managers,
  private PKI, KMS/HSM, code/configuration, and supplier evidence.

### Inventory and assessment

- **FR-010:** Create stable inventory records linked to their observations.
- **FR-011:** Represent cryptographic function separately from algorithm name.
- **FR-012:** Classify RSA, elliptic-curve, and finite-field public-key evidence
  as quantum-vulnerable for PQC planning.
- **FR-013:** Treat ML-KEM, ML-DSA, SLH-DSA, and hybrid labels as candidates
  requiring deployment and interoperability verification.
- **FR-014:** Preserve unknown values and prevent them from becoming safe
  defaults.
- **FR-015:** Block final migration priority when required business context is
  missing.
- **FR-016:** Correlate assets, services, owners, data lifetime, suppliers,
  dependencies, and cryptographic uses in the target product.

### Migration management

- **FR-020:** Define an approved target state per cryptographic function and
  protocol, not one universal replacement algorithm.
- **FR-021:** Group work into migration waves based on exposure, urgency,
  dependency order, readiness, and change risk.
- **FR-022:** Record owner, accountable approver, planned dates, blockers,
  dependencies, rollback criteria, and verification criteria.
- **FR-023:** Manage time-bounded exceptions with rationale, compensating
  controls, expiry, and named approval.
- **FR-024:** Require pre-change approval and post-change verification evidence
  for material migrations.
- **FR-025:** Reconcile post-change discovery against the approved target and
  detect regression.
- **FR-026:** Report coverage separately from migration completion.

### Detection and assistance

- **FR-030:** Evaluate security-critical detections and priority gates using
  deterministic, versioned policy.
- **FR-031:** Produce explanations linked to evidence and policy versions.
- **FR-032:** Prevent an AI component from silently changing evidence, severity,
  approval, or execution state.
- **FR-033:** Route alerts and workflow events to controlled downstream systems
  with delivery evidence in the target product.

## 10. Non-functional requirements

- **NFR-001 Security:** Fail closed for invalid contracts and unsupported
  evidence claims.
- **NFR-002 Auditability:** Every material conclusion must identify its input
  evidence, rule or model version, and decision actor.
- **NFR-003 Privacy:** Minimise, classify, redact, encrypt, and retain sensitive
  infrastructure metadata according to policy.
- **NFR-004 Availability:** The future service must define recovery objectives,
  backpressure, retry, and degradation modes before production use.
- **NFR-005 Isolation:** Collection, analysis, approval, and execution must have
  separate trust and privilege boundaries.
- **NFR-006 Portability:** External contracts use versioned JSON Schema; core
  decisions must not depend on a single vendor's data model.
- **NFR-007 Explainability:** Assessment outcomes must be reproducible without
  access to an LLM.
- **NFR-008 Testability:** Each mandatory requirement needs an objective
  acceptance test or an explicitly recorded evidence gap.
- **NFR-009 Scalability:** The target architecture must partition by tenant and
  source and support asynchronous processing; SQLite is not the scale design.
- **NFR-010 Accessibility:** Human workflows and reports must be usable without
  requiring cryptography-specialist knowledge for every field.

## 11. Success measures

The measures must never combine coverage and migration into one misleading
percentage.

| Measure | Definition |
|---|---|
| Discovery coverage | In-scope assets with at least one current observation divided by known in-scope assets |
| Context completeness | Inventory records with required owner, service, criticality, classification, and lifetime fields |
| Evidence maturity | Distribution of records by evidence level and verification state |
| Exposure backlog | In-scope quantum-vulnerable uses not yet assigned to an approved wave |
| Dependency readiness | Migration items whose blocking dependencies have an accepted target and tested path |
| Migration verified | Items with approved change, required tests, post-change evidence, and no unresolved regression |
| Exception health | Active, expired, and overdue exceptions by owner and risk |
| Detection quality | Validated true/false positive rates by rule and evidence source |

No production target is set until an authorised pilot establishes the asset
denominator, data quality, operating model, and acceptable error rates.

## 12. Acceptance criteria for the current reference release

1. All published example payloads conform to their schemas.
2. Invalid or unexpected event fields fail closed.
3. DNS matching is normalised and restricted to label boundaries.
4. Alert identifiers and PQC assessments are deterministic.
5. Fixture replay is idempotent and changed-content conflicts fail closed.
6. Source evidence, provenance, inventory, and assessment are linked.
7. Unknown algorithm evidence is never labelled quantum-resistant.
8. Generated X.509 certificates are parsed for RSA/ECDSA properties.
9. The lab TLS probe refuses non-loopback targets.
10. Transport evidence does not invent negotiated key establishment.
11. Fixtures and generated evidence cannot claim production assurance.
12. The complete automated test suite passes on the supported Python versions.
13. Catalogue identities, ownership, scope, and dependency graph validate.
14. Missing evidence, stale evidence, unsupported targets, and blocked hard
    dependencies remain explicit blockers.
15. Migration decisions bind to an exact work-item version and prevent
    requester self-approval.
16. Exceptions are separate, time bounded, and include compensating controls.
17. `verified` requires independent pre-change/post-change evidence and every
    approved criterion to pass.
18. Discovery coverage and migration completion are reported separately.
19. Reconciliation retains every source record and labels contradictory states.
20. Sanitisation and bundle signing do not increase evidence maturity.
21. Offline import detects altered names, sizes, hashes, manifests, or signatures.
22. Pilot measurement requires current, independent, read-only authorisation and
    rejects records outside its asset denominator.
23. Tenant workflow access, approval role, separation of duties, and expected
    object version are enforced before state change.
24. Audit and outbox records are committed with the workflow transition.
25. Integration records remain approval-required proposals with no execution
    authority, and mutating cryptographic operations are rejected.
26. The reference release reports production gates as open.

## 13. Dependencies and assumptions

- Python 3.11 or later.
- Pinned `jsonschema[format-nongpl]` and `cryptography` dependencies.
- The current repository operates locally and has no production credentials.
- Future production use assumes legal authorisation, collector identity,
  authoritative scope, secure hosting, operational ownership, and incident
  response.

## 14. Open product decisions

1. First authorised pilot source and accountable data owner.
2. Tenant and identity model.
3. Authoritative asset and ownership sources.
4. Workflow system of record and separation-of-duties model.
5. Policy ownership and exception authority.
6. Evidence retention, residency, and redaction rules.
7. Deployment model and service-level objectives.
8. Whether execution will remain external or use an isolated adapter.

## 15. Engineering hardening and assurance-integrity assessment (proposed)

**Review date:** 2026-12-20  
**Reviewed repository baseline:** `1f6f8e651f1fae9081153ea397fc1bd89cc8cb64`  
**Product baseline:** 0.9.1 (unchanged). Next proposed release: 0.9.2.  
**Status:** Planning only; subject to product-owner review. No implementation,
release, deployment, or gate approval is represented by this addendum.

### 15.1 Assessment and disposition

The existing architecture is a strong foundation for an evidence-driven
cryptographic assurance and governance control plane, not just certificate
monitoring. Documented trust boundaries, deterministic policy, evidence maturity,
schema validation, and negative-test coverage should be preserved. The principal
next challenge is demonstrating repeatable, auditable delivery and operational
assurance. This is a documentation/configuration review, not a fresh code audit,
penetration test, complete configuration inventory, independent review, or
measurement of test coverage. Tests were not rerun for this addendum.

| Review topic | Verified baseline or limitation | Treatment |
|---|---|---|
| CI/CD | [CI workflow](../../.github/workflows/ci.yml) already runs Python 3.11–3.13 tests and CLI smoke checks, Rust formatting/Clippy, locked Rust tests/build, and the key-exchange adapter smoke test. Workflow run status and protected-branch enforcement were not verified. | Extend and prove CI; do not recreate it. EH-01 |
| Dependency versions | [Package metadata](../../pyproject.toml) pins cryptography 50.0.2 and jsonschema 4.26.0. Exact direct pins alone are not a transitive lock or patch-update process. | Preserve reproducibility; introduce reviewed updates and validated locks. EH-02 |
| Code quality | Rust checks are present in CI; no Python lint/type-check settings appear in the reviewed package metadata or CI workflow. | Verify other configs, then define scoped Python checks. EH-04 |
| Security scanning | The reviewed CI workflow has no explicit vulnerability, secret, or static-security scan. The conventional Dependabot config path was not found; other mechanisms have not been exhaustively checked. | Baseline existing coverage and add missing controls. EH-03 |
| Evidence integrity | Signed offline manifests, provenance and anti-inflation checks are documented reference controls; a signature is not evidence of source authority. | Extend verification and release provenance without duplicating reference controls. EH-05, EH-06 |
| Error handling and adverse inputs | Reference tests document fail-closed behaviour. Full code paths and resource limits have not been audited in this review. | Expand bounded adversarial and regression scenarios. EH-08 |
| Observability | JSONL is the documented development evidence sink, not proof of service health. | Separate assurance evidence, telemetry and security audit; preserve JSONL compatibility. EH-10 |
| Documentation | PRD, HLD, LLD, V&V, threat model and roadmap already exist. | Close specific operational, CLI, contributor and release-evidence documentation gaps. EH-11 |
| External findings | The findings register records D1–D4 as locally remediated, D5 (policy consolidation) and D6 (standards governance) as open. | Reproduce D1–D4 and retain D5/D6 as open until evidence is accepted. EH-07, EH-12 |
| Pilot and independent validation | Existing G3 readiness is synthetic-only and non-authorising. No real-pilot authority or independent operational validation is established by this review. | Produce evidence gap report, not a G3 approval. EH-13 |

The repository's current evidence taxonomy and existing FR/NFR identifiers remain
authoritative. The EH identifiers below are **proposed planned engineering and
assurance deliverables**, supplemental to Sections 9–12. They must be
reconciled against the actual repository before implementation; existing controls
are to be reused and gaps closed rather than duplicated. P1 = prerequisite or
high assurance risk; P2 = supporting maturity work. Owners are roles to be
assigned, not assertions of staffing.

### 15.2 Planned work and objective acceptance evidence

| ID / priority | Deliverable and accountable role | Acceptance evidence / related requirements |
|---|---|---|
| EH-01 / P1 | Engineering: harden the existing CI release gate. Preserve supported Python and Rust regressions; use least-privilege jobs, pinned actions, no production secrets, and enforce reviewed checks before merge/release. | Clean runs across Python 3.11–3.13 plus Rust locked build/lint/loopback smoke; artifact records with commit, environment, counts and failures; deliberate failed check blocks merge/release; branch rules verified. NFR-008; G3-C07 |
| EH-02 / P1 | Engineering/security: controlled dependency lifecycle. Use compatible declared ranges only if justified; reproducible, platform-appropriate pinned and hash-verified Python resolution including transitive/build dependencies for validated builds, and preserve Rust lock discipline. Automate reviewed patch proposals; never silently float validated releases. | Clean rebuild using documented lock/provenance; dependency update PR exercises regression/security checks; tampered or unexpected dependency rejected; documented emergency patch and rollback process. NFR-002, NFR-008 |
| EH-03 / P1 | Engineering/security: dependency, secret and static security scanning including Python/Rust and build dependencies, plus IaC/container scanning if relevant. Establish Dependabot or equivalent reviewed updates; no unresolved critical/high applicable findings without documented accountable, time-bound disposition. | Scan reports tied to commit and scope; test fixture demonstrates blocking finding; triage owner, remediation/exception expiry and recheck recorded; no raw secrets in outputs. NFR-001, NFR-003, NFR-008 |
| EH-04 / P2 | Engineering: establish a Python lint/format/type-check baseline (e.g. Ruff and mypy, avoiding redundant formatters), alongside existing Rust checks. | Documented configuration and clean scoped checks; intentional violations fail CI; existing debt explicitly tracked rather than broadly suppressed. NFR-008 |
| EH-05 / P1 | Engineering/security: release SBOM and build/artifact provenance. Produce machine-readable software-component SBOM distinct from cryptographic inventory/CBOM; bind artifact digests to exact source, toolchain, dependency lock, tests, schemas and reviewed release. Sign release manifest/artifacts with an approved release identity and verification method before pilot distribution. | SBOM inventory covers shipped/transitive components with documented scope; independent local verification procedure succeeds for authentic artifacts and rejects altered artifacts or untrusted signatures; signing authority and rollback documented. NFR-002, NFR-008; G3-C07 |
| EH-06 / P1 | Security/cryptography: strengthen evidence integrity, trusted signer/source separation, replay and provenance verification; preserve original evidence level and conflict lineage. Extend existing signed-bundle controls, not a replacement format without justification. | Negative tests for altered payload/manifests, replay/conflicting source, revoked or untrusted signer where applicable, cross-tenant data and attempted evidence inflation; hash/signature success never upgrades evidence or grants collection authority. FR-002, FR-003, FR-006, NFR-001–003, NFR-005 |
| EH-07 / P1 | Cryptography/policy owner: resolve D5 via a unified, deterministic versioned policy model, with approvable effective dates, identity/digest, historical reproduction, rollback, and function/protocol-specific crypto-agility regression. | Equivalent inventory and planner inputs produce consistent policy outcomes; policy-version changes are explicit, auditable and reproducible; unknowns and hybrid candidates stay unverified without evidence; historical decision replay and rollback tests; D5 closure accepted. FR-012–015, FR-020, FR-025, FR-030–031, NFR-002, NFR-007 |
| EH-08 / P1 | Security/engineering: extend threat-driven adversarial testing (malformed/oversized inputs, resource bounds, invalid contracts, tamper/replay, stale decisions, tenant/scope violations, unauthorised mutations, dependency and PQC fallback edge cases). | Each identified high-risk trust boundary linked to a negative test with expected refusal and no unauthorised side effect; errors observable without sensitive leakage; D1–D4 regression evidence reproduced and residual gaps documented. NFR-001, NFR-005, NFR-008; FR-003, FR-013, FR-024, FR-032 |
| EH-09 / P1 | AI/security authority: maintain deterministic decision and no-execution control. Keep model support out of validated decision path; if a model is introduced later, require evidence-cited structured advice, explicit abstention, schema validation, prompt/evidence injection, hallucination and omission evaluations. | Current deterministic baseline tested for unchanged decisions and absent model execution privileges; future model must pass approved groundedness/refusal and injection evaluation before enabling, cannot alter evidence, priority, severity or approvals, and has no CA/KMS/HSM/deployment credentials. LLM review is advisory, not independent verification. FR-030–032, NFR-005, NFR-007 |
| EH-10 / P1 | Platform/security: operational telemetry and data protection. Keep machine-readable assurance evidence, redacted structured operational logs/metrics and distinct audit records. Define error rates, processing latency, health, recovery and capacity bounds appropriate to an isolated synthetic staging run. | Synthetic success/failure events distinguish all three streams; log redaction/retention and absence of secret or unauthorised asset data tested; correlation and error metrics demonstrated; benchmark and restore evidence record environment and limits, not production SLOs. NFR-002–004, NFR-009; G3-C06, G3-C08 |
| EH-11 / P2 | Product/engineering: close documentation gaps. Maintain architecture diagrams/trust boundaries, CLI flags/exit codes/schema contracts and examples, controlled build/release/rollback and synthetic deployment guide, contributor workflow, and pilot limitations. | Reviewer follows clean install/demo and obtains expected results with no unauthorised data or actions; links and CLI examples checked; HLD/LLD, ADR, threat model, V&V and traceability updated when materially changed. NFR-006, NFR-008, NFR-010 |
| EH-12 / P1 | Cryptography/governance: resolve D6 with an owned standards/supplier register; track status (draft/final), applicability, source link, date reviewed, change impact, and policy mapping. Establish quarterly and event-triggered review. | Approved register and named owner, dated standards review and example policy/change-control impact record; D6 closure explicitly accepted; no unsupported compliance or mandatory-deadline claim. FR-020, FR-030–031, NFR-002 |
| EH-13 / P1 | Product/security/data owner: prepare bounded pilot-readiness and release evidence pack. Exercise the eight existing synthetic staging controls; identify D5/D6, security, privacy, data quality, access, SLO/recovery and independent-validation gaps; review proposal-only enterprise-integration interfaces without connecting systems. | Signed/hashed commit-specific evidence index, synthetic test results, risk register with accountable owners/disposition, controls G3-C01–C08 individually evidenced, stop test, and explicit independent review status; real-pilot checklist remains open until its required real evidence and authority exist. NFR-003–005, NFR-008–009; G3/G4 |

### 15.3 Proposed delivery sequence and exit decisions

These are planning labels; no package tag/version is changed by this document.
Release approval remains separate from implementation and independent review.

| Proposed release | Work and exit criteria |
|---|---|
| 0.9.2 Engineering hardening | EH-01–04 plus EH-05 SBOM/release manifest foundation; establish verified baseline, review security findings, and archive reproducible CI and lock evidence. |
| 0.9.3 Assurance integrity | Complete EH-05–07 and EH-12; demonstrate release signing/provenance, evidence trust, policy consistency/versioning and standards ownership. |
| 0.9.4 Adversarial validation | EH-08–09; reproduce prior findings and expand threat-driven test evidence, including AI boundaries and crypto-agility; unresolved risks recorded. |
| 0.9.5 Synthetic pilot readiness | EH-10–11, EH-13; synthetic environment controls, observability, operational docs, residual-risk and independent-validation gaps reviewed. No real data by default. |
| 1.0 release candidate | All mandatory planned reference-release work either verified or formally dispositioned without weakening invariants; evidence pack, traceability, release integrity, regression results and accountable human approval required. |
| 1.0 controlled reference release | Explicit release scope and owner approval. A reference version number never implies G3, G4 or G5 closure; a real pilot or production service requires its separate external gate. |

### 15.4 Non-negotiable G3 boundary

Gate G3 means permission for **bounded real-data pilot**, not general engineering
readiness. The existing [G3 plan](10-g3-pilot-readiness-plan.md) and
[governance roadmap](07-delivery-roadmap-and-governance.md) govern that decision.
Engineering hardening and synthetic validation may continue without real
enterprise data or an independent reviewer, but this does not substitute for
written authorisation, a named authenticated read-only source, scope and asset
denominator, approved security/privacy reviews, tested stop conditions,
independent validation and a separate accountable decision.

Synthetic readiness may be recorded only against actual evidence for the eight
controls. Every synthetic assessment must retain `g3_gate_passed: false` and
`collection_execution_authority: none`. Do not inflate `simulated` or
`generated` evidence, claim independent validation from an LLM council or
self-review, or introduce production execution authority. G4/G5 remain
separately gated.

For completion, update the [traceability matrix](04-requirements-traceability-matrix.md),
[verification plan](05-verification-and-validation-plan.md),
[security/risk plan](06-security-risk-and-assurance-plan.md), ADRs and threat
model where applicable. Each implementation PR must report requirement IDs,
scope, code/tests, immutable evidence references, known gaps and human review.
