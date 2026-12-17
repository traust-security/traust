# Report Structure Reference (shared)

The single reference for `*-security-audit.json` reports. **All three** audit
skills — `secure-code-audit` (profile `code`), `secure-rpm-audit` (profile
`rpm`), and `secure-container-audit` (profile `container`) — emit this one
structure, validated by the one `schemas/v1/report.schema.json` +
python3 -m traust.cli reporting validate. The schema is the authoritative
source for types and constraints; this page is the human-readable companion.
Profile-specific deltas are at the bottom — everything above them is identical
across profiles, on purpose: the finding/severity/ID vocabulary must stay
unified so triage, the disposition ledger, verify-remediation, and every
dashboard work on every report kind unmodified.

Any report in this structure (including the disposition-aware
`*-findings-current.json`) projects to SARIF 2.1.0 via
python3 -m traust.cli reporting sarif for any SARIF consumer; see
[sarif.md](sarif.md) for the mapping and [artifacts.md](artifacts.md) for the
projections.

> Maintenance rule: this file is the ONLY place the structure tables live. The
> SKILL.mds reference it and state only their deltas — duplicated tables drift,
> and the alignment gate rejects a skill that restates them.

## Historical signature validation

`python3 -m traust.cli reporting validate <path> --signing-pubkey <cosign.pub>`
additionally verifies historical `*-findings-layer.json` documents against
their stored Merkle roots and public-key signatures. For other filenames,
name the contract with `--schema layer`. This is a read-only compatibility
check, not a new layer writer or a signature over an ordinary audit report.
Directory sweeps still validate other report families normally.

The full contract schema remains required. Explicit verification fails with
a nonzero status for changed event content, an invalid root, a wrong,
missing or malformed public key, a missing or malformed signature, or an
unavailable cosign verifier. Omitting `--signing-pubkey` preserves ordinary
schema/content validation and does not require signatures on unsigned
historical documents. Legacy signature formats retain the verifier's
warnings; an event-ID-only Merkle tree does not establish content integrity.
No report or layer bytes are rewritten.

## Required top-level keys

| Key | Description |
|---|---|
| `title` | Report title. Must contain a security-related keyword: security, audit, assessment, review, finding, or analysis. |
| `metadata` | Object with required `date` (YYYY-MM-DD, the **audit execution date** — never a commit or CVE date) and `scope` (≥10 chars). Optional: `repository`, `commit`, `ref` + `ref_kind` (`branch` \| `tag` \| `default` \| `stream` — explicit ref provenance; stamp both together on code/rpm profiles, omit on container and for detached-SHA inputs; `stream` is the rpm profile's dist-git release stream, a mainline deliverable that is never a branch re-audit), `target` (verified component PURL target for a pinned monorepo child-package or root-published package audit: `purl`, `repository`, `commit`, `module_path`, optional `release_ref`, `verification.{strategy,manifest_paths,provenance}`; omitted on whole-repository audits), `framework`, `auditor`, `methodology`, `tools` (array), `loc_reviewed` (integer preferred), `loc_breakdown`, `audit_profile` (`code` \| `rpm` \| `container` — set it; see deltas), `additional` (object). **Must include** `additional.harness_version` — the runtime's version: the installed traust version, plus the payload checkout's short commit when the runtime runs from a Git checkout (e.g., `0.1.0-370e5a2`; a runtime image without a checkout stamps `0.1.0`). Never type it: `python3 -m traust.cli reporting rate-cvss <report>` (the skill's reporting step) stamps it, replacing any other value, and its `--check` reports a missing or different stamp. It records producer provenance, not finding admission or a requirement to stamp finding identity. `additional.contracts_version` records the contracts package version the report was validated against. The schema does not allow `harness_version` as a direct `metadata` key; it lives under `metadata.additional`, which is where the validator reads it for version-gated checks. Routed model decisions are stamped as `metadata.additional.model_routing` (`{role, model, registry_sha, floor}`, emitted via python3 -m traust.cli registry models stamp — alignment rule A12; see [model-routing.md](model-routing.md)). |
| `executive_summary` | Object with `prose` (≥50 chars) and `severity_counts` (required `critical`, `high`, `medium`, `low`, `informational` integer counts). Optional: `key_risks`, `positive_observations`. |
| `severity_criteria` | Array of ≥4 entries, each with `level` (critical/high/medium/low/informational) and `definition` (≥20 chars). Must include at least critical, high, medium, low. |
| `findings` | Array of finding objects (below). |
| `findings_summary` | Array of ≥4 severity count entries (`severity`, `count`, `finding_ids`) — counts and IDs must match the findings. |
| `remediation_roadmap` | Array of ≥1 items with required explicitly authored `priority`, `action` ≥10 chars, and `addresses` finding-ID array. Optional `effort` and independent `blocked_external`; see [Remediation authoring](#remediation-authoring). |

## Finding object fields

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Globally-unique **scan-scoped** ID `{REPO_SLUG}-{SHORTSHA}-{NNN}`. Provenance to an exact commit; unique across the corpus. Never reuse across scans. |
| `fingerprint` | No (historical report field) | **Cross-scan identity** is computed by Core's supported finding intake from the canonical repo URL, sorted lineless location paths and primary CWE — never model-authored. Canonical secure-code/container/RPM recording admits findings and computes their stored identity; it never stamps this report field. Historical report fingerprints remain readable, but are not an admission receipt or a reason to revive report stamping or layer-based alias writers. |
| `title` | Yes | Short description (≥5 chars). |
| `kind` | No | Explicit finding classification from the installed [finding-kind vocabulary](https://github.com/traust-security/traust-contracts/blob/development/enums/v1/finding-kind.json). Use it to distinguish a vulnerability from a defense-in-depth weakness; omission remains unknown. Kind is not a validity answer or evidence grade. Core intake preserves it for a new finding without reclassifying an existing one. |
| `severity` | Yes | `critical` \| `high` \| `medium` \| `low` \| `informational`. |
| `kind` | No | Finding classification, independent of validity or proof. Use `weakness` for an explicitly established hardening classification; do not infer a validity answer from it. |
| `cwes` | Yes | ≥1 `CWE-NNN` identifiers; the first is the primary (feeds the fingerprint). |
| `locations` | Yes | ≥1 objects with required `path`, optional `lines`, `description`. |
| `description` | Yes | Detailed vulnerability description (≥50 chars). |
| `remediation` | Yes | Remediation guidance (≥10 chars). |
| `cvss` | No | `score` (0.0–10.0) + `vector`. |
| `capec` | No | `CAPEC-NNN` array. |
| `evidence` | No | Code blocks: required `code`, optional `language`, `caption`. |
| `attack_pattern` | No | Attack-scenario description. |
| `category` | No | Exactly one kebab-case token from the shared vocabulary: `injection`, `authentication`, `authorization`, `secrets-management`, `supply-chain`, `insecure-workload-config`, `network-exposure`, `cryptography`, `input-validation`, `path-traversal`, `cross-site-scripting`, `ssrf`, `resource-management`, `logging-monitoring`, `data-exposure`, `tenant-isolation`. Strict-mode validation warns on any other value. Framework mappings (OWASP Kubernetes K-IDs, CIS sections, STIG IDs, ASVS chapters) belong in `description`, `asvs_references`, and the CWE list — never in `category`. The `rpm` profile uses its own packaging taxonomy (see deltas). |
| `asvs_references` | No | ASVS requirement IDs. |
| `peach_references` | No | `PEACH-P/E/A/C/H` IDs (code profile, multi-tenant only). |
| `isolation_boundary` | No | Identifier of the tenant-facing interface this finding sits on — an interface name from `peach_isolation_review.interfaces[]` or an `IF-n` id from a service isolation review. |
| `isolation_dimensions` | No | Isolation-hardening dimension(s) the finding stresses; vocabulary shared with `isolation-review.schema.json`. Only set when the finding stresses a tenant boundary. |
| `passes` | No | Audit passes that independently surfaced this finding under dual-pass union-merge: `[1,2]` both passes, `[2]` second pass only. Single-pass reports omit it. |
| `advisory_backed` | No | `true` on every finding that files a scanner-matched advisory (a CVE, GHSA or other OSV id matched to a dependency, package or image, or by the fork advisory-lag pre-scan to the repository's own forked or vendored upstream code); such a finding carries `dependency`. Omit it on a finding the audit found in the code itself. Core's report checks read this marker, never the prose, to require the `dependency` block. |
| `dependency` | No | Supply-chain provenance for a dependency finding (ecosystem, package, version, advisory), so the finding is self-describing and does not depend on a sibling impact-analysis artifact. Its `gap: undetermined` marks a filed match whose impact row says `version_not_in_range` or `not_imported` but doesn't settle it; the adjudicator writes it and it is copied, never authored. Its `fork: true` marks forked or vendored code kept in the repository (secure-code-audit's fork advisory-lag findings; traust-contracts#215): a separate finding from an imported copy of the same package, never eliminated as `not_imported`. |
| `pqc_classification` | No | PQC relevance, assigned by table lookup against the PQC reference tables — never free-authored: `shor-key-establishment` \| `shor-signature` \| `clock-2030-parameter` \| `classically-broken` \| `hndl-exposure` \| `pqc-blocker-config` \| `pqc-adoption`. |
| `remediation_effort` | No | New findings: `xs` \| `s` \| `m` \| `l` \| `xl`, or `null` for unknown size, from traust-contracts `enums/v1/effort.json`. Omission also leaves size unknown. Historical effort labels remain readable, not valid choices for new authorship; see [Remediation authoring](#remediation-authoring). |
| `blocked_external` | No | Independent boolean: an external dependency blocks remediation (`true`) or is affirmatively known not to (`false`). Omit when unknown; absence is not `false`, and neither value establishes size or priority. |
| `validation_status` | No | Optional, non-null validity assertion. Omit when no validity answer has been authored; explicit new values must pass Core's installed [contracts validity registry](https://github.com/traust-security/traust-contracts/blob/development/enums/v1/validity.json). Historical reads retain compatibility; see [Validity authoring](#validity-authoring). |
| `disposition` | No | Present only on cumulative reports (`*-findings-current.json`): both disposition axes, conflict and awaiting-signoff flags, and event history, derived from the ledger. Never authored in a baseline. |
| `effective_severity` | No | Present only on cumulative reports: equals a human severity override from the ledger when one exists, else the original severity. The original `severity` is never rewritten. |
| `source_findings` | No | Source scanner finding IDs / provenance refs (for routed findings: the producer's own id — e.g. a `REG-*` regression id — plus the producing report's path). |
| `origin` | No | Historical/provider report provenance tag: `verify-remediation` \| `vuln-scan` \| `create-fuzzing` \| `validate-findings` \| `validation-discovery` \| `impact-analysis`. It remains readable in raw artifacts; Core source attribution comes from the first reporting assessment, not a candidate-field or CLI override. |

## Optional top-level keys

| Key | Description |
|---|---|
| `dependency_audit` | `prose` + `entries[]` (`package`, `version`, `status`, `notes`). |
| `negative_results` | Areas verified clean: `area`, `result`, optional `files`. |
| `asvs_coverage` | ASVS chapter coverage entries. |
| `review_surface_coverage` | One entry per review surface (the `review_surface` enum in traust-contracts), each with a status from `review_surface_status`; required on `code`-profile audits from traust 0.20.0 and `rpm`-profile audits from 0.21.0, and its `llm-integration` entry on audits dated from 2026-11-02 — see deltas. In a `*-findings-current.json` it is the audit's record merged with later scans' records ([review-surfaces.md](../harnessing/3-audit/secure-code-audit/review-surfaces.md#scans-that-follow-an-audit)). |
| `scanner_correlation` | Scanner tool results, including the judge decisions the rule-mining lane consumes. |
| `peach_isolation_review` | Always emitted on `code` and `container` profiles — see deltas. |
| `disposition_summary` | Cumulative reports only: counts per validity and resolution state, derived from the ledger. |
| `footer` | Free-text footer. |

## Validity authoring

These rules apply to new findings in the ordinary audit/report schema,
which exposes optional, non-null `validation_status`. **An unjudged
finding omits that field** — do not emit `null`, a legacy unknown marker,
or a blanket confirmation. Static evidence, scanner matches, confidence
scores, and report inclusion alone do not author a validity answer.

The installed traust-contracts validity registry owns the accepted vocabulary;
Core's report record service enforces it for explicit new assertions. Only carry an
explicit canonical assertion when its supporting execution evidence or
attributed reviewer determination actually exists and is referenced in the
finding's existing evidence/provenance fields. Do not create a local enum
mirror or infer a judgment from a tool/source label. Later judgments belong
to Core's existing authenticated decision doors, not baseline-file edits.

`corrected` describes a revision, not a validity answer. Preserve correction
rationale, evidence, and revision context in existing description, notes, and
provenance fields where the artifact supports them; do not turn them into a
status. Already stored claims use the existing authenticated restatement
workflow rather than an in-place rewrite. An explicitly known hardening
classification uses `kind: weakness`, independent of validity; when no
validity answer exists, still omit `validation_status`.

The base report schema remains historical-compatible, and historical reads,
cumulative projections, and exact stored-run replay keep their existing
semantics. Acceptance by that schema or a compatibility reader is not
permission to emit deprecated validity in a new report. Do not rewrite old
reports to satisfy new-authoring rules. The separate `vuln-findings`
finding schema and verification schema's `$defs/regression` have **no
`validation_status` property** and reject undeclared fields. Never add
that field to either source artifact, even for a supported canonical
judgment; subsequent judgments use Core's existing decision doors.
Triage artifact verdicts are a separate contract and are unchanged by
these rules.

## Severity authoring

A finding's `severity` is the band of a score, never a judgment. These rules
apply to new reports; historical reports are not rewritten.

- **The CVSS calculator computes every score and band.** You write a
  vector's metrics; never a score or a band. Before validating a report, run
  `python3 -m traust.cli reporting rate-cvss <report>`: it fills each
  finding's `cvss.score` and `severity` from its `cvss.vector` with
  traust-core's CVSS calculator (the `cvss` library, FIRST's 3.x and 4.0
  formulas) and stamps `metadata.additional.harness_version` from the
  runtime, and `--check` reports any disagreement. `--vector "<vector>"`
  scores one vector. A vector you authored that it refuses is malformed:
  fix the metrics. An advisory's vector is copied, never fixed: when the
  selected authority states only a CVSS v2 vector, or none the calculator
  scores, the finding files at `medium` with no `cvss`, and the description
  quotes the published score and says the advisory is unscored in 3.x/4.0.
- **Every finding not backed by an advisory** (first-party code, image
  configuration, spec construct, IaC): `severity` is the calculator's band
  for the Base vector in the finding's `cvss`. A 0.0 score is not a
  vulnerability finding. Base metrics describe
  the vulnerability in the code. Deployment context, a control that lives
  elsewhere, and a chain step you could not show never lower them; name those
  in the description. An unscored posture or hygiene observation is
  `informational` and carries no `cvss`.
- **Advisory-backed finding** (a published CVE, GHSA or other OSV advisory
  matched to a dependency, package or image, including advisory-lag in a
  repository's own forked or vendored upstream code): `cvss.vector` is the
  advisory's selected authority vector, copied from the tool output, and
  `rate-cvss` computes its score and band. D2: for a Red Hat product, the selected score is Red Hat's CVSS
  for that product when Red Hat publishes one. A Red Hat product is one whose
  Core product record declares Red Hat CSAF product identifiers; never guess
  it from a name. Until Core keeps Red Hat's score per product, the normal
  order applies. Otherwise the order is NIST (NVD
  Primary), GitHub (GHSA), the CVE's CNA, ADP, Red Hat, then the scanner. A
  3.x score comes before 4.0; 4.0 is used only when no source has 3.x. Red
  Hat's severity word (Important, Moderate) is never a score. Quote every
  authority's score you have, with its source, in the description. An
  advisory that no source scores, the scanner included, files at `medium`
  with the description saying it is unscored.
- **FIRST's logic, at all times.** Choose every Base metric by FIRST's
  definitions in the CVSS v3.1 (or 4.0) specification, from the evidence
  for this finding. Record a **CVSS basis** in the description: one line
  per Base metric giving its value and the evidence it rests on (`file:line`,
  a config key, the shipped artifact). Never choose a metric to reach a
  band; `rate-cvss` computes the score and band. When the evidence can't
  settle a metric, take the reasonable worst case FIRST's guidance
  describes and mark that line `unsettled`; a metric is never lowered for
  lack of proof. For an advisory-backed finding, the basis is the selected
  authority's vector, cited.
- **No floors, no fixed severities.** No class of finding has a minimum
  or a mandated severity; the calculator's band prevails. Filing doesn't
  depend on the band. Verification-disable and credential-transport
  findings, and RPM06 integrity failures, are always filed and are exempt
  from the chain-completion demand. A novel vulnerability is filed and
  scored on its own evidence; nothing waits for a CVE, a published score
  or a complete exploit chain.
- **The audit never changes a severity.** Reachability, deployment context,
  restricted SCCs, a compensating control elsewhere, a required prior
  compromise or plain uncertainty never lower it. A Precision Gate decides
  only whether a candidate is filed: with affirmative evidence it moves to
  `dependency_audit` or `negative_results`; otherwise the finding is filed at
  its band, with the open question named in the description for `/triage`.
- **Who changes it later:** only `/impact-analysis`, `/triage`, live
  validation (`/validate-findings` and its siblings) and fuzzing
  (`/create-fuzzing`), through Core's decision
  doors, never by editing the report, and only on evidence. For an
  advisory-backed finding, evidence is a recorded artifact bound to the
  finding, its commit and its dependency version, or a code citation
  (`file:line` quoted from the checkout) that triage's citation lint
  verifies, bound to the same finding, commit, dependency version and
  environment. Inference is not evidence: uncited reasoning, vote counts,
  precondition counts, threat-model matches, deployment assumptions and
  prose. KEV and EPSS are exploitability inputs to ranking and the SLA; they
  never change a severity. The evidence decides the outcome:

  | Evidence | Outcome |
  |---|---|
  | `classification: version_not_in_range` or `not_imported`; a vendor not-affected statement; a shipped NVR at or past the fixed NVR | not affected. In an audit, a `not_affected` entry. In triage: `version_not_in_range` or `not_imported` (the claim is wrong) is `false_positive` with `refute_reasons: ["bound_evidence"]`, unless the finding's `dependency.gap` is `undetermined` (the row doesn't settle it, so triage's cited votes decide); a vendor not-affected statement or a fixed shipped NVR (a real issue that doesn't apply here) is verdict `not_affected`; both cite the artifact |
  | Code citations showing a precondition or control that changes how the vulnerability can be exploited here | triage proposes Environmental metrics as the finding's `challenged_vector`, each modified metric citing its evidence. The severity changes only when Core scores that vector with the CVSS calculator and admits it (remediation plan step 7); until then the band stands |
  | A live-validation result | the validation's verdict, at the band of the vector it records |
  | A challenge to the vector: changed metrics, up or down, each citing its producer's own evidence (triage: a `file:line` citation the lint verifies or a bound impact row, by the recorded artifact's id; validation: a step of the same run; fuzzing: the crasher's reproducer) | the contracts `challenged_vector`, built by `python3 -m traust.cli reporting challenge-vector`, which states no score or band: for a finding not backed by an advisory, a corrected Base vector; for an advisory-backed finding, an Environmental vector, since the published Base vector stands. Core scores the proposed vector with the calculator and admits it only on that evidence (remediation plan step 7); an admitted raise applies at once and a lowering waits for a person's countersign. No producer states a severity beside it. A metric marked `unsettled` is the first one to test |

  An audit applies the first row itself, recording the match as not
  affected (see the next section), except on a match the adjudicator files
  with `dependency.gap: undetermined`: that row doesn't settle it, so it
  stays a finding unless vendor evidence eliminates it; the code-citation and validation rows
  belong to triage, live validation and fuzzing. `likely_affected`, `inconclusive`,
  and `not_observed` at any evidence level are not evidence for any of these.
  govulncheck's symbol-level `not_observed` means no call path was found to
  the listed functions, not that the vulnerable code is absent. It misses
  dynamic calls (reflection, `plugin`, `go:linkname`, cgo), a library's
  importers, other GOOS/GOARCH or build tags, incomplete advisory symbol
  lists, and a checkout that differs from what ships. It is evidence for
  triage's cited verdict, never an elimination on its own. Nothing raises a severity above its score's band either.
  The report's `severity` is never rewritten.

  A finding nobody disproves keeps its published band. When triage or live
  validation can't disprove it (a tool limit, no coverage, a split), the
  finding goes to a person through Core's review queue; it is never invalid
  by default.

## Dependency and advisory findings: affected or not affected

A scanner-matched CVE is either **not affected** (validity `not_affected`: the
issue exists but doesn't apply to this repository, version or deployment), on
the impact-analysis or vendor evidence below, and recorded as such with its
rationale; or it is **filed as a finding** at its published score and stays
until `/triage` or live validation disproves it (see the evidence table in
[Severity authoring](#severity-authoring)), or a person decides. Names below
are traust-contracts' own: the `finding.dependency` block, the
`impact-classification` and `dependency-evidence-level` enums.

1. **Where a match comes from.** An advisory match comes from a
   deterministic scanner: the OSV pre-scan, `sbom-grype`, govulncheck, or an
   image package list. Copy `advisory`, `module`, `ecosystem`,
   `installed_version`, `vulnerable_range`, `fixed_version`, `purl` (when the
   tool gives one) and scores from its output; never type them. A CVE you
   recall that no scanner matched goes in `dependency_audit` as a lead
   naming the missing scanner evidence.
   - **Correlate before filing:** group the deterministic matches by
     canonical advisory (an alias the advisory's record lists is that
     advisory), ecosystem, package name, distribution where the ecosystem
     has one, fork marker (`dependency.fork`), and installed version. Each
     group is one finding, or one `not_affected` entry, citing every
     contributing tool and every location it reported.
     - **Package name and distribution.** The package name is the
       ecosystem's own form, its package-URL namespace included: a Go
       module path, an npm scope (`@scope/name`), a Maven `group:artifact`.
       A distro package's (rpm, deb, apk) namespace is its
       **distribution**, not part of its name: `pkg:rpm/distro-a/libfoo`
       and `pkg:rpm/distro-b/libfoo` share the name `libfoo` and are two
       groups. The `purl` you copy is what records the distribution.
     - **Two advisories are two groups**, even on one manifest line: two
       CVEs matched against one `go.mod` require are two findings.
     - **Conflicting ranges stay in the group.** When the tools' ranges
       disagree for the installed version, the group is one finding citing
       both ranges (the step 3 table), never split or dropped.
     - **Never infer a package or distribution from a bare advisory ID.** A
       match that names no package is a `dependency_audit` lead, not a
       group member.
     - **The installed version scopes this report only.** It decides what
       applies within the report; it isn't the finding's identity in
       traust-core, which spans assessments (repository, canonical advisory,
       package, distribution and fork). Two installed versions of one
       package are two groups here and one Core finding.
   - **An installed version is required:** a candidate whose version isn't
     an installed version (OSV `version_basis: manifest-floor` or
     `resolved`) isn't a match yet. Record it in `dependency_audit` with a
     `coverage_gaps` entry naming the missing lockfile, SBOM or build. It
     becomes a match once a deterministic source establishes the installed
     version.
2. **Reachability and filing: `impact adjudicate`, single-commit mode.**
   Record the commit's SBOM, then hand every scanner output to the
   adjudicator. It does the join and the correlation deterministically, and
   files each match by the table in step 3:

   ```bash
   python3 -m traust.cli impact sbom --repo-url <url> --sha <commit> [--branch <branch>]
   python3 -m traust.cli impact adjudicate --repo-url <url> --sha <commit> [--branch <branch>] \
       [--osv <osv.json>] [--grype <grype.json>] [--govulncheck <govulncheck.json>] \
       --analyze --scan --out <scratch-dir>/<repo>-adjudication.json
   ```

   - `impact sbom` (no file argument) records the commit's manifest SBOM
     with its coverage, so Core holds the packages the analysis needs. Run
     it once per audited commit. If the commit already holds an SBOM given
     as a document, the command keeps that one and its coverage stays
     unknown: the adjudicator then files every match as a finding with gap
     `coverage_unknown`, never claiming manifest coverage the commit
     doesn't have.
   - `--analyze --scan` runs `impact analyze` for the commit for every
     matched advisory first, cloning the commit when its SBOMs leave a
     package undecided. Pass the OSV pre-scan's `--out`, grype's JSON over
     the commit's (or the image's) SBOM, and govulncheck's candidates,
     whichever ran.
   - **Copy its output; never re-judge it.** You make two changes. The
     first adds identity: the adjudicator's block carries no `purl`, so add
     the matched tool's `purl` to each copied block, finding and
     `not_affected` entry alike, whenever the tool gave one (for a distro
     package it is the only record of the distribution, step 1). The
     second is a
     vendor elimination (step 3's vendor row), which the adjudicator can't
     make yet: a finding it files may move to `not_affected` only on a
     vendor not-affected statement or a fixed NVR in the tool data, cited in
     the entry's `reference`. Move its `dependency` block without
     `classification` (the contract refuses a vendor entry that carries
     `affected`, `likely_affected`, `inconclusive` or `not_observed`) and
     without `gap` (the contract refuses a `not_affected` entry carrying
     one); name the impact row in the `rationale` as context. No other
     finding moves.
     - Each `findings[]` entry is one finding at the published score, with
       `advisory_backed: true`. Its `dependency` block goes on the finding
       verbatim, `gap` included: `gap: undetermined` beside a
       `version_not_in_range` or `not_imported` classification is the
       adjudicator saying the row doesn't settle the match (the sources'
       ranges disagree on the installed version, the advisory's other
       ecosystems have no coverage rule, or the row contradicts the
       in-range installed version), so its row alone never eliminates it;
       only vendor evidence can (the vendor elimination above: step 3's
       vendor row, the block moved without `classification` and `gap`).
       File it unverified when `unverified` is true, name the entry's own
       `gap` (beside `dependency`) in the description, cite
       its `range_conflict` statements and `govulncheck_trace`, and cite
       `core_finding_id` in `source_findings`.
     - Each `not_affected[]` entry is the report's `not_affected` entry,
       verbatim.
     - **Its results name no distribution.** When the tools' purls name
       one package in two distributions, a result for that package stands
       for both, so it decides neither: file each distribution's match as
       its own finding at the published score, unverified, never as a
       `not_affected` entry on that result. Its block is that match's own
       tool data (`advisory`, `module`, `ecosystem`, `installed_version`,
       the tool's ranges, and that distribution's `purl`), never the
       result's `classification`, `evidence_level`, `impact_artifact` or
       `gap`, which can't say which distribution they describe; the
       description names the result as context.
     - Each `dependency_audit[]` lead is a `dependency_audit` entry with a
       `coverage_gaps` entry naming its `reason`: no installed version, or
       an advisory id, ecosystem or package the adjudicator couldn't read.
     - Each `coverage_gaps[]` entry is a `metadata.additional.coverage_gaps`
       entry, verbatim: a scanner input whose run didn't scan (an OSV
       pre-scan that failed, such as `coverage_unknown` for a checkout
       without a lockfile). Its matches are unknown, never none; the other
       scanners' matches are still filed. The run exits 3 while one is
       listed. It is the same failure as the pre-scan's own gap, so the
       report records it once: the pre-scan step's entry, with its scope
       (an image's language packages, say), stands, and this entry is added
       only when the report has none for that scanner's input. Only the
       pre-scan step changes it. When a rerun of that pre-scan succeeds for
       the same input, remove the earlier gap for that input (and only it;
       other inputs' gaps stay), then adjudicate the rerun's output. When
       a rerun recovers only part of the coverage (exit 3, `degraded`),
       replace the earlier gap for that input with the rerun's narrower
       one (the lookups or manifests it still didn't answer), so a
       recovered scan is never still recorded as scanning nothing; then
       adjudicate the rerun's output. Adjudication output, or
       its absence, never adds a second entry or removes one: a grype-only
       adjudication leaves the OSV gap in place.
   - **A row counts only when its commit is the source the audited artifact
     ships:** the audited repository's commit, or an image's `vcs-ref`.
     Adjudicate against that commit only. A row for another commit, such as
     an RPM's upstream, is context only: downstream patches and bundled
     archives change what ships, so it never makes a match not affected.
   - **`impact analyze` writes to Core:** it records an impact assessment
     and, for an `affected` row, files Core's own dependency finding,
     identified by repository, advisory and package. The report finding is
     that same finding: Core identifies a report finding whose `dependency`
     names a stored advisory by the same key (traust-core#547), so the two
     filings are two occurrences of one finding, rated from the occurrence
     that carries CVSS.
   - The adjudication file is a scratch intermediate; never place it in the
     findings tree.
   - **Read its `status` and `analyzed`** for the impact-analysis step, and
     `coverage_gaps` for scanner coverage, separately: exit 3 with `status:
     complete` is a usable output whose analyses all ran while a scanner
     input didn't scan, so file its results either way. `complete`: record
     `deterministic_steps["impact-analysis"]` as `"ran"`. `degraded` (exit
     3): an advisory's analysis didn't run; record `"degraded: <advisories>"`
     with a `coverage_gaps` entry naming each `not analysed` advisory and its
     reason. Their matches are still in `findings`, unverified, never clean:
     the adjudicator never eliminates a match on what a failed analysis left
     recorded. `not_analysed` (run without `--analyze`): the step didn't run
     here; record `"skipped: <reason>"` with a coverage gap, never `"ran"`,
     and file every match as the output files it.
3. **File by the evidence.** The adjudicator applies this table; it is
   stated here so a reader can check its output:

   | Evidence | Outcome |
   |---|---|
   | `classification: version_not_in_range` or `not_imported` | **Not affected**, unless the evidence doesn't settle it (the next rows, and an advisory whose other ecosystems have no coverage rule): then a finding whose `dependency` carries `gap: undetermined` |
   | A vendor not-affected statement for the shipped product, or a fixed NVR at or before the shipped NVR, in the tool data (grype's Red Hat security data, a VEX document impact-analysis recorded) | **Not affected**, by the audit: the adjudicator doesn't read vendor data yet, so cite the statement in `reference` (step 4) |
   | `classification: affected` | A finding at the published score, citing the row's evidence: its govulncheck trace when present, else what the row records (feature-pattern matches, for example) |
   | `classification: likely_affected`, `inconclusive`, or `not_observed` at any evidence level (govulncheck's "no call path" is evidence, not proof) | A finding at the published score, unverified, with the row's evidence attached |
   | Sources' ranges disagree for the installed version (a release-tag range against a Go-module range, for example) | A finding at the published score, unverified, citing both ranges |
   | No row (the run failed, the commit isn't the shipped source, or impact-analysis doesn't cover the ecosystem or surface) | A finding at the published score, unverified, with the gap named |

   Every filed advisory finding carries no validity answer (omit
   `validation_status`), `advisory_backed: true` and a `dependency` block,
   whether the adjudicator or vendor data filed it. The block holds
   `advisory`, `module`, `ecosystem`, `installed_version`,
   `vulnerable_range` and `fixed_version`, plus the tool's `purl` when it
   gave one (for a distro package, the only record of its distribution,
   step 1). When a row exists, it also holds
   the row's `classification`, `evidence_level` and an `impact_artifact`
   pointing at the row. When none exists, the description states the
   skipped or failed reason and the coverage gap. Test or dev scope and
   vendor data go in its description.
4. **Record every not-affected match** in the report's `not_affected`
   section: one entry each, with the same `dependency` block, a
   `rationale`, and `reference` for a vendor statement.
   - Eliminated by impact-analysis: the block's `classification`
     (`version_not_in_range` or `not_imported`), `evidence_level` and
     `impact_artifact` are the evidence.
   - Eliminated by a vendor statement: `reference` cites it. A row that
     doesn't eliminate on its own (`affected`, `likely_affected`,
     `inconclusive` or `not_observed`) stays out of the block's
     `classification`; name it in the `rationale` as context. The contract
     refuses a vendor entry that carries one of those classifications.

   The section is the paper trail that the CVE was identified and why it
   was eliminated. Core renders it and doesn't ingest it as a finding.

Your own reading of the code ("unused", "dev-only", "not executed in this
image", "client-only symbol") is never evidence of non-applicability. It
goes in the finding's description for `/triage`.

## Remediation authoring

These rules apply to newly authored findings and roadmap items across all
three profiles and the audit reports produced for `/recall-benchmark`.
The installed traust-contracts report schema owns the vocabulary:
`$defs/canonical_finding` narrows finding effort; the findings and
`remediation_roadmap` subnodes of `$defs/canonical_write` narrow the
corresponding new-report fields. Historical full-schema validation and
stored-run replay remain unchanged; do not rewrite old reports or source
notes to make them look newly authored.

- **Size:** finding `remediation_effort` and roadmap `effort` use the
  same canonical effort scale above. If size is not explicitly established,
  use `null` when emitting the field, or omit the optional field. There are
  no defined duration thresholds or unconditional conversions from legacy
  effort labels. Existing prose, provenance, agility, pin counts, urgency,
  deadlines, severity, and external blocking do not establish size.
- **Priority:** every roadmap item requires an explicitly authored `p0`,
  `p1`, `p2`, `p3`, or `p4`, from traust-contracts
  `enums/v1/roadmap-priority.json` (`$defs/roadmap_priority` in the report
  schema). Preserve a supplied canonical priority. The labels are ordered;
  no severity, urgency, deadline, effort, or legacy-text mapping is defined.
  Never invent a default, use `null`, or omit the required priority. If an
  automated source cannot supply one, identify the source and intended
  consumer and obtain an explicit authoring decision before publishing.
- **Blocking:** assess `blocked_external` separately for each finding and
  roadmap item. Only emit a boolean supported by evidence; unknown blocking
  stays absent, not `false`. An unknown size can be externally blocked.
- **Reference data is producer input:** the PQC tagging pass reads
  [`pqc-readiness-decision-tree.json`](../harnessing/3-audit/pqc-readiness/notes/reference/pqc-readiness-decision-tree.json).
  Its effort rules return unknown size and only its explicit blocking rule
  establishes blocking; they supply no roadmap priority. Do not turn its
  readiness buckets or the IR8547 clocks into sizes or priorities.

Use `traust reporting record` for publication (below): Core owns admission
of newly recorded report fields. The compatibility validator and renderer
also read historical reports; their acceptance alone does not establish
that a new report is ready to record. Do not add a local vocabulary gate,
apply unrelated classifier policies, or recreate retired report writers.

## Profile deltas

### `code` — secure-code-audit (source/manifest audits)

- `metadata.audit_profile: "code"`.
- `metadata.additional.deterministic_steps` — an object recording the fate of
  every deterministic pre-scan so evidence quality is comparable across a
  batch. Keys: `k8s-hardening`, `opengrep`, `gitleaks`, `osv-scanner`,
  `sbom-grype`, `priv-profile`, `fork-advisory-lag`, `route-guards`,
  `config-matrix`, `impact-analysis`; value `"ran"` or `"skipped: <reason>"` (e.g.
  `"skipped: opengrep not on PATH"`, `"skipped: no local checkout"`). A
  skipped step means that section of the audit ran on manual review alone —
  downstream consumers (`/mine-ledger` precision, `/verify-remediation`) must
  not read absence of scanner facts as "scanner found nothing". The other
  profiles record their own step keys under the same object (see below).
- `metadata.additional.precision_gates` — the Precision Gate pass record, on
  all four scanning skills: `crit_high_evaluated` counts every critical/high
  candidate (filed or gated) and `fired[]` lists each gate that changed a
  candidate's disposition
  (`{candidate, gate, action}`). New reports use `negative_results` or
  `dependency_audit`: a gate never changes severity
  ([Severity authoring](#severity-authoring)); `downgraded` stays readable in
  historical reports.
  An empty `fired` list is legitimate; a report that files crit/high findings
  with **no** block is an incomplete run — the same contract as
  `deterministic_steps`. `/vuln-scan` stamps it on its supplement scans.
- `metadata.additional.repo_status` — repo liveness from the census
  (`active | archived | moved | missing | unknown: <reason>`, with
  `status_since`). Record-only: status never changes findings or severity;
  it exists so ledgers, dashboards, and sweeps can segment
  archived-but-shipping components instead of misreading them as
  unremediated backlog. The container profile records the *source* repo's
  status as `source_repo_status`.
- `review_surface_coverage` is **always emitted** (required from traust
  0.20.0): one entry per review surface. `finding` entries name existing
  findings in `finding_ids`, `negative` entries have a `negative_results`
  entry whose `area` starts with the surface ID, and `not_assessed` entries
  have a `coverage_gaps` entry with `tool: "review-surfaces"`. The
  validator checks each against the report. `llm-integration` is required
  for audits dated from 2026-11-02: `not_applicable` citing the LLM
  pre-scan when it finds no LLM use.
- `peach_isolation_review` is **always emitted**: `{"applicable": false,
  "rationale": …}` for single-tenant components; full `interfaces[]` when
  multi-tenant. `peach_references` on findings only when applicable.
- `category` uses the shared kebab-case vocabulary above.
- `metadata.loc_breakdown` expected on all new reports.

### `rpm` — secure-rpm-audit (dist-git packaging audits)

- `metadata.audit_profile: "rpm"`.
- `metadata.additional.deterministic_steps` keys: `sbom-grype`, `yara`,
  `crypto-audit`, `impact-analysis`.
- `metadata.repository` is the dist-git URL; record upstream `Source0`, spec
  `Version`/`Release`, and applied patches under `metadata.additional`.
- `metadata.ref` = the dist-git stream audited (e.g. `c10s`) with
  `metadata.ref_kind: "stream"` — never `"branch"`, which would misclassify
  the report as a branch re-audit and drop it from the census HEAD cuts.
  Reports land under `analysis-results/findings/<stream>/<component>/`, the
  stream playing the product role.
- `category` uses the packaging taxonomy `RPM01`–`RPM10` (e.g.
  `RPM02: Privileged File Modes & Capabilities`).
- Slug quirk: component names starting with a digit take an `RPM_` prefix
  (`389-ds-base` → `RPM_389_DS_BASE`) because the ID regex anchors on `[A-Z]`.
- `locations[].path` is the dist-git file (spec, patch, tekton) or a path in
  the prepared source tree.
- No `peach_isolation_review` (packaging repos are not tenant boundaries).
- `review_surface_coverage` is **always emitted** (required from traust
  0.21.0), with the same evidence rules as the `code` profile.

### `container` — secure-container-audit (registry image audits)

- `metadata.audit_profile: "container"`.
- `metadata.additional.deterministic_steps` keys: `k8s-hardening`,
  `priv-profile`, `yara`, `impact-analysis`.
- `metadata.repository` is the full image reference **pinned by digest**
  (`<registry>/<namespace>/<image>@sha256:…`); the tag audited, source-repo
  labels (`vcs-url`, `vcs-ref`), and base image go under `metadata.additional`.
- `metadata.commit` carries the **manifest digest hex** (the 64 hex chars
  after `sha256:`) — the image analog of a git SHA. Finding-ID `SHORTSHA` =
  its first 7 chars, which satisfies the existing ID regex and the validator's
  SHORTSHA↔commit cross-check unchanged.
- `metadata.tools` must record `skopeo`/`syft`/`grype` versions **and the
  grype vulnerability-DB build date** — CVE results are only reproducible
  against a stated DB state.
- `locations[].path` is a package URL (`pkg:golang/…`, `pkg:rpm/…`) for
  dependency findings, or an image pseudo-path (`oci-config:User`,
  `oci-config:Env`, `layer:<sha256:…>`) for image-configuration findings.
- `category` uses the shared kebab-case vocabulary (typically `supply-chain`,
  `insecure-workload-config`, `secrets-management`, `data-exposure`).
- `dependency_audit` is **required in practice**: every grype match lands
  there (`package`, `version`, `status`, `notes` with fixed-in version); only
  reachable/shipping vulnerabilities are promoted to findings.
- No `metadata.loc_breakdown` (no source is measured); record SBOM package
  counts under `metadata.additional.sbom_packages` instead.
- `peach_isolation_review` is still always emitted (the validator requires it
  from harness 0.15.0): normally `{"applicable": false, "rationale":
  "image-level audit; tenant-isolation review lives in the source repo's
  code-profile report"}` with a pointer to that report.

## After writing a report

1. Validate: python3 -m traust.cli reporting validate <report.json> — 0
   errors required.
2. Record the report through `python3 -m traust.cli reporting record
   <report.json> --kind <kind> --repo-url <https source repository URL>
   --sha <audited source commit> [--branch <audited branch>]`.
   Use `secure_code`, `rpm`, or `container` for the corresponding audit
   skill; `/recall-benchmark` records public real-target reports as
   `benchmark_audit` with `--public`. Follow each skill's provenance
   instructions (container source labels identify its source commit).
   A new report is not published until Core accepts the record. An
   admission error is not a reason to guess a size or priority.
   Finding admission depends on the kind: canonical `secure_code`,
   `container` and `rpm` reports admit their findings atomically with
   recording. Use their returned assessment ID with `triage prepare` for
   native findings and any matching precedents; no separate intake receipt is
   required. Canonical `vuln_scan` documents likewise admit their findings when
   recorded. `benchmark_audit` reports are scored, not admitted.
   After admission, `findings find <report.json> --label <report-local-id>
   --repo-url <audited-source-url>` is an optional report-label diagnostic:
   exit 0 with `finding_id: null` means no match, not a completed identity check.
   An empty batch is not evidence of a clean audit. Do not invent an intake
   command, convert or rewrite the audit to imply admission, or stamp a
   caller-generated identity.
3. Preserve historical reports and raw notes. A re-audit is a new report
   and assessment, not a rewrite of the old report. Use the current Core
   finding doors for later decisions; the former layer emitters and
   cumulative-report rebuild are retired and must not be recreated.
