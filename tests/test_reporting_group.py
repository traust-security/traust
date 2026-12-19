"""`traust reporting validate|lint|render|sarif`: the CLI layer over core's `ctx.reporting`."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from traust_ledger.integrity import (
    SigningConfig,
    sign_if_configured,
    stamp_merkle_metadata,
)

from tests.test_render_section_guard import FULL
from tests.test_validate_report import _valid_report
from tests.test_validate_triage import _valid_triage
from traust.cli.__main__ import main as cli

CLOUD = Path(__file__).parent / "fixtures" / "cloud_config" / "myrepo-cloud-config-audit.json"


def _write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_validate_reads_the_schema_from_the_file_name(tmp_path, capsys):
    _write(tmp_path / "widget-security-audit.json", _valid_report())
    _write(tmp_path / "widget-threat-model.json", {"system": "no provenance"})
    assert cli(["reporting", "validate", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "Validating 2 report(s)" in out
    assert "  PASS  widget-security-audit.json" in out
    assert "  FAIL  widget-threat-model.json" in out
    assert "Result: 1 FAILED" in out


@pytest.mark.parametrize("canonical", [[], ["--schema", "report", "--canonical-write"]])
def test_validate_accepts_a_harness_report_with_no_fingerprints(tmp_path, capsys, canonical):
    report = _valid_report()
    report["metadata"]["additional"] = {"harness_version": "0.1.0-abc1234"}
    for finding in report["findings"]:
        finding.pop("fingerprint", None)
        finding.pop("fingerprint_algo", None)
    path = _write(tmp_path / "widget-security-audit.json", report)
    assert cli(["reporting", "validate", str(path), *canonical]) == 0, capsys.readouterr().out


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda f: f.update(remediation_effort="trivial"), "is a legacy label Core refuses"),
        (lambda f: f.update(locations=[{"path": "."}]), "no usable location"),
    ],
    ids=["legacy-effort-label", "repo-root-path"],
)
def test_validate_refuses_what_cores_record_door_refuses(tmp_path, capsys, change, message):
    """Core's report checks at recording (core #631) run in session too: a new audit's legacy
    effort label or repo-root-only finding fails `reporting validate`, not only the record door."""
    report = _valid_report()
    report["metadata"]["date"] = "2026-12-16"
    change(report["findings"][0])
    path = _write(tmp_path / "widget-security-audit.json", report)
    assert cli(["reporting", "validate", str(path)]) == 1
    assert message in capsys.readouterr().out


@pytest.mark.parametrize("schema", ["triage.schema.json", "contracts/triage.schema.json", "triage"])
def test_validate_maps_a_schema_file_name_to_its_contract_schema(tmp_path, capsys, schema):
    report = _write(tmp_path / "widget-security-audit.json", _valid_report())
    assert cli(["reporting", "validate", str(report), "--schema", schema]) == 1
    assert "  FAIL  widget-security-audit.json" in capsys.readouterr().out


def test_validate_refuses_a_schema_the_contracts_do_not_have(tmp_path, capsys):
    report = _write(tmp_path / "widget-security-audit.json", _valid_report())
    assert cli(["reporting", "validate", str(report), "--schema", "nope.schema.json"]) == 2
    assert "nope" in capsys.readouterr().err


def test_validate_with_nothing_to_validate(tmp_path, capsys):
    assert cli(["reporting", "validate", str(tmp_path)]) == 1
    assert f"No .json files found in {tmp_path}" in capsys.readouterr().out
    assert cli(["reporting", "validate", str(tmp_path / "missing.json")]) == 1
    assert "Path not found" in capsys.readouterr().out


def test_canonical_write_requires_an_explicit_contract(tmp_path):
    path = _write(tmp_path / "repo-triage.json", _valid_triage())
    assert cli(["reporting", "validate", str(path), "--canonical-write"]) == 2


def test_canonical_write_fails_closed_without_a_shared_gate(tmp_path):
    path = _write(tmp_path / "repo-triage.json", _valid_triage())
    assert (
        cli(["reporting", "validate", str(path), "--schema", "triage-missing", "--canonical-write"])
        == 2
    )


def _canonical_triage():
    report = _valid_triage()
    report["findings"][0]["kind"] = "vulnerability"
    report["findings"][1].update(verdict="true_positive", kind="weakness", verify_verdict=None)
    return report


def test_final_canonical_gate_accepts_disjoint_weakness_and_vulnerability_totals(tmp_path):
    path = _write(tmp_path / "repo-triage.json", _canonical_triage())
    assert cli(["reporting", "validate", str(path), "--schema", "triage", "--canonical-write"]) == 0


def test_historical_triage_remains_readable_without_new_output_gate(tmp_path):
    report = _valid_triage()
    path = _write(tmp_path / "repo-triage.json", report)
    assert cli(["reporting", "validate", str(path)]) == 0
    assert cli(["reporting", "validate", str(path), "--schema", "triage", "--canonical-write"]) == 1
    assert json.loads(path.read_text()) == report


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "high"},
        {"kind": "vulnerability"},
        {"exclusion_rule": None},
        {"claimed_severity": "MEDIUM"},
    ],
)
def test_final_canonical_gate_rejects_contradictory_serialized_weakness(tmp_path, change):
    report = _canonical_triage()
    report["findings"][1].update(change)
    path = _write(tmp_path / "repo-triage.json", report)
    assert cli(["reporting", "validate", str(path), "--schema", "triage", "--canonical-write"]) == 1


def test_canonical_weakness_is_not_counted_again_as_a_vulnerability(tmp_path):
    report = _canonical_triage()
    report["summary"]["true_positives"] += 1
    path = _write(tmp_path / "repo-triage.json", report)
    assert cli(["reporting", "validate", str(path), "--schema", "triage", "--canonical-write"]) == 1


def test_lint_reports_each_threat_model(tmp_path, capsys):
    md = tmp_path / "repo-threat-model.md"
    assert cli(["reporting", "render", str(_write(tmp_path / "repo-threat-model.json", FULL))]) == 0
    md.write_text(capsys.readouterr().out, encoding="utf-8")
    (tmp_path / "THREAT_MODEL.md").write_text("# not a threat model\n", encoding="utf-8")
    assert cli(["reporting", "lint", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert f"{tmp_path / 'THREAT_MODEL.md'}:\n  ERROR: " in out
    assert "2 file(s)" in out and "Result: 1 FAILED" in out


def test_lint_with_no_threat_models(tmp_path, capsys):
    assert cli(["reporting", "lint", str(tmp_path)]) == 1
    assert "no THREAT_MODEL.md files found" in capsys.readouterr().err


def test_render_refuses_a_schema_invalid_document(tmp_path, capsys):
    src = _write(tmp_path / "repo-threat-model.json", {"system": "no provenance"})
    out = tmp_path / "repo-threat-model.md"
    assert cli(["reporting", "render", str(src), "-o", str(out)]) == 2
    assert "threat-model" in capsys.readouterr().err
    assert not out.exists()


def test_render_writes_a_security_report(tmp_path, capsys):
    src = _write(tmp_path / "widget-security-audit.json", _valid_report())
    out = tmp_path / "widget.md"
    assert cli(["reporting", "render", str(src), "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Security Assessment — Test Widget")


def test_sarif_exports_reports_and_cloud_config_audits(tmp_path, capsys):
    report = _write(tmp_path / "widget-security-audit.json", _valid_report())
    cloud = shutil.copy(CLOUD, tmp_path / CLOUD.name)
    assert cli(["reporting", "sarif", str(report), str(cloud)]) == 0
    code = json.loads((tmp_path / "widget-security-audit.sarif").read_text())
    declared = json.loads((tmp_path / "myrepo-cloud-config-audit.sarif").read_text())
    assert code["runs"][0]["properties"]["traust/report_title"] == _valid_report()["title"]
    assert "declared" in json.dumps(declared["runs"][0]["properties"]).lower()


def test_sarif_refuses_a_schema_invalid_report(tmp_path, capsys):
    report = _write(tmp_path / "widget-security-audit.json", {"findings": []})
    assert cli(["reporting", "sarif", str(report)]) == 1
    assert f"ERROR: {report}:" in capsys.readouterr().err
    assert not (tmp_path / "widget-security-audit.sarif").exists()


def test_sarif_sweeps_a_results_root(tmp_path, capsys):
    results = tmp_path / "results" / "widget"
    results.mkdir(parents=True)
    _write(results / "widget-security-audit.json", _valid_report())
    out_dir = tmp_path / "sarif"
    assert (
        cli(
            [
                "reporting",
                "sarif",
                "--results-root",
                str(tmp_path / "results"),
                "--out-dir",
                str(out_dir),
            ]
        )
        == 0
    )
    assert (out_dir / "widget" / "widget-security-audit.sarif").is_file()


@pytest.fixture(scope="module")
def historical_signature_fixture(tmp_path_factory):
    root = tmp_path_factory.mktemp("reporting-signatures")
    layer = {
        "metadata": {
            "audit_report": "widget-security-audit.json",
            "repository": "https://example.com/team/widget",
            "created": "2026-05-21T12:00:00Z",
            "harness_version": "0.1.0",
        },
        "events": [
            {
                "event_id": "a" * 64,
                "finding_ref": "WIDGET-abcdef0-001",
                "recorded_at": "2026-05-21T12:00:00Z",
                "source": {
                    "type": "triage_report",
                    "ref": "widget-triage.json",
                    "actor": {"kind": "machine", "identity": "triage"},
                },
                "disposition": {"validity": "confirmed"},
                "rationale": "A reviewer confirmed the supplied execution evidence.",
            }
        ],
        "needs_review": [],
    }
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("COSIGN_PASSWORD", "")
        for name in ("trusted", "wrong"):
            subprocess.run(
                ["cosign", "generate-key-pair", "--output-key-prefix", str(root / name)],
                check=True,
                capture_output=True,
            )
        stamp_merkle_metadata(layer)
        attempt = sign_if_configured(
            layer, SigningConfig(method="keypair", key_path=str(root / "trusted.key"))
        )
        assert attempt.status == "signed", attempt.error
    return layer, root / "trusted.pub", root / "wrong.pub"


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ("valid", 0),
        ("tampered_content", 1),
        ("tampered_root", 1),
        ("wrong_key", 1),
        ("missing_key", 1),
        ("malformed_key", 1),
        ("missing_signature", 1),
        ("malformed_signature", 1),
        ("schema_invalid", 1),
    ],
)
def test_validate_signing_pubkey_runs_real_historical_verification(
    tmp_path, historical_signature_fixture, mutation, expected
):
    original, public_key, wrong_key = historical_signature_fixture
    layer = copy.deepcopy(original)
    if mutation == "tampered_content":
        layer["events"][0]["rationale"] = "An attacker rewrote the recorded rationale."
    elif mutation == "tampered_root":
        layer["metadata"]["merkle_root"] = "f" * 64
    elif mutation == "wrong_key":
        public_key = wrong_key
    elif mutation in ("missing_key", "malformed_key"):
        public_key = tmp_path / "unusable.pub"
        if mutation == "malformed_key":
            public_key.write_text("not a PEM public key", encoding="utf-8")
    elif mutation == "missing_signature":
        del layer["metadata"]["merkle_root_signature"]
    elif mutation == "malformed_signature":
        layer["metadata"]["merkle_root_signature"] = "not-a-signature"
    elif mutation == "schema_invalid":
        del layer["needs_review"]
    path = _write(tmp_path / "widget-findings-layer.json", layer)
    before = path.read_bytes()

    assert (
        cli(["reporting", "validate", str(path), "--signing-pubkey", str(public_key)]) == expected
    )
    assert path.read_bytes() == before


def test_validate_signatures_uses_an_explicit_named_layer_schema(
    tmp_path, historical_signature_fixture
):
    layer, public_key, _ = historical_signature_fixture
    path = _write(tmp_path / "historical.json", layer)
    assert (
        cli(
            [
                "reporting",
                "validate",
                str(path),
                "--schema",
                "layer.schema.json",
                "--signing-pubkey",
                str(public_key),
            ]
        )
        == 0
    )


def test_validate_unsigned_control_keeps_ordinary_audit_reports_and_layers(
    tmp_path, historical_signature_fixture
):
    layer, public_key, _ = historical_signature_fixture
    unsigned = copy.deepcopy(layer)
    del unsigned["metadata"]["merkle_root_signature"]
    path = _write(tmp_path / "widget-findings-layer.json", unsigned)
    report = _write(tmp_path / "widget-security-audit.json", _valid_report())

    assert cli(["reporting", "validate", str(path)]) == 0
    assert cli(["reporting", "validate", str(report), "--signing-pubkey", str(public_key)]) == 0
    assert cli(["reporting", "validate", str(tmp_path)]) == 0


def _report_with_a_typed_score(score: float) -> dict:
    """A report dated from core's severity-evidence rules whose high finding states `score`
    for a vector the calculator scores 7.5 (high)."""
    from traust_core.v1.services.reporting.checks import SEVERITY_EVIDENCE_SINCE

    commit = "abc1234def5678abc1234def5678abc1234def56"
    report = json.loads(
        json.dumps(_valid_report()).replace("TEST-0", f"WIDGET_OPERATOR-{commit[:7]}-0")
    )
    report["metadata"]["date"] = SEVERITY_EVIDENCE_SINCE
    report["metadata"]["commit"] = commit
    # core's other rules for an audit dated from SEVERITY_EVIDENCE_SINCE (harness version,
    # canonical IDs, precision gates, PEACH), so the score check is what decides
    report["metadata"]["additional"] = {
        "harness_version": "0.1.0-abc1234",
        "precision_gates": {"crit_high_evaluated": 1, "fired": []},
    }
    report["peach_isolation_review"] = {
        "applicable": False,
        "rationale": "single-tenant operator: no tenant boundary to review",
    }
    for finding in report["findings"]:
        finding.pop("fingerprint", None)
        finding.pop("fingerprint_algo", None)
    report["findings"][0]["cvss"] = {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "score": score,
    }
    return report


def test_validate_refuses_a_score_its_vector_does_not_compute_until_rate_cvss(tmp_path, capsys):
    report = _write(tmp_path / "widget-security-audit.json", _report_with_a_typed_score(9.8))
    assert cli(["reporting", "validate", str(report)]) == 1
    out = capsys.readouterr().out
    assert "cvss.score 9.8 is not 7.5" in out
    assert "omit the score or state the computed one" in out
    assert cli(["reporting", "rate-cvss", str(report)]) == 0
    capsys.readouterr()
    assert cli(["reporting", "validate", str(report)]) == 0
    assert "  PASS  widget-security-audit.json" in capsys.readouterr().out


def test_validate_refuses_a_severity_that_is_not_its_vectors_band(tmp_path, capsys):
    document = _report_with_a_typed_score(7.5)
    document["findings"][0]["severity"] = "critical"
    report = _write(tmp_path / "widget-security-audit.json", document)
    assert cli(["reporting", "validate", str(report)]) == 1
    assert "severity 'critical' is not 'high'" in capsys.readouterr().out


def test_validate_accepts_a_vector_without_a_score(tmp_path, capsys):
    document = _report_with_a_typed_score(7.5)
    del document["findings"][0]["cvss"]["score"]
    report = _write(tmp_path / "widget-security-audit.json", document)
    assert cli(["reporting", "validate", str(report)]) == 0
