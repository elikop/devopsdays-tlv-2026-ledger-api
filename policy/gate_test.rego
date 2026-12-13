package lab.gate_test

import rego.v1

import data.lab.gate

build_id_ev(sig_verified, tree) := {
	"kind": "build-identity",
	"verified": true,
	"predicate": {"signatureVerified": sig_verified, "tree": tree},
}

unit_test_ev(failed) := {
	"kind": "unit-test",
	"verified": true,
	"predicate": {"failed": failed},
}

scan_ev(critical) := {
	"kind": "security-scan",
	"verified": true,
	"predicate": {"critical": critical},
}

good_dev_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "abc123"), unit_test_ev(0)],
}

good_staging_input := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "abc123"), unit_test_ev(0), scan_ev(0)],
}

# Rule 1: allow with valid build-identity (DEV)
test_allow_dev if gate.allow with input as good_dev_input

# Rule 1 deny: no build-identity
test_deny_no_build_identity if "no verified build-identity" in gate.deny with input as {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [unit_test_ev(0)],
}

# Rule 2 deny: signatureVerified == false
test_deny_signature_not_verified if "build-identity signature not verified" in gate.deny with input as {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(false, "abc123"), unit_test_ev(0)],
}

# Rule 3 deny: tree mismatch
test_deny_tree_mismatch if "build-identity tree mismatch" in gate.deny with input as {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "wrongtree"), unit_test_ev(0)],
}

# Rule 4 deny: no unit-test
test_deny_no_unit_test if "no verified unit-test" in gate.deny with input as {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "abc123")],
}

# Rule 4 allow: unit-test present
test_allow_unit_test_present if gate.allow with input as good_dev_input

# Rule 5 deny: unit-test failures
test_deny_unit_test_failures if "unit-test has failures" in gate.deny with input as {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "abc123"), unit_test_ev(2)],
}

# Rule 5 allow: zero failures
test_allow_unit_test_zero_failures if gate.allow with input as good_dev_input

# Rule 6 deny: STAGING without security-scan
test_deny_staging_no_scan if "no verified security-scan" in gate.deny with input as {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "abc123"), unit_test_ev(0)],
}

# Rule 6 allow: DEV does not require security-scan
test_allow_dev_no_scan if gate.allow with input as good_dev_input

# Rule 7 deny: critical findings on STAGING
test_deny_critical_findings if "security-scan has critical findings" in gate.deny with input as {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [build_id_ev(true, "abc123"), unit_test_ev(0), scan_ev(3)],
}

# Rule 7 allow: STAGING with zero criticals
test_allow_staging if gate.allow with input as good_staging_input
