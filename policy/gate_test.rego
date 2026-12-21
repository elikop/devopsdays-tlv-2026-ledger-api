package lab.gate

import rego.v1

# Shared base: a clean DEV input with all required evidence passing.
base_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 0},
		},
	],
}

# --- allow ---

test_allow_dev if {
	allow with input as base_input
}

test_allow_staging if {
	allow with input as object.union(base_input, {
		"stage": "STAGING",
		"evidence": array.concat(base_input.evidence, [{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 0, "high": 0},
		}]),
	})
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as object.union(base_input, {"evidence": []})
}

test_allow_has_build_identity if {
	not deny["no verified build-identity evidence"] with input as base_input
}

# --- deny: signature not verified ---

test_deny_signature_not_verified if {
	deny["build-identity signature not verified"] with input as object.union(base_input, {"evidence": [{
		"kind": "build-identity",
		"verified": true,
		"predicate": {"signatureVerified": false, "tree": "abc123"},
	}]})
}

test_allow_signature_verified if {
	not deny["build-identity signature not verified"] with input as base_input
}

# --- deny: wrong tree ---

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as object.union(base_input, {"evidence": [{
		"kind": "build-identity",
		"verified": true,
		"predicate": {"signatureVerified": true, "tree": "wrong"},
	}]})
}

test_allow_correct_tree if {
	not deny["build-identity belongs to different content"] with input as base_input
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as object.union(base_input, {"evidence": [{
		"kind": "build-identity",
		"verified": true,
		"predicate": {"signatureVerified": true, "tree": "abc123"},
	}]})
}

test_allow_has_unit_test if {
	not deny["no verified unit-test evidence"] with input as base_input
}

# --- deny: unit-test failures ---

test_deny_unit_test_failures if {
	deny["unit-test has failures"] with input as object.union(base_input, {"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 1},
		},
	]})
}

test_allow_unit_test_no_failures if {
	not deny["unit-test has failures"] with input as base_input
}

# --- deny: no security-scan (STAGING only) ---

test_deny_staging_no_scan if {
	deny["no verified security-scan evidence"] with input as object.union(base_input, {"stage": "STAGING"})
}

test_allow_dev_no_scan if {
	not deny["no verified security-scan evidence"] with input as base_input
}

# --- deny: security-scan critical (STAGING only) ---

test_deny_staging_critical if {
	deny["security-scan has critical findings"] with input as object.union(base_input, {
		"stage": "STAGING",
		"evidence": array.concat(base_input.evidence, [{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 1, "high": 0},
		}]),
	})
}

test_allow_staging_no_critical if {
	not deny["security-scan has critical findings"] with input as object.union(base_input, {
		"stage": "STAGING",
		"evidence": array.concat(base_input.evidence, [{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 0, "high": 2},
		}]),
	})
}
