package cyrus.iron_gate

test_allow_clean_complete_run if {
	allow with input as {
		"pipeline_ok": true,
		"missing_required": [],
		"severity_totals": {"CRITICAL": 0, "HIGH": 0},
	}
}

test_block_high_finding if {
	not allow with input as {
		"pipeline_ok": true,
		"missing_required": [],
		"severity_totals": {"CRITICAL": 0, "HIGH": 1},
	}
}

test_block_missing_scanner if {
	not allow with input as {
		"pipeline_ok": true,
		"missing_required": ["zap"],
		"severity_totals": {"CRITICAL": 0, "HIGH": 0},
	}
}

test_block_incomplete_pipeline if {
	not allow with input as {
		"pipeline_ok": false,
		"missing_required": [],
		"severity_totals": {"CRITICAL": 0, "HIGH": 0},
	}
}
