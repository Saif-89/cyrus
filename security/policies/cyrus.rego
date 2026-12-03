package cyrus.iron_gate

default allow := false

deny contains "scanner pipeline is incomplete" if input.pipeline_ok != true

deny contains "one or more required scanner reports are missing" if count(input.missing_required) > 0

deny contains "critical findings must be fixed before release" if input.severity_totals.CRITICAL > 0

deny contains "high findings must be fixed before release" if input.severity_totals.HIGH > 0

allow if {
	input.pipeline_ok == true
	count(input.missing_required) == 0
	input.severity_totals.CRITICAL == 0
	input.severity_totals.HIGH == 0
}
