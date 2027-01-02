package main

import (
	"errors"
	"testing"
)

func TestCLIReportPullRequiresOneAbsoluteLocalProfileOnRunOnly(t *testing.T) {
	for _, name := range []string{"worker-run", "management-run", "worker-init", "management-init", "worker-report-dispatch", "management-profile-set", "worker-status"} {
		for _, args := range [][]string{{"--report-pull", ""}, {"--report-pull", "relative"}, {"--report-pull", "/one", "--report-pull", "/two"}, {"--report-pull", "/one"}} {
			if len(args) == 2 && args[1] == "/one" && (name == "worker-run" || name == "management-run") {
				continue
			}
			if _, err := run(t.Context(), append([]string{name}, args...)); !errors.Is(err, errUsage) {
				t.Fatalf("%s accepted %v: %v", name, args, err)
			}
		}
	}
}
