package audit

import "example.org/ci-trials/observe"

func Log(label, value string) {
	observe.Target("audit", "Log", 1, observe.Caller(), value)
}
