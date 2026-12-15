package display

import "example.org/ci-trials/observe"

func Show(value string) {
	observe.Target("display", "Show", 0, observe.Caller(), value)
}
