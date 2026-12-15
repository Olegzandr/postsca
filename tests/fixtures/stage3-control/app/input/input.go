package input

import "example.org/ci-trials/observe"

func Read(value string) string {
	observe.Source(observe.Caller(), value)
	return value
}
