// Package device provides two inert methods for a synthetic identity check.
package device

type Device struct {
	Enabled bool
}

func (*Device) Begin()  {}
func (*Device) Finish() {}
