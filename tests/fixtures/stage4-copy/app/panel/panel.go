package panel

type Panel struct {
	Enabled bool
	Flags   map[string]bool
	Cells   [1]bool
	Bits    []bool
}

func (p *Panel) SetReady(value bool) { p.Enabled = value }

// Capture the receiver by value at the exact profiled use.
func (p *Panel) Show(key string) Panel { return *p }
