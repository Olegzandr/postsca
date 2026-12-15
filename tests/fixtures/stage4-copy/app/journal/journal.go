package journal

type Log struct {
	Enabled bool
	Flags   map[string]bool
	Cells   [1]bool
	Bits    []bool
}

func (p *Log) SetReady(value bool) { p.Enabled = value }

// Capture the receiver by value at the exact profiled use.
func (p *Log) Commit(key string) Log { return *p }
