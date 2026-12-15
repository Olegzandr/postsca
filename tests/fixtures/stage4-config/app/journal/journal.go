package journal

type Log struct {
	Enabled bool
	Backup  bool
	Options map[string]string
}

func New() *Log {
	return &Log{Backup: true, Options: map[string]string{"active": "small", "key": "literal"}}
}

func (p *Log) SetReady(v bool)       { p.Enabled = v }
func (p *Log) SetOption(k, v string) { p.Options[k] = v }
func (p *Log) Commit(key string)     {}
