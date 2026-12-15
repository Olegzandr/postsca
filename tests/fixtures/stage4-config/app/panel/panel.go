package panel

type Panel struct {
	Enabled bool
	Backup  bool
	Options map[string]string
}

func New() *Panel {
	return &Panel{Backup: true, Options: map[string]string{"active": "small", "key": "literal"}}
}

func (p *Panel) SetReady(v bool)       { p.Enabled = v }
func (p *Panel) SetOption(k, v string) { p.Options[k] = v }
func (p *Panel) Show(key string)       {}
