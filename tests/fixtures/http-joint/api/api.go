package api

// Ordinary synthetic operations, with no claim about any real vulnerability.
func Label(first, second string) string { return first + second }

type Pad struct { Name string }

func (p *Pad) Stamp(first, second string) string { return p.Name + first + second }
