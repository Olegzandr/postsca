package main

type A struct{}
type B struct{}

func (A) Close()      {}
func (B) Close()      {}
func (*A) Refresh()   {}
func (A) Signal()     {}
func (B) Signal()     {}
func (A) StoredOnly() {}

func signal(value interface{ Signal() }) { value.Signal() }

func main() {
	var a A
	var b B
	a.Close()
	a.Refresh()
	f := a.StoredOnly
	_ = f
	g := b.Close
	_ = g
	signal(a)
	signal(b)
}
