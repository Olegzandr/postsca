package impl

type Handle struct{}
var Calls int
func (Handle) Close() { Calls++ }
