package api

import "example.org/method-control/impl"
type Handle = impl.Handle

type Other impl.Handle
func (Other) Close() {}
