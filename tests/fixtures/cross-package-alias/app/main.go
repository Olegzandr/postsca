package main

import (
    "example.org/method-control/api"
    "example.org/method-control/impl"
)

func main() {
    var h api.Handle
    h.Close()
    if impl.Calls != 1 { panic("expected one method call") }
    println("impl.Handle.Close: 1")
}
