package main

type A struct{}
type Alias = A
var count int
func (Alias) Close() { count++ }
func main() {
    var a Alias
    a.Close()
    if count != 1 { panic("Close did not run") }
    println("Close ran once")
}
