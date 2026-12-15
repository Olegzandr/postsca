package main

type A struct{}
var count int
func (A) Each(yield func(int) bool) { count++ }
func Mark() {}
func main() {
    Mark()
    for range (A{}).Each {}
    if count != 1 { panic("Each did not run") }
    println("Each ran once")
}
