package main

type A struct{}
func (A) Each(yield func(int) bool) { panic("Each should not run") }
func Mark() {}
func main() {
    Mark()
    stored := (A{}).Each
    _ = stored
    println("only stored")
}
