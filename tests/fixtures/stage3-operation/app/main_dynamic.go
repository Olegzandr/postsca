//go:build dynamic && !connected

package main

func main() { dispatch(dormant) }

func dispatch(callback func()) { callback() }
