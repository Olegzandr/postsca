package main

import "golang.org/x/sync/semaphore"

func main() {
	_ = semaphore.NewWeighted(3)
}
