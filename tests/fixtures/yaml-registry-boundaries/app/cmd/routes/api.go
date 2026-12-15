package main

import "net/http"

func Mark()                                    {}
func Paint(http.ResponseWriter, *http.Request) { Mark() }
