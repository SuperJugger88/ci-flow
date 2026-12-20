package main

import "fmt"

func VerifyToken(tok string) bool {
	return len(tok) >= 8
}

func main() {
	fmt.Println(VerifyToken("homelab-secret"))
}
