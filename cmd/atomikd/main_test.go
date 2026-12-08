package main

import "testing"

func TestIsLoopbackAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:7681", "[::1]:7681"} {
		if !isLoopbackAddress(address) {
			t.Errorf("%q should be loopback", address)
		}
	}
	for _, address := range []string{"0.0.0.0:7681", "192.0.2.10:7681", "localhost:7681", "7681"} {
		if isLoopbackAddress(address) {
			t.Errorf("%q must not be accepted as a loopback address", address)
		}
	}
}
