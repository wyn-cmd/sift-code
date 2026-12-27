package browser

import (
	"slices"
	"testing"
)

func TestLaunchArgsRouteThroughConfiguredProxy(t *testing.T) {
	args := launchArgs(LaunchSpec{ProfileDir: "/tmp/p", Headless: true, Proxy: "http://127.0.0.1:4321"})
	if !slices.Contains(args, "--proxy-server=http://127.0.0.1:4321") {
		t.Fatalf("proxy flag missing: %v", args)
	}
	if !slices.Contains(args, "--proxy-bypass-list=<-loopback>") {
		t.Fatalf("loopback bypass override missing: %v", args)
	}
	if !slices.Contains(args, "--force-webrtc-ip-handling-policy=disable_non_proxied_udp") {
		t.Fatalf("WebRTC UDP confinement missing: %v", args)
	}
	plain := launchArgs(LaunchSpec{ProfileDir: "/tmp/p"})
	for _, a := range plain {
		if a == "--proxy-server=" || a == "--proxy-bypass-list=<-loopback>" || a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" {
			t.Fatalf("proxy flag without proxy configured: %v", plain)
		}
	}
}
