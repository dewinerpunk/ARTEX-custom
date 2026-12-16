package server

import "testing"

func TestFingerprintHeadersFromTaskBrief(t *testing.T) {
	desc := "SINGLE-HOST hunt\n\nMANDATORY HEADERS on EVERY request:\n  bugcrowd-id: dewiner\n  flatmates-bugcrowd: E277D811-7BE0-4DC1-BDF8-C3B9394E5C69\n  X-Bug-Bounty: dewiner\n  User-Agent: Mozilla/5.0 (compatible; Bugcrowd-Recon/1.0; x-bug-bounty-dewiner)\n\nTARGET: Flatmates staging"
	goal := "MANDATORY HEADERS on every request: bugcrowd-id: dewiner; flatmates-bugcrowd: E277; X-Bug-Bounty: dewiner; User-Agent: Mozilla/5.0."
	h := fingerprintHeaders(goal, desc)
	for _, k := range []string{"bugcrowd-id", "flatmates-bugcrowd", "X-Bug-Bounty", "User-Agent"} {
		if h[k] == "" {
			t.Fatalf("missing header %s in %v", k, h)
		}
	}
	if _, ok := h["TARGET"]; ok {
		t.Fatal("prose line TARGET must not become a request header")
	}
	if len(h) != 4 {
		t.Fatalf("want 4 headers, got %v", h)
	}
	if h["flatmates-bugcrowd"] != "E277D811-7BE0-4DC1-BDF8-C3B9394E5C69" {
		t.Fatalf("bad flatmates-bugcrowd value: %q", h["flatmates-bugcrowd"])
	}
}
