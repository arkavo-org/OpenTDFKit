package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"
)

// rebind gives f a policy with the given uuid and a binding that verifies.
func rebind(f *fixture, uuid string) {
	f.PolicyBase64 = base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(
		`{"uuid":%q,"body":{"dataAttributes":[],"dissem":[]}}`, uuid)))
	dek, _ := base64.StdEncoding.DecodeString(f.DEKBase64)
	mac := hmac.New(sha256.New, dek)
	mac.Write([]byte(f.PolicyBase64))
	f.KAO.PolicyBinding.Hash = base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// A rebound policy with a lowercase uuid still verifies, so the cases below
// fail on the uuid alone.
func TestVerifyAcceptsReboundLowercasePolicy(t *testing.T) {
	f := generate()
	rebind(&f, "0f8fad5b-d9cb-469f-a165-70867728950e")
	if err := verifyFixture(f); err != nil {
		t.Fatalf("verify = %v", err)
	}
}

// A fixture generate() writes the way go does must verify.
func TestVerifyAcceptsGeneratedFixture(t *testing.T) {
	if err := verifyFixture(generate()); err != nil {
		t.Fatalf("verify(generate()) = %v", err)
	}
}

// Each mutation must make verify fail. The field checks catch a writer that
// spells a key access object field differently from go's JSON tags.
func TestVerifyRejectsBadFixtures(t *testing.T) {
	tamper := func(s string) string {
		b := []byte(s)
		if b[10] == 'A' {
			b[10] = 'B'
		} else {
			b[10] = 'A'
		}
		return string(b)
	}
	cases := map[string]func(*fixture){
		"empty url":            func(f *fixture) { f.KAO.URL = "" },
		"wrong protocol":       func(f *fixture) { f.KAO.Protocol = "" },
		"empty schemaVersion":  func(f *fixture) { f.KAO.SchemaVersion = "" },
		"empty kid":            func(f *fixture) { f.KAO.Kid = "" },
		"wrong type":           func(f *fixture) { f.KAO.Type = "wrapped" },
		"tampered policy":      func(f *fixture) { f.PolicyBase64 = tamper(f.PolicyBase64) },
		"tampered binding":     func(f *fixture) { f.KAO.PolicyBinding.Hash = tamper(f.KAO.PolicyBinding.Hash) },
		"tampered wrapped key": func(f *fixture) { f.KAO.WrappedKey = tamper(f.KAO.WrappedKey) },
		"tampered response":    func(f *fixture) { f.Response.WrappedKeyBase64 = tamper(f.Response.WrappedKeyBase64) },
		// The binding is recomputed, so only the Policy ID check can refuse these.
		"uppercase policy uuid":    func(f *fixture) { rebind(f, "0F8FAD5B-D9CB-469F-A165-70867728950E") },
		"unhyphenated policy uuid": func(f *fixture) { rebind(f, "0f8fad5bd9cb469fa16570867728950e") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := generate()
			mutate(&f)
			if err := verifyFixture(f); err == nil {
				t.Fatal("verify accepted a bad fixture")
			}
		})
	}
}
