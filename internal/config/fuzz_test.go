package config

import (
	"reflect"
	"testing"
)

// FuzzParse checks that a file is either rejected or read into a
// configuration that survives being written out and read again.
func FuzzParse(f *testing.F) {
	f.Add([]byte("version: 1\ntailnet: example.com\npolicy: policy.hujson\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\nsettings:\n  httpsEnabled: false\n  devicesKeyDurationDays: 90\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\nprune: [services, splitDNS]\ndns:\n  magicDNS: true\n  nameservers: [1.1.1.1]\n  searchPaths: []\n  splitDNS: {corp.example.com: [10.0.0.53]}\nservices:\n  svc:web: {ports: [tcp:443], tags: [tag:web], comment: 3.10}\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\ncontacts: {account: ops@example.com}\nsettings: {}\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\nprune: []\nservices: {}\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\nservices:\n  svc:web: {comment: \"\\xff\"}\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\nservices:\n  svc:web: {comment: !!binary aGVsbG8=}\n"))
	f.Add([]byte("version: 1\ntailnet: example.com\nservices:\n  svc:web: {comment: \"\\tfirst\\nsecond\"}\n"))
	f.Add([]byte("version: 1.0\ntailnet: \"-\"\ndns: {<<: {magicDNS: true}}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		out, err := cfg.Marshal()
		if err != nil {
			t.Fatalf("a parsed configuration cannot be written: %v", err)
		}
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("the written configuration is rejected: %v\n%s", err, out)
		}
		if !reflect.DeepEqual(cfg, again) {
			t.Errorf("the configuration changed when written and read again:\n%s", out)
		}
	})
}
