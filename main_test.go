package main

import "testing"

func TestAppendIssuerPort(t *testing.T) {
	cases := []struct {
		name     string
		issuer   string
		port     string
		want     string
		wantAppl bool
	}{
		{"http public host no port -> append", "http://ec2-x.compute.amazonaws.com/", "8081", "http://ec2-x.compute.amazonaws.com:8081/", true},
		{"http no trailing slash -> append", "http://ec2-x.example.com", "8081", "http://ec2-x.example.com:8081", true},
		{"http localhost no port -> append", "http://localhost/", "8081", "http://localhost:8081/", true},
		{"https tunnel no port -> untouched", "https://abc.trycloudflare.com/", "8081", "https://abc.trycloudflare.com/", false},
		{"http explicit port -> untouched (override hook)", "http://host:80/", "8081", "http://host:80/", false},
		{"http already on listen port -> untouched", "http://host:8081/", "8081", "http://host:8081/", false},
		{"https explicit port -> untouched", "https://host:8443/", "8081", "https://host:8443/", false},
		{"garbage -> untouched", "://not a url", "8081", "://not a url", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, applied := appendIssuerPort(c.issuer, c.port)
			if got != c.want || applied != c.wantAppl {
				t.Errorf("appendIssuerPort(%q,%q) = (%q,%v), want (%q,%v)",
					c.issuer, c.port, got, applied, c.want, c.wantAppl)
			}
		})
	}
}
