package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeStrictJSONRejectsUnknownFieldsAndTrailingValues(t *testing.T) {
	type request struct {
		Name string `json:"name"`
	}
	tests := []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"name":"ok","unexpected":true}`},
		{name: "second JSON value", body: `{"name":"ok"} {}`},
		{name: "trailing scalar", body: `{"name":"ok"} false`},
		{name: "malformed trailing data", body: `{"name":"ok"} x`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got request
			err := decodeStrictJSON(json.NewDecoder(strings.NewReader(tt.body)), &got)
			if err == nil {
				t.Fatal("decodeStrictJSON accepted invalid request")
			}
		})
	}
	t.Run("one value and whitespace", func(t *testing.T) {
		var got request
		if err := decodeStrictJSON(json.NewDecoder(strings.NewReader("{\"name\":\"ok\"} \n\t")), &got); err != nil {
			t.Fatalf("decodeStrictJSON rejected one value: %v", err)
		}
		if got.Name != "ok" {
			t.Fatalf("name = %q", got.Name)
		}
	})
}

func TestDecodeStrMapJSONNull(t *testing.T) {
	m := decodeStrMap(json.RawMessage("null"))
	if m == nil {
		t.Fatal("JSON null must decode to an empty map, not nil")
	}
	m["NODE_EXTRA_CA_CERTS"] = "/tmp/ca.pem"
	if m["NODE_EXTRA_CA_CERTS"] != "/tmp/ca.pem" {
		t.Fatal("decoded map must be writable")
	}

	empty := decodeStrMap(nil)
	if empty == nil {
		t.Fatal("empty input must decode to an empty map")
	}

	got := decodeStrMap(json.RawMessage(`{"FOO":"bar"}`))
	if got["FOO"] != "bar" {
		t.Fatalf("got %#v", got)
	}

	invalid := decodeStrMap(json.RawMessage(`["not","an","object"]`))
	if invalid == nil {
		t.Fatal("invalid JSON must decode to an empty map")
	}
}
