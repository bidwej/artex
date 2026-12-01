package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestActivityDTOParsesTypedLLMMetadata(t *testing.T) {
	activity := db.Activity{
		Metadata: json.RawMessage(`{"llm_transition":{"mode":"manual","reason":"operator change"}}`),
	}
	dto := activityDTO(activity)
	if dto.Metadata == nil || dto.Metadata.LLMTransition.Mode != "manual" {
		t.Fatalf("activity metadata was not decoded: %#v", dto.Metadata)
	}
	encoded, err := json.Marshal(dto)
	if err != nil {
		t.Fatalf("marshal activity DTO: %v", err)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatalf("decode activity DTO JSON: %v", err)
	}
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(result["metadata"], &metadata); err != nil {
		t.Fatalf("decode typed metadata JSON: %v", err)
	}
	if _, ok := metadata["llm_transition"]; !ok {
		t.Fatalf("typed metadata omitted llm_transition: %s", result["metadata"])
	}
}

func TestActivityDTOOmitsUnknownMetadataFields(t *testing.T) {
	activity := db.Activity{Metadata: json.RawMessage(`{"unexpected":true}`)}
	if dto := activityDTO(activity); dto.Metadata != nil {
		t.Fatalf("unknown metadata unexpectedly crossed the API boundary: %#v", dto.Metadata)
	}
}
