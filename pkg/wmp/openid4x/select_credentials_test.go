package openid4x

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func sel(q string) string { return `{"query_id":"` + q + `"}` }

// A selection_handle, the member spec #102 removed from the protocol: it is
// an unknown member of a closed set now, whatever its form (the
// flow-select-credentials-refused-selection-handle vector).
const removedHandle = "Zm9yLXRoZS13YWxsZXQtb25seQ"

func TestParseSelectCredentials(t *testing.T) {
	for name, tc := range map[string]struct {
		in string
		ok bool
	}{
		"consent":                  {`{"consent":true,"selections":[` + sel("pid") + `]}`, true},
		"two queries":              {`{"consent":true,"selections":[` + sel("pid") + `,` + sel("mdl") + `]}`, true},
		"decline":                  {`{"consent":false}`, true},
		"decline empty selections": {`{"consent":false,"selections":[]}`, true},
		"PE descriptor id":         {`{"consent":true,"selections":[` + sel("id:with/odd.chars~") + `]}`, true},
		"consent without":          {`{"consent":true}`, false},
		"consent empty":            {`{"consent":true,"selections":[]}`, false},
		"decline with selections":  {`{"consent":false,"selections":[` + sel("pid") + `]}`, false},
		"consent missing":          {`{"selections":[` + sel("pid") + `]}`, false},
		"consent string":           {`{"consent":"true","selections":[` + sel("pid") + `]}`, false},
		"consent null":             {`{"consent":null}`, false},
		"unknown param":            {`{"consent":false,"note":"x"}`, false},
		"duplicate consent":        {`{"consent":true,"consent":false}`, false},
		"selections null":          {`{"consent":false,"selections":null}`, false},
		"selections object":        {`{"consent":false,"selections":{}}`, false},
		"selection null":           {`{"consent":true,"selections":[null]}`, false},
		"selection credential_id":  {`{"consent":true,"selections":[{"query_id":"pid","credential_id":"c"}]}`, false},
		"old shape":                {`{"consent":true,"selections":[{"credential_id":"c","disclosed_claims":["a"]}]}`, false},
		// The selection_handle of earlier drafts is refused as an unknown
		// member of the closed set (Section 3.2.3.1 after spec #102), in
		// every form it was ever sent in.
		"selection_handle":              {`{"consent":true,"selections":[{"query_id":"pid","selection_handle":"` + removedHandle + `"}]}`, false},
		"selection_handle not a string": {`{"consent":true,"selections":[{"query_id":"pid","selection_handle":7}]}`, false},
		"selection_handle alone":        {`{"consent":true,"selections":[{"selection_handle":"` + removedHandle + `"}]}`, false},
		"missing query id":              {`{"consent":true,"selections":[{}]}`, false},
		"duplicate selection key":       {`{"consent":true,"selections":[{"query_id":"a","query_id":"b"}]}`, false},
		"repeated query id":             {`{"consent":true,"selections":[` + sel("pid") + `,` + sel("pid") + `]}`, false},
		"query id empty":                {`{"consent":true,"selections":[` + sel("") + `]}`, false},
		"query id space":                {`{"consent":true,"selections":[` + sel("my pid") + `]}`, false},
		"query id newline":              {`{"consent":true,"selections":[` + sel(`pid\n`) + `]}`, false},
		"query id nbsp":                 {`{"consent":true,"selections":[` + sel(`a\u00a0b`) + `]}`, false},
		"query id zero width":           {`{"consent":true,"selections":[` + sel(`a\u200bb`) + `]}`, false},
		"query id BOM":                  {`{"consent":true,"selections":[` + sel(`a\ufeffb`) + `]}`, false},
		"query id C1":                   {`{"consent":true,"selections":[` + sel(`a\u0085b`) + `]}`, false},
		"query id too long":             {`{"consent":true,"selections":[` + sel(strings.Repeat("a", 257)) + `]}`, false},
		"trailing brace":                {`{"consent":false}}`, false},
		"trailing bracket":              {`{"consent":false}]`, false},
		"two objects":                   {`{"consent":false} {"consent":false}`, false},
		"not an object":                 {`[]`, false},
		"empty":                         {``, false},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := ParseSelectCredentials(json.RawMessage(tc.in))
			if tc.ok {
				if err != nil || p == nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrSelectCredentials) || p != nil {
				t.Fatalf("accepted or wrong error: %v", err)
			}
		})
	}
}

func TestQueryIDLengthBoundaries(t *testing.T) {
	if !validQueryID(strings.Repeat("a", 256)) || validQueryID(strings.Repeat("a", 257)) {
		t.Error("256 characters is the limit")
	}
	// The limit counts characters, not bytes.
	if !validQueryID(strings.Repeat("é", 256)) {
		t.Error("256 two-byte characters refused")
	}
}

func TestSelectCredentialsErrorsDoNotEchoParams(t *testing.T) {
	for _, in := range []string{
		`{"consent":true,"selections":[{"query_id":"SECRET","SECRET-NAME":"SECRET-VALUE"}]}`,
		`{"consent":true,"selections":[{"query_id":"SECRET VALUE"}]}`,
		`{"consent":true,"selections":[{"query_id":"x","selection_handle":"SECRET-VALUE"}]}`,
		`{"SECRET-NAME":1,"consent":false}`,
	} {
		if _, err := ParseSelectCredentials(json.RawMessage(in)); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: err = %v", in, err)
		}
	}
}

func TestSelectCredentialsCheck(t *testing.T) {
	p, err := ParseSelectCredentials(json.RawMessage(`{"consent":true,"selections":[` + sel("pid") + `,` + sel("mdl") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"pid", "mdl", "other"}
	if err := p.Check(ids); err != nil {
		t.Errorf("the request's own ids: %v", err)
	}
	for name, c := range map[string][]string{
		"unknown query":        {"pid"},
		"no ids":               nil,
		"case differs in a id": {"PID", "mdl"},
	} {
		err := p.Check(c)
		if err == nil || !errors.Is(err, ErrSelectCredentials) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestSelectCredentialsParamsMarshalIsTheClosedShape(t *testing.T) {
	b, err := json.Marshal(SelectCredentialsParams{Consent: true, Selections: []QuerySelection{{"pid"}}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"consent":true,"selections":[{"query_id":"pid"}]}` {
		t.Errorf("wire = %s", b)
	}
	if _, err := ParseSelectCredentials(b); err != nil {
		t.Errorf("own output refused: %v", err)
	}
	if b, _ := json.Marshal(SelectCredentialsParams{}); string(b) != `{"consent":false}` {
		t.Errorf("decline wire = %s", b)
	}
}
