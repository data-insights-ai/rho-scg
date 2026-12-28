package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func serve(t *testing.T, messages ...string) []map[string]any {
	t.Helper()
	s := Server{Name: "scg", Version: "1", Instructions: "Ask first.", Tools: []Tool{{
		Name: "echo", InputSchema: map[string]any{"type": "object"},
		Call: func(_ context.Context, raw json.RawMessage) (any, error) {
			var in struct{ Text string }
			if err := Arguments(raw, &in); err != nil {
				return nil, err
			}
			if in.Text == "" {
				return nil, errors.New("no text")
			}
			return map[string]string{"said": in.Text}, nil
		},
	}}}
	var out bytes.Buffer
	if err := s.Serve(t.Context(), strings.NewReader(strings.Join(messages, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var answers []map[string]any
	for line := range strings.Lines(out.String()) {
		var a map[string]any
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatalf("%q is not a message: %v", line, err)
		}
		answers = append(answers, a)
	}
	return answers
}

func TestServe(t *testing.T) {
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	for name, tt := range map[string]struct{ message, want string }{
		"discover":                {`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + meta + `}}`, `"supportedVersions":["2026-07-28"]`},
		"list":                    {`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta + `}}`, `"name":"echo"`},
		"call":                    {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"a\nb"},` + meta + `}}`, `"structuredContent":{"said":"a\nb"}`},
		"a call that fails":       {`{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"echo","arguments":{}}}`, `"isError":true`},
		"without arguments":       {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`, `"isError":true`},
		"an unknown tool":         {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`, `"code":-32602`},
		"an unknown version":      {`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2099-01-01"}}}`, `"code":-32022`},
		"a handshake":             {`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}`, `"protocolVersion":"2025-06-18"`},
		"a handshake of tomorrow": {`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}`, `"protocolVersion":"2025-11-25"`},
		"ping":                    {`{"jsonrpc":"2.0","id":1,"method":"ping"}`, `"result":{}`},
		"an unknown method":       {`{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`, `"code":-32601`},
		"no JSON":                 {`hello`, `"code":-32700`},
		"no request":              {`{"jsonrpc":"2.0","id":4}`, `"code":-32600`},
	} {
		answers := serve(t, tt.message)
		if len(answers) != 1 {
			t.Errorf("%s: %d answers", name, len(answers))
			continue
		}
		if got, _ := json.Marshal(answers[0]); !strings.Contains(string(got), tt.want) {
			t.Errorf("%s: %s; want %s", name, got, tt.want)
		}
	}
}

func TestServe_AnswersInOrderAndNotToNotifications(t *testing.T) {
	answers := serve(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, ``, `{"jsonrpc":"2.0","id":"two","method":"ping"}`)
	if len(answers) != 2 || answers[0]["id"] != 1.0 || answers[1]["id"] != "two" {
		t.Errorf("%v", answers)
	}
}
