// Package mcp serves tools to AI agents over the Model Context Protocol, on
// standard input and output.
//
// It speaks the version of 2026-07-28, where every request stands for itself,
// and the ones before it, which begin with a handshake.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

const current = "2026-07-28"

// withHandshake are the older versions, the newest first.
var withHandshake = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const (
	codeParse       = -32700
	codeRequest     = -32600
	codeMethod      = -32601
	codeParams      = -32602
	codeVersion     = -32022
	metaVersion     = "io.modelcontextprotocol/protocolVersion"
	metaServer      = "io.modelcontextprotocol/serverInfo"
	maxMessage      = 1 << 20
	listFor         = 3_600_000 // milliseconds a client may keep the list
	resultComplete  = "complete"
	jsonrpcVersion  = "2.0"
	methodCallTool  = "tools/call"
	methodListTools = "tools/list"
)

// Tool is something an agent can call.
type Tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	// Call answers with something that becomes JSON. An error is told to the
	// agent, which may try again with other arguments.
	Call func(ctx context.Context, arguments json.RawMessage) (any, error) `json:"-"`
}

// Server is what is served.
type Server struct {
	Name, Version string
	Instructions  string
	Tools         []Tool
}

type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type response struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type object = map[string]any

// Serve answers requests one after the other until in ends.
func (s Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, maxMessage)
	enc := json.NewEncoder(out) // one line each
	for lines.Scan() {
		if len(lines.Bytes()) == 0 {
			continue
		}
		res := response{Version: jsonrpcVersion, ID: json.RawMessage("null")}
		var req request
		switch err := json.Unmarshal(lines.Bytes(), &req); {
		case err != nil:
			res.Error = &rpcError{Code: codeParse, Message: "not a JSON-RPC message"}
		case len(req.ID) == 0 && req.Method != "":
			continue // a notification
		case req.Version != jsonrpcVersion || req.Method == "":
			res.Error = &rpcError{Code: codeRequest, Message: "not a JSON-RPC 2.0 request"}
		default:
			res.ID = req.ID
			res.Result, res.Error = s.answer(ctx, req)
		}
		if err := enc.Encode(res); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return lines.Err()
}

func (s Server) answer(ctx context.Context, req request) (any, *rpcError) {
	var params struct {
		Meta            map[string]json.RawMessage `json:"_meta"`
		ProtocolVersion string                     `json:"protocolVersion"`
		Name            string                     `json:"name"`
		Arguments       json.RawMessage            `json:"arguments"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{Code: codeParams, Message: "params: " + err.Error()}
		}
	}
	if raw, ok := params.Meta[metaVersion]; ok {
		var version string
		if err := json.Unmarshal(raw, &version); err != nil || version != current && !slices.Contains(withHandshake, version) {
			return nil, &rpcError{Code: codeVersion, Message: "unsupported protocol version", Data: object{"supported": []string{current}, "requested": version}}
		}
	}
	info := object{"name": s.Name, "version": s.Version}
	capabilities := object{"tools": object{}}
	switch req.Method {
	case "server/discover":
		return object{
			"resultType": resultComplete, "supportedVersions": []string{current}, "capabilities": capabilities,
			"instructions": s.Instructions, "ttlMs": listFor, "cacheScope": "public", "_meta": object{metaServer: info},
		}, nil
	case "initialize":
		version := params.ProtocolVersion
		if !slices.Contains(withHandshake, version) {
			version = withHandshake[0]
		}
		return object{"protocolVersion": version, "capabilities": capabilities, "serverInfo": info, "instructions": s.Instructions}, nil
	case "ping":
		return object{}, nil
	case methodListTools:
		return object{"resultType": resultComplete, "tools": s.Tools, "ttlMs": listFor, "cacheScope": "public"}, nil
	case methodCallTool:
		i := slices.IndexFunc(s.Tools, func(t Tool) bool { return t.Name == params.Name })
		if i < 0 {
			return nil, &rpcError{Code: codeParams, Message: fmt.Sprintf("Unknown tool: %q", params.Name)}
		}
		return call(ctx, s.Tools[i], params.Arguments), nil
	}
	return nil, &rpcError{Code: codeMethod, Message: "Method not found"}
}

func call(ctx context.Context, t Tool, arguments json.RawMessage) object {
	result, err := t.Call(ctx, arguments)
	var text []byte
	if err == nil {
		text, err = json.Marshal(result)
	}
	if err != nil {
		return object{"resultType": resultComplete, "isError": true, "content": []object{{"type": "text", "text": err.Error()}}}
	}
	return object{"resultType": resultComplete, "isError": false, "structuredContent": result, "content": []object{{"type": "text", "text": string(text)}}}
}

// Arguments reads the arguments of a call into dst.
func Arguments(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return errors.New("arguments are missing")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("arguments: %w", err)
	}
	return nil
}
