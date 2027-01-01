package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/mcp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "mcp-stdio":
		runMCPStdio(os.Args[2:])
	case "hash-token":
		runHashToken(os.Args[2:])
	case "policy-keygen":
		os.Exit(runPolicyKeygen(os.Args[2:], os.Stdout, os.Stderr))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: exitward-cli <mcp-stdio|hash-token|policy-keygen> [flags]")
}

func runMCPStdio(args []string) {
	fs := flag.NewFlagSet("mcp-stdio", flag.ExitOnError)
	serverURL := fs.String("server", "http://127.0.0.1:8440/mcp", "Exitward MCP Streamable HTTP endpoint URL")
	tokenEnv := fs.String("token-env", "EXITWARD_MCP_READ_TOKEN", "environment variable containing bearer token")
	tokenFile := fs.String("token-file", "", "optional file containing bearer token")
	_ = fs.Parse(args)

	var token string
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read token file: %v\n", err)
			os.Exit(1)
		}
		token = strings.TrimSpace(string(b))
	} else {
		token = strings.TrimSpace(os.Getenv(*tokenEnv))
	}
	if token == "" {
		fmt.Fprintf(os.Stderr, "bearer token is empty (set %s or --token-file)\n", *tokenEnv)
		os.Exit(1)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var reqMeta struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(line, &reqMeta)

		req, err := http.NewRequest(http.MethodPost, *serverURL, bytes.NewReader(line))
		if err != nil {
			emitBridgeError(reqMeta.ID, fmt.Sprintf("build request: %v", err))
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersion)
		req.Header.Set("Authorization", "Bearer "+token)

		resp, err := client.Do(req)
		if err != nil {
			emitBridgeError(reqMeta.ID, fmt.Sprintf("mcp transport error: %v", err))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted || len(bytes.TrimSpace(body)) == 0 {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			emitBridgeError(reqMeta.ID, fmt.Sprintf("mcp HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
			continue
		}
		fmt.Println(string(bytes.TrimSpace(body)))
	}
}

func emitBridgeError(id json.RawMessage, msg string) {
	if len(id) == 0 || string(id) == "null" {
		fmt.Fprintln(os.Stderr, msg)
		return
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": -32000, "message": msg},
	})
	fmt.Println(string(b))
}

func runHashToken(args []string) {
	fs := flag.NewFlagSet("hash-token", flag.ExitOnError)
	token := fs.String("token", "", "raw token string (or pass via stdin)")
	_ = fs.Parse(args)
	val := *token
	if val == "" {
		b, _ := io.ReadAll(os.Stdin)
		val = strings.TrimSpace(string(b))
	}
	if val == "" {
		fmt.Fprintln(os.Stderr, "empty token")
		os.Exit(1)
	}
	fmt.Println(authz.HashToken(val))
}
