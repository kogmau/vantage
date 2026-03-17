// Package llm provides a Groq API client with round-robin key rotation.
// DeepSeek-R1 is accessed via Groq's OpenAI-compatible endpoint.
package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	DefaultModel   = "deepseek-r1-distill-llama-70b"
	DefaultBaseURL = "https://api.groq.com/openai/v1"
	DefaultMaxTokens = 8000
)

// Response holds the parsed LLM output: the <think> reasoning trace
// and the actual content (CRENÇA + OBJETIVO + JSON decision).
type Response struct {
	Think   string // contents of <think>...</think>
	Content string // everything after </think>
}

// Client is a Groq API client with round-robin key rotation and 429 handling.
type Client struct {
	keys    []string
	keyIdx  int
	model   string
	baseURL string
	http    *http.Client
}

// NewClient creates a client using the provided API key pool.
// Keys are tried round-robin; on 429 the next key is used immediately.
func NewClient(keys []string) *Client {
	return &Client{
		keys:    keys,
		model:   DefaultModel,
		baseURL: DefaultBaseURL,
		http:    &http.Client{Timeout: 60 * time.Second},
	}
}

// Available returns true if at least one API key is loaded.
func (c *Client) Available() bool {
	return len(c.keys) > 0
}

// Chat sends a system + user message pair and returns the parsed response.
// Retries through all keys on 429 before returning an error.
func (c *Client) Chat(system, user string) (Response, error) {
	if !c.Available() {
		return Response{}, fmt.Errorf("no Groq API keys configured (set GROQ_API_KEY or use --groq-keys)")
	}

	payload := chatRequest{
		Model: c.model,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		MaxTokens:   DefaultMaxTokens,
		Temperature: 0.6,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return Response{}, fmt.Errorf("marshal request: %w", err)
	}

	// Try each key once on 429; other errors retry once on the same key.
	attempts := len(c.keys) + 1
	for i := 0; i < attempts; i++ {
		key := c.keys[c.keyIdx%len(c.keys)]
		resp, statusCode, err := c.doRequest(key, body)
		if err != nil {
			return Response{}, err
		}
		switch statusCode {
		case 200:
			return resp, nil
		case 429:
			// Rate limited — rotate to next key.
			c.keyIdx++
			time.Sleep(500 * time.Millisecond)
			continue
		case 401, 403:
			// Bad key — skip permanently.
			c.keyIdx++
			continue
		default:
			return Response{}, fmt.Errorf("Groq API HTTP %d: %s", statusCode, resp.Content)
		}
	}
	return Response{}, fmt.Errorf("all %d Groq keys exhausted (rate limited)", len(c.keys))
}

func (c *Client) doRequest(apiKey string, body []byte) (Response, int, error) {
	req, err := http.NewRequest("POST", c.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Response{}, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return Response{}, 0, fmt.Errorf("HTTP request: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		return Response{Content: string(raw)}, resp.StatusCode, nil
	}

	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return Response{}, resp.StatusCode, fmt.Errorf("parse response: %w", err)
	}
	if cr.Error != nil {
		return Response{Content: cr.Error.Message}, resp.StatusCode, nil
	}
	if len(cr.Choices) == 0 {
		return Response{}, resp.StatusCode, fmt.Errorf("empty choices in response")
	}

	content := cr.Choices[0].Message.Content
	think, rest := ExtractThink(content)
	c.keyIdx++ // advance key index to distribute load
	return Response{Think: think, Content: rest}, 200, nil
}

// KeysFromEnv reads Groq API keys from environment variables.
// Tries GROQ_API_KEY_1 through GROQ_API_KEY_8, then falls back to GROQ_API_KEY.
func KeysFromEnv() []string {
	var keys []string
	for i := 1; i <= 8; i++ {
		if k := os.Getenv(fmt.Sprintf("GROQ_API_KEY_%d", i)); k != "" {
			keys = append(keys, strings.TrimSpace(k))
		}
	}
	if len(keys) == 0 {
		if k := os.Getenv("GROQ_API_KEY"); k != "" {
			keys = append(keys, strings.TrimSpace(k))
		}
	}
	return keys
}

// KeysFromFlag parses a comma-separated key string (from --groq-keys flag).
// Returns nil if flagValue is empty.
func KeysFromFlag(flagValue string) []string {
	if flagValue == "" {
		return nil
	}
	var keys []string
	for _, k := range strings.Split(flagValue, ",") {
		k = strings.TrimSpace(k)
		if k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

// ResolveKeys returns keys from flag (priority) or env, combined.
func ResolveKeys(flagValue string) []string {
	if flagKeys := KeysFromFlag(flagValue); len(flagKeys) > 0 {
		return flagKeys
	}
	return KeysFromEnv()
}

// ── internal types ────────────────────────────────────────────────────────────

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens"`
	Temperature float64       `json:"temperature"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}
