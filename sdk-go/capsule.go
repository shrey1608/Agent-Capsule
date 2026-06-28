package agentcapsule

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const SDKVersion = "0.1.0"

type Capsule struct {
	Mode         string
	Policy       Policy
	AgentName    string
	AgentVersion string
	TraceDir     string
	lastRun      *runContext
}

type Destination struct {
	ID          string
	Type        string
	Domain      *string
	Provider    string
	Environment string
	Risk        string
}

type ToolFunc func(context.Context, any) (any, error)

type contextKey struct{}

type runContext struct {
	runID        string
	traceID      string
	createdAt    string
	spans        []Span
	destinations map[string]DestinationTrace
	payloads     []payloadStoreRecord
}

type Trace struct {
	TraceSchemaVersion int                `json:"trace_schema_version"`
	TraceID            string             `json:"trace_id"`
	RunID              string             `json:"run_id"`
	Agent              Agent              `json:"agent"`
	Mode               string             `json:"mode"`
	Language           string             `json:"language"`
	RuntimeVersion     string             `json:"runtime_version"`
	SDKVersion         string             `json:"sdk_version"`
	CreatedAt          string             `json:"created_at"`
	Spans              []Span             `json:"spans"`
	Destinations       []DestinationTrace `json:"destinations"`
}

type Agent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Span struct {
	SpanID           string         `json:"span_id"`
	ParentSpanID     *string        `json:"parent_span_id"`
	ComponentType    string         `json:"component_type"`
	ComponentName    string         `json:"component_name"`
	StartTime        string         `json:"start_time"`
	EndTime          string         `json:"end_time"`
	Status           string         `json:"status"`
	PayloadSizeBytes int            `json:"payload_size_bytes"`
	TokenCount       *int           `json:"token_count"`
	ContentHash      string         `json:"content_hash"`
	DataClasses      []string       `json:"data_classes"`
	DestinationID    *string        `json:"destination_id"`
	PolicyDecision   PolicyDecision `json:"policy_decision"`
	ErrorSummary     any            `json:"error_summary"`
	RedactionMarkers []string       `json:"redaction_markers"`
}

type DestinationTrace struct {
	ID                  string   `json:"id"`
	Type                string   `json:"type"`
	Domain              *string  `json:"domain"`
	Provider            string   `json:"provider"`
	Environment         string   `json:"environment"`
	Risk                string   `json:"risk"`
	DeclaredInPolicy    bool     `json:"declared_in_policy"`
	AllowedDataClasses  []string `json:"allowed_data_classes"`
	ObservedDataClasses []string `json:"observed_data_classes"`
}

type PayloadIndexRecord struct {
	PayloadID   string `json:"payload_id"`
	TraceID     string `json:"trace_id"`
	RunID       string `json:"run_id"`
	SpanID      string `json:"span_id"`
	Kind        string `json:"kind"`
	ContentHash string `json:"content_hash"`
	Path        string `json:"path"`
}

type payloadStoreRecord struct {
	PayloadIndexRecord
	Payload any
}

var ErrPolicyViolation = errors.New("agent capsule policy violation")

func NewCapsule(mode string, policy Policy, agentName string) *Capsule {
	return &Capsule{Mode: mode, Policy: policy, AgentName: agentName, AgentVersion: "0.1.0"}
}

func (c *Capsule) WithTraceDir(traceDir string) *Capsule {
	c.TraceDir = traceDir
	return c
}

func (c *Capsule) Run(ctx context.Context, name string, body func(context.Context) error) error {
	suffix := randomSuffix()
	run := &runContext{
		runID:        "run_" + safeID(name) + "_" + suffix,
		traceID:      "trc_" + safeID(name) + "_" + suffix,
		createdAt:    time.Now().UTC().Format(time.RFC3339),
		destinations: map[string]DestinationTrace{},
	}
	c.lastRun = run
	ctx = context.WithValue(ctx, contextKey{}, run)
	err := body(ctx)
	if writeErr := c.writeTraceStoreForRun(run); writeErr != nil && err == nil {
		return writeErr
	}
	return err
}

func (c *Capsule) WrapTool(componentName string, destination Destination, call ToolFunc) ToolFunc {
	return c.wrap("tool_call", componentName, destination, call)
}

func (c *Capsule) WrapModel(componentName string, destination Destination, call ToolFunc) ToolFunc {
	return c.wrap("model_call", componentName, destination, call)
}

func (c *Capsule) Trace() (Trace, error) {
	if c.lastRun == nil {
		return Trace{}, errors.New("no run has completed")
	}
	return c.traceFromRun(c.lastRun), nil
}

func (c *Capsule) WriteTraceStore(traceDir string) (string, error) {
	if c.lastRun == nil {
		return "", errors.New("no run has completed")
	}
	if traceDir == "" {
		traceDir = c.traceDir()
	}
	if traceDir == "" {
		return "", errors.New("traceDir is required to write a local Agent Capsule trace store")
	}
	return writeTraceStore(traceDir, c.traceFromRun(c.lastRun), c.lastRun.payloads)
}

func (c *Capsule) traceFromRun(run *runContext) Trace {
	destinations := []DestinationTrace{}
	for _, destination := range run.destinations {
		destinations = append(destinations, destination)
	}
	sort.Slice(destinations, func(i, j int) bool {
		return destinations[i].ID < destinations[j].ID
	})
	return Trace{
		TraceSchemaVersion: 1,
		TraceID:            run.traceID,
		RunID:              run.runID,
		Agent:              Agent{Name: c.AgentName, Version: c.AgentVersion},
		Mode:               c.Mode,
		Language:           "go",
		RuntimeVersion:     runtime.Version(),
		SDKVersion:         SDKVersion,
		CreatedAt:          run.createdAt,
		Spans:              run.spans,
		Destinations:       destinations,
	}
}

func (c *Capsule) traceDir() string {
	if c.TraceDir != "" {
		return c.TraceDir
	}
	return os.Getenv("AGENT_CAPSULE_TRACE_DIR")
}

func (c *Capsule) writeTraceStoreForRun(run *runContext) error {
	traceDir := c.traceDir()
	if traceDir == "" {
		return nil
	}
	_, err := writeTraceStore(traceDir, c.traceFromRun(run), run.payloads)
	return err
}

func (c *Capsule) wrap(componentType string, componentName string, destination Destination, call ToolFunc) ToolFunc {
	return func(ctx context.Context, payload any) (any, error) {
		run, ok := ctx.Value(contextKey{}).(*runContext)
		if !ok || run == nil {
			return nil, errors.New("Agent Capsule operation requires an active run context")
		}
		dataClasses := ClassifyPayload(payload)
		decision := EvaluatePolicy(c.Policy, destination.ID, destination.Risk, dataClasses, dataClasses, c.Mode)
		start := time.Now().UTC().Format(time.RFC3339)
		status := "ok"
		markers := []string{}
		var result any
		var err error
		guardedPayload := payload

		if c.Mode != "observe" && decision.Action == "block" {
			status = "blocked"
			err = fmt.Errorf("%w: %s", ErrPolicyViolation, decision.Reason)
		} else if c.Mode != "observe" && decision.Action == "require_approval" {
			status = "approval_required"
			err = fmt.Errorf("%w: %s", ErrPolicyViolation, decision.Reason)
		} else {
			if c.Mode != "observe" && decision.Action == "redact" {
				status = "redacted"
				guardedPayload = redactPayload(payload, decision.Fields)
				for _, field := range decision.Fields {
					markers = append(markers, "redact:"+field)
				}
			} else if c.Mode != "observe" && decision.Action == "allow_fields" {
				guardedPayload = allowFieldsPayload(payload, decision.Fields)
				for _, field := range decision.Fields {
					markers = append(markers, "allow_fields:"+field)
				}
			}
			result, err = call(ctx, guardedPayload)
			if err != nil && status == "ok" {
				status = "error"
			}
		}

		c.recordDestination(run, destination, dataClasses)
		c.recordSpan(run, componentType, componentName, start, status, payload, dataClasses, destination.ID, decision, markers)
		return result, err
	}
}

func (c *Capsule) recordDestination(run *runContext, destination Destination, observed []string) {
	rule, declared := c.Policy.Destinations[destination.ID]
	environment := destination.Environment
	if environment == "" {
		environment = "production"
	}
	run.destinations[destination.ID] = DestinationTrace{
		ID:                  destination.ID,
		Type:                destination.Type,
		Domain:              destination.Domain,
		Provider:            destination.Provider,
		Environment:         environment,
		Risk:                destination.Risk,
		DeclaredInPolicy:    declared,
		AllowedDataClasses:  append([]string{}, rule.AllowedData...),
		ObservedDataClasses: observed,
	}
}

func (c *Capsule) recordSpan(run *runContext, componentType string, componentName string, start string, status string, payload any, dataClasses []string, destinationID string, decision PolicyDecision, markers []string) {
	spanID := "spn_" + randomSuffix() + strings.ReplaceAll(fmt.Sprintf("%d", time.Now().UnixNano()), "-", "")
	payloadHash := contentHash(payload)
	run.payloads = append(run.payloads, payloadStoreRecord{
		PayloadIndexRecord: PayloadIndexRecord{
			PayloadID:   spanID + "-input",
			TraceID:     run.traceID,
			RunID:       run.runID,
			SpanID:      spanID,
			Kind:        "input",
			ContentHash: payloadHash,
			Path:        path.Join("payloads", run.traceID, spanID+"-input.enc"),
		},
		Payload: payload,
	})
	run.spans = append(run.spans, Span{
		SpanID:           spanID,
		ParentSpanID:     nil,
		ComponentType:    componentType,
		ComponentName:    componentName,
		StartTime:        start,
		EndTime:          time.Now().UTC().Format(time.RFC3339),
		Status:           status,
		PayloadSizeBytes: payloadSize(payload),
		TokenCount:       nil,
		ContentHash:      payloadHash,
		DataClasses:      dataClasses,
		DestinationID:    &destinationID,
		PolicyDecision:   decision,
		ErrorSummary:     nil,
		RedactionMarkers: markers,
	})
}

func writeTraceStore(traceDir string, trace Trace, payloads []payloadStoreRecord) (string, error) {
	metadataPath := filepath.Join(traceDir, "metadata", trace.TraceID+".json")
	indexPath := filepath.Join(traceDir, "payload-index", trace.TraceID+".json")
	if err := os.MkdirAll(filepath.Dir(metadataPath), 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(indexPath), 0o755); err != nil {
		return "", err
	}
	key, err := loadOrCreateFernetKey(traceDir)
	if err != nil {
		return "", err
	}
	index := []PayloadIndexRecord{}
	for _, record := range payloads {
		index = append(index, record.PayloadIndexRecord)
		payloadPath := filepath.Join(traceDir, record.Path)
		if err := os.MkdirAll(filepath.Dir(payloadPath), 0o755); err != nil {
			return "", err
		}
		encrypted, err := encryptPayloadSidecar(key, trace, record)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(payloadPath, encrypted, 0o600); err != nil {
			return "", err
		}
	}
	if err := writeJSON(metadataPath, trace, 0o644); err != nil {
		return "", err
	}
	if err := writeJSON(indexPath, index, 0o644); err != nil {
		return "", err
	}
	return metadataPath, nil
}

func loadOrCreateFernetKey(traceDir string) ([]byte, error) {
	if envKey := strings.TrimSpace(os.Getenv("AGENT_CAPSULE_TRACE_KEY")); envKey != "" {
		return decodeFernetKey(envKey)
	}
	keyPath := filepath.Join(traceDir, "keys", "local.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		return decodeFernetKey(strings.TrimSpace(string(raw)))
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(base64.URLEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func decodeFernetKey(value string) ([]byte, error) {
	key, err := base64.URLEncoding.DecodeString(value)
	if err != nil {
		key, err = base64.RawURLEncoding.DecodeString(value)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("AGENT_CAPSULE_TRACE_KEY must be a url-safe base64 encoded 32-byte Fernet key")
	}
	return key, nil
}

func encryptPayloadSidecar(key []byte, trace Trace, record payloadStoreRecord) ([]byte, error) {
	signingKey := key[:16]
	encryptionKey := key[16:]
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(map[string]any{
		"payload_schema_version": 1,
		"trace_id":               trace.TraceID,
		"run_id":                 trace.RunID,
		"span_id":                record.SpanID,
		"kind":                   record.Kind,
		"content_hash":           record.ContentHash,
		"payload":                record.Payload,
	})
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	body := make([]byte, 1+8+len(iv)+len(ciphertext))
	body[0] = 0x80
	binary.BigEndian.PutUint64(body[1:9], uint64(time.Now().Unix()))
	copy(body[9:25], iv)
	copy(body[25:], ciphertext)
	mac := hmac.New(sha256.New, signingKey)
	mac.Write(body)
	token := append(body, mac.Sum(nil)...)
	return []byte(base64.URLEncoding.EncodeToString(token)), nil
}

func pkcs7Pad(value []byte, blockSize int) []byte {
	padding := blockSize - len(value)%blockSize
	output := make([]byte, len(value)+padding)
	copy(output, value)
	for i := len(value); i < len(output); i++ {
		output[i] = byte(padding)
	}
	return output
}

func writeJSON(path string, value any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, mode)
}

func redactPayload(value any, fields []string) any {
	return redactNormalized(normalizePayload(value), set(fields), "")
}

func redactNormalized(value any, selected map[string]bool, fieldName string) any {
	if fieldName != "" {
		fieldClass := dataClassForField(fieldName)
		if selected[fieldName] || (fieldClass != "" && selected[fieldClass]) {
			if fieldClass != "" {
				return "[redacted:" + fieldClass + "]"
			}
			return "[redacted:" + fieldName + "]"
		}
	}
	switch typed := value.(type) {
	case map[string]any:
		output := map[string]any{}
		for key, child := range typed {
			output[key] = redactNormalized(child, selected, key)
		}
		return output
	case []any:
		output := make([]any, len(typed))
		for i, child := range typed {
			output[i] = redactNormalized(child, selected, "")
		}
		return output
	default:
		return value
	}
}

func allowFieldsPayload(value any, fields []string) any {
	return allowFieldsNormalized(normalizePayload(value), set(fields), "")
}

func allowFieldsNormalized(value any, selected map[string]bool, fieldName string) any {
	if fieldName != "" {
		fieldClass := dataClassForField(fieldName)
		if fieldClass != "" && !selected[fieldClass] && !selected[fieldName] {
			return "[redacted:allow_fields]"
		}
	}
	switch typed := value.(type) {
	case map[string]any:
		output := map[string]any{}
		for key, child := range typed {
			fieldClass := dataClassForField(key)
			if fieldClass != "" && !selected[fieldClass] && !selected[key] {
				continue
			}
			output[key] = allowFieldsNormalized(child, selected, key)
		}
		return output
	case []any:
		output := make([]any, len(typed))
		for i, child := range typed {
			output[i] = allowFieldsNormalized(child, selected, "")
		}
		return output
	default:
		return value
	}
}

func normalizePayload(value any) any {
	raw, err := json.Marshal(value)
	if err != nil {
		return "[redacted:unserializable]"
	}
	var output any
	if err := json.Unmarshal(raw, &output); err != nil {
		return "[redacted:unserializable]"
	}
	return output
}

func dataClassForField(fieldName string) string {
	return fieldNameDataClasses[strings.ToLower(fieldName)]
}

func contentHash(value any) string {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func payloadSize(value any) int {
	raw, _ := json.Marshal(value)
	return len(raw)
}

func safeID(value string) string {
	lower := strings.ToLower(value)
	builder := strings.Builder{}
	previousUnderscore := false
	for _, char := range lower {
		ok := (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' || char == '_'
		if ok {
			builder.WriteRune(char)
			previousUnderscore = false
		} else if !previousUnderscore {
			builder.WriteRune('_')
			previousUnderscore = true
		}
	}
	slug := strings.Trim(builder.String(), "_")
	if slug == "" {
		return randomSuffix()
	}
	return slug
}

func randomSuffix() string {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return strings.ReplaceAll(fmt.Sprintf("%d", time.Now().UnixNano()), "-", "")
	}
	return hex.EncodeToString(raw)
}
