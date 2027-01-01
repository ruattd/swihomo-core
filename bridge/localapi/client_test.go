package localapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRequestEndpoints(t *testing.T) {
	client := New()
	defer client.Close()

	code, body, err := client.Request("GET", "/version", nil)
	if err != nil {
		t.Fatalf("GET /version returned error: %v", err)
	}
	if code != 200 {
		t.Fatalf("GET /version status = %d, want 200 (body=%s)", code, string(body))
	}
	if !strings.Contains(string(body), `"version"`) {
		t.Fatalf("GET /version unexpected body: %s", string(body))
	}

	// Network Extension guardrails must remain enforced through LocalClient.
	for _, path := range []string{"/restart", "/upgrade"} {
		code, body, err = client.Request("POST", path, nil)
		if err != nil {
			t.Fatalf("POST %s returned error: %v", path, err)
		}
		if code != 403 {
			t.Fatalf("POST %s status = %d, want 403 (body=%s)", path, code, string(body))
		}
	}

	// Invalid path should surface as a transport/validation error.
	if _, _, err := client.Request("GET", "relative/path", nil); err == nil {
		t.Fatalf("expected error for invalid relative path")
	}
}

func TestStreamImmediateFirstFrameAndCancel(t *testing.T) {
	client := New()
	defer client.Close()

	// /traffic should emit its first frame immediately without waiting 1s.
	id, err := client.StreamOpen("GET", "/traffic", nil)
	if err != nil {
		t.Fatalf("StreamOpen /traffic failed: %v", err)
	}
	if id <= 100 {
		t.Fatalf("stream id = %d, want > 100", id)
	}

	start := time.Now()
	data, eof := client.StreamRead(id, 500*time.Millisecond)
	if eof {
		t.Fatalf("unexpected EOF on /traffic stream")
	}
	if len(data) == 0 {
		t.Fatalf("expected immediate /traffic frame, got empty data after %v", time.Since(start))
	}
	var traffic struct {
		Up        int64 `json:"up"`
		Down      int64 `json:"down"`
		UpTotal   int64 `json:"upTotal"`
		DownTotal int64 `json:"downTotal"`
	}
	if err := json.Unmarshal(data, &traffic); err != nil {
		t.Fatalf("invalid /traffic JSON %q: %v", string(data), err)
	}

	client.StreamClose(id)
	if _, eof := client.StreamRead(id, 50*time.Millisecond); !eof {
		t.Fatalf("expected EOF after StreamClose")
	}
}

func TestMemoryStreamImmediateNonZeroFirstFrame(t *testing.T) {
	client := New()
	defer client.Close()

	id, err := client.StreamOpen("GET", "/memory", nil)
	if err != nil {
		t.Fatalf("StreamOpen /memory failed: %v", err)
	}
	defer client.StreamClose(id)

	data, eof := client.StreamRead(id, 500*time.Millisecond)
	if eof || len(data) == 0 {
		t.Fatalf("expected immediate /memory frame, got len=%d eof=%v", len(data), eof)
	}
	var mem struct {
		Inuse uint64 `json:"inuse"`
	}
	if err := json.Unmarshal(data, &mem); err != nil {
		t.Fatalf("invalid /memory JSON %q: %v", string(data), err)
	}
	if mem.Inuse == 0 {
		t.Fatalf("expected real non-zero first /memory frame from LocalClient, got 0")
	}
}

func TestConnectionsStreamingAndInvalidIntervalEOF(t *testing.T) {
	client := New()
	defer client.Close()

	// Valid HTTP streaming on /connections?interval=50.
	id, err := client.StreamOpen("GET", "/connections?interval=50", nil)
	if err != nil {
		t.Fatalf("StreamOpen /connections failed: %v", err)
	}
	data, eof := client.StreamRead(id, 500*time.Millisecond)
	if eof || len(data) == 0 {
		t.Fatalf("expected immediate /connections frame, got len=%d eof=%v", len(data), eof)
	}
	client.StreamClose(id)

	// Invalid interval should return 400 and mark the stream EOF.
	errID, err := client.StreamOpen("GET", "/connections?interval=bad", nil)
	if err != nil {
		t.Fatalf("StreamOpen invalid interval returned unexpected error: %v", err)
	}
	defer client.StreamClose(errID)

	errData, eof := client.StreamRead(errID, 500*time.Millisecond)
	if !eof {
		t.Fatalf("expected EOF on HTTP 400 stream response (data=%q)", string(errData))
	}
}

func TestCloseWakesBlockedReaderAndRejectsFurtherCalls(t *testing.T) {
	client := New()

	id, err := client.StreamOpen("GET", "/logs?level=error", nil)
	if err != nil {
		t.Fatalf("StreamOpen /logs failed: %v", err)
	}

	done := make(chan bool, 1)
	go func() {
		_, eof := client.StreamRead(id, 5*time.Second)
		done <- eof
	}()

	time.Sleep(30 * time.Millisecond)
	client.Close()

	select {
	case eof := <-done:
		if !eof {
			t.Fatalf("expected EOF after Client.Close()")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("blocked StreamRead did not wake promptly after Client.Close()")
	}

	if _, _, err := client.Request("GET", "/version", nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("Request after Close error = %v, want ErrClosed", err)
	}
	if _, err := client.StreamOpen("GET", "/traffic", nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("StreamOpen after Close error = %v, want ErrClosed", err)
	}
}
