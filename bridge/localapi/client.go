// Package localapi adapts mihomo's in-process route.LocalClient to Swihomo's
// request/response and long-poll stream C FFI.
package localapi

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/hub/route"
)

// ErrClosed reports that the local API client has been closed because the core stopped.
var ErrClosed = errors.New("mihomo core is not running")

// Stream IDs start above the bridge's error-code range (< 100) and increase
// monotonically across core restarts so a stale close from a previous session
// cannot affect a newly opened stream.
var nextStreamID atomic.Uint64

func init() {
	nextStreamID.Store(100)
}

// Client wraps route.LocalClient with a managed lifecycle and buffered pull
// streams suitable for crossing the Network Extension app-message boundary.
type Client struct {
	local  *route.LocalClient
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	streams map[uint64]*stream
}

type stream struct {
	mu     sync.Mutex
	buffer bytes.Buffer
	closed bool
	notify chan struct{}
	cancel context.CancelFunc
}

// New constructs a Client backed by a fresh route.LocalClient.
func New() *Client {
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		local:   route.NewLocalClient(),
		ctx:     ctx,
		cancel:  cancel,
		streams: make(map[uint64]*stream),
	}
}

// Request dispatches a single in-process controller API call and returns the
// HTTP status code and response body.
func (c *Client) Request(method, target string, body []byte) (int, []byte, error) {
	if c.ctx.Err() != nil {
		return 0, nil, ErrClosed
	}
	code, data, err := c.local.Call(c.ctx, method, target, body)
	if err != nil {
		if c.ctx.Err() != nil {
			return 0, nil, ErrClosed
		}
		return 0, nil, err
	}
	return code, data, nil
}

// StreamOpen starts an in-process streaming controller API subscription and
// returns a stream identifier (> 100) whose buffered frames can be drained with
// StreamRead.
func (c *Client) StreamOpen(method, target string, body []byte) (uint64, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, ErrClosed
	}
	c.mu.Unlock()

	streamCtx, streamCancel := context.WithCancel(c.ctx)
	s := &stream{
		notify: make(chan struct{}, 1),
		cancel: streamCancel,
	}

	_, err := c.local.Subscribe(streamCtx, method, target, body, func(code int, data []byte) {
		s.mu.Lock()
		if !s.closed {
			if len(data) > 0 {
				_, _ = s.buffer.Write(data)
			}
			// Upstream Subscribe does not expose a handler-done signal; mark
			// HTTP error responses closed immediately so callers observe EOF
			// instead of polling indefinitely.
			if code >= 400 {
				s.closed = true
				s.cancel()
			}
			select {
			case s.notify <- struct{}{}:
			default:
			}
		}
		s.mu.Unlock()
	})
	if err != nil {
		streamCancel()
		if c.ctx.Err() != nil {
			return 0, ErrClosed
		}
		return 0, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		s.close()
		return 0, ErrClosed
	}
	id := nextStreamID.Add(1)
	c.streams[id] = s
	c.mu.Unlock()
	return id, nil
}

// StreamRead drains buffered chunks from a stream. When empty and still open,
// it blocks until data arrives, the stream closes, or timeout elapses.
func (c *Client) StreamRead(id uint64, timeout time.Duration) (data []byte, eof bool) {
	c.mu.Lock()
	s, ok := c.streams[id]
	c.mu.Unlock()
	if !ok {
		return nil, true
	}

	s.mu.Lock()
	empty := s.buffer.Len() == 0 && !s.closed
	s.mu.Unlock()

	if empty && timeout > 0 {
		timer := time.NewTimer(timeout)
		select {
		case <-s.notify:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buffer.Len() > 0 {
		data = append([]byte(nil), s.buffer.Bytes()...)
		s.buffer.Reset()
	}
	return data, s.closed
}

// StreamClose cancels a subscription and drops its buffered state.
func (c *Client) StreamClose(id uint64) {
	c.mu.Lock()
	s, ok := c.streams[id]
	delete(c.streams, id)
	c.mu.Unlock()
	if ok {
		s.close()
	}
}

// Close cancels all in-flight requests and active streams.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	streams := c.streams
	c.streams = nil
	c.mu.Unlock()

	c.cancel()
	for _, s := range streams {
		s.close()
	}
}

func (s *stream) close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.cancel()
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
}
