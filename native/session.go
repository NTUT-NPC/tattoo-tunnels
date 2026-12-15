package main

import (
	"context"
	"sync"
)

type tunnelSession struct {
	context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

type tunnelSessions struct {
	mu     sync.Mutex
	active *tunnelSession
}

func (m *tunnelSessions) reserve() *tunnelSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.active = &tunnelSession{Context: ctx, cancel: cancel, done: make(chan struct{})}
	return m.active
}

func (m *tunnelSessions) stop() {
	m.mu.Lock()
	s := m.active
	if s != nil {
		s.cancel()
	}
	m.mu.Unlock()
	if s != nil {
		<-s.done
	}
}

// Only the goroutine that owns the resources may release the reservation,
// and only after the library, proxy and packet goroutines have shut down.
func (m *tunnelSessions) release(s *tunnelSession) {
	s.cancel()
	m.mu.Lock()
	m.active = nil
	close(s.done)
	m.mu.Unlock()
}
