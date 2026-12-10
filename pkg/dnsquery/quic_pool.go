package dnsquery

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/taihen/dns-benchmark/pkg/config"
)

const (
	// QUIC connection pool configuration. Live sessions are kept for as long
	// as they are in use, so long runs do not pay a fresh handshake inside
	// timed queries; only closed sessions and those idle for maxIdleTime are
	// removed.
	maxPooledConnections = 10
	maxIdleTime          = 15 * time.Second
	// maxDoQDialTime caps a DoQ dial in addition to the -t handshake idle
	// timeout.
	maxDoQDialTime = 10 * time.Second
)

// quicConnection represents a pooled QUIC connection. DoQ sends each query on
// its own stream (RFC 9250, section 4.2), so one session serves concurrent
// queries; streams counts the queries currently using it.
type quicConnection struct {
	session  *quic.Conn
	lastUsed time.Time
	streams  int
}

// quicConnectionPool manages QUIC connections for DoQ queries.
type quicConnectionPool struct {
	mu           sync.Mutex
	connections  map[string][]*quicConnection // key: serverAddress|serverName
	dialing      map[string]int               // in-flight dials reserving pool slots
	resolvedMu   sync.Mutex
	resolved     map[string]string // network|host:port -> pinned ip:port
	closed       bool
	cleanup      chan struct{}
	cleanupDone  chan struct{}
	shutdownOnce sync.Once
}

func newQuicConnectionPool() *quicConnectionPool {
	pool := &quicConnectionPool{
		connections: make(map[string][]*quicConnection),
		dialing:     make(map[string]int),
		resolved:    make(map[string]string),
		cleanup:     make(chan struct{}),
		cleanupDone: make(chan struct{}),
	}
	go pool.startCleanup()
	return pool
}

// startCleanup runs the cleanup goroutine that removes stale connections.
func (p *quicConnectionPool) startCleanup() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			p.cleanupStaleConnections()
		case <-p.cleanup:
			p.closeAllConnections()
			close(p.cleanupDone)
			return
		}
	}
}

// cleanupStaleConnections removes closed connections and connections that
// have been idle for longer than maxIdleTime. Sessions are not aged out while
// they are still being used, so a long run keeps its warmed sessions.
func (p *quicConnectionPool) cleanupStaleConnections() {
	var toClose []*quic.Conn

	p.mu.Lock()
	now := time.Now()
	for serverAddr, conns := range p.connections {
		var activeConns []*quicConnection

		for _, conn := range conns {
			if sessionClosed(conn.session) {
				continue
			}
			if conn.streams == 0 && now.Sub(conn.lastUsed) > maxIdleTime {
				if conn.session != nil {
					toClose = append(toClose, conn.session)
				}
				continue
			}
			activeConns = append(activeConns, conn)
		}

		if len(activeConns) == 0 {
			delete(p.connections, serverAddr)
		} else {
			p.connections[serverAddr] = activeConns
		}
	}
	p.mu.Unlock()

	for _, session := range toClose {
		_ = session.CloseWithError(0, "cleanup")
	}
}

// sessionClosed reports whether a pooled QUIC session has terminated.
func sessionClosed(session *quic.Conn) bool {
	if session == nil {
		return false
	}
	select {
	case <-session.Context().Done():
		return true
	default:
		return false
	}
}

// getConnection retrieves or creates a QUIC connection for the server.
// A live pooled session is shared by concurrent queries, each on its own
// stream, so the session opened by the warm-up query serves the scored
// queries that follow instead of each concurrent query dialling its own.
// The returned bool indicates whether the session is pooled. The pool lock is
// never held while dialling, so an unreachable endpoint cannot delay queries
// to other endpoints; in-flight dials reserve pool slots to keep the limit.
// handshakeTimeout bounds the QUIC handshake idle time so the user's -t timeout
// applies instead of quic-go's 5s default; the whole dial is additionally
// capped at maxDoQDialTime.
func (p *quicConnectionPool) getConnection(ctx context.Context, serverAddr string, tlsConfig *tls.Config, handshakeTimeout time.Duration) (*quic.Conn, bool, error) {
	key := serverAddr + "|" + tlsConfig.ServerName

	p.mu.Lock()
	for _, conn := range p.connections[key] {
		if conn.session == nil || sessionClosed(conn.session) {
			// Connection is closed; cleanup removes it.
			continue
		}
		conn.streams++
		conn.lastUsed = time.Now()
		p.mu.Unlock()
		return conn.session, true, nil
	}
	// Reserve a pool slot when under the limit; otherwise dial a temporary
	// connection that the caller closes after use.
	pooled := !p.closed && len(p.connections[key])+p.dialing[key] < maxPooledConnections
	if pooled {
		p.dialing[key]++
	}
	p.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, maxDoQDialTime)
	defer cancel()
	session, err := quic.DialAddrEarly(dialCtx, serverAddr, tlsConfig, &quic.Config{HandshakeIdleTimeout: handshakeTimeout})

	if !pooled {
		if err != nil {
			return nil, false, err
		}
		return session, false, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.dialing[key]--
	if p.dialing[key] == 0 {
		delete(p.dialing, key)
	}
	if err != nil {
		return nil, false, err
	}
	if p.closed {
		// The pool shut down during the dial; hand back a temporary session.
		return session, false, nil
	}
	p.connections[key] = append(p.connections[key], &quicConnection{
		session:  session,
		lastUsed: time.Now(),
		streams:  1,
	})
	return session, true, nil
}

// returnConnection releases one query's use of a pooled connection, evicting
// it immediately if the underlying QUIC session has already closed.
func (p *quicConnectionPool) returnConnection(session *quic.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for key, conns := range p.connections {
		for i, conn := range conns {
			if conn.session == session {
				if conn.streams > 0 {
					conn.streams--
				}
				conn.lastUsed = time.Now()
				if conn.streams == 0 && sessionClosed(conn.session) {
					conns = slices.Delete(conns, i, i+1)
					if len(conns) == 0 {
						delete(p.connections, key)
					} else {
						p.connections[key] = conns
					}
				}
				return
			}
		}
	}
}

// closeAllConnections closes all pooled connections.
func (p *quicConnectionPool) closeAllConnections() {
	var toClose []*quic.Conn

	p.mu.Lock()
	for _, conns := range p.connections {
		for _, conn := range conns {
			if conn.session != nil {
				toClose = append(toClose, conn.session)
			}
		}
	}
	p.connections = make(map[string][]*quicConnection)
	p.closed = true
	p.mu.Unlock()

	for _, session := range toClose {
		_ = session.CloseWithError(0, "shutdown")
	}
}

// shutdownPool gracefully shuts down the connection pool.
func (p *quicConnectionPool) shutdownPool() {
	p.shutdownOnce.Do(func() {
		close(p.cleanup)
		<-p.cleanupDone
	})
}

// resolveForFamily returns the address to dial for a DoQ endpoint. Endpoints
// with an IP literal, or without a forced IP family, are dialled as given.
// A hostname with a forced family is resolved once with the system resolver
// and the first address is reused for later queries; failures are not cached.
func (p *quicConnectionPool) resolveForFamily(ctx context.Context, serverInfo config.ServerInfo, timeout time.Duration) (string, error) {
	address := serverInfo.Address
	if serverInfo.IPFamily != "ipv4" && serverInfo.IPFamily != "ipv6" {
		return address, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("doq invalid address %s: %w", address, err)
	}
	if net.ParseIP(host) != nil {
		return address, nil
	}
	network := "ip4"
	if serverInfo.IPFamily == "ipv6" {
		network = "ip6"
	}
	key := network + "|" + address

	p.resolvedMu.Lock()
	pinned, ok := p.resolved[key]
	p.resolvedMu.Unlock()
	if ok {
		return pinned, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIP(lookupCtx, network, host)
	if err != nil {
		return "", fmt.Errorf("doq could not resolve %s for %s: %w", host, serverInfo.IPFamily, err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("doq could not resolve %s: no %s address", host, network)
	}
	pinned = net.JoinHostPort(addresses[0].String(), port)

	p.resolvedMu.Lock()
	if p.resolved == nil {
		p.resolved = make(map[string]string)
	}
	if existing, ok := p.resolved[key]; ok {
		pinned = existing
	} else {
		p.resolved[key] = pinned
	}
	p.resolvedMu.Unlock()
	return pinned, nil
}
