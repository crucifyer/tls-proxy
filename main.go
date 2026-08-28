// tls-proxy
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	addrFlag   = flag.String("addr", "127.0.0.1:10000", "listen address")
	caCertPath = flag.String("ca-cert", "ca.crt", "CA certificate path")
	caKeyPath  = flag.String("ca-key", "ca.key", "CA private key path")

	dialTimeout = flag.Duration("dial-timeout", 15*time.Second, "upstream connect/TLS timeout")
	idleTimeout = flag.Duration("idle-timeout", 90*time.Second, "HTTP idle timeout")
)

func main() {
	flag.Parse()

	caCert, caKey, err := loadOrCreateCA(*caCertPath, *caKeyPath)
	if err != nil {
		log.Fatalf("CA 초기화 실패: %v", err)
	}

	cm := newCertManager(caCert, caKey)

	ln, err := net.Listen("tcp", *addrFlag)
	if err != nil {
		log.Fatalf("listen 실패: %v", err)
	}
	defer ln.Close()

	log.Printf("tls-proxy listening on %s", *addrFlag)
	log.Printf("CA certificate: %s", *caCertPath)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept error: %v", err)
			continue
		}
		go handleConn(conn, cm)
	}
}

func handleConn(client net.Conn, cm *certManager) {
	defer client.Close()

	if err := client.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}

	br := bufio.NewReader(client)

	method, err := br.ReadBytes(' ')
	if err != nil {
		log.Printf("[%s] method read failed: %v", client.RemoteAddr(), err)
		return
	}

	methodName := strings.TrimSpace(string(method))

	br = bufio.NewReader(io.MultiReader(bytes.NewReader(method), br))

	if strings.EqualFold(methodName, http.MethodConnect) {
		req, err := http.ReadRequest(br)
		if err != nil {
			log.Printf("[%s] request read failed: %v", client.RemoteAddr(), err)
			return
		}
		handleHTTPSConnect(&bufferedConn{Reader: br, Conn: client}, req, cm)
		return
	}

	handlePlainHTTP(client, br)
}

func handleHTTPSConnect(client net.Conn, req *http.Request, cm *certManager) {
	host, addr, err := parseConnectTarget(req.Host)
	if err != nil {
		writeHTTPError(client, http.StatusBadRequest, err.Error())
		return
	}

	log.Printf("[%s] CONNECT %s", host, addr)

	cert, err := cm.certFor(host)
	if err != nil {
		log.Printf("[%s] certificate error: %v", host, err)
		writeHTTPError(client, http.StatusInternalServerError, "certificate error")
		return
	}

	_, err = io.WriteString(
		client,
		"HTTP/1.1 200 Connection Established\r\n"+
			"Proxy-Agent: tls-proxy\r\n"+
			"\r\n",
	)
	if err != nil {
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))

	clientTLS := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*cert},

		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS12,

		NextProtos: []string{"http/1.1"},
	})

	if err := clientTLS.Handshake(); err != nil {
		log.Printf("[%s] client TLS handshake failed: %v", host, err)
		return
	}

	_ = clientTLS.SetDeadline(time.Time{})

	state := clientTLS.ConnectionState()
	log.Printf("[%s] client TLS=%s ALPN=%q",
		host,
		tlsVersionName(state.Version),
		state.NegotiatedProtocol,
	)

	proxy := newHTTPSReverseProxy(host, addr)

	server := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       *idleTimeout,
	}

	err = server.Serve(newSingleConnListener(clientTLS))

	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("[%s] HTTPS session ended: %v", host, err)
	}
}

func handlePlainHTTP(
	client net.Conn,
	br *bufio.Reader,
) {
	server := &http.Server{
		Handler:           newHTTPForwardProxy(),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       *idleTimeout,
	}

	err := server.Serve(newSingleConnListener(&bufferedConn{Reader: br, Conn: client}))
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("HTTP session ended: %v", err)
	}
}

func newHTTPSReverseProxy(targetHost, targetAddr string) *httputil.ReverseProxy {
	transport := &http.Transport{
		Proxy: nil,

		DialContext: (&net.Dialer{
			Timeout:   *dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,

		ForceAttemptHTTP2: true,

		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS11,
			ServerName: targetHost,
		},

		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   *dialTimeout,
		ResponseHeaderTimeout: *dialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &httputil.ReverseProxy{
		Transport: transport,

		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = targetAddr
			pr.Out.Host = targetHost

			pr.Out.Header.Del("Proxy-Connection")
		},

		ModifyResponse: func(resp *http.Response) error {
			if resp.ProtoMajor == 2 {
				log.Printf("[%s] upstream HTTP/2", targetHost)
			} else {
				log.Printf("[%s] upstream HTTP/%d.%d",
					targetHost, resp.ProtoMajor, resp.ProtoMinor)
			}
			return nil
		},

		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[%s] upstream error: %v", targetHost, err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
}

func newHTTPForwardProxy() http.Handler {
	transport := &http.Transport{
		Proxy: nil,

		DialContext: (&net.Dialer{
			Timeout:   *dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,

		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	}

	return &httputil.ReverseProxy{
		Transport: transport,

		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Header.Del("Proxy-Connection")

			if pr.In.URL.Host != "" {
				pr.Out.URL.Scheme = pr.In.URL.Scheme
				pr.Out.URL.Host = pr.In.URL.Host
			}
		},

		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[HTTP] upstream error: %v", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
}

func parseConnectTarget(hostport string) (host, addr string, err error) {
	hostport = strings.TrimSpace(hostport)

	if hostport == "" {
		return "", "", errors.New("empty CONNECT target")
	}

	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		if strings.Contains(err.Error(), "missing port") {
			host = hostport
			port = "443"
		} else {
			return "", "", fmt.Errorf("invalid CONNECT target %q", hostport)
		}
	}

	if host == "" {
		return "", "", errors.New("empty CONNECT host")
	}

	if port == "" {
		port = "443"
	}

	if _, err := strconv.Atoi(port); err != nil {
		return "", "", fmt.Errorf("invalid port %q", port)
	}

	return host, net.JoinHostPort(host, port), nil
}

func writeHTTPError(conn net.Conn, code int, msg string) {
	body := msg + "\n"
	fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code,
		http.StatusText(code),
		len(body),
		body,
	)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

type singleConnListener struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{
		conn: conn,
		done: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	first := false

	l.once.Do(func() {
		first = true
	})

	if first {
		return &listenerConn{
			Conn: l.conn,
			done: l.done,
		}, nil
	}

	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return l.conn.Close()
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

type listenerConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *listenerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		close(c.done)
	})
	return err
}

type bufferedConn struct {
	*bufio.Reader
	net.Conn
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.Reader.Read(p)
}

type certManager struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func newCertManager(caCert *x509.Certificate, caKey *ecdsa.PrivateKey) *certManager {
	return &certManager{
		caCert: caCert,
		caKey:  caKey,
		cache:  make(map[string]*tls.Certificate),
	}
}

func (cm *certManager) certFor(host string) (*tls.Certificate, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))

	cm.mu.Lock()
	if c, ok := cm.cache[key]; ok {
		cm.mu.Unlock()
		return c, nil
	}
	cm.mu.Unlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: key,
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),

		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(key); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{key}
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		cm.caCert,
		&leafKey.PublicKey,
		cm.caKey,
	)
	if err != nil {
		return nil, err
	}

	cert := &tls.Certificate{
		Certificate: [][]byte{
			der,
			cm.caCert.Raw,
		},
		PrivateKey: leafKey,
	}

	cm.mu.Lock()
	if old, ok := cm.cache[key]; ok {
		cm.mu.Unlock()
		return old, nil
	}
	cm.cache[key] = cert
	cm.mu.Unlock()

	return cert, nil
}

func loadOrCreateCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if fileExists(certPath) && fileExists(keyPath) {
		return loadCA(certPath, keyPath)
	}

	return createCA(certPath, keyPath)
}

func loadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, nil, fmt.Errorf("invalid CA certificate: %s", certPath)
	}

	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("invalid CA private key: %s", keyPath)
	}

	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}

	return cert, key, nil
}

func createCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()

	tmpl := &x509.Certificate{
		SerialNumber: serial,

		Subject: pkix.Name{
			CommonName: "tls-proxy local CA",
		},

		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(10 * 365 * 24 * time.Hour),

		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		tmpl,
		&key.PublicKey,
		key,
	)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}

	certOut, err := os.Create(certPath)
	if err != nil {
		return nil, nil, err
	}

	if err := pem.Encode(certOut, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	}); err != nil {
		certOut.Close()
		return nil, nil, err
	}
	if err := certOut.Close(); err != nil {
		return nil, nil, err
	}

	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}

	keyOut, err := os.OpenFile(
		keyPath,
		os.O_WRONLY|os.O_CREATE|os.O_TRUNC,
		0600,
	)
	if err != nil {
		return nil, nil, err
	}

	if err := pem.Encode(keyOut, &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	}); err != nil {
		keyOut.Close()
		return nil, nil, err
	}

	if err := keyOut.Close(); err != nil {
		return nil, nil, err
	}

	log.Printf(
		"새 CA 생성: %s / %s",
		certPath,
		keyPath,
	)

	return cert, key, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
