// Command server is the HTTPS endpoint used by the benchmark in bench/.
//
// It is written in Go on purpose: crypto/tls does not use libssl, so the
// sniffer's uprobes never fire on the server side and only the client (which
// links OpenSSL) is instrumented. GET /?n=SIZE answers with SIZE bytes.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bench.local"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	delay := flag.Duration("delay", 0, "time the handler waits before answering, to emulate a real backend")
	flag.Parse()

	body := []byte(strings.Repeat("0123456789abcdef", 1<<16)) // 1 MiB of text

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if *delay > 0 {
			time.Sleep(*delay)
		}
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		n = max(0, min(n, len(body)))
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.Write(body[:n])
	})

	srv := &http.Server{
		Addr:      *addr,
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{selfSigned()}},
		// HTTP/1.1 only: an empty map disables HTTP/2 negotiation.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	log.Printf("listening on https://%s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
