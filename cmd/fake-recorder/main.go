// Command fake-recorder is a development-only stand-in for the traffic recorder.
// It terminates mTLS with the server certificate minted from the egress CA,
// accepts POST /v1/records of egress.AuditRecord, prints one line per record
// and de-duplicates by record ID. Not for production use.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
)

func main() {
	addr := flag.String("addr", ":9443", "HTTPS listen address")
	certDir := flag.String("cert-dir", "/certs", "Directory with tls.crt, tls.key, ca.crt")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair(*certDir+"/tls.crt", *certDir+"/tls.key")
	if err != nil {
		log.Fatalf("load server certificate: %v", err)
	}
	caPEM, err := os.ReadFile(*certDir + "/ca.crt")
	if err != nil {
		log.Fatalf("read ca.crt: %v", err)
	}
	pool, err := x509Pool(caPEM)
	if err != nil {
		log.Fatalf("parse ca.crt: %v", err)
	}

	var (
		mu   sync.Mutex
		seen = map[string]bool{}
	)
	http.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	http.HandleFunc("/v1/records", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var rec struct {
			ID             string            `json:"id"`
			SandboxID      string            `json:"sandboxId"`
			Protocol       string            `json:"protocol"`
			Host           string            `json:"host"`
			Method         string            `json:"method"`
			Path           string            `json:"path"`
			Status         int               `json:"status"`
			RequestHeaders map[string]string `json:"requestHeaders"`
			RequestBody    string            `json:"requestBody"`
			Note           string            `json:"note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		dup := seen[rec.ID]
		seen[rec.ID] = true
		mu.Unlock()
		ua := rec.RequestHeaders["User-Agent"]
		if ua == "" {
			ua = rec.RequestHeaders["user-agent"]
		}
		auth := rec.RequestHeaders["Authorization"]
		if auth != "" {
			auth = "<redacted>"
		}
		fmt.Printf("RECORD id=%s dup=%t sandbox=%s host=%s %s %s status=%d ua=%q auth=%q body=%q note=%q proto=%s\n",
			rec.ID, dup, rec.SandboxID, rec.Host, rec.Method, rec.Path, rec.Status, ua, auth, rec.RequestBody, rec.Note, rec.Protocol)
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{
		Addr:    *addr,
		Handler: nil,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
			MinVersion:   tls.VersionTLS12,
		},
	}
	log.Printf("fake recorder listening on %s (mTLS required)", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func x509Pool(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, os.ErrInvalid
	}
	return pool, nil
}
