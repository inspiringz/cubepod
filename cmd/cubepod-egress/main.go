package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
	"github.com/cubeplexai/cubepod/pkg/egress"
	"github.com/cubeplexai/cubepod/pkg/version"
)

func envOrDefault(flagVal, envKey, fallback string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return fallback
}

func envBool(flagVal bool, envKey string) bool {
	if flagVal {
		return true
	}
	v := strings.TrimSpace(strings.ToLower(os.Getenv(envKey)))
	return v == "1" || v == "true" || v == "yes"
}

func main() {
	var (
		addr                = flag.String("addr", ":18080", "HTTP/CONNECT listen address for CubePod Egress sidecar")
		transparentHTTPAddr = flag.String("transparent-http-addr", "", "Transparent HTTP listen address (e.g. :18081)")
		transparentTLSAddr  = flag.String("transparent-tls-addr", "", "Transparent TLS SNI listen address (e.g. :18443)")
		dnsAddr             = flag.String("dns-addr", "", "DNS allowlist proxy listen address (e.g. :18053)")
		upstreamDNS         = flag.String("upstream-dns", "", "Upstream DNS resolver address (e.g. 10.96.0.10:53)")
		metricsAddr         = flag.String("metrics-addr", ":19090", "Prometheus /metrics listen address (empty to disable)")
		sandboxID           = flag.String("sandbox-id", "", "Sandbox ID to authenticate as")
		exchangeURL         = flag.String("exchange-url", "", "mTLS exchange URL on the Gateway")
		certFile            = flag.String("cert-file", "", "Path to client certificate PEM")
		keyFile             = flag.String("key-file", "", "Path to client private key PEM")
		caFile              = flag.String("ca-file", "", "Path to root CA certificate PEM for Vault mTLS")
		mitmCACert          = flag.String("mitm-ca-cert", "", "Path to MITM CA certificate PEM")
		mitmCAKey           = flag.String("mitm-ca-key", "", "Path to MITM CA private key PEM")
		upstreamCAFile      = flag.String("upstream-ca-file", "", "Optional path to additional upstream root CA PEM")
		enableMITM          = flag.Bool("enable-mitm", false, "Enable selective HTTPS MITM for SecretBindings")
		policyFile          = flag.String("policy-file", "", "Path to JSON NetworkPolicySpec file (reloaded on SIGHUP and polled for changes)")
		policyWatch         = flag.Bool("policy-watch", true, "Poll the policy file for changes and apply them without restart (Kubernetes Secret volume)")
		upstreamProxy       = flag.String("upstream-proxy", "", "Optional upstream HTTP CONNECT proxy URL")
		allowedHosts        = flag.String("allowed-hosts", "", "Comma-separated list of allowed host patterns")
		deniedHosts         = flag.String("denied-hosts", "", "Comma-separated list of denied host patterns")
		defaultAllow        = flag.Bool("default-allow", false, "Whether default egress policy action is Allow")
		recorderURL         = flag.String("recorder-url", "", "Audit recorder URL (https). Per-policy trafficAudit.enabled must also be true")
		localForwardsFlag   = flag.String("local-forwards", "", "JSON array of declarative loopback-to-mTLS forwarders")
		recorderCertDir     = flag.String("recorder-cert-dir", "", "Directory with tls.crt, tls.key, ca.crt for recorder mTLS")
		recorderServerName  = flag.String("recorder-server-name", "", "Optional TLS server name override for the recorder")
	)
	flag.Parse()

	// Environment variable overrides
	*sandboxID = envOrDefault(*sandboxID, "CUBEPOD_SANDBOX_ID", "")
	*exchangeURL = envOrDefault(*exchangeURL, "CUBEPOD_EXCHANGE_URL", "")
	*localForwardsFlag = envOrDefault(*localForwardsFlag, "CUBEPOD_EGRESS_LOCAL_FORWARDS", "")
	*certFile = envOrDefault(*certFile, "CUBEPOD_CERT_FILE", "")
	*keyFile = envOrDefault(*keyFile, "CUBEPOD_KEY_FILE", "")
	*caFile = envOrDefault(*caFile, "CUBEPOD_CA_FILE", "")
	*mitmCACert = envOrDefault(*mitmCACert, "CUBEPOD_MITM_CA_CERT", "")
	*mitmCAKey = envOrDefault(*mitmCAKey, "CUBEPOD_MITM_CA_KEY", "")
	*upstreamCAFile = envOrDefault(*upstreamCAFile, "CUBEPOD_UPSTREAM_CA_FILE", "")
	if *upstreamCAFile == "" {
		if _, err := os.Stat("/etc/cubepod/certs/upstream-ca.crt"); err == nil {
			*upstreamCAFile = "/etc/cubepod/certs/upstream-ca.crt"
		}
	}
	*policyFile = envOrDefault(*policyFile, "CUBEPOD_POLICY_FILE", "")
	*upstreamProxy = envOrDefault(*upstreamProxy, "CUBEPOD_UPSTREAM_PROXY", "")
	*recorderURL = envOrDefault(*recorderURL, "CUBEPOD_RECORDER_URL", "")
	*recorderCertDir = envOrDefault(*recorderCertDir, "CUBEPOD_RECORDER_CERT_DIR", "/etc/cubepod/recorder/certs")
	if *recorderCertDir == "/etc/cubepod/recorder/certs" {
		// The dedicated recorder secret is optional: when absent, fall back to the
		// sandbox's own egress mTLS material (same root CA, CN = sandboxID).
		if _, statErr := os.Stat(filepath.Join(*recorderCertDir, "tls.crt")); statErr != nil && *certFile != "" {
			*recorderCertDir = filepath.Dir(*certFile)
		}
	}
	*recorderServerName = envOrDefault(*recorderServerName, "CUBEPOD_RECORDER_SERVER_NAME", "")
	*upstreamDNS = envOrDefault(*upstreamDNS, "CUBEPOD_UPSTREAM_DNS", "")
	*transparentHTTPAddr = envOrDefault(*transparentHTTPAddr, "CUBEPOD_TRANSPARENT_HTTP_ADDR", "")
	*transparentTLSAddr = envOrDefault(*transparentTLSAddr, "CUBEPOD_TRANSPARENT_TLS_ADDR", "")
	*dnsAddr = envOrDefault(*dnsAddr, "CUBEPOD_DNS_ADDR", "")
	if v := os.Getenv("CUBEPOD_METRICS_ADDR"); v != "" && *metricsAddr == ":19090" {
		*metricsAddr = v
	}
	mitmEnabled := envBool(*enableMITM, "CUBEPOD_ENABLE_MITM")
	transparentMode := envBool(false, "CUBEPOD_TRANSPARENT")
	if transparentMode {
		if *transparentHTTPAddr == "" {
			*transparentHTTPAddr = ":18081"
		}
		if *transparentTLSAddr == "" {
			*transparentTLSAddr = ":18443"
		}
		if *dnsAddr == "" {
			*dnsAddr = ":18053"
		}
	}

	slog.Info("starting cubepod-egress sidecar",
		"version", version.Version,
		"addr", *addr,
		"transparentHTTPAddr", *transparentHTTPAddr,
		"transparentTLSAddr", *transparentTLSAddr,
		"dnsAddr", *dnsAddr,
		"metricsAddr", *metricsAddr,
		"sandboxID", *sandboxID,
		"exchangeURL", *exchangeURL,
		"mitmEnabled", mitmEnabled,
	)

	var tlsConfig *tls.Config
	if *certFile != "" && *keyFile != "" {
		cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			slog.Error("failed to load client keypair", "err", err)
			os.Exit(1)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		if *caFile != "" {
			caPEM, err := os.ReadFile(*caFile)
			if err != nil {
				slog.Error("failed to load Vault CA file", "err", err)
				os.Exit(1)
			}
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caPEM) {
				tlsConfig.RootCAs = pool
			}
		}
	}

	var mitmCA *egress.CA
	if mitmEnabled {
		var err error
		if *mitmCACert != "" && *mitmCAKey != "" {
			mitmCA, err = egress.LoadCAFromFiles(*mitmCACert, *mitmCAKey)
		} else {
			mitmCA, err = egress.NewCA()
		}
		if err != nil {
			slog.Error("failed to initialize MITM CA", "err", err)
			os.Exit(1)
		}
	}

	policy := v1alpha1.NetworkPolicySpec{
		DefaultAction: v1alpha1.NetworkDefaultDeny,
	}
	if *policyFile != "" {
		loaded, err := egress.LoadPolicyFile(*policyFile)
		if err != nil {
			slog.Error("failed to load policy file", "path", *policyFile, "err", err)
			os.Exit(1)
		}
		policy = loaded
	} else {
		if *defaultAllow {
			policy.DefaultAction = v1alpha1.NetworkDefaultAllow
		}
		if *allowedHosts != "" {
			for _, h := range strings.Split(*allowedHosts, ",") {
				if trimmed := strings.TrimSpace(h); trimmed != "" {
					policy.AllowHosts = append(policy.AllowHosts, trimmed)
				}
			}
		}
		if *deniedHosts != "" {
			for _, h := range strings.Split(*deniedHosts, ",") {
				if trimmed := strings.TrimSpace(h); trimmed != "" {
					policy.DenyHosts = append(policy.DenyHosts, trimmed)
				}
			}
		}
	}

	var upstreamRootCAs *x509.CertPool
	if *upstreamCAFile != "" {
		upstreamPEM, err := os.ReadFile(*upstreamCAFile)
		if err != nil {
			slog.Error("failed to load upstream CA file", "path", *upstreamCAFile, "err", err)
			os.Exit(1)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(upstreamPEM) {
			slog.Error("no certificates found in upstream CA file", "path", *upstreamCAFile)
			os.Exit(1)
		}
		upstreamRootCAs = pool
	}

	proxy := egress.NewEgressProxy(egress.EgressProxyConfig{
		SandboxID:       *sandboxID,
		Policy:          policy,
		ExchangeURL:     *exchangeURL,
		ClientTLSConfig: tlsConfig,
		MITMCA:          mitmCA,
		UpstreamRootCAs: upstreamRootCAs,
		UpstreamProxy:   *upstreamProxy,
	})
	proxy.ConfigureAudit(buildAuditEmitter(policy, *sandboxID, *recorderURL, *recorderCertDir, *recorderServerName, proxy.MetricsRegistry()))

	// applyPolicy is the single entry point for a policy reload, shared by the
	// file watcher and SIGHUP, so both log the same change summary and keep
	// the watcher's baseline in sync.
	var policyMu sync.Mutex
	currentPolicy := policy
	applyPolicy := func(reloaded v1alpha1.NetworkPolicySpec, source string) {
		policyMu.Lock()
		changed := egress.DescribePolicyChange(currentPolicy, reloaded)
		currentPolicy = reloaded
		policyMu.Unlock()
		proxy.SetPolicy(reloaded)
		if len(changed) > 0 {
			slog.Info("reloaded egress policy", "source", source, "changed", changed)
		}
	}

	if *policyFile != "" && *policyWatch {
		go func() {
			err := egress.WatchPolicyFile(context.Background(), egress.PolicyWatchConfig{
				Path: *policyFile,
				OnReload: func(reloaded v1alpha1.NetworkPolicySpec) {
					applyPolicy(reloaded, "file")
				},
				OnError: func(err error) {
					slog.Error("policy file changed but could not be loaded; keeping current policy", "path", *policyFile, "err", err)
				},
			})
			if err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("policy watcher stopped", "path", *policyFile, "err", err)
			}
		}()
	}

	httpSrv := &http.Server{
		Addr:    *addr,
		Handler: proxy,
	}

	var servers []*http.Server
	servers = append(servers, httpSrv)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// SIGHUP policy reload
	if *policyFile != "" {
		sighupCh := make(chan os.Signal, 1)
		signal.Notify(sighupCh, syscall.SIGHUP)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-sighupCh:
					reloaded, err := egress.LoadPolicyFile(*policyFile)
					if err != nil {
						slog.Error("failed to reload policy file on SIGHUP", "path", *policyFile, "err", err)
						continue
					}
					applyPolicy(reloaded, "sighup")
				}
			}
		}()
	}

	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("egress proxy failed", "err", err)
			os.Exit(1)
		}
	}()

	if *transparentHTTPAddr != "" {
		tHTTPSrv := &http.Server{
			Addr:    *transparentHTTPAddr,
			Handler: proxy.TransparentHTTPHandler(),
		}
		servers = append(servers, tHTTPSrv)
		go func() {
			if err := tHTTPSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("transparent HTTP proxy failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	if *transparentTLSAddr != "" {
		go func() {
			if err := proxy.ListenAndServeTransparentTLS(*transparentTLSAddr); err != nil {
				slog.Error("transparent TLS proxy failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	if *dnsAddr != "" {
		dnsSrv := egress.NewDNSServer(egress.DNSConfig{
			UpstreamAddr: *upstreamDNS,
			GetPolicy:    proxy.GetPolicy,
			Metrics:      proxy.MetricsRegistry(),
		})
		go func() {
			serve := dnsSrv.ListenAndServe
			if transparentMode {
				serve = dnsSrv.ListenAndServeTransparent
			}
			if err := serve(*dnsAddr); err != nil {
				slog.Error("dns proxy failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	if *metricsAddr != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", proxy.MetricsHandler())
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		metricsSrv := &http.Server{
			Addr:    *metricsAddr,
			Handler: mux,
		}
		servers = append(servers, metricsSrv)
		go func() {
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("metrics server failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	rawLocalForwards, err := egress.ParseLocalForwardsJSON(*localForwardsFlag)
	if err != nil {
		slog.Error("failed to parse localForwards", "err", err)
		os.Exit(1)
	}
	if len(rawLocalForwards) > 0 {
		if tlsConfig == nil {
			slog.Error("localForwards configured without mTLS client certificate")
			os.Exit(1)
		}
		localForwards, err := egress.ValidateLocalForwards(rawLocalForwards, *exchangeURL)
		if err != nil {
			slog.Error("invalid localForwards configuration", "err", err)
			os.Exit(1)
		}
		mtlsClient := &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsConfig,
			},
		}
		for _, fwd := range localForwards {
			fwdSrv := &http.Server{
				Addr:              fwd.Listen,
				Handler:           egress.NewLocalForwardHandler(fwd, mtlsClient),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      130 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			servers = append(servers, fwdSrv)
			listenAddr := fwd.Listen
			targetURL := fwd.TargetURL
			go func() {
				slog.Info("starting local-to-mTLS forwarder", "listen", listenAddr, "targetURL", targetURL)
				if err := fwdSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					slog.Error("local-to-mTLS forwarder failed", "listen", listenAddr, "err", err)
					os.Exit(1)
				}
			}()
		}
	}

	<-ctx.Done()
	slog.Info("shutting down cubepod-egress")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	if e := proxy.Audit(); e != nil {
		e.Stop()
	}
}

// buildAuditEmitter constructs the audit emitter. It is built whenever the
// recorder mTLS material is available, even if the policy currently has
// trafficAudit disabled, so a policy hot reload can turn audit on later.
// Returns nil (audit unavailable) only when the material is missing.
func buildAuditEmitter(policy v1alpha1.NetworkPolicySpec, sandboxID, recorderURL, certDir, serverName string, metrics *egress.Metrics) *egress.AuditEmitter {
	auditWanted := policy.TrafficAudit != nil && policy.TrafficAudit.Enabled
	// The policy's recorderUrl wins; the flag/env is only the default for
	// policies that leave it empty (it can also arrive through a hot reload).
	if policy.TrafficAudit != nil && strings.TrimSpace(policy.TrafficAudit.RecorderURL) != "" {
		recorderURL = strings.TrimSpace(policy.TrafficAudit.RecorderURL)
	}
	if auditWanted && recorderURL == "" {
		slog.Error("trafficAudit.enabled requires a recorder URL (--recorder-url or CUBEPOD_RECORDER_URL)")
		os.Exit(1)
	}
	var recordBodies bool
	var maxBodyBytes int64
	var redactHeaders []string
	if policy.TrafficAudit != nil {
		recordBodies = policy.TrafficAudit.AuditRecordBodies()
		maxBodyBytes = policy.TrafficAudit.MaxBodyBytes
		redactHeaders = policy.TrafficAudit.RedactHeaders
	}
	recorderTLS, err := egress.RecorderTLSConfig(certDir)
	if err != nil {
		if auditWanted {
			slog.Error("failed to load recorder mTLS material", "dir", certDir, "err", err)
			os.Exit(1)
		}
		slog.Warn("recorder mTLS material not available; traffic audit cannot be enabled by policy reload", "dir", certDir)
		return nil
	}
	if serverName != "" {
		recorderTLS.ServerName = serverName
	}
	return egress.NewAuditEmitter(egress.AuditConfig{
		Enabled:       auditWanted,
		RecorderURL:   recorderURL,
		RecordBodies:  recordBodies,
		MaxBodyBytes:  maxBodyBytes,
		RedactHeaders: redactHeaders,
	}, sandboxID, &http.Client{Transport: &http.Transport{TLSClientConfig: recorderTLS}}, metrics)
}
