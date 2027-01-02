package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/service"
)

type automatedIdentityEnvelope struct {
	OK   bool                             `json:"ok"`
	Data service.AutomatedClusterIdentity `json:"data"`
}

var errAutomatedJoinRestarting = errors.New("automated cluster join applied; restart requested")

func (s *Server) clusterJoinMaintenanceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.clusterJoinPending.Load() {
			next.ServeHTTP(w, r)
			return
		}
		path := strings.TrimSuffix(r.URL.Path, "/")
		apiBase := s.config.Server.APIBasePath()
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if path == "/server/healthz" || path == "/api/healthz" || path == apiBase+"/server/healthz" || path == "/healthz" && s.config.Healthz.RootAlias {
				maintenanceHealth := handler.MaintenanceHealthHandler(s.Version, s.CommitID, s.BuildDate, s.mode.String(), func() handler.MaintenanceInfo {
					return handler.MaintenanceInfo{
						Reason: "cluster_join", Message: "Waiting to join the configured cluster", Since: s.startedAt,
						SelfHealing: handler.MaintenanceSelfHealingInfo{Enabled: true, NextAttempt: timePointer(time.Now().Add(5 * time.Second))},
					}
				})
				maintenanceHealth(w, r)
				return
			}
			if path == apiBase+"/server/cluster/identity" {
				next.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Maintenance-Mode", "true")
		w.Header().Set("X-Maintenance-Reason", "cluster_join")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = jsonutil.Write(w, map[string]any{"ok": false, "error": "MAINTENANCE", "message": "Server is joining its cluster", "details": map[string]string{"reason": "cluster_join"}})
	})
}

func timePointer(value time.Time) *time.Time { return &value }

func (s *Server) runAutomatedClusterJoin(ctx context.Context) {
	if s.clusterService == nil || s.adminHandler == nil {
		return
	}
	key := strings.TrimSpace(os.Getenv("CLUSTER_API_KEY"))
	configuredURL := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER"))
	target, err := validateAutomatedClusterURL(configuredURL)
	if err != nil || !service.ValidClusterAPIKeyFormat(key) {
		if err == nil {
			err = errors.New("CLUSTER_API_KEY has an invalid format")
		}
		log.Printf("ERROR automated cluster join configuration is invalid: %v", err)
		return
	}
	if target.Scheme == "http" {
		log.Printf("WARN CLUSTER_API_SERVER uses HTTP for a private or single-label host: %s", target.String())
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	instanceID, err := s.clusterService.ProcessInstanceID()
	if err != nil {
		log.Printf("ERROR automated cluster join could not create process identity: %v", err)
		return
	}
	delay := 5 * time.Second
	nextWarning := time.Time{}
	for {
		if ctx.Err() != nil || !s.clusterJoinPending.Load() {
			return
		}
		err := s.tryAutomatedClusterJoin(ctx, client, target, key, instanceID)
		if err == nil {
			s.clusterJoinPending.Store(false)
			return
		}
		if errors.Is(err, errAutomatedJoinRestarting) {
			return
		}
		now := time.Now()
		if nextWarning.IsZero() || !now.Before(nextWarning) {
			log.Printf("WARN automated cluster join to %s is waiting: %v", target.String(), err)
			nextWarning = now.Add(5 * time.Minute)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if delay < 5*time.Minute {
			delay *= 2
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
		}
	}
}

func (s *Server) tryAutomatedClusterJoin(ctx context.Context, client *http.Client, start *url.URL, key, instanceID string) error {
	base := *start
	for hop := 0; hop < 3; hop++ {
		identity, err := s.fetchAutomatedIdentity(ctx, client, &base, key)
		if err != nil {
			return err
		}
		if identity.InstanceID == instanceID {
			if s.clusterService.NodeIdentityJoined() {
				return nil
			}
			if _, err := s.clusterService.InitializeClusterState(ctx, "Caslink", key); err != nil {
				return fmt.Errorf("initialize this node as cluster primary: %w", err)
			}
			if _, err := s.clusterService.InitializeClusterAPIKey(ctx, key); err != nil {
				return fmt.Errorf("store cluster API key hash: %w", err)
			}
			return nil
		}
		switch identity.Role {
		case "primary":
			if identity.JoinURL == "" {
				return errors.New("primary identity did not include join_url")
			}
			return s.postAutomatedJoin(ctx, client, identity.JoinURL, key)
		case "member":
			if identity.PrimaryURL == "" {
				return errors.New("member identity did not include primary_url")
			}
			next, err := validateAutomatedClusterURL(identity.PrimaryURL)
			if err != nil {
				return fmt.Errorf("primary_url is invalid: %w", err)
			}
			base = *next
		case "standalone":
			return errors.New("target cluster is still standalone")
		default:
			return fmt.Errorf("target returned unknown cluster role %q", identity.Role)
		}
	}
	return errors.New("primary resolution exceeded three hops")
}

func (s *Server) fetchAutomatedIdentity(ctx context.Context, client *http.Client, base *url.URL, key string) (service.AutomatedClusterIdentity, error) {
	endpoint := *base
	endpoint.Path = strings.TrimRight(base.Path, "/") + s.config.Server.APIBasePath() + "/server/cluster/identity"
	var body []byte
	err := httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, errors.New("identity URL is invalid")
		}
		request.Header.Set("Authorization", "Bearer "+key)
		return request, nil
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return httpretry.StatusError(response)
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr == nil && len(body) > 1<<20 {
			return errors.New("identity response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		return service.AutomatedClusterIdentity{}, fmt.Errorf("identity request failed: %w", err)
	}
	var envelope automatedIdentityEnvelope
	if json.Unmarshal(body, &envelope) == nil && envelope.OK {
		return envelope.Data, nil
	}
	var identity service.AutomatedClusterIdentity
	if err := json.Unmarshal(body, &identity); err != nil || identity.InstanceID == "" {
		return service.AutomatedClusterIdentity{}, errors.New("identity response is invalid")
	}
	return identity, nil
}

func (s *Server) postAutomatedJoin(ctx context.Context, client *http.Client, joinURL, key string) error {
	endpoint, err := url.Parse(joinURL)
	if err != nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Scheme != "https" && endpoint.Scheme != "http" {
		return errors.New("primary join_url is invalid")
	}
	if endpoint.Scheme == "http" && !automatedHTTPHostAllowed(endpoint.Hostname()) {
		return errors.New("primary join_url would send the cluster key over public HTTP")
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return errors.New("local node hostname is unavailable")
	}
	identity := s.clusterService.LocalIdentity()
	if !service.ValidNodeIdentityID(identity.ID) || strings.TrimSpace(identity.DisplayName) == "" {
		return errors.New("local node identity is invalid")
	}
	if err := service.ValidateNodePublicURL(ctx, identity.PublicURL); err != nil {
		return fmt.Errorf("local node public URL needs attention: %w", err)
	}
	body, _ := json.Marshal(map[string]string{"hostname": hostname, "version": s.Version})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("primary join URL is invalid")
	}
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Content-Type", "application/json")
	response, err := httpretry.DoRequest(client, request, 3, time.Second)
	if err != nil {
		return fmt.Errorf("join request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("primary rejected automated join with HTTP %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool                            `json:"ok"`
		Data service.ClusterBootstrapPayload `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&envelope); err != nil || !envelope.OK {
		return errors.New("primary returned an invalid bootstrap payload")
	}
	if err := s.adminHandler.ApplyAutomatedClusterBootstrap(ctx, envelope.Data, key, hostname); err != nil {
		return err
	}
	return errAutomatedJoinRestarting
}

func validateAutomatedClusterURL(value string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return nil, errors.New("CLUSTER_API_SERVER must be a base URL without a path")
	}
	parsed.Path = ""
	if parsed.Scheme == "https" {
		return parsed, nil
	}
	if parsed.Scheme != "http" || !automatedHTTPHostAllowed(parsed.Hostname()) {
		return nil, errors.New("CLUSTER_API_SERVER requires HTTPS except for a private, loopback, or single-label host")
	}
	return parsed, nil
}

func automatedHTTPHostAllowed(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		return address.IsLoopback() || address.IsPrivate()
	}
	if host == "" || strings.Contains(host, ".") {
		return false
	}
	return true
}
