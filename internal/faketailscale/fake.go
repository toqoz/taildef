// Package faketailscale is an in-memory stand-in for the parts of the
// Tailscale HTTP API that taildef uses. It exists for tests.
package faketailscale

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"

	"github.com/tailscale/hujson"
)

// Service mirrors the JSON shape of a Tailscale Service.
type Service struct {
	Name        string            `json:"name,omitempty"`
	DisplayName string            `json:"displayName,omitempty"`
	Addrs       []string          `json:"addrs,omitempty"`
	Comment     string            `json:"comment,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Ports       []string          `json:"ports,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
}

// Server is a fake API server for one tailnet. Its exported fields may be
// set before use and inspected afterwards, but not while a request runs.
type Server struct {
	// Tailnet and APIKey are what a request must present.
	Tailnet string
	APIKey  string
	// OAuthClientID and OAuthClientSecret, when set, can be exchanged for
	// an access token that requests may present instead of APIKey.
	OAuthClientID     string
	OAuthClientSecret string

	Policy      string
	Settings    map[string]any
	MagicDNS    bool
	Nameservers []string
	SearchPaths []string
	SplitDNS    map[string][]string
	Contacts    map[string]string
	// FallbackContacts holds, by kind, the address that stays in use while
	// the address in Contacts waits for verification.
	FallbackContacts map[string]string
	Services         map[string]Service
	// ServiceExtra holds, by service name, fields that the API returns
	// with a service although Service does not list them.
	ServiceExtra map[string]map[string]any

	// Validated records the exact policy submitted for each validation.
	Validated []string
	// PolicyValidationError, when set, is returned by policy validation.
	PolicyValidationError string
	// EmptyResponses makes the reads listed in it answer with an empty JSON
	// object, as a response that lost its content would.
	EmptyResponses []string
	// NullMagicDNS makes the MagicDNS preference read as null.
	NullMagicDNS bool
	// Fail maps "METHOD /path/below/the/tailnet" to a status code to return
	// instead of handling the request.
	Fail map[string]int
	// IgnoreWrites lists writes, as "METHOD /path/below/the/tailnet", that
	// are answered with success and change nothing.
	IgnoreWrites []string
	// LoseResponse lists writes, as "METHOD /path/below/the/tailnet", that
	// are handled in full and then left unanswered: the connection is
	// closed, as when the network fails after the request arrived.
	LoseResponse []string
	// BeforeRead, when set, runs before each read is handled.
	BeforeRead func(path string)
	// BeforeWrite, when set, runs before each write is handled. Tests use
	// it to change the state in the middle of a run.
	BeforeWrite func(method, path string)

	// Writes lists the handled write requests as "METHOD /path body".
	Writes []string
	// Reads lists the paths of the handled read requests.
	Reads []string

	mu         sync.Mutex
	policyRev  int
	httpServer *httptest.Server
}

// New returns a server with a small, valid initial state.
func New() *Server {
	return &Server{
		Tailnet: "example.com",
		APIKey:  "tskey-api-test",
		Policy:  "// Example policy.\n{\n\t\"tagOwners\": {\"tag:web\": [\"autogroup:admin\"]},\n\t\"grants\": [\n\t\t// Everyone can reach everything.\n\t\t{\"src\": [\"*\"], \"dst\": [\"*\"], \"ip\": [\"*\"]},\n\t],\n}\n",
		Settings: map[string]any{
			"aclsExternallyManagedOn":                false,
			"devicesApprovalOn":                      false,
			"devicesAutoUpdatesOn":                   false,
			"devicesKeyDurationDays":                 180,
			"usersApprovalOn":                        true,
			"usersRoleAllowedToJoinExternalTailnets": "admin",
			"networkFlowLoggingOn":                   false,
			"regionalRoutingOn":                      false,
			"postureIdentityCollectionOn":            false,
			"httpsEnabled":                           true,
			"routeSelection":                         "active-passive-failover",
			"adminConsoleSessionTimeoutMinutes":      2160,
		},
		MagicDNS:    true,
		Nameservers: []string{"1.1.1.1"},
		SearchPaths: []string{},
		SplitDNS:    map[string][]string{"corp.example.com": {"10.0.0.53"}},
		Contacts: map[string]string{
			"account":  "ops@example.com",
			"support":  "support@example.com",
			"security": "security@example.com",
		},
		Services: map[string]Service{
			"svc:web": {Name: "svc:web", Addrs: []string{"100.100.0.1", "fd7a::1"}, Ports: []string{"tcp:443"}, Tags: []string{"tag:web"}},
		},
	}
}

// Start serves the fake over HTTP and returns its base URL.
func (s *Server) Start() string {
	s.httpServer = httptest.NewServer(s)
	return s.httpServer.URL
}

// Close stops the HTTP server.
func (s *Server) Close() { s.httpServer.Close() }

// Settle returns once no request is being handled. A client can see a
// connection end before the handler has returned, in particular when the
// response is lost on purpose. Tests call Settle before they touch the fields
// again.
func (s *Server) Settle() {
	s.mu.Lock()
	defer s.mu.Unlock()
}

// ReplacePolicy stores a new policy version, as a concurrent editor would.
// It may be called from BeforeWrite.
func (s *Server) ReplacePolicy(policy string) {
	s.Policy = policy
	s.policyRev++
}

// ETag returns the ETag of the current policy version.
func (s *Server) ETag() string { return fmt.Sprintf("rev-%d", s.policyRev) }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	const accessToken = "fake-access-token"
	if r.URL.Path == "/api/v2/oauth/token" {
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		if s.OAuthClientID == "" || id != s.OAuthClientID || secret != s.OAuthClientSecret {
			fail(w, http.StatusUnauthorized, "invalid client credentials")
			return
		}
		reply(w, map[string]any{"access_token": accessToken, "token_type": "Bearer", "expires_in": 3600})
		return
	}
	key, _, basic := r.BasicAuth()
	bearer := s.OAuthClientID != "" && r.Header.Get("Authorization") == "Bearer "+accessToken
	if !bearer && (!basic || key != s.APIKey) {
		fail(w, http.StatusUnauthorized, "API token invalid")
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v2/tailnet/"+s.Tailnet)
	if !ok || !strings.HasPrefix(path, "/") {
		fail(w, http.StatusNotFound, "tailnet not found")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}

	isWrite := r.Method != http.MethodGet && path != "/acl/validate"
	if r.Method == http.MethodGet && s.BeforeRead != nil {
		s.BeforeRead(path)
	}
	if isWrite && s.BeforeWrite != nil {
		s.BeforeWrite(r.Method, path)
	}
	if status, ok := s.Fail[r.Method+" "+path]; ok {
		fail(w, status, "injected failure")
		return
	}
	if isWrite && slices.Contains(s.LoseResponse, r.Method+" "+path) {
		// The handler below runs against a response nobody reads, and then
		// the connection is dropped. The server recovers this panic.
		w = httptest.NewRecorder()
		defer panic(http.ErrAbortHandler)
	}
	if r.Method == http.MethodGet {
		s.Reads = append(s.Reads, path)
	}
	if isWrite {
		s.Writes = append(s.Writes, strings.TrimSpace(r.Method+" "+path+" "+string(body)))
	}

	if isWrite && slices.Contains(s.IgnoreWrites, r.Method+" "+path) {
		reply(w, map[string]any{})
		return
	}

	decode := func(v any) bool {
		if err := json.Unmarshal(body, v); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return false
		}
		return true
	}

	if r.Method == http.MethodGet && slices.Contains(s.EmptyResponses, path) {
		reply(w, map[string]any{})
		return
	}

	switch route := r.Method + " " + path; {
	case route == "GET /acl":
		w.Header().Set("ETag", `"`+s.ETag()+`"`)
		w.Header().Set("Content-Type", "application/hujson")
		io.WriteString(w, s.Policy)
	case route == "POST /acl/validate":
		s.Validated = append(s.Validated, string(body))
		if s.PolicyValidationError != "" {
			reply(w, map[string]any{"message": s.PolicyValidationError})
		}
	case route == "POST /acl":
		if match := r.Header.Get("If-Match"); match != "" && match != `"`+s.ETag()+`"` {
			fail(w, http.StatusPreconditionFailed, "precondition failed, invalid old hash")
			return
		}
		// Like the real API, store the standard format of what was sent,
		// not the bytes themselves.
		stored, err := hujson.Parse(body)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		stored.Format()
		s.Policy = string(stored.Pack())
		s.policyRev++
		w.Header().Set("ETag", `"`+s.ETag()+`"`)
		io.WriteString(w, s.Policy)

	case route == "GET /settings":
		reply(w, s.Settings)
	case route == "PATCH /settings":
		var patch map[string]any
		if !decode(&patch) {
			return
		}
		// As the API does: a session timeout below five minutes is
		// refused, except 0, which turns the timeout off and removes the
		// setting from what is read.
		const timeout = "adminConsoleSessionTimeoutMinutes"
		if n, ok := patch[timeout].(float64); ok && n != 0 && n < 5 {
			http.Error(w, `{"message":"adminConsoleSessionTimeoutMinutes: cannot be less than 5 minutes"}`, http.StatusBadRequest)
			return
		}
		for k, v := range patch {
			if v != nil {
				s.Settings[k] = v
			}
		}
		if n, ok := s.Settings[timeout].(float64); ok && n == 0 {
			delete(s.Settings, timeout)
		}
		reply(w, s.Settings)

	case route == "GET /dns/preferences":
		if s.NullMagicDNS {
			reply(w, map[string]any{"magicDNS": nil})
			return
		}
		reply(w, map[string]any{"magicDNS": s.MagicDNS})
	case route == "POST /dns/preferences":
		var req struct {
			MagicDNS bool `json:"magicDNS"`
		}
		if !decode(&req) {
			return
		}
		s.MagicDNS = req.MagicDNS
		reply(w, req)
	case route == "GET /dns/nameservers":
		reply(w, map[string]any{"dns": s.Nameservers})
	case route == "POST /dns/nameservers":
		var req struct {
			DNS []string `json:"dns"`
		}
		if !decode(&req) {
			return
		}
		s.Nameservers = req.DNS
		reply(w, req)
	case route == "GET /dns/searchpaths":
		reply(w, map[string]any{"searchPaths": s.SearchPaths})
	case route == "POST /dns/searchpaths":
		var req struct {
			SearchPaths []string `json:"searchPaths"`
		}
		if !decode(&req) {
			return
		}
		s.SearchPaths = req.SearchPaths
		reply(w, req)
	case route == "GET /dns/split-dns":
		reply(w, s.SplitDNS)
	case route == "PATCH /dns/split-dns":
		var patch map[string][]string
		if !decode(&patch) {
			return
		}
		for domain, servers := range patch {
			if servers == nil {
				delete(s.SplitDNS, domain)
			} else {
				s.SplitDNS[domain] = servers
			}
		}
		reply(w, s.SplitDNS)

	case route == "GET /contacts":
		out := map[string]any{}
		for kind, email := range s.Contacts {
			if email != "" {
				contact := map[string]any{"email": email, "needsVerification": false}
				if fallback, pending := s.FallbackContacts[kind]; pending {
					contact["needsVerification"], contact["fallbackEmail"] = true, fallback
				}
				out[kind] = contact
			}
		}
		reply(w, out)
	case r.Method == http.MethodPatch && strings.HasPrefix(path, "/contacts/"):
		kind := strings.TrimPrefix(path, "/contacts/")
		var req struct {
			Email string `json:"email"`
		}
		if !decode(&req) {
			return
		}
		if _, ok := s.Contacts[kind]; !ok {
			fail(w, http.StatusNotFound, "unknown contact type")
			return
		}
		// Like the real API, a new address waits for verification, and
		// the previous one stays in use until then.
		if old := s.Contacts[kind]; old != req.Email {
			if s.FallbackContacts == nil {
				s.FallbackContacts = map[string]string{}
			}
			s.FallbackContacts[kind] = old
		}
		s.Contacts[kind] = req.Email

	case route == "GET /vip-services":
		list := []map[string]any{}
		for name, svc := range s.Services {
			object := map[string]any{}
			data, _ := json.Marshal(svc)
			json.Unmarshal(data, &object)
			for key, value := range s.ServiceExtra[name] {
				object[key] = value
			}
			list = append(list, object)
		}
		reply(w, map[string]any{"vipServices": list})
	case strings.HasPrefix(path, "/vip-services/"):
		name := strings.TrimPrefix(path, "/vip-services/")
		switch r.Method {
		case http.MethodPut:
			var svc Service
			if !decode(&svc) {
				return
			}
			svc.Name = name
			if len(svc.Addrs) == 0 {
				svc.Addrs = []string{"100.100.0.99"}
			}
			s.Services[name] = svc
			reply(w, svc)
		case http.MethodDelete:
			if _, ok := s.Services[name]; !ok {
				fail(w, http.StatusNotFound, "service not found")
				return
			}
			delete(s.Services, name)
		default:
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
		}

	default:
		fail(w, http.StatusNotFound, "no such endpoint: "+route)
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"message": message})
}
