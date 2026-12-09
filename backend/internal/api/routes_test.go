package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
)

// The point of generating documentation from the route table is that the two
// cannot disagree. These tests hold that line: a route added without a
// description fails here rather than shipping as an undocumented endpoint.

func TestEveryRouteIsDescribed(t *testing.T) {
	s := &Server{}

	for _, route := range s.routes() {
		where := route.Method + " " + route.Path

		if route.Summary == "" {
			t.Errorf("%s has no summary", where)
		}
		if route.Tag == "" {
			t.Errorf("%s has no tag, so it appears in no section", where)
		}
		if route.Handler == nil {
			t.Errorf("%s has no handler", where)
		}
		if strings.HasSuffix(route.Summary, ".") == false {
			t.Errorf("%s: summary should read as a sentence: %q", where, route.Summary)
		}
	}
}

func TestRoutePermissionsAreReal(t *testing.T) {
	s := &Server{}

	for _, route := range s.routes() {
		if route.Permission == "" {
			continue
		}
		if !authz.IsKnown(authz.Permission(route.Permission)) {
			t.Errorf("%s %s documents permission %q, which this build does not define",
				route.Method, route.Path, route.Permission)
		}
	}
}

func TestRoutePatternsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	s := &Server{}

	for _, route := range s.routes() {
		key := route.Method + " " + route.Path
		if seen[key] {
			// ServeMux panics on a duplicate pattern, which would take the
			// whole server down at boot rather than at review time.
			t.Errorf("%s is registered twice", key)
		}
		seen[key] = true
	}
}

func TestOpenAPIDocumentIsWellFormed(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleOpenAPI(rec, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}

	var doc struct {
		OpenAPI string                                `json:"openapi"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
		Tags    []map[string]string                   `json:"tags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("the document is not valid JSON: %v", err)
	}
	if doc.OpenAPI != "3.1.0" {
		t.Errorf("openapi version %q", doc.OpenAPI)
	}

	operations := 0
	for _, methods := range doc.Paths {
		operations += len(methods)
	}
	if want := len(s.routes()); operations != want {
		t.Errorf("the document describes %d operations for %d routes", operations, want)
	}
	if len(doc.Tags) == 0 {
		t.Error("no tags, so the reference has no sections")
	}
}

func TestOperationIDsAreUnique(t *testing.T) {
	// A duplicate operationId makes generated clients collide, which is the
	// kind of thing only discovered by whoever generates the client.
	seen := map[string]string{}
	s := &Server{}

	for _, route := range s.routes() {
		id := operationID(route)
		if prior, ok := seen[id]; ok {
			t.Errorf("operationId %q is produced by both %s and %s %s",
				id, prior, route.Method, route.Path)
		}
		seen[id] = route.Method + " " + route.Path
	}
}

func TestStepUpRoutesAreTheSensitiveOnes(t *testing.T) {
	// Not a mirror of the implementation: this asserts the product decision
	// that every route emitting or accepting whole private keys is gated by a
	// second factor. Adding a new one without the gate should fail here.
	want := map[string]bool{
		"POST /api/v1/keys/{id}/reveal":      true,
		"POST /api/v1/rollback/{snapshotId}": true,
		"POST /api/v1/backups":               true,
		"GET /api/v1/backups/{id}/download":  true,
		"POST /api/v1/restore":               true,
		"POST /api/v1/vault/rotate-kek":      true,
	}

	s := &Server{}
	for _, route := range s.routes() {
		key := route.Method + " " + route.Path
		if want[key] && !route.StepUp {
			t.Errorf("%s should require a second factor", key)
		}
		if !want[key] && route.StepUp {
			t.Errorf("%s requires a second factor but is not on the list; "+
				"if that is deliberate, add it here", key)
		}
	}
}

func TestDocsPageRenders(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleAPIDocs(rec, httptest.NewRequest(http.MethodGet, "/api/v1/docs", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()

	// The page must be self-contained: a reference that needs the internet to
	// render is useless in exactly the situation it is reached for.
	for _, forbidden := range []string{"http://", "https://", "//cdn", "<script"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("the reference page pulls in %q", forbidden)
		}
	}
	for _, want := range []string{"/api/v1/keys", "second factor", "openapi.json", "Responses"} {
		if !strings.Contains(body, want) {
			t.Errorf("the reference page is missing %q", want)
		}
	}
}

func TestOpenAPIPhase7Accuracy(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleOpenAPI(rec, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}

	var doc struct {
		Paths map[string]map[string]struct {
			Description string `json:"description"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			RequestBody *struct {
				Content map[string]struct {
					Schema struct {
						Required   []string `json:"required"`
						Properties map[string]struct {
							Type        string `json:"type"`
							Description string `json:"description"`
							Items       *struct {
								Type string `json:"type"`
							} `json:"items"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
			Responses map[string]struct {
				Description string `json:"description"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal openapi: %v", err)
	}

	preview := doc.Paths["/api/v1/rotation-policies/preview"]["get"]
	var foundExpr, foundCron, foundCount bool
	for _, p := range preview.Parameters {
		switch p.Name {
		case "expr":
			foundExpr = true
			if !p.Required {
				t.Errorf("preview expr query parameter should be marked required")
			}
		case "cron":
			foundCron = true
		case "count":
			foundCount = true
		}
	}
	if !foundExpr || foundCron || foundCount {
		t.Errorf("preview query params mismatch: foundExpr=%v foundCron=%v foundCount=%v", foundExpr, foundCron, foundCount)
	}

	consumerPost := doc.Paths["/api/v1/consumers"]["post"]
	kindProp := consumerPost.RequestBody.Content["application/json"].Schema.Properties["kind"]
	if !strings.Contains(kindProp.Description, "ssh_file") {
		t.Errorf("POST /api/v1/consumers kind description = %q, want ssh_file", kindProp.Description)
	}

	assignPost := doc.Paths["/api/v1/assignments"]["post"]
	optProp := assignPost.RequestBody.Content["application/json"].Schema.Properties["options"]
	if optProp.Type != "array" || optProp.Items == nil || optProp.Items.Type != "string" {
		t.Errorf("POST /api/v1/assignments options schema = %+v, want array of string", optProp)
	}

	assignList := doc.Paths["/api/v1/assignments"]["get"]
	assignParams := map[string]bool{}
	for _, p := range assignList.Parameters {
		assignParams[p.Name] = true
	}
	for _, want := range []string{"key_id", "target_id", "drifted", "limit", "offset"} {
		if !assignParams[want] {
			t.Errorf("GET /api/v1/assignments missing query param %q", want)
		}
	}
	if assignParams["state"] {
		t.Errorf("GET /api/v1/assignments still lists nonexistent 'state' query param")
	}

	rollbackPost := doc.Paths["/api/v1/rollback/{snapshotId}"]["post"]
	if !strings.Contains(rollbackPost.Description, "second factor") {
		t.Errorf("rollback description missing second factor note: %q", rollbackPost.Description)
	}
	if !strings.Contains(rollbackPost.Responses["403"].Description, "step-up") {
		t.Errorf("rollback 403 description = %q, want step-up mention", rollbackPost.Responses["403"].Description)
	}

	credPost := doc.Paths["/api/v1/credentials"]["post"]
	credSchema := credPost.RequestBody.Content["application/json"].Schema
	for _, req := range credSchema.Required {
		if req == "secret" {
			t.Errorf("POST /api/v1/credentials should not unconditionally require secret")
		}
	}
	if !strings.Contains(credSchema.Properties["secret"].Description, "key_id") {
		t.Errorf("POST /api/v1/credentials secret description = %q, want key_id note", credSchema.Properties["secret"].Description)
	}

	if _, ok := doc.Paths["/api/v1/deploy"]["post"].Responses["200"]; !ok {
		t.Errorf("POST /api/v1/deploy missing 200 response")
	}
	if _, ok := doc.Paths["/api/v1/restore"]["post"].Responses["200"]; !ok {
		t.Errorf("POST /api/v1/restore missing 200 response")
	}
	reconcileResps := doc.Paths["/api/v1/reconcile"]["post"].Responses
	if _, ok := reconcileResps["200"]; !ok {
		t.Errorf("POST /api/v1/reconcile missing 200 response")
	}
	if _, ok := reconcileResps["202"]; !ok {
		t.Errorf("POST /api/v1/reconcile missing 202 response")
	}
	if _, ok := doc.Paths["/api/v1/keys/import"]["post"].Responses["201"]; !ok {
		t.Errorf("POST /api/v1/keys/import missing 201 response")
	}
	if _, ok := doc.Paths["/api/v1/rotations/{id}/start"]["post"].Responses["202"]; !ok {
		t.Errorf("POST /api/v1/rotations/{id}/start missing 202 response")
	}
	readyzResps := doc.Paths["/readyz"]["get"].Responses
	if _, ok := readyzResps["200"]; !ok {
		t.Errorf("GET /readyz missing 200 response")
	}
	if _, ok := readyzResps["503"]; !ok {
		t.Errorf("GET /readyz missing 503 response")
	}

	jobsParams := map[string]bool{}
	for _, p := range doc.Paths["/api/v1/jobs"]["get"].Parameters {
		jobsParams[p.Name] = true
	}
	if !jobsParams["rotation_id"] {
		t.Errorf("GET /api/v1/jobs missing rotation_id query param")
	}
	consumerParams := map[string]bool{}
	for _, p := range doc.Paths["/api/v1/consumers"]["get"].Parameters {
		consumerParams[p.Name] = true
	}
	if !consumerParams["key_id"] {
		t.Errorf("GET /api/v1/consumers missing key_id query param")
	}
}
