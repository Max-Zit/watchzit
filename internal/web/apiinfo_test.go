package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"testing"
)

type infoAnswer struct {
	Product    string   `json:"product"`
	APIVersion int      `json:"api_version"`
	Version    string   `json:"version"`
	Features   []string `json:"features"`
	InstanceID string   `json:"instance_id"`
	Token      struct {
		Name      string  `json:"name"`
		Role      string  `json:"role"`
		ExpiresAt *string `json:"expires_at"`
	} `json:"token"`
}

// TestAPIInfo: without a token only the product and the API version; a
// blocked address and a wrong token get the usual answers and are counted;
// with a token everything else, with the effective role.
func TestAPIInfo(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	e.srv.Version = "9.8.7"
	const path = "/api/v1/zit/info"

	if r := e.apiFrom("192.168.1.70", "", "GET", path, "", nil); r.code != http.StatusOK || r.body != `{"product":"watchzit","api_version":1}`+"\n" {
		t.Fatalf("without a token: %d %s", r.code, r.body)
	}
	if r := admin.get(path); r.body != `{"product":"watchzit","api_version":1}`+"\n" {
		t.Fatalf("a console session changed the answer: %s", r.body)
	}
	// an Authorization header that is no token is refused, not answered as anonymous
	for _, h := range []string{"", "Basic YTpi"} {
		if r := e.apiFrom("192.168.1.70", "", "GET", path, "", map[string]string{"Authorization": h}); r.code != http.StatusUnauthorized || r.hdr.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("Authorization %q: %d", h, r.code)
		}
	}

	op, _ := newUserClient(t, e, admin, "op", "operator", "192.168.1.31")
	_ = op
	opID := userID(t, e, "op")
	_, tok, err := e.st.CreateAPIToken(ctx, opID, "Central", "operator", 30)
	if err != nil {
		t.Fatal(err)
	}
	_, forever, err := e.st.CreateAPIToken(ctx, opID, "No end", "viewer", 0)
	if err != nil {
		t.Fatal(err)
	}
	get := func(tok string) (a infoAnswer) {
		t.Helper()
		r := e.apiFrom("192.168.1.71", tok, "GET", path, "", nil)
		if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &a) != nil {
			t.Fatalf("with a token: %d %s", r.code, r.body)
		}
		return a
	}
	a := get(tok)
	if a.Product != "watchzit" || a.APIVersion != 1 || a.Version != "9.8.7" || a.Token.Name != "Central" || a.Token.Role != "operator" || a.Token.ExpiresAt == nil {
		t.Fatalf("%+v", a)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a.InstanceID) {
		t.Fatalf("instance id %q", a.InstanceID)
	}
	for _, f := range []string{"maintenance.end", "idempotency", "token.roles", "trusted_clients"} {
		if !slices.Contains(a.Features, f) {
			t.Fatalf("features lack %s: %v", f, a.Features)
		}
	}
	if b := get(forever); b.Token.ExpiresAt != nil || b.Token.Role != "viewer" || b.InstanceID != a.InstanceID {
		t.Fatalf("%+v", b)
	}
	// the role shown is the effective one
	admin.post("/users/"+strconv.FormatInt(opID, 10), "role", "viewer")
	if u, _ := e.st.UserByID(ctx, opID); u.Role == "viewer" {
		if b := get(tok); b.Token.Role != "viewer" {
			t.Fatalf("role after the user was lowered: %+v", b.Token)
		}
	} else {
		t.Fatal("the user was not lowered")
	}

	// wrong tokens count: the address is blocked, also without a token
	for i := range 5 {
		if r := e.apiFrom("192.168.1.72", "wzat_wrong"+strconv.Itoa(i), "GET", path, "", nil); r.code != http.StatusUnauthorized || r.hdr.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatalf("wrong token %d: %d", i, r.code)
		}
	}
	for _, x := range []string{"", tok} {
		if r := e.apiFrom("192.168.1.72", x, "GET", path, "", nil); r.code != http.StatusTooManyRequests || r.hdr.Get("Retry-After") == "" {
			t.Fatalf("blocked address: %d %s", r.code, r.body)
		}
	}
}

// TestInstanceIDRace: many first calls at once agree on one identity.
func TestInstanceIDRace(t *testing.T) {
	e := newEnv(t)
	ids := make([]string, 16)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := e.st.InstanceID(context.Background())
			if err != nil {
				t.Error(err)
			}
			ids[i] = id
		}()
	}
	wg.Wait()
	for _, id := range ids {
		if id == "" || id != ids[0] {
			t.Fatalf("different identities: %v", ids)
		}
	}
}
