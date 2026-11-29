//sentinel_test.go  TYTO sentinel tests
// Fake azure in the test cus I aint getting it for just a test. Env on/off/half, bad keys fail at startup, batches land, a dead upload keeps the alerts.

package sink

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Madis-O/TYTO/alert"
)

type fakeAzure struct {
	mu      sync.Mutex
	logins  int
	got     []map[string]any
	paths   []string
	down    bool
	badKeys bool
}

func (f *fakeAzure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/token") {
		f.logins++
		if f.badKeys || r.FormValue("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"access_token":"tok123","expires_in":3600}`))
		return
	}
	if f.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok123" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var recs []map[string]any
	json.NewDecoder(r.Body).Decode(&recs)
	f.got = append(f.got, recs...)
	f.paths = append(f.paths, r.URL.RequestURI())
	w.WriteHeader(http.StatusNoContent)
}

func setEnv(t *testing.T, dce string) {
	t.Setenv("TYTO_SENTINEL_TENANT", "tenant-x")
	t.Setenv("TYTO_SENTINEL_CLIENT_ID", "client-x")
	t.Setenv("TYTO_SENTINEL_SECRET", "secret-x")
	t.Setenv("TYTO_SENTINEL_DCE", dce)
	t.Setenv("TYTO_SENTINEL_DCR", "dcr-abc")
}

func fakeSentinel(t *testing.T) (*Sentinel, *fakeAzure) {
	f := &fakeAzure{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	setEnv(t, srv.URL+"/")
	s, err := SentinelFromEnv()
	if err != nil || s == nil {
		t.Fatalf("want sentinel on, got %v %v", s, err)
	}
	s.tokenURL = srv.URL + "/tenant-x/oauth2/v2.0/token"
	return s, f
}

func TestSentinelOffWhenEmpty(t *testing.T) {
	for _, k := range []string{"TENANT", "CLIENT_ID", "SECRET", "DCE", "DCR"} {
		t.Setenv("TYTO_SENTINEL_"+k, "")
	}
	if s, err := SentinelFromEnv(); s != nil || err != nil {
		t.Fatalf("no env: want off, got %v %v", s, err)
	}
}

func TestSentinelHalfSetUp(t *testing.T) {
	setEnv(t, "https://dce.example")
	t.Setenv("TYTO_SENTINEL_SECRET", "")
	if _, err := SentinelFromEnv(); err == nil || !strings.Contains(err.Error(), "TYTO_SENTINEL_SECRET") {
		t.Fatalf("missing secret should be named, got %v", err)
	}
}

func TestSentinelBadKeys(t *testing.T) {
	s, f := fakeSentinel(t)
	f.badKeys = true
	if err := s.Check(); err == nil {
		t.Fatal("bad keys should fail the startup check")
	}
}

func TestSentinelUploads(t *testing.T) {
	s, f := fakeSentinel(t)
	for i := 0; i < 150; i++ {
		s.Add(alert.Alert{V: alert.Version, TS: t0, Detector: "portscan", Src: attacker, Incident: id})
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(f.got) != 150 || len(f.paths) != 2 || f.logins != 1 {
		t.Fatalf("want 150 alerts in 2 batches with 1 login, got %d in %d with %d", len(f.got), len(f.paths), f.logins)
	}
	if f.paths[0] != "/dataCollectionRules/dcr-abc/streams/Custom-TYTO_CL?api-version=2023-01-01" {
		t.Errorf("wrong upload path: %s", f.paths[0])
	}
	if f.got[0]["TimeGenerated"] == nil || f.got[0]["incident"] != id {
		t.Errorf("record missing fields: %v", f.got[0])
	}
}

func TestSentinelKeepsAlertsWhenDown(t *testing.T) {
	s, f := fakeSentinel(t)
	f.down = true
	s.Add(alert.Alert{TS: t0, Src: attacker})
	if err := s.Flush(); err == nil {
		t.Fatal("upload to a dead azure should error")
	}
	f.down = false
	if err := s.Flush(); err != nil || len(f.got) != 1 {
		t.Fatalf("alert should go through on the retry, got %d, %v", len(f.got), err)
	}
}

// claude assisted heavily.
