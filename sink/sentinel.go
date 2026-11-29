//sentinel.go  TYTO sentinel sink
// Ships alerts to sentinel through the logs ingestion api. Keys come from env (.env), never from code.

package sink

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Madis-O/TYTO/alert"
)

const (
	sentBatch = 100
	sentMax   = 10_000
)

type Sentinel struct {
	tenant, client, secret, dce, dcr, stream string
	tokenURL                                 string
	hc                                       *http.Client

	mu   sync.Mutex
	buf  []alert.Alert
	kick chan struct{}

	flushMu  sync.Mutex // guards token
	token    string
	tokenExp time.Time
}

// none set = sentinel off. some set = you forgot one, stop
func SentinelFromEnv() (*Sentinel, error) {
	s := &Sentinel{
		tenant: os.Getenv("TYTO_SENTINEL_TENANT"),
		client: os.Getenv("TYTO_SENTINEL_CLIENT_ID"),
		secret: os.Getenv("TYTO_SENTINEL_SECRET"),
		dce:    strings.TrimSuffix(os.Getenv("TYTO_SENTINEL_DCE"), "/"),
		dcr:    os.Getenv("TYTO_SENTINEL_DCR"),
		stream: os.Getenv("TYTO_SENTINEL_STREAM"),
		hc:     &http.Client{Timeout: 30 * time.Second},
		kick:   make(chan struct{}, 1),
	}
	if s.stream == "" {
		s.stream = "Custom-TYTO_CL"
	}
	var missing []string
	for name, v := range map[string]string{"TENANT": s.tenant, "CLIENT_ID": s.client, "SECRET": s.secret, "DCE": s.dce, "DCR": s.dcr} {
		if v == "" {
			missing = append(missing, "TYTO_SENTINEL_"+name)
		}
	}
	if len(missing) == 5 {
		return nil, nil
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("sentinel half set up, missing %s", strings.Join(missing, ", "))
	}
	s.tokenURL = "https://login.microsoftonline.com/" + url.PathEscape(s.tenant) + "/oauth2/v2.0/token"
	return s, nil
}

// at startup, so bad keys stop tyto right away instead of failing quietly later
func (s *Sentinel) Check() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	return s.refresh()
}

func (s *Sentinel) refresh() error {
	if s.token != "" && time.Until(s.tokenExp) > 5*time.Minute {
		return nil
	}
	form := url.Values{
		"client_id":     {s.client},
		"client_secret": {s.secret},
		"grant_type":    {"client_credentials"},
		"scope":         {"https://monitor.azure.com//.default"},
	}
	resp, err := s.hc.PostForm(s.tokenURL, form)
	if err != nil {
		return fmt.Errorf("sentinel login: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sentinel login: %s, check tenant / client id / secret", resp.Status)
	}
	var t struct {
		Token   string `json:"access_token"`
		Expires int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil || t.Token == "" {
		return fmt.Errorf("sentinel login: no token in the answer")
	}
	s.token, s.tokenExp = t.Token, time.Now().Add(time.Duration(t.Expires)*time.Second)
	return nil
}

// full buffer drops the oldest, azure being down shouldnt eat all our memory
func (s *Sentinel) Add(a alert.Alert) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = append(s.buf, a)
	if len(s.buf) > sentMax {
		log.Printf("tyto: sentinel buffer full, dropped %d old alerts (they are still in -out if you use it)", len(s.buf)-sentMax)
		s.buf = s.buf[len(s.buf)-sentMax:]
	}
	if len(s.buf) >= sentBatch {
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
}

// blips get screamed about and retried next round, tyto keeps detecting
func (s *Sentinel) Run(every time.Duration) {
	t := time.NewTicker(every)
	for {
		select {
		case <-t.C:
		case <-s.kick:
		}
		if err := s.Flush(); err != nil {
			log.Printf("tyto: %v, retrying in %s", err, every)
		}
	}
}

// sends without holding mu, a slow azure cant stall detection
func (s *Sentinel) Flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	pending := s.buf
	s.buf = nil
	s.mu.Unlock()

	for len(pending) > 0 {
		n := min(len(pending), sentBatch)
		if err := s.send(pending[:n]); err != nil {
			s.mu.Lock()
			s.buf = append(pending, s.buf...)
			if len(s.buf) > sentMax {
				s.buf = s.buf[len(s.buf)-sentMax:]
			}
			s.mu.Unlock()
			return err
		}
		pending = pending[n:]
	}
	return nil
}

// sentinel wants a TimeGenerated column, rest is the alert as is/
type sentRecord struct {
	TimeGenerated time.Time `json:"TimeGenerated"`
	alert.Alert
}

func (s *Sentinel) send(batch []alert.Alert) error {
	if err := s.refresh(); err != nil {
		return err
	}
	recs := make([]sentRecord, len(batch))
	for i, a := range batch {
		recs[i] = sentRecord{a.TS, a}
	}
	body, err := json.Marshal(recs)
	if err != nil {
		return fmt.Errorf("sentinel: cant encode: %v", err)
	}
	u := fmt.Sprintf("%s/dataCollectionRules/%s/streams/%s?api-version=2023-01-01",
		s.dce, url.PathEscape(s.dcr), url.PathEscape(s.stream))
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("sentinel: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("sentinel upload: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		if resp.StatusCode == http.StatusUnauthorized {
			s.token = ""
		}
		return fmt.Errorf("sentinel upload: %s", resp.Status)
	}
	return nil
}
