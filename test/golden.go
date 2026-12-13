// Run with an explicitly supplied core module via node test/interop.mjs.
// This program uses only synthetic values and httptest, never a real account,
// subscription, listener, system proxy, or network request.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/component/subbridge"
)

type fixture struct {
	Name      string            `json:"name"`
	Text      string            `json:"text"`
	Base      string            `json:"base"`
	ReadToken string            `json:"readToken"`
	Files     map[string]string `json:"files,omitempty"`
	Hashes    map[string]string `json:"hashes"`
}
type hostCase struct {
	Host     string `json:"host"`
	Accepted bool   `json:"accepted"`
}

func main() {
	directory, err := os.MkdirTemp("", "cva-worker-golden-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(directory)
	scope := strings.Repeat("a", 64)
	read := strings.Repeat("r", 32)
	write := strings.Repeat("w", 32)
	var fixtures []fixture
	add := func(name string, version uint64, input []subbridge.Rule, base string, compact bool) {
		snapshot, err := subbridge.MakeSnapshot(scope, version, input)
		if err != nil {
			panic(err)
		}
		body, err := json.Marshal(snapshot)
		if err != nil {
			panic(err)
		}
		site, err := subbridge.NewSite(filepath.Join(directory, name+".json"), write, read, base)
		if err != nil {
			panic(err)
		}
		request := httptest.NewRequest(http.MethodPut, "https://bridge.example.test/v1/rules", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+write)
		response := httptest.NewRecorder()
		site.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			panic(fmt.Sprintf("Go site rejected fixture: %d", response.Code))
		}
		item := fixture{Name: name, Text: string(body), Base: base, ReadToken: read, Files: map[string]string{}, Hashes: map[string]string{}}
		for _, file := range []string{"direct.yaml", "proxy.yaml", "shadow.conf"} {
			request = httptest.NewRequest(http.MethodGet, "https://bridge.example.test/s/"+read+"/"+file, nil)
			response = httptest.NewRecorder()
			site.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				panic("Go artifact unavailable")
			}
			value := response.Body.Bytes()
			hash := sha256.Sum256(value)
			item.Hashes[file] = hex.EncodeToString(hash[:])
			if !compact {
				item.Files[file] = string(value)
			}
		}
		fixtures = append(fixtures, item)
	}
	add("empty", 1, nil, "https://bridge.example.test", false)
	mixed := []subbridge.Rule{
		{Host: "alpha.example.test", Port: 1, Path: "DIRECT"},
		{Host: "alpha.example.test", Port: 443, Path: "PROXY"},
		{Host: "alpha.example.test", Port: 65535, Path: "DIRECT"},
		{Host: "chatgpt.com", Port: 443, Path: "PROXY"},
		{Host: "sub.openai.com", Port: 443, Path: "PROXY"},
		{Host: "notchatgpt.com", Port: 443, Path: "DIRECT"},
		{Host: "xn--fsqu00a.xn--0zwm56d", Port: 443, Path: "DIRECT"},
	}
	add("mixed", 11, mixed, "https://bridge.example.test/rules/", false)
	add("uint64", math.MaxUint64, mixed, "https://bridge.example.test/rules", false)
	add("unsafe-number", 9007199254740993, mixed, "https://bridge.example.test", false)
	add("encoded-path", 3, mixed, "https://bridge.example.test/a%2Fb/%E4%BE%8B/", false)
	large := make([]subbridge.Rule, subbridge.MaxRules)
	for i := range large {
		policy := "DIRECT"
		if i%2 != 0 {
			policy = "PROXY"
		}
		large[i] = subbridge.Rule{Host: fmt.Sprintf("h%05d.example.test", i), Port: 443, Path: policy}
	}
	add("maximum-rules", 42, large, "https://bridge.example.test", true)
	var hosts []hostCase
	for _, host := range []string{"example.test", "Example.test", "example.test.", "127.0.0.1", "127.1", "001.002.003.004", "1.2.3.999", "localhost", "ab--cd.example", "xn--abc.example", "xn--a.example", "xn--abc-.example", "xn--fsqu00a.xn--0zwm56d", "xn--fa-hia.de", "xn--0zwm56d.test", "_host.example", "bad..example", "bad-.example", "-bad.example", "xn--.example", "例子.测试", strings.Repeat("a", 64) + ".example"} {
		_, err := subbridge.MakeSnapshot(scope, 1, []subbridge.Rule{{Host: host, Port: 443, Path: "DIRECT"}})
		hosts = append(hosts, hostCase{host, err == nil})
	}
	output := struct {
		Protected []string   `json:"protected"`
		Fixtures  []fixture  `json:"fixtures"`
		Hosts     []hostCase `json:"hosts"`
	}{subbridge.ProtectedDomains, fixtures, hosts}
	if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
		panic(err)
	}
}
