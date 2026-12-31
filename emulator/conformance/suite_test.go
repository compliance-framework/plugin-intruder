// Package conformance drives the emulator with the calls that the plugin makes. The plugin has no client library.
package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"

	emulator "github.com/compliance-framework/plugin-intruder/emulator"
)

type client struct {
	http  *http.Client
	url   string
	token string
}

func newClient(e conformance.Endpoint) (*client, error) {
	return &client{&http.Client{Transport: e.Transport}, strings.TrimSuffix(e.URL, "/"), e.Auth.Token}, nil
}

// get reads one page of a list, with the parameters of the query that it is given.
func get(path string, names ...string) conformance.Call[*client] {
	return func(ctx context.Context, c *client, in conformance.Input) (conformance.Output, error) {
		query := url.Values{}
		for _, name := range append(names, "limit", "offset") {
			if value := in.Query(name); value != "" {
				query.Set(name, value)
			}
		}
		where := c.url + path
		if strings.Contains(path, "{issue_id}") {
			where = c.url + strings.Replace(path, "{issue_id}", in.Path("issue_id"), 1)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, where+"?"+query.Encode(), nil)
		if err != nil {
			return conformance.Output{}, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := c.http.Do(req)
		if err != nil {
			return conformance.Output{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return conformance.Output{}, fmt.Errorf("the answer has the status %d", resp.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return conformance.Output{}, err
		}
		address, _ := out["next"].(string)
		next, err := url.Parse(address)
		if err != nil {
			return conformance.Output{}, err
		}
		return conformance.Out(out, next.Query().Get("offset")), nil
	}
}

var bindings = map[string]conformance.Call[*client]{
	"targets_list":            get("/v1/targets/", "target_status"),
	"issues_list":             get("/v1/issues/", "target_addresses", "snoozed"),
	"issues_occurrences_list": get("/v1/issues/{issue_id}/occurrences/", "target_addresses", "snoozed"),
	"occurrences_fixed_list":  get("/v1/occurrences/fixed/", "target_addresses"),
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[*client]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
