package intruder

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/hashicorp/go-hclog"
)

const baseUrl = "https://api.intruder.io"

type Client struct {
	BaseURL    string
	Logger     hclog.Logger
	HTTPClient *http.Client
}

type Target struct {
	ID             int    `json:"id"`
	Address        string `json:"address"`
	DisplayAddress string `json:"display_address"`
	TargetStatus   string `json:"target_status"`
	Type           string `json:"target_type"`
}

type Issue struct {
	TargetAddress     string
	ID                int          `json:"id"`
	Severity          string       `json:"severity"`
	Title             string       `json:"title"`
	Description       string       `json:"description"`
	Remediation       string       `json:"remediation"`
	ExploitLikelihood string       `json:"exploit_likelihood"`
	CVSSScore         float32      `json:"cvss_score"`
	Occurrences       []Occurrence `json:"-"`
	// Unread says that the occurrences could not be read, so nobody knows whether the issue is outstanding.
	Unread bool `json:"-"`
}

type Occurrence struct {
	ID        int    `json:"occurrence_id"`
	FirstSeen string `json:"first_seen_at"`
}

type FixedOccurrence struct {
	Occurrence
	Title        string `json:"title"`
	RemediatedAt string `json:"remediated_at"`
	Description  string `json:"description"`
}

type transport struct {
	token string
	base  http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	newRequest := req.Clone(req.Context())
	newRequest.Header.Set("Authorization", "Bearer "+t.token)
	newRequest.Header.Set("accept", "application/json")

	return t.base.RoundTrip(newRequest)
}

func NewClient(base string, logger hclog.Logger, token string) (*Client, error) {
	httpClient := &http.Client{
		Transport: &transport{
			token: strings.TrimPrefix(token, "Bearer "), // a configuration can have it from before the plugin added it
			base:  http.DefaultTransport,
		},
	}
	client := &Client{
		BaseURL:    baseUrl,
		Logger:     logger,
		HTTPClient: httpClient,
	}
	if base == "" {
		base = baseUrl
	}
	client.BaseURL = strings.TrimRight(base, "/")
	return client, nil

}

func (c *Client) Do(method string, path string, query url.Values) (*http.Response, error) {
	apiUrl := fmt.Sprintf("%s/v1/%s?%s", c.BaseURL, path, query.Encode())
	c.Logger.Debug("Requesting", "method", method, "url", apiUrl)

	req, err := http.NewRequest(method, apiUrl, nil)
	if err != nil {
		return nil, err
	}
	return c.HTTPClient.Do(req)
}

// fetchAll reads every page of a list. Of the address of the next page only the query is used, so the token never goes to
// another address than the configured one.
func fetchAll[T any](c *Client, path string, query url.Values) ([]T, error) {
	all := make([]T, 0)
	query.Set("limit", "25") // Intruder default
	for {
		result, err := fetchAPIEndpoint[struct {
			Next    string `json:"next"`
			Results []T    `json:"results"`
		}](c, path, query)
		if err != nil {
			return nil, err
		}
		all = append(all, result.Results...)
		c.Logger.Debug("Fetched a page", "path", path, "count", len(result.Results), "total", len(all))
		if result.Next == "" {
			return all, nil
		}
		next, err := url.Parse(result.Next)
		if err != nil {
			return nil, fmt.Errorf("reading the address of the next page: %w", err)
		}
		query = next.Query()
	}
}

func (c *Client) FetchAllTargets() ([]Target, error) {
	return fetchAll[Target](c, "targets/", url.Values{"target_status": {"live"}})
}

func fetchAPIEndpoint[T any](c *Client, path string, query url.Values) (T, error) {
	var result T

	resp, err := c.Do(http.MethodGet, path, query)
	if err != nil {
		return result, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return result, err
	}
	return result, nil
}

// FetchIssuesForTarget gives the issues of a target with their occurrences. When those of an issue cannot be read, the issue
// is marked as Unread, the others are read all the same, and the error names each one that is missing.
func (c *Client) FetchIssuesForTarget(targetAddress string) ([]Issue, error) {
	issues, err := fetchAll[Issue](c, "issues/", url.Values{"target_addresses": {targetAddress}, "snoozed": {"false"}})
	if err != nil {
		return nil, err
	}

	var unread error
	for i := range issues {
		issue := &issues[i]
		issue.TargetAddress = targetAddress
		issue.Occurrences, err = c.FetchOccurrencesForTargetIssue(targetAddress, issue.ID)
		if err != nil {
			c.Logger.Error("Failed to fetch occurrences for issue of target", "target", targetAddress, "issue_id", issue.ID, "error", err)
			issue.Unread = true
			unread = errors.Join(unread, fmt.Errorf("occurrences of issue %d: %w", issue.ID, err))
		}
	}
	return issues, unread
}

func (c *Client) FetchOccurrencesForTargetIssue(targetAddress string, issueID int) ([]Occurrence, error) {
	return fetchAll[Occurrence](c, fmt.Sprintf("issues/%d/occurrences/", issueID), url.Values{"target_addresses": {targetAddress}})
}

func (c *Client) FetchFixedOccurrencesForTarget(targetAddress string) ([]FixedOccurrence, error) {
	return fetchAll[FixedOccurrence](c, "occurrences/fixed/", url.Values{"target_addresses": {targetAddress}})
}
