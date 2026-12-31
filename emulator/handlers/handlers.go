// Package handlers answers the operations that plugin-intruder needs.
package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func Register(s *kit.Server) {
	s.Handle("targets_list", listTargets)
	s.Handle("issues_list", listIssues)
	s.Handle("issues_occurrences_list", listOccurrences)
	s.Handle("occurrences_fixed_list", listFixed)
}

func listTargets(r *kit.Request) (*kit.Response, error) {
	status := r.Query.Get("target_status")
	targets := []kit.Object{}
	for _, t := range r.Store.List("target", "") {
		if status == "" || status == t["target_status"] {
			targets = append(targets, t)
		}
	}
	return page(r, targets)
}

// listIssues has the issues with an occurrence that fits: on one of the targets, and snoozed or not.
func listIssues(r *kit.Request) (*kit.Response, error) {
	if r.Query.Get("target_addresses") == "" && r.Query.Get("snoozed") == "" {
		return page(r, r.Store.List("issue", ""))
	}
	issues := []kit.Object{}
	for _, issue := range r.Store.List("issue", "") {
		if slices.ContainsFunc(r.Store.List("occurrence", fmt.Sprint(issue["title"])), fits(r)) {
			issues = append(issues, issue)
		}
	}
	return page(r, issues)
}

func listOccurrences(r *kit.Request) (*kit.Response, error) {
	issues := r.Store.List("issue", "")
	at := slices.IndexFunc(issues, func(issue kit.Object) bool { return fmt.Sprint(issue["id"]) == r.Path["issue_id"] })
	if at < 0 {
		return nil, kit.NotFound()
	}
	keep, occurrences := fits(r), []kit.Object{}
	for _, o := range r.Store.List("occurrence", fmt.Sprint(issues[at]["title"])) {
		if keep(o) {
			occurrences = append(occurrences, o)
		}
	}
	return page(r, occurrences)
}

func listFixed(r *kit.Request) (*kit.Response, error) {
	wanted, fixed := addresses(r), []kit.Object{}
	for _, f := range r.Store.List("fixed_occurrence", "") {
		if wanted == nil || slices.Contains(wanted, fmt.Sprint(f["affected_host"])) {
			fixed = append(fixed, f)
		}
	}
	return page(r, fixed)
}

// fits tells which occurrences the filters of a request let through.
func fits(r *kit.Request) func(kit.Object) bool {
	wanted, snoozed := addresses(r), r.Query.Get("snoozed")
	return func(o kit.Object) bool {
		return (wanted == nil || slices.Contains(wanted, fmt.Sprint(o["target"]))) && (snoozed == "" || snoozed == fmt.Sprint(o["snoozed"]))
	}
}

// addresses are the targets that a request asks for, or nil for all.
func addresses(r *kit.Request) []string {
	if list := r.Query.Get("target_addresses"); list != "" {
		return strings.Split(list, ",")
	}
	return nil
}

// page answers with one page of a list. next and previous are whole addresses, or null.
func page(r *kit.Request, items []kit.Object) (*kit.Response, error) {
	cut, err := kit.Cut(r, items)
	if err != nil {
		return nil, err
	}
	body := kit.Object{"count": cut.Total, "next": nil, "previous": nil, "results": cut.Items}
	if len(cut.Items) == 0 {
		body["results"] = []kit.Object{}
	}
	if cut.Next != "" {
		body["next"] = address(r, cut.Next)
	}
	if offset, _ := strconv.Atoi(r.Query.Get("offset")); offset > 0 {
		limit, _ := strconv.Atoi(r.Query.Get("limit"))
		if limit < 1 {
			limit = 25
		}
		body["previous"] = address(r, strconv.Itoa(max(offset-limit, 0)))
	}
	return kit.JSON(http.StatusOK, body), nil
}

func address(r *kit.Request, offset string) string {
	query := url.Values{}
	for name, values := range r.Query {
		query[name] = values
	}
	query.Set("offset", offset)
	return r.Address() + "?" + query.Encode()
}
