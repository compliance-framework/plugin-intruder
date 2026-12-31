// Package integration runs the plugin against the emulator in emulator/, with the harness's proxy between them. Each test
// also fails when a request or an answer breaks the description of Intruder's API, or when a request does not go to base_url.
package integration

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-intruder/emulator"
	"github.com/compliance-framework/plugin-intruder/integration/plugintest"
)

const (
	www     = "www.example.com" // has only what was fixed
	app     = "app.example.com" // has an issue
	expires = "TLS certificate expires soon"
	listing = "Directory listing is on"
)

var program string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "plugin")
		if err == nil {
			defer func() { _ = os.RemoveAll(dir) }()
			program, err = plugintest.Build(dir) // before Trap, which would keep go from downloading modules
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		kittest.Trap()
		return m.Run()
	}())
}

func run(t *testing.T, scenario string) (*kittest.Env, plugintest.Result) {
	t.Helper()
	env := kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario(scenario))
	return env, plugintest.Run(t, program, map[string]string{"base_url": env.URL, "token": env.Creds.Token})
}

// count tells how many occurrences the plugin sent in a list, and fails when it sent nothing for the issue.
func count(t *testing.T, got plugintest.Result, target, title, list string) int {
	t.Helper()
	input := got.Of(target, title)
	if input == nil {
		t.Fatalf("nothing was sent for %q on %s", title, target)
	}
	items, _ := input[list].([]any)
	return len(items)
}

// held counts the objects in the emulator with a value in a field, and one in another when it is given.
func held(env *kittest.Env, resource string, fields map[string]string) int {
	n := 0
	for _, object := range env.State()[resource] {
		fits := true
		for name, want := range fields {
			fits = fits && fmt.Sprint(object[name]) == want
		}
		if fits {
			n++
		}
	}
	return n
}

// The policies get every occurrence of every issue on every live target, also what is not on the first page.
func TestEverythingIsCollected(t *testing.T) {
	for _, scenario := range []string{"baseline", "many"} {
		t.Run(scenario, func(t *testing.T) {
			env, got := run(t, scenario)
			if got.Err != nil {
				t.Fatal(got.Err)
			}
			fixed := held(env, "fixed_occurrence", map[string]string{"affected_host": www, "title": expires})
			if n := count(t, got, www, expires, "FixedOccurrences"); n != fixed {
				t.Errorf("%d fixed occurrences on %s, want %d", n, www, fixed)
			}
			if n := count(t, got, www, expires, "OutstandingOccurrences"); n != 0 {
				t.Errorf("%d outstanding occurrences on %s, want none", n, www)
			}
			outstanding, sent := held(env, "occurrence", map[string]string{"target": app}), 0
			for _, input := range got.Inputs {
				if address := input["Target"].(map[string]any)["address"].(string); strings.HasPrefix(address, "old-") {
					t.Errorf("%s was sent, and is not live", address)
				} else if address == app {
					items, _ := input["OutstandingOccurrences"].([]any)
					sent += len(items)
				}
			}
			if sent != outstanding {
				t.Errorf("%d outstanding occurrences on %s, want %d", sent, app, outstanding)
			}
		})
	}
}

// What could not be read is left out, everything else is sent, and the run ends with an error.
func TestWhatCannotBeRead(t *testing.T) {
	for scenario, missing := range map[string][]string{
		"occurrences-fail": {expires},
		"issues-fail":      {expires, listing},
		"fixed-fail":       {expires, listing},
	} {
		t.Run(scenario, func(t *testing.T) {
			_, got := run(t, scenario)
			if got.Err == nil || !strings.Contains(got.Err.Error(), app) {
				t.Errorf("the plugin ended with %v, want an error that names %s", got.Err, app)
			}
			for _, title := range missing {
				if input := got.Of(app, title); input != nil {
					t.Errorf("%q on %s was sent, and could not be read: %v", title, app, input)
				}
			}
			if got.Of(www, expires) == nil {
				t.Errorf("nothing was sent for %s, and nothing kept the plugin from reading it", www)
			}
			if scenario == "occurrences-fail" && got.Of(app, listing) == nil {
				t.Errorf("%q on %s was not sent, and nothing kept the plugin from reading it", listing, app)
			}
		})
	}
}

// Without an answer there is nothing to report on.
func TestNoEvidenceWithoutAnAnswer(t *testing.T) {
	for _, scenario := range []string{"token-revoked", "rate-limited", "server-error"} {
		t.Run(scenario, func(t *testing.T) {
			env := kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario(scenario))
			got := plugintest.Run(t, program, map[string]string{"base_url": env.URL, "token": env.Creds.Token})
			if got.Err == nil || len(got.Evidence) != 0 {
				t.Errorf("the plugin ended with %v and %d pieces of evidence, want an error and none", got.Err, len(got.Evidence))
			}
		})
	}
}

// An address that has & or # in it stays one parameter.
func TestAnAddressWithCharactersOfAQuery(t *testing.T) {
	_, got := run(t, "odd-address")
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	if n := count(t, got, "https://shop.example.com/?a=1&target_addresses=x#top", expires, "OutstandingOccurrences"); n != 1 {
		t.Errorf("%d outstanding occurrences, want 1", n)
	}
}

// Whoever put Bearer into the configuration, and whoever uses the older name of the setting, goes on as before.
func TestOlderConfigurations(t *testing.T) {
	env := kittest.Start(t, emulator.Contract, emulator.Register)
	got := plugintest.Run(t, program, map[string]string{"baseUrl": env.URL, "token": "Bearer " + env.Creds.Token})
	if got.Err != nil || len(got.Evidence) == 0 {
		t.Errorf("the plugin ended with %v and %d pieces of evidence", got.Err, len(got.Evidence))
	}
}

// Two runs write to the same evidence streams.
func TestTheEvidenceKeepsItsIds(t *testing.T) {
	env := kittest.Start(t, emulator.Contract, emulator.Register)
	config := map[string]string{"base_url": env.URL, "token": env.Creds.Token}
	first, second := plugintest.Run(t, program, config), plugintest.Run(t, program, config)
	if len(first.Evidence) == 0 || !slices.Equal(first.Evidence, second.Evidence) {
		t.Errorf("the ids of the evidence are %v, and then %v", first.Evidence, second.Evidence)
	}
}
