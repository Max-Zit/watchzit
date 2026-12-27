package web

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

// uiTexts collects the English texts of the console: template {{.T "…"}}
// calls and the messages in the Go code that reach the page.
func uiTexts(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	tmpl := regexp.MustCompile(`\.T "((?:[^"\\]|\\.)+)"`)
	files, _ := filepath.Glob("templates/*.html")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tmpl.FindAllStringSubmatch(string(b), -1) {
			out[unescapeText(m[1])] = true
		}
	}
	// Go: messages passed to translate/T/redirect/show*/fail and errors.
	goMsg := regexp.MustCompile(`(?:translate\([^,\n]+, |uiErrf?\(|\.T\(|fail\(|redirect\(w, r, [^\n]*?, |redirectErr\(w, r, [^,\n]+, |show\w+\(w, r, http\.Status\w+, [^"\n]*?|errors\.New\()"((?:[^"\\]|\\.)+)"`)
	for _, dir := range []string{".", "../store", "../launch"} {
		gofiles, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range gofiles {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(f)
			for _, m := range goMsg.FindAllStringSubmatch(string(b), -1) {
				if m[1] != "" {
					out[unescapeText(m[1])] = true
				}
			}
		}
	}
	// Composed elsewhere: password policy, device kinds, metric names.
	out["the password must be between 12 and 256 characters"] = true
	out["The name is already used."] = true
	out["Not found."] = true
	for _, s := range builtinTriggers {
		out[s] = true
	}
	for _, s := range store.Severities {
		out[severityName(s)] = true
	}
	for _, n := range kindNames {
		out[n] = true
	}
	for _, n := range metricNames {
		out[n] = true
	}
	for _, s := range mapText {
		out[s] = true
	}
	for _, m := range []map[string]string{checkKinds, groupNames, unitTitles, linkKindNames, vlanModeNames, pictureTypeNames, triggerKinds, channelKinds, widgetNames, periodNames, stpRoles, stpStates, portSecStates, opStates} {
		for _, n := range m {
			out[n] = true
		}
	}
	// Redirects with a computed address and SNMPv3 checks (internal/snmp).
	for _, s := range []string{
		"Device added. Choose what to monitor over SNMP.",
		"SNMP checks added. Traffic is shown after the second poll.",
		"The form could not be read.",
		"the SNMPv3 user name must be 1–32 characters",
		"privacy needs authentication",
		"the authentication password must have at least 8 characters",
		"the privacy password must have at least 8 characters",
		// capture import errors (captureErr)
		"The capture is larger than 200 MB. Capture a shorter time or filter it (for example only ARP, LLDP, CDP, DHCP, mDNS and NetBIOS).",
		"The file is not a pcap or pcapng capture (save it in Wireshark as pcap or pcapng).",
		"The capture could not be read completely. Save it again in Wireshark as pcap or pcapng.",
	} {
		out[s] = true
	}
	// Second factors (factors.go, stepup.go) and other texts that go through
	// a variable or a constant.
	for _, s := range []string{
		codeWrong.text(), codeUsed.text(), codeBlocked.text(), codeCapped.text(), msgTooLong, msgScanAgain, msgKeysNeedName, msgNotYouAdded, msgNotYouRemoved,
		errMovedSecret, errPlainSecret, errInsecureSecret, errBackupAdmin, string(errStepSSO), string(errStepDirectory), string(errStepBusy),
		"The password is wrong.", "The current password is wrong.", "Sign in again.", "Set up two-factor sign-in first.",
		"You have as many authenticator apps as possible. Remove one first.", "You have as many security keys as possible. Remove one first.",
		"This is your only authenticator app. Add another one first.",
		"Authenticator app added.", "Security key added.", "Authenticator app removed.", "Security key removed.",
		"Saved. The sessions and API tokens of these users ended.",
		"Wrong sign-in codes for your WatchZit account", "%d wrong two-factor codes were entered for your WatchZit account.",
		"Whoever did this knows your password or sits at a browser you left signed in. If it was not you, change your password now and tell your administrator.",
		"An authenticator app was added to your account", "The authenticator app %q was added to your WatchZit account as a second factor.",
		"An authenticator app was removed from your account", "The authenticator app %q no longer works for your WatchZit account.",
		"A security key was added to your account", "The security key %q was added to your WatchZit account as a second factor.",
		"A security key was removed from your account", "The security key %q no longer works for your WatchZit account.",
	} {
		out[s] = true
	}
	return out
}

// unescapeText turns a quoted text from the source into the text itself.
func unescapeText(s string) string { return strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s) }

func TestCatalogsComplete(t *testing.T) {
	texts := uiTexts(t)
	// WZ_I18N_DUMP=file writes the list of texts (tools/i18n uses it).
	if p := os.Getenv("WZ_I18N_DUMP"); p != "" {
		keys := make([]string, 0, len(texts))
		for k := range texts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b, _ := json.MarshalIndent(keys, "", " ")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verb := regexp.MustCompile(`%[dsqv]`)
	for _, l := range Languages[1:] {
		var missing []string
		for k := range texts {
			if catalogs[l.Code][k] == "" {
				missing = append(missing, k)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%s: %d texts without a translation:\n%s", l.Code, len(missing), strings.Join(missing, "\n"))
		}
		// Format verbs must survive the translation.
		for k, v := range catalogs[l.Code] {
			if strings.Join(verb.FindAllString(k, -1), "") != strings.Join(verb.FindAllString(v, -1), "") {
				t.Errorf("%s: format verbs differ: %q → %q", l.Code, k, v)
			}
		}
	}
}

func TestTemplatesParse(t *testing.T) {
	m, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(m) < 12 {
		t.Fatalf("only %d pages", len(m))
	}
}

func TestCatalogNoDuplicateKeys(t *testing.T) {
	raw, err := i18nFS.ReadFile("i18n/sr.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil { // {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		if seen[k.(string)] {
			t.Errorf("duplicate key %q", k)
		}
		seen[k.(string)] = true
		if _, err := d.Token(); err != nil { // value
			t.Fatal(err)
		}
	}
}
