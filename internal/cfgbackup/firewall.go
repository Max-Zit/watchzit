package cfgbackup

import (
	"encoding/xml"
	"errors"
	"strings"
)

// pfSense and OPNsense keep their whole configuration in one XML file. It is
// stored as it stands, because that is what the firewall takes for a restore.

// IsXML tells the methods that read such a file.
func IsXML(method string) bool { return method == PfSense || method == OPNsense }

var (
	errFirewallMenu = errors.New("the firewall did not answer with its configuration: the user may get the console menu instead of a shell; use root (on pfSense also admin) or another user with a normal shell")
	errFirewallRead = errors.New("the user may not read the configuration file of the firewall; use root (on pfSense also admin)")
	errFirewallFile = errors.New("the configuration file is not there: is the right firewall chosen (pfSense or OPNsense)?")
)

// firewallXML takes the configuration out of what the command printed. One
// without its end is returned too (see Complete); anything else is an error
// and never stored as a configuration.
func firewallXML(method, out, msg string) (string, error) {
	root := strings.Index(out, "<"+method)
	if root < 0 {
		switch all := strings.ToLower(msg + "\n" + out); {
		case strings.Contains(all, "permission denied"):
			return "", errFirewallRead
		case strings.Contains(all, "no such file"):
			return "", errFirewallFile
		}
		return "", errFirewallMenu
	}
	start := root
	if i := strings.Index(out[:root], "<?xml"); i >= 0 {
		start = i
	}
	out = out[start:]
	end := "</" + method + ">"
	if i := strings.LastIndex(out, end); i >= 0 {
		out = out[:i+len(end)]
	}
	return out + "\n", nil
}

// Fingerprint identifies a configuration: two with the same one need no new
// version. pfSense and OPNsense note the time, the user and the page of every
// save in <revision>, also when nothing else changed, so it does not count.
func Fingerprint(method, text string) string {
	if IsXML(method) {
		text = withoutRevision(text)
	}
	return Hash(text)
}

// withoutRevision leaves out the <revision> directly under the root (the text
// itself when it is no complete XML).
func withoutRevision(text string) string {
	d := xml.NewDecoder(strings.NewReader(text))
	var out strings.Builder
	depth, kept, from := 0, int64(0), int64(-1)
	for {
		at := d.InputOffset()
		tok, err := d.Token()
		if err != nil {
			return text
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth++; depth == 2 && t.Name.Local == "revision" {
				from = at
			}
		case xml.EndElement:
			if depth--; depth == 1 && from >= 0 {
				out.WriteString(text[kept:from])
				kept, from = d.InputOffset(), -1
			}
			if depth == 0 {
				return out.String() + text[kept:]
			}
		}
	}
}
