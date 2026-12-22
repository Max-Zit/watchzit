package cfgbackup

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Masking: what may be shown of a configuration to a system that must not
// see its secrets (the API). Stored configurations hold passwords, keys and
// communities, on MikroTik all of them in clear text.
//
// The rule is to fail closed. Each configuration is masked whole, never a
// piece of a comparison, because a secret can span lines. A line is shown
// only when its form is understood: known secrets are replaced by [masked],
// and a line that cannot be read, names a secret in a way not known here, or
// (Cisco, FortiGate) is not on the list of harmless forms in maskrules.go is
// hidden. An unknown command hides too much, never too little.
// Only the three known methods can be masked; see MaskMethod.

// Masked stands where something was taken out.
const Masked = "[masked]"

// maskedLine is one logical line: raw as stored (a value that spans lines
// makes one line), out as it may be shown.
type maskedLine struct{ raw, out string }

// masker collects the lines and the secrets taken out of them.
type masker struct {
	lines   []maskedLine
	secrets map[string]bool
	ctx     context.Context // ends the work early; what is left is not masked but dropped
}

const (
	// a line longer than this, or with more secrets, is replaced whole:
	// nothing real looks like that, and reading it would take long
	maxMaskLine   = 64 << 10
	maxMaskHidden = 200
)

// stopped tells now and then whether the work was called off.
func (m *masker) stopped(i int) bool { return i%64 == 0 && m.ctx.Err() != nil }

func (m *masker) add(raw, out string) {
	if strings.ContainsAny(out, "\r\n") {
		out = Masked
	}
	m.lines = append(m.lines, maskedLine{raw, out})
}

// secret remembers a value taken out, to find it where nobody expects it (a
// comment, a user name). Only values that are no common words: hiding
// every "public" would tell what the community is.
func (m *masker) secret(v string) {
	for _, v := range []string{strings.Trim(v, "\""), unquote(v)} {
		if len(v) >= secretMin && strings.ContainsFunc(v, unicode.IsDigit) && strings.ContainsFunc(v, unicode.IsLetter) {
			m.secrets[v[:min(len(v), secretMax)]] = true
		}
	}
}

const (
	secretMin = 8
	secretMax = 128 // of a longer secret, its beginning is searched
)

// finder looks for many secrets in many lines: the first secretMin bytes of
// each are looked up at every place of a line, and only where they fit the
// rest is compared.
type finder struct {
	pairs   [1 << 16]bool    // the first two bytes of a secret
	starts  map[string][]int // the lengths of the secrets that start like this, shortest first
	secrets map[string]bool
}

func newFinder(secrets map[string]bool) *finder {
	f := &finder{starts: map[string][]int{}, secrets: secrets}
	for s := range secrets {
		k := s[:secretMin]
		f.pairs[int(s[0])<<8|int(s[1])] = true
		if !slices.Contains(f.starts[k], len(s)) { // at most secretMax lengths
			f.starts[k] = append(f.starts[k], len(s))
		}
	}
	for _, l := range f.starts {
		slices.Sort(l)
	}
	return f
}

// in tells whether s holds one of the secrets, wherever it stands: also
// Guest:Winter24 and Guest_Winter24.
func (f *finder) in(s string) bool {
	if len(f.secrets) == 0 {
		return false
	}
	for i := 0; i+secretMin <= len(s); i++ {
		if !f.pairs[int(s[i])<<8|int(s[i+1])] {
			continue
		}
		for _, n := range f.starts[s[i:i+secretMin]] {
			if i+n > len(s) {
				break
			}
			if f.secrets[s[i:i+n]] {
				return true
			}
		}
	}
	return false
}

// scrub replaces lines that show a value known to be secret from another
// line (or from the other version of a comparison).
func (m *masker) scrub(f *finder) {
	for i, l := range m.lines {
		if m.stopped(i) {
			return
		}
		if f.in(l.out) {
			m.lines[i].out = Masked
		}
	}
}

// MaskMethod is the method whose rules can mask a stored configuration, ""
// when none can. method is what the version was read with; versions stored
// before that was recorded have none and are recognised by their text. A
// configuration that does not look like its method is not masked at all.
func MaskMethod(method, text string) string {
	switch method {
	case MikroTik, Cisco, FortiGate:
		if looksLike(method, text) {
			return method
		}
	case "":
		found := ""
		for _, m := range []string{MikroTik, Cisco, FortiGate} {
			if looksLike(m, text) {
				if found != "" {
					return ""
				}
				found = m
			}
		}
		return found
	}
	return ""
}

var (
	reLooksCisco = regexp.MustCompile(`(?m)^(hostname \S|version \d)`)
	reLooksForti = regexp.MustCompile(`(?m)^config [a-z]`)
	reFortiEnd   = regexp.MustCompile(`(?m)^end$`)
	reLooksMT    = regexp.MustCompile(`(?m)^/[a-z]`)
)

func looksLike(method, text string) bool {
	switch method {
	case MikroTik:
		return reLooksMT.MatchString(text) && !reLooksForti.MatchString(text) && !reLooksCisco.MatchString(text)
	case FortiGate:
		return reLooksForti.MatchString(text) && reFortiEnd.MatchString(text)
	case Cisco:
		return reLooksCisco.MatchString(text) && !reLooksForti.MatchString(text)
	}
	return false
}

// maskConfig masks a configuration of a method MaskMethod gave.
func maskConfig(ctx context.Context, method, text string) *masker {
	m := &masker{secrets: map[string]bool{}, ctx: ctx}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	text = strings.TrimSuffix(text, "\n")
	switch method {
	case MikroTik:
		m.mikrotik(text)
	case FortiGate:
		m.fortigate(text)
	case Cisco:
		m.cisco(text)
	default:
		m.add(text, Masked)
	}
	m.scrub(newFinder(m.secrets))
	return m
}

// Mask is a configuration without its secrets. ok is false (and the text
// empty) when no rules fit it.
func Mask(method, text string) (masked string, ok bool) {
	if method = MaskMethod(method, text); method == "" {
		return "", false
	}
	_, out := maskConfig(context.Background(), method, text).texts()
	return out + "\n", true
}

func (m *masker) texts() (raw, out string) {
	r, o := make([]string, len(m.lines)), make([]string, len(m.lines))
	for i, l := range m.lines {
		r[i], o[i] = strings.ReplaceAll(l.raw, "\n", "\x00"), l.out
	}
	return strings.Join(r, "\n"), strings.Join(o, "\n")
}

// MaskedDiff compares two configurations without showing their secrets:
// both are masked first, then the masked texts are compared. hidden tells
// that some lines differ only in what was masked. ok is false when one of
// the two cannot be masked, they are of different kinds, or ctx ended.
func MaskedDiff(ctx context.Context, oldMethod, old, newMethod, new string) (lines []Line, hidden, ok bool) {
	method := MaskMethod(newMethod, new)
	if method == "" || MaskMethod(oldMethod, old) != method {
		return nil, false, false
	}
	a, b := maskConfig(ctx, method, old), maskConfig(ctx, method, new)
	a.scrub(newFinder(b.secrets))
	b.scrub(newFinder(a.secrets))
	if ctx.Err() != nil {
		return nil, false, false
	}
	rawA, outA := a.texts()
	rawB, outB := b.texts()
	_, added, removed := Diff(rawA, rawB)
	if ctx.Err() != nil {
		return nil, false, false
	}
	lines, addedOut, removedOut := Diff(outA, outB)
	return lines, added != addedOut || removed != removedOut, true
}

// DiffText writes a comparison as text ("+ ", "- ", "  " before each line,
// "..." where lines were left out), at most max bytes, cut between lines.
func DiffText(lines []Line, max int) (text string, cut bool) {
	var b strings.Builder
	for _, l := range lines {
		s := string(l.Op) + " " + l.Text + "\n"
		if l.Op == '~' {
			s = "...\n"
		}
		if b.Len()+len(s) > max {
			return b.String(), true
		}
		b.WriteString(s)
	}
	return b.String(), false
}

// ---- text of any kind

var (
	// words that announce a secret in free text, also in other languages of
	// the console
	reSecretWord = regexp.MustCompile(`(?i)pass|(?:^|[^a-z])p/?w(?:[^a-z]|$)|pwd|secret|key|token|psk|\bpin\b|credential|cookie|bearer|\bcodes?\b|kennwort|lozink|(?:^|[^\pL])[šs]ifr|контрас|contrase|\bclave|\bsenha|has[lł]o|heslo|wachtwoord|parola|şifre|парол|шифр|лозинк|密码|密碼|密钥|口令|暗証|パスワード`)
	// the same words with a value
	reSecretValue = regexp.MustCompile(`(?i)(pass[a-z]*|pwd|secret|key|token|psk|pin|authorization)["']?\s*[:=]\s*["']?\S`)
	// forms of secrets: a password in a URL, a hash, a PEM block, a token
	reSecretForm = regexp.MustCompile(`(?i)://[^\s/]*@|://[^\s/@]*:[^\s@]*@|://[^\s/:@\[]+:\d*[^\d\s/"'\]),;?]|[^\s:@/"']+:[^\s@"']+@[\w\[]|\$[0-9a-z]{1,8}\$\S|-----BEGIN|\bbearer\s+\S|\bENC\s+\S`)
	// what a URL asks for on its host is often the secret itself
	reURL       = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/"'?#\\]*)([/?#\\][^\s"']*)`)
	reLongToken = regexp.MustCompile(`[A-Za-z0-9+/_=]{32,}|[A-Za-z0-9+/_=-]{40,}`)
)

// looksSecret finds what is a secret by its form, wherever it stands.
func looksSecret(s string) bool {
	if reSecretValue.MatchString(s) || reSecretForm.MatchString(s) {
		return true
	}
	return slices.ContainsFunc(reLongToken.FindAllString(s, -1), func(t string) bool {
		return strings.ContainsFunc(t, unicode.IsDigit) && strings.ContainsFunc(t, unicode.IsLetter)
	})
}

// freeSecret judges text a person wrote (comments, descriptions): also a
// word that announces a secret, or a word made like a password.
func freeSecret(s string) bool {
	return reSecretWord.MatchString(s) || looksSecret(s) || slices.ContainsFunc(strings.Fields(s), func(w string) bool {
		return len(w) >= 8 && strings.ContainsAny(w, "!#$%^&*+=?~") && strings.ContainsFunc(w, unicode.IsDigit) && strings.ContainsFunc(w, unicode.IsLetter)
	})
}

// openURLs leaves only the scheme and the host of the URLs in s; hidden gets
// the parts taken out (it may be nil).
func openURLs(s string, hidden func(string)) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return reURL.ReplaceAllStringFunc(s, func(u string) string {
		m := reURL.FindStringSubmatch(u)
		if m[2] == "/" || m[2] == "/"+Masked {
			return u
		}
		if hidden != nil {
			for _, w := range strings.FieldsFunc(m[2], func(r rune) bool { return strings.ContainsRune(`/?&=#\`, r) }) {
				hidden(w)
			}
		}
		return m[1] + "/" + Masked
	})
}

// quotedSecret is freeSecret (free) or looksSecret for a value as a
// configuration writes it: also for the text it stands for, because RouterOS
// writes пароль as \D0\BF…. Free text in an unknown character set cannot be
// judged.
func quotedSecret(v string, free bool) bool {
	plain := unquote(v)
	judge := looksSecret
	if free {
		if !utf8.ValidString(plain) {
			return true
		}
		judge = freeSecret
	}
	return judge(v) || judge(plain) || judge(oneLine(plain))
}

// MaskText is a comment or description as it may be shown: itself (of URLs
// only the host), or [masked] when it may hold a secret.
func MaskText(s string) string {
	if s = openURLs(s, nil); freeSecret(s) {
		return Masked
	}
	return s
}

// maskNote is MaskText for the "# …" lines a device writes itself (version,
// model), whose words often look like passwords.
func maskNote(s string) string {
	if s = openURLs(s, nil); reSecretWord.MatchString(s) || looksSecret(s) {
		return Masked
	}
	return s
}

// ---- quoted text

// quotedLines cuts a text into logical lines: a line break inside quotation
// marks does not end one. complete is false for a last line whose quotation
// mark never closes. With wrap, a backslash at the end of a line joins it
// with the next (RouterOS); such lines come out joined. It stops when ctx
// ends.
func quotedLines(ctx context.Context, text string, wrap bool, fn func(raw, line string, complete bool)) {
	for n := 0; len(text) > 0; n++ {
		if n%64 == 0 && ctx.Err() != nil {
			return
		}
		if text[0] == '#' { // a comment: quotation marks mean nothing
			l, rest, _ := strings.Cut(text, "\n")
			fn(l, l, true)
			text = rest
			continue
		}
		var b strings.Builder
		i, quoted := 0, false
		for i < len(text) && (quoted || text[i] != '\n') {
			switch {
			case text[i] == '\\' && i+1 < len(text) && text[i+1] == '\n' && wrap:
				i += 2
				for i < len(text) && text[i] == ' ' {
					i++
				}
				continue
			case text[i] == '\\' && i+1 < len(text) && (quoted || text[i+1] != '\n'):
				b.WriteString(text[i : i+2])
				i += 2
				continue
			case text[i] == '"':
				quoted = !quoted
			}
			b.WriteByte(text[i])
			i++
		}
		fn(text[:i], b.String(), !quoted)
		text = text[min(i+1, len(text)):]
	}
}

// word cuts the first word of a line; a quoted one keeps its marks (a "]"
// may follow it at once). ok is false when the quotation marks make no
// sense.
func word(s string) (w, rest string, ok bool) {
	i := 0
	if s != "" && s[0] == '"' {
		for i = 1; i < len(s) && s[i] != '"'; i++ {
			if s[i] == '\\' {
				i++
			}
		}
		if i >= len(s) {
			return "", "", false
		}
		i++
		if i < len(s) && s[i] != ' ' && s[i] != ']' {
			return "", "", false
		}
	} else {
		if i = strings.IndexByte(s, ' '); i < 0 {
			i = len(s)
		}
		if strings.Contains(s[:i], `"`) {
			return "", "", false
		}
	}
	return s[:i], strings.TrimLeft(s[i:], " "), true
}

// containsAny tells whether s contains one of the parts.
func containsAny(s string, parts []string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(s, p) })
}

// ---- MikroTik: /path command key=value … (export terse)

var (
	mtVerbs = map[string]bool{"add": true, "set": true, "remove": true, "enable": true, "disable": true, "unset": true, "reset": true}
	mtPath  = regexp.MustCompile(`^/?[a-z0-9][a-z0-9/-]*$`)
	mtKey   = regexp.MustCompile(`^!?\.?[A-Za-z0-9][A-Za-z0-9._-]*$`)
	mtBare  = regexp.MustCompile(`^\*?[A-Za-z0-9._:/@<>+-]+$`)
	mtUnset = regexp.MustCompile(`^![a-z][a-z0-9.-]*$`)

	// parts of the names of secret values, and of values that hold code or
	// free data
	mtSecret = []string{"pass", "secret", "key", "psk", "community", "token", "cred", "private", "script", "entrypoint", "env", "value", "content",
		"identity", "seed", "cookie", "hash", "otp", "user-data", "webhook"}
	mtSecretExact = map[string]bool{"source": true, "cmd": true, "pin": true, "cak": true, "ckn": true, "uri": true, "text": true, "code": true}
	mtOpen        = map[string]bool{"passthrough": true, "public-key": true, "key-size": true, "group-key-update": true}
	mtFree        = map[string]bool{"comment": true, "note": true, "contact": true, "location": true, "description": true, "message": true, "subject": true, "body": true, "": true}
)

func mtIsSecret(path, key string) bool {
	k := strings.ToLower(strings.TrimPrefix(key, "!"))
	last := k[strings.LastIndexByte(k, '.')+1:]
	if mtOpen[last] || last == "description" { // it holds "script"
		return false
	}
	return containsAny(k, mtSecret) || mtSecretExact[last] || strings.HasPrefix(last, "on-") || strings.HasSuffix(last, "-pin") ||
		strings.Contains(path, "snmp community") && last == "name"
}

func (m *masker) mikrotik(text string) {
	section := ""
	quotedLines(m.ctx, text, true, func(raw, line string, complete bool) {
		out := Masked
		if complete && len(line) <= maxMaskLine && !strings.Contains(line, "\n") {
			out = m.mtLine(line, &section)
		}
		m.add(raw, out)
	})
}

func (m *masker) mtLine(line string, section *string) string {
	line = strings.TrimSpace(line)
	switch {
	case line == "":
		return ""
	case line[0] == '#':
		return maskNote(line)
	}
	rest := line
	path, verb := *section, ""
	if line[0] == '/' {
		path = ""
	}
	var out []string
	// the path and the command
	for rest != "" && verb == "" {
		w, r, ok := word(rest)
		if !ok || !mtPath.MatchString(w) {
			return Masked
		}
		out, rest = append(out, w), r
		if mtVerbs[w] {
			verb = w
		} else if line[0] != '/' {
			return Masked // neither a path nor a command
		} else {
			path = strings.TrimSpace(path + " " + strings.ReplaceAll(strings.TrimPrefix(w, "/"), "/", " "))
		}
	}
	*section = path
	var hidden []string
	named := false // the item of "set" was read
	for rest != "" {
		// [ find name=x ]: the brackets stand as words or at one
		for strings.HasPrefix(rest, "[") || strings.HasPrefix(rest, "]") {
			out, rest = append(out, rest[:1]), strings.TrimLeft(rest[1:], " ")
		}
		if rest == "" {
			break
		}
		key := ""
		if i := strings.IndexAny(rest, "= \""); i >= 0 && rest[i] == '=' {
			key, rest = rest[:i], rest[i+1:]
			if !mtKey.MatchString(key) {
				return Masked
			}
			if rest == "" || rest[0] == ' ' { // no value
				out, rest = append(out, key+"="), strings.TrimLeft(rest, " ")
				continue
			}
		}
		end := ""
		v, r, ok := word(rest)
		if !ok {
			return Masked
		}
		if v[0] != '"' && strings.HasSuffix(v, "]") {
			v, end = strings.TrimSuffix(v, "]"), "]"
		}
		rest = r
		if key == "" || !mtIsSecret(path, key) {
			v = openURLs(v, m.secret)
		}
		switch {
		case key == "" && !(v == "find" || mtUnset.MatchString(v) || verb == "set" && !named && mtBare.MatchString(v)):
			return Masked // only "set" names what it changes without a key
		case v == "" || v == `""`:
		case key != "" && mtIsSecret(path, key), mtFree[strings.ToLower(key)] && quotedSecret(v, true), !mtOpen[key] && quotedSecret(v, false):
			m.secret(v)
			if hidden = append(hidden, strings.Trim(v, `"`)); len(hidden) > maxMaskHidden {
				return Masked
			}
			v = Masked
		}
		named = true
		if key != "" {
			v = key + "=" + v
		}
		out = append(out, v+end)
	}
	return shown(strings.Join(out, " "), hidden)
}

// shown is a masked line, or [masked] when it still shows one of the values
// taken out of it (a voucher whose user name is also its password).
func shown(out string, hidden []string) string {
	rest := strings.ReplaceAll(out, Masked, "")
	if slices.ContainsFunc(hidden, func(h string) bool { return len(h) >= 4 && strings.Contains(rest, h) }) {
		return Masked
	}
	return out
}

// ---- FortiGate: config … / edit … / set key value … / next / end

var (
	fgName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

	fgSecret = []string{"pass", "pwd", "secret", "key", "psk", "token", "cred", "community", "private", "seed", "script", "header", "body", "buffer",
		"value", "hash", "cookie", "otp", "license", "webhook", "auth-code", "activation", "auth-string", "init", "command", "content"}
	fgOpen = regexp.MustCompile(`^(keylife(seconds|kbs)?|passive(-interface)?|passive-mode)$`)
	fgFree = regexp.MustCompile(`^(comments?|description|alias|location|contact(-info)?|message|subject|name|label|caption)$`)
)

func (m *masker) fortigate(text string) {
	var blocks fgBlocks
	quotedLines(m.ctx, text, false, func(raw, line string, complete bool) {
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		line = strings.TrimSpace(strings.ReplaceAll(line, "\t", " "))
		if len(line) > maxMaskLine {
			m.add(raw, Masked)
			return
		}
		m.add(raw, indent+m.fgLine(line, complete, &blocks))
	})
}

// fgBlocks are the open config blocks. lost: they cannot be trusted any more
// (an end without a config, a line that cannot be read).
type fgBlocks struct {
	open []string
	lost bool
}

// community tells whether a name may be an SNMP community.
func (b *fgBlocks) community() bool {
	return b.lost || len(b.open) == 0 || strings.Contains(b.open[len(b.open)-1], "communit")
}

func (m *masker) fgLine(line string, complete bool, blocks *fgBlocks) string {
	switch {
	case line == "":
		return ""
	case line[0] == '#':
		return maskNote(line)
	}
	cmd, rest, ok := word(line)
	if !ok || !complete {
		blocks.lost = true
	}
	if !ok {
		return Masked
	}
	switch cmd {
	case "next", "end":
		if rest != "" {
			return Masked
		}
		if cmd == "end" {
			if n := len(blocks.open); n > 0 {
				blocks.open = blocks.open[:n-1]
			} else {
				blocks.lost = true
			}
		}
		return cmd
	case "config":
		for _, w := range strings.Fields(rest) {
			if !fgName.MatchString(strings.Trim(w, `"`)) {
				blocks.lost = true
				return Masked
			}
		}
		blocks.open = append(blocks.open, rest)
		return line
	case "edit":
		w, more, ok := word(rest)
		if !complete || !ok || w == "" || more != "" || strings.Contains(w, "\n") || quotedSecret(w, false) || w[0] == '"' && blocks.community() {
			return "edit " + Masked
		}
		return line
	case "set", "unset":
	default:
		blocks.lost = true
		return Masked
	}
	key, value, ok := word(rest)
	if !ok || !fgName.MatchString(key) {
		blocks.lost = true
		return Masked
	}
	if value == "" {
		return cmd + " " + key
	}
	k := strings.ToLower(key)
	secret := !complete || strings.Contains(value, "\n") || !fgOpen.MatchString(k) && !fgFree.MatchString(k) && containsAny(k, fgSecret) || k == "pin" || k == "uri" || strings.HasSuffix(k, "-pin") || strings.HasSuffix(k, "-uri") ||
		k == "name" && blocks.community()
	if !secret {
		if v := openURLs(value, m.secret); v != value {
			value = v
			line = cmd + " " + key + " " + value
		}
	}
	enc, unknown := false, false
	for v := value; v != "" && !secret; {
		w, more, ok := word(v)
		if !ok {
			blocks.lost = true
			return cmd + " " + key + " " + Masked
		}
		enc = enc || w == "ENC"
		secret = enc || quotedSecret(w, fgFree.MatchString(k))
		if w[0] == '"' {
			unknown = unknown || w != `""` && !fgHarmless.MatchString(k) && !fgURL.MatchString(w)
		} else {
			unknown = unknown || !fgPlain.MatchString(w)
		}
		v = more
	}
	if !secret {
		if unknown { // not remembered: most are no secrets
			return cmd + " " + key + " " + Masked
		}
		return line
	}
	for v := value; v != ""; {
		w, more, ok := word(v)
		if !ok {
			break
		}
		m.secret(w)
		v = more
	}
	if enc || strings.HasPrefix(value, "ENC ") {
		return cmd + " " + key + " ENC " + Masked
	}
	return cmd + " " + key + " " + Masked
}

// ---- Cisco IOS

var (
	// words that name a secret; what follows them is taken out
	ciWords = map[string]bool{"password": true, "passwd": true, "secret": true, "key": true, "key-string": true, "pre-shared-key": true, "server-key": true,
		"authentication-key": true, "message-digest-key": true, "passphrase": true, "psk": true, "wpa-psk": true, "set-key": true, "md5": true, "sha": true,
		"hmac-sha-256": true, "authentication": true, "area-password": true, "domain-password": true, "key-octet-string": true, "community": true, "encrypted-password": true}

	reCiKeyword = regexp.MustCompile(`(?i)pass|(?:^|[^a-z])pw(?:[^a-z]|$)|pwd|secret|key|communit|psk|pre-share|token|credential|certificate|authentication|\bpin\b|cookie|bearer|\bmd5\b|\bsha\b`)

	// lines with such a word that hold no secret
	reCiSafe = regexp.MustCompile(`^(?:no )?(?:` + strings.Join([]string{
		`service password-encryption`,
		`aaa (?:authentication|authorization|accounting) (?:login|enable|ppp|dot1x|exec|network|commands|system|connection|config-commands|console|update)(?: [\w+.:-]+)*`,
		`login authentication \S+`,
		`ppp authentication(?: (?:chap|pap|eap|ms-chap|ms-chap-v2|callin|callout|callback|optional|one-time|default))+`,
		`ip http authentication (?:local|enable|aaa)`,
		`(?:ip ospf|area \S+) authentication(?: message-digest| null)?`,
		`authentication (?:(?:local|remote) )?(?:pre-share|rsa-sig|rsa-encr|ecdsa-sig|eap)`,
		`authentication (?:open|periodic)`,
		`authentication (?:order|priority|event|host-mode|port-control|violation|control-direction|timer)(?: (?:dot1x|mab|webauth|fail|no-response|server|dead|alive|action|authorize|reinitialize|next-method|vlan|voice|single-host|multi-host|multi-auth|multi-domain|auto|force-authorized|force-unauthorized|restrict|shutdown|protect|replace|both|in|restart|reauthenticate|inactivity|dynamic|retry|\d+))+`,
		`authentication key-management wpa(?: version [123])?`,
		`authentication key-chain \S+`,
		`authentication mode md5`,
		`ip authentication mode eigrp \d+ md5`,
		`ip authentication key-chain eigrp \d+ \S+`,
		`ntp authenticate`,
		`ntp trusted-key \d+(?: - \d+)?`,
		`hash (?:md5|sha)`,
		`key chain \S+`,
		`crypto (?:ikev2 )?keyring \S+(?: vrf \S+)?`,
		`keyring (?:local )?\S+`,
		`crypto pki certificate chain \S+`,
		`crypto key pubkey-chain rsa`,
		`ip ssh pubkey-chain`,
		`rsakeypair \S+(?: \d+)*`,
		`passive-interface [\w/. -]+`,
		`neighbor \S+ send-community(?: both| extended| standard)?`,
		`(?:set|match) community(?: \d+(?::\d+)?)+(?: additive)?`,
		`snmp-server enable traps(?: [\w-]+)*`,
		`hostname \S+`,
	}, "|") + `)$`)

	reCiUser      = regexp.MustCompile(`^((?:no )?username \S+(?: privilege \d{1,2})?)(?: (.*))?$`)
	reCiEnv       = regexp.MustCompile(`^(event manager environment \S+) (.+)$`)
	reCiCommunity = regexp.MustCompile(`^(snmp-server community) (\S+)((?: view \S+)?(?: (?:ro|rw|RO|RW))?(?: group \S+)?(?: ipv6 \S+)?(?: \d+)?)$`)
	reCiHost      = regexp.MustCompile(`^(snmp-server (?:host|user) \S+)(?: (.*))?$`)
	reCiIsakmp    = regexp.MustCompile(`^(crypto isakmp key)(?: [06])? (\S+)( (?:address|hostname) [\w.:-]+(?: [\d.]+)?(?: no-xauth)?)$`)
	reCiBanner    = regexp.MustCompile(`^(banner [a-z-]+) (\S.*)$`)
	reCiCert      = regexp.MustCompile(`^certificate(?: [a-z-]+)* [0-9A-Fa-f]+$`)
	reCiHex       = regexp.MustCompile(`^(?:[0-9A-Fa-f]{8}(?: [0-9A-Fa-f]{2,8})+|[0-9A-Fa-f]{16,})$`)
	reCiText      = regexp.MustCompile(`^(?:(?:\d+ )?(?:description|remark)|snmp-server (?:location|contact|chassis-id)|neighbor \S+ description)\b|^!|^access-list \S+ remark`)
	reCiKeyID     = regexp.MustCompile(`^key \d+$`)
)

func (m *masker) cisco(text string) {
	lines := strings.Split(text, "\n")
	top := "" // the line that opened the current block
	for i := 0; i < len(lines); i++ {
		if m.stopped(i) {
			return
		}
		l := lines[i]
		if len(l) > maxMaskLine {
			m.add(l, Masked)
			continue
		}
		t := strings.TrimSpace(l)
		indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		if indent == "" && t != "" {
			top = t
		}
		// block takes the lines up to the one that ends it
		block := func(show string, last func(string) bool) {
			from := i
			for i+1 < len(lines) {
				i++
				if last(lines[i]) {
					break
				}
			}
			m.add(strings.Join(lines[from:i+1], "\n"), indent+show)
		}
		if b := reCiBanner.FindStringSubmatch(t); b != nil {
			_, n := utf8.DecodeRuneInString(b[2]) // also right for a broken character
			delim := b[2][:n]
			if strings.HasPrefix(b[2], "^") && len(b[2]) > 1 {
				delim = b[2][:2] // ^C
			}
			if strings.Contains(b[2][len(delim):], delim) {
				m.add(l, indent+b[1]+" "+Masked)
			} else {
				block(b[1]+" "+Masked, func(s string) bool { return strings.Contains(s, delim) })
			}
			continue
		}
		// other texts between two ^C: menus, messages of aaa and VPN groups
		if etx := func(s string) int { return strings.Count(s, "^C") + strings.Count(s, "\x03") }; etx(l) > 0 {
			if etx(l)%2 == 1 {
				from := i
				for i+1 < len(lines) {
					if i++; etx(lines[i]) > 0 {
						break
					}
				}
				l = strings.Join(lines[from:i+1], "\n")
			}
			m.add(l, Masked)
			continue
		}
		if t == "key-string" || reCiCert.MatchString(t) {
			// ends with quit; a line at the margin is a new command
			from := i
			for i+1 < len(lines) {
				next := strings.TrimSpace(lines[i+1])
				if next != "" && lines[i+1][0] != ' ' && lines[i+1][0] != '\t' && !reCiHex.MatchString(next) && next != "quit" {
					break
				}
				i++
				if next == "quit" || next == "exit" {
					break
				}
			}
			m.add(strings.Join(lines[from:i+1], "\n"), indent+t+" "+Masked)
			continue
		}
		in := top // the block the line stands in
		if indent == "" {
			in = ""
		}
		if out := m.ciLine(t, in); out != Masked {
			m.add(l, indent+out)
		} else {
			m.add(l, Masked)
		}
	}
}

func (m *masker) ciLine(t, top string) string {
	hide := func(keep, value, tail string) string {
		f := strings.Fields(value)
		if len(f) > maxMaskHidden {
			return Masked
		}
		for _, w := range f {
			m.secret(w)
		}
		return shown(strings.TrimSpace(keep)+" "+Masked+tail, append(f, value))
	}
	t = openURLs(t, m.secret)
	if x := reCiUser.FindStringSubmatch(t); x != nil {
		if x[2] == "" {
			return t
		}
		return hide(x[1], x[2], "")
	}
	if x := reCiHost.FindStringSubmatch(t); x != nil {
		if x[2] == "" {
			return t
		}
		// versions, trap names and the user are not secret, but only the
		// address can be told from the community with certainty
		return strings.TrimSpace(x[1]) + " " + Masked
	}
	if x := reCiEnv.FindStringSubmatch(t); x != nil {
		return hide(x[1], x[2], "")
	}
	if x := reCiCommunity.FindStringSubmatch(t); x != nil {
		return hide(x[1], x[2], x[3])
	}
	if x := reCiIsakmp.FindStringSubmatch(t); x != nil {
		return hide(x[1], x[2], x[3])
	}
	switch {
	case reCiHex.MatchString(t):
		return Masked
	case reCiText.MatchString(t), strings.HasPrefix(t, "name ") && strings.HasPrefix(top, "vlan "):
		return MaskText(t)
	case reCiSafe.MatchString(t):
		if looksSecret(t) {
			return Masked
		}
		return t
	case reCiKeyID.MatchString(t) && strings.HasPrefix(top, "key chain "):
		return t
	case !reCiKeyword.MatchString(t):
		if looksSecret(t) || !ciKnown(t, top) {
			return Masked
		}
		return t
	}
	// everything after the first word that names a secret
	f := strings.Fields(t)
	for i, w := range f {
		if ciWords[strings.ToLower(w)] && i+1 < len(f) {
			keep := strings.Join(f[:i], " ")
			if !reCiKeep.MatchString(keep) || looksSecret(keep) {
				return Masked
			}
			return hide(keep+" "+w, strings.Join(f[i+1:], " "), "")
		}
	}
	return Masked
}
