package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/textcut"
)

// More notification channels: Discord, Telegram, ntfy, PagerDuty, SMS
// through Twilio and SMS through any gateway with an HTTP address.
//
// What each keeps (target and secret are sealed):
//
//	discord    target: webhook address
//	ntfy       target: topic address;      secret: access token (optional)
//	telegram   target: chat ID;            secret: bot token
//	pagerduty  target: integration key (Events API v2)
//	twilio     target: phone numbers;      secret: "SID|token|from"
//	smsgw      target: address with {text} (GET; the gateway's own parameters)

// API addresses (tests replace them).
var (
	telegramAPI  = "https://api.telegram.org"
	pagerDutyAPI = "https://events.pagerduty.com/v2/enqueue"
	twilioAPI    = "https://api.twilio.com"
)

// moreChannels are the kinds of this file.
var moreChannels = []string{store.ChannelDiscord, store.ChannelTelegram, store.ChannelNtfy, store.ChannelPagerDuty, store.ChannelTwilio, store.ChannelSMSGateway}

var (
	chatIDRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,32})$`)
	botRe     = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{20,64}$`)
	pdKeyRe   = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
	phoneRe   = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	twSIDRe   = regexp.MustCompile(`^AC[0-9a-fA-F]{32}$`)
	smsTextRe = regexp.MustCompile(`\{text\}`)
)

// checkTarget checks what a channel of kind is sent to.
func checkTarget(kind, target string) error {
	switch kind {
	case store.ChannelEmail:
		_, err := parseRecipients(target)
		return err
	case store.ChannelTelegram:
		if !chatIDRe.MatchString(target) {
			return uiErr("enter the Telegram chat ID (a number, or @channelname)")
		}
	case store.ChannelPagerDuty:
		if !pdKeyRe.MatchString(target) {
			return uiErr("enter the 32-character integration key of a PagerDuty service (Events API v2)")
		}
	case store.ChannelTwilio:
		if _, err := phoneList(target); err != nil {
			return err
		}
	case store.ChannelSMSGateway:
		if err := checkChannelURL(strings.ReplaceAll(target, "{text}", "x")); err != nil || !smsTextRe.MatchString(target) {
			return uiErr("enter the gateway address with {text} where the message goes")
		}
	default:
		return checkChannelURL(target)
	}
	return nil
}

// phoneList reads phone numbers in international form, separated by commas.
func phoneList(s string) ([]string, error) {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
		if !phoneRe.MatchString(p) {
			return nil, uiErr("enter phone numbers in international form, e.g. +381601234567, separated by commas")
		}
		out = append(out, p)
	}
	if len(out) == 0 || len(out) > 20 {
		return nil, uiErr("enter one to twenty phone numbers")
	}
	return out, nil
}

// channelSecret builds the secret of a channel from its form, "" when the
// form leaves it as it is.
func channelSecret(kind string, r *http.Request) (string, error) {
	switch kind {
	case store.ChannelTelegram:
		t := strings.TrimSpace(r.FormValue("bot_token"))
		if t != "" && !botRe.MatchString(t) {
			return "", uiErr("enter the bot token as BotFather shows it (123456:ABC…)")
		}
		return t, nil
	case store.ChannelTwilio:
		sid, tok, from := strings.TrimSpace(r.FormValue("tw_sid")), strings.TrimSpace(r.FormValue("tw_token")), strings.TrimSpace(r.FormValue("tw_from"))
		if sid == "" && tok == "" && from == "" {
			return "", nil
		}
		if !twSIDRe.MatchString(sid) || len(tok) < 16 || len(tok) > 64 || !(phoneRe.MatchString(from) || regexp.MustCompile(`^MG[0-9a-fA-F]{32}$`).MatchString(from)) {
			return "", uiErr("enter the Twilio account SID, auth token and the sender number (or messaging service SID)")
		}
		return sid + "|" + tok + "|" + from, nil
	case store.ChannelWebhook, store.ChannelNtfy:
		return r.FormValue("secret"), nil
	}
	return "", nil
}

// needsSecret: kinds that cannot work without one.
func needsSecret(kind string) bool {
	return kind == store.ChannelTelegram || kind == store.ChannelTwilio
}

// eventsText is the events as lines of text.
func eventsText(lang string, events []notifyEvent, links bool) string {
	return eventsTextAs(lang, events, links, func(s string) string { return s })
}

// eventsTextAs is eventsText with names and texts through esc.
func eventsTextAs(lang string, events []notifyEvent, links bool, esc func(string) string) string {
	var b strings.Builder
	for _, e := range events {
		b.WriteString(e.lineAs(lang, esc))
		if links && e.URL != "" {
			b.WriteString("\n" + e.URL)
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

// How long a message may be: Discord takes 2,000 characters, Telegram
// 4,096, ntfy 4,096 bytes.
const (
	discordMax  = 1900
	telegramMax = 4000
	ntfyMax     = 4000
)

// fitting is how many of the events go into one message of a channel, at
// least one; the rest goes into the next message.
func fitting(kind, lang string, events []notifyEvent) int {
	var size func([]notifyEvent) int
	max := 0
	switch kind {
	case store.ChannelDiscord:
		max, size = discordMax, func(e []notifyEvent) int { return utf8.RuneCountInString(eventsTextAs(lang, e, true, discordText)) }
	case store.ChannelTelegram:
		max, size = telegramMax, func(e []notifyEvent) int { return utf8.RuneCountInString(eventsText(lang, e, true)) }
	case store.ChannelNtfy:
		max, size = ntfyMax, func(e []notifyEvent) int { return len(eventsText(lang, e, false)) }
	case store.ChannelTeams: // 28 KB for the whole card
		max, size = 24000, func(e []notifyEvent) int { b, _ := channelPayload(kind, lang, e); return len(b) }
	case store.ChannelSlack: // 40,000 characters
		max, size = 35000, func(e []notifyEvent) int { b, _ := channelPayload(kind, lang, e); return len(b) }
	default:
		return len(events)
	}
	n := len(events)
	for n > 1 && size(events[:n]) > max {
		n--
	}
	return n
}

// smsText is one SMS: as many events as fit, then how many more there are.
func smsText(lang string, events []notifyEvent, max int) string {
	all := eventsText(lang, events, false)
	if utf8.RuneCountInString(all) <= max {
		return all
	}
	for n := len(events) - 1; n > 0; n-- {
		more := fmt.Sprintf("\n… (+%d)", len(events)-n)
		if t := eventsText(lang, events[:n], false); utf8.RuneCountInString(t+more) <= max {
			return t + more
		}
	}
	if len(events) == 1 {
		return cut(all, max)
	}
	more := fmt.Sprintf("\n… (+%d)", len(events)-1)
	return cut(eventsText(lang, events[:1], false), max-utf8.RuneCountInString(more)) + more
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// discordText keeps Discord from reading Markdown (also links) in a text.
var discordText = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`, "<", `\<`, ">", `\>`, "[", `\[`, "]", `\]`, "#", `\#`).Replace

// The address of a channel is its key (chat webhooks, topics, bot tokens,
// SMS gateways): errors go to the log, the audit log and the page of the
// channels, so they name its host only.

// channelRequest is http.NewRequestWithContext without the address in the
// error.
func channelRequest(ctx context.Context, method, u string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, errors.New("the channel address cannot be read; enter it again")
	}
	return req, nil
}

// unreachable is the error of a request that got no answer.
func unreachable(u *url.URL, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // without the address
	}
	return fmt.Errorf("cannot reach the channel at %s: %s", u.Host, hideAddress(u, err.Error()))
}

// hideAddress takes the path and the parameters of an address out of a
// text (services repeat them in their answers).
func hideAddress(u *url.URL, s string) string {
	hide := []string{u.String(), u.RequestURI(), u.EscapedPath(), u.Path, u.RawQuery}
	hide = append(hide, strings.Split(u.Path, "/")...)
	for _, vs := range u.Query() {
		for _, v := range vs {
			hide = append(hide, v, url.QueryEscape(v))
		}
	}
	slices.SortFunc(hide, func(a, b string) int { return len(b) - len(a) })
	for _, h := range hide {
		if len(h) >= 4 {
			s = strings.ReplaceAll(s, h, "…")
		}
	}
	return s
}

// channelAnswer is an answer of a channel that is no success.
type channelAnswer struct {
	code int
	text string
}

func (a *channelAnswer) Error() string { return a.text }

// post sends one request and checks the answer.
func (s *Server) post(req *http.Request) error {
	req.Header.Set("User-Agent", "WatchZit/"+s.Version)
	resp, err := channelClient.Do(req) // #nosec G704 -- addresses set by an administrator or fixed services
	if err != nil {
		return unreachable(req.URL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := textcut.Cut(hideAddress(req.URL, strings.TrimSpace(string(body))), 200)
		return &channelAnswer{resp.StatusCode, fmt.Sprintf("the channel answered %s %s", resp.Status, msg)}
	}
	return nil
}

func jsonRequest(ctx context.Context, u string, v any) (*http.Request, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	req, err := channelRequest(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, err
}

// channelKeys opens the address and the key of a channel.
func (s *Server) channelKeys(c *store.Channel) (target, secret string, err error) {
	id := strconv.FormatInt(c.ID, 10)
	if target, err = s.store.OpenSecret("channel.url."+id, c.Target); err != nil {
		return "", "", errors.New("the channel address cannot be read; enter it again")
	}
	if c.Secret != "" {
		if secret, err = s.store.OpenSecret("channel.secret."+id, c.Secret); err != nil {
			return "", "", errors.New("the channel key cannot be read; enter it again")
		}
	}
	return target, secret, nil
}

// toldTo remembers who of a channel's numbers or mail addresses got which
// event, so a message that is tried again goes only to those that miss it.
type toldTo map[int64]map[string]bool // by the event's place in the queue

// missing are the events who has not got (all, when nothing is kept).
func (g toldTo) missing(who string, events []notifyEvent, ids []int64) ([]notifyEvent, []int64) {
	if g == nil {
		return events, ids
	}
	var evs []notifyEvent
	var mine []int64
	for i, e := range events {
		if !g[ids[i]][who] {
			evs, mine = append(evs, e), append(mine, ids[i])
		}
	}
	return evs, mine
}

// any tells whether somebody got one of the events.
func (g toldTo) any(ids []int64) bool {
	return slices.ContainsFunc(ids, func(id int64) bool { return len(g[id]) > 0 })
}

func (g toldTo) add(who string, ids []int64) {
	if g == nil {
		return
	}
	for _, id := range ids {
		if g[id] == nil {
			g[id] = map[string]bool{}
		}
		g[id][who] = true
	}
}

// deliverSMS sends through Twilio to every number, also after one of them
// failed. got (nil: not kept) belongs to ids, the queue's ids of events.
func (s *Server) deliverSMS(ctx context.Context, target, secret, lang string, events []notifyEvent, got toldTo, ids []int64) error {
	parts := strings.SplitN(secret, "|", 3)
	if len(parts) != 3 {
		return errors.New("the Twilio account is not set")
	}
	to, err := phoneList(target)
	if err != nil {
		return err
	}
	var failed error
	bad, good, last := 0, 0, true
	never := map[string][]int64{} // numbers Twilio does not take, whatever the text
	for _, n := range to {
		evs, mine := got.missing(n, events, ids)
		if len(evs) == 0 {
			continue
		}
		form := url.Values{"To": {n}, "Body": {smsText(lang, evs, 600)}}
		if strings.HasPrefix(parts[2], "MG") {
			form.Set("MessagingServiceSid", parts[2])
		} else {
			form.Set("From", parts[2])
		}
		req, err := channelRequest(ctx, http.MethodPost, twilioAPI+"/2010-04-01/Accounts/"+parts[0]+"/Messages.json", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(parts[0], parts[1])
		if err := s.post(req); err != nil {
			bad++
			if failed == nil {
				failed = err
			}
			if failureOf(err) == refusedText {
				never[n] = mine
			} else {
				last = false
			}
			continue
		}
		good++
		got.add(n, mine)
	}
	// others got it: those numbers are not tried again
	if good > 0 || slices.ContainsFunc(ids, func(id int64) bool { return len(got[id]) > 0 }) {
		for n, mine := range never {
			got.add(n, mine)
		}
		if failed != nil && last {
			return &mailPartly{err: fmt.Errorf("%d of %d numbers failed: %w", bad, len(to), failed)}
		}
	}
	if failed != nil && len(to) > 1 {
		return fmt.Errorf("%d of %d numbers failed: %w", bad, len(to), failed)
	}
	return failed
}

// deliverMore sends to the channels of this file; handled reports whether
// kind is one of them.
func (s *Server) deliverMore(ctx context.Context, c *store.Channel, lang string, events []notifyEvent) (handled bool, err error) {
	known := false
	for _, k := range moreChannels {
		known = known || k == c.Kind
	}
	if !known {
		return false, nil
	}
	target, secret, err := s.channelKeys(c)
	if err != nil {
		return true, err
	}
	switch c.Kind {
	case store.ChannelDiscord:
		req, err := jsonRequest(ctx, target, map[string]any{"username": "WatchZit", "content": cut(eventsTextAs(lang, events, true, discordText), discordMax),
			"allowed_mentions": map[string]any{"parse": []string{}}})
		if err != nil {
			return true, err
		}
		return true, s.post(req)
	case store.ChannelNtfy:
		title, prio, tags := "WatchZit", "default", "warning"
		top := events[0]
		switch {
		case top.Event == alert.EventResolved:
			prio, tags = "low", "white_check_mark"
		case top.Severity == store.SeverityCritical:
			prio, tags = "urgent", "rotating_light"
		case top.Severity == store.SeverityWarning:
			prio = "high"
		}
		if len(events) == 1 {
			title = top.Device + " · " + translate(lang, top.Title)
		}
		req, err := channelRequest(ctx, http.MethodPost, target, strings.NewReader(textcut.Cut(eventsText(lang, events, false), ntfyMax)))
		if err != nil {
			return true, err
		}
		req.Header.Set("Title", headerSafe(cut(title, 200)))
		req.Header.Set("Priority", prio)
		req.Header.Set("Tags", tags)
		if top.URL != "" {
			req.Header.Set("Click", top.URL)
		}
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		return true, s.post(req)
	case store.ChannelTelegram:
		req, err := jsonRequest(ctx, telegramAPI+"/bot"+secret+"/sendMessage", map[string]any{"chat_id": target, "text": cut(eventsText(lang, events, true), telegramMax), "disable_web_page_preview": true})
		if err != nil {
			return true, err
		}
		if err := s.post(req); err != nil {
			// the address holds the bot token: never show it
			text := strings.ReplaceAll(err.Error(), secret, "…")
			var a *channelAnswer
			if errors.As(err, &a) {
				return true, &channelAnswer{a.code, text}
			}
			return true, errors.New(text)
		}
		return true, nil
	case store.ChannelPagerDuty:
		for _, e := range events {
			action := "trigger"
			if e.Event == alert.EventResolved {
				action = "resolve"
			}
			sev := map[string]string{store.SeverityCritical: "critical", store.SeverityWarning: "warning", store.SeverityInfo: "info"}[e.Severity]
			if sev == "" {
				sev = "warning"
			}
			ev := map[string]any{"routing_key": target, "event_action": action, "dedup_key": "watchzit-problem-" + strconv.FormatInt(e.ID, 10),
				"payload": map[string]any{"summary": cut(e.line(lang), 1000), "source": e.Device + " (" + e.Address + ")", "severity": sev,
					"component": e.Check, "class": translate(lang, e.Title), "custom_details": map[string]any{"detail": e.Detail, "started_at": e.StartedAt}}}
			if e.URL != "" {
				ev["links"] = []map[string]string{{"href": e.URL, "text": "WatchZit"}}
			}
			req, err := jsonRequest(ctx, pagerDutyAPI, ev)
			if err != nil {
				return true, err
			}
			if err := s.post(req); err != nil {
				return true, err
			}
		}
		return true, nil
	case store.ChannelTwilio: // (a test message; the queue calls deliverSMS)
		return true, s.deliverSMS(ctx, target, secret, lang, events, nil, nil)
	case store.ChannelSMSGateway:
		u := strings.ReplaceAll(target, "{text}", url.QueryEscape(smsText(lang, events, 300)))
		req, err := channelRequest(ctx, http.MethodGet, u, nil)
		if err != nil {
			return true, err
		}
		return true, s.post(req)
	}
	return true, nil
}
