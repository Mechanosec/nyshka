package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

type Kind string

const (
	KindDomain Kind = "domain"
	KindIP     Kind = "ip"
	KindNick   Kind = "nick"
	KindEmail  Kind = "email"
	KindPhone  Kind = "phone"
	KindWallet Kind = "wallet"
)

type Seed struct {
	Kind  Kind   `json:"kind"`
	Value string `json:"value"`
}

var (
	nickRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,38}$`)
	domainRe   = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	mailUserRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9._%+'-]{0,63}$`)
	phoneRe    = regexp.MustCompile(`^(\+[0-9]+|0[0-9]{9}|380[0-9]{9})$`)
	numericRe  = regexp.MustCompile(`^([0-9]+(\.[0-9]+)+|[0-9]{9,})$`) // mistyped IP or phone
	phoneNoise = strings.NewReplacer(" ", "", "(", "", ")", "", "-", "", " ", "")
)

// ParseSeed validates and normalizes user input. An empty forced kind means auto-detect.
func ParseSeed(raw string, forced Kind) (Seed, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Seed{}, errors.New("порожня зачіпка")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Seed{}, errors.New("некоректний URL")
		}
		s = u.Hostname()
	}
	kind := forced
	if kind == "" {
		kind = detect(s)
	}
	var err error
	switch kind {
	case KindIP:
		s, err = parseIP(s)
	case KindEmail:
		s, err = parseEmail(s)
	case KindPhone:
		s, err = parsePhone(s)
	case KindDomain:
		s, err = parseDomain(s)
	case KindWallet:
		s, err = parseWallet(s)
	case KindNick:
		if !nickRe.MatchString(s) || forced == "" && numericRe.MatchString(s) {
			err = fmt.Errorf("не схоже на домен, IP, email, телефон чи нік: %q. Номер почни з +, для ніка додай --type nick", s)
		}
	default:
		err = fmt.Errorf("невідомий тип %q: domain, ip, nick, email, phone, wallet", kind)
	}
	if err != nil {
		return Seed{}, err
	}
	return Seed{kind, s}, nil
}

func detect(s string) Kind {
	if _, err := netip.ParseAddr(s); err == nil {
		return KindIP
	}
	if strings.Contains(s, "@") {
		return KindEmail
	}
	if _, err := parseWallet(s); err == nil {
		return KindWallet
	}
	if strings.HasPrefix(s, "+") || phoneRe.MatchString(phoneNoise.Replace(s)) {
		return KindPhone
	}
	if _, err := parseDomain(s); err == nil || strings.Contains(s, ".") && !isASCII(s) {
		return KindDomain
	}
	return KindNick
}

func parseIP(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("некоректна IP-адреса: %q", s)
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return "", fmt.Errorf("%s - внутрішня адреса, у відкритих джерелах про неї нічого немає", a)
	}
	return a.String(), nil
}

func parseDomain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(s, "."))
	if !isASCII(d) {
		return "", fmt.Errorf("домен %q треба записати латиницею у формі xn--…", s)
	}
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", fmt.Errorf("некоректний домен: %q", s)
	}
	return d, nil
}

func parseEmail(s string) (string, error) {
	user, domain, _ := strings.Cut(strings.ToLower(s), "@")
	if !mailUserRe.MatchString(user) {
		return "", fmt.Errorf("некоректний email: %q", s)
	}
	domain, err := parseDomain(domain)
	if err != nil {
		return "", err
	}
	return user + "@" + domain, nil
}

func parsePhone(s string) (string, error) {
	p := phoneNoise.Replace(s)
	if strings.HasPrefix(p, "380") {
		p = "+" + p
	}
	n, err := phonenumbers.Parse(p, "UA")
	if err != nil || !phonenumbers.IsValidNumber(n) {
		return "", fmt.Errorf("некоректний номер телефону: %q", s)
	}
	return phonenumbers.Format(n, phonenumbers.E164), nil
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > 127 {
			return false
		}
	}
	return true
}
