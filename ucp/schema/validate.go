package schema

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var reverseDomainNamePattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9_])?)+$`)

// IsValidReverseDomainName reports whether s conforms to UCP's reverse-DNS
// identifier grammar (e.g. "dev.ucp.consent.marketing").
func IsValidReverseDomainName(s string) bool {
	return reverseDomainNamePattern.MatchString(s)
}

func validateStringFormat(field, formatName, val string) error {
	switch formatName {
	case "uri":
		if strings.ContainsAny(val, " \t\r\n<>\"{}|\\^`") {
			return fmt.Errorf("%s: invalid uri %q", field, val)
		}
		for i := range len(val) {
			if val[i] < 0x20 || val[i] == 0x7f {
				return fmt.Errorf("%s: invalid uri %q", field, val)
			}
		}
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%s: invalid uri %q", field, val)
		}
		switch strings.ToLower(u.Scheme) {
		case "javascript", "data", "vbscript":
			return fmt.Errorf("%s: disallowed uri scheme %q", field, u.Scheme)
		}
	case "email":
		addr, err := mail.ParseAddress(val)
		if err != nil || addr.Name != "" || addr.Address != val || strings.ContainsAny(val, "<> \t\r\n") {
			return fmt.Errorf("%s: invalid email %q", field, val)
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			return fmt.Errorf("%s: invalid date-time %q", field, val)
		}
	case "date":
		if len(val) != 10 {
			return fmt.Errorf("%s: invalid date %q", field, val)
		}
		if _, err := time.Parse("2006-01-02", val); err != nil {
			return fmt.Errorf("%s: invalid date %q", field, val)
		}
	case "jsonpath":
		if err := ValidateJSONPath(val); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	}
	return nil
}
