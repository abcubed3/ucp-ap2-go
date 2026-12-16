package schema

import (
	"fmt"
	"net/mail"
	"net/url"
	"time"
)

func validateStringFormat(field, formatName, val string) error {
	switch formatName {
	case "uri":
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%s: invalid uri %q", field, val)
		}
	case "email":
		if _, err := mail.ParseAddress(val); err != nil {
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
