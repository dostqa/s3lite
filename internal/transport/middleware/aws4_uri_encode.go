package middleware

import (
	"strings"
	"unicode/utf8"
)

func awsURIEncodeKeepSlash(str string) string {
	return awsURIEncode(str, false)
}
func awsURIEncodeEscapeSlash(str string) string {
	return awsURIEncode(str, true)
}

func awsURIEncode(str string, escapeSlash bool) string {
	var res strings.Builder

	const hex = "0123456789ABCDEF"

	for _, r := range str {
		if (r >= 'A' && r <= 'Z') ||
			(r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') ||
			r == '_' || r == '-' || r == '~' || r == '.' {
			res.WriteRune(r)
		} else if r == '/' {
			if escapeSlash {
				res.WriteString("%2F")
			} else {
				res.WriteRune(r)
			}
		} else {
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], r)
			for _, b := range buf[:n] {
				res.WriteByte('%')
				res.WriteByte(hex[b>>4])
				res.WriteByte(hex[b&0x0F])
			}
		}
	}

	return res.String()
}
