package awssigv4

import (
	"strings"
	"unicode/utf8"
)

func URIEncodeKeepSlash(str string) string {
	return URIEncode(str, false)
}
func URIEncodeEscapeSlash(str string) string {
	return URIEncode(str, true)
}

// AWS Signature Version 4 выдвигает следующие требования к кодированию URI:
//   - Кодируется каждый байт URI, за исключением следующих незарезервированных символов: A-Z, a-z, 0-9, -, ., _ и ~;
//   - Символ пробела должен кодироваться как %20, а не как +;
//   - Каждый закодированный байт URI представляется символом %, за которым следуют две шестнадцатеричные цифры, обозначающие значение этого байта;
//   - Буквы в шестнадцатеричном представлении должны быть в верхнем регистре. Например, %1A;
//   - Символ прямого слеша / необходимо кодировать везде, кроме имени объекта (object key name). Например, если имя объекта — photos/Jan/sample.jpg, слеши внутри этого имени не кодируются;
func URIEncode(str string, escapeSlash bool) string {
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
