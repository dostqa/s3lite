package sigv4

import (
	"strings"
)

// AWS Signature Version 4 выдвигает следующие требования к кодированию URI:
//   - Кодируется каждый байт URI, за исключением следующих незарезервированных символов: A-Z, a-z, 0-9, -, ., _ и ~;
//   - Символ пробела должен кодироваться как %20, а не как +;
//   - Каждый закодированный байт URI представляется символом %, за которым следуют две шестнадцатеричные цифры, обозначающие значение этого байта;
//   - Буквы в шестнадцатеричном представлении должны быть в верхнем регистре. Например, %1A;
//   - Символ прямого слеша / необходимо кодировать везде, кроме имени объекта (object key name). Например, если имя объекта — photos/Jan/sample.jpg, слеши внутри этого имени не кодируются;
func uriEncode(str string, encodeSlash bool) string {
	const hex = "0123456789ABCDEF"

	var b strings.Builder
	b.Grow(len(str))

	for i := 0; i < len(str); i++ {
		c := str[i]
		switch {
		case c >= 'A' && c <= 'Z',
			c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)

		case c == '/' && !encodeSlash:
			b.WriteByte(c)

		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xF])
		}
	}

	return b.String()
}
