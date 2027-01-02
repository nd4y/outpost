package generation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
)

// classifyUnknownCatalog only identifies a signed newer envelope. The caller
// has already bounded raw and validated trust. Never expose a partial catalog.
func classifyUnknownCatalog(raw []byte, t Trust) error {
	const family = "outpost-generation-"
	const signature = `,"signature":"`
	rest, ok := bytes.CutPrefix(raw, []byte(`{"format":"`+family))
	if !ok {
		return ErrInvalid
	}
	version, rest, ok := bytes.Cut(rest, []byte{'"'})
	if !ok || len(version) == 0 || version[0] == '0' || len(version) == 1 && version[0] == '1' {
		return ErrInvalid
	}
	// No integer conversion or truncation of an unknown version number.
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return ErrInvalid
		}
	}
	scope := `,"domain":"` + t.Domain + `","repository":"` + t.Repository + `","writerEpoch":` + strconv.FormatUint(t.Epoch, 10)
	rest, ok = bytes.CutPrefix(rest, []byte(scope))
	suffixSize := len(signature) + base64.StdEncoding.EncodedLen(ed25519.SignatureSize) + len(`"}`)
	if !ok || len(rest) < suffixSize || rest[0] != ',' {
		return ErrInvalid
	}
	end := len(raw) - suffixSize
	if !bytes.HasPrefix(raw[end:], []byte(signature)) || !bytes.HasSuffix(raw, []byte(`"}`)) {
		return ErrInvalid
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(string(raw[end+len(signature) : len(raw)-2]))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalid
	}
	// Verify the exact bytes, including future fields, without re-marshalling.
	message := make([]byte, 0, len(raw)+len(version))
	message = append(message, family...)
	message = append(message, version...)
	message = append(message, "\x00catalog\x00"...)
	start := len(message)
	message = append(message, raw[:end]...)
	message = append(message, '}')
	if !ed25519.Verify(t.Writer, message, sig) || !unambiguousCatalogEnvelope(message[start:]) {
		return ErrInvalid
	}
	return ErrUpgradeRequired
}

// Validate the whole object but do not interpret the new schema. A second
// envelope key, even escaped or case-folded, would make the scope ambiguous.
func unambiguousCatalogEnvelope(unsigned []byte) bool {
	if !utf8.Valid(unsigned) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(unsigned))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var value json.RawMessage
	for i := 0; d.More(); i++ {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return false
		}
		if i >= 4 { // The first four fields matched the exact trusted prefix.
			for _, name := range [...]string{"format", "domain", "repository", "writerEpoch", "signature"} {
				if strings.EqualFold(key, name) {
					return false
				}
			}
		}
		if d.Decode(&value) != nil {
			return false
		}
	}
	tok, err := d.Token()
	return err == nil && tok == json.Delim('}') && d.InputOffset() == int64(len(unsigned))
}
