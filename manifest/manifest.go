// SPDX-License-Identifier: LGPL-2.1-or-later

package manifest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	MaxSize   = 8 << 20
	MaxFiles  = 100000
	MaxString = 4096
)

type Manifest struct {
	SchemaVersion int                    `toml:"schema_version"`
	Cleanup       []string               `toml:"cleanup"`
	Media         []Media                `toml:"media"`
	Source        Source                 `toml:"source"`
	Component     []Component            `toml:"component"`
	File          []File                 `toml:"file"`
	Skip          []Skip                 `toml:"skip"`
	Reg           []Reg                  `toml:"reg"`
	INI           []INI                  `toml:"ini"`
	Shortcut      []Shortcut             `toml:"shortcut"`
	Placeholder   map[string]Placeholder `toml:"placeholder"`
	Output        Output                 `toml:"output"`
	Meta          map[string]any         `toml:"meta"`
}

type Media struct {
	Disc     int    `toml:"disc"`
	Label    string `toml:"label"`
	Identity string `toml:"identity"`
}

type Source struct {
	Extractor string `toml:"extractor"`
	Archive   string `toml:"archive"`
}

type Component struct {
	Name    string `toml:"name"`
	Default bool   `toml:"default"`
}

type File struct {
	Component string `toml:"component"`
	Media     int    `toml:"media"`
	From      string `toml:"from"`
	Size      int64  `toml:"size"`
	SHA1      string `toml:"sha1"`
	SHA256    string `toml:"sha256"`
	CRC32     string `toml:"crc32"`
	To        string `toml:"to"`
	Target    string `toml:"target"`
}

type Skip struct {
	Name   string `toml:"name"`
	SHA1   string `toml:"sha1"`
	SHA256 string `toml:"sha256"`
}

type Reg struct {
	Key   string `toml:"key"`
	Name  string `toml:"name"`
	Type  string `toml:"type"`
	Value any    `toml:"value"`
}

type INI struct {
	File    string `toml:"file"`
	Section string `toml:"section"`
	Key     string `toml:"key"`
	Value   string `toml:"value"`
}

type Shortcut struct {
	Name    string `toml:"name"`
	Target  string `toml:"target"`
	Args    string `toml:"args"`
	Workdir string `toml:"workdir"`
}

type Placeholder struct {
	Description string `toml:"description"`
	Default     string `toml:"default"`
}

type Output struct {
	Hash string `toml:"hash"`
}

type Errors []error

func (errs Errors) Error() string {
	var sb strings.Builder
	for i, err := range errs {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString(err.Error())
	}
	return sb.String()
}

func Parse(r io.Reader) (*Manifest, error) {
	limited := io.LimitReader(r, MaxSize+2)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxSize {
		return nil, fmt.Errorf("manifest exceeds maximum allowed size of %d bytes", MaxSize)
	}

	var m Manifest
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			var errs Errors
			for _, e := range strict.Errors {
				k := strings.Join(e.Key(), ".")
				errs = append(errs, fmt.Errorf("unknown field %q", k))
			}
			return nil, errs
		}
		return nil, err
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func ValidatePath(p string) error {
	if p == "" {
		return errors.New("path is empty")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return errors.New("path has leading slash")
	}
	if strings.Contains(p, "\\") {
		return errors.New("path contains backslash")
	}
	if strings.Contains(p, ":") {
		return errors.New("path contains drive letter or colon")
	}

	parts := strings.Split(p, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid path element %q", part)
		}
		if strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".") {
			return fmt.Errorf("path element %q ends with space or dot", part)
		}
		for _, r := range part {
			if r < 0x20 || r == 0x7F {
				return fmt.Errorf("path element %q contains control characters", part)
			}
		}

		base := part
		if idx := strings.IndexByte(part, '.'); idx >= 0 {
			base = part[:idx]
		}
		foldedBase := asciiFold(base)
		switch foldedBase {
		case "con", "prn", "aux", "nul",
			"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
			"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
			return fmt.Errorf("path element %q is a Windows device name", part)
		}
	}
	return nil
}

func asciiFold(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += ' '
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func (m *Manifest) Validate() error {
	var errs Errors

	checkString := func(s, fieldName string) {
		if len(s) > MaxString {
			errs = append(errs, fmt.Errorf("field %s exceeds max string length of %d", fieldName, MaxString))
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 && s[i] != '\n' && s[i] != '\r' && s[i] != '\t' {
				errs = append(errs, fmt.Errorf("field %s contains control character", fieldName))
				break
			}
		}
	}

	checkStrictString := func(s, fieldName string) {
		if len(s) > MaxString {
			errs = append(errs, fmt.Errorf("field %s exceeds max string length of %d", fieldName, MaxString))
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 {
				errs = append(errs, fmt.Errorf("field %s contains control character", fieldName))
				break
			}
		}
	}

	if m.SchemaVersion != 1 {
		errs = append(errs, fmt.Errorf("schema_version must be 1, got %d", m.SchemaVersion))
	}

	if len(m.Media) == 0 {
		errs = append(errs, errors.New("at least one media entry is required"))
	}

	discMap := make(map[int]bool)
	for i, med := range m.Media {
		if med.Disc < 1 {
			errs = append(errs, fmt.Errorf("media[%d] disc number %d must be >= 1", i, med.Disc))
		}
		if discMap[med.Disc] {
			errs = append(errs, fmt.Errorf("duplicate media disc number %d", med.Disc))
		}
		discMap[med.Disc] = true
		checkString(med.Label, fmt.Sprintf("media[%d].label", i))
		checkString(med.Identity, fmt.Sprintf("media[%d].identity", i))
	}

	switch m.Source.Extractor {
	case "cab", "installshield", "inno", "loose":
	default:
		errs = append(errs, fmt.Errorf("invalid source extractor %q", m.Source.Extractor))
	}
	checkString(m.Source.Archive, "source.archive")

	totalFiles := len(m.File)
	if totalFiles > MaxFiles {
		errs = append(errs, fmt.Errorf("file count %d exceeds MaxFiles %d", totalFiles, MaxFiles))
	}

	compMap := make(map[string]bool)
	for i, comp := range m.Component {
		checkString(comp.Name, fmt.Sprintf("component[%d].name", i))
		if comp.Name != "" {
			compMap[comp.Name] = true
		}
	}

	toFoldMap := make(map[string]string)
	for i, f := range m.File {
		checkString(f.From, fmt.Sprintf("file[%d].from", i))
		checkString(f.To, fmt.Sprintf("file[%d].to", i))
		if f.From == "" {
			errs = append(errs, fmt.Errorf("file[%d].from cannot be empty", i))
		}
		if f.Size < 0 {
			errs = append(errs, fmt.Errorf("file[%d].size cannot be negative", i))
		}
		hasSha1 := f.SHA1 != ""
		hasSha256 := f.SHA256 != ""
		hasCrc32 := f.CRC32 != ""
		if !hasSha1 && !hasSha256 && !hasCrc32 {
			errs = append(errs, fmt.Errorf("file[%d] must have at least one of sha1, sha256, crc32", i))
		}
		if hasSha1 {
			if len(f.SHA1) != 40 || !isLowercaseHex(f.SHA1) {
				errs = append(errs, fmt.Errorf("file[%d].sha1 invalid length or format", i))
			}
		}
		if hasSha256 {
			if len(f.SHA256) != 64 || !isLowercaseHex(f.SHA256) {
				errs = append(errs, fmt.Errorf("file[%d].sha256 invalid length or format", i))
			}
		}
		if hasCrc32 {
			if len(f.CRC32) != 8 || !isLowercaseHex(f.CRC32) {
				errs = append(errs, fmt.Errorf("file[%d].crc32 invalid length or format", i))
			}
		}

		mediaDisc := f.Media
		if mediaDisc == 0 {
			mediaDisc = 1
		}
		if !discMap[mediaDisc] {
			errs = append(errs, fmt.Errorf("file[%d] refers to undeclared media disc %d", i, f.Media))
		}

		if f.Component != "" && !compMap[f.Component] {
			errs = append(errs, fmt.Errorf("file[%d] refers to undeclared component %q", i, f.Component))
		}

		if err := ValidatePath(f.To); err != nil {
			errs = append(errs, fmt.Errorf("file[%d].to invalid path: %w", i, err))
		}

		if f.Target != "" && f.Target != "gamedir" && f.Target != "root" {
			errs = append(errs, fmt.Errorf("file[%d].target invalid value %q", i, f.Target))
		}

		folded := asciiFold(f.To)
		if orig, ok := toFoldMap[folded]; ok {
			errs = append(errs, fmt.Errorf("file[%d].to %q collides after case folding with %q", i, f.To, orig))
		} else {
			toFoldMap[folded] = f.To
		}
	}

	// A file may not also be a directory ("a" and "a/b").
	for folded, orig := range toFoldMap {
		for j := 0; j < len(folded); j++ {
			if folded[j] != '/' {
				continue
			}
			if other, ok := toFoldMap[folded[:j]]; ok {
				errs = append(errs, fmt.Errorf("file %q is also a directory of %q", other, orig))
			}
		}
	}

	for i, s := range m.Skip {
		checkString(s.Name, fmt.Sprintf("skip[%d].name", i))
		if s.Name == "" {
			errs = append(errs, fmt.Errorf("skip[%d].name cannot be empty", i))
		}
		if s.SHA1 != "" && (len(s.SHA1) != 40 || !isLowercaseHex(s.SHA1)) {
			errs = append(errs, fmt.Errorf("skip[%d].sha1 invalid length or format", i))
		}
		if s.SHA256 != "" && (len(s.SHA256) != 64 || !isLowercaseHex(s.SHA256)) {
			errs = append(errs, fmt.Errorf("skip[%d].sha256 invalid length or format", i))
		}
	}

	validRoots := map[string]bool{
		"HKEY_LOCAL_MACHINE":  true,
		"HKEY_CURRENT_USER":   true,
		"HKEY_CLASSES_ROOT":   true,
		"HKEY_USERS":          true,
		"HKEY_CURRENT_CONFIG": true,
		"HKEY_DYN_DATA":       true,
	}

	validRegTypes := map[string]bool{
		"string":        true,
		"dword":         true,
		"binary":        true,
		"multi_string":  true,
		"expand_string": true,
	}

	regSeen := make(map[string]bool)
	for i, reg := range m.Reg {
		checkStrictString(reg.Key, fmt.Sprintf("reg[%d].key", i))
		checkStrictString(reg.Name, fmt.Sprintf("reg[%d].name", i))
		checkStrictString(reg.Type, fmt.Sprintf("reg[%d].type", i))

		parts := strings.SplitN(reg.Key, "\\", 2)
		if len(parts) != 2 || !validRoots[parts[0]] || parts[1] == "" {
			errs = append(errs, fmt.Errorf("reg[%d].key invalid root or subkey", i))
		} else if strings.Contains(parts[1], "\\\\") || strings.HasSuffix(parts[1], "\\") {
			errs = append(errs, fmt.Errorf("reg[%d].key has an empty element", i))
		}
		regName := asciiFold(reg.Name)
		if regName == "@" {
			regName = ""
		}
		regID := asciiFold(reg.Key) + "\x00" + regName
		if regSeen[regID] {
			errs = append(errs, fmt.Errorf("reg[%d] duplicates an earlier key and name", i))
		}
		regSeen[regID] = true

		if !validRegTypes[reg.Type] {
			errs = append(errs, fmt.Errorf("reg[%d].type invalid type %q", i, reg.Type))
		}

		switch reg.Type {
		case "string", "expand_string":
			strVal, ok := reg.Value.(string)
			if !ok {
				errs = append(errs, fmt.Errorf("reg[%d].value must be string for type %s", i, reg.Type))
			} else {
				checkStrictString(strVal, fmt.Sprintf("reg[%d].value", i))
			}
		case "dword":
			var dwordVal int64
			switch v := reg.Value.(type) {
			case int:
				dwordVal = int64(v)
			case int64:
				dwordVal = v
			default:
				errs = append(errs, fmt.Errorf("reg[%d].value must be integer for type dword", i))
			}
			if dwordVal < 0 || dwordVal > 0xFFFFFFFF {
				errs = append(errs, fmt.Errorf("reg[%d].value dword out of range", i))
			}
		case "binary":
			binStr, ok := reg.Value.(string)
			if !ok {
				errs = append(errs, fmt.Errorf("reg[%d].value must be string of hex digits for binary", i))
			} else {
				checkStrictString(binStr, fmt.Sprintf("reg[%d].value", i))
				if len(binStr)%2 != 0 || !isLowercaseHex(binStr) {
					errs = append(errs, fmt.Errorf("reg[%d].value binary must be even length lowercase hex", i))
				}
			}
		case "multi_string":
			arr, ok := reg.Value.([]any)
			if !ok {
				errs = append(errs, fmt.Errorf("reg[%d].value must be array for multi_string", i))
			} else {
				for j, item := range arr {
					sItem, ok := item.(string)
					if !ok {
						errs = append(errs, fmt.Errorf("reg[%d].value[%d] must be string", i, j))
					} else {
						checkStrictString(sItem, fmt.Sprintf("reg[%d].value[%d]", i, j))
					}
				}
			}
		}
	}

	for i, ini := range m.INI {
		if err := ValidatePath(ini.File); err != nil {
			errs = append(errs, fmt.Errorf("ini[%d].file invalid path: %w", i, err))
		}
		checkStrictString(ini.Section, fmt.Sprintf("ini[%d].section", i))
		checkStrictString(ini.Key, fmt.Sprintf("ini[%d].key", i))
		checkStrictString(ini.Value, fmt.Sprintf("ini[%d].value", i))
		if ini.Section == "" {
			errs = append(errs, fmt.Errorf("ini[%d].section cannot be empty", i))
		}
		if ini.Key == "" {
			errs = append(errs, fmt.Errorf("ini[%d].key cannot be empty", i))
		}
	}

	for i, sc := range m.Shortcut {
		checkString(sc.Name, fmt.Sprintf("shortcut[%d].name", i))
		checkString(sc.Target, fmt.Sprintf("shortcut[%d].target", i))
		checkString(sc.Args, fmt.Sprintf("shortcut[%d].args", i))
		checkString(sc.Workdir, fmt.Sprintf("shortcut[%d].workdir", i))
		if sc.Name == "" {
			errs = append(errs, fmt.Errorf("shortcut[%d].name cannot be empty", i))
		}
		if err := ValidatePath(sc.Target); err != nil {
			errs = append(errs, fmt.Errorf("shortcut[%d].target invalid path: %w", i, err))
		}
		if sc.Workdir != "" {
			if err := ValidatePath(sc.Workdir); err != nil {
				errs = append(errs, fmt.Errorf("shortcut[%d].workdir invalid path: %w", i, err))
			}
		}
	}

	for name, p := range m.Placeholder {
		if !isValidPlaceholderName(name) {
			errs = append(errs, fmt.Errorf("placeholder name %q is invalid", name))
		}
		checkString(p.Description, fmt.Sprintf("placeholder.%s.description", name))
		checkString(p.Default, fmt.Sprintf("placeholder.%s.default", name))
	}

	// Validate placeholders usage in Reg, INI, Shortcut args
	for i, reg := range m.Reg {
		if s, ok := reg.Value.(string); ok {
			validatePlaceholdersInString(s, m.Placeholder, &errs, fmt.Sprintf("reg[%d].value", i))
		} else if arr, ok := reg.Value.([]any); ok {
			for j, item := range arr {
				if sItem, ok := item.(string); ok {
					validatePlaceholdersInString(sItem, m.Placeholder, &errs, fmt.Sprintf("reg[%d].value[%d]", i, j))
				}
			}
		}
	}
	for i, ini := range m.INI {
		validatePlaceholdersInString(ini.Value, m.Placeholder, &errs, fmt.Sprintf("ini[%d].value", i))
	}
	for i, sc := range m.Shortcut {
		validatePlaceholdersInString(sc.Args, m.Placeholder, &errs, fmt.Sprintf("shortcut[%d].args", i))
	}

	for i, c := range m.Cleanup {
		checkString(c, fmt.Sprintf("cleanup[%d]", i))
		if err := ValidatePath(c); err != nil {
			errs = append(errs, fmt.Errorf("cleanup[%d] invalid path: %w", i, err))
		}
	}

	if m.Output.Hash != "" {
		if !strings.HasPrefix(m.Output.Hash, "sha256:") || len(m.Output.Hash) != 7+64 || !isLowercaseHex(m.Output.Hash[7:]) {
			errs = append(errs, errors.New("output.hash format invalid"))
		}
	}

	if len(errs) > 0 {
		return errs
	}
	return nil
}

func isLowercaseHex(s string) bool {
	_, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			return false
		}
	}
	return true
}

func isValidPlaceholderName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if i == 0 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
				return false
			}
		} else {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return false
			}
		}
	}
	return true
}

func validatePlaceholdersInString(s string, placeholders map[string]Placeholder, errs *Errors, context string) {
	idx := 0
	for {
		start := strings.Index(s[idx:], "${")
		if start < 0 {
			break
		}
		start += idx
		end := strings.Index(s[start:], "}")
		if end < 0 {
			break
		}
		end += start
		pName := s[start+2 : end]
		if _, ok := placeholders[pName]; !ok {
			*errs = append(*errs, fmt.Errorf("placeholder %q in %s is not declared", pName, context))
		}
		idx = end + 1
	}
}
