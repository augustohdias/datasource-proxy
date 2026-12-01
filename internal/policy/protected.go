package policy

import (
	"sort"
	"strings"
)

// Protected lists the fields the LLM must never see or use, per object. Rules on "*" apply to every
// object of the source. Names are compared case-insensitively.
type Protected struct {
	fields map[string][]string
}

// NewProtected reads "object.field" paths; invalid ones are skipped (the store validates them).
func NewProtected(paths []string) Protected {
	p := Protected{fields: map[string][]string{}}
	for _, path := range paths {
		object, field, ok := strings.Cut(strings.ToLower(strings.TrimSpace(path)), ".")
		if !ok || object == "" || field == "" {
			continue
		}
		p.fields[object] = append(p.fields[object], field)
	}
	return p
}

// Empty reports whether nothing is protected.
func (p Protected) Empty() bool { return len(p.fields) == 0 }

// Fields returns the protected fields of an object, its own and the "*" ones, sorted.
func (p Protected) Fields(object string) []string {
	seen := map[string]bool{}
	var out []string
	for _, key := range []string{strings.ToLower(object), "*"} {
		for _, f := range p.fields[key] {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Conflicts reports whether a reference to path reaches a protected field of the object: the field
// itself, a parent that holds it, or a child inside it.
func (p Protected) Conflicts(object, path string) (string, bool) {
	path = normalizePath(path)
	for _, f := range p.Fields(object) {
		if path == f || strings.HasPrefix(path, f+".") || strings.HasPrefix(f, path+".") {
			return f, true
		}
	}
	return "", false
}

// normalizePath lowers a field path and drops array markers ("a[].b", "a.$.b", "a.0.b" stay "a.b").
func normalizePath(path string) string {
	path = strings.ToLower(strings.ReplaceAll(path, "[]", ""))
	parts := strings.Split(path, ".")
	kept := parts[:0]
	for _, part := range parts {
		if part == "" || part == "$" || strings.HasPrefix(part, "$[") || isDigits(part) {
			continue
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, ".")
}

// WithProtected returns the scope with its protected fields.
func (s Scope) WithProtected(paths []string) Scope {
	s.Protected = NewProtected(paths)
	return s
}
