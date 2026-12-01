// Package skills reads the markdown guides the user writes for each table or collection. A skill only
// describes how to use an object: it never grants access. The environment scope, set in the admin UI,
// stays the only source of permission.
//
// Layout of the skills directory:
//
//	<dir>/sql/*.md       MySQL tables
//	<dir>/mongodb/*.md   MongoDB collections
//	<dir>/qdrant/*.md    Qdrant collections
//
// Every file starts with a YAML front matter naming the collection and the environment, and optionally
// the database:
//
//	---
//	collection: campaigns
//	environment: prod
//	database: appdb
//	---
//	How to use the table...
package skills

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/augusto/datasource-proxy/internal/store"
)

// MaxFileSize bounds one skill file; a larger file is reported and skipped.
const MaxFileSize = 64 << 10

// Folders maps each required subdirectory to the datasource kind it describes.
var Folders = map[string]store.Kind{
	"sql":     store.KindMySQL,
	"mongodb": store.KindMongoDB,
	"qdrant":  store.KindQdrant,
}

type Skill struct {
	Kind        store.Kind
	Collection  string
	Environment string
	Database    string
	Body        string
	Path        string
}

// Problem is a file the loader skipped, with the reason.
type Problem struct {
	Path   string
	Reason string
}

type frontMatter struct {
	Collection  string `yaml:"collection"`
	Table       string `yaml:"table"`
	Environment string `yaml:"environment"`
	Database    string `yaml:"database"`
}

// Validate checks that dir exists and holds the three required subdirectories.
func Validate(dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("use an absolute path")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	var missing []string
	for _, name := range sortedFolders() {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.IsDir() {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing subdirectories: %s", strings.Join(missing, ", "))
	}
	return nil
}

func sortedFolders() []string {
	names := make([]string, 0, len(Folders))
	for name := range Folders {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Load reads every *.md under the three subdirectories (nested folders included, symlinks skipped).
// A file with a bad front matter, or a second file for the same object, is reported and skipped.
func Load(dir string) ([]Skill, []Problem) {
	var out []Skill
	var problems []Problem
	if dir == "" {
		return nil, nil
	}
	if err := Validate(dir); err != nil {
		return nil, []Problem{{Path: dir, Reason: err.Error()}}
	}

	seen := map[string]string{}
	for _, folder := range sortedFolders() {
		kind := Folders[folder]
		root := filepath.Join(dir, folder)
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				problems = append(problems, Problem{Path: path, Reason: err.Error()})
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				problems = append(problems, Problem{Path: path, Reason: "symbolic links are not followed"})
				return nil
			}
			if d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".md") {
				return nil
			}
			s, err := parseFile(path, kind)
			if err != nil {
				problems = append(problems, Problem{Path: path, Reason: err.Error()})
				return nil
			}
			key := s.key()
			if first, dup := seen[key]; dup {
				problems = append(problems, Problem{Path: path, Reason: "another file already describes this object: " + first})
				return nil
			}
			seen[key] = path
			out = append(out, s)
			return nil
		})
	}
	return out, problems
}

func (s Skill) key() string {
	return strings.Join([]string{string(s.Kind), s.Environment, strings.ToLower(s.Database), strings.ToLower(s.Collection)}, "\x00")
}

func parseFile(path string, kind store.Kind) (Skill, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Skill{}, err
	}
	if info.Size() > MaxFileSize {
		return Skill{}, fmt.Errorf("file larger than %d KB", MaxFileSize>>10)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Skill{}, err
	}
	head, body, err := splitFrontMatter(raw)
	if err != nil {
		return Skill{}, err
	}
	var fm frontMatter
	if err := yaml.Unmarshal(head, &fm); err != nil {
		return Skill{}, fmt.Errorf("invalid front matter: %w", err)
	}
	collection := strings.TrimSpace(fm.Collection)
	if collection == "" {
		collection = strings.TrimSpace(fm.Table)
	}
	switch {
	case collection == "":
		return Skill{}, errors.New("front matter needs collection")
	case strings.TrimSpace(fm.Environment) == "":
		return Skill{}, errors.New("front matter needs environment")
	}
	return Skill{
		Kind: kind, Collection: collection, Environment: strings.TrimSpace(fm.Environment),
		Database: strings.TrimSpace(fm.Database), Body: strings.TrimSpace(string(body)), Path: path,
	}, nil
}

func splitFrontMatter(raw []byte) ([]byte, []byte, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(raw, []byte("---\n")) {
		return nil, nil, errors.New("the file must start with a --- front matter")
	}
	rest := raw[len("---\n"):]
	end := bytes.Index(rest, []byte("\n---"))
	if end < 0 {
		return nil, nil, errors.New("the front matter is not closed with ---")
	}
	head := rest[:end]
	body := rest[end+len("\n---"):]
	body = bytes.TrimLeft(body, "-")
	return head, body, nil
}

// Matches tells whether the skill describes an object of the given source in the environment. The
// database, when the skill names one, must be the source's database.
func (s Skill) Matches(environment string, kind store.Kind, database, object string) bool {
	return s.Environment == environment && s.Kind == kind &&
		strings.EqualFold(s.Collection, object) &&
		(s.Database == "" || strings.EqualFold(s.Database, database))
}
