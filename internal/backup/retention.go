package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"syncwarden/internal/storage"
)

var namePattern = regexp.MustCompile(`^bw_export_(endpoint-[a-f0-9]{32})_([0-9]{8}T[0-9]{12}Z)_([a-f0-9]{32})\.swb$`)

type Record struct {
	Path, Role string
	Created    time.Time
	Size       int64
	Modified   time.Time
}

func record(path string) (Record, bool) {
	m := namePattern.FindStringSubmatch(filepath.Base(path))
	if m == nil {
		return Record{}, false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return Record{}, false
	}
	stamp := m[2][:15] + "." + m[2][15:]
	created, err := time.Parse("20060102T150405.000000Z", stamp)
	if err != nil {
		return Record{}, false
	}
	return Record{Path: path, Role: m[1], Created: created, Size: info.Size(), Modified: info.ModTime()}, true
}

// Archives lists retained encrypted archives, optionally limited to the supplied endpoints.
func Archives(directory string, roles ...string) ([]Record, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(roles))
	for _, role := range roles {
		allowed[role] = true
	}
	var archives []Record
	for _, entry := range entries {
		match := namePattern.FindStringSubmatch(entry.Name())
		if match == nil || len(allowed) > 0 && !allowed[match[1]] {
			continue
		}
		if archive, ok := record(filepath.Join(directory, entry.Name())); ok {
			archives = append(archives, archive)
		}
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].Created.Equal(archives[j].Created) {
			return archives[i].Path > archives[j].Path
		}
		return archives[i].Created.After(archives[j].Created)
	})
	return archives, nil
}

func FindArchive(directory, name string) (Record, bool) {
	if !namePattern.MatchString(name) {
		return Record{}, false
	}
	return record(filepath.Join(directory, name))
}

// NextPeriod returns the next UTC boundary used by the retention schedule.
func NextPeriod(now time.Time, period string) time.Time {
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	switch period {
	case "daily":
		return day.AddDate(0, 0, 1)
	case "weekly":
		return day.AddDate(0, 0, 7-(int(day.Weekday())+6)%7)
	case "monthly":
		return time.Date(day.Year(), day.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	}
	return time.Time{}
}
func Bucket(t time.Time, period string) string {
	t = t.UTC()
	switch period {
	case "daily":
		return t.Format("2006-01-02")
	case "weekly":
		year, week := t.ISOWeek()
		return fmt.Sprintf("%04d-W%02d", year, week)
	case "monthly":
		return t.Format("2006-01")
	}
	return ""
}

var rolePattern = regexp.MustCompile(`^(endpoint-[a-f0-9]{32})$`)

type SnapshotSet struct {
	Version  int               `json:"version"`
	Created  time.Time         `json:"created"`
	Identity string            `json:"identity"`
	Archives map[string]string `json:"archives,omitempty"`
}

func Latest(directory, metadata, identity string, roles ...string) (SnapshotSet, bool) {
	p := Available(directory, metadata, identity, roles...)
	if p.Created.IsZero() || len(p.Archives) != len(roles) {
		return SnapshotSet{}, false
	}
	return p, true
}

// Available returns archives still present from the latest saved set.
func Available(directory, metadata, identity string, roles ...string) SnapshotSet {
	data, err := os.ReadFile(filepath.Join(metadata, "last-backup.json"))
	if err != nil {
		return SnapshotSet{}
	}
	var p SnapshotSet
	if json.Unmarshal(data, &p) != nil || p.Version != 1 || p.Created.IsZero() || p.Identity != identity {
		return SnapshotSet{}
	}
	names := p.Archives
	if len(names) != len(roles) {
		return SnapshotSet{}
	}
	p.Archives = make(map[string]string, len(roles))
	for _, role := range roles {
		name := names[role]
		if name == "" || filepath.Base(name) != name {
			continue
		}
		r, ok := record(filepath.Join(directory, name))
		if !ok || r.Role != role {
			continue
		}
		p.Archives[role] = name
	}
	return p
}
func (p SnapshotSet) Paths(directory string) map[string]string {
	paths := make(map[string]string)
	for role, name := range p.Archives {
		paths[role] = filepath.Join(directory, name)
	}
	return paths
}

func SaveSet(directory, metadata, identity string, paths map[string]string, now time.Time) error {
	p := SnapshotSet{Version: 1, Created: now.UTC(), Identity: identity, Archives: make(map[string]string)}
	if len(paths) < 2 {
		return errors.New("incomplete backup set")
	}
	for role, path := range paths {
		r, ok := record(path)
		if !ok || r.Role != role || filepath.Clean(filepath.Dir(path)) != filepath.Clean(directory) {
			return errors.New("invalid backup set")
		}
		p.Archives[role] = filepath.Base(path)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	latest := filepath.Join(metadata, "last-backup.json")
	if previous, err := os.ReadFile(latest); err == nil {
		var old SnapshotSet
		if json.Unmarshal(previous, &old) == nil && old.Version == 1 && len(old.Archives) > 0 {
			if err := saveRecoveryPoint(metadata, old, previous); err != nil {
				return err
			}
		}
	}
	if err := saveRecoveryPoint(metadata, p, data); err != nil {
		return err
	}
	return storage.AtomicWrite(latest, data)
}
func Due(directory, metadata, identity string, policy storage.Backup, now time.Time, roles ...string) bool {
	if !policy.Enabled() {
		return false
	}
	p, ok := Latest(directory, metadata, identity, roles...)
	if !ok || p.Created.After(now) {
		return true
	}
	for _, path := range p.Paths(directory) {
		r, ok := record(path)
		if !ok || r.Created.After(now) {
			return true
		}
	}
	return Bucket(p.Created, policy.Cadence()) != Bucket(now, policy.Cadence())
}
func Prune(directory string, policy storage.Backup, keep []string, now time.Time, roles ...string) (int, error) {
	if !policy.Enabled() {
		return 0, nil
	}
	removed := 0
	protected := map[string]bool{}
	for _, path := range keep {
		protected[filepath.Clean(path)] = true
	}
	for _, role := range roles {
		if !rolePattern.MatchString(role) {
			return removed, errors.New("invalid backup role")
		}
		paths, err := filepath.Glob(filepath.Join(directory, "bw_export_"+role+"_*.swb"))
		if err != nil {
			return removed, err
		}
		records := []Record{}
		for _, path := range paths {
			if r, ok := record(path); ok {
				records = append(records, r)
			}
		}
		sort.Slice(records, func(i, j int) bool {
			if records[i].Created.Equal(records[j].Created) {
				return records[i].Path > records[j].Path
			}
			return records[i].Created.After(records[j].Created)
		})
		retained := map[string]bool{}
		for path := range protected {
			retained[path] = true
		}
		if len(records) > 0 {
			retained[records[0].Path] = true
		}
		for path := range RetentionCategories(records, policy, now) {
			retained[path] = true
		}
		for _, r := range records {
			if !retained[r.Path] && !r.Created.After(now) {
				if err := os.Remove(r.Path); err != nil {
					return removed, errors.New("cannot prune expired backup")
				}
				removed++
			}
		}
	}
	return removed, nil
}

// RetentionCategories identifies the active retention tiers that select each
// archive. Archives must be ordered newest first.
func RetentionCategories(records []Record, policy storage.Backup, now time.Time) map[string][]string {
	categories := make(map[string][]string)
	for _, rule := range policy.Rules {
		byRole := make(map[string]map[string]bool)
		for _, r := range records {
			if r.Created.After(now) || rule.MaxAgeDays > 0 && now.Sub(r.Created).Hours()/24 > float64(rule.MaxAgeDays) {
				continue
			}
			buckets := byRole[r.Role]
			if buckets == nil {
				buckets = make(map[string]bool)
				byRole[r.Role] = buckets
			}
			bucket := Bucket(r.Created, rule.Period)
			if len(buckets) >= rule.Keep || buckets[bucket] {
				continue
			}
			buckets[bucket] = true
			categories[r.Path] = append(categories[r.Path], rule.Period)
		}
	}
	return categories
}
