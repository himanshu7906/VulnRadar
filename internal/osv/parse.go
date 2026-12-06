package osv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// ErrMissingID is returned for records without an id.
var ErrMissingID = errors.New("osv record has no id")

// record holds only the OSV fields VulnRadar uses. Re-marshalling it yields a compact,
// still-valid OSV document (unused fields such as malware origin data are dropped).
type record struct {
	ID         string     `json:"id"`
	Summary    string     `json:"summary,omitempty"`
	Details    string     `json:"details,omitempty"`
	Aliases    []string   `json:"aliases,omitempty"`
	Modified   time.Time  `json:"modified"`
	Withdrawn  *time.Time `json:"withdrawn,omitempty"`
	References []struct {
		URL string `json:"url"`
	} `json:"references,omitempty"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity,omitempty"`
	DatabaseSpecific struct {
		Severity string `json:"severity,omitempty"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges,omitempty"`
		Versions []string `json:"versions,omitempty"`
	} `json:"affected"`
}

func decode(data []byte) (record, error) {
	var r record
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("decode osv record: %w", err)
	}
	if r.ID == "" {
		return r, ErrMissingID
	}
	return r, nil
}

// Compact converts a raw OSV record into a smaller record ready to store.
func Compact(data []byte) (domain.AdvisoryRecord, error) {
	r, err := decode(data)
	if err != nil {
		return domain.AdvisoryRecord{}, err
	}
	r.Details = compactDetails(r.ID, r.Details)
	raw, err := json.Marshal(r)
	if err != nil {
		return domain.AdvisoryRecord{}, fmt.Errorf("encode compact record %s: %w", r.ID, err)
	}
	return domain.AdvisoryRecord{ID: r.ID, Modified: r.Modified, Raw: raw, Packages: Packages(toDomain(r))}, nil
}

// PackageRef identifies a package affected by an advisory.
type PackageRef = domain.PackageRef

// compactDetails drops the generic text of malicious-package reports (the summary and
// OSV link say everything) and caps other details, which only feed the LLM prompt.
func compactDetails(id, details string) string {
	if strings.HasPrefix(id, config.OSVMaliciousIDPrefix) {
		return ""
	}
	if runes := []rune(details); len(runes) > config.MaxAdvisoryDetailsRunes {
		return string(runes[:config.MaxAdvisoryDetailsRunes])
	}
	return details
}

// Parse converts a raw OSV JSON record to a domain.Advisory.
func Parse(data []byte) (domain.Advisory, error) {
	r, err := decode(data)
	if err != nil {
		return domain.Advisory{}, err
	}
	return toDomain(r), nil
}

func toDomain(r record) domain.Advisory {
	adv := domain.Advisory{
		ID:        r.ID,
		Summary:   r.Summary,
		Details:   r.Details,
		Aliases:   r.Aliases,
		Modified:  r.Modified,
		Withdrawn: r.Withdrawn != nil,
		Severity:  r.DatabaseSpecific.Severity,
	}
	if adv.Severity == "" && len(r.Severity) > 0 {
		adv.Severity = r.Severity[0].Score
	}
	for _, ref := range r.References {
		adv.References = append(adv.References, ref.URL)
	}
	for _, a := range r.Affected {
		aff := domain.Affected{Ecosystem: a.Package.Ecosystem, Package: NormalizeName(a.Package.Ecosystem, a.Package.Name), Versions: a.Versions}
		for _, rg := range a.Ranges {
			dr := domain.Range{Type: rg.Type}
			for _, ev := range rg.Events {
				dr.Events = append(dr.Events, domain.RangeEvent{
					Introduced:   ev["introduced"],
					Fixed:        ev["fixed"],
					LastAffected: ev["last_affected"],
				})
			}
			aff.Ranges = append(aff.Ranges, dr)
		}
		adv.Affected = append(adv.Affected, aff)
	}
	return adv
}

// Packages lists the unique packages an advisory affects.
func Packages(adv domain.Advisory) []PackageRef {
	seen := map[PackageRef]bool{}
	var out []PackageRef
	for _, a := range adv.Affected {
		ref := PackageRef{Ecosystem: a.Ecosystem, Name: a.Package}
		if ref.Name == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		out = append(out, ref)
	}
	return out
}

// Sources returns the source-of-truth links for an advisory, OSV page first.
func Sources(adv domain.Advisory) []string {
	return append([]string{config.OSVVulnPageURL + adv.ID}, adv.References...)
}

// ParseModifiedIndex reads OSV's modified_id.csv (newest first, "timestamp,id")
// and returns ids modified strictly after `since`, plus the newest timestamp seen.
func ParseModifiedIndex(data []byte, since time.Time) ([]string, time.Time, error) {
	var ids []string
	newest := since
	for _, line := range bytes.Split(data, []byte("\n")) {
		text := strings.TrimSpace(string(line))
		if text == "" {
			continue
		}
		ts, id, ok := strings.Cut(text, ",")
		if !ok {
			return nil, since, fmt.Errorf("malformed index line %q", text)
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			return nil, since, fmt.Errorf("index timestamp %q: %w", ts, err)
		}
		if !t.After(since) {
			break // file is sorted newest first
		}
		if t.After(newest) {
			newest = t
		}
		ids = append(ids, id)
	}
	return ids, newest, nil
}
