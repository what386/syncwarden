package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"sort"
)

type Addition struct {
	Payload    Object
	FolderName string
	SourceID   string
}
type Transfer struct {
	SourceID, AttachmentID, Filename, DestinationID string
	NewItemIndex                                    int
}
type Plan struct {
	Folders                    []string
	Items                      []Addition
	Attachments                []Transfer
	Skipped, Limited, Passkeys int
	Actions                    []Action
}
type Action struct {
	FromEndpoint  string `json:"from_endpoint,omitempty"`
	ToEndpoint    string `json:"to_endpoint,omitempty"`
	Action        string `json:"action"`
	Kind          string `json:"kind"`
	Name          string `json:"name,omitempty"`
	SourceID      string `json:"source_id,omitempty"`
	DestinationID string `json:"destination_id,omitempty"`
	Folder        string `json:"folder,omitempty"`
	Reason        string `json:"reason"`
}
type candidate struct {
	id    string
	index int
	files map[string]int
}

// LinkedTarget pins a source item to an existing ID or a shared planned copy.
type LinkedTarget struct {
	Group         int
	DestinationID string
}

type PlanOptions struct {
	Targets   map[string]LinkedTarget
	Protected map[string]bool
	Used      map[int]int
}

// ExactFingerprint includes the attachment multiset used to establish a link.
func ExactFingerprint(item Object, payload string) (string, error) {
	counts, err := fileCounts(item)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(counts)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(payload), data...))
	return hex.EncodeToString(digest[:]), nil
}

func attachmentKey(a Object) (string, error) {
	hash := Text(a["sha256"])
	if len(hash) != 64 {
		return "", errors.New("attachment bytes must be hashed before planning")
	}
	for _, c := range hash {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", errors.New("invalid attachment checksum")
		}
	}
	return Text(a["fileName"]) + "\x00" + hash, nil
}
func fileCounts(item Object) (map[string]int, error) {
	out := map[string]int{}
	files, err := Attachments(item)
	if err != nil {
		return nil, err
	}
	for _, a := range files {
		k, err := attachmentKey(a)
		if err != nil {
			return nil, err
		}
		out[k]++
	}
	return out, nil
}
func missingCount(needed, have map[string]int) int {
	n := 0
	for key, count := range needed {
		if count > have[key] {
			n += count - have[key]
		}
	}
	return n
}
func BuildPlan(source, destination Vault, limit int) (Plan, error) {
	return BuildPlanWithOptions(source, destination, limit, PlanOptions{})
}

func BuildPlanWithOptions(source, destination Vault, limit int, options PlanOptions) (Plan, error) {
	plan := Plan{Folders: []string{}, Items: []Addition{}, Attachments: []Transfer{}}
	if err := Validate(source); err != nil {
		return plan, err
	}
	if err := Validate(destination); err != nil {
		return plan, err
	}
	sourceFolders, destFolders := FolderNames(source), FolderNames(destination)
	names := map[string]bool{}
	for _, name := range destFolders {
		names[name] = true
	}
	missingNames := map[string]bool{}
	for _, name := range sourceFolders {
		if !names[name] {
			missingNames[name] = true
		}
	}
	for name := range missingNames {
		plan.Folders = append(plan.Folders, name)
	}
	sort.Strings(plan.Folders)
	for _, name := range plan.Folders {
		plan.Actions = append(plan.Actions, Action{Action: "add", Kind: "folder", Name: name, Reason: "folder missing from destination"})
	}
	known := map[string][]*candidate{}
	protected := map[string][]*candidate{}
	byID := map[string]*candidate{}
	groups := map[int]*candidate{}
	for _, item := range destination.Items {
		if !Personal(item) {
			continue
		}
		digest, err := Fingerprint(item, destFolders)
		if err != nil {
			return plan, err
		}
		counts, err := fileCounts(item)
		if err != nil {
			return plan, err
		}
		id := Text(item["id"])
		entry := &candidate{id, -1, counts}
		byID[id] = entry
		if options.Protected[id] {
			protected[digest] = append(protected[digest], entry)
		} else {
			known[digest] = append(known[digest], entry)
		}
	}
	counts := map[int]int{}
	maps.Copy(counts, options.Used)
	for _, item := range source.Items {
		if !Personal(item) {
			continue
		}
		digest, err := Fingerprint(item, sourceFolders)
		if err != nil {
			return plan, err
		}
		needed, err := fileCounts(item)
		if err != nil {
			return plan, err
		}
		var target *candidate
		link, linked := options.Targets[Text(item["id"])]
		if linked {
			if link.DestinationID != "" {
				target = byID[link.DestinationID]
				if target == nil {
					return plan, errors.New("linked destination is missing from the plan")
				}
			} else {
				target = groups[link.Group]
			}
		} else {
			for _, c := range known[digest] {
				if target == nil || missingCount(needed, c.files) < missingCount(needed, target.files) {
					target = c
				}
			}
			for _, c := range protected[digest] {
				if missingCount(needed, c.files) == 0 {
					target = c
					break
				}
			}
		}
		if target != nil && missingCount(needed, target.files) == 0 {
			plan.Skipped++
			continue
		}
		kind, _ := Integer(item["type"])
		if limit > 0 && counts[kind] >= limit {
			plan.Limited++
			plan.Actions = append(plan.Actions, Action{Action: "defer", Kind: "item", Name: Text(item["name"]), SourceID: Text(item["id"]), Reason: "per-type import limit reached"})
			continue
		}
		if target == nil {
			reason := "no matching item in destination"
			for _, existing := range destination.Items {
				existingKind, _ := Integer(existing["type"])
				if existingKind == kind && Text(existing["name"]) == Text(item["name"]) {
					reason = "content or folder differs; existing destination item is preserved"
					break
				}
			}
			plan.Actions = append(plan.Actions, Action{Action: "add", Kind: "item", Name: Text(item["name"]), SourceID: Text(item["id"]), Folder: sourceFolders[Text(item["folderId"])], Reason: reason})
			payload, err := Payload(item)
			if err != nil {
				return plan, err
			}
			target = &candidate{"", len(plan.Items), map[string]int{}}
			plan.Items = append(plan.Items, Addition{Payload: payload, FolderName: sourceFolders[Text(item["folderId"])], SourceID: Text(item["id"])})
			if linked {
				groups[link.Group] = target
			} else {
				known[digest] = append(known[digest], target)
			}
			keys, _ := Credentials(item)
			plan.Passkeys += len(keys)
		}
		pending := map[string]int{}
		for key, n := range needed {
			pending[key] = n - target.files[key]
		}
		files, _ := Attachments(item)
		for _, a := range files {
			key, _ := attachmentKey(a)
			if pending[key] > 0 {
				plan.Actions = append(plan.Actions, Action{Action: "add", Kind: "attachment", Name: Text(a["fileName"]), SourceID: Text(item["id"]), DestinationID: target.id, Reason: "filename and content occurrence missing from destination item"})
				plan.Attachments = append(plan.Attachments, Transfer{Text(item["id"]), Text(a["id"]), Text(a["fileName"]), target.id, target.index})
				pending[key]--
				target.files[key]++
			}
		}
		counts[kind]++
	}
	return plan, nil
}
