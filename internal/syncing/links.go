package syncing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

type itemLink struct {
	Baseline      string            `json:"baseline"`
	Members       map[string]string `json:"members"`
	Missing       map[string]bool   `json:"missing,omitempty"`
	Conflict      bool              `json:"conflict,omitempty"`
	Trashed       map[string]bool   `json:"trashed,omitempty"`
	TrashVersions map[string]string `json:"trash_versions,omitempty"`
}

type linkedItem struct {
	item                    vault.Object
	digest, exact, passkeys string
	folder                  string
}

type itemRef struct {
	endpoint int
	id       string
}

type plannedLink struct {
	state    *itemLink
	members  map[int]*linkedItem
	winner   int
	blocked  bool
	reason   string
	deletion bool
}

type linkPlan struct {
	path           string
	roles          []string
	groups         []plannedLink
	byItem         map[itemRef]int
	items          []map[string]*linkedItem
	trash          []map[string]bool
	observed       []map[string]linkedItem
	propagateEdits bool
}

type itemUpdate struct {
	group  int
	before vault.Object
	source *linkedItem
}

type ConflictChoice struct {
	Group   int
	Version string
	Stamp   string
}

type ConflictVersion struct {
	Role, Endpoint, Name, Folder, Revision, Contents string
}

type EditConflict struct {
	Group        int
	Name, Reason string
	Endpoints    []string
	Versions     []ConflictVersion `json:"-"`
	Stamp        string            `json:"-"`
	CanResolve   bool              `json:"-"`
}

var ErrConflictChanged = errors.New("The conflict changed. Review the current versions and try again.")

func loadLinkPlan(path string, roles []string, snapshots []vault.Vault, trash []map[string]bool, propagateEdits bool) (*linkPlan, error) {
	p := &linkPlan{path: path, roles: roles, byItem: map[itemRef]int{}, items: make([]map[string]*linkedItem, len(roles)),
		trash: trash, observed: make([]map[string]linkedItem, len(roles)), propagateEdits: propagateEdits}
	var state []*itemLink
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &state); err != nil || state == nil {
			return nil, errors.New("could not read saved item links")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read item links: %w", err)
	}
	exact := map[string][]itemRef{}
	payloadVariants := map[string]map[string]bool{}
	for i, snapshot := range snapshots {
		p.items[i] = map[string]*linkedItem{}
		folders := vault.FolderNames(snapshot)
		for _, item := range snapshot.Items {
			if !vault.Personal(item) || vault.Text(item["archivedDate"]) != "" {
				continue
			}
			digest, err := vault.Fingerprint(item, folders)
			if err != nil {
				return nil, err
			}
			fingerprint, err := vault.ExactFingerprint(item, digest)
			if err != nil {
				return nil, err
			}
			credentials, err := vault.ComparableCredentials(item)
			if err != nil {
				return nil, err
			}
			keys, err := json.Marshal(credentials)
			if err != nil {
				return nil, err
			}
			id := vault.Text(item["id"])
			p.items[i][id] = &linkedItem{item, digest, fingerprint, string(keys), folders[vault.Text(item["folderId"])]}
			exact[fingerprint] = append(exact[fingerprint], itemRef{i, id})
			if payloadVariants[digest] == nil {
				payloadVariants[digest] = map[string]bool{}
			}
			payloadVariants[digest][fingerprint] = true
		}
	}
	for _, group := range state {
		if group == nil || len(group.Baseline) != 64 || len(group.Members) == 0 {
			return nil, errors.New("invalid saved item link")
		}
		if group.Missing == nil {
			group.Missing = map[string]bool{}
		}
		for role := range group.Members {
			if !slices.Contains(roles, role) {
				group.Missing[role] = true
			}
		}
		if err := p.addGroup(group); err != nil {
			return nil, err
		}
	}
	// An exact duplicate in any endpoint makes that signature ambiguous.
	keys := make([]string, 0, len(exact))
	for key := range exact {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		refs := exact[key]
		group := &itemLink{Baseline: p.items[refs[0].endpoint][refs[0].id].digest, Members: map[string]string{}, Missing: map[string]bool{}}
		if len(refs) == 1 && len(payloadVariants[group.Baseline]) > 1 {
			continue
		}
		existing := 0
		for _, ref := range refs {
			role := roles[ref.endpoint]
			if group.Members[role] != "" {
				group.Members = nil
				break
			}
			group.Members[role] = ref.id
			if index := p.byItem[ref]; index != 0 {
				if existing != 0 && index != existing {
					group.Members = nil
					break
				}
				existing = index
			}
		}
		if len(group.Members) == 0 {
			continue
		}
		if existing != 0 {
			current := &p.groups[existing-1]
			if !current.blocked && !current.deletion && current.winner >= 0 && current.members[current.winner].digest == group.Baseline {
				for _, ref := range refs {
					role := roles[ref.endpoint]
					if current.state.Members[role] == "" && p.byItem[ref] == 0 {
						current.state.Members[role] = ref.id
						current.members[ref.endpoint] = p.items[ref.endpoint][ref.id]
						p.byItem[ref] = existing
					}
				}
			}
			continue
		}
		if err := p.addGroup(group); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *linkPlan) addGroup(state *itemLink) error {
	group := plannedLink{state: state, members: map[int]*linkedItem{}, winner: -1}
	index := len(p.groups) + 1
	for i, role := range p.roles {
		id, exists := state.Members[role]
		if !exists {
			continue
		}
		if id == "" || p.byItem[itemRef{i, id}] != 0 {
			return errors.New("duplicate or invalid item ID in saved links")
		}
		p.byItem[itemRef{i, id}] = index
		item := p.items[i][id]
		if item == nil {
			state.Missing[role] = true
			continue
		}
		if state.Missing[role] && state.Baseline != item.digest {
			state.Conflict = true
		}
		delete(state.Missing, role)
		group.members[i] = item
	}
	p.classifyTrash(&group)
	if !group.deletion {
		group.classify(len(p.roles))
	}
	p.groups = append(p.groups, group)
	return nil
}

func (g *plannedLink) classify(endpointCount int) {
	first := -1
	distinct, passkeys, types := map[string]bool{}, map[string]bool{}, map[int]bool{}
	for i := 0; i < endpointCount; i++ {
		if item := g.members[i]; item != nil {
			if first == -1 {
				first = i
			}
			distinct[item.digest] = true
			passkeys[item.passkeys] = true
			kind, _ := vault.Integer(item.item["type"])
			types[kind] = true
			if item.digest != g.state.Baseline {
				g.winner = i
			}
		}
	}
	if first == -1 {
		return
	}
	if len(passkeys) > 1 {
		g.freeze("Linked copies have different passkey material. Resolve the passkeys in the vaults.")
		return
	}
	if len(types) > 1 {
		g.freeze("Linked item types differ. Resolve this change directly in the vaults.")
		return
	}
	if len(distinct) == 1 {
		if len(g.members) < 2 && len(g.state.Missing) > 0 && g.state.Conflict {
			g.freeze("A conflicting copy is unavailable.")
			return
		}
		g.state.Baseline = g.members[first].digest
		g.state.Conflict = false
		g.winner = first
		return
	}
	delete(distinct, g.state.Baseline)
	if g.state.Conflict || len(distinct) != 1 {
		g.freeze("Linked copies have different edits.")
	}
}

func (g *plannedLink) freeze(reason string) {
	g.state.Conflict = true
	g.blocked = true
	g.reason = reason
}

func (p *linkPlan) save() error {
	state := make([]*itemLink, 0, len(p.groups))
	for i := range p.groups {
		state = append(state, p.groups[i].state)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return storage.AtomicWrite(p.path, data)
}

func (p *linkPlan) options(source vault.Vault, origins map[string]itemOrigin, receiver, limit int, report *Report, names []string) (vault.Vault, vault.PlanOptions, []itemUpdate) {
	options := vault.PlanOptions{Targets: map[string]vault.LinkedTarget{}, Protected: map[string]bool{}, Used: map[int]int{}}
	var updates []itemUpdate
	deferred := map[int]bool{}
	for i := range p.groups {
		g := &p.groups[i]
		role := p.roles[receiver]
		if id := g.state.Members[role]; id != "" {
			options.Protected[id] = true
		}
		current := g.members[receiver]
		if !p.propagateEdits || g.blocked || g.deletion || current == nil || g.winner < 0 || current.digest == g.members[g.winner].digest {
			continue
		}
		winner := g.members[g.winner]
		kind, _ := vault.Integer(winner.item["type"])
		action := vault.Action{Action: "update", Kind: "item", Name: vault.Text(winner.item["name"]), FromEndpoint: names[g.winner], ToEndpoint: names[receiver], DestinationID: vault.Text(current.item["id"]), Reason: "edit to linked item"}
		if limit > 0 && options.Used[kind] >= limit {
			action.Action, action.Reason = "defer", "per-type import limit reached"
			deferred[i+1] = true
			report.Limited++
		} else {
			options.Used[kind]++
			report.PlannedUpdates++
			updates = append(updates, itemUpdate{i + 1, current.item, winner})
		}
		report.Actions = append(report.Actions, action)
	}
	// For a vault without a linked copy, the agreed version supplies the
	// creation payload. Other members contribute attachments to that copy.
	primary := []vault.Object{}
	remaining := []vault.Object{}
	unlinked := map[string]bool{}
	for id, item := range p.items[receiver] {
		if p.byItem[itemRef{receiver, id}] == 0 {
			unlinked[item.digest] = true
		}
	}
	for _, item := range source.Items {
		id := vault.Text(item["id"])
		origin := origins[id]
		index := p.byItem[itemRef{origin.endpoint, origin.id}]
		if index == 0 {
			remaining = append(remaining, item)
			continue
		}
		g := &p.groups[index-1]
		destID := g.state.Members[p.roles[receiver]]
		if g.blocked || g.deletion || g.winner < 0 || deferred[index] || destID != "" && g.members[receiver] == nil {
			continue
		}
		if destID == "" && unlinked[g.members[g.winner].digest] {
			// Allow the additive planner to finish a matching copy whose
			// creation was accepted before its ID could be recorded.
			if p.items[origin.endpoint][origin.id].digest == g.members[g.winner].digest {
				remaining = append(remaining, item)
			}
			continue
		}
		options.Targets[id] = vault.LinkedTarget{Group: index, DestinationID: destID}
		if destID == "" && origin.endpoint == g.winner {
			primary = append(primary, item)
		} else {
			remaining = append(remaining, item)
		}
	}
	source.Items = append(primary, remaining...)
	return source, options, updates
}

func (p *linkPlan) recordCopy(index, receiver int, item vault.Object) {
	if index == 0 {
		return
	}
	id := vault.Text(item["id"])
	g := &p.groups[index-1]
	g.state.Members[p.roles[receiver]] = id
	p.byItem[itemRef{receiver, id}] = index
}

func (p *linkPlan) groupBlocked(origin itemOrigin) bool {
	index := p.byItem[itemRef{origin.endpoint, origin.id}]
	return index != 0 && (p.groups[index-1].blocked || p.groups[index-1].deletion)
}

func (p *linkPlan) applyEdits(ctx context.Context, receiver int, client vault.Client, updates []itemUpdate, folders map[string]string, items map[string]vault.Object, report *Report) error {
	var edits []vault.ItemEdit
	var queued []itemUpdate
	for _, update := range updates {
		g := &p.groups[update.group-1]
		if g.blocked {
			continue
		}
		payload, err := vault.Payload(update.source.item)
		if err != nil {
			return err
		}
		payload["folderId"] = nil
		if update.source.folder != "" {
			folder := folders[update.source.folder]
			if folder == "" {
				return errors.New("linked edit destination folder is missing")
			}
			payload["folderId"] = folder
		}
		edits = append(edits, vault.ItemEdit{Before: update.before, Payload: payload})
		queued = append(queued, update)
	}
	results, err := client.EditItems(ctx, edits)
	if len(results) > len(queued) || err == nil && len(results) != len(queued) {
		return errors.New("unexpected number of edit results")
	}
	for i, result := range results {
		update := queued[i]
		if result.Conflict != "" {
			p.groups[update.group-1].freeze(result.Conflict)
		} else if result.Item != nil {
			id := vault.Text(result.Item["id"])
			previous, _ := vault.Attachments(items[id])
			current, _ := vault.Attachments(result.Item)
			carryAttachmentDigests(previous, current)
			items[vault.Text(result.Item["id"])] = result.Item
			confirmed := *update.source
			confirmed.item = result.Item
			p.groups[update.group-1].members[receiver] = &confirmed
			report.UpdatedItems++
			if winner := p.groups[update.group-1].winner; winner >= 0 {
				report.recordTransfer(p.roles[winner], p.roles[receiver])
			}
		} else if err == nil {
			p.groups[update.group-1].freeze("The destination could not be verified after the edit.")
		}
	}
	return err
}

func (p *linkPlan) resolutionPlans(choice ConflictChoice, snapshots []vault.Vault, names []string) ([]endpointPlan, error) {
	if choice.Group < 1 || choice.Group > len(p.groups) {
		return nil, ErrConflictChanged
	}
	g := &p.groups[choice.Group-1]
	winner := slices.Index(p.roles, choice.Version)
	if !g.blocked || g.deletion || winner == -1 || g.members[winner] == nil || g.stamp(p.roles) != choice.Stamp {
		return nil, ErrConflictChanged
	}
	for _, conflict := range p.conflicts(names, false) {
		if conflict.Group == choice.Group && !conflict.CanResolve {
			return nil, errors.New("Resolve differences in passkeys or unavailable copies directly in the vaults.")
		}
	}
	plans := make([]endpointPlan, len(p.roles))
	selected := g.members[winner]
	for i, item := range g.members {
		if item.digest == selected.digest {
			continue
		}
		if selected.folder != "" {
			found := slices.ContainsFunc(snapshots[i].Folders, func(folder vault.Folder) bool { return folder.Name == selected.folder })
			if !found {
				plans[i].plan.Folders = []string{selected.folder}
			}
		}
		plans[i].updates = []itemUpdate{{group: choice.Group, before: item.item, source: selected}}
	}
	g.blocked = false
	g.winner = winner
	return plans, nil
}

func (p *linkPlan) finish(choice *ConflictChoice) {
	for i := range p.groups {
		g := &p.groups[i]
		if g.blocked || g.winner < 0 || choice != nil && choice.Group != i+1 {
			continue
		}
		want := g.members[g.winner].digest
		agreed := true
		for _, item := range g.members {
			if item.digest != want {
				agreed = false
				break
			}
		}
		if agreed {
			g.state.Baseline = want
			g.state.Conflict = false
		} else if choice != nil {
			g.freeze("Some linked copies could not be updated. Review the current versions.")
		}
	}
}

func (g *plannedLink) stamp(roles []string) string {
	var revisions [][4]string
	for i, role := range roles {
		if item := g.members[i]; item != nil {
			revisions = append(revisions, [4]string{role, vault.Text(item.item["id"]), item.digest, vault.Text(item.item["revisionDate"])})
		}
	}
	slices.SortFunc(revisions, func(a, b [4]string) int { return strings.Compare(a[0], b[0]) })
	data, _ := json.Marshal(revisions)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (p *linkPlan) conflicts(names []string, includeVersions bool) []EditConflict {
	var conflicts []EditConflict
	for i := range p.groups {
		g := &p.groups[i]
		if !g.blocked {
			continue
		}
		conflict := EditConflict{Group: i + 1, Reason: g.reason}
		var passkeys string
		var itemType int
		for j, role := range p.roles {
			item := g.members[j]
			if item == nil {
				if g.deletion && p.trash != nil && p.trash[j][g.state.Members[role]] {
					conflict.Endpoints = append(conflict.Endpoints, names[j]+" (Trash)")
					if includeVersions {
						conflict.Versions = append(conflict.Versions, ConflictVersion{Endpoint: names[j], Name: "In Trash"})
					}
				}
				continue
			}
			if conflict.Name == "" {
				conflict.Name = vault.Text(item.item["name"])
				passkeys = item.passkeys
				itemType, _ = vault.Integer(item.item["type"])
				conflict.CanResolve = true
			}
			conflict.Endpoints = append(conflict.Endpoints, names[j])
			kind, _ := vault.Integer(item.item["type"])
			if _, err := time.Parse(time.RFC3339Nano, vault.Text(item.item["revisionDate"])); item.passkeys != passkeys || kind != itemType || err != nil {
				conflict.CanResolve = false
			}
			if includeVersions {
				payload, _ := vault.Payload(item.item)
				if login := vault.Obj(payload["login"]); login != nil {
					delete(login, "fido2Credentials")
				}
				data, _ := json.MarshalIndent(payload, "", "  ")
				conflict.Versions = append(conflict.Versions, ConflictVersion{
					Role: role, Endpoint: names[j], Name: vault.Text(item.item["name"]), Folder: item.folder,
					Revision: vault.Text(item.item["revisionDate"]), Contents: string(data),
				})
			}
		}
		if includeVersions {
			conflict.Stamp = g.stamp(p.roles)
		}
		conflict.CanResolve = conflict.CanResolve && !g.deletion && p.propagateEdits && len(conflict.Endpoints) > 1
		conflicts = append(conflicts, conflict)
	}
	return conflicts
}
