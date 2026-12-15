package syncing

import (
	"context"
	"errors"
	"fmt"

	"syncwarden/internal/vault"
)

type trashPlan struct {
	targets [][]vault.Object
	sources []map[string]bool
}

func (p *linkPlan) classifyTrash(g *plannedLink) {
	observedTrash := false
	if p.trash != nil {
		for i, role := range p.roles {
			if p.trash[i][g.state.Members[role]] {
				observedTrash = true
				if g.state.Trashed == nil {
					g.state.Trashed = make(map[string]bool)
				}
				g.state.Trashed[role] = true
			}
		}
	}
	if len(g.state.Trashed) == 0 {
		return
	}
	if !observedTrash && len(g.members) == len(g.state.Members) {
		// All copies are active again. Future deletes require a fresh baseline.
		g.state.Trashed, g.state.TrashVersions = nil, nil
		return
	}
	g.deletion = true
}

func (p *linkPlan) planTrash(names []string, backupsEnabled, makeChanges bool, report *Report) trashPlan {
	plan := trashPlan{targets: make([][]vault.Object, len(p.roles)), sources: make([]map[string]bool, len(p.roles))}
	if p.trash == nil {
		return plan
	}
	for i := range p.groups {
		g := &p.groups[i]
		if !g.deletion || len(g.members) == 0 {
			continue
		}
		source := -1
		for j, role := range p.roles {
			if p.trash[j][g.state.Members[role]] {
				source = j
				break
			}
		}
		if source < 0 {
			g.freeze("The deletion can no longer be confirmed in Trash. Review the remaining copies in their vaults.")
			continue
		}
		for j, role := range p.roles {
			member := g.members[j]
			if member != nil && (g.state.Trashed[role] || g.state.TrashVersions[role] != member.exact) {
				g.freeze("A linked copy was edited, restored, or has no verified baseline. Review the item in its vaults.")
				break
			}
			if member == nil && g.state.Members[role] != "" && !g.state.Trashed[role] {
				g.freeze("A linked copy is unavailable. Review the item in its vaults.")
				break
			}
		}
		if g.blocked {
			continue
		}
		if g.state.Conflict {
			g.freeze("A linked copy already has an unresolved conflict. Review the item in its vaults.")
			continue
		}
		if !backupsEnabled {
			g.freeze("A verified backup is required before moving linked copies to Trash.")
			// Enabling backups should allow the next run to evaluate this plan again.
			g.state.Conflict = false
			continue
		}
		if !makeChanges {
			continue
		}
		sourceID := g.state.Members[p.roles[source]]
		if plan.sources[source] == nil {
			plan.sources[source] = make(map[string]bool)
		}
		plan.sources[source][sourceID] = true
		for j, name := range names {
			if member := g.members[j]; member != nil {
				plan.targets[j] = append(plan.targets[j], member.item)
				report.PlannedTrash++
				report.Actions = append(report.Actions, vault.Action{Action: "trash", Kind: "item", Name: vault.Text(member.item["name"]),
					FromEndpoint: names[source], ToEndpoint: name, SourceID: sourceID, DestinationID: vault.Text(member.item["id"]),
					Reason: "linked copy was moved to Trash"})
			}
		}
	}
	return plan
}

func (p *linkPlan) observeApplied(receiver int, items map[string]vault.Object, folders map[string]string) {
	if p.trash == nil {
		return
	}
	names := make(map[string]string, len(folders))
	for name, id := range folders {
		names[id] = name
	}
	p.observed[receiver] = make(map[string]linkedItem)
	for id, item := range items {
		if p.byItem[itemRef{receiver, id}] == 0 {
			continue
		}
		digest, err := vault.Fingerprint(item, names)
		if err != nil {
			continue
		}
		exact, err := vault.ExactFingerprint(item, digest)
		if err == nil {
			p.observed[receiver][id] = linkedItem{digest: digest, exact: exact}
		}
	}
}

func (p *linkPlan) rememberTrashBaselines() {
	if p.trash == nil {
		return
	}
	for i := range p.groups {
		g := &p.groups[i]
		if g.deletion || g.blocked {
			continue
		}
		verified := make(map[string]string, len(g.state.Members))
		for j, role := range p.roles {
			id := g.state.Members[role]
			if id == "" {
				continue
			}
			if item := p.observed[j][id]; item.digest == g.state.Baseline && item.exact != "" {
				verified[role] = item.exact
			}
		}
		if len(verified) == len(g.state.Members) {
			g.state.TrashVersions = verified
		}
	}
}

func (p *linkPlan) applyTrash(ctx context.Context, clients []vault.TrashClient, plan trashPlan, names []string, report *Report) error {
	// The source may have been restored while the pre-delete backup was running.
	for i, sources := range plan.sources {
		if len(sources) == 0 {
			continue
		}
		trash, err := clients[i].ListTrash(ctx, true)
		if err != nil {
			return fmt.Errorf("%s: %w", names[i], err)
		}
		for id := range sources {
			if !trash[id] {
				return errors.New("a source item is no longer in Trash; review the new preview")
			}
		}
	}
	for i, items := range plan.targets {
		if len(items) == 0 {
			continue
		}
		confirmed, err := clients[i].MoveToTrash(ctx, items)
		for _, id := range confirmed {
			if group := p.byItem[itemRef{i, id}]; group > 0 {
				p.groups[group-1].state.Trashed[p.roles[i]] = true
				report.TrashedItems++
			}
		}
		for j := range report.EndpointResults {
			if report.EndpointResults[j].Role == p.roles[i] {
				report.EndpointResults[j].Trashed += len(confirmed)
				report.EndpointResults[j].Failed = err != nil
				break
			}
		}
		if err := errors.Join(err, p.save()); err != nil {
			return fmt.Errorf("%s: %w", names[i], err)
		}
	}
	return nil
}

func carryAttachmentDigests(previous, current []vault.Object) {
	hashes := make(map[string]string, len(previous))
	for _, attachment := range previous {
		hashes[vault.Text(attachment["id"])] = vault.Text(attachment["sha256"])
	}
	for _, attachment := range current {
		if hash := hashes[vault.Text(attachment["id"])]; hash != "" {
			attachment["sha256"] = hash
		}
	}
}
