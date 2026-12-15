package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
)

type endpointCard struct {
	ID, Name, Placeholder      string
	Server, Certificate        string
	Inputs                     []input
	Modified, CredentialsSaved bool
}

type EndpointsPage struct {
	Revision string
	Cards    []endpointCard
	Blank    endpointCard
	Saved    bool
	Draft    bool
}

func (file SettingsFile) endpointTables() []map[string]any {
	if items, ok := file.tables["endpoints"].([]any); ok {
		tables := make([]map[string]any, max(2, len(items)))
		for i, item := range items {
			tables[i] = item.(map[string]any)
		}
		for i := len(items); i < len(tables); i++ {
			tables[i] = make(map[string]any)
		}
		return tables
	}
	return []map[string]any{{"server": "https://vault.bitwarden.com"}, {}}
}

func (file SettingsFile) endpointCard(id, placeholder string, table map[string]any) endpointCard {
	name, _ := table["name"].(string)
	card := endpointCard{ID: id, Name: name, Placeholder: placeholder,
		Inputs: file.inputs("endpoint."+id, endpointFields, table), CredentialsSaved: savedEndpointCredentials(table)}
	for _, field := range card.Inputs {
		switch field.Key {
		case "server":
			card.Server = field.Value
		case "ca_cert":
			card.Certificate = "System certificates"
			for _, option := range field.Options {
				if option.Value == field.Value {
					card.Certificate = option.Name
					break
				}
			}
		}
	}
	return card
}

func savedEndpointCredentials(table map[string]any) bool {
	return table["client_id"] != nil && table["client_id"] != "" &&
		table["client_secret"] != nil && table["client_secret"] != "" &&
		table["password"] != nil && table["password"] != ""
}

func (file SettingsFile) Endpoints() EndpointsPage {
	page := EndpointsPage{Revision: file.revision, Blank: file.endpointCard("__id__", "__label__", nil)}
	for i, table := range file.endpointTables() {
		page.Cards = append(page.Cards, file.endpointCard(strconv.Itoa(i+1), fmt.Sprintf("Endpoint %d", i+1), table))
	}
	return page
}

func (file SettingsFile) ConnectionEndpoint(values url.Values) (Endpoint, error) {
	if values.Get("revision") != file.revision {
		return Endpoint{}, errors.New("Settings changed since you opened this page. Reload Endpoints and try again.")
	}
	id := values.Get("endpoint")
	index, err := strconv.Atoi(id)
	if err != nil || index < 1 || id != strconv.Itoa(index) {
		return Endpoint{}, errors.New("Invalid endpoint.")
	}
	label := fmt.Sprintf("Endpoint %d", index)
	table, err := file.editEndpointAccount(values, id, index, label, file.endpointTables())
	if err != nil {
		return Endpoint{}, err
	}
	data, err := json.Marshal(table)
	if err != nil {
		return Endpoint{}, errors.New("Could not read the endpoint fields.")
	}
	var raw rawAccount
	if err := json.Unmarshal(data, &raw); err != nil {
		return Endpoint{}, errors.New("Could not read the endpoint fields.")
	}
	a, err := account(raw, label, filepath.Dir(file.path))
	return Endpoint{Name: label, Account: a}, err
}

func (file SettingsFile) editEndpointAccount(values url.Values, id string, index int, label string, old []map[string]any) (map[string]any, error) {
	table := make(map[string]any)
	if index <= len(old) {
		table = maps.Clone(old[index-1])
	}
	err := file.editInputs(values, "endpoint."+id, label, endpointFields, table)
	return table, err
}

func (file *SettingsFile) EditEndpoints(values url.Values) (EndpointsPage, error) {
	if values.Get("revision") != file.revision {
		return file.Endpoints(), errors.New("Settings changed since you opened this page. Review the current values and try again.")
	}
	ids := values["endpoint"]
	if len(ids) < 2 {
		return file.Endpoints(), errEndpointsRequired
	}
	old := file.endpointTables()
	page := EndpointsPage{
		Revision: file.revision,
		Blank:    file.endpointCard("__id__", "__label__", nil),
		Draft:    len(ids) != len(old),
	}
	tables := make([]any, 0, len(ids))
	seen := make(map[int]bool)
	var editErr error
	for i, id := range ids {
		index, err := strconv.Atoi(id)
		if err != nil || index < 1 || id != strconv.Itoa(index) || seen[index] {
			return file.Endpoints(), errors.New("Invalid endpoint list.")
		}
		seen[index] = true
		prefix := "endpoint." + id
		name := strings.TrimSpace(values.Get(prefix + ".name"))
		label := fmt.Sprintf("Endpoint %d", i+1)
		table, err := file.editEndpointAccount(values, id, index, label, old)
		if name != "" {
			table["name"] = name
		} else {
			delete(table, "name")
		}
		card := file.endpointCard(id, label, table)
		card.Modified = index > len(old) || !reflect.DeepEqual(table, old[index-1])
		page.Draft = page.Draft || card.Modified
		// A failed save must not imply that newly entered credentials were stored.
		for j := range card.Inputs {
			if card.Inputs[j].Type == "password" {
				card.Inputs[j].Saved = index <= len(old) && old[index-1][card.Inputs[j].Key] != nil
			}
		}
		card.CredentialsSaved = index <= len(old) && savedEndpointCredentials(old[index-1])
		page.Cards = append(page.Cards, card)
		if err != nil && editErr == nil {
			editErr = err
		}
		tables = append(tables, table)
	}
	if editErr != nil {
		return page, editErr
	}
	file.tables["endpoints"] = tables
	file.editingEndpoints = true
	return page, nil
}
