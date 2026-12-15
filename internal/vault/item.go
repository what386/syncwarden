// Package vault handles personal item formats and additive synchronization plans.
package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

type Object map[string]any
type Folder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type AttachmentData struct {
	ItemID       string `json:"itemId"`
	AttachmentID string `json:"attachmentId"`
	Data         []byte `json:"data"`
}
type Vault struct {
	Encrypted      bool             `json:"encrypted"`
	Items          []Object         `json:"items"`
	Folders        []Folder         `json:"folders"`
	AttachmentData []AttachmentData `json:"attachment_data,omitempty"`
}

func Decode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return errors.New("invalid JSON response")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("invalid JSON response")
	}
	return nil
}
func Clone(item Object) Object {
	data, _ := json.Marshal(item)
	var out Object
	_ = Decode(data, &out)
	return out
}
func Text(value any) string { s, _ := value.(string); return s }
func Obj(value any) Object {
	switch v := value.(type) {
	case Object:
		return v
	case map[string]any:
		return Object(v)
	}
	return nil
}
func Integer(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case json.Number:
		n, e := v.Int64()
		return int(n), e == nil && int64(int(n)) == n
	case float64:
		n := int(v)
		return n, float64(n) == v
	}
	return 0, false
}
func Personal(item Object) bool { return item["organizationId"] == nil && item["deletedDate"] == nil }

// DescribeRecord identifies a vault entry without dumping its decrypted contents.
// Names and IDs are intentional diagnostics; other fields must be added explicitly.
func DescribeRecord(kind string, position int, record Object) string {
	return fmt.Sprintf("%s %d (name=%s, id=%s)", kind, position, fieldValue(record, "name"), fieldValue(record, "id"))
}

func fieldValue(record Object, field string) string {
	value, exists := record[field]
	if !exists {
		return "<missing>"
	}
	if value == nil {
		return "null"
	}
	switch v := value.(type) {
	case string:
		return fmt.Sprintf("%q", v)
	case int, json.Number, float64, bool:
		return fmt.Sprintf("%v", v)
	default:
		return fmt.Sprintf("<%T>", value)
	}
}

func typeField(item Object) (string, error) {
	kind, ok := Integer(item["type"])
	if !ok {
		return "", fmt.Errorf("type must be an integer; got %s", fieldValue(item, "type"))
	}
	field := map[int]string{1: "login", 2: "secureNote", 3: "card", 4: "identity", 5: "sshKey"}[kind]
	if field == "" {
		known := map[int]string{5: "SSH key", 6: "bank account", 7: "driver's license", 8: "passport"}
		name := known[kind]
		if name == "" {
			name = "unknown"
		}
		return "", fmt.Errorf("unsupported item type %d (%s); supported types: 1 (login), 2 (secure note), 3 (card), 4 (identity), 5 (SSH key)", kind, name)
	}
	return field, nil
}
func Validate(v Vault) error { return errors.Join(ValidationIssues(v)...) }

// ValidationIssues reports all independent inventory problems before any writes.
func ValidationIssues(v Vault) []error {
	issues := []error{}
	if v.Encrypted || v.Items == nil || v.Folders == nil {
		return []error{errors.New("vault must contain plaintext items and folders arrays")}
	}
	folders := map[string]int{}
	for i, f := range v.Folders {
		label := DescribeRecord("folder", i+1, Object{"id": f.ID, "name": f.Name})
		if f.ID == "" {
			issues = append(issues, fmt.Errorf("%s: ID must be a nonempty string", label))
		} else if first := folders[f.ID]; first != 0 {
			issues = append(issues, fmt.Errorf("%s: duplicate ID; first used by folder %d", label, first))
		} else {
			folders[f.ID] = i + 1
		}
		if f.Name == "" {
			issues = append(issues, fmt.Errorf("%s: empty name", label))
		}
	}
	ids := map[string]int{}
	for i, item := range v.Items {
		label := DescribeRecord("item", i+1, item)
		add := func(err error) {
			if err != nil {
				issues = append(issues, fmt.Errorf("%s: %w", label, err))
			}
		}
		id := Text(item["id"])
		if id == "" {
			add(errors.New("ID must be a nonempty string"))
		} else if first := ids[id]; first != 0 {
			add(fmt.Errorf("duplicate ID; first used by item %d", first))
		} else {
			ids[id] = i + 1
		}
		name, exists := item["name"]
		if !exists {
			add(errors.New("missing name field; check Bitwarden CLI compatibility"))
		} else if name == nil {
			add(errors.New("name is null; the Bitwarden CLI may have failed to decrypt it; check CLI version and compatibility"))
		} else if _, ok := name.(string); !ok {
			add(errors.New("name must be a string"))
		}
		if !Personal(item) {
			continue
		}
		if item["folderId"] != nil && folders[Text(item["folderId"])] == 0 {
			add(fmt.Errorf("folderId=%s does not match any folder in the inventory", fieldValue(item, "folderId")))
		}
		_, err := Payload(item)
		add(err)
		_, err = Attachments(item)
		add(err)
	}
	return issues
}

// VerifyItem compares persisted payloads without putting field values in errors.
func VerifyItem(expected, actual Object) error {
	want, err := Payload(expected)
	if err != nil {
		return err
	}
	got, err := Payload(actual)
	if err != nil {
		return fmt.Errorf("persisted item is invalid: %w", err)
	}
	for _, v := range []Object{want, got} {
		if Obj(v["login"]) != nil {
			keys, err := ComparableCredentials(v)
			if err != nil {
				return err
			}
			Obj(v["login"])["fido2Credentials"] = keys
		}
	}
	want = Obj(normalize(want))
	got = Obj(normalize(got))
	mismatches := []string{}
	fields := map[string]bool{}
	for key := range want {
		fields[key] = true
	}
	for key := range got {
		fields[key] = true
	}
	for key := range fields {
		if canonical(normalize(want[key])) != canonical(normalize(got[key])) {
			mismatches = append(mismatches, key)
		}
	}
	if Text(expected["folderId"]) != Text(actual["folderId"]) {
		mismatches = append(mismatches, "folderId")
	}
	if !Personal(actual) {
		mismatches = append(mismatches, "organizationId/deletedDate")
	}
	sort.Strings(mismatches)
	if len(mismatches) > 0 {
		return fmt.Errorf("server readback did not preserve fields: %s; inspect CLI/server compatibility before retrying", strings.Join(mismatches, ", "))
	}
	return nil
}

func Payload(item Object) (Object, error) {
	field, err := typeField(item)
	if err != nil {
		return nil, err
	}
	data := Obj(item[field])
	if data == nil {
		return nil, fmt.Errorf("%s must be an object for item type %s; got %T", field, fieldValue(item, "type"), item[field])
	}
	out := Object{}
	for _, key := range []string{"type", "name", "notes", "favorite", "reprompt", "fields"} {
		if value, ok := item[key]; ok {
			out[key] = value
		}
	}
	if _, ok := out["favorite"]; !ok {
		out["favorite"] = false
	}
	if _, ok := out["reprompt"]; !ok {
		out["reprompt"] = 0
	}
	out["organizationId"] = nil
	var prepared Object
	switch field {
	case "login":
		prepared, err = prepareLogin(data)
	case "card":
		prepared, err = prepareCard(data)
	case "identity":
		prepared, err = prepareIdentity(data)
	case "secureNote":
		prepared, err = prepareNote(data)
	case "sshKey":
		prepared, err = prepareSSHKey(data)
	}
	if err != nil {
		return nil, err
	}
	out[field] = prepared
	return Clone(out), nil
}

func prepareSSHKey(data Object) (Object, error) {
	if err := validateStrings(data, []string{"privateKey", "publicKey", "keyFingerprint"}); err != nil {
		return nil, fmt.Errorf("sshKey: %w", err)
	}
	if strings.TrimSpace(Text(data["privateKey"])) == "" {
		return nil, errors.New("sshKey.privateKey must be a nonempty string")
	}
	return Clone(data), nil
}

func prepareCard(data Object) (Object, error) {
	if err := validateStrings(data, []string{"cardholderName", "brand", "number", "expMonth", "expYear", "code"}); err != nil {
		return nil, err
	}
	return Clone(data), nil
}

func prepareIdentity(data Object) (Object, error) {
	if err := validateStrings(data, []string{"title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state", "postalCode", "country", "company", "email", "phone", "ssn", "username", "passportNumber", "licenseNumber"}); err != nil {
		return nil, err
	}
	return Clone(data), nil
}

func prepareNote(data Object) (Object, error) {
	kind, ok := Integer(data["type"])
	if !ok || kind != 0 {
		return nil, fmt.Errorf("unsupported secureNote.type=%s; supported subtype: 0 (generic)", fieldValue(data, "type"))
	}
	return Clone(data), nil
}

func validateStrings(data Object, keys []string) error {
	for _, key := range keys {
		if value := data[key]; value != nil {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("field %q must be a string or null; got %T", key, value)
			}
		}
	}
	return nil
}
func normalize(value any) any {
	switch v := value.(type) {
	case Object:
		out := Object{}
		for key, child := range v {
			if !empty(child) {
				out[key] = normalize(child)
			}
		}
		return out
	case map[string]any:
		return normalize(Object(v))
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = normalize(child)
		}
		return out
	}
	return value
}
func empty(value any) bool {
	if value == nil {
		return true
	}
	switch v := value.(type) {
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	}
	return false
}
func Fingerprint(item Object, folders map[string]string) (string, error) {
	data, err := Payload(item)
	if err != nil {
		return "", err
	}
	if name := folders[Text(item["folderId"])]; name != "" {
		data["folder"] = name
	}
	if login := Obj(data["login"]); login != nil {
		keys, err := ComparableCredentials(item)
		if err != nil {
			return "", err
		}
		login["fido2Credentials"] = keys
	}
	encoded, err := json.Marshal(normalize(data))
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(encoded)
	return hex.EncodeToString(hash[:]), nil
}
func Attachments(item Object) ([]Object, error) {
	value := item["attachments"]
	if value == nil {
		return nil, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, errors.New("attachments must be an array")
	}
	out := []Object{}
	ids := map[string]bool{}
	for index, value := range list {
		a := Obj(value)
		id := Text(a["id"])
		label := fmt.Sprintf("attachment %d (filename=%s, id=%s)", index+1, fieldValue(a, "fileName"), fieldValue(a, "id"))
		if a == nil {
			return nil, fmt.Errorf("%s: expected an object; got %T", label, value)
		}
		if id == "" {
			return nil, fmt.Errorf("%s: ID must be a nonempty string", label)
		}
		if ids[id] {
			return nil, fmt.Errorf("%s: duplicate ID", label)
		}
		ids[id] = true
		if _, err := SafeFilename(Text(a["fileName"])); err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		out = append(out, a)
	}
	return out, nil
}
func FolderNames(v Vault) map[string]string {
	out := map[string]string{}
	for _, f := range v.Folders {
		out[f.ID] = f.Name
	}
	return out
}
func canonical(value any) string { data, _ := json.Marshal(value); return string(data) }
func sortObjects(values []any) {
	sort.Slice(values, func(i, j int) bool { return canonical(values[i]) < canonical(values[j]) })
}
func CheckID(item Object) error {
	if Text(item["id"]) == "" {
		return fmt.Errorf("CLI creation response has invalid id=%s for name=%s; inspect destination before retrying", fieldValue(item, "id"), fieldValue(item, "name"))
	}
	return nil
}
