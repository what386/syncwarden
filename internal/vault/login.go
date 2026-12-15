package vault

import (
	"errors"
	"fmt"
	"strconv"
)

func Credentials(item Object) ([]any, error) {
	login := Obj(item["login"])
	if login == nil {
		return []any{}, nil
	}
	raw := login["fido2Credentials"]
	if raw == nil {
		return []any{}, nil
	}
	keys, ok := raw.([]any)
	if !ok {
		return nil, errors.New("passkeys must be an array")
	}
	out := []any{}
	seen := map[string]bool{}
	for index, value := range keys {
		key := Obj(value)
		if key == nil {
			return nil, fmt.Errorf("login.fido2Credentials[%d] must be an object; got %T", index, value)
		}
		key = Clone(key)
		for _, name := range []string{"credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "creationDate"} {
			if Text(key[name]) == "" {
				return nil, fmt.Errorf("login.fido2Credentials[%d].%s must be a nonempty string; passkey material is incomplete", index, name)
			}
		}
		id := Text(key["credentialId"])
		if seen[id] {
			return nil, fmt.Errorf("login.fido2Credentials[%d].credentialId=%q duplicates an earlier passkey", index, id)
		}
		seen[id] = true
		counter := Text(key["counter"])
		if counter == "" {
			if n, ok := Integer(key["counter"]); ok {
				counter = strconv.Itoa(n)
			}
		}
		n, err := strconv.ParseUint(counter, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("login.fido2Credentials[%d].counter must be an unsigned integer", index)
		}
		key["counter"] = strconv.FormatUint(n, 10)
		flag := key["discoverable"]
		if flag == nil {
			flag = "false"
		}
		if b, ok := flag.(bool); ok {
			flag = strconv.FormatBool(b)
		}
		if flag != "true" && flag != "false" {
			return nil, fmt.Errorf("login.fido2Credentials[%d].discoverable must be true or false", index)
		}
		key["discoverable"] = flag
		out = append(out, key)
	}
	return out, nil
}
func ComparableCredentials(item Object) ([]any, error) {
	keys, err := Credentials(item)
	if err != nil {
		return nil, err
	}
	for _, value := range keys {
		key := Obj(value)
		delete(key, "counter")
		delete(key, "creationDate")
		for k, v := range key {
			if empty(v) {
				delete(key, k)
			}
		}
	}
	sortObjects(keys)
	return keys, nil
}
func prepareLogin(data Object) (Object, error) {
	if err := validateStrings(data, []string{"username", "password", "totp"}); err != nil {
		return nil, err
	}
	if data["uris"] != nil {
		uris, ok := data["uris"].([]any)
		if !ok {
			return nil, errors.New("login URIs must be an array")
		}
		for index, uri := range uris {
			value := Obj(uri)
			if value == nil {
				return nil, fmt.Errorf("login.uris[%d] must be an object; got %T", index, uri)
			}
			if err := validateStrings(value, []string{"uri"}); err != nil {
				return nil, fmt.Errorf("login.uris[%d]: %w", index, err)
			}
		}
	}
	out := Clone(data)
	delete(out, "passwordRevisionDate")
	keys, err := Credentials(Object{"login": data})
	if err != nil {
		return nil, err
	}
	out["fido2Credentials"] = keys
	return out, nil
}
