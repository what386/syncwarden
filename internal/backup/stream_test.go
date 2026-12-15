package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/vault"
)

func TestStreamingAttachmentRoundTripAndFrames(t *testing.T) {
	root := t.TempDir()
	blob := make([]byte, 3*chunkSize+121)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(root, "staged")
	if err := os.WriteFile(staged, blob, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(blob)
	v := validVault()
	v.Items[0]["attachments"] = []any{vault.Object{"id": "binary", "fileName": "binary.dat", "sha256": hex.EncodeToString(digest[:])}}
	path, err := WriteFiles(v, vault.Files{{ItemID: "item", AttachmentID: "binary"}: staged}, root, "password", roleA, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte(streamMagic)) {
		t.Fatal("not a streaming archive")
	}
	recovered, err := Read(path, "password")
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered.AttachmentData) != 1 || !bytes.Equal(blob, recovered.AttachmentData[0].Data) {
		t.Fatal("streamed bytes changed")
	}
	if err := Verify(path, "password"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	headerSize := len(streamMagic) + 20
	frames := [][]byte{}
	for pos := headerSize; pos < len(data); {
		size := int(binary.BigEndian.Uint32(data[pos+1 : pos+5]))
		end := pos + 5 + size
		frames = append(frames, data[pos:end])
		pos = end
	}
	if len(frames) < 4 {
		t.Fatal("fixture did not span frames")
	}
	cases := map[string][]byte{}
	cases["missing-final"] = data[:len(data)-len(frames[len(frames)-1])]
	cases["truncated"] = data[:len(data)-1]
	cases["trailing"] = append(append([]byte{}, data...), 0)
	corrupt := append([]byte{}, data...)
	corrupt[headerSize+8] ^= 1
	cases["tampered"] = corrupt
	reordered := append([]byte{}, data[:headerSize]...)
	reordered = append(reordered, frames[1]...)
	reordered = append(reordered, frames[0]...)
	for _, frame := range frames[2:] {
		reordered = append(reordered, frame...)
	}
	cases["reordered"] = reordered
	duplicated := append([]byte{}, data[:headerSize]...)
	duplicated = append(duplicated, frames[0]...)
	duplicated = append(duplicated, data[headerSize:]...)
	cases["duplicated"] = duplicated
	oversized := append([]byte{}, data...)
	binary.BigEndian.PutUint32(oversized[headerSize+1:headerSize+5], ^uint32(0))
	cases["oversized-frame"] = oversized
	for name, changed := range cases {
		t.Run(name, func(t *testing.T) {
			bad := filepath.Join(root, name)
			if err := os.WriteFile(bad, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if err := Verify(bad, "password"); err == nil {
				t.Fatal("invalid archive verified")
			}
			if _, err := Read(bad, "password"); err == nil {
				t.Fatal("invalid archive decoded")
			}
		})
	}
	if err := Recover(path, "password", filepath.Join(root, "recovered.json"), filepath.Join(root, "recovered-files")); err != nil {
		t.Fatal(err)
	}
}
func TestStreamingBackupRejectsMissingOrChangedBytes(t *testing.T) {
	root := t.TempDir()
	v := validVault()
	v.Items[0]["attachments"] = []any{vault.Object{"id": "file", "fileName": "name", "sha256": strings.Repeat("0", 64)}}
	files := vault.Files{}
	if _, err := WriteFiles(v, files, root, "password", roleA, time.Now()); err == nil {
		t.Fatal("missing bytes accepted")
	}
	path := filepath.Join(root, "changed")
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	files[vault.FileKey{ItemID: "item", AttachmentID: "file"}] = path
	if _, err := WriteFiles(v, files, root, "password", roleA, time.Now()); err == nil {
		t.Fatal("changed bytes accepted")
	}
	published, _ := filepath.Glob(filepath.Join(root, "*.swb"))
	temporary, _ := filepath.Glob(filepath.Join(root, ".archive-*"))
	if len(published) != 0 || len(temporary) != 0 {
		t.Fatal("failed backup left published or temporary archive")
	}
	if err := Verify("testdata/python-v1.swb", "test-backup-password"); err != nil {
		t.Fatal(err)
	}
}
