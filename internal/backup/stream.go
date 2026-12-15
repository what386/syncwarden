package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

const streamMagic = "SYNCWARDEN\x02"
const chunkSize = 64 * 1024

// Each archive has a fresh salt/key and nonce prefix. The monotonically increasing
// counter is never reused under that key. Every frame authenticates its header,
// size, and final flag; an authenticated empty final frame detects truncation.
type frameWriter struct {
	out     io.Writer
	aead    cipher.AEAD
	header  []byte
	counter uint64
	buffer  []byte
}

func frameNonce(header []byte, counter uint64) []byte {
	nonce := make([]byte, 12)
	copy(nonce, header[len(header)-4:])
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return nonce
}
func (w *frameWriter) frame(final bool) error {
	if w.counter == ^uint64(0) {
		return errors.New("backup frame counter exhausted")
	}
	prefix := make([]byte, 5)
	if final {
		prefix[0] = 1
	}
	binary.BigEndian.PutUint32(prefix[1:], uint32(len(w.buffer)+w.aead.Overhead()))
	aad := append(append([]byte{}, w.header...), prefix...)
	ciphertext := w.aead.Seal(nil, frameNonce(w.header, w.counter), w.buffer, aad)
	if _, err := w.out.Write(prefix); err != nil {
		return err
	}
	if _, err := w.out.Write(ciphertext); err != nil {
		return err
	}
	w.counter++
	w.buffer = w.buffer[:0]
	return nil
}
func (w *frameWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(chunkSize-len(w.buffer), len(p))
		w.buffer = append(w.buffer, p[:n]...)
		p = p[n:]
		total += n
		if len(w.buffer) == chunkSize {
			if err := w.frame(false); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}
func (w *frameWriter) Close() error {
	if len(w.buffer) > 0 {
		if err := w.frame(false); err != nil {
			return err
		}
	}
	return w.frame(true)
}

type frameReader struct {
	in      io.Reader
	aead    cipher.AEAD
	header  []byte
	counter uint64
	buffer  []byte
	done    bool
}

func (r *frameReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.buffer) > 0 {
		n := copy(p, r.buffer)
		r.buffer = r.buffer[n:]
		return n, nil
	}
	if r.done {
		return 0, io.EOF
	}
	prefix := make([]byte, 5)
	if _, err := io.ReadFull(r.in, prefix); err != nil {
		return 0, fmt.Errorf("truncated backup frame: %w", err)
	}
	size := binary.BigEndian.Uint32(prefix[1:])
	final := prefix[0] == 1
	if prefix[0] > 1 || size < uint32(r.aead.Overhead()) || size > chunkSize+uint32(r.aead.Overhead()) || final && size != uint32(r.aead.Overhead()) || !final && size == uint32(r.aead.Overhead()) {
		return 0, errors.New("invalid backup frame size or final flag")
	}
	ciphertext := make([]byte, size)
	if _, err := io.ReadFull(r.in, ciphertext); err != nil {
		return 0, fmt.Errorf("truncated backup ciphertext: %w", err)
	}
	aad := append(append([]byte{}, r.header...), prefix...)
	plain, err := r.aead.Open(nil, frameNonce(r.header, r.counter), ciphertext, aad)
	if err != nil {
		return 0, errors.New("incorrect backup password or damaged archive frame")
	}
	if r.counter == ^uint64(0) {
		return 0, errors.New("backup frame counter exhausted")
	}
	r.counter++
	if final {
		var extra [1]byte
		n, err := r.in.Read(extra[:])
		if n != 0 || err != io.EOF {
			return 0, errors.New("unexpected data after final backup frame")
		}
		r.done = true
		return 0, io.EOF
	}
	r.buffer = plain
	return r.Read(p)
}

type payloadReader struct {
	io.Reader
	gzip *gzip.Reader
	file *os.File
}

func (r *payloadReader) Close() error { return errors.Join(r.gzip.Close(), r.file.Close()) }
func openPayload(path, password string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open backup %q: %w", path, err)
	}
	return readPayload(f, password)
}

func readPayload(f *os.File, password string) (io.ReadCloser, error) {
	path := f.Name()
	fail := func(err error) (io.ReadCloser, error) { f.Close(); return nil, fmt.Errorf("backup %q: %w", path, err) }
	header := make([]byte, len(magic))
	if _, err := io.ReadFull(f, header); err != nil {
		return fail(fmt.Errorf("read archive header: %w", err))
	}
	var decrypted io.Reader
	switch string(header) {
	case streamMagic:
		rest := make([]byte, 20)
		if _, err := io.ReadFull(f, rest); err != nil {
			return fail(fmt.Errorf("read archive salt/nonce: %w", err))
		}
		header = append(header, rest...)
		aead, err := crypt(password, rest[:16])
		if err != nil {
			return fail(err)
		}
		decrypted = &frameReader{in: f, aead: aead, header: header}
	case magic:
		// v1 uses a single GCM message; retain its original reader for Python archives.
		data, err := io.ReadAll(f)
		if err != nil {
			return fail(err)
		}
		if len(data) < 44 {
			return fail(errors.New("invalid legacy backup header"))
		}
		aead, err := crypt(password, data[:16])
		if err != nil {
			return fail(err)
		}
		aad := append(append([]byte{}, header...), data[:28]...)
		compressed, err := aead.Open(nil, data[16:28], data[28:], aad)
		if err != nil {
			return fail(errors.New("incorrect backup password or damaged archive"))
		}
		decrypted = bytes.NewReader(compressed)
	default:
		return fail(errors.New("invalid Syncwarden backup format or unsupported version"))
	}
	gz, err := gzip.NewReader(decrypted)
	if err != nil {
		return fail(fmt.Errorf("open compressed payload: %w", err))
	}
	return &payloadReader{Reader: gz, gzip: gz, file: f}, nil
}

// Verify authenticates every frame and the gzip checksum, without materializing JSON
// or base64 attachment bytes. It also supports original v1 archives.
func Verify(path, password string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open backup %q: %w", path, err)
	}
	return VerifyFile(f, password)
}

// VerifyFile authenticates the opened archive and closes it.
func VerifyFile(f *os.File, password string) error {
	reader, err := readPayload(f, password)
	if err != nil {
		return err
	}
	defer reader.Close()
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return fmt.Errorf("verify backup %q: %w", f.Name(), err)
	}
	return nil
}
func Read(path, password string) (vault.Vault, error) {
	f, err := os.Open(path)
	if err != nil {
		return vault.Vault{}, fmt.Errorf("open backup %q: %w", path, err)
	}
	return ReadFile(f, password)
}

// ReadFile authenticates and decodes the opened archive, then closes it.
func ReadFile(f *os.File, password string) (vault.Vault, error) {
	var v vault.Vault
	path := f.Name()
	reader, err := readPayload(f, password)
	if err != nil {
		return v, err
	}
	defer reader.Close()
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	if err := decoder.Decode(&v); err != nil {
		return v, fmt.Errorf("decode backup %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			err = errors.New("trailing JSON data")
		}
		return v, fmt.Errorf("finish backup %q: %w", path, err)
	}
	if v.Items == nil || v.Folders == nil || v.Encrypted {
		return v, fmt.Errorf("backup %q: invalid plaintext inventory", path)
	}
	return v, nil
}

func Write(v vault.Vault, directory, password, role string, now time.Time) (string, error) {
	archive, err := writeArchive(directory, directory, password, role, now, func(w io.Writer) error { return encodeInventory(w, v, nil) })
	return archive.Path, err
}

// WriteFiles streams staged attachments into the archive. No plaintext archive or
// second copy of all attachment bytes is held on disk or in memory.
func WriteFiles(v vault.Vault, files vault.Files, directory, password, role string, now time.Time) (string, error) {
	archive, err := WriteVerifiedFiles(v, files, directory, directory, password, role, now)
	return archive.Path, err
}

// WriteVerifiedFiles returns the file metadata from the archive verified before publication.
func WriteVerifiedFiles(v vault.Vault, files vault.Files, directory, staging, password, role string, now time.Time) (Record, error) {
	return writeArchive(directory, staging, password, role, now, func(w io.Writer) error { return encodeInventory(w, v, files) })
}

func writeArchive(directory, staging, password, role string, now time.Time, encode func(io.Writer) error) (Record, error) {
	if !rolePattern.MatchString(role) {
		return Record{}, errors.New("invalid backup role")
	}
	if err := os.MkdirAll(staging, 0700); err != nil {
		return Record{}, fmt.Errorf("create backup staging directory: %w", err)
	}
	salt, prefix, id := make([]byte, 16), make([]byte, 4), make([]byte, 16)
	for _, b := range [][]byte{salt, prefix, id} {
		if _, err := rand.Read(b); err != nil {
			return Record{}, err
		}
	}
	stamp := now.UTC().Format("20060102T150405") + fmt.Sprintf("%06dZ", now.Nanosecond()/1000)
	path := filepath.Join(directory, "bw_export_"+role+"_"+stamp+"_"+hex.EncodeToString(id)+".swb")
	f, err := os.CreateTemp(staging, ".archive-*")
	if err != nil {
		return Record{}, fmt.Errorf("create backup %q: %w", path, err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	header := append(append([]byte(streamMagic), salt...), prefix...)
	encrypted := sha256.New()
	output := io.MultiWriter(f, encrypted)
	if _, err := output.Write(header); err != nil {
		return Record{}, err
	}
	aead, err := crypt(password, salt)
	if err != nil {
		return Record{}, err
	}
	framed := &frameWriter{out: output, aead: aead, header: header, buffer: make([]byte, 0, chunkSize)}
	gz := gzip.NewWriter(framed)
	expected := sha256.New()
	if err := encode(io.MultiWriter(gz, expected)); err != nil {
		return Record{}, fmt.Errorf("encode %s backup: %w", role, err)
	}
	if err := gz.Close(); err != nil {
		return Record{}, err
	}
	if err := framed.Close(); err != nil {
		return Record{}, err
	}
	if err := f.Sync(); err != nil {
		return Record{}, fmt.Errorf("flush backup %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return Record{}, err
	}
	check, err := openPayload(f.Name(), password)
	if err != nil {
		return Record{}, err
	}
	actual := sha256.New()
	_, copyErr := io.Copy(actual, check)
	closeErr := check.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return Record{}, fmt.Errorf("verify %s backup: %w", role, err)
	}
	if !bytes.Equal(expected.Sum(nil), actual.Sum(nil)) {
		return Record{}, fmt.Errorf("verify %s backup: plaintext digest mismatch", role)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return Record{}, fmt.Errorf("create backup directory %q: %w", directory, err)
	}
	if err := publishArchive(f.Name(), path, encrypted.Sum(nil)); err != nil {
		return Record{}, fmt.Errorf("publish backup %q: %w", path, err)
	}
	if err := storage.SyncParent(path); err != nil {
		return Record{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return Record{}, err
	}
	return Record{Path: path, Role: role, Created: now.UTC(), Size: info.Size(), Modified: info.ModTime()}, nil
}

func publishArchive(staged, path string, digest []byte) error {
	err := os.Rename(staged, path)
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	return copyArchive(staged, path, digest)
}

func copyArchive(staged, path string, digest []byte) error {
	// A separate backup volume needs a temporary file on that volume to
	// publish the completed archive atomically.
	input, err := os.Open(staged)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.CreateTemp(filepath.Dir(path), ".archive-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	defer output.Close()
	actual := sha256.New()
	if _, err := io.Copy(io.MultiWriter(output, actual), input); err != nil {
		return err
	}
	if !bytes.Equal(actual.Sum(nil), digest) {
		return errors.New("archive transfer digest mismatch")
	}
	if err := output.Sync(); err != nil {
		return err
	}
	if err := output.Close(); err != nil {
		return err
	}
	return os.Rename(output.Name(), path)
}
func encodeInventory(w io.Writer, v vault.Vault, files vault.Files) error {
	entries := v.AttachmentData
	v.AttachmentData = nil
	metadata, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := w.Write(metadata[:len(metadata)-1]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `,"attachment_data":[`); err != nil {
		return err
	}
	first := true
	start := func() error {
		if !first {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		first = false
		return nil
	}
	if files == nil {
		for _, entry := range entries {
			if err := start(); err != nil {
				return err
			}
			if err := json.NewEncoder(w).Encode(entry); err != nil {
				return err
			}
		}
	} else {
		for _, item := range v.Items {
			attachments, err := vault.Attachments(item)
			if err != nil {
				return err
			}
			for _, a := range attachments {
				key := vault.FileKey{ItemID: vault.Text(item["id"]), AttachmentID: vault.Text(a["id"])}
				path := files[key]
				if path == "" {
					return fmt.Errorf("missing staged bytes for item %q attachment %q", key.ItemID, key.AttachmentID)
				}
				if err := start(); err != nil {
					return err
				}
				ids, _ := json.Marshal(map[string]string{"itemId": key.ItemID, "attachmentId": key.AttachmentID})
				if _, err := w.Write(ids[:len(ids)-1]); err != nil {
					return err
				}
				if _, err := io.WriteString(w, `,"data":"`); err != nil {
					return err
				}
				f, err := os.Open(path)
				if err != nil {
					return fmt.Errorf("open staged attachment %q: %w", path, err)
				}
				h := sha256.New()
				b64 := base64.NewEncoder(base64.StdEncoding, w)
				_, copyErr := io.Copy(b64, io.TeeReader(f, h))
				err = errors.Join(copyErr, b64.Close(), f.Close())
				if err != nil {
					return err
				}
				if hex.EncodeToString(h.Sum(nil)) != vault.Text(a["sha256"]) {
					return fmt.Errorf("item %q attachment %q changed during backup", key.ItemID, key.AttachmentID)
				}
				if _, err := io.WriteString(w, `"}`); err != nil {
					return err
				}
			}
		}
	}
	_, err = io.WriteString(w, `]}`)
	return err
}
