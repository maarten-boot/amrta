// SPDX-License-Identifier: MIT

package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"lukechampine.com/blake3"
)

func id(b byte) ID {
	var i ID
	for j := range i {
		i[j] = b + byte(j)
	}
	return i
}

type rec struct {
	id   ID
	t    Type
	blob []byte
}

func build(t *testing.T, k Kind, recs []rec) ([]byte, [32]byte, []Entry) {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewWriter(&buf, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if _, err := w.Add(r.id, r.t, r.blob); err != nil {
			t.Fatal(err)
		}
	}
	if int64(buf.Len()) > w.Size() {
		t.Fatal("size accounting")
	}
	name, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if int64(buf.Len()) != w.Size() {
		t.Fatalf("buffer %d bytes, Size %d", buf.Len(), w.Size())
	}
	return buf.Bytes(), name, w.Entries()
}

var sample = []rec{
	{id(1), TypeMeta, []byte("tree one")},
	{id(2), TypePlain, []byte{}},
	{id(3), TypeMeta, bytes.Repeat([]byte{0xAB}, 1000)},
}

// T-131: round trip, scan, name = BLAKE3 of file.
func TestRoundTrip(t *testing.T) {
	data, name, entries := build(t, KindMeta, sample)
	if want := blake3.Sum256(data); name != want {
		t.Fatal("name is not BLAKE3-256 of the pack")
	}
	ra := bytes.NewReader(data)
	for i, e := range entries {
		blob, err := ReadRecord(ra, e)
		if err != nil || !bytes.Equal(blob, sample[i].blob) {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	res, err := Scan(ra, int64(len(data)))
	if err != nil || res.Err != nil || !res.Sealed || res.Kind != KindMeta {
		t.Fatalf("scan: %v %+v", err, res)
	}
	if len(res.Entries) != len(entries) {
		t.Fatalf("scan found %d entries, want %d", len(res.Entries), len(entries))
	}
	for i := range entries {
		if res.Entries[i] != entries[i] {
			t.Fatalf("entry %d: %+v != %+v", i, res.Entries[i], entries[i])
		}
	}
	if res.GoodEnd != int64(len(data))-TrailerSize {
		t.Fatalf("GoodEnd %d", res.GoodEnd)
	}
	ddata, _, _ := build(t, KindData, []rec{{id(7), TypeChunk, []byte("chunk")}})
	if res, err := Scan(bytes.NewReader(ddata), int64(len(ddata))); err != nil || !res.Sealed || res.Kind != KindData {
		t.Fatalf("data pack scan: %v %+v", err, res)
	}
}

// T-131: every single bit flip is detected by Scan (or the header check).
func TestBitFlips(t *testing.T) {
	data, _, _ := build(t, KindMeta, sample[:2])
	for i := range len(data) * 8 {
		bad := bytes.Clone(data)
		bad[i/8] ^= 1 << (i % 8)
		res, err := Scan(bytes.NewReader(bad), int64(len(bad)))
		if err == nil && res.Err == nil && res.Sealed && len(res.Entries) == 2 {
			t.Fatalf("flip of bit %d (byte %d) not detected", i%8, i/8)
		}
	}
}

// T-131: a truncated pack (crash mid-write) is cut at the last good record.
func TestTruncated(t *testing.T) {
	data, _, entries := build(t, KindMeta, sample)
	end2 := int64(entries[2].Offset)
	end3 := int64(len(data)) - TrailerSize
	for _, c := range []struct{ cut, goodEnd int64 }{
		{int64(len(data)) - 1, end3}, // partial trailer: all records good
		{end3, end3},                 // no trailer
		{end2 + 10, end2},            // partial record
		{end2, end2},
	} {
		res, err := Scan(bytes.NewReader(data[:c.cut]), c.cut)
		if err != nil {
			t.Fatal(err)
		}
		if res.Sealed || res.Err == nil || res.GoodEnd != c.goodEnd {
			t.Fatalf("cut %d: %+v", c.cut, res)
		}
	}
	if _, err := Scan(bytes.NewReader(data[:4]), 4); !errors.Is(err, ErrFormat) {
		t.Fatalf("short header err = %v", err)
	}
}

func TestReadRecordErrors(t *testing.T) {
	data, _, entries := build(t, KindMeta, sample)
	ra := bytes.NewReader(data)
	e := entries[0]
	wrongID := e
	wrongID.ID = id(9)
	if _, err := ReadRecord(ra, wrongID); !errors.Is(err, ErrID) {
		t.Fatalf("wrong ID err = %v", err)
	}
	wrongType := e
	wrongType.Type = TypePlain
	if _, err := ReadRecord(ra, wrongType); !errors.Is(err, ErrFormat) {
		t.Fatalf("wrong type err = %v", err)
	}
	huge := e
	huge.Length = MaxBlob + 1
	if _, err := ReadRecord(ra, huge); !errors.Is(err, ErrFormat) {
		t.Fatalf("huge err = %v", err)
	}
	past := e
	past.Offset = uint32(len(data))
	if _, err := ReadRecord(ra, past); err == nil {
		t.Fatal("read past end accepted")
	}
	bad := bytes.Clone(data)
	bad[int(e.Offset)+RecordHeaderSize] ^= 1
	if _, err := ReadRecord(bytes.NewReader(bad), e); !errors.Is(err, ErrChecksum) {
		t.Fatalf("flipped blob err = %v", err)
	}
}

func TestWriterErrors(t *testing.T) {
	if _, err := NewWriter(&bytes.Buffer{}, 3); !errors.Is(err, ErrFormat) {
		t.Fatalf("bad kind err = %v", err)
	}
	w, _ := NewWriter(&bytes.Buffer{}, KindData)
	if _, err := w.Add(id(1), TypeMeta, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("meta record in data pack err = %v", err)
	}
	if _, err := w.Add(id(1), 0, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("type 0 err = %v", err)
	}
	if _, err := w.Add(id(1), TypeChunk, make([]byte, MaxBlob+1)); !errors.Is(err, ErrFull) {
		t.Fatalf("oversize blob err = %v", err)
	}
	if _, err := w.Add(id(1), TypeChunk, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if w.Len() != 1 || w.Kind() != KindData {
		t.Fatal("Len/Kind")
	}
	if _, err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Close(); !errors.Is(err, ErrFormat) {
		t.Fatalf("double close err = %v", err)
	}
	if _, err := w.Add(id(2), TypeChunk, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("add after close err = %v", err)
	}
	full, _ := NewWriter(&bytes.Buffer{}, KindData)
	full.size = MaxSize - RecordHeaderSize - TrailerSize
	if _, err := full.Add(id(1), TypeChunk, []byte("x")); !errors.Is(err, ErrFull) {
		t.Fatalf("pack size limit err = %v", err)
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("disk full")
	}
	f.n--
	return len(p), nil
}

func TestWriteFailure(t *testing.T) {
	w, err := NewWriter(&failWriter{}, KindData)
	if err != nil {
		t.Fatal(err) // buffered: header not yet flushed
	}
	if _, err := w.Close(); err == nil {
		t.Fatal("flush error not reported")
	}
}

func TestParseHeader(t *testing.T) {
	good := header(KindData)
	if k, err := ParseHeader(good[:]); err != nil || k != KindData {
		t.Fatal(err)
	}
	for i := range HeaderSize {
		b := good
		b[i] ^= 0x40
		if _, err := ParseHeader(b[:]); err == nil {
			t.Fatalf("header byte %d change accepted", i)
		}
	}
	if TypeChunk.Kind() != KindData || TypePlain.Kind() != KindMeta || Type(4).Valid() {
		t.Fatal("type mapping")
	}
}

// T-132: pack layout frozen. Do NOT update without a pack version bump.
func TestGolden(t *testing.T) {
	data, _, _ := build(t, KindMeta, sample)
	sum := sha256.Sum256(data)
	const want = "03866a10e40f2cb13a68de291ea57b830cb06da49399ca14eaa5d592f9c53096"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("pack golden = %s, want %s (%d bytes)", got, want, len(data))
	}
	ck := Checksum(id(1), TypeMeta, []byte("tree one"))
	const wantCk = "e961688488a43ba6fca1afaea1229a70"
	if got := hex.EncodeToString(ck[:]); got != wantCk {
		t.Errorf("checksum golden = %s", got)
	}
}

func FuzzScan(f *testing.F) {
	data, _, _ := build(&testing.T{}, KindMeta, sample)
	f.Add(data)
	f.Add(data[:len(data)-3])
	f.Fuzz(func(t *testing.T, b []byte) {
		res, err := Scan(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return
		}
		ra := bytes.NewReader(b)
		end := int64(HeaderSize)
		for _, e := range res.Entries {
			if int64(e.Offset) != end {
				t.Fatalf("entry at %d, want %d", e.Offset, end)
			}
			if _, err := ReadRecord(ra, e); err != nil {
				t.Fatalf("scanned entry unreadable: %v", err)
			}
			end += RecordHeaderSize + int64(e.Length)
		}
		if end != res.GoodEnd || (res.Sealed && res.Err != nil) || (res.Sealed && res.GoodEnd+TrailerSize != int64(len(b))) {
			t.Fatalf("inconsistent result %+v", res)
		}
	})
}
