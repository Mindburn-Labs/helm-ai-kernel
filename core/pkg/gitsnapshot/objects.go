package gitsnapshot

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// maxObjectBytes bounds one commit or tree.
	maxObjectBytes = 32 << 20
	// maxDeltas bounds how many deltas one object is put together from. Git
	// makes 50 unless told otherwise.
	maxDeltas = 512
	// maxUnpacked bounds what one object is put together from: its base, its
	// deltas and each step between them.
	maxUnpacked = 128 << 20
	// maxStores bounds how many object folders lend each other objects.
	maxStores = 16
)

var errDamaged = errors.New("the object is damaged")

// objectStore reads the objects of a repository: the loose ones, those in packs,
// and those of the repositories it borrows from.
type objectStore struct {
	folders []string
	packs   []*pack
	listed  bool
	// left is what the object being read may still unpack.
	left int
}

func openStore(common string) objectStore {
	store := objectStore{folders: []string{filepath.Join(common, "objects")}}
	for i := 0; i < len(store.folders) && i < maxStores; i++ {
		text, err := readText(filepath.Join(store.folders[i], "info", "alternates"), maxTextBytes)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(text, "\n") {
			if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !filepath.IsAbs(line) {
				line = filepath.Join(store.folders[i], line)
			}
			store.folders = append(store.folders, line)
		}
	}
	return store
}

// read returns an object, after checking that it is the one its name says.
func (s *objectStore) read(id string) (kind string, content []byte, err error) {
	if newHash(id) == nil {
		return "", nil, errors.New("not an object name")
	}
	s.left = maxUnpacked
	kind, content, err = s.find(id, 0)
	if err != nil {
		return "", nil, err
	}
	if objectName(id, kind, content) != id {
		return "", nil, errDamaged
	}
	return kind, content, nil
}

// unpacks takes the bytes from what the object being read may still unpack.
func (s *objectStore) unpacks(size uint64) bool {
	if size > uint64(s.left) { //nolint:gosec // G115: left never falls below zero.
		return false
	}
	s.left -= int(size) //nolint:gosec // G115: at most left.
	return true
}

func (s *objectStore) find(id string, deltas int) (kind string, content []byte, err error) {
	for _, folder := range s.folders {
		kind, content, err = readLoose(filepath.Join(folder, id[:2], id[2:]))
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			return kind, content, err
		}
	}
	if !s.listed {
		s.listed = true
		for _, folder := range s.folders {
			indexes, _ := filepath.Glob(filepath.Join(globEscape(folder), "pack", "*.idx"))
			for _, index := range indexes {
				s.packs = append(s.packs, &pack{index: index, size: len(id) / 2})
			}
		}
	}
	for _, p := range s.packs {
		if offset, ok := p.offset(id); ok {
			return p.read(s, offset, deltas)
		}
	}
	return "", nil, errNotFound
}

func globEscape(folder string) string {
	if filepath.Separator == '\\' {
		return folder
	}
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(folder)
}

// readLoose reads an object that has a file of its own.
func readLoose(file string) (kind string, content []byte, err error) {
	handle, err := os.Open(file) //nolint:gosec // G304: an object of the repository being looked at.
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = handle.Close() }()
	inflated, err := zlib.NewReader(bufio.NewReader(handle))
	if err != nil {
		return "", nil, errDamaged
	}
	reader := bufio.NewReader(io.LimitReader(inflated, maxObjectBytes+64))
	head, err := reader.ReadString(0)
	if err != nil {
		return "", nil, errDamaged
	}
	kind, length, _ := strings.Cut(strings.TrimSuffix(head, "\x00"), " ")
	size, err := strconv.Atoi(length)
	if err != nil || size < 0 || size > maxObjectBytes {
		return "", nil, errDamaged
	}
	content = make([]byte, size)
	if _, err := io.ReadFull(reader, content); err != nil {
		return "", nil, errDamaged
	}
	return kind, content, nil
}

// pack is a file that holds many objects, and the index that says where.
type pack struct {
	index  string
	size   int // of a digest
	opened bool
	idx    *os.File
	data   *os.File
	fanout [256]uint32
}

// open reads the fixed part of the index. The files stay open until the process
// ends, which for the hook is one call.
func (p *pack) open() bool {
	if p.opened {
		return p.data != nil
	}
	p.opened = true
	idx, err := os.Open(p.index)
	if err != nil {
		return false
	}
	head := make([]byte, 8+4*256)
	if _, err := idx.ReadAt(head, 0); err != nil || !bytes.Equal(head[:8], []byte("\xfftOc\x00\x00\x00\x02")) {
		_ = idx.Close()
		return false
	}
	data, err := os.Open(strings.TrimSuffix(p.index, ".idx") + ".pack")
	if err != nil {
		_ = idx.Close()
		return false
	}
	for i := range p.fanout {
		p.fanout[i] = binary.BigEndian.Uint32(head[8+4*i:])
	}
	p.idx, p.data = idx, data
	return true
}

// offset finds where in the pack an object begins.
func (p *pack) offset(id string) (int64, bool) {
	want, err := hex.DecodeString(id)
	if err != nil || len(want) != p.size || !p.open() {
		return 0, false
	}
	const names = 8 + 4*256
	low, high := 0, int(p.fanout[want[0]])
	if want[0] > 0 {
		low = int(p.fanout[want[0]-1])
	}
	total := int64(p.fanout[255])
	if low > high || int64(high) > total {
		return 0, false
	}
	name, failed := make([]byte, p.size), false
	found := low + sort.Search(high-low, func(i int) bool {
		if _, err := p.idx.ReadAt(name, names+int64(low+i)*int64(p.size)); err != nil {
			failed = true
			return true
		}
		return bytes.Compare(name, want) >= 0
	})
	if failed || found >= high {
		return 0, false
	}
	if _, err := p.idx.ReadAt(name, names+int64(found)*int64(p.size)); err != nil || !bytes.Equal(name, want) {
		return 0, false
	}
	offsets := names + total*int64(p.size) + 4*total // after the names and their checksums
	var four [4]byte
	if _, err := p.idx.ReadAt(four[:], offsets+4*int64(found)); err != nil {
		return 0, false
	}
	at := binary.BigEndian.Uint32(four[:])
	if at&(1<<31) == 0 {
		return int64(at), true
	}
	var eight [8]byte
	if _, err := p.idx.ReadAt(eight[:], offsets+4*total+8*int64(at&^(1<<31))); err != nil {
		return 0, false
	}
	wide := binary.BigEndian.Uint64(eight[:])
	return int64(wide), wide < 1<<62 //nolint:gosec // G115: bounded here.
}

// read returns the object at a place in the pack. Its digest is checked by the
// caller, once it is put together.
func (p *pack) read(store *objectStore, offset int64, deltas int) (kind string, content []byte, err error) {
	if deltas > maxDeltas {
		return "", nil, errDamaged
	}
	reader := bufio.NewReader(io.NewSectionReader(p.data, offset, 1<<62))
	first, err := reader.ReadByte()
	if err != nil {
		return "", nil, errDamaged
	}
	form, size := first>>4&7, uint64(first&15)
	for shift := 4; first&0x80 != 0; shift += 7 {
		if first, err = reader.ReadByte(); err != nil || shift > 56 {
			return "", nil, errDamaged
		}
		size |= uint64(first&0x7f) << shift
	}
	if size > maxObjectBytes || !store.unpacks(size) {
		return "", nil, fmt.Errorf("the object has %d bytes, more than is read", size)
	}
	var base func() (string, []byte, error)
	switch form {
	case 1, 2, 3, 4:
		kind = []string{"commit", "tree", "blob", "tag"}[form-1]
	case 6: // a delta against an object further up in the pack
		back, err := offsetBack(reader)
		if err != nil || back <= 0 || back > offset {
			return "", nil, errDamaged
		}
		base = func() (string, []byte, error) { return p.read(store, offset-back, deltas+1) }
	case 7: // a delta against an object named in full
		name := make([]byte, p.size)
		if _, err := io.ReadFull(reader, name); err != nil {
			return "", nil, errDamaged
		}
		base = func() (string, []byte, error) { return store.find(hex.EncodeToString(name), deltas+1) }
	default:
		return "", nil, errDamaged
	}
	inflated, err := zlib.NewReader(reader)
	if err != nil {
		return "", nil, errDamaged
	}
	content = make([]byte, size)
	if _, err := io.ReadFull(inflated, content); err != nil {
		return "", nil, errDamaged
	}
	if base == nil {
		return kind, content, nil
	}
	kind, from, err := base()
	if err != nil {
		return "", nil, err
	}
	if _, size, _, ok := deltaSizes(content); !ok || !store.unpacks(size) {
		return "", nil, errDamaged
	}
	content, err = applyDelta(from, content)
	return kind, content, err
}

// offsetBack reads how far back the base of a delta is.
func offsetBack(reader io.ByteReader) (int64, error) {
	next, err := reader.ReadByte()
	if err != nil {
		return 0, err
	}
	back := int64(next & 0x7f)
	for next&0x80 != 0 {
		if next, err = reader.ReadByte(); err != nil || back > 1<<54 {
			return 0, errDamaged
		}
		back = (back+1)<<7 | int64(next&0x7f)
	}
	return back, nil
}

// deltaSizes reads what a delta begins with: the sizes of its base and of what
// it makes.
func deltaSizes(delta []byte) (from, size uint64, rest []byte, ok bool) {
	from, n := binary.Uvarint(delta)
	if n <= 0 {
		return 0, 0, nil, false
	}
	size, m := binary.Uvarint(delta[n:])
	if m <= 0 {
		return 0, 0, nil, false
	}
	return from, size, delta[n+m:], true
}

// applyDelta builds an object from its base and what changed.
func applyDelta(base, delta []byte) ([]byte, error) {
	from, size, delta, ok := deltaSizes(delta)
	if !ok || from != uint64(len(base)) || size > maxObjectBytes {
		return nil, errDamaged
	}
	out := make([]byte, 0, size)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		if op == 0 {
			return nil, errDamaged
		}
		if op&0x80 == 0 { // bytes of its own
			if int(op) > len(delta) {
				return nil, errDamaged
			}
			out, delta = append(out, delta[:op]...), delta[op:]
			continue
		}
		var start, count int
		for bit := range 7 {
			if op&(1<<bit) == 0 {
				continue
			}
			if len(delta) == 0 {
				return nil, errDamaged
			}
			if bit < 4 {
				start |= int(delta[0]) << (8 * bit)
			} else {
				count |= int(delta[0]) << (8 * (bit - 4))
			}
			delta = delta[1:]
		}
		if count == 0 {
			count = 1 << 16
		}
		if start < 0 || start > len(base) || count > len(base)-start || uint64(len(out)+count) > size {
			return nil, errDamaged
		}
		out = append(out, base[start:start+count]...)
	}
	if uint64(len(out)) != size {
		return nil, errDamaged
	}
	return out, nil
}
