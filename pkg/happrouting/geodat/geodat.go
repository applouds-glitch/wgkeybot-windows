// wgkeybot (not upstream).

// Package geodat reads and cuts Xray's geo files (geoip.dat, geosite.dat)
// without a protobuf library: which codes a file holds, and a copy with only
// some of them (Happ's UseChunkFiles).
//
// Port of ui/src/main/java/com/wireguard/android/xray/GeoDat.kt (2026-12-13;
// see package happrouting for why iOS has it in Go). Behaviour is the Kotlin
// one; its comments follow, re-checked against the Xray-core module in go.mod.
//
// The format (Xray-core common/geodata/geodat.proto): GeoSiteList { repeated
// GeoSite entry = 1; }, GeoSite { string code = 1; repeated Domain domain = 2;
// }, and the same shape for GeoIPList/GeoIP. Only the top level and each
// entry's code are read; a kept entry is copied byte for byte, so Xray
// decodes exactly what it would have found in the full file — domains,
// attributes (geosite:google@cn is filtered by Xray after it loads the GOOGLE
// entry, so the whole entry is kept) and all.
//
// Codes are matched the way Xray's loader matches them (geodat_loader.go
// seek): the rule's code upper-cased (rule_parser.go, by the caller) against
// the entry's code bytes as they are, which must be the entry's first field
// with a one-byte length. An entry Xray could not find (code elsewhere, 128
// bytes or longer, another case) does not count as present. Xray stops at the
// first entry of a code, so only that one is kept.
//
// Streaming: memory is one 64 KiB buffer and the codes, whatever the size of
// an entry. Never panics for the file's content: a varint past 64 bits, a
// length past the end, a wire type Xray's own reader would misread, or an I/O
// error is a failed Outcome, and the caller keeps the full file. A Detail
// names the problem and its offset, never file content or a path.
package geodat

import (
	"errors"
	"fmt"
	"io"
)

// MaxCodeBytes is the longest code Xray's seek can match: its length must fit
// one byte of varint.
const MaxCodeBytes = 127

// MaxEntryBytes: no entry is larger than the download cap (64 MiB).
const MaxEntryBytes = 64 << 20

// BufferSize is the read buffer, the Kotlin reader's 64 KiB.
const BufferSize = 64 * 1024

// Outcome is what a pass over a file came to.
type Outcome struct {
	// OK is false when the file is not one to cut; Detail says why.
	OK bool
	// Found are the wanted codes the file has, in file order.
	Found []string
	// Entries is the number of top-level field-1 entries read.
	Entries int
	// Written is the number of bytes copied out.
	Written int64
	// Detail names the problem of a failed pass (offsets only).
	Detail string
}

type malformed struct{ msg string }

func (m *malformed) Error() string { return m.msg }

func fail(format string, args ...any) error { return &malformed{fmt.Sprintf(format, args...)} }

// Cut reads r (size bytes, the file's length) and, when w is not nil, writes
// the entries whose code is in wanted to it, in file order, each
// byte-identical to the original (field header included). The output is a
// valid list of the same type; with nothing wanted found it is empty. A write
// error fails the pass like a read error.
func Cut(r io.Reader, size int64, wanted map[string]bool, w io.Writer) Outcome {
	rd := &reader{in: r, buf: make([]byte, BufferSize)}
	var found []string
	seen := map[string]bool{}
	entries := 0
	var written int64
	header := make([]byte, 0, 20)
	prefix := make([]byte, 0, 2+MaxCodeBytes)
	out := &sink{w: w}
	err := func() error {
		for {
			end, err := rd.atEnd()
			if err != nil {
				return err
			}
			if end {
				return nil
			}
			at := rd.offset
			header = header[:0]
			tag, err := rd.varint(&header)
			if err != nil {
				return err
			}
			// Xray reads the tag as one byte and every field as
			// length-delimited (seek); anything else would derail it, so the
			// file is not one to cut.
			if len(header) != 1 || tag&7 != 2 || tag>>3 == 0 {
				return fail("a top-level field Xray cannot step over at %d", at)
			}
			n, err := rd.varint(&header)
			if err != nil {
				return err
			}
			if n >= 1<<63 || int64(n) > size-rd.offset {
				return fail("an entry at %d runs past the end", at)
			}
			// Xray's seek refuses a zero length ("invalid body length") on its way past.
			if n == 0 {
				return fail("an empty field at %d", at)
			}
			if n > MaxEntryBytes {
				return fail("an entry at %d is larger than the cap", at)
			}
			length := int64(n)
			if tag>>3 != 1 {
				if err := rd.copy(length, nil); err != nil {
					return err
				}
				continue
			}
			entries++
			prefix = prefix[:0]
			var used int64
			code, hasCode := "", false
			if length >= 2 {
				b0, err := rd.byte()
				if err != nil {
					return err
				}
				prefix = append(prefix, b0)
				used++
				if b0 == 0x0A {
					codeLen, err := rd.byte()
					if err != nil {
						return err
					}
					prefix = append(prefix, codeLen)
					used++
					if int(codeLen) <= MaxCodeBytes && int64(codeLen) <= length-used {
						start := len(prefix)
						prefix = prefix[:start+int(codeLen)]
						if err := rd.readFull(prefix[start:]); err != nil {
							return err
						}
						used += int64(codeLen)
						code, hasCode = string(prefix[start:]), true
					}
				}
			}
			if hasCode && wanted[code] && !seen[code] {
				seen[code] = true
				found = append(found, code)
				if w != nil {
					out.write(header)
					out.write(prefix)
					if err := rd.copy(length-used, out); err != nil {
						return err
					}
					if out.err != nil {
						return out.err
					}
					written += int64(len(header)) + length
				} else if err := rd.copy(length-used, nil); err != nil {
					return err
				}
			} else if err := rd.copy(length-used, nil); err != nil {
				return err
			}
		}
	}()
	if err != nil {
		var m *malformed
		if errors.As(err, &m) {
			return Outcome{Detail: m.msg}
		}
		if errors.Is(err, errWrite) {
			return Outcome{Detail: fmt.Sprintf("write error at %d", rd.offset)}
		}
		// Never the error's text: an *os.PathError carries the path.
		return Outcome{Detail: fmt.Sprintf("read error at %d", rd.offset)}
	}
	if found == nil {
		found = []string{}
	}
	return Outcome{OK: true, Found: found, Entries: entries, Written: written}
}

// Scan is Cut without writing: which of wanted the file has.
func Scan(r io.Reader, size int64, wanted map[string]bool) Outcome {
	return Cut(r, size, wanted, nil)
}

// LooksLikeGeoFile: GeoIPList/GeoSiteList start with field 1, length-delimited
// — tag byte 0x0A. The download check of the Kotlin original.
func LooksLikeGeoFile(first []byte) bool { return len(first) > 0 && first[0] == 0x0A }

var errWrite = errors.New("write")

// sink remembers the first write error; later writes are dropped.
type sink struct {
	w   io.Writer
	err error
}

func (s *sink) write(b []byte) {
	if s.err != nil || s.w == nil || len(b) == 0 {
		return
	}
	if _, err := s.w.Write(b); err != nil {
		s.err = errWrite
	}
}

// reader is a buffered reader that counts what it consumed; past the end it
// fails as malformed.
type reader struct {
	in       io.Reader
	buf      []byte
	pos, lim int
	eof      bool
	offset   int64
}

// fill makes at least one byte available; false at the end of the input.
func (r *reader) fill() (bool, error) {
	if r.pos < r.lim {
		return true, nil
	}
	if r.eof {
		return false, nil
	}
	for zeros := 0; ; zeros++ {
		n, err := r.in.Read(r.buf)
		if n > 0 {
			r.pos, r.lim = 0, n
			if err == io.EOF {
				r.eof = true
			} else if err != nil {
				return false, err
			}
			return true, nil
		}
		if err == io.EOF {
			r.eof = true
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if zeros >= 100 {
			return false, io.ErrNoProgress
		}
	}
}

func (r *reader) atEnd() (bool, error) {
	ok, err := r.fill()
	return !ok && err == nil, err
}

func (r *reader) ends() error {
	return fail("the file ends inside an entry at %d", r.offset)
}

func (r *reader) byte() (byte, error) {
	ok, err := r.fill()
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, r.ends()
	}
	b := r.buf[r.pos]
	r.pos++
	r.offset++
	return b, nil
}

// varint reads a base-128 varint, at most 10 bytes and 64 bits; its bytes are
// appended to raw.
func (r *reader) varint(raw *[]byte) (uint64, error) {
	var x uint64
	for i := 0; i < 10; i++ {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		*raw = append(*raw, b)
		if i == 9 && b > 1 {
			break
		}
		x |= uint64(b&0x7F) << (7 * i)
		if b&0x80 == 0 {
			return x, nil
		}
	}
	return 0, fail("a varint overflows at %d", r.offset)
}

func (r *reader) readFull(dst []byte) error {
	for off := 0; off < len(dst); {
		ok, err := r.fill()
		if err != nil {
			return err
		}
		if !ok {
			return r.ends()
		}
		k := copy(dst[off:], r.buf[r.pos:r.lim])
		r.pos += k
		off += k
		r.offset += int64(k)
	}
	return nil
}

// copy moves the next n bytes to out, or past them when out is nil.
func (r *reader) copy(n int64, out *sink) error {
	for n > 0 {
		ok, err := r.fill()
		if err != nil {
			return err
		}
		if !ok {
			return r.ends()
		}
		k := int64(r.lim - r.pos)
		if k > n {
			k = n
		}
		if out != nil {
			out.write(r.buf[r.pos : r.pos+int(k)])
		}
		r.pos += int(k)
		r.offset += k
		n -= k
	}
	return nil
}
