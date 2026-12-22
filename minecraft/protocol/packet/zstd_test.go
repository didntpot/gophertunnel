package packet

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
)

// batchConn holds the batches written by an Encoder for a Decoder to read, as a NetherNet connection carries them.
type batchConn struct {
	batches [][]byte
}

func (c *batchConn) Write(b []byte) (int, error) {
	c.batches = append(c.batches, bytes.Clone(b))
	return len(b), nil
}

func (*batchConn) Read([]byte) (int, error) { panic("unused: ReadPacket is used") }

func (c *batchConn) ReadPacket() ([]byte, error) {
	b := c.batches[0]
	c.batches = c.batches[1:]
	return b, nil
}

// TestZstdStream checks that an Encoder and a Decoder carry batches of all sizes over one zstd stream, that batches
// under the threshold stay out of it, and that a batch repeating an earlier one shrinks to a reference to it.
func TestZstdStream(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	conn := &batchConn{}
	enc, dec := NewEncoder(conn), NewDecoder(conn)
	enc.EnableCompression(ZstdCompression, 64)
	dec.EnableCompression(ZstdCompression, 0)

	noise := make([]byte, 20_000)
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	batches := [][][]byte{
		{noise}, {noise}, {[]byte("small")}, {noise}, {bytes.Repeat([]byte{7}, 1_000_000), noise}, {noise[:100], noise[100:300]},
	}
	for range 50 {
		size := 64 + rng.IntN(100_000)
		pk := make([]byte, size)
		for i := range pk {
			pk[i] = byte(rng.UintN(16))
		}
		batches = append(batches, [][]byte{pk})
	}
	for i, packets := range batches {
		if err := enc.Encode(packets); err != nil {
			t.Fatalf("encode batch %d: %v", i, err)
		}
		sent := conn.batches[0]
		if want := byte(CompressionAlgorithmZstd); i != 2 && sent[1] != want {
			t.Fatalf("batch %d has compression %d, want %d", i, sent[1], want)
		} else if i == 2 && sent[1] != 0xff {
			t.Fatalf("a batch under the threshold has compression %d, want none", sent[1])
		}
		if i == 1 && len(sent) > 100 {
			t.Fatalf("a batch equal to the one before it takes %d bytes, so it does not refer back to it", len(sent))
		}
		got, err := dec.Decode()
		if err != nil {
			t.Fatalf("decode batch %d: %v", i, err)
		}
		if len(got) != len(packets) {
			t.Fatalf("batch %d decoded into %d packets, want %d", i, len(got), len(packets))
		}
		for j := range got {
			if !bytes.Equal(got[j], packets[j]) {
				t.Fatalf("packet %d of batch %d changed", j, i)
			}
		}
	}
}

// libzstdBatches are three batches compressed by libzstd 1.5 the way Bedrock Dedicated Server does: one stream with a
// window of 32 KiB, flushed after every batch.
var libzstdBatches = []struct{ compressed, decompressed string }{
	{"28b52ffd0028340100f8746865206669727374206261746368206f66207468652073747265616d2c2001008b5b3901", "the first batch of the stream, the first batch of the stream"},
	{"6400003020616761696e0100e05640", "the first batch of the stream again"},
	{"0200040002e20000", strings.Repeat("\x00", 40_000)},
}

// TestZstdReadsLibzstd checks that a stream written by the reference implementation decompresses, also if one of its
// batches holds an empty block.
func TestZstdReadsLibzstd(t *testing.T) {
	stream := ZstdCompression.Stream()
	for i, b := range libzstdBatches {
		compressed, _ := hex.DecodeString(b.compressed)
		if i == 1 {
			compressed = append(append([]byte{0, 0, 0}, compressed...), 0, 0, 0)
		}
		got, err := stream.Decompress(compressed, len(b.decompressed))
		if err != nil {
			t.Fatalf("decompress batch %d: %v", i, err)
		}
		if string(got) != b.decompressed {
			t.Fatalf("batch %d decompressed into %d bytes, want %d", i, len(got), len(b.decompressed))
		}
	}
}

// TestZstdRefusesInvalidStreams checks that batches that vanilla receivers refuse, or that exceed the limit, return an
// error instead of blocking, panicking or taking the memory they ask for.
func TestZstdRefusesInvalidStreams(t *testing.T) {
	first, _ := hex.DecodeString(libzstdBatches[0].compressed)
	bomb, err := ZstdCompression.Compress(make([]byte, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	wide, _ := hex.DecodeString("28b52ffd00383c000008780100123921")
	ended := bytes.Clone(first)
	ended[6] |= 1
	for name, test := range map[string]struct {
		batch []byte
		want  string
	}{
		"empty":           {nil, "EOF"},
		"no frame":        {[]byte("not a zstd frame"), "header"},
		"cut short":       {first[:len(first)-1], "EOF"},
		"header only":     {first[:6], "EOF"},
		"window too wide": {wide, "size"},
		"ended frame":     {ended, "frame ended"},
		"past the limit":  {bomb, "limit"},
	} {
		got, err := ZstdCompression.Decompress(test.batch, 1<<16)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: got %d bytes and error %v, want one about %q", name, len(got), err, test.want)
		}
	}
}

// rleBatch returns a batch that starts a stream with a window of the size passed and holds n blocks that each repeat
// a byte as often as the window is large: the most data that a batch can ask for with the fewest bytes.
func rleBatch(windowLog, n int) []byte {
	batch := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, byte(windowLog-10) << 3}
	h := (1<<windowLog)<<3 | zstdBlockTypeRLE<<1
	for range n {
		batch = append(batch, byte(h), byte(h>>8), byte(h>>16), 'x')
	}
	return batch
}

// TestZstdBoundsMemory checks that a batch of a few hundred kilobytes that decompresses to gigabytes is refused
// without taking much more memory than the limit, and that a stream asking for a large window takes none for it.
func TestZstdBoundsMemory(t *testing.T) {
	const limit = 1 << 20
	allocated := func(batch []byte) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := ZstdCompression.Decompress(batch, limit); err == nil {
			t.Error("a batch past the limits is decompressed")
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	if n := allocated(rleBatch(15, 100_000)); n > 8*limit {
		t.Errorf("a batch of 3 GiB takes %d bytes with a limit of %d", n, limit)
	}
	for _, windowLog := range []int{16, 27, 41} {
		if n := allocated(rleBatch(windowLog, 1)); n > limit {
			t.Errorf("a window of 2^%d bytes takes %d bytes", windowLog, n)
		}
	}
}

// TestZstdStartsNoGoroutines checks that streams run on the goroutines that use them, as nothing closes them.
func TestZstdStartsNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 20 {
		in, out := ZstdCompression.Stream(), ZstdCompression.Stream()
		compressed, err := out.Compress(make([]byte, 100_000))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := in.Decompress(compressed, 100_000); err != nil {
			t.Fatal(err)
		}
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("20 streams left %d goroutines running", after-before)
	}
}

// FuzzZstdStream checks that no two batches in a row, however malformed, panic a stream or exceed its limit.
func FuzzZstdStream(f *testing.F) {
	const limit = 1 << 18
	first, _ := hex.DecodeString(libzstdBatches[0].compressed)
	second, _ := hex.DecodeString(libzstdBatches[1].compressed)
	f.Add(first, second)
	f.Add(rleBatch(15, 3), []byte{0, 0, 0})
	f.Add(rleBatch(10, 2), second)
	f.Fuzz(func(t *testing.T, first, second []byte) {
		stream := ZstdCompression.Stream()
		for _, batch := range [][]byte{first, second} {
			data, err := stream.Decompress(batch, limit)
			if len(data) > limit {
				t.Fatalf("decompressed %d bytes, more than the limit of %d", len(data), limit)
			}
			if err != nil {
				return
			}
		}
	})
}
