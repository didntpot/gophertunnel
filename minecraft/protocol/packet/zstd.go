package packet

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/klauspost/compress/zstd"
)

const (
	// zstdWindowSize is the size of the window of a zstd stream. Receivers reject streams with a larger one.
	zstdWindowSize = 32 * 1024
	// zstdBlockHeaderSize is the size of the header that every block of a zstd frame starts with.
	zstdBlockHeaderSize = 3
)

const (
	zstdBlockTypeRaw = iota
	zstdBlockTypeRLE
	zstdBlockTypeCompressed
)

// EncodeCompression ...
func (zstdCompression) EncodeCompression() uint16 {
	return CompressionAlgorithmZstd
}

// Stream returns a Compression for one direction of one connection.
func (zstdCompression) Stream() Compression {
	return &zstdStream{}
}

// Compress compresses the data passed as the first batch of a stream.
func (c zstdCompression) Compress(decompressed []byte) ([]byte, error) {
	return c.Stream().Compress(decompressed)
}

// Decompress decompresses the first batch of a stream.
func (c zstdCompression) Decompress(compressed []byte, limit int) ([]byte, error) {
	return c.Stream().Decompress(compressed, limit)
}

// zstdStream compresses or decompresses the batches of one direction of a connection. They share a single zstd frame
// that is never ended, and each batch ends on a block boundary, so that it can be read without the next.
type zstdStream struct {
	enc *zstd.Encoder
	// compressed holds what enc wrote for the current batch.
	compressed bytes.Buffer

	dec *zstd.Decoder
	// block holds what dec has not yet read of the current block.
	block zstdBlock
}

// zstdBlock holds a single block for a zstd.Decoder to read. It is not a bytes.Buffer, as the zstd.Decoder expects
// those to hold a full frame.
type zstdBlock struct {
	data []byte
}

// Read ...
func (b *zstdBlock) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

// EncodeCompression ...
func (*zstdStream) EncodeCompression() uint16 {
	return CompressionAlgorithmZstd
}

// Compress ...
func (s *zstdStream) Compress(decompressed []byte) ([]byte, error) {
	return s.CompressAppend(nil, decompressed)
}

// MaxCompressedLen returns the size of the data passed if it is stored rather than compressed, which is what happens
// to data that does not compress.
func (*zstdStream) MaxCompressedLen(decompressedLen int) int {
	return zstd.HeaderMaxSize + decompressedLen + (decompressedLen/zstdWindowSize+1)*zstdBlockHeaderSize
}

// CompressAppend compresses a batch and appends it to dst. It flushes the stream, but does not end its frame.
func (s *zstdStream) CompressAppend(dst, decompressed []byte) ([]byte, error) {
	if s.enc == nil {
		enc, err := zstd.NewWriter(&s.compressed,
			zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithWindowSize(zstdWindowSize),
			// A concurrency of 1 makes the encoder write from the calling goroutine without starting any of its own,
			// so that a connection does not have to close it.
			zstd.WithEncoderConcurrency(1),
			zstd.WithLowerEncoderMem(true),
			zstd.WithEncoderCRC(false),
		)
		if err != nil {
			return nil, fmt.Errorf("create zstd encoder: %w", err)
		}
		s.enc = enc
	}
	s.compressed.Reset()
	if _, err := s.enc.Write(decompressed); err != nil {
		return nil, fmt.Errorf("compress zstd: %w", err)
	}
	if err := s.enc.Flush(); err != nil {
		return nil, fmt.Errorf("flush zstd encoder: %w", err)
	}
	dst = append(dst, s.compressed.Bytes()...)
	if s.compressed.Cap() > maxPooledEncoderBufferCap {
		s.compressed = bytes.Buffer{}
	}
	return dst, nil
}

// Decompress ...
func (s *zstdStream) Decompress(compressed []byte, limit int) ([]byte, error) {
	return s.DecompressAppend(nil, compressed, limit)
}

// DecompressAppend decompresses a batch into dst. The zstd.Decoder fails for good once it runs out of data, so it is
// handed the blocks of the batch one at a time and never asked for more than they hold.
func (s *zstdStream) DecompressAppend(dst, compressed []byte, limit int) ([]byte, error) {
	limit = max(limit, 0)
	var headerSize int
	if s.dec == nil {
		var header zstd.Header
		if err := header.Decode(compressed); err != nil {
			return nil, fmt.Errorf("decode zstd frame header: %w", err)
		}
		if header.Skippable {
			return nil, errors.New("decode zstd frame header: frame is skippable")
		}
		dec, err := zstd.NewReader(&s.block,
			zstd.WithDecoderMaxWindow(zstdWindowSize),
			// A concurrency of 1 makes the decoder read from the calling goroutine, like the encoder writes.
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
		)
		if err != nil {
			return nil, fmt.Errorf("create zstd decoder: %w", err)
		}
		s.dec, headerSize = dec, header.HeaderSize
	}
	start := len(dst)
	for len(compressed) != 0 {
		size, empty, err := zstdBlockSize(compressed[headerSize:])
		if err != nil {
			return nil, fmt.Errorf("decompress zstd: %w", err)
		}
		size += headerSize
		if empty && headerSize == 0 {
			// The decoder would carry on to the next block, which may only arrive with the next batch.
			compressed = compressed[size:]
			continue
		} else if empty {
			return nil, errors.New("decompress zstd: first block is empty")
		}
		s.block.data, compressed, headerSize = compressed[:size], compressed[size:], 0

		// A block never decompresses to more than the window, so having room for one more byte makes a single read
		// take all of it.
		dst = slices.Grow(dst, zstdWindowSize+1)
		n, err := s.dec.Read(dst[len(dst):cap(dst)])
		if err != nil {
			return nil, fmt.Errorf("decompress zstd: %w", err)
		}
		if len(s.block.data) != 0 || n > zstdWindowSize {
			return nil, errors.New("decompress zstd: block exceeds window size")
		}
		dst = dst[:len(dst)+n]
		if len(dst)-start > limit {
			return nil, fmt.Errorf("decompress zstd: size exceeds limit %d", limit)
		}
	}
	return dst, nil
}

// zstdBlockSize returns the size of the block that data starts with, including its header, and whether the block
// decompresses to nothing. An error is returned if data does not hold all of it or if it ends the frame.
func zstdBlockSize(data []byte) (size int, empty bool, err error) {
	if len(data) < zstdBlockHeaderSize {
		return 0, false, io.ErrUnexpectedEOF
	}
	h := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	if h&1 != 0 {
		return 0, false, errors.New("frame ended")
	}
	size = h >> 3
	switch h >> 1 & 3 {
	case zstdBlockTypeRaw:
		empty = size == 0
	case zstdBlockTypeRLE:
		// The header holds the number of times that a single byte is repeated.
		empty, size = size == 0, 1
	case zstdBlockTypeCompressed:
	default:
		return 0, false, errors.New("reserved block type")
	}
	if size += zstdBlockHeaderSize; size > len(data) {
		return 0, false, io.ErrUnexpectedEOF
	}
	return size, empty, nil
}
