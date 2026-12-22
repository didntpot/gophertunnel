package packet

import (
	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

// ClientboundShiftCollections is sent by the server to define the steps of the texture shift collections that
// ClientBoundTextureShift refers to by name. Vanilla does not send it as of 1.27.0.
type ClientboundShiftCollections struct {
	// Collections is a list of texture shift collections.
	Collections []protocol.ShiftCollection
}

// ID ...
func (*ClientboundShiftCollections) ID() uint32 {
	return IDClientboundShiftCollections
}

func (pk *ClientboundShiftCollections) Marshal(io protocol.IO) {
	protocol.Slice(io, &pk.Collections)
}
