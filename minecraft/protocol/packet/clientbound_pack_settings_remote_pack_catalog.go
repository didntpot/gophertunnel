package packet

import (
	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

// ClientboundPackSettingsRemotePackCatalog is sent by the server to players who may change pack settings. It holds
// the packs of the server that have settings, which the client shows in the pack settings UI. The client sends a
// ServerBoundPackSettingChange back when one is changed.
type ClientboundPackSettingsRemotePackCatalog struct {
	// Packs is a list of the packs with settings that the server has loaded.
	Packs []protocol.RemotePackSettings
}

// ID ...
func (*ClientboundPackSettingsRemotePackCatalog) ID() uint32 {
	return IDClientboundPackSettingsRemotePackCatalog
}

func (pk *ClientboundPackSettingsRemotePackCatalog) Marshal(io protocol.IO) {
	protocol.Slice(io, &pk.Packs)
}
