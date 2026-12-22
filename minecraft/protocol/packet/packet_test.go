package packet

import (
	"bytes"
	"encoding/hex"
	"image/color"
	"reflect"
	"strings"
	"testing"

	"github.com/go-gl/mathgl/mgl32"
	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

// str returns the hexadecimal encoding of a string as packets hold it, prefixed with its length.
func str(s string) string {
	return hex.EncodeToString(append([]byte{byte(len(s))}, s...))
}

// TestPacketEncoding checks that packets changed in 1.27.0 encode to the bytes that Mojang's protocol documentation
// describes, and decode from them into the same packet.
func TestPacketEncoding(t *testing.T) {
	const one, half = "0000803f", "0000003f"
	red := color.RGBA{R: 255, G: 1}
	attribute := func(data protocol.AttributeData) Packet {
		return &ClientBoundAttributeLayerSync{
			PayloadType: protocol.AttributeLayerPayloadTypeUpdateEnvironment, LayerName: "l", DimensionID: 1,
			EnvironmentAttributes: []protocol.EnvironmentAttributeData{{AttributeName: "a", Attribute: data}},
		}
	}
	for name, test := range map[string]struct {
		pk   Packet
		want []string
	}{
		"texture shift": {
			&ClientBoundTextureShift{ActionID: TextureShiftActionStart, CollectionName: "c", FromStep: "f", ToStep: "t", CurrentLengthTicks: 1, TotalLengthTicks: 300, Enabled: true},
			[]string{"02", str("c"), str("f"), str("t"), "01", "ac02", "01"},
		},
		"shift collections": {
			&ClientboundShiftCollections{Collections: []protocol.ShiftCollection{{Name: "c", Steps: []string{"a", "b"}}}},
			[]string{"01", str("c"), "02", str("a"), str("b")},
		},
		"diagnostics": {
			&ServerBoundDiagnostics{
				AverageFramesPerSecond: 1,
				MemoryCategoryValues:   []protocol.MemoryCategoryCounter{{Category: 2, Bytes: 3}},
				EntitySystemDiagnostics: protocol.EntitySystemDiagnosticSummary{
					EntityTimings:    []protocol.EntityDiagnosticTimingInfo{{DisplayName: "Cow", Entity: "cow", DurationNanos: 4, PercentOfTotal: 5, Position: protocol.Option(mgl32.Vec3{1, 1, 1})}},
					SystemTimings:    []protocol.SystemDiagnosticTimingInfo{{DisplayName: "s", SystemIndex: 6, DurationNanos: 7, PercentOfTotal: 8}},
					SystemCategories: protocol.Option([]protocol.SystemCategory{{CategoryName: "m", SystemIndex: 6}}),
				},
				WhiskerScopes: []protocol.WhiskerScopeDataSummary{{Label: "w", TotalLowCostNS: 9}},
			},
			[]string{
				one, strings.Repeat("00000000", 8), "01", "02", "0300000000000000",
				"01", str("Cow"), str("cow"), "0400000000000000", "05", "01", one, one, one, "00",
				"01", str("s"), "0600000000000000", "0700000000000000", "08",
				"01", "01", str("m"), "0600000000000000",
				"01", str("w"), "00", "0000000000000000", "0000000000000000", "0900000000000000",
			},
		},
		"lighting attribute": {
			attribute(protocol.AttributeData{Type: protocol.AttributeDataTypeLighting, Lighting: protocol.LightingAttributeData{
				SunIlluminance: protocol.Option[float32](1), SunColour: protocol.Option(red), SkyIntensity: protocol.Option[float32](0.5),
				Operation: protocol.AttributeCompositeOperationAlphaBlend,
			}}),
			[]string{"02", str("l"), "02", "01", str("a"), "00", "04", "01", one, "01", "ff000000", "01000000", "00000000", strings.Repeat("00", 8), "01", half, str("alpha_blend")},
		},
		"atmosphere attribute": {
			attribute(protocol.AttributeData{Type: protocol.AttributeDataTypeAtmosphere, Atmosphere: protocol.AtmosphereAttributeData{
				SkyHorizonColour: protocol.Option(red), SunGlareShape: protocol.Option[float32](1),
			}}),
			[]string{"02", str("l"), "02", "01", str("a"), "00", "05", "00", "01", "ff000000", "01000000", "00000000", strings.Repeat("00", 7), "01", one, str("override")},
		},
		"pack settings": {
			&ClientboundPackSettingsRemotePackCatalog{Packs: []protocol.RemotePackSettings{{
				PackID: uuid.MustParse("00010203-0405-0607-0809-0a0b0c0d0e0f"), PackVersion: "1.0.0", ContentID: "c", Name: "n", Description: "d", AddonPack: true,
				Definitions: []protocol.PackSettingDefinition{
					&protocol.LabelPackSetting{Text: "t"},
					&protocol.SliderPackSetting{Name: "a:s", Text: "t", Max: 1, Step: 0.5, Default: 0.5},
					&protocol.TogglePackSetting{Name: "a:t", Text: "t", Default: true},
					&protocol.DropdownPackSetting{Name: "a:d", Text: "t", Options: []protocol.PackSettingOption{{Name: "x", Text: "X"}, {Name: "y", Text: "Y"}}, Default: "y"},
					&protocol.MultiSelectPackSetting{Name: "a:m", Text: "t", Options: []protocol.PackSettingOption{{Name: "x", Text: "X"}, {Name: "y", Text: "Y"}}, Defaults: []string{"x"}, SelectionText: "s"},
				},
				Values:           []protocol.PackSetting{{Name: "a:s", Value: float32(0.5)}, {Name: "a:m", Value: []string{"x"}}},
				LocalisationKeys: []protocol.PackSettingsLocalisation{{Key: "t", Values: []protocol.PackSettingsTranslation{{LanguageCode: "en_GB", Text: "T"}}}},
			}}},
			[]string{
				"01", "0706050403020100", "0f0e0d0c0b0a0908", str("1.0.0"), str("c"), str("n"), str("d"), "00", "00", "01",
				"05",
				"00", str("label"), str("t"),
				"01", str("slider"), str("a:s"), str("t"), "00000000", one, half, half,
				"02", str("toggle"), str("a:t"), str("t"), "01",
				"03", str("dropdown"), str("a:d"), str("t"), "02", str("x"), str("X"), str("y"), str("Y"), str("y"),
				"04", str("multiselect"), str("a:m"), str("t"), "02", str("x"), str("X"), str("y"), str("Y"), "01", str("x"), str("s"),
				"02", str("a:s"), "00", half, str("a:m"), "03", "01", str("x"),
				"01", str("t"), "01", str("en_GB"), str("T"),
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			test.pk.Marshal(protocol.NewWriter(&buf, 0))
			if got, want := hex.EncodeToString(buf.Bytes()), strings.Join(test.want, ""); got != want {
				t.Fatalf("encoded into\n%s, want\n%s", got, want)
			}
			newPacket, ok := NewServerPool()[test.pk.ID()]
			if !ok {
				t.Fatalf("packet %d is not in the server pool", test.pk.ID())
			}
			pk := newPacket()
			pk.Marshal(protocol.NewReader(&buf, 0, true))
			if buf.Len() != 0 || !reflect.DeepEqual(pk, test.pk) {
				t.Fatalf("decoded into %+v with %d bytes left, want %+v", pk, buf.Len(), test.pk)
			}
		})
	}
}

// TestTrailingFieldEncoding checks the fields that 1.27.0 added at the end of a structure.
func TestTrailingFieldEncoding(t *testing.T) {
	audio := &ClientboundPlayAudioContent{SharedMetadata: "m", PlaybackContent: "p", FadeOutSeconds: 1}
	var buf bytes.Buffer
	audio.Marshal(protocol.NewWriter(&buf, 0))
	if !bytes.HasSuffix(buf.Bytes(), []byte{0, 0, 0x80, 0x3f}) {
		t.Fatalf("the fade out time does not end the packet: %x", buf.Bytes())
	}
	buf.Reset()
	chat := &protocol.ManagedChatJoinInfo{GlobalChatEnabled: true}
	chat.Marshal(protocol.NewWriter(&buf, 0))
	if !bytes.Equal(buf.Bytes(), []byte{0, 1}) {
		t.Fatalf("managed chat join info encoded into %x", buf.Bytes())
	}
}

// TestPacketIDs checks the IDs of the packets around those that 1.27.0 added and removed.
func TestPacketIDs(t *testing.T) {
	for want, id := range map[uint32]uint32{156: IDPacketViolationWarning, 158: IDAnimateEntity, 367: IDVirtualContainerClose, 368: IDClientboundPackSettingsRemotePackCatalog, 369: IDClientboundShiftCollections} {
		if id != want {
			t.Errorf("got packet ID %d, want %d", id, want)
		}
	}
	if _, ok := NewServerPool()[157]; ok {
		t.Error("MotionPredictionHints is still in the server pool")
	}
}
