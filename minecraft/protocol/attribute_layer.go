package protocol

import (
	"image/color"
)

const (
	AttributeLayerPayloadTypeUpdateLayers = iota
	AttributeLayerPayloadTypeUpdateSettings
	AttributeLayerPayloadTypeUpdateEnvironment
	AttributeLayerPayloadTypeRemoveEnvironment
)

const (
	AttributeDataTypeBool = iota
	AttributeDataTypeFloat
	AttributeDataTypeColour
	AttributeDataTypeString
	AttributeDataTypeLighting
	AttributeDataTypeAtmosphere
)

const (
	AttributeBoolOperationOverride = iota
	AttributeBoolOperationAlphaBlend
	AttributeBoolOperationAnd
	AttributeBoolOperationNand
	AttributeBoolOperationOr
	AttributeBoolOperationNor
	AttributeBoolOperationXor
	AttributeBoolOperationXnor

	// attributeBoolOperationEnd follows the last operation. Add new ones above it.
	attributeBoolOperationEnd
)

var attributeBoolOperations = NewStringEnum[int32]("bool attribute operation", 0, attributeBoolOperationEnd, []string{
	AttributeBoolOperationOverride:   "override",
	AttributeBoolOperationAlphaBlend: "alpha_blend",
	AttributeBoolOperationAnd:        "and",
	AttributeBoolOperationNand:       "nand",
	AttributeBoolOperationOr:         "or",
	AttributeBoolOperationNor:        "nor",
	AttributeBoolOperationXor:        "xor",
	AttributeBoolOperationXnor:       "xnor",
})

const (
	AttributeFloatOperationOverride = iota
	AttributeFloatOperationAlphaBlend
	AttributeFloatOperationAdd
	AttributeFloatOperationSubtract
	AttributeFloatOperationMultiply
	AttributeFloatOperationMinimum
	AttributeFloatOperationMaximum

	// attributeFloatOperationEnd follows the last operation. Add new ones above it.
	attributeFloatOperationEnd
)

var attributeFloatOperations = NewStringEnum[int32]("float attribute operation", 0, attributeFloatOperationEnd, []string{
	AttributeFloatOperationOverride:   "override",
	AttributeFloatOperationAlphaBlend: "alpha_blend",
	AttributeFloatOperationAdd:        "add",
	AttributeFloatOperationSubtract:   "subtract",
	AttributeFloatOperationMultiply:   "multiply",
	AttributeFloatOperationMinimum:    "minimum",
	AttributeFloatOperationMaximum:    "maximum",
})

const (
	AttributeColourOperationOverride = iota
	AttributeColourOperationAlphaBlend
	AttributeColourOperationAdd
	AttributeColourOperationSubtract
	AttributeColourOperationMultiply

	// attributeColourOperationEnd follows the last operation. Add new ones above it.
	attributeColourOperationEnd
)

var attributeColourOperations = NewStringEnum[int32]("colour attribute operation", 0, attributeColourOperationEnd, []string{
	AttributeColourOperationOverride:   "override",
	AttributeColourOperationAlphaBlend: "alpha_blend",
	AttributeColourOperationAdd:        "add",
	AttributeColourOperationSubtract:   "subtract",
	AttributeColourOperationMultiply:   "multiply",
})

const (
	AttributeStringOperationOverride = iota

	// attributeStringOperationEnd follows the last operation. Add new ones above it.
	attributeStringOperationEnd
)

var attributeStringOperations = NewStringEnum[int32]("string attribute operation", 0, attributeStringOperationEnd, []string{
	AttributeStringOperationOverride: "override",
})

const (
	AttributeCompositeOperationOverride = iota
	AttributeCompositeOperationAlphaBlend

	// attributeCompositeOperationEnd follows the last operation. Add new ones above it.
	attributeCompositeOperationEnd
)

var attributeCompositeOperations = NewStringEnum[int32]("composite attribute operation", 0, attributeCompositeOperationEnd, []string{
	AttributeCompositeOperationOverride:   "override",
	AttributeCompositeOperationAlphaBlend: "alpha_blend",
})

// LightingAttributeData is the value of an attribute that holds the lighting of an environment. Fields left
// empty are not contributed by the attribute.
type LightingAttributeData struct {
	// SunIlluminance is the illuminance of the sun.
	SunIlluminance Optional[float32]
	// SunColour is the colour of the light of the sun. Its alpha is not sent.
	SunColour Optional[color.RGBA]
	// MoonIlluminance is the illuminance of the moon.
	MoonIlluminance Optional[float32]
	// MoonColour is the colour of the light of the moon. Its alpha is not sent.
	MoonColour Optional[color.RGBA]
	// OrbitalOffsetDegrees is the angle, in degrees, by which the orbit of the sun and the moon is offset.
	OrbitalOffsetDegrees Optional[float32]
	// FlashIlluminance is the illuminance of a flash, such as that of the end.
	FlashIlluminance Optional[float32]
	// FlashColour is the colour of a flash. Its alpha is not sent.
	FlashColour Optional[color.RGBA]
	// EmissiveDesaturation is how much the light of emissive blocks is desaturated.
	EmissiveDesaturation Optional[float32]
	// AmbientIlluminance is the illuminance of the ambient light.
	AmbientIlluminance Optional[float32]
	// AmbientColour is the colour of the ambient light. Its alpha is not sent.
	AmbientColour Optional[color.RGBA]
	// SkyIntensity is the intensity of the light of the sky.
	SkyIntensity Optional[float32]
	// Operation is the operation that combines the value with that of the layers below. It is one of the
	// AttributeCompositeOperation constants.
	Operation int32
}

// Marshal encodes/decodes a LightingAttributeData.
func (x *LightingAttributeData) Marshal(r IO) {
	OptionalFunc(r, &x.SunIlluminance, r.Float32)
	OptionalFunc(r, &x.SunColour, r.Int32RGB)
	OptionalFunc(r, &x.MoonIlluminance, r.Float32)
	OptionalFunc(r, &x.MoonColour, r.Int32RGB)
	OptionalFunc(r, &x.OrbitalOffsetDegrees, r.Float32)
	OptionalFunc(r, &x.FlashIlluminance, r.Float32)
	OptionalFunc(r, &x.FlashColour, r.Int32RGB)
	OptionalFunc(r, &x.EmissiveDesaturation, r.Float32)
	OptionalFunc(r, &x.AmbientIlluminance, r.Float32)
	OptionalFunc(r, &x.AmbientColour, r.Int32RGB)
	OptionalFunc(r, &x.SkyIntensity, r.Float32)
	attributeCompositeOperations.Marshal(r, &x.Operation)
}

// AtmosphereAttributeData is the value of an attribute that holds the atmospheric scattering of an environment.
// Fields left empty are not contributed by the attribute.
type AtmosphereAttributeData struct {
	// SkyZenithColour is the colour of the sky straight up. Its alpha is not sent.
	SkyZenithColour Optional[color.RGBA]
	// SkyHorizonColour is the colour of the sky at the horizon. Its alpha is not sent.
	SkyHorizonColour Optional[color.RGBA]
	// HorizonBlendMin is the lowest point of the blend between the horizon and the zenith.
	HorizonBlendMin Optional[float32]
	// HorizonBlendStart is the point at which the horizon starts blending into the zenith.
	HorizonBlendStart Optional[float32]
	// HorizonBlendMieStart is the point at which the Mie scattering starts blending into the horizon.
	HorizonBlendMieStart Optional[float32]
	// HorizonBlendMax is the highest point of the blend between the horizon and the zenith.
	HorizonBlendMax Optional[float32]
	// RayleighStrength is the strength of the Rayleigh scattering.
	RayleighStrength Optional[float32]
	// SunMieStrength is the strength of the Mie scattering of the light of the sun.
	SunMieStrength Optional[float32]
	// MoonMieStrength is the strength of the Mie scattering of the light of the moon.
	MoonMieStrength Optional[float32]
	// SunGlareShape is the shape of the glare around the sun.
	SunGlareShape Optional[float32]
	// Operation is the operation that combines the value with that of the layers below. It is one of the
	// AttributeCompositeOperation constants.
	Operation int32
}

// Marshal encodes/decodes an AtmosphereAttributeData.
func (x *AtmosphereAttributeData) Marshal(r IO) {
	OptionalFunc(r, &x.SkyZenithColour, r.Int32RGB)
	OptionalFunc(r, &x.SkyHorizonColour, r.Int32RGB)
	OptionalFunc(r, &x.HorizonBlendMin, r.Float32)
	OptionalFunc(r, &x.HorizonBlendStart, r.Float32)
	OptionalFunc(r, &x.HorizonBlendMieStart, r.Float32)
	OptionalFunc(r, &x.HorizonBlendMax, r.Float32)
	OptionalFunc(r, &x.RayleighStrength, r.Float32)
	OptionalFunc(r, &x.SunMieStrength, r.Float32)
	OptionalFunc(r, &x.MoonMieStrength, r.Float32)
	OptionalFunc(r, &x.SunGlareShape, r.Float32)
	attributeCompositeOperations.Marshal(r, &x.Operation)
}

// AttributeData represents a polymorphic attribute value.
type AttributeData struct {
	// Type is the attribute data type. It is one of the AttributeDataType constants.
	Type uint32
	// BoolValue is the boolean value if Type is AttributeDataTypeBool.
	BoolValue bool
	// BoolOperation is the operation for boolean attributes. It is one of the AttributeBoolOperation constants.
	BoolOperation int32
	// FloatValue is the float value if Type is AttributeDataTypeFloat.
	FloatValue float32
	// FloatOperation is the operation for float attributes. It is one of the AttributeFloatOperation constants.
	FloatOperation int32
	// FloatConstraintMin is the optional minimum constraint for float attributes.
	FloatConstraintMin Optional[float32]
	// FloatConstraintMax is the optional maximum constraint for float attributes.
	FloatConstraintMax Optional[float32]
	// ColourValue is the colour value if Type is AttributeDataTypeColour.
	ColourValue color.RGBA
	// ColourOperation is the operation for colour attributes. It is one of the AttributeColourOperation constants.
	ColourOperation int32
	// StringValue is the string value if Type is AttributeDataTypeString.
	StringValue string
	// StringOperation is the operation for string attributes. It is one of the AttributeStringOperation constants.
	StringOperation int32
	// Lighting is the lighting value if Type is AttributeDataTypeLighting.
	Lighting LightingAttributeData
	// Atmosphere is the atmosphere value if Type is AttributeDataTypeAtmosphere.
	Atmosphere AtmosphereAttributeData
}

// Marshal encodes/decodes an AttributeData.
func (x *AttributeData) Marshal(r IO) {
	r.Varuint32(&x.Type)
	switch x.Type {
	case AttributeDataTypeBool:
		r.Bool(&x.BoolValue)
		attributeBoolOperations.Marshal(r, &x.BoolOperation)
	case AttributeDataTypeFloat:
		r.Float32(&x.FloatValue)
		attributeFloatOperations.Marshal(r, &x.FloatOperation)
		OptionalFunc(r, &x.FloatConstraintMin, r.Float32)
		OptionalFunc(r, &x.FloatConstraintMax, r.Float32)
	case AttributeDataTypeColour:
		r.Int32RGBA(&x.ColourValue)
		attributeColourOperations.Marshal(r, &x.ColourOperation)
	case AttributeDataTypeString:
		r.String(&x.StringValue)
		attributeStringOperations.Marshal(r, &x.StringOperation)
	case AttributeDataTypeLighting:
		Single(r, &x.Lighting)
	case AttributeDataTypeAtmosphere:
		Single(r, &x.Atmosphere)
	default:
		r.UnknownEnumOption(x.Type, "attribute data type")
	}
}

const (
	NoiseAlignmentTypeMinLocalTransitionEnd = iota
)

// NoiseAlignment represents the way the noise of an environment attribute transition is aligned.
type NoiseAlignment struct {
	// Type is the type of the alignment. It is one of the NoiseAlignmentType constants above.
	Type byte
	// Value is the value that the noise is aligned against, the meaning of which depends on Type.
	Value uint32
}

// Marshal encodes/decodes a NoiseAlignment.
func (x *NoiseAlignment) Marshal(r IO) {
	r.Uint8(&x.Type)
	r.Varuint32(&x.Value)
}

const (
	EnvironmentAttributePayloadTypeConstant = iota
	EnvironmentAttributePayloadTypeTransition
	EnvironmentAttributePayloadTypeNoiseTransition
)

// AttributeTransitionSettings holds the settings of a transition between two environment attribute values.
type AttributeTransitionSettings struct {
	// TotalTransitionTicks is the total number of ticks for the transition.
	TotalTransitionTicks uint32
	// CurrentTransitionTicks is the number of ticks elapsed in the current transition.
	CurrentTransitionTicks uint32
	// EaseType is the easing function used for the transition. It is one of the EasingType constants.
	EaseType int32
	// ClockName is the name of the world clock that drives the transition.
	ClockName string
}

// Marshal encodes/decodes an AttributeTransitionSettings.
func (x *AttributeTransitionSettings) Marshal(r IO) {
	r.Varuint32(&x.TotalTransitionTicks)
	r.Varuint32(&x.CurrentTransitionTicks)
	r.Varint32(&x.EaseType)
	r.String(&x.ClockName)
}

// AttributeNoiseTransitionSettings holds the settings of a noise based transition between two environment
// attribute values.
type AttributeNoiseTransitionSettings struct {
	// TotalTransitionTicks is the total number of ticks for the transition.
	TotalTransitionTicks uint32
	// CurrentTransitionTicks is the number of ticks elapsed in the current transition.
	CurrentTransitionTicks uint32
	// EaseType is the easing function used for the transition. It is one of the EasingType constants.
	EaseType int32
	// ClockName is the name of the world clock that drives the transition.
	ClockName string
	// LocalTransitionTicks is the number of ticks elapsed in the local transition.
	LocalTransitionTicks uint32
	// NoiseName is the name of the noise used by the transition.
	NoiseName string
	// NoiseAlignment is the alignment of the noise used by the transition.
	NoiseAlignment NoiseAlignment
}

// Marshal encodes/decodes an AttributeNoiseTransitionSettings.
func (x *AttributeNoiseTransitionSettings) Marshal(r IO) {
	r.Varuint32(&x.TotalTransitionTicks)
	r.Varuint32(&x.CurrentTransitionTicks)
	r.Varint32(&x.EaseType)
	r.String(&x.ClockName)
	r.Varuint32(&x.LocalTransitionTicks)
	r.String(&x.NoiseName)
	Single(r, &x.NoiseAlignment)
}

// EnvironmentAttributeData represents an environment attribute that either holds a constant value or
// transitions between two values.
type EnvironmentAttributeData struct {
	// AttributeName is the name of the attribute.
	AttributeName string
	// PayloadType is the type of the payload of the attribute. It is one of the EnvironmentAttributePayloadType
	// constants above.
	PayloadType uint32
	// Attribute is the constant attribute value. It is used if PayloadType is
	// EnvironmentAttributePayloadTypeConstant.
	Attribute AttributeData
	// FromAttribute is the starting attribute of the transition. It is used if PayloadType is
	// EnvironmentAttributePayloadTypeTransition or EnvironmentAttributePayloadTypeNoiseTransition.
	FromAttribute AttributeData
	// ToAttribute is the target attribute of the transition. It is used if PayloadType is
	// EnvironmentAttributePayloadTypeTransition or EnvironmentAttributePayloadTypeNoiseTransition.
	ToAttribute AttributeData
	// TransitionSettings holds the settings of the transition. It is used if PayloadType is
	// EnvironmentAttributePayloadTypeTransition.
	TransitionSettings AttributeTransitionSettings
	// NoiseTransitionSettings holds the settings of the noise transition. It is used if PayloadType is
	// EnvironmentAttributePayloadTypeNoiseTransition.
	NoiseTransitionSettings AttributeNoiseTransitionSettings
}

// Marshal encodes/decodes an EnvironmentAttributeData.
func (x *EnvironmentAttributeData) Marshal(r IO) {
	r.String(&x.AttributeName)
	r.Varuint32(&x.PayloadType)
	switch x.PayloadType {
	case EnvironmentAttributePayloadTypeConstant:
		Single(r, &x.Attribute)
	case EnvironmentAttributePayloadTypeTransition:
		Single(r, &x.FromAttribute)
		Single(r, &x.ToAttribute)
		Single(r, &x.TransitionSettings)
	case EnvironmentAttributePayloadTypeNoiseTransition:
		Single(r, &x.FromAttribute)
		Single(r, &x.ToAttribute)
		Single(r, &x.NoiseTransitionSettings)
	default:
		r.UnknownEnumOption(x.PayloadType, "environment attribute payload type")
	}
}

// AttributeLayerSettings represents settings for an attribute layer.
type AttributeLayerSettings struct {
	// Priority is the priority of the layer.
	Priority int32
	// FloatWeight is the weight of the layer.
	FloatWeight float32
	// Enabled indicates if the layer is enabled.
	Enabled bool
	// TransitionsPaused indicates if transitions are paused for this layer.
	TransitionsPaused bool
}

// Marshal encodes/decodes an AttributeLayerSettings.
func (x *AttributeLayerSettings) Marshal(r IO) {
	r.Int32(&x.Priority)
	r.Float32(&x.FloatWeight)
	r.Bool(&x.Enabled)
	r.Bool(&x.TransitionsPaused)
}

// AttributeLayerData represents a complete attribute layer.
type AttributeLayerData struct {
	// Name is the name of the attribute layer.
	Name string
	// DimensionID is the dimension the layer applies to.
	DimensionID int32
	// Settings is the layer's settings.
	Settings AttributeLayerSettings
	// EnvironmentAttributes is the list of environment attributes in this layer.
	EnvironmentAttributes []EnvironmentAttributeData
}

// Marshal encodes/decodes an AttributeLayerData.
func (x *AttributeLayerData) Marshal(r IO) {
	r.String(&x.Name)
	r.Varint32(&x.DimensionID)
	Single(r, &x.Settings)
	Slice(r, &x.EnvironmentAttributes)
}
