package protocol

import "github.com/google/uuid"

const (
	PackSettingDefinitionTypeLabel = iota
	PackSettingDefinitionTypeSlider
	PackSettingDefinitionTypeToggle
	PackSettingDefinitionTypeDropdown
	PackSettingDefinitionTypeMultiSelect

	// packSettingDefinitionTypeEnd follows the last type. Add new ones above it.
	packSettingDefinitionTypeEnd
)

var packSettingDefinitionTypes = NewStringEnum[uint8]("pack setting definition type", 0, packSettingDefinitionTypeEnd, []string{
	PackSettingDefinitionTypeLabel:       "label",
	PackSettingDefinitionTypeSlider:      "slider",
	PackSettingDefinitionTypeToggle:      "toggle",
	PackSettingDefinitionTypeDropdown:    "dropdown",
	PackSettingDefinitionTypeMultiSelect: "multiselect",
})

// RemotePackSettings holds a pack loaded by the server and the settings that it has.
type RemotePackSettings struct {
	// PackID is the UUID of the pack.
	PackID uuid.UUID
	// PackVersion is the version of the pack, such as 1.0.0.
	PackVersion string
	// ContentID is the content identity of the pack. It is generally only set for marketplace packs.
	ContentID string
	// Name is the name of the pack. It may be a key of LocalisationKeys.
	Name string
	// Description is the description of the pack. It may be a key of LocalisationKeys.
	Description string
	// MarketplaceItem specifies if the pack comes from the marketplace.
	MarketplaceItem bool
	// PlatformLocked specifies if the pack is locked to a platform.
	PlatformLocked bool
	// AddonPack specifies if the pack is from an addon.
	AddonPack bool
	// Definitions is a list of the settings of the pack in the order that they are shown.
	Definitions []PackSettingDefinition
	// Values holds the current value of each of the settings.
	Values []PackSetting
	// LocalisationKeys holds the translations of the keys used by the texts of the pack.
	LocalisationKeys []PackSettingsLocalisation
}

// Marshal encodes/decodes a RemotePackSettings.
func (x *RemotePackSettings) Marshal(r IO) {
	r.UUID(&x.PackID)
	r.String(&x.PackVersion)
	r.String(&x.ContentID)
	r.String(&x.Name)
	r.String(&x.Description)
	r.Bool(&x.MarketplaceItem)
	r.Bool(&x.PlatformLocked)
	r.Bool(&x.AddonPack)
	FuncSlice(r, &x.Definitions, r.PackSettingDefinition)
	FuncSlice(r, &x.Values, r.PackSetting)
	Slice(r, &x.LocalisationKeys)
}

// PackSettingsLocalisation holds the translations of one key used by the texts of a pack.
type PackSettingsLocalisation struct {
	// Key is the key that is translated.
	Key string
	// Values holds the translation of the key in each of the languages that the pack supports.
	Values []PackSettingsTranslation
}

// Marshal encodes/decodes a PackSettingsLocalisation.
func (x *PackSettingsLocalisation) Marshal(r IO) {
	r.String(&x.Key)
	Slice(r, &x.Values)
}

// PackSettingsTranslation is the translation of a key in a single language.
type PackSettingsTranslation struct {
	// LanguageCode is the code of the language, such as en_GB.
	LanguageCode string
	// Text is the text shown in the language.
	Text string
}

// Marshal encodes/decodes a PackSettingsTranslation.
func (x *PackSettingsTranslation) Marshal(r IO) {
	r.String(&x.LanguageCode)
	r.String(&x.Text)
}

// PackSettingDefinition describes a single setting shown in the pack settings UI. It is one of LabelPackSetting,
// SliderPackSetting, TogglePackSetting, DropdownPackSetting or MultiSelectPackSetting.
type PackSettingDefinition interface {
	Marshaler
}

// lookupPackSettingDefinition looks up the PackSettingDefinition matching the definition type passed. False is
// returned if no such type exists.
func lookupPackSettingDefinition(definitionType uint32, x *PackSettingDefinition) bool {
	switch definitionType {
	case PackSettingDefinitionTypeLabel:
		*x = &LabelPackSetting{}
	case PackSettingDefinitionTypeSlider:
		*x = &SliderPackSetting{}
	case PackSettingDefinitionTypeToggle:
		*x = &TogglePackSetting{}
	case PackSettingDefinitionTypeDropdown:
		*x = &DropdownPackSetting{}
	case PackSettingDefinitionTypeMultiSelect:
		*x = &MultiSelectPackSetting{}
	default:
		return false
	}
	return true
}

// lookupPackSettingDefinitionType looks up the definition type that matches the PackSettingDefinition passed.
func lookupPackSettingDefinitionType(x PackSettingDefinition, definitionType *uint32) bool {
	switch x.(type) {
	case *LabelPackSetting:
		*definitionType = PackSettingDefinitionTypeLabel
	case *SliderPackSetting:
		*definitionType = PackSettingDefinitionTypeSlider
	case *TogglePackSetting:
		*definitionType = PackSettingDefinitionTypeToggle
	case *DropdownPackSetting:
		*definitionType = PackSettingDefinitionTypeDropdown
	case *MultiSelectPackSetting:
		*definitionType = PackSettingDefinitionTypeMultiSelect
	default:
		return false
	}
	return true
}

// packSettingDefinitionType encodes/decodes the name of the type that each PackSettingDefinition repeats at its
// start, which must be the type passed.
func packSettingDefinitionType(r IO, want uint8) {
	t := want
	packSettingDefinitionTypes.Marshal(r, &t)
	if t != want {
		r.InvalidValue(t, "pack setting definition type", "type does not match that of the definition")
	}
}

// LabelPackSetting is a text shown between settings. It has no value.
type LabelPackSetting struct {
	// Text is the text shown.
	Text string
}

// Marshal encodes/decodes a LabelPackSetting.
func (x *LabelPackSetting) Marshal(r IO) {
	packSettingDefinitionType(r, PackSettingDefinitionTypeLabel)
	r.String(&x.Text)
}

// SliderPackSetting is a setting with a float32 value within a range.
type SliderPackSetting struct {
	// Name is the namespaced identifier of the setting, such as gophertunnel:volume.
	Name string
	// Text is the text shown for the setting.
	Text string
	// Min is the lowest value of the setting.
	Min float32
	// Max is the highest value of the setting.
	Max float32
	// Step is the difference between two adjacent values of the setting. It must be greater than 0.
	Step float32
	// Default is the default value of the setting.
	Default float32
}

// Marshal encodes/decodes a SliderPackSetting.
func (x *SliderPackSetting) Marshal(r IO) {
	packSettingDefinitionType(r, PackSettingDefinitionTypeSlider)
	r.String(&x.Name)
	r.String(&x.Text)
	r.Float32(&x.Min)
	r.Float32(&x.Max)
	r.Float32(&x.Step)
	r.Float32(&x.Default)
}

// TogglePackSetting is a setting with a bool value.
type TogglePackSetting struct {
	// Name is the namespaced identifier of the setting, such as gophertunnel:enabled.
	Name string
	// Text is the text shown for the setting.
	Text string
	// Default is the default value of the setting.
	Default bool
}

// Marshal encodes/decodes a TogglePackSetting.
func (x *TogglePackSetting) Marshal(r IO) {
	packSettingDefinitionType(r, PackSettingDefinitionTypeToggle)
	r.String(&x.Name)
	r.String(&x.Text)
	r.Bool(&x.Default)
}

// PackSettingOption is one of the options of a DropdownPackSetting or a MultiSelectPackSetting.
type PackSettingOption struct {
	// Name is the name of the option, which the value of the setting refers to.
	Name string
	// Text is the text shown for the option.
	Text string
}

// Marshal encodes/decodes a PackSettingOption.
func (x *PackSettingOption) Marshal(r IO) {
	r.String(&x.Name)
	r.String(&x.Text)
}

// DropdownPackSetting is a setting whose value is the name of one of its options.
type DropdownPackSetting struct {
	// Name is the namespaced identifier of the setting, such as gophertunnel:theme.
	Name string
	// Text is the text shown for the setting.
	Text string
	// Options is a list of 2 to 20 options.
	Options []PackSettingOption
	// Default is the name of the option selected by default.
	Default string
}

// Marshal encodes/decodes a DropdownPackSetting.
func (x *DropdownPackSetting) Marshal(r IO) {
	packSettingDefinitionType(r, PackSettingDefinitionTypeDropdown)
	r.String(&x.Name)
	r.String(&x.Text)
	Slice(r, &x.Options)
	r.String(&x.Default)
}

// MultiSelectPackSetting is a setting whose value is the names of any number of its options.
type MultiSelectPackSetting struct {
	// Name is the namespaced identifier of the setting, such as gophertunnel:features.
	Name string
	// Text is the text shown for the setting.
	Text string
	// Options is a list of 2 to 20 options.
	Options []PackSettingOption
	// Defaults is a list of the names of the options selected by default.
	Defaults []string
	// SelectionText is the text shown for the options selected.
	SelectionText string
}

// Marshal encodes/decodes a MultiSelectPackSetting.
func (x *MultiSelectPackSetting) Marshal(r IO) {
	packSettingDefinitionType(r, PackSettingDefinitionTypeMultiSelect)
	r.String(&x.Name)
	r.String(&x.Text)
	Slice(r, &x.Options)
	FuncSlice(r, &x.Defaults, r.String)
	r.String(&x.SelectionText)
}
