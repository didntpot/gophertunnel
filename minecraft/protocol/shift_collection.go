package protocol

// ShiftCollection is a named collection of the steps that a texture shift may go through.
type ShiftCollection struct {
	// Name is the name of the texture shift collection.
	Name string
	// Steps is a list of all steps in the collection.
	Steps []string
}

// Marshal encodes/decodes a ShiftCollection.
func (x *ShiftCollection) Marshal(r IO) {
	r.String(&x.Name)
	FuncSlice(r, &x.Steps, r.String)
}
