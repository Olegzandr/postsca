package handlers

import (
	"fmt"

	"example.org/postsca-go-analyzer/internal/values"
)

// A cell is addressable Go storage. A pointer aliases the cell; reading or
// assigning a struct copies its fields, keeping map and slice backing storage.
type objectCell struct {
	id      string
	value   objectValue
	escaped string
}

type objectCollection struct {
	id      string
	items   []*objectCell
	entries map[values.Key]*objectCell
	escaped string
}

type objectValue struct {
	plain   values.Value
	pointer *objectCell
	fields  map[string]*objectCell
	store   *objectCollection
}

func uncertainObject(why string) objectValue { return objectValue{plain: values.Unknown(why)} }

func fromGoValue(v values.Value, id string) objectValue {
	r := objectValue{plain: v}
	switch v.Kind {
	case "struct":
		r.fields = make(map[string]*objectCell, len(v.Fields))
		for name, f := range v.Fields {
			label := id + "." + name
			r.fields[name] = &objectCell{id: label, value: fromGoValue(f, label)}
		}
	case "map", "slice", "array":
		r.store = &objectCollection{id: id}
		if v.Entries != nil {
			r.store.entries = make(map[values.Key]*objectCell, len(v.Entries))
			for k, f := range v.Entries {
				label := fmt.Sprintf("%s[%s]", id, k.Text)
				r.store.entries[k] = &objectCell{id: label, value: fromGoValue(f, label)}
			}
		}
		for i, f := range v.Items {
			label := fmt.Sprintf("%s[%d]", id, i)
			r.store.items = append(r.store.items, &objectCell{id: label, value: fromGoValue(f, label)})
		}
	}
	return r
}

func (c *objectCell) read() objectValue {
	if c == nil {
		return uncertainObject("The selected storage location is unknown")
	}
	if c.escaped != "" {
		return uncertainObject(c.escaped)
	}
	return c.value
}

func (v objectValue) snapshot() values.Value {
	budget := 16384
	result := v.project(map[*objectCollection]bool{}, &budget)
	if budget < 0 {
		return values.Unknown("The receiver exceeds the finite object model")
	}
	return result
}

func (v objectValue) project(visiting map[*objectCollection]bool, budget *int) values.Value {
	*budget--
	if *budget < 0 {
		return values.Unknown("The receiver exceeds the finite object model")
	}
	if v.pointer != nil {
		// The handler dereferences the identified receiver explicitly. A
		// nested pointer is outside the supported member/element traversal.
		return values.Unknown("A nested pointer needs a separate object binding")
	}
	copy := v.plain
	if v.fields != nil {
		copy.Fields = make(map[string]values.Value, len(v.fields))
		for k, cell := range v.fields {
			copy.Fields[k] = cell.read().project(visiting, budget)
		}
	}
	if v.store != nil {
		if visiting[v.store] {
			return values.Unknown("Cyclic collection on the selected object")
		}
		visiting[v.store] = true
		defer delete(visiting, v.store)
		if v.store.escaped != "" {
			return values.Unknown(v.store.escaped)
		}
		copy.Items = make([]values.Value, len(v.store.items))
		for i, cell := range v.store.items {
			copy.Items[i] = cell.read().project(visiting, budget)
		}
		copy.Entries = make(map[values.Key]values.Value, len(v.store.entries))
		for k, cell := range v.store.entries {
			copy.Entries[k] = cell.read().project(visiting, budget)
		}
	}
	return copy
}

func (c *objectCell) assign(v objectValue) {
	old := c.value
	switch v.plain.Kind {
	case "struct":
		// Preserve the address of a field on whole-struct assignment.
		if old.fields == nil {
			old.fields = map[string]*objectCell{}
		}
		for name, field := range v.fields {
			if old.fields[name] == nil {
				old.fields[name] = &objectCell{id: c.id + "." + name}
			}
			old.fields[name].assign(field.read())
		}
		v.fields = old.fields
	case "array":
		if old.store == nil || len(old.store.items) != len(v.store.items) {
			old.store = &objectCollection{items: make([]*objectCell, len(v.store.items))}
		}
		for i, src := range v.store.items {
			if old.store.items[i] == nil {
				old.store.items[i] = &objectCell{id: fmt.Sprintf("%s[%d]", c.id, i)}
			}
			old.store.items[i].assign(src.read())
		}
		v.store = old.store
	}
	c.value = v
}

// An opaque callee can only mutate local storage reachable through its
// arguments, receiver or previous escapes. Scalar struct fields passed by
// value are independent, but a map or slice inside that struct is shared.
func escapeObject(v objectValue, reason string) {
	if cell := v.pointer; cell != nil && cell.escaped == "" {
		cell.escaped = reason
		for _, child := range cell.value.fields {
			escapeObject(objectValue{pointer: child}, reason)
		}
		escapeObject(cell.value, reason)
	}
	for _, field := range v.fields {
		escapeObject(field.read(), reason)
	}
	if v.store == nil {
		return
	}
	if v.plain.Kind != "array" {
		if v.store.escaped != "" {
			return
		}
		v.store.escaped = reason
	}
	for _, item := range v.store.items {
		escapeObject(item.read(), reason)
	}
	for _, item := range v.store.entries {
		escapeObject(item.read(), reason)
	}
}
