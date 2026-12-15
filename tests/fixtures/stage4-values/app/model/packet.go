package model

type Packet struct {
	Flag      bool
	Limit     int
	Alternate int
	Text      string
	JSON      string
	Labels    []string
	ByKey     map[string]string
	Unknown   string
}
