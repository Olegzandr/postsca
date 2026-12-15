package handlers

import (
	"slices"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestOutboundURLHost(t *testing.T) {
	const wrapper = `func sample(guard bool, cfg Config, client *http.Client, other *url.URL) {
		if guard { return }
		local := *cfg.Endpoint
		values := local.Query()
		values.Set("page", "one")
		local.RawQuery = values.Encode()
		local.Path = path.Join(local.Path, "items")
		client.Post(local.String(), "text/plain", nil)
	}
	`
	cases := []struct {
		name, from, to string
	}{
		{name: "copied"},
		{name: "otherHost", from: "client.Post", to: `local.Host = other.Host; client.Post`},
		{name: "opaque", from: "client.Post", to: `local.Opaque = "opaque"; client.Post`},
		{name: "omitHost", from: "client.Post", to: `local.OmitHost = true; client.Post`},
		{name: "alias", from: "client.Post", to: `p := &local; p.Host = other.Host; client.Post`},
		{name: "replaced", from: "client.Post", to: `local = *other; client.Post`},
		{name: "capture", from: "client.Post", to: `func() {local.Host = other.Host}(); client.Post`},
		{name: "override", from: "local.String()", to: "other.String()"},
		{name: "concat", from: "local.String()", to: `"https://other.invalid/"+local.String()`},
		{name: "uncalled"},
	}
	var src strings.Builder
	src.WriteString(`package main
	import ("net/http"; "net/url"; "path")
	type Config struct { Endpoint *url.URL }
	func main(){}
	func direct(u *url.URL, client *http.Client) {
		local := *u
		client.Head(local.String())
	}
	`)
	names := map[string]bool{"main.direct": true}
	for _, c := range cases {
		fn := strings.Replace(wrapper, "func sample", "func "+c.name, 1)
		if c.from != "" {
			fn = strings.Replace(fn, c.from, c.to, 1)
		}
		src.WriteString(fn)
		if c.name != "uncalled" {
			names["main."+c.name] = true
		}
	}
	s, _, _ := httpTestSession(t, src.String())
	_, all, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	image := &executableInventory{names: names}
	op := protocol.Binding{Module: netModule, Package: netModule + "/idna", Symbol: "ToASCII"}
	out := outboundURLHosts(s, all, []protocol.Binding{op}, nil, image, image)
	if len(out) != 2 {
		t.Fatalf("unexpected receipts: %+v", out)
	}
	if len(outboundURLHosts(s, all, nil, nil, image, image)) != 0 {
		t.Fatal("unrequested receipts")
	}
	for _, v := range out {
		if !authorityPointsOrdered(v.CopySite, v.SubmitSite) || !authorityPointsOrdered(v.SubmitSite, v.URLSite) {
			t.Fatalf("misbound sites: %+v", v)
		}
		switch v.SubmitSite.Function {
		case "main.direct":
			if v.Parameter != 0 || v.Field != "" || v.ClientMethod != "Head" || v.ChangedFields == nil || len(v.ChangedFields) != 0 {
				t.Fatalf("wrong direct URL: %+v", v)
			}
		case "main.copied":
			if v.Parameter != 1 || v.Field != "Endpoint" || v.ClientMethod != "Post" || !slices.Equal(v.ChangedFields, []string{"Path", "RawQuery"}) {
				t.Fatalf("wrong field: %+v", v)
			}
		default:
			t.Fatalf("unsafe conclusion: %+v", v)
		}
	}
}
