package main

import (
	"bytes"
	"encoding/json"
	"example.org/postsca-go-analyzer/internal/handlers"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func openHTTPInstanceStream(t *testing.T, ref wireObject) *testStream {
	input, write := io.Pipe()
	read, output := io.Pipe()
	s := &testStream{enc: json.NewEncoder(write), dec: json.NewDecoder(read)}
	exit := make(chan int, 1)
	go func() {
		exit <- runWireSession(input, output, &s.log, filepath.Join("..", "schemas"))
		input.Close()
		output.Close()
	}()
	s.close = sync.OnceValue(func() int { write.Close(); read.Close(); return <-exit })
	t.Cleanup(func() { s.close() })
	hello := s.exchange(t, wireObject{"protocol_version": wireVersion, "query": "open", "project_ref": ref, "http_extension": "http-path/1", "shape_extension": "shape/1", "joint_extension": "http-joint/1", "instances_extension": "http-instances/1"})
	s.id = wireText(hello["snapshot_id"])
	if hello["status"] != "OK" || hello["instances_extension"] != "http-instances/1" {
		t.Fatalf("open: %v", hello)
	}
	return s
}
func instanceRequests(t *testing.T, ref wireObject, snapshot, symbol string) []wireObject {
	_, r, _ := httpJointFixture(t)
	out := []wireObject{}
	for _, item := range wireItems(wireMap(wireMap(r["basis"])["http_joint"])["cases"]) {
		q := frozenObject(wireMap(item)["request"])
		q["snapshot_id"], q["project_ref"] = snapshot, ref
		wireMap(wireItems(q["components"])[0])["name"] = "example.org/operation-control"
		for _, b := range wireItems(q["bindings"]) {
			selector := wireMap(wireMap(b)["selector"])
			if selector["kind"] == "symbol" {
				selector["package"] = "example.org/operation-control"
				selector["names"] = []string{symbol}
			}
		}
		out = append(out, q)
	}
	return out
}
func TestHTTPInstanceWireTwoCallsAndImmutableSelection(t *testing.T) {
	for _, symbol := range []string{"Label", "(*Pad).Stamp"} {
		t.Run(symbol, func(t *testing.T) {
			source := `package main
import("net/http";"io"
 )
type Pad struct{}
func Label(a,b string)string{return a}
func(*Pad) Stamp(a,b string)string{return "prefix"+a+b}
func bridge(f func(string,string)string,b string)string{return f(b,"[]")}
func main(){p:=&Pad{};_=p;http.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){b,_:=io.ReadAll(r.Body);bridge(TARGET,"ordinary");bridge(TARGET,string(b))});http.ListenAndServe(":8080",nil)}
`
			target := "Label"
			if symbol != "Label" {
				target = "p.Stamp"
			}
			source = string(bytes.ReplaceAll([]byte(source), []byte("TARGET"), []byte(target)))
			dir := operationProject(t, source)
			ref := wireObject{"directory": dir, "package": ".", "tags": []string{}}
			s := openHTTPInstanceStream(t, ref)
			templates := instanceRequests(t, ref, s.id, symbol)
			enumeration := frozenObject(templates[0])
			enumeration["query"], enumeration["request_id"] = "http_instances", "enumerate"
			got := s.exchange(t, enumeration)
			proof := wireMap(wireMap(got["basis"])["instances"])
			if got["status"] != "OK" || proof["search_complete"] != true || proof["states_complete"] != true || len(wireItems(proof["instances"])) != 2 {
				t.Fatalf("enumeration: %v", got)
			}
			writeFile(t, filepath.Join(dir, "main.go"), "package main\nfunc main(){}\n")
			for i, item := range wireItems(proof["instances"]) {
				instance := wireMap(item)
				for j, template := range templates {
					q := frozenObject(template)
					q["request_id"] = fmt.Sprintf("instance-%d-check-%d", i, j)
					q["instance_ref"] = instance["instance_ref"]
					response := s.exchange(t, q)
					want := "TRUE"
					if i == 0 && j > 0 {
						want = "FALSE"
					}
					if response["status"] != want {
						t.Fatalf("instance%d check%d: %v", i, j, response)
					}
					b := wireMap(response["basis"])
					if wireMap(b["instance"])["instance_ref"] != instance["instance_ref"] {
						t.Fatal("wrong selection receipt")
					}
					if c := wireMap(b["http_case"]); c != nil && !jsonSame(c["seed"], instance["seed"]) {
						t.Fatal("seed does not match enumeration")
					}
				}
			}
			unsupported := frozenObject(templates[2])
			unsupported["request_id"] = "selected-unsupported"
			unsupported["instance_ref"] = wireMap(wireItems(proof["instances"])[1])["instance_ref"]
			parameters := wireMap(wireMap(unsupported["condition"])["parameters"])
			parameters["operator"] = "eq"
			parameters["interpretation"] = "actual"
			parameters["expected"] = wireObject{"literal": "ordinary"}
			unknown := s.exchange(t, unsupported)
			if unknown["status"] != "UNKNOWN" || wireMap(unknown["basis"])["code"] != "unsupported" || wireMap(wireMap(unknown["basis"])["instance"])["instance_ref"] != unsupported["instance_ref"] {
				t.Fatalf("unsupported selected predicate became an error/global result: %v", unknown)
			}
			foreign := frozenObject(templates[0])
			foreign["request_id"] = "foreign"
			foreign["instance_ref"] = "foreign/instance/0"
			if got := s.exchange(t, foreign); got["status"] != "ERROR" {
				t.Fatal("foreign instance accepted")
			}
			if s.close() != 2 || bytes.Count(s.log.Bytes(), []byte(`"event":"project_load"`)) != 1 {
				t.Fatal("wrong closure/load count")
			}
		})
	}
}

func TestHTTPInstancesSharedExchange(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "http-instances-contract", "exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture wireObject
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	enumeration, selection := wireMap(fixture["enumeration"]), wireMap(fixture["selection"])
	eq, er := wireMap(enumeration["request"]), wireMap(enumeration["response"])
	q, r := wireMap(selection["request"]), wireMap(selection["response"])
	contract, err := readContract(filepath.Join("..", "schemas"))
	if err != nil {
		t.Fatal(err)
	}
	if err = contract.httpInstancesResponse.Validate(er); err != nil {
		t.Fatal(err)
	}
	projected, ok := projectWireCondition(eq)
	if !ok {
		t.Fatal("shared enumeration does not project")
	}
	snapshot := &wireSnapshot{id: wireText(eq["snapshot_id"]), httpInstances: true, instances: map[string]wireHTTPInstance{}}
	for _, row := range wireItems(wireMap(wireMap(er["basis"])["instances"])["instances"]) {
		var instance handlers.HTTPInstance
		data, _ := json.Marshal(row)
		if err = json.Unmarshal(data, &instance); err != nil {
			t.Fatal(err)
		}
		snapshot.instances[wireText(wireMap(row)["instance_ref"])] = wireHTTPInstance{wireText(eq["request_id"]), projected.Condition.Binding, instance}
	}
	if _, err = instanceBaseRequest(q, snapshot); err != nil {
		t.Fatal(err)
	}
	if err = contract.validateInstanceResult(q, r, snapshot); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"instance_ref", "snapshot_id", "enumeration_request_id"} {
		t.Run(field, func(t *testing.T) {
			changed := frozenObject(r)
			wireMap(wireMap(changed["basis"])["instance"])[field] = "foreign"
			if contract.validateInstanceResult(q, changed, snapshot) == nil {
				t.Fatal("altered receipt accepted")
			}
		})
	}
	changed := frozenObject(r)
	wireMap(wireMap(wireMap(changed["basis"])["http_case"])["seed"])["path_id"] = "0000000000000000000000000000000000000000000000000000000000000000"
	if contract.validateInstanceResult(q, changed, snapshot) == nil {
		t.Fatal("altered seed accepted")
	}
}
