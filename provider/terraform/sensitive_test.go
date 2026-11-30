package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func strMap(in map[string]string) types.Map {
	el := map[string]attr.Value{}
	for k, v := range in {
		el[k] = types.StringValue(v)
	}
	return types.MapValueMust(types.StringType, el)
}

func ifaceHeld(values, secret types.Map) uciSectionModel {
	return uciSectionModel{
		ID: types.StringValue("wireless.home"), Config: types.StringValue("wireless"),
		Section: types.StringValue("home"), Type: types.StringValue("wifi-iface"),
		Values: values, Lists: types.MapNull(stringList), SensitiveValues: secret,
	}
}

func stringKeys(m types.Map) []string {
	held := map[string]string{}
	m.ElementsAs(context.Background(), &held, false)
	out := make([]string, 0, len(held))
	for k := range held {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSensitiveValuesIsSensitiveOnTheWire(t *testing.T) {
	srv, err := providerserver.NewProtocol6WithError(&openwrtProvider{})()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range resp.ResourceSchemas["openwrt_uci_section"].Block.Attributes {
		if a.Name == "sensitive_values" {
			found = true
			if !a.Sensitive || !a.Optional {
				t.Fatalf("sensitive_values = %+v, want optional and sensitive", a)
			}
		}
	}
	if !found {
		t.Fatal("no sensitive_values attribute")
	}
}

func TestClassifierMirrorsUciInventory(t *testing.T) {
	for name, want := range map[string]bool{
		"key": true, "password": true, "private_key": true, "preshared_key": true,
		"sae_password": true, "some_new_api_token": true, "Key": true,
		"key_type": false, "persist_key": false, "auth_type": false, "authoritative": false,
		"edns_client_subnet_private": false, "PasswordAuth": false, "ssid": false, "encryption": false,
	} {
		if got := optionIsSecret(name); got != want {
			t.Errorf("optionIsSecret(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestImportPlacesSecretOptionsInSensitiveValues(t *testing.T) {
	got := readModel(t, `{"values":{".type":"wifi-iface",".name":"home","ssid":"ssid_home","encryption":"psk2","key":"device-psk"}}`,
		ifaceHeld(types.MapNull(types.StringType), types.MapNull(types.StringType)))
	if k := stringKeys(got.SensitiveValues); !reflect.DeepEqual(k, []string{"key"}) {
		t.Fatalf("sensitive_values keys = %v, want [key]", k)
	}
	if k := stringKeys(got.Values); !reflect.DeepEqual(k, []string{"encryption", "ssid"}) {
		t.Fatalf("values keys = %v, want [encryption ssid]", k)
	}
}

func TestReadKeepsEachOptionInTheMapThatHeldIt(t *testing.T) {
	got := readModel(t, `{"values":{".type":"wifi-iface","ssid":"ssid_home","key":"device-psk"}}`,
		ifaceHeld(strMap(map[string]string{"key": "x"}), strMap(map[string]string{"ssid": "y"})))
	if k := stringKeys(got.SensitiveValues); !reflect.DeepEqual(k, []string{"ssid"}) {
		t.Fatalf("sensitive_values keys = %v, want [ssid]", k)
	}
	if k := stringKeys(got.Values); !reflect.DeepEqual(k, []string{"key"}) {
		t.Fatalf("values keys = %v, want [key]", k)
	}
}

func TestReadLeavesSensitiveValuesNullWhenNothingIsSecret(t *testing.T) {
	got := readModel(t, `{"values":{".type":"interface","proto":"static"}}`,
		ifaceHeld(strMap(map[string]string{"proto": "static"}), types.MapNull(types.StringType)))
	if !got.SensitiveValues.IsNull() {
		t.Fatalf("sensitive_values = %v, want null", got.SensitiveValues)
	}
}

func TestImportOfAWifiIfaceMatchesTheSensitiveDeclaration(t *testing.T) {
	s := reply(200, `{"values":{".type":"wifi-iface",".name":"home","ssid":"ssid_home","key":"device-psk"}}`)
	defer s.Close()
	ctx := context.Background()
	r := &uciSectionResource{c: &client{baseURL: s.URL, http: &http.Client{}}}
	sch := schemaOf(r).Schema
	imported := &resource.ImportStateResponse{State: tfsdk.State{Schema: sch, Raw: tftypes.NewValue(sch.Type().TerraformType(ctx), nil)}}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "wireless.home"}, imported)
	read := &resource.ReadResponse{State: imported.State}
	r.Read(ctx, resource.ReadRequest{State: imported.State}, read)
	if read.Diagnostics.HasError() {
		t.Fatal(read.Diagnostics)
	}
	declared := ifaceHeld(strMap(map[string]string{"ssid": "ssid_home"}), strMap(map[string]string{"key": "device-psk"}))
	declared.Lists = listsValue(t, map[string][]string{})
	want := tfsdk.State{Schema: sch}
	if d := want.Set(ctx, &declared); d.HasError() {
		t.Fatal(d)
	}
	if !read.State.Raw.Equal(want.Raw) {
		t.Fatalf("state after import =\n%v\nwant the declaration\n%v", read.State.Raw, want.Raw)
	}
}

func updateCalls(t *testing.T, prior, plan uciSectionModel) []recorded {
	t.Helper()
	var calls []recorded
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		var b map[string]any
		json.Unmarshal(raw, &b)
		calls = append(calls, recorded{req.URL.Path, b})
		w.Write([]byte(`{"ok":true}`))
	}))
	defer s.Close()
	ctx := context.Background()
	r := &uciSectionResource{c: &client{baseURL: s.URL, http: &http.Client{}}}
	sch := schemaOf(r)
	st := tfsdk.State{Schema: sch.Schema}
	st.Set(ctx, &prior)
	pl := tfsdk.Plan{Schema: sch.Schema}
	pl.Set(ctx, &plan)
	cf := tfsdk.Config{Schema: sch.Schema, Raw: pl.Raw}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: sch.Schema}}
	r.Update(ctx, resource.UpdateRequest{State: st, Plan: pl, Config: cf}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	return calls
}

func TestUpdateKeepsAnOptionDeclaredInSensitiveValues(t *testing.T) {
	prior := ifaceHeld(strMap(map[string]string{"ssid": "old"}), strMap(map[string]string{"key": "device-psk"}))
	plan := ifaceHeld(strMap(map[string]string{"ssid": "new"}), strMap(map[string]string{"key": "declared-psk"}))
	calls := updateCalls(t, prior, plan)
	for _, c := range calls {
		if c.path == "/uci/delete" {
			t.Fatalf("deleted %v, want no delete", c.body["options"])
		}
	}
	if len(calls) != 2 || calls[0].path != "/uci/set" {
		t.Fatalf("calls = %+v", calls)
	}
	vals := calls[0].body["values"].(map[string]any)
	if vals["key"] != "declared-psk" || vals["ssid"] != "new" {
		t.Fatalf("set values = %v", vals)
	}
}

func TestUpdateDeletesASecretDeclaredInNeitherMap(t *testing.T) {
	prior := ifaceHeld(strMap(map[string]string{"ssid": "old"}), strMap(map[string]string{"key": "device-psk"}))
	plan := ifaceHeld(strMap(map[string]string{"ssid": "old"}), types.MapNull(types.StringType))
	calls := updateCalls(t, prior, plan)
	if len(calls) == 0 || calls[0].path != "/uci/delete" || !reflect.DeepEqual(calls[0].body["options"], []any{"key"}) {
		t.Fatalf("calls = %+v, want key deleted first", calls)
	}
}

func TestAnOptionInBothValuesAndSensitiveValuesIsRefused(t *testing.T) {
	m := ifaceHeld(strMap(map[string]string{"key": "a"}), strMap(map[string]string{"key": "b"}))
	if _, err := m.valueMap(context.Background()); err == nil {
		t.Fatal("want an error")
	}
}

func TestASecretNeverAppearsInPlanText(t *testing.T) {
	tofu, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("tofu is not on PATH")
	}
	const devicePSK = "SENTINEL-DEVICE-PSK-4f1c"
	const declaredPSK = "SENTINEL-DECLARED-PSK-9a7e"
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "terraform-provider-openwrt"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	adapter := reply(200, `{"values":{".type":"wifi-iface",".name":"home","ssid":"ssid_old","key":"`+devicePSK+`"}}`)
	defer adapter.Close()
	rc := filepath.Join(dir, "tofurc")
	os.WriteFile(rc, []byte(`provider_installation {
  dev_overrides {
    "registry.opentofu.org/pleme-io/openwrt" = "`+bin+`"
  }
  direct {}
}
`), 0o600)
	body := map[string]any{
		"terraform": map[string]any{"required_providers": map[string]any{
			"openwrt": map[string]any{"source": "registry.opentofu.org/pleme-io/openwrt"}}},
		"provider": map[string]any{"openwrt": map[string]any{"base_url": adapter.URL}},
		"import":   []any{map[string]any{"to": "openwrt_uci_section.wireless_home", "id": "wireless.home"}},
		"resource": map[string]any{"openwrt_uci_section": map[string]any{
			"wireless_home": map[string]any{
				"config": "wireless", "section": "home", "type": "wifi-iface",
				"values":           map[string]any{"ssid": "ssid_new"},
				"sensitive_values": map[string]any{"key": declaredPSK},
			},
		}},
	}
	raw, _ := json.Marshal(body)
	work := filepath.Join(dir, "work")
	os.MkdirAll(work, 0o700)
	os.WriteFile(filepath.Join(work, "main.tf.json"), raw, 0o600)
	plan := exec.Command(tofu, "plan", "-no-color", "-input=false")
	plan.Dir = work
	plan.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+rc, "TF_IN_AUTOMATION=1")
	out, err := plan.CombinedOutput()
	text := string(out)
	if err != nil {
		t.Fatalf("tofu plan: %v\n%s", err, text)
	}
	if !strings.Contains(text, "ssid_new") || !strings.Contains(text, "1 to import") {
		t.Fatalf("plan did not show the import and update:\n%s", text)
	}
	for _, secret := range []string{devicePSK, declaredPSK} {
		if strings.Contains(text, secret) {
			t.Fatalf("plan text carries %s:\n%s", secret, text)
		}
	}
}
