package config

import "testing"

// RU: TestProfile проверяет встроенные значения и отказ при опасных или ошибочных настройках.
// EN: TestProfile checks embedded defaults and rejection of unsafe or malformed settings.
func TestProfile(t *testing.T) {
	p, err := Load("")
	if err != nil || p != (Profile{Mode: "local", QuotaMiB: 1024}) {
		t.Fatalf("defaults: %+v, %v", p, err)
	}
	const local = "mode = \"local\"\nquota_mib = 32\n"
	for _, data := range []string{"", local + "network=true", local + "sharing=true", local + "typo=false", local + "network=1", local + "mode='local'", "mode='remote'\nquota_mib=1", "mode='local'\nquota_mib=0", "mode='local'\nquota_mib=-1", "mode='local'\nquota_mib=8796093022208"} {
		if _, err := parse(data); err == nil {
			t.Errorf("accepted %q", data)
		}
	}
}
