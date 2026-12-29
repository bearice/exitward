package domain

import "testing"

func TestNormalizeUnicastMAC(t *testing.T) {
	ok := map[string]string{"02:00:5E:00:00:01": "02:00:5e:00:00:01", "02-00-5e-00-00-02": "02:00:5e:00:00:02", "0200.5e00.0003": "02:00:5e:00:00:03"}
	for in, want := range ok {
		if got, valid := NormalizeUnicastMAC(in); !valid || got != want {
			t.Fatalf("%q -> %q,%v", in, got, valid)
		}
	}
	for _, in := range []string{"", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb", "00:00:00:00:00:00", "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01", "nope"} {
		if got, valid := NormalizeUnicastMAC(in); valid {
			t.Fatalf("%q accepted as %q", in, got)
		}
	}
}
