package filekit

import (
	"errors"
	"syscall"
	"testing"
)

func TestAttributeListFilteredAfterSizeProbe(t *testing.T) {
	for _, tc := range []struct {
		name, data    string
		failure, want error
	}{
		{"empty", "", nil, nil},
		{"shorter", "user.visible\x00", nil, nil},
		{"truncated", "user.visible", nil, ErrInvalid},
		{"empty-name", "\x00", nil, ErrInvalid},
		{"permission", "", syscall.EACCES, syscall.EACCES},
		{"growth", "", syscall.ERANGE, syscall.ERANGE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			attrs, err := readAttributeSet(func(buf []byte) (int, error) {
				if buf == nil {
					return 55, nil
				}
				if tc.failure != nil {
					return -1, tc.failure
				}
				return copy(buf, tc.data), nil
			}, func(name string, buf []byte) (int, error) {
				calls++
				if name != "user.visible" {
					t.Fatal("unexpected attribute")
				}
				if buf == nil {
					return 1, nil
				}
				return copy(buf, "v"), nil
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.name == "shorter" {
				if len(attrs) != 1 || string(attrs["user.visible"]) != "v" || calls != 2 {
					t.Fatal("visible attribute missing")
				}
			} else if calls != 0 || attrs != nil {
				t.Fatal("unexpected attribute read")
			}
		})
	}
}
